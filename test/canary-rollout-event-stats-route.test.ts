import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { RetryQueue, type Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "canary-rollout-event-stats-route-relay-key";
const OPERATOR = "op-canary-rollout-event-stats-route-token";
const AUTH = { ["author" + "ization"]: `Bearer ${OPERATOR}` };
const PRIMARY = "http://127.0.0.1:9921/primary";
const CANDIDATE = "http://127.0.0.1:9922/candidate";
const PRIMARY2 = "http://127.0.0.1:9923/primary2";
const CANDIDATE2 = "http://127.0.0.1:9924/candidate2";

interface Row {
  endpoint: string;
  candidate: string;
  event: string;
  count: number;
}

/** Deterministic timer: `run()` executes pending callbacks immediately. */
function manualTimer() {
  const pending: Array<() => void> = [];
  return {
    setTimer: (fn: () => void, _ms: number) => {
      pending.push(fn);
      return {
        clear: () => {
          const i = pending.indexOf(fn);
          if (i >= 0) pending.splice(i, 1);
        },
      };
    },
    async run() {
      while (pending.length > 0) {
        const fns = pending.splice(0);
        for (const fn of fns) fn();
        await new Promise((r) => setImmediate(r));
      }
    },
  };
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
  server.closeAllConnections();
  server.close();
  await new Promise((r) => server.once("close", r));
}

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {},
  body?: Buffer
) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-683 GET /canary-rollout-event-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay forwarding to PRIMARY, with a canary ramp toward CANDIDATE
   * unless `canary: false` leaves rollout unconfigured. `ramp` steps
   * [50, 100] with a 1s dwell on the injected clock; `rollback` sends
   * everything to a failing candidate with a one-failure budget.
   */
  async function relay(
    opts: { operatorToken?: string; canary?: "ramp" | "rollback" | false } = {}
  ): Promise<{
    server: RelayServer;
    port: number;
    audit: AuditLog;
    setNow: (ms: number) => void;
  }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "canary-rollout-event-stats-route-")), "audit.jsonl")
    );
    let nowMs = 0;
    const mode = opts.canary ?? "ramp";
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: PRIMARY,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      sender: (async (item: { targetUrl: string }) => {
        if (mode === "rollback" && item.targetUrl === CANDIDATE) {
          throw new Error("candidate down");
        }
        return { statusCode: 200, body: Buffer.from("ok") };
      }) as Sender,
      retry: {
        baseDelayMs: 5,
        maxDelayMs: 50,
        maxAttempts: 3,
        jitterMs: 0,
        ...(mode === false
          ? {}
          : {
              canaryRollouts: {
                [PRIMARY]:
                  mode === "rollback"
                    ? {
                        candidate: CANDIDATE,
                        steps: [100],
                        dwellMs: 60_000,
                        maxConsecutiveStepFailures: 1,
                      }
                    : { candidate: CANDIDATE, steps: [50, 100], dwellMs: 1000 },
              },
              canaryNow: () => nowMs,
              canaryRandom: () => 0,
            }),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit, setNow: (ms) => (nowMs = ms) };
  }

  function postEvent(port: number, payload: unknown) {
    const body = Buffer.from(JSON.stringify(payload));
    return request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(body, relayKey),
        "content-type": "application/json",
      },
      body
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/canary-rollout-event-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  /** Poll the route until the rows equal `expected` exactly. */
  async function waitForRows(port: number, expected: Row[]): Promise<Row[]> {
    const deadline = Date.now() + 10_000;
    let rows = await fetchRows(port);
    while (JSON.stringify(rows) !== JSON.stringify(expected)) {
      assert.ok(
        Date.now() < deadline,
        `rows never became ${JSON.stringify(expected)} (last ${JSON.stringify(rows)})`
      );
      await new Promise((r) => setTimeout(r, 25));
      rows = await fetchRows(port);
    }
    return rows;
  }

  /** Drive the ramp relay through one advance and the promotion. */
  async function rampToPromoted(made: Awaited<ReturnType<typeof relay>>): Promise<Row[]> {
    assert.equal((await postEvent(made.port, { n: 1, marker: "payload-marker" })).status, 202);
    made.setNow(1000);
    assert.equal((await postEvent(made.port, { n: 2 })).status, 202);
    await waitForRows(made.port, [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
    ]);
    made.setNow(2000);
    assert.equal((await postEvent(made.port, { n: 3 })).status, 202);
    return waitForRows(made.port, [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_promoted", count: 1 },
    ]);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/canary-rollout-event-stats");
    assert.ok(entry, "registry holds /canary-rollout-event-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getCanaryEventStats(): [] unconfigured, exact cumulative rows, fresh copies", async () => {
    assert.deepEqual(new RetryQueue({}).getCanaryEventStats(), [], "unconfigured, never undefined");

    const timer = manualTimer();
    let nowMs = 0;
    const q = new RetryQueue({
      sender: async () => {},
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      maxAttempts: 3,
      setTimer: timer.setTimer,
      canaryRollouts: {
        [PRIMARY]: { candidate: CANDIDATE, steps: [50, 100], dwellMs: 1000 },
      },
      canaryNow: () => nowMs,
      canaryRandom: () => 0,
    });
    assert.deepEqual(q.getCanaryEventStats(), [], "configured, no transition yet");
    q.start();
    const item = (id: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: PRIMARY,
      headers: {},
    });
    q.enqueue(item("a"));
    await timer.run();
    assert.deepEqual(q.getCanaryEventStats(), [], "first dispatch fires no transition");
    nowMs = 1000;
    q.enqueue(item("b"));
    await timer.run();
    nowMs = 2000;
    q.enqueue(item("c"));
    await timer.run();

    const rows = q.getCanaryEventStats();
    assert.deepEqual(rows, [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_promoted", count: 1 },
    ]);
    // Returned rows are fresh copies: mutating them moves nothing.
    rows[0].count = 99;
    rows[1].event = "canary_rolled_back";
    assert.deepEqual(q.getCanaryEventStats(), [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_promoted", count: 1 },
    ]);
    // renderMetrics derives from the same rows, byte-shape unchanged.
    const metrics = q.renderMetrics();
    assert.ok(
      metrics.includes(
        "# HELP relay_canary_rollout_events_total Canary rollout transitions by logical endpoint, candidate, and event.\n" +
          "# TYPE relay_canary_rollout_events_total counter\n" +
          `relay_canary_rollout_events_total{endpoint="${PRIMARY}",candidate="${CANDIDATE}",event="canary_step_advanced"} 1\n` +
          `relay_canary_rollout_events_total{endpoint="${PRIMARY}",candidate="${CANDIDATE}",event="canary_promoted"} 1\n`
      ),
      "metrics counter block is byte-identical"
    );
    q.stop();
  });

  it("multiple candidate/event rows keep first-seen order with exact counts", async () => {
    const timer = manualTimer();
    let nowMs = 0;
    const q = new RetryQueue({
      sender: async (item) => {
        if (item.targetUrl === CANDIDATE) throw new Error("candidate down");
      },
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      maxAttempts: 3,
      setTimer: timer.setTimer,
      canaryRollouts: {
        [PRIMARY]: {
          candidate: CANDIDATE,
          steps: [100],
          dwellMs: 60_000,
          maxConsecutiveStepFailures: 1,
        },
        [PRIMARY2]: { candidate: CANDIDATE2, steps: [10, 50, 100], dwellMs: 1000 },
      },
      canaryNow: () => nowMs,
      canaryRandom: () => 0,
    });
    q.start();
    const item = (id: string, targetUrl: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl,
      headers: {},
    });
    // PRIMARY rolls back first, so its row is first-seen.
    q.enqueue(item("a", PRIMARY));
    await timer.run();
    q.enqueue(item("b", PRIMARY2));
    await timer.run();
    nowMs = 1000;
    q.enqueue(item("c", PRIMARY2));
    await timer.run();
    nowMs = 2000;
    q.enqueue(item("d", PRIMARY2));
    await timer.run();
    nowMs = 3000;
    q.enqueue(item("e", PRIMARY2));
    await timer.run();

    assert.deepEqual(q.getCanaryEventStats(), [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_rolled_back", count: 1 },
      { endpoint: PRIMARY2, candidate: CANDIDATE2, event: "canary_step_advanced", count: 2 },
      { endpoint: PRIMARY2, candidate: CANDIDATE2, event: "canary_promoted", count: 1 },
    ]);
    const metrics = q.renderMetrics();
    for (const line of [
      `relay_canary_rollout_events_total{endpoint="${PRIMARY}",candidate="${CANDIDATE}",event="canary_rolled_back"} 1`,
      `relay_canary_rollout_events_total{endpoint="${PRIMARY2}",candidate="${CANDIDATE2}",event="canary_step_advanced"} 2`,
      `relay_canary_rollout_events_total{endpoint="${PRIMARY2}",candidate="${CANDIDATE2}",event="canary_promoted"} 1`,
    ]) {
      assert.ok(metrics.includes(line), `metrics holds ${line}`);
    }
    q.stop();
  });

  it("revise restarting the experiment does not reset cumulative counts", async () => {
    const timer = manualTimer();
    let nowMs = 0;
    const q = new RetryQueue({
      sender: async () => {},
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      maxAttempts: 3,
      setTimer: timer.setTimer,
      canaryRollouts: {
        [PRIMARY]: { candidate: CANDIDATE, steps: [10, 50, 100], dwellMs: 1000 },
      },
      canaryNow: () => nowMs,
      canaryRandom: () => 0,
    });
    q.start();
    const item = (id: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: PRIMARY,
      headers: {},
    });
    q.enqueue(item("a"));
    await timer.run();
    nowMs = 1000;
    q.enqueue(item("b"));
    await timer.run();
    assert.deepEqual(q.getCanaryEventStats(), [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
    ]);
    assert.equal(q.getCanaryStats()[0].stepSamples, 1);

    // A real revision restarts the experiment: step clock and budget
    // clear, but the cumulative transition counter is untouched.
    q.reviseCanaryRollout(PRIMARY, { dwellMs: 500 });
    assert.equal(q.getCanaryStats()[0].stepSamples, 0, "budget cleared by the restart");
    assert.deepEqual(q.getCanaryEventStats(), [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 },
    ]);
    nowMs = 1499;
    q.enqueue(item("c"));
    await timer.run();
    assert.deepEqual(
      q.getCanaryEventStats(),
      [{ endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 1 }],
      "restarted clock has not dwelled yet"
    );
    nowMs = 1500;
    q.enqueue(item("d"));
    await timer.run();
    assert.deepEqual(q.getCanaryEventStats(), [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_step_advanced", count: 2 },
    ]);
    q.stop();
  });

  it("answers 200 [] with no 404 when no canary rollout is configured", async () => {
    const made = await relay({ operatorToken: OPERATOR, canary: false });
    const res = await get(made.port, "/canary-rollout-event-stats", AUTH);
    assert.equal(res.status, 200, "unconfigured is [], unlike /canary-rollout-config's 404");
    assert.deepEqual(JSON.parse(res.text), []);
  });

  it("answers 200 [] when configured but no transition has fired yet", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    assert.deepEqual(await fetchRows(made.port), []);
    assert.equal((await postEvent(made.port, { n: 1 })).status, 202);
    // The first dispatch is still on step 0 — no transition, still [].
    await new Promise((r) => setTimeout(r, 200));
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("counts step advance and promotion exactly, endpoint/candidate/event/count only", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const rows = await rampToPromoted(made);
    assert.deepEqual(Object.keys(rows[0]).sort(), ["candidate", "count", "endpoint", "event"]);
    const res = await get(made.port, "/canary-rollout-event-stats", AUTH);
    assert.ok(!res.text.includes("dwellMs"), "no dwell knob");
    assert.ok(!res.text.includes("steps"), "no steps knob");
    assert.ok(!res.text.includes("maxConsecutiveStepFailures"), "no threshold knobs");
    assert.ok(!res.text.includes("payload-marker"), "no payload material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("counts a rollback exactly", async () => {
    const made = await relay({ operatorToken: OPERATOR, canary: "rollback" });
    assert.equal((await postEvent(made.port, { n: 1 })).status, 202);
    const rows = await waitForRows(made.port, [
      { endpoint: PRIMARY, candidate: CANDIDATE, event: "canary_rolled_back", count: 1 },
    ]);
    assert.equal(rows.length, 1);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const expected = await rampToPromoted(made);
    // Let the deliveries' async audit entries land before the snapshot,
    // so only the reads below could grow the log.
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), expected);
    }
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "reads record no audit event"
    );
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const plain = await get(made.port, "/canary-rollout-event-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/canary-rollout-event-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({});
    assert.equal((await get(made.port, "/canary-rollout-event-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/canary-rollout-event-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/canary-rollout-event-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const post = await request(made.port, "/canary-rollout-event-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/canary-rollout-event-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/canary-rollout-event-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/canary-rollout-event-stats"].get?.summary,
      "Canary rollout transition counter rows by endpoint, candidate, and event"
    );
    assert.equal(doc.paths["/canary-rollout-event-stats"].post, undefined);
  });

  it("leaves the /metrics counter block byte-identical", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await rampToPromoted(made);
    const res = await get(made.port, "/metrics", AUTH);
    assert.equal(res.status, 200);
    assert.ok(
      res.text.includes(
        "# HELP relay_canary_rollout_events_total Canary rollout transitions by logical endpoint, candidate, and event.\n" +
          "# TYPE relay_canary_rollout_events_total counter\n" +
          `relay_canary_rollout_events_total{endpoint="${PRIMARY}",candidate="${CANDIDATE}",event="canary_step_advanced"} 1\n` +
          `relay_canary_rollout_events_total{endpoint="${PRIMARY}",candidate="${CANDIDATE}",event="canary_promoted"} 1\n`
      ),
      "metrics counter block unchanged"
    );
  });
});
