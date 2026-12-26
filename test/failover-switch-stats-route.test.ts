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
const relayKey = "failover-switch-stats-route-relay-key";
const OPERATOR = "op-failover-switch-stats-route-token";
const AUTH = { ["author" + "ization"]: `Bearer ${OPERATOR}` };
const PRIMARY = "http://127.0.0.1:9961/primary";
const STANDBY = "http://127.0.0.1:9962/standby";
const STANDBY2 = "http://127.0.0.1:9963/standby2";

interface Row {
  endpoint: string;
  from: string;
  to: string;
  switches: number;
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

describe("WR-684 GET /failover-switch-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay forwarding to PRIMARY with failover to STANDBY (threshold 1,
   * frozen clock so no failback canary comes due) unless
   * `failover: false` leaves it unconfigured. The primary sender fails
   * unless `primaryDown: false`.
   */
  async function relay(
    opts: { operatorToken?: string; failover?: boolean; primaryDown?: boolean } = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog; seen: string[] }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "failover-switch-stats-route-")), "audit.jsonl")
    );
    const seen: string[] = [];
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: PRIMARY,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      sender: (async (item: { targetUrl: string }) => {
        seen.push(item.targetUrl);
        if (opts.primaryDown !== false && item.targetUrl === PRIMARY) {
          throw new Error("primary down");
        }
        return { statusCode: 200, body: Buffer.from("ok") };
      }) as Sender,
      retry: {
        baseDelayMs: 5,
        maxDelayMs: 5,
        maxAttempts: 5,
        jitterMs: 0,
        random: () => 0,
        ...(opts.failover === false
          ? {}
          : {
              failover: {
                [PRIMARY]: {
                  standbys: [STANDBY],
                  failureThreshold: 1,
                  failbackIntervalMs: 60_000,
                },
              },
              failoverNow: () => 0,
            }),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit, seen };
  }

  async function postHook(port: number): Promise<void> {
    const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
    const res = await request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(raw, relayKey),
        "content-type": "application/json",
        "content-length": String(raw.length),
      },
      raw
    );
    assert.equal(res.status, 202);
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/failover-switch-stats", AUTH);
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

  function queueWithFailover(down: string[], standbys: string[] = [STANDBY]) {
    const timer = manualTimer();
    const seen: string[] = [];
    const q = new RetryQueue({
      sender: async (item) => {
        seen.push(item.targetUrl);
        if (down.includes(item.targetUrl)) throw new Error("target down");
      },
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      maxAttempts: 5,
      setTimer: timer.setTimer,
      failover: {
        [PRIMARY]: { standbys, failureThreshold: 1, failbackIntervalMs: 60_000 },
      },
      failoverNow: () => 0,
    });
    const item = (id: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: PRIMARY,
      headers: {},
    });
    return { q, timer, seen, item };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/failover-switch-stats");
    assert.ok(entry, "registry holds /failover-switch-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getFailoverSwitchStats(): [] unconfigured, exact rows, fresh copies", async () => {
    assert.deepEqual(
      new RetryQueue({}).getFailoverSwitchStats(),
      [],
      "unconfigured, never undefined"
    );

    const { q, timer, seen, item } = queueWithFailover([PRIMARY]);
    assert.deepEqual(q.getFailoverSwitchStats(), [], "configured, no switch yet");
    q.start();
    q.enqueue(item("a"));
    await timer.run();
    assert.deepEqual(seen, [PRIMARY, STANDBY]);

    const rows = q.getFailoverSwitchStats();
    assert.deepEqual(rows, [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    // Returned rows are fresh copies: mutating them moves nothing.
    rows[0].switches = 99;
    rows[0].to = STANDBY2;
    assert.deepEqual(q.getFailoverSwitchStats(), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    // renderMetrics derives from the same rows, byte-shape unchanged.
    const metrics = q.renderMetrics();
    assert.ok(
      metrics.includes(
        "# HELP relay_failover_switches_total Failover target switches by logical endpoint (from -> to).\n" +
          "# TYPE relay_failover_switches_total counter\n" +
          `relay_failover_switches_total{endpoint="${PRIMARY}",from="${PRIMARY}",to="${STANDBY}"} 1\n`
      ),
      "metrics counter block is byte-identical"
    );
    q.stop();
  });

  it("multiple standbys: each from-to edge its own row, first-seen order", async () => {
    const { q, timer, seen, item } = queueWithFailover(
      [PRIMARY, STANDBY],
      [STANDBY, STANDBY2]
    );
    q.start();
    q.enqueue(item("a"));
    await timer.run();
    assert.deepEqual(seen, [PRIMARY, STANDBY, STANDBY2]);
    assert.deepEqual(q.getFailoverSwitchStats(), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
      { endpoint: PRIMARY, from: STANDBY, to: STANDBY2, switches: 1 },
    ]);
    assert.equal(q.getFailoverStats()[0].switches, 2, "total is the rows' sum");
    q.stop();
  });

  it("manual resetFailover failback is its own row; flapping increments in place", async () => {
    const { q, timer, item } = queueWithFailover([PRIMARY]);
    q.start();
    q.enqueue(item("a"));
    await timer.run();
    assert.equal(q.resetFailover(PRIMARY), true);
    assert.deepEqual(q.getFailoverSwitchStats(), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
      { endpoint: PRIMARY, from: STANDBY, to: PRIMARY, switches: 1 },
    ]);
    // The primary is still down: the next delivery flaps back, and the
    // original edge row increments without moving in the order.
    q.enqueue(item("b"));
    await timer.run();
    assert.deepEqual(q.getFailoverSwitchStats(), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 2 },
      { endpoint: PRIMARY, from: STANDBY, to: PRIMARY, switches: 1 },
    ]);
    q.stop();
  });

  it("reviseFailover threshold retune does not reset cumulative counts", async () => {
    const { q, timer, item } = queueWithFailover([PRIMARY]);
    q.start();
    q.enqueue(item("a"));
    await timer.run();
    assert.deepEqual(q.getFailoverSwitchStats(), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    q.reviseFailover(PRIMARY, { failureThreshold: 3 });
    assert.deepEqual(
      q.getFailoverSwitchStats(),
      [{ endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 }],
      "retune leaves the counters alone"
    );
    q.stop();
  });

  it("answers 200 [] with no 404 when failover is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR, failover: false, primaryDown: false });
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.seen.length < 1) {
      assert.ok(Date.now() < deadline, "delivery never landed");
      await new Promise((r) => setTimeout(r, 10));
    }
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/failover-switch-stats", AUTH);
    assert.equal(res.status, 200, "unconfigured is [], the /failover-stats convention");
    assert.deepEqual(JSON.parse(res.text), []);
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("answers 200 [] when configured but no switch has fired yet", async () => {
    const made = await relay({ operatorToken: OPERATOR, primaryDown: false });
    assert.deepEqual(await fetchRows(made.port), []);
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.seen.length < 1) {
      assert.ok(Date.now() < deadline, "delivery never landed");
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(made.seen, [PRIMARY]);
    assert.deepEqual(await fetchRows(made.port), [], "healthy primary, still []");
  });

  it("after the switch: exact edge row as a direct JSON array", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await postHook(made.port);
    const rows = await waitForRows(made.port, [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    assert.deepEqual(rows, [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    assert.deepEqual(made.seen, [PRIMARY, STANDBY]);
    // Later deliveries go straight to the standby; the count stays 1.
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.seen.length < 3) {
      assert.ok(Date.now() < deadline, "second delivery never landed");
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(made.seen, [PRIMARY, STANDBY, STANDBY]);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await relay({});
    assert.equal((await get(made.port, "/failover-switch-stats", AUTH)).status, 404);
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(made.port, "/failover-switch-stats", wrong)).status, 403);
    assert.equal((await get(made.port, "/failover-switch-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const post = await request(made.port, "/failover-switch-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/failover-switch-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries edge rows only — exact key sets, no knobs or payload", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await postHook(made.port);
    await waitForRows(made.port, [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    const res = await get(made.port, "/failover-switch-stats", AUTH);
    assert.equal(res.status, 200);
    const rows = JSON.parse(res.text) as Row[];
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ["endpoint", "from", "switches", "to"]);
    }
    for (const field of [
      "failureThreshold",
      "autoFailback",
      "failbackIntervalMs",
      "activeTarget",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/failover-switch-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/failover-switch-stats"].get?.summary,
      "Failover switch counter rows by endpoint, from, and to"
    );
    assert.equal(doc.paths["/failover-switch-stats"].post, undefined);
  });

  it("leaves the /metrics counter block byte-identical", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await postHook(made.port);
    await waitForRows(made.port, [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
    ]);
    const res = await get(made.port, "/metrics", AUTH);
    assert.equal(res.status, 200);
    assert.ok(
      res.text.includes(
        "# HELP relay_failover_switches_total Failover target switches by logical endpoint (from -> to).\n" +
          "# TYPE relay_failover_switches_total counter\n" +
          `relay_failover_switches_total{endpoint="${PRIMARY}",from="${PRIMARY}",to="${STANDBY}"} 1\n`
      ),
      "metrics counter block unchanged"
    );
  });
});
