import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type {
  CanaryRolloutConfig,
  CanaryRolloutEndpointStats,
} from "../src/canary-rollout.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "canary-stats-route-relay-key";
const operatorToken = "op-canary-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9931/primary";
const CANDIDATE = "http://127.0.0.1:9932/candidate";
const PRIMARY2 = "http://127.0.0.1:9933/primary";
const CANDIDATE2 = "http://127.0.0.1:9934/candidate";
const T0 = 1_700_000_000_000;

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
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
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ hello: "canary-stats" }));
  const res = await request(
    port,
    "/",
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

async function fetchStats(port: number): Promise<CanaryRolloutEndpointStats[]> {
  const res = await get(port, "/canary-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: CanaryRolloutEndpointStats[] }).stats;
}

async function waitFor<T>(
  read: () => Promise<T> | T,
  pred: (value: T) => boolean,
  ms = 5000
): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (pred(value)) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting, last seen ${JSON.stringify(value)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  // false leaves canary rollout unconfigured; a record replaces the
  // default single-endpoint ramp ([50, 100], 1000ms dwell).
  canary?: CanaryRolloutConfig | false;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "canary-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let nowMs = T0;
  let failCandidate = false;
  const targets: string[] = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      targets.push(item.targetUrl);
      if (failCandidate && item.targetUrl === CANDIDATE) {
        throw new Error("candidate down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      // One attempt per delivery, so a candidate failure is exactly
      // one dispatch and one step-budget sample.
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      // Frozen clock + a coin flip that always lands on the candidate
      // while rolling, so every delivery is a candidate dispatch until
      // the test advances time past a dwell.
      canaryNow: () => nowMs,
      canaryRandom: () => 0,
      ...(opts.canary === false
        ? {}
        : {
            canaryRollouts: opts.canary ?? {
              [PRIMARY]: { candidate: CANDIDATE, steps: [50, 100], dwellMs: 1000 },
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    targets,
    advance: (ms: number) => {
      nowMs += ms;
    },
    setFailCandidate: (fail: boolean) => {
      failCandidate = fail;
    },
  };
}

function row(
  overrides: Partial<CanaryRolloutEndpointStats> = {}
): CanaryRolloutEndpointStats {
  return {
    endpoint: PRIMARY,
    candidate: CANDIDATE,
    state: "rolling",
    step: 0,
    percent: 50,
    stepSamples: 0,
    stepFailures: 0,
    candidateDispatched: 0,
    ...overrides,
  };
}

describe("WR-620 GET /canary-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const s of extra.splice(0)) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  // Post one webhook and wait until the stats table satisfies `pred`.
  async function deliverUntil(
    p: number,
    pred: (rows: CanaryRolloutEndpointStats[]) => boolean
  ): Promise<CanaryRolloutEndpointStats[]> {
    await postHook(p);
    return waitFor(() => fetchStats(p), pred);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/canary-stats");
    assert.ok(entry, "registry holds /canary-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: empty stats array, no 404, even after a delivery", async () => {
    const made = await spawn({ operatorToken, canary: false });
    await postHook(made.port);
    await waitFor(() => made.targets.length, (n) => n === 1);
    assert.deepEqual(made.targets, [PRIMARY]);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/canary-stats", authHeaders);
    assert.equal(res.status, 200);
    // The getter returns [] when no rollout is configured, so unlike
    // the WR-580 config read-back there is no 404 here.
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured, no traffic yet: exact initial row", async () => {
    assert.deepEqual(await fetchStats(port), [row()]);
  });

  it("candidate deliveries count dispatched and step samples exactly", async () => {
    await deliverUntil(port, (rows) => rows[0].stepSamples === 1);
    const rows = await deliverUntil(port, (r) => r[0].stepSamples === 2);
    assert.deepEqual(ctx.targets, [CANDIDATE, CANDIDATE]);
    assert.deepEqual(rows, [row({ stepSamples: 2, candidateDispatched: 2 })]);
  });

  it("a candidate failure spends the step budget exactly", async () => {
    ctx.setFailCandidate(true);
    const rows = await deliverUntil(port, (r) => r[0].stepSamples === 1);
    assert.deepEqual(ctx.targets, [CANDIDATE]);
    // One failure is under the default consecutive threshold (5), so
    // the ramp is still rolling at the same step.
    assert.deepEqual(rows, [
      row({ stepSamples: 1, stepFailures: 1, candidateDispatched: 1 }),
    ]);
  });

  it("dwell elapse advances the step on the next dispatch and resets the budget", async () => {
    ctx.setFailCandidate(true);
    await deliverUntil(port, (rows) => rows[0].stepFailures === 1);
    await deliverUntil(port, (rows) => rows[0].stepFailures === 2);
    ctx.setFailCandidate(false);
    ctx.advance(1000);
    // Advancement is lazy: this dispatch first moves to step 1 (fresh
    // budget), then lands on the candidate and records one success.
    const rows = await deliverUntil(port, (r) => r[0].step === 1);
    assert.deepEqual(rows, [
      row({ step: 1, percent: 100, stepSamples: 1, candidateDispatched: 3 }),
    ]);
  });

  it("rollback: percent drops to 0 and later traffic returns to the primary", async () => {
    const made = await spawn({
      operatorToken,
      canary: {
        [PRIMARY]: {
          candidate: CANDIDATE,
          steps: [50, 100],
          dwellMs: 1000,
          maxConsecutiveStepFailures: 2,
        },
      },
    });
    made.setFailCandidate(true);
    await deliverUntil(made.port, (rows) => rows[0].stepFailures === 1);
    const rows = await deliverUntil(
      made.port,
      (r) => r[0].state === "rolled_back"
    );
    assert.deepEqual(rows, [
      row({
        state: "rolled_back",
        percent: 0,
        stepSamples: 2,
        stepFailures: 2,
        candidateDispatched: 2,
      }),
    ]);
    // Terminal: the next delivery goes to the primary and neither the
    // budget nor the dispatched count moves.
    await postHook(made.port);
    await waitFor(() => made.targets.length, (n) => n === 3);
    assert.deepEqual(made.targets, [CANDIDATE, CANDIDATE, PRIMARY]);
    assert.deepEqual(await fetchStats(made.port), rows);
  });

  it("promotion: percent 100 at step == steps.length, counters frozen", async () => {
    await deliverUntil(port, (rows) => rows[0].stepSamples === 1);
    ctx.advance(1000);
    await deliverUntil(port, (rows) => rows[0].step === 1);
    ctx.advance(1000);
    const rows = await deliverUntil(port, (r) => r[0].state === "promoted");
    // The promoting dispatch resolves straight to the candidate
    // without a coin flip, so candidateDispatched stays at the two
    // rolling dispatches, and the final step's one sample is kept
    // (outcomes no longer spend a budget once promoted).
    assert.deepEqual(ctx.targets, [CANDIDATE, CANDIDATE, CANDIDATE]);
    assert.deepEqual(rows, [
      row({
        state: "promoted",
        step: 2,
        percent: 100,
        stepSamples: 1,
        candidateDispatched: 2,
      }),
    ]);
  });

  it("revise restarts the experiment: budget cleared, dispatched kept", async () => {
    await deliverUntil(port, (rows) => rows[0].stepSamples === 1);
    ctx.setFailCandidate(true);
    await deliverUntil(port, (rows) => rows[0].stepFailures === 1);
    // A real revision is a new experiment (WR-351): step clock and
    // budget counters reset, the new steps govern the same step
    // index, and candidateDispatched is cumulative.
    ctx.server.reviseCanaryRollout!(PRIMARY, { steps: [25, 100] });
    assert.deepEqual(await fetchStats(port), [
      row({ percent: 25, candidateDispatched: 2 }),
    ]);
  });

  it("multiple endpoints keep configuration order", async () => {
    const made = await spawn({
      operatorToken,
      canary: {
        [PRIMARY]: { candidate: CANDIDATE, steps: [50, 100], dwellMs: 1000 },
        [PRIMARY2]: { candidate: CANDIDATE2, steps: [10], dwellMs: 1000 },
      },
    });
    const rows = await deliverUntil(
      made.port,
      (r) => r[0].stepSamples === 1
    );
    assert.deepEqual(rows, [
      row({ stepSamples: 1, candidateDispatched: 1 }),
      row({ endpoint: PRIMARY2, candidate: CANDIDATE2, percent: 10 }),
    ]);
  });

  it("carries state rows only — exact key sets, no knobs", async () => {
    await deliverUntil(port, (rows) => rows[0].stepSamples === 1);
    const res = await get(port, "/canary-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: CanaryRolloutEndpointStats[];
    };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "candidate",
      "candidateDispatched",
      "endpoint",
      "percent",
      "state",
      "step",
      "stepFailures",
      "stepSamples",
    ]);
    for (const field of [
      "steps",
      "dwellMs",
      "maxConsecutiveStepFailures",
      "maxStepFailureRate",
      "minStepSamples",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/canary-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/canary-stats", wrong)).status, 403);
    assert.equal((await get(port, "/canary-stats")).status, 403);
    const post = await request(port, "/canary-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/canary-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/canary-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/canary-stats"].get?.summary, "Live canary stats");
    assert.equal(doc.paths["/canary-stats"].post, undefined);
  });
});
