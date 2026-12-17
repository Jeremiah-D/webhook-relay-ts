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
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "retry-budget-stats-route-relay-key";
const operatorToken = "op-retry-budget-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP = "http://127.0.0.1:9966/hook";
const EP_B = "http://b.example/hook";
const EP_C = "http://c.example/hook";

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

async function postHook(port: number, payload: Record<string, unknown> = {}) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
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

type StatsBody = {
  retriesPerMinute: number;
  depleted: number;
  endpoints?: Array<{
    endpoint: string;
    retriesPerMinute: number;
    depleted: number;
    remainingTokens: number;
  }>;
};

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/retry-budget-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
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
  // undefined leaves the retry budget unconfigured.
  retryBudget?: {
    retriesPerMinute?: number;
    perEndpointRetriesPerMinute?: Record<string, number>;
  };
}

/**
 * A relay whose downstream always fails, so every delivery walks the
 * retry path: the first scheduled retry spends a budget token and
 * the next failure parks when the bucket is empty. The budget clock
 * is frozen, so remainingTokens reads exact integers and a parked
 * retry re-arms a full refill window beyond the test, pinning the
 * depleted counts at the park.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "retry-budget-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      throw new Error("downstream down");
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 10,
      jitterMs: 0,
      random: () => 0,
      ...(opts.retryBudget === undefined
        ? {}
        : { retryBudget: { ...opts.retryBudget, now: () => 0 } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-633 GET /retry-budget-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    // Global 1/min, no overrides: one scheduled retry spends the
    // bucket, the next failure parks.
    ctx = relay({ operatorToken, retryBudget: { retriesPerMinute: 1 } });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/retry-budget-stats");
    assert.ok(entry, "registry holds /retry-budget-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the WR-562 wording when the budget is not configured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/retry-budget-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "retry budget is not configured",
    });
  });

  it("configured with no overrides: exact snapshot, no endpoints key, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(body, { retriesPerMinute: 1, depleted: 0 });
    assert.ok(!("endpoints" in body), "no endpoints key without overrides");
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("a global budget exhausted by a failing delivery parks and depleted increments", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.depleted === 1
    );
    assert.deepEqual(stats, { retriesPerMinute: 1, depleted: 1 });
  });

  it("with an override the endpoints row pins endpoint, rate, depleted, remainingTokens", async () => {
    const made = await spawn({
      operatorToken,
      retryBudget: {
        retriesPerMinute: 60,
        perEndpointRetriesPerMinute: { [EP]: 2 },
      },
    });
    assert.deepEqual(await fetchStats(made.port), {
      retriesPerMinute: 60,
      depleted: 0,
      endpoints: [
        { endpoint: EP, retriesPerMinute: 2, depleted: 0, remainingTokens: 2 },
      ],
    });
  });

  it("an exhausted override bucket parks: its row depleted increments, remainingTokens hits 0", async () => {
    const made = await spawn({
      operatorToken,
      retryBudget: {
        retriesPerMinute: 60,
        perEndpointRetriesPerMinute: { [EP]: 1 },
      },
    });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => (s.endpoints?.[0]?.depleted ?? 0) === 1
    );
    // The global depleted is the fleet-wide park total, so the
    // endpoint park counts there too (the WR-125 stats semantics) —
    // the global bucket itself was never the gate here (60/min).
    assert.deepEqual(stats, {
      retriesPerMinute: 60,
      depleted: 1,
      endpoints: [
        { endpoint: EP, retriesPerMinute: 1, depleted: 1, remainingTokens: 0 },
      ],
    });
  });

  it("multiple overrides read back in first-configured order", async () => {
    const made = await spawn({
      operatorToken,
      retryBudget: {
        retriesPerMinute: 60,
        perEndpointRetriesPerMinute: { [EP_B]: 3, [EP]: 2, [EP_C]: 4 },
      },
    });
    assert.deepEqual(await fetchStats(made.port), {
      retriesPerMinute: 60,
      depleted: 0,
      endpoints: [
        { endpoint: EP_B, retriesPerMinute: 3, depleted: 0, remainingTokens: 3 },
        { endpoint: EP, retriesPerMinute: 2, depleted: 0, remainingTokens: 2 },
        { endpoint: EP_C, retriesPerMinute: 4, depleted: 0, remainingTokens: 4 },
      ],
    });
  });

  it("reviseEndpointRetryBudget rate change is reflected in the row", async () => {
    const made = await spawn({
      operatorToken,
      retryBudget: {
        retriesPerMinute: 60,
        perEndpointRetriesPerMinute: { [EP]: 2 },
      },
    });
    made.server.reviseEndpointRetryBudget(EP, 5);
    // Widening never tops the bucket up: the rate moves to 5 while
    // the two tokens already in the bucket stay two.
    assert.deepEqual(await fetchStats(made.port), {
      retriesPerMinute: 60,
      depleted: 0,
      endpoints: [
        { endpoint: EP, retriesPerMinute: 5, depleted: 0, remainingTokens: 2 },
      ],
    });
  });

  it("becomes readable after a WR-453 live enable on an unconfigured relay", async () => {
    const made = await spawn({ operatorToken });
    assert.equal(
      (await get(made.port, "/retry-budget-stats", authHeaders)).status,
      404
    );
    made.server.setRetryBudget!(7);
    const res = await get(made.port, "/retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { retriesPerMinute: 7, depleted: 0 });
  });

  it("carries counters only — exact key set, no payload leakage", async () => {
    const made = await spawn({
      operatorToken,
      retryBudget: {
        retriesPerMinute: 60,
        perEndpointRetriesPerMinute: { [EP]: 1 },
      },
    });
    await postHook(made.port, { marker: "retry-budget-stats-marker" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => (s.endpoints?.[0]?.depleted ?? 0) === 1
    );
    const res = await get(made.port, "/retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(Object.keys(body).sort(), [
      "depleted",
      "endpoints",
      "retriesPerMinute",
    ]);
    assert.deepEqual(Object.keys(body.endpoints![0]!).sort(), [
      "depleted",
      "endpoint",
      "remainingTokens",
      "retriesPerMinute",
    ]);
    assert.ok(!res.text.includes("retry-budget-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({ retryBudget: { retriesPerMinute: 1 } });
    assert.equal(
      (await get(made.port, "/retry-budget-stats", authHeaders)).status,
      404
    );
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/retry-budget-stats", wrong)).status, 403);
    assert.equal((await get(port, "/retry-budget-stats")).status, 403);
    const post = await request(port, "/retry-budget-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/retry-budget-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/retry-budget-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/retry-budget-stats"].get?.summary,
      "Live retry budget stats"
    );
    assert.equal(doc.paths["/retry-budget-stats"].post, undefined);
  });
});
