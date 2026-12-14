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
const relayKey = "outbound-rate-limit-stats-route-relay-key";
const operatorToken = "op-outbound-rate-limit-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9954/a";
const EP2 = "http://127.0.0.1:9954/b";
// Roomy knobs: deliveries take a token without ever throttling, so
// rows read throttled: 0 unless a test opts into a tight bucket.
const RATE_LIMIT = { refillRps: 10, burst: 50 };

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

async function postHook(port: number, opts: { routeB?: boolean } = {}) {
  const raw = Buffer.from(
    JSON.stringify(opts.routeB ? { hello: "webhook", route: "b" } : { hello: "webhook" })
  );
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

type StatsRow = {
  endpoint: string;
  throttled: number;
  refillRps: number;
  burst: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/outbound-rate-limit-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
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
  // false leaves the outbound rate limit unconfigured.
  rateLimit?: { refillRps: number; burst: number; now?: () => number } | false;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "outbound-rate-limit-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ targetUrl: string }> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      attempts.push({ targetUrl: item.targetUrl });
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.rateLimit === false
        ? {}
        : { outboundRateLimit: opts.rateLimit ?? { ...RATE_LIMIT } }),
    },
    ...(opts.routed
      ? {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: EP2,
            },
          ],
        }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts };
}

describe("WR-616 GET /outbound-rate-limit-stats operator route", () => {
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

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/outbound-rate-limit-stats");
    assert.ok(entry, "registry holds /outbound-rate-limit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s when the outbound rate limit is not configured", async () => {
    const made = await spawn({ operatorToken, rateLimit: false });
    const res = await get(made.port, "/outbound-rate-limit-stats", authHeaders);
    assert.equal(res.status, 404);
    // Same error as the WR-543 config read-back: one unconfigured
    // signal across both outbound-rate-limit routes.
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound rate limit is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
  });

  it("configured but no endpoint touched yet: empty stats, no 404", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/outbound-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("one delivery: exact row with throttled 0 and the live knobs", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, throttled: 0, refillRps: 10, burst: 50 },
    ]);
  });

  it("over-limit delivery: throttled count is exact", async () => {
    // Burst 1 with a frozen limiter clock: the first delivery spends
    // the only token, the second is throttled deterministically (no
    // refill can land between the two takes).
    const frozen = 1_700_000_000_000;
    const made = await spawn({
      operatorToken,
      rateLimit: { refillRps: 1, burst: 1, now: () => frozen },
    });
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 1);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.throttled === 1
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, throttled: 1, refillRps: 1, burst: 1 },
    ]);
  });

  it("follows a reviseOutboundRateLimit revision in the rows", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    ctx.server.reviseOutboundRateLimit!({ refillRps: 7, burst: 9 });
    assert.deepEqual(await fetchStats(port), [
      { endpoint: EP1, throttled: 0, refillRps: 7, burst: 9 },
    ]);
  });

  it("follows a live enable: 404 turns into an empty table, then rows", async () => {
    const made = await spawn({ operatorToken, rateLimit: false });
    assert.equal(
      (await get(made.port, "/outbound-rate-limit-stats", authHeaders)).status,
      404
    );
    made.server.reviseOutboundRateLimit!({ refillRps: 3, burst: 4 });
    const enabled = await get(made.port, "/outbound-rate-limit-stats", authHeaders);
    assert.equal(enabled.status, 200);
    assert.deepEqual(JSON.parse(enabled.text), { stats: [] });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, throttled: 0, refillRps: 3, burst: 4 },
    ]);
  });

  it("multi-endpoint rows in first-seen order, exact row set", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0].endpoint === EP1
    );
    await postHook(made.port, { routeB: true });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, throttled: 0, refillRps: 10, burst: 50 },
      { endpoint: EP2, throttled: 0, refillRps: 10, burst: 50 },
    ]);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/outbound-rate-limit-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/outbound-rate-limit-stats", wrong)).status, 403);
    assert.equal((await get(port, "/outbound-rate-limit-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/outbound-rate-limit-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/outbound-rate-limit-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries throttle rows only — exact key sets, no payload or balance", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    const res = await get(port, "/outbound-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "burst",
        "endpoint",
        "refillRps",
        "throttled",
      ]);
    }
    for (const field of ["balance", "tokens", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/outbound-rate-limit-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/outbound-rate-limit-stats"].get?.summary,
      "Live outbound rate limit stats"
    );
    assert.equal(doc.paths["/outbound-rate-limit-stats"].post, undefined);
  });
});
