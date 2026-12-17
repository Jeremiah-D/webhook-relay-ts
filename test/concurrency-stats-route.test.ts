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
import { TENANT_ID_HEADER } from "../src/tenant.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "concurrency-stats-route-relay-key";
const operatorToken = "op-concurrency-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9965/hook";
const EP2 = "http://127.0.0.1:9965/other";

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

async function postHook(
  port: number,
  headers: Record<string, string> = {},
  payload: Record<string, unknown> = {}
) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...headers,
    },
    raw
  );
  assert.equal(res.status, 202);
  return JSON.parse(res.text) as Record<string, unknown>;
}

type ConcurrencyRow = {
  endpoint: string;
  tenant?: string;
  inFlight: number;
  queued: number;
};

async function fetchStats(port: number): Promise<ConcurrencyRow[]> {
  const res = await get(port, "/concurrency-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: ConcurrencyRow[] }).stats;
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
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
  // true blocks every delivery in the sender until released; with a
  // single concurrency slot per endpoint the excess normal deliveries
  // queue behind the slot — the head-of-line backlog under test.
  blocking?: boolean;
}

/**
 * A relay capped at one in-flight delivery per (tenant, endpoint)
 * whose downstream accepts immediately (or blocks until released,
 * when `blocking`), so in-flight/queued counts are deterministic.
 * The urgent clock is frozen so token buckets never refill mid-test.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "concurrency-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const hits: string[] = [];
  const releases: Array<() => void> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      hits.push(item.targetUrl);
      if (opts.blocking) {
        await new Promise<void>((resolve) => releases.push(resolve));
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
      maxConcurrentPerEndpoint: 1,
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
  return {
    server,
    audit,
    hits,
    releaseAll: () => {
      for (const r of releases.splice(0)) r();
    },
  };
}

describe("WR-630 GET /concurrency-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.releaseAll();
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        made.releaseAll();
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/concurrency-stats");
    assert.ok(entry, "registry holds /concurrency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("idle relay: { stats: [] }, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("blocking downstream at cap 1 pins inFlight and queued exactly", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.inFlight === 1 && s[0]!.queued === 2
    );
    assert.deepEqual(stats, [{ endpoint: EP1, inFlight: 1, queued: 2 }]);
    assert.equal(made.hits.length, 1, "only the slot holder dispatched");
  });

  it("after release drains, the row disappears", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.queued === 1
    );
    for (let round = 0; round < 50 && made.hits.length < 2; round++) {
      made.releaseAll();
      await new Promise((r) => setTimeout(r, 10));
    }
    made.releaseAll();
    assert.equal(made.hits.length, 2);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 0
    );
    assert.deepEqual(stats, []);
  });

  it("tenant row carries tenant, default row omits it, no cross-talk", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port, { [TENANT_ID_HEADER]: "acme" });
    await postHook(made.port, { [TENANT_ID_HEADER]: "acme" });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2
    );
    const tenantRow = stats.find((r) => r.tenant === "acme");
    const defaultRow = stats.find((r) => r.tenant === undefined);
    assert.deepEqual(tenantRow, {
      endpoint: EP1,
      inFlight: 1,
      queued: 1,
      tenant: "acme",
    });
    assert.deepEqual(defaultRow, { endpoint: EP1, inFlight: 1, queued: 0 });
    assert.ok(
      !Object.prototype.hasOwnProperty.call(defaultRow, "tenant"),
      "default row omits the tenant key entirely"
    );
  });

  it("multiple endpoints produce the exact row set", async () => {
    const made = await spawn({ operatorToken, blocking: true, routed: true });
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port, {}, { route: "b" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2
    );
    const byEndpoint = new Map(stats.map((r) => [r.endpoint, r]));
    assert.deepEqual(byEndpoint.get(EP1), {
      endpoint: EP1,
      inFlight: 1,
      queued: 1,
    });
    assert.deepEqual(byEndpoint.get(EP2), {
      endpoint: EP2,
      inFlight: 1,
      queued: 0,
    });
  });

  it("urgent bypass produces no queued row entry", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.inFlight === 1
    );
    await postHook(made.port, { "x-priority": "urgent" });
    await waitFor(
      () => made.hits.length,
      (n) => n === 2
    );
    assert.deepEqual(await fetchStats(made.port), [
      { endpoint: EP1, inFlight: 1, queued: 0 },
    ]);
  });

  it("reviseEndpointConcurrency raising the cap drains the queue", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.queued === 2
    );
    made.server.reviseEndpointConcurrency(EP1, 3);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.queued === 0 && s[0]!.inFlight === 3
    );
    assert.deepEqual(stats, [{ endpoint: EP1, inFlight: 3, queued: 0 }]);
    assert.equal(made.hits.length, 3);
  });

  it("query parameters do not filter the table", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    const res = await get(
      made.port,
      `/concurrency-stats?endpoint=${encodeURIComponent(EP2)}&tenant=acme`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [{ endpoint: EP1, inFlight: 1, queued: 0 }],
    });
  });

  it("carries counters only — exact key set, no payload leakage", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port, {}, { marker: "concurrency-stats-marker" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.inFlight === 1
    );
    const res = await get(made.port, "/concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.equal(body.stats.length, 1);
    assert.deepEqual(Object.keys(body.stats[0]!).sort(), [
      "endpoint",
      "inFlight",
      "queued",
    ]);
    assert.ok(!res.text.includes("concurrency-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
    assert.ok(!res.text.includes("configuredLimit"), "no limit fields");
    assert.ok(!res.text.includes("effectiveLimit"), "no limit fields");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/concurrency-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/concurrency-stats", wrong)).status, 403);
    assert.equal((await get(port, "/concurrency-stats")).status, 403);
    const post = await request(port, "/concurrency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/concurrency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/concurrency-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/concurrency-stats"].get?.summary,
      "Live concurrency stats"
    );
    assert.equal(doc.paths["/concurrency-stats"].post, undefined);
  });
});
