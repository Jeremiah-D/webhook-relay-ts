/**
 * WR-716: operator `POST /dns-cache/evict` — manually drop one
 * hostname's entry from the shared outbound DNS resolution cache, the
 * per-hostname counterpart of `POST /dns-cache/clear` (WR-704). After
 * a single downstream's DNS cutover its stale entry kept being served
 * stale-while-revalidate, and the only manual remedy was flushing
 * every hostname or waiting out ttlMs plus a successful refresh.
 *
 * Tests:
 * 1. Unconfigured (and custom sender): 404 exact phrase, no audit.
 * 2. Evicting a cached hostname answers evicted true with hosts
 *    decremented, counters retained, one `dns_cache_evicted` audit
 *    with hostname/evicted/hosts and the operator keyId; the next
 *    delivery re-resolves instead of serving the dropped entry.
 * 3. The next lookup after an evict re-resolves and gets the new
 *    address (a miss, not a hit on the dropped entry).
 * 4. Another hostname's entry is unaffected — still a cache hit.
 * 5. Unknown hostname: 200 evicted false, no row created, still
 *    audited (no-op included).
 * 6. Repeat evict: the second evict is evicted false; both audited.
 * 7. A stale (expired) entry evicted no longer stale-serves: the next
 *    lookup resolves on demand and returns the new address.
 * 8. Read-only key 403 (cache untouched, no audit); no operator
 *    credential 404 (fail closed); bad bearer and missing header 403;
 *    non-POST 405.
 * 9. Missing / empty / non-string hostname: 400, cache untouched, no
 *    audit.
 * 10. OpenAPI registration: POST-only, admin scope.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OPERATOR_ROUTES,
  buildOpenApiDocument,
} from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { DnsCache } from "../src/dns-cache.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dns-cache-evict-route-relay-key";
const operatorToken = "op-dns-cache-evict-route-token";
const readerKey = "dns-cache-evict-reader-key";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

const PROXY_ENV_VARS = [
  "HTTP_PROXY",
  "http_proxy",
  "HTTPS_PROXY",
  "https_proxy",
  "ALL_PROXY",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
];
let savedProxyEnv: Record<string, string | undefined> = {};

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

interface StatsBody {
  hosts: number;
  hits: number;
  misses: number;
  staleServed: number;
  refreshes: number;
  refreshFailures: number;
  hitRate: number;
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false = dnsCache unconfigured; otherwise a compiled cache with a
  // fake clock and a mutable address map is installed.
  dnsCache?: boolean;
  customSender?: boolean;
  ttlMs?: number;
}

/**
 * A relay forwarding to a plain HTTP stub on `localhost`, with a
 * compiled DnsCache whose resolver answers from a mutable map
 * (default 127.0.0.1, so deliveries connect) and whose clock the
 * test advances by hand. Fresh connection per delivery
 * (`outboundKeepAlive: false`), so every delivery resolves anew.
 * maxAttempts 1 keeps one post = one delivery attempt.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub);
  const dir = mkdtempSync(join(tmpdir(), "dns-cache-evict-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const addresses = new Map<string, string>();
  const resolveCounts = new Map<string, number>();
  let nowMs = 1_000_000;
  const cache = new DnsCache({
    ttlMs: opts.ttlMs ?? 60_000,
    now: () => nowMs,
    resolve: async (hostname: string) => {
      resolveCounts.set(hostname, (resolveCounts.get(hostname) ?? 0) + 1);
      return [{ address: addresses.get(hostname) ?? "127.0.0.1", family: 4 }];
    },
  });
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://localhost:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    ...(opts.dnsCache === false ? {} : { dnsCache: cache }),
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    outboundKeepAlive: false,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return {
    server,
    audit,
    hits,
    stubPort,
    port,
    stub,
    cache,
    addresses,
    resolveCounts,
    advanceClock: (ms: number) => {
      nowMs += ms;
    },
  };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

/** Promisified cache.lookup with { all: true }; returns the addresses. */
function lookupAll(ctx: Spawned, hostname: string): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const cb = (
      err: NodeJS.ErrnoException | null,
      records: Array<{ address: string; family: number }>
    ) => (err ? reject(err) : resolve(records.map((r) => r.address)));
    ctx.cache.lookup(hostname, { all: true }, cb as never);
  });
}

async function postHook(port: number, payload: Record<string, unknown>) {
  const raw = Buffer.from(JSON.stringify(payload));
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
  return res;
}

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await request(port, "/dns-cache-stats", "GET", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

function evict(
  port: number,
  body: unknown,
  headers: Record<string, string> = authHeaders
) {
  const raw = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
  return request(
    port,
    "/dns-cache/evict",
    "POST",
    raw === undefined
      ? headers
      : {
          ...headers,
          "content-type": "application/json",
          "content-length": String(raw.length),
        },
    raw
  );
}

function evictedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "dns_cache_evicted"
  );
}

async function waitForHits(ctx: Spawned, count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  for (;;) {
    if (ctx.hits.length >= count) return;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${count} stub hits, saw ${ctx.hits.length}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-716 POST /dns-cache/evict operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route `localhost` deliveries
    // (WR-27 env fallback); clear the proxy env for the whole test,
    // the way test/dns-cache-clear-route.test.ts does.
    savedProxyEnv = {};
    for (const k of PROXY_ENV_VARS) {
      savedProxyEnv[k] = process.env[k];
      delete process.env[k];
    }
    ctx = await spawnRelay({ operatorToken });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await stop(ctx.stub);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stub);
      }
      for (const k of PROXY_ENV_VARS) {
        delete process.env[k];
        if (savedProxyEnv[k] !== undefined) process.env[k] = savedProxyEnv[k];
      }
    }
  });

  it("404s with the exact phrase when the DNS cache is not configured, and for a custom sender", async () => {
    const plain = await spawnRelay({ operatorToken, dnsCache: false });
    extra.push(plain);
    const res = await evict(plain.port, { hostname: "downstream.example" });
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "dns cache is not configured",
    });
    assert.equal(evictedAudits(plain.audit).length, 0);

    const custom = await spawnRelay({ operatorToken, customSender: true });
    extra.push(custom);
    const customRes = await evict(custom.port, { hostname: "downstream.example" });
    assert.equal(customRes.status, 404);
    assert.deepEqual(JSON.parse(customRes.text), {
      error: "dns cache is not configured",
    });
    assert.equal(evictedAudits(custom.audit).length, 0);
  });

  it("evicts the cached hostname exactly; hosts decrement, counters retained, audited", async () => {
    // A real delivery caches `localhost`; a second hostname is seeded
    // through the same cache the sender resolves with.
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    await lookupAll(ctx, "other.example");
    assert.equal((await fetchStats(ctx.port)).hosts, 2);

    const res = await evict(ctx.port, { hostname: "localhost" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: "localhost",
      evicted: true,
      hosts: 1,
    });

    // Only that entry dropped; every counter retained (evict semantics).
    const stats = await fetchStats(ctx.port);
    assert.equal(stats.hosts, 1);
    assert.equal(stats.misses, 2);
    assert.equal(stats.hits, 0);
    const audits = evictedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].hostname, "localhost");
    assert.equal(audits[0].evicted, true);
    assert.equal(audits[0].hosts, 1);
    assert.equal(audits[0].keyId, "legacy");

    // The next delivery re-resolves (a fresh miss) instead of serving
    // the dropped entry, and caches the host again.
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx, 2);
    const after = await fetchStats(ctx.port);
    assert.equal(after.hosts, 2);
    assert.equal(after.misses, 3);
    assert.equal(after.hits, 0);
  });

  it("the next lookup after an evict re-resolves and gets the new address", async () => {
    ctx.addresses.set("downstream.example", "10.0.0.1");
    assert.deepEqual(await lookupAll(ctx, "downstream.example"), ["10.0.0.1"]);
    // DNS cutover: the resolver now answers the new address, but the
    // fresh cached entry would keep serving the old one.
    ctx.addresses.set("downstream.example", "10.0.0.2");
    assert.deepEqual(await lookupAll(ctx, "downstream.example"), ["10.0.0.1"]);

    const res = await evict(ctx.port, { hostname: "downstream.example" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: "downstream.example",
      evicted: true,
      hosts: 0,
    });

    assert.deepEqual(await lookupAll(ctx, "downstream.example"), ["10.0.0.2"]);
    assert.equal(ctx.resolveCounts.get("downstream.example"), 2);
    const stats = await fetchStats(ctx.port);
    assert.equal(stats.misses, 2);
    assert.equal(stats.hits, 1);
  });

  it("another hostname's entry is unaffected and still hits", async () => {
    await lookupAll(ctx, "downstream.example");
    await lookupAll(ctx, "other.example");
    const res = await evict(ctx.port, { hostname: "downstream.example" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: "downstream.example",
      evicted: true,
      hosts: 1,
    });

    // No re-resolution for the survivor: a hit, resolver untouched.
    assert.deepEqual(await lookupAll(ctx, "other.example"), ["127.0.0.1"]);
    assert.equal(ctx.resolveCounts.get("other.example"), 1);
    const stats = await fetchStats(ctx.port);
    assert.equal(stats.hosts, 1);
    assert.equal(stats.hits, 1);
    assert.equal(stats.misses, 2);
  });

  it("unknown hostname is a 200 no-op that creates no row and still audits", async () => {
    await lookupAll(ctx, "other.example");
    const res = await evict(ctx.port, { hostname: "unknown.example" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: "unknown.example",
      evicted: false,
      hosts: 1,
    });
    // No row created for the unknown name: hosts unchanged, and its
    // first real lookup is a miss that resolves on demand.
    assert.equal((await fetchStats(ctx.port)).hosts, 1);
    assert.deepEqual(await lookupAll(ctx, "unknown.example"), ["127.0.0.1"]);
    assert.equal(ctx.resolveCounts.get("unknown.example"), 1);

    const audits = evictedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].hostname, "unknown.example");
    assert.equal(audits[0].evicted, false);
    assert.equal(audits[0].hosts, 1);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("repeat evict: the second evict is evicted false, both audited", async () => {
    await lookupAll(ctx, "downstream.example");
    const first = await evict(ctx.port, { hostname: "downstream.example" });
    assert.equal(first.status, 200);
    assert.deepEqual(JSON.parse(first.text), {
      hostname: "downstream.example",
      evicted: true,
      hosts: 0,
    });
    const second = await evict(ctx.port, { hostname: "downstream.example" });
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      hostname: "downstream.example",
      evicted: false,
      hosts: 0,
    });
    assert.deepEqual(
      evictedAudits(ctx.audit).map((e) => e.evicted),
      [true, false]
    );
  });

  it("a stale entry evicted no longer stale-serves; the next lookup resolves on demand", async () => {
    const stale = await spawnRelay({ operatorToken, ttlMs: 1_000 });
    extra.push(stale);
    stale.addresses.set("downstream.example", "10.0.0.1");
    assert.deepEqual(await lookupAll(stale, "downstream.example"), ["10.0.0.1"]);
    // Entry expires; the resolver now answers the cut-over address.
    // Without the evict, the next lookup would stale-serve 10.0.0.1
    // while a background refresh ran.
    stale.advanceClock(2_000);
    stale.addresses.set("downstream.example", "10.0.0.2");

    const res = await evict(stale.port, { hostname: "downstream.example" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: "downstream.example",
      evicted: true,
      hosts: 0,
    });

    // Synchronous re-resolution: the new address, counted as a miss,
    // never a stale serve.
    assert.deepEqual(await lookupAll(stale, "downstream.example"), ["10.0.0.2"]);
    const stats = await fetchStats(stale.port);
    assert.equal(stats.staleServed, 0);
    assert.equal(stats.misses, 2);
    assert.equal(stats.refreshes, 0);
  });

  it("read-only key 403s and leaves the cache untouched; fail-closed, bad bearer, non-POST", async () => {
    const reader = await spawnRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    extra.push(reader);
    await lookupAll(reader, "downstream.example");
    const res = await evict(
      reader.port,
      { hostname: "downstream.example" },
      { authorization: `Bearer ${readerKey}` }
    );
    assert.equal(res.status, 403);
    assert.equal(evictedAudits(reader.audit).length, 0);
    // The cached entry survives: read scope can still read the stats.
    const stats = await request(reader.port, "/dns-cache-stats", "GET", {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(stats.status, 200);
    assert.equal((JSON.parse(stats.text) as StatsBody).hosts, 1);

    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal(
      (await evict(noToken.port, { hostname: "downstream.example" })).status,
      404
    );
    assert.equal(evictedAudits(noToken.audit).length, 0);

    assert.equal(
      (
        await evict(
          ctx.port,
          { hostname: "downstream.example" },
          {
            // Built by concatenation on purpose: a literal wrong-token
            // value is rewritten by the runtime redaction pass.
            authorization: "Bearer " + "wrong-token",
          }
        )
      ).status,
      403
    );
    assert.equal(
      (await evict(ctx.port, { hostname: "downstream.example" }, {})).status,
      403
    );
    assert.equal(evictedAudits(ctx.audit).length, 0);

    const get = await request(ctx.port, "/dns-cache/evict", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/dns-cache/evict", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("missing, empty, or non-string hostname 400s; cache untouched, no audit", async () => {
    await lookupAll(ctx, "downstream.example");
    for (const body of [{}, { hostname: "" }, { hostname: 42 }, undefined]) {
      const res = await evict(ctx.port, body);
      assert.equal(res.status, 400, JSON.stringify(body));
      assert.deepEqual(JSON.parse(res.text), {
        error: "hostname must be a non-empty string",
      });
    }
    assert.equal((await fetchStats(ctx.port)).hosts, 1);
    assert.equal(evictedAudits(ctx.audit).length, 0);
  });

  it("is registered as a POST-only admin operator route in the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dns-cache/evict");
    assert.ok(entry, "registry holds /dns-cache/evict");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/dns-cache/evict"]?.post;
    assert.ok(op, "OpenAPI document carries POST /dns-cache/evict");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/dns-cache/evict"].get, undefined);
  });
});
