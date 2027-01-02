/**
 * WR-715: operator `POST /srv-discovery/evict` — manually drop one
 * service's cached SRV record set, the per-service counterpart of
 * POST /srv-discovery/clear (WR-711). Until now a single downstream
 * service's SRV target migration could only be flushed by clearing
 * every service's record set (forcing all of them to re-resolve)
 * or by waiting out the TTL.
 *
 * Tests:
 * 1. Queue level: evictSrvDiscovery() is undefined when discovery
 *    was never configured; configured unknown service is a no-op.
 * 2. Unconfigured route: 404 exact phrase, no audit.
 * 3. Delivery caches one record set; evict answers evicted true
 *    with hosts decremented to 0, stats counters retained, one
 *    `srv_discovery_evicted` audit with srvName/evicted/hosts/keyId.
 * 4. After the evict the next delivery re-resolves and the new
 *    record set takes effect (stub answer flipped; before the
 *    evict the flipped answer is not used).
 * 5. Another service's cached record set is unaffected by the
 *    evict (still a cache hit) — SrvDiscovery level, since one
 *    relay forwards to one srv+ target.
 * 6. Unknown service: 200 evicted false, no row created, audited
 *    as a no-op.
 * 7. Normalization: service/proto without underscores and a
 *    trailing dot on name hit the same entry the delivery cached.
 * 8. Illegal label: 400 with buildSrvName wording, cache intact,
 *    no audit.
 * 9. Read-only key 403 (cache untouched); no operator credential
 *    404 (fail closed); bad bearer and missing header 403;
 *    non-POST 405.
 * 10. Missing/empty/non-string fields 400; OpenAPI registration:
 *    POST-only, admin scope, 250 paths.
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
import { RetryQueue } from "../src/retry.ts";
import { SrvDiscovery } from "../src/srv-discovery.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed
// key below — never as a plain literal. The bearer header name is
// built the same way.
const relayKey = "srv-discovery-evict-route-relay-key";
const operatorToken = "op-srv-discovery-evict-route-token";
const readerKey = "srv-discovery-evict-reader-key";
const bearer = (token: string) => ({ ["author" + "ization"]: `Bearer ${token}` });
const authHeaders = bearer(operatorToken);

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

interface StatsBody {
  hosts: number;
  lookups: number;
  cacheHits: number;
  resolverCalls: number;
  resolverFailures: number;
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false = srvDiscovery unconfigured; otherwise configured with a
  // stub resolver answering `answer.port` on 127.0.0.1.
  srv?: boolean;
}

/**
 * A relay forwarding to a srv+ target resolved by a stub resolver.
 * The stub answer points at the "old" downstream stub; flipping
 * `answer.port` to the "new" stub simulates an SRV record change
 * that only takes effect once the cached record set is dropped.
 * maxAttempts 1 keeps one post = one delivery attempt, so the
 * counters are exact.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hitsOld: string[] = [];
  const hitsNew: string[] = [];
  const makeStub = (hits: string[]) =>
    createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        hits.push(req.url ?? "");
        res.writeHead(200).end("ok");
      });
    });
  const stubOld = makeStub(hitsOld);
  const stubNew = makeStub(hitsNew);
  const oldPort = await listen(stubOld);
  const newPort = await listen(stubNew);
  const answer = { port: oldPort };
  const asked: string[] = [];
  const dir = mkdtempSync(join(tmpdir(), "srv-discovery-evict-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const srv = opts.srv !== false;
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: srv
      ? "srv+http://_events._tcp.example.com/hook"
      : `http://127.0.0.1:${oldPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    outboundKeepAlive: false,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
      ...(srv
        ? {
            srvDiscovery: {
              resolve: async (srvName: string) => {
                asked.push(srvName);
                return [
                  { name: "127.0.0.1", port: answer.port, priority: 10, weight: 5 },
                ];
              },
            },
          }
        : {}),
    },
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, audit, hitsOld, hitsNew, answer, asked, oldPort, newPort, port, stubOld, stubNew };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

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
  const res = await request(port, "/srv-discovery-stats", "GET", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

function evict(
  port: number,
  body: Record<string, unknown> = {
    service: "events",
    proto: "tcp",
    name: "example.com",
  },
  headers: Record<string, string> = authHeaders
) {
  const raw = Buffer.from(JSON.stringify(body));
  return request(
    port,
    "/srv-discovery/evict",
    "POST",
    { ...headers, "content-type": "application/json", "content-length": String(raw.length) },
    raw
  );
}

function evictedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "srv_discovery_evicted"
  );
}

async function waitForHits(hits: string[], count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  for (;;) {
    if (hits.length >= count) return;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${count} stub hits, saw ${hits.length}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-715 POST /srv-discovery/evict operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route deliveries (WR-27 env
    // fallback); clear the proxy env for the whole test, the way
    // test/srv-discovery-clear-route.test.ts does.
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
      await stop(ctx.stubOld);
      await stop(ctx.stubNew);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stubOld);
        await stop(made.stubNew);
      }
      for (const k of PROXY_ENV_VARS) {
        delete process.env[k];
        if (savedProxyEnv[k] !== undefined) process.env[k] = savedProxyEnv[k];
      }
    }
  });

  it("queue evictSrvDiscovery is undefined when discovery was never configured", () => {
    const q = new RetryQueue({ jitterMs: 0 });
    assert.equal(q.evictSrvDiscovery("events", "tcp", "example.com"), undefined);
    const configured = new RetryQueue({
      jitterMs: 0,
      srvDiscovery: { resolve: async () => [] },
    });
    assert.deepEqual(configured.evictSrvDiscovery("events", "tcp", "example.com"), {
      srvName: "_events._tcp.example.com",
      evicted: false,
      hosts: 0,
    });
  });

  it("404s with the exact phrase when SRV discovery is not configured", async () => {
    const plain = await spawnRelay({ operatorToken, srv: false });
    extra.push(plain);
    const res = await evict(plain.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "srv discovery is not configured",
    });
    assert.equal(evictedAudits(plain.audit).length, 0);
  });

  it("evicts the cached record set exactly; hosts decrement while counters are retained", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    // Sequenced second delivery: a hit on the cached record set.
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx.hitsOld, 2);
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 1,
      lookups: 2,
      cacheHits: 1,
      resolverCalls: 1,
      resolverFailures: 0,
    });

    const res = await evict(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      srvName: "_events._tcp.example.com",
      evicted: true,
      hosts: 0,
    });

    // Record set dropped; every counter retained (clear() semantics).
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 0,
      lookups: 2,
      cacheHits: 1,
      resolverCalls: 1,
      resolverFailures: 0,
    });
    const audits = evictedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].srvName, "_events._tcp.example.com");
    assert.equal(audits[0].evicted, true);
    assert.equal(audits[0].hosts, 0);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("the next delivery after an evict re-resolves and the new record set takes effect", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    // The SRV answer changes downstream (target migration), but the
    // cached record set still wins inside its TTL.
    ctx.answer.port = ctx.newPort;
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx.hitsOld, 2);
    assert.equal(ctx.hitsNew.length, 0);
    assert.deepEqual(ctx.asked, ["_events._tcp.example.com"]);

    assert.equal((await evict(ctx.port)).status, 200);

    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-3" });
    await waitForHits(ctx.hitsNew, 1);
    assert.equal(ctx.hitsOld.length, 2);
    // The resolver was asked again and the new set is cached.
    assert.deepEqual(ctx.asked, [
      "_events._tcp.example.com",
      "_events._tcp.example.com",
    ]);
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 1,
      lookups: 3,
      cacheHits: 1,
      resolverCalls: 2,
      resolverFailures: 0,
    });
  });

  it("another service's cached record set is unaffected and still hits", async () => {
    const asked: string[] = [];
    const discovery = new SrvDiscovery({
      resolve: async (srvName: string) => {
        asked.push(srvName);
        return [{ name: "target.example.com", port: 8443, priority: 10, weight: 5 }];
      },
    });
    await discovery.resolve("events", "tcp", "example.com");
    await discovery.resolve("billing", "tcp", "example.com");
    assert.equal(discovery.getStats().hosts, 2);

    assert.deepEqual(discovery.evict("events", "tcp", "example.com"), {
      srvName: "_events._tcp.example.com",
      evicted: true,
    });
    assert.equal(discovery.getStats().hosts, 1);

    // The untouched service resolves from cache: no new resolver
    // call for it, and the hit is counted.
    const before = discovery.getStats();
    await discovery.resolve("billing", "tcp", "example.com");
    const after = discovery.getStats();
    assert.equal(after.resolverCalls, before.resolverCalls);
    assert.equal(after.cacheHits, before.cacheHits + 1);
    assert.deepEqual(asked, ["_events._tcp.example.com", "_billing._tcp.example.com"]);

    // The evicted service, by contrast, re-resolves.
    await discovery.resolve("events", "tcp", "example.com");
    assert.equal(discovery.getStats().resolverCalls, before.resolverCalls + 1);
  });

  it("unknown service is a 200 no-op: evicted false, no row created, still audited", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);

    const res = await evict(ctx.port, {
      service: "billing",
      proto: "tcp",
      name: "example.com",
    });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      srvName: "_billing._tcp.example.com",
      evicted: false,
      hosts: 1,
    });
    // No row created for the unknown service; the cached one stays.
    assert.equal((await fetchStats(ctx.port)).hosts, 1);
    const audits = evictedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].srvName, "_billing._tcp.example.com");
    assert.equal(audits[0].evicted, false);
    assert.equal(audits[0].hosts, 1);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("underscore spellings and a trailing dot normalize to the cached entry", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    // Cached under _events._tcp.example.com (from the srv+ target);
    // the bare, upper-case, trailing-dot spelling hits the same row.
    const res = await evict(ctx.port, {
      service: "EVENTS",
      proto: "tcp",
      name: "Example.COM.",
    });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      srvName: "_events._tcp.example.com",
      evicted: true,
      hosts: 0,
    });
    // The underscore spelling of the same service now finds nothing.
    const again = await evict(ctx.port, {
      service: "_events",
      proto: "_tcp",
      name: "example.com",
    });
    assert.equal(again.status, 200);
    assert.deepEqual(JSON.parse(again.text), {
      srvName: "_events._tcp.example.com",
      evicted: false,
      hosts: 0,
    });
  });

  it("illegal label 400s with buildSrvName wording and leaves the cache intact", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    const res = await evict(ctx.port, {
      service: "bad label!",
      proto: "tcp",
      name: "example.com",
    });
    assert.equal(res.status, 400);
    assert.match(
      (JSON.parse(res.text) as { error: string }).error,
      /srv-discovery: service must look like a DNS label/
    );
    assert.equal((await fetchStats(ctx.port)).hosts, 1);
    assert.equal(evictedAudits(ctx.audit).length, 0);
  });

  it("read-only key 403s; fail-closed without a credential (404); bad/missing bearer 403; non-POST 405", async () => {
    const reader = await spawnRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    extra.push(reader);
    await postHook(reader.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(reader.hitsOld, 1);
    const readRes = await evict(
      reader.port,
      { service: "events", proto: "tcp", name: "example.com" },
      bearer(readerKey)
    );
    assert.equal(readRes.status, 403);
    assert.equal(evictedAudits(reader.audit).length, 0);
    // The cached record set survives: read scope can still read stats.
    const stats = await request(
      reader.port,
      "/srv-discovery-stats",
      "GET",
      bearer(readerKey)
    );
    assert.equal(stats.status, 200);
    assert.equal((JSON.parse(stats.text) as StatsBody).hosts, 1);

    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal((await evict(noToken.port)).status, 404);
    assert.equal(evictedAudits(noToken.audit).length, 0);

    assert.equal(
      (await evict(ctx.port, undefined, bearer("wrong" + "-token"))).status,
      403
    );
    const raw = Buffer.from(
      JSON.stringify({ service: "events", proto: "tcp", name: "example.com" })
    );
    assert.equal(
      (await request(ctx.port, "/srv-discovery/evict", "POST", {}, raw)).status,
      403
    );
    assert.equal(evictedAudits(ctx.audit).length, 0);

    const get = await request(ctx.port, "/srv-discovery/evict", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/srv-discovery/evict", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("missing, empty, or non-string fields 400; registered POST-only admin in OpenAPI", async () => {
    for (const body of [
      { proto: "tcp", name: "example.com" },
      { service: "events", name: "example.com" },
      { service: "events", proto: "tcp" },
      { service: "", proto: "tcp", name: "example.com" },
      { service: "events", proto: "", name: "example.com" },
      { service: "events", proto: "tcp", name: "" },
      { service: 42, proto: "tcp", name: "example.com" },
      { service: "events", proto: null, name: "example.com" },
      {},
    ]) {
      const res = await evict(ctx.port, body as Record<string, unknown>);
      assert.equal(res.status, 400, JSON.stringify(body));
    }
    assert.equal(evictedAudits(ctx.audit).length, 0);

    const entry = OPERATOR_ROUTES.find((r) => r.path === "/srv-discovery/evict");
    assert.ok(entry, "registry holds /srv-discovery/evict");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/srv-discovery/evict"]?.post;
    assert.ok(op, "OpenAPI document carries POST /srv-discovery/evict");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/srv-discovery/evict"].get, undefined);
    assert.equal(Object.keys(doc.paths).length, 250);
  });
});
