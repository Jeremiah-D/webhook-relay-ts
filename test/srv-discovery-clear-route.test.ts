/**
 * WR-711: operator `POST /srv-discovery/clear` — manually drop every
 * cached SRV record set, the action counterpart of the read-only
 * GET /srv-discovery-stats (WR-678), mirroring POST /dns-cache/clear
 * (WR-704). `SrvDiscovery.clear()` was complete in-process but had
 * no HTTP caller, so after a downstream SRV record change the
 * cached record set kept being selected per attempt until the TTL
 * expired or the relay restarted.
 *
 * Tests:
 * 1. Queue level: clearSrvDiscovery() is undefined when discovery
 *    was never configured.
 * 2. Unconfigured route: 404 exact phrase, no audit.
 * 3. Delivery caches one record set; clear answers clearedHosts
 *    exactly with hosts 0, stats hosts drop to 0 while
 *    lookups/cacheHits/resolverCalls are retained, one
 *    `srv_discovery_cleared` audit with the count and keyId.
 * 4. After the clear the next delivery re-resolves and the new
 *    record set takes effect (stub answer flipped to a second
 *    stub; before the clear the flipped answer is not used).
 * 5. Empty-cache clear: 200 { clearedHosts: 0, hosts: 0 }, audited.
 * 6. Repeat clear: the second clear is zero; both clears audited.
 * 7. The response carries counts only — no SRV name, no relay key.
 * 8. Read-only key: 403, cache untouched, no audit.
 * 9. No operator credential 404 (fail closed); bad bearer and
 *    missing header 403; non-POST 405.
 * 10. OpenAPI registration: POST-only, admin scope, 247 paths.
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
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed
// key below — never as a plain literal. The bearer header name is
// built the same way.
const relayKey = "srv-discovery-clear-route-relay-key";
const operatorToken = "op-srv-discovery-clear-route-token";
const readerKey = "srv-discovery-clear-reader-key";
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
  const dir = mkdtempSync(join(tmpdir(), "srv-discovery-clear-route-"));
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

function clear(port: number, headers: Record<string, string> = authHeaders) {
  return request(port, "/srv-discovery/clear", "POST", headers);
}

function clearedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "srv_discovery_cleared"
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

describe("WR-711 POST /srv-discovery/clear operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route deliveries (WR-27 env
    // fallback); clear the proxy env for the whole test, the way
    // test/dns-cache-clear-route.test.ts does.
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

  it("queue clearSrvDiscovery is undefined when discovery was never configured", () => {
    const q = new RetryQueue({ jitterMs: 0 });
    assert.equal(q.clearSrvDiscovery(), undefined);
    const configured = new RetryQueue({
      jitterMs: 0,
      srvDiscovery: { resolve: async () => [] },
    });
    assert.deepEqual(configured.clearSrvDiscovery(), { clearedHosts: 0, hosts: 0 });
  });

  it("404s with the exact phrase when SRV discovery is not configured", async () => {
    const plain = await spawnRelay({ operatorToken, srv: false });
    extra.push(plain);
    const res = await clear(plain.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "srv discovery is not configured",
    });
    assert.equal(clearedAudits(plain.audit).length, 0);
  });

  it("clears the cached record set exactly; stats hosts drop to 0 while counters are retained", async () => {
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

    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 1, hosts: 0 });

    // Record set dropped; every counter retained (clear() semantics).
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 0,
      lookups: 2,
      cacheHits: 1,
      resolverCalls: 1,
      resolverFailures: 0,
    });
    const audits = clearedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 1);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("the next delivery after a clear re-resolves and the new record set takes effect", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    // The SRV answer changes downstream (target migration), but the
    // cached record set still wins inside its TTL.
    ctx.answer.port = ctx.newPort;
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx.hitsOld, 2);
    assert.equal(ctx.hitsNew.length, 0);
    assert.deepEqual(ctx.asked, ["_events._tcp.example.com"]);

    assert.equal((await clear(ctx.port)).status, 200);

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

  it("empty-cache clear answers 200 clearedHosts 0 and still audits the trigger", async () => {
    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 0, hosts: 0 });
    const audits = clearedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 0);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("repeat clear: the second clear is zero, both clears audited", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    const first = await clear(ctx.port);
    assert.equal(first.status, 200);
    assert.deepEqual(JSON.parse(first.text), { clearedHosts: 1, hosts: 0 });
    const second = await clear(ctx.port);
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), { clearedHosts: 0, hosts: 0 });
    assert.deepEqual(
      clearedAudits(ctx.audit).map((e) => e.clearedHosts),
      [1, 0]
    );
  });

  it("the response carries counts only — no SRV name or relay key", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx.hitsOld, 1);
    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)), ["clearedHosts", "hosts"]);
    assert.ok(!res.text.includes("example.com"), "no SRV name in response");
    assert.ok(!res.text.includes(relayKey), "no relay signing key in response");
  });

  it("read-only key 403s and leaves the cache untouched", async () => {
    const reader = await spawnRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    extra.push(reader);
    await postHook(reader.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(reader.hitsOld, 1);
    const res = await clear(reader.port, bearer(readerKey));
    assert.equal(res.status, 403);
    assert.equal(clearedAudits(reader.audit).length, 0);
    // The cached record set survives: read scope can still read stats.
    const stats = await request(
      reader.port,
      "/srv-discovery-stats",
      "GET",
      bearer(readerKey)
    );
    assert.equal(stats.status, 200);
    assert.equal((JSON.parse(stats.text) as StatsBody).hosts, 1);
  });

  it("fail-closed without a credential (404); bad/missing bearer 403; non-POST 405", async () => {
    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal((await clear(noToken.port)).status, 404);
    assert.equal(clearedAudits(noToken.audit).length, 0);

    assert.equal(
      (await clear(ctx.port, bearer("wrong" + "-token"))).status,
      403
    );
    assert.equal((await request(ctx.port, "/srv-discovery/clear", "POST")).status, 403);
    assert.equal(clearedAudits(ctx.audit).length, 0);

    const get = await request(ctx.port, "/srv-discovery/clear", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/srv-discovery/clear", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("is registered as a POST-only admin operator route in the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/srv-discovery/clear");
    assert.ok(entry, "registry holds /srv-discovery/clear");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/srv-discovery/clear"]?.post;
    assert.ok(op, "OpenAPI document carries POST /srv-discovery/clear");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/srv-discovery/clear"].get, undefined);
    assert.equal(Object.keys(doc.paths).length, 247);
  });
});
