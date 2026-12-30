/**
 * WR-704: operator `POST /dns-cache/clear` — manually drop every entry
 * of the shared outbound DNS resolution cache, the action counterpart
 * of the read-only GET /dns-cache-config (WR-546) and
 * GET /dns-cache-stats (WR-647). `DnsCache.clear()` was complete
 * in-process but had no HTTP caller, so after a downstream DNS
 * cutover the operator could only wait out ttlMs plus a successful
 * refresh, or restart the relay.
 *
 * Tests:
 * 1. Unconfigured (and custom sender): 404 exact phrase, no audit.
 * 2. Delivery caches one host; clear answers clearedHosts exactly,
 *    stats hosts drop to 0 while hits/misses are retained, one
 *    `dns_cache_cleared` audit with the count and operator keyId.
 * 3. After the clear the next delivery re-resolves (a fresh miss, the
 *    host cached again) instead of serving the dropped entry.
 * 4. Zero-entry clear: 200 { clearedHosts: 0 }, still audited.
 * 5. Repeat clear: the second clear is zero; both clears audited.
 * 6. The response carries the count only — no hostname, no resolved
 *    address, no relay signing key.
 * 7. Read-only key: 403, cache untouched, no audit.
 * 8. No operator credential 404 (fail closed); bad bearer and missing
 *    header 403; non-POST 405.
 * 9. A reviseDnsCache live enable (WR-481) makes the clear reachable
 *    with no extra wiring (same defaultSender.dnsCache field read).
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
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dns-cache-clear-route-relay-key";
const operatorToken = "op-dns-cache-clear-route-token";
const readerKey = "dns-cache-clear-reader-key";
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
  // false = dnsCache unconfigured; otherwise configured with defaults.
  dnsCache?: boolean;
  customSender?: boolean;
}

/**
 * A relay forwarding to a plain HTTP stub on `localhost` (a hostname,
 * so deliveries resolve through the DNS cache; an IP literal would
 * bypass it). Fresh connection per delivery (`outboundKeepAlive:
 * false`), so every delivery resolves anew. maxAttempts 1 keeps one
 * post = one delivery attempt, so the counters are exact.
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
  const dir = mkdtempSync(join(tmpdir(), "dns-cache-clear-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://localhost:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    ...(opts.dnsCache === false ? {} : { dnsCache: { ttlMs: 60_000 } }),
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
  return { server, audit, hits, stubPort, port, stub };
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
  const res = await request(port, "/dns-cache-stats", "GET", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

function clear(port: number, headers: Record<string, string> = authHeaders) {
  return request(port, "/dns-cache/clear", "POST", headers);
}

function clearedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "dns_cache_cleared"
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

describe("WR-704 POST /dns-cache/clear operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route `localhost` deliveries
    // (WR-27 env fallback); clear the proxy env for the whole test,
    // the way test/dns-cache-stats-route.test.ts does.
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
    const res = await clear(plain.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "dns cache is not configured",
    });
    assert.equal(clearedAudits(plain.audit).length, 0);

    const custom = await spawnRelay({ operatorToken, customSender: true });
    extra.push(custom);
    const customRes = await clear(custom.port);
    assert.equal(customRes.status, 404);
    assert.deepEqual(JSON.parse(customRes.text), {
      error: "dns cache is not configured",
    });
    assert.equal(clearedAudits(custom.audit).length, 0);
  });

  it("clears the cached host exactly; stats hosts drop to 0 while hits/misses are retained", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    // Sequenced second delivery: a hit on the entry the first cached.
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx, 2);
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 1,
      hits: 1,
      misses: 1,
      staleServed: 0,
      refreshes: 0,
      refreshFailures: 0,
      hitRate: 0.5,
    });

    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 1 });

    // Entries dropped; every counter retained (clear() semantics).
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 0,
      hits: 1,
      misses: 1,
      staleServed: 0,
      refreshes: 0,
      refreshFailures: 0,
      hitRate: 0.5,
    });
    const audits = clearedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 1);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("the next delivery after a clear re-resolves instead of serving the dropped entry", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    assert.equal((await clear(ctx.port)).status, 200);

    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx, 2);
    // A fresh miss (not a hit on the cleared entry), host cached again:
    // a cut-over address would take effect on this delivery.
    assert.deepEqual(await fetchStats(ctx.port), {
      hosts: 1,
      hits: 0,
      misses: 2,
      staleServed: 0,
      refreshes: 0,
      refreshFailures: 0,
      hitRate: 0,
    });
  });

  it("zero-entry clear answers 200 clearedHosts 0 and still audits the trigger", async () => {
    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 0 });
    const audits = clearedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 0);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("repeat clear: the second clear is zero, both clears audited", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    const first = await clear(ctx.port);
    assert.equal(first.status, 200);
    assert.deepEqual(JSON.parse(first.text), { clearedHosts: 1 });
    const second = await clear(ctx.port);
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), { clearedHosts: 0 });
    assert.deepEqual(
      clearedAudits(ctx.audit).map((e) => e.clearedHosts),
      [1, 0]
    );
  });

  it("the response carries the count only — no hostname or resolved address", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    const res = await clear(ctx.port);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)), ["clearedHosts"]);
    assert.ok(!res.text.includes("localhost"), "no hostname in response");
    assert.ok(!res.text.includes("127.0.0.1"), "no resolved address in response");
    assert.ok(!res.text.includes(relayKey), "no relay signing key in response");
  });

  it("read-only key 403s and leaves the cache untouched", async () => {
    const reader = await spawnRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    extra.push(reader);
    await postHook(reader.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(reader, 1);
    const res = await clear(reader.port, {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(res.status, 403);
    assert.equal(clearedAudits(reader.audit).length, 0);
    // The cached entry survives: read scope can still read the stats.
    const stats = await request(reader.port, "/dns-cache-stats", "GET", {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(stats.status, 200);
    assert.equal((JSON.parse(stats.text) as StatsBody).hosts, 1);
  });

  it("fail-closed without a credential (404); bad/missing bearer 403; non-POST 405", async () => {
    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal((await clear(noToken.port)).status, 404);
    assert.equal(clearedAudits(noToken.audit).length, 0);

    assert.equal(
      (
        await clear(ctx.port, {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await request(ctx.port, "/dns-cache/clear", "POST")).status, 403);
    assert.equal(clearedAudits(ctx.audit).length, 0);

    const get = await request(ctx.port, "/dns-cache/clear", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/dns-cache/clear", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("flips 404 to reachable after the WR-481 live enable (reviseDnsCache)", async () => {
    const fresh = await spawnRelay({ operatorToken, dnsCache: false });
    extra.push(fresh);
    assert.equal((await clear(fresh.port)).status, 404);
    fresh.server.reviseDnsCache!({ ttlMs: 60_000 });
    const res = await clear(fresh.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 0 });
    // Deliveries after the enable resolve through the new cache, and
    // the clear drops what they cached.
    await postHook(fresh.port, { event: "payment.succeeded", id: "evt-3" });
    await waitForHits(fresh, 1);
    const again = await clear(fresh.port);
    assert.equal(again.status, 200);
    assert.deepEqual(JSON.parse(again.text), { clearedHosts: 1 });
  });

  it("is registered as a POST-only admin operator route in the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dns-cache/clear");
    assert.ok(entry, "registry holds /dns-cache/clear");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/dns-cache/clear"]?.post;
    assert.ok(op, "OpenAPI document carries POST /dns-cache/clear");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/dns-cache/clear"].get, undefined);
  });
});
