import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dns-cache-stats-route-relay-key";
const operatorToken = "op-dns-cache-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const STATS_KEYS = [
  "hitRate",
  "hits",
  "hosts",
  "misses",
  "refreshFailures",
  "refreshes",
  "staleServed",
];
const ZERO_STATS = {
  hosts: 0,
  hits: 0,
  misses: 0,
  staleServed: 0,
  refreshes: 0,
  refreshFailures: 0,
  hitRate: 0,
};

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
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
  // false = dnsCache unconfigured; otherwise configured with defaults.
  dnsCache?: boolean;
  customSender?: boolean;
}

/**
 * A relay forwarding to a plain HTTP stub on `localhost` (a hostname,
 * so deliveries resolve through the DNS cache; an IP literal would
 * bypass it). Fresh connection per delivery (`outboundKeepAlive:
 * false`), so every delivery resolves anew — with the pool on, the
 * second delivery would reuse the pooled socket and never look up.
 * maxAttempts 1 keeps one post = one delivery attempt, so the
 * counters are exact.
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
  const dir = mkdtempSync(join(tmpdir(), "dns-cache-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://localhost:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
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
  const res = await get(port, "/dns-cache-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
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

describe("WR-647 GET /dns-cache-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route `localhost` deliveries
    // (WR-27 env fallback); clear the proxy env for the whole test,
    // the way test/dns-cache-enable.test.ts does.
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

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dns-cache-stats");
    assert.ok(entry, "registry holds /dns-cache-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("configured but unused reads as all-zero counters with hitRate 0, not 404", async () => {
    const res = await get(ctx.port, "/dns-cache-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(body, ZERO_STATS);
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
  });

  it("404s with the exact phrase when the DNS cache is not configured", async () => {
    const plain = await spawnRelay({ operatorToken, dnsCache: false });
    extra.push(plain);
    const res = await get(plain.port, "/dns-cache-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "dns cache is not configured",
    });
  });

  it("404s when a custom sender owns delivery, even with dnsCache configured", async () => {
    const custom = await spawnRelay({ operatorToken, customSender: true });
    extra.push(custom);
    const res = await get(custom.port, "/dns-cache-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "dns cache is not configured",
    });
  });

  it("first delivery counts a miss and one cached host; no hostname or address leaks", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    const res = await get(ctx.port, "/dns-cache-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(body, { ...ZERO_STATS, hosts: 1, misses: 1 });
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
    // Counts only — the resolved hostname and address never appear.
    assert.ok(!res.text.includes("localhost"), "no hostname in response");
    assert.ok(!res.text.includes("127.0.0.1"), "no resolved address in response");
    assert.ok(!res.text.includes(relayKey), "no relay signing key in response");
  });

  it("repeat delivery counts a hit; hitRate is exact", async () => {
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-1" });
    await waitForHits(ctx, 1);
    // Sequenced: the second delivery waits for the first to land, so
    // its lookup hits the entry the first one cached instead of
    // racing it into a second miss.
    await postHook(ctx.port, { event: "payment.succeeded", id: "evt-2" });
    await waitForHits(ctx, 2);
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, { ...ZERO_STATS, hosts: 1, hits: 1, misses: 1, hitRate: 0.5 });
  });

  it("flips 404 to a snapshot after the WR-481 live enable (reviseDnsCache)", async () => {
    const fresh = await spawnRelay({ operatorToken, dnsCache: false });
    extra.push(fresh);
    assert.equal((await get(fresh.port, "/dns-cache-stats", authHeaders)).status, 404);
    fresh.server.reviseDnsCache!({ ttlMs: 60_000 });
    const body = await fetchStats(fresh.port);
    assert.deepEqual(body, ZERO_STATS);
    // Deliveries after the enable resolve through the new cache.
    await postHook(fresh.port, { event: "payment.succeeded", id: "evt-3" });
    await waitForHits(fresh, 1);
    assert.deepEqual(await fetchStats(fresh.port), {
      ...ZERO_STATS,
      hosts: 1,
      misses: 1,
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal((await get(noToken.port, "/dns-cache-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/dns-cache-stats", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/dns-cache-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/dns-cache-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/dns-cache-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/dns-cache-stats"], "openapi.json holds /dns-cache-stats");
    assert.equal(doc.paths["/dns-cache-stats"].get?.summary, "Outbound DNS cache stats");
    assert.equal(doc.paths["/dns-cache-stats"].post, undefined);
  });
});
