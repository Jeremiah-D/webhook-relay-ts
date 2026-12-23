import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { LookupAddress } from "node:dns";
import type { LookupFunction } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { OutboundSsrfGuard } from "../src/outbound-ssrf-guard.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below -- never as a plain literal.
const relayKey = "outbound-ssrf-guard-stats-route-relay-key";
const operatorToken = "op-outbound-ssrf-guard-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const STATS_KEYS = [
  "allowlisted",
  "blocked",
  "blocksByCategory",
  "checked",
  "proxiedSkipped",
];
const ZERO_STATS = {
  checked: 0,
  blocked: 0,
  allowlisted: 0,
  proxiedSkipped: 0,
  blocksByCategory: {
    loopback: 0,
    rfc1918: 0,
    "link-local": 0,
    "unique-local": 0,
    unspecified: 0,
    multicast: 0,
    unparsable: 0,
  },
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
  checked: number;
  blocked: number;
  allowlisted: number;
  proxiedSkipped: number;
  blocksByCategory: Record<string, number>;
}

interface RelayOpts {
  operatorToken?: string;
  // false = guard never configured; otherwise configured with no
  // allowlist unless `allowlist` names the forward endpoint.
  guard?: boolean;
  allowlist?: boolean;
  customSender?: boolean;
  // Compiled guard instance (keeps its own fake inner lookup).
  guardInstance?: OutboundSsrfGuard;
  host?: string;
}

/**
 * A relay forwarding to a plain HTTP stub. Deliveries name a fake
 * hostname resolved through a stubbed DNS cache to 127.0.0.1, so the
 * guard judges a loopback answer exactly as it would a rebinding
 * one. Fresh connection per delivery and maxAttempts 1 keep one post
 * = one delivery attempt.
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
  const host = opts.host ?? "private.test";
  const forwardUrl = `http://${host}:${stubPort}/hook`;
  const dir = mkdtempSync(join(tmpdir(), "outbound-ssrf-guard-stats-route-"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    dnsCache: {
      resolve: async () => [{ address: "127.0.0.1", family: 4 as const }],
    },
    ...(opts.guard === false
      ? {}
      : opts.guardInstance !== undefined
        ? { outboundSsrfGuard: opts.guardInstance }
        : {
            outboundSsrfGuard: opts.allowlist
              ? { allowPrivateTargets: { [forwardUrl]: true } }
              : {},
          }),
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
  return { server, hits, stubPort, port, stub, forwardUrl };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ event: "ssrf.stats.probe" }));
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

async function fetchStats(port: number): Promise<{ body: StatsBody; text: string }> {
  const res = await get(port, "/outbound-ssrf-guard-stats", authHeaders);
  assert.equal(res.status, 200);
  return { body: JSON.parse(res.text) as StatsBody, text: res.text };
}

async function waitForStats(
  port: number,
  pred: (s: StatsBody) => boolean
): Promise<{ body: StatsBody; text: string }> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const got = await fetchStats(port);
    if (pred(got.body)) return got;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for guard stats, last ${got.text}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

// The allowlisted counter increments inside the guard lookup, before
// the dial that follows it lands on the stub, so stats alone do not
// prove delivery. Wait for the stub hit itself (same 5s budget); a
// delivery that never arrives still fails here, by timeout.
async function waitForHits(hits: string[], count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  while (hits.length < count) {
    if (Date.now() > deadline) {
      throw new Error(
        `timed out waiting for ${count} stub hit(s), saw ${hits.length}`
      );
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-648 GET /outbound-ssrf-guard-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    // The sandbox egress proxy must not route the fake hostnames;
    // clear the proxy env for the whole test, the way
    // test/dns-cache-stats-route.test.ts does.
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

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/outbound-ssrf-guard-stats");
    assert.ok(entry, "registry holds /outbound-ssrf-guard-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("configured but unused reads as all-zero counters with all seven categories, not 404", async () => {
    const { body } = await fetchStats(ctx.port);
    assert.deepEqual(body, ZERO_STATS);
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
  });

  it("404s with the exact phrase when the guard was never configured", async () => {
    const plain = await spawnRelay({ operatorToken, guard: false });
    extra.push(plain);
    const res = await get(plain.port, "/outbound-ssrf-guard-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound SSRF guard is not configured",
    });
  });

  it("404s when a custom sender owns delivery, even with the guard configured", async () => {
    const custom = await spawnRelay({ operatorToken, customSender: true });
    extra.push(custom);
    const res = await get(custom.port, "/outbound-ssrf-guard-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound SSRF guard is not configured",
    });
  });

  it("a private-resolving delivery counts as blocked under its category, with no IP or hostname on the wire", async () => {
    await postHook(ctx.port);
    const { body, text } = await waitForStats(ctx.port, (s) => s.blocked >= 1);
    assert.equal(body.blocksByCategory.loopback, body.blocked);
    assert.equal(body.checked, 0);
    assert.equal(body.allowlisted, 0);
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
    assert.ok(!text.includes("127.0.0.1"), "no resolved private IP in response");
    assert.ok(!text.includes("private.test"), "no hostname in response");
    assert.ok(!text.includes(relayKey), "no relay signing key in response");
    assert.equal(ctx.hits.length, 0, "refused before connect: stub never saw a byte");
  });

  it("an allowlisted private target delivers and counts as allowlisted, never blocked", async () => {
    const allowed = await spawnRelay({
      operatorToken,
      allowlist: true,
      host: "allowlisted.test",
    });
    extra.push(allowed);
    await postHook(allowed.port);
    const { body } = await waitForStats(allowed.port, (s) => s.allowlisted >= 1);
    await waitForHits(allowed.hits, 1);
    assert.equal(body.blocked, 0);
    assert.deepEqual(body.blocksByCategory, ZERO_STATS.blocksByCategory);
    assert.equal(allowed.hits.length, 1, "the intentional private target received the delivery");
  });

  it("a public lookup through the guard binding counts as checked; reads and allowlist revisions never reset the counters", async () => {
    // A compiled guard keeps its own inner lookup, so the public
    // answer is stubbed without dialing a real public address; the
    // binding lookup is the exact resolver a delivery dials through.
    const inner = ((
      _hostname: string,
      _options: unknown,
      callback: unknown
    ) => {
      const cb = callback as (
        err: NodeJS.ErrnoException | null,
        addresses: LookupAddress[]
      ) => void;
      cb(null, [{ address: "93.184.216.34", family: 4 }]);
    }) as LookupFunction;
    const guard = new OutboundSsrfGuard({ inner });
    const live = await spawnRelay({ operatorToken, guardInstance: guard });
    extra.push(live);
    const { lookup } = guard.bindingFor(live.forwardUrl);
    await new Promise<void>((resolve, reject) => {
      lookup("public.test", { all: true }, ((err: unknown) =>
        err ? reject(err as Error) : resolve()) as never);
    });
    const first = await fetchStats(live.port);
    assert.deepEqual(first.body, { ...ZERO_STATS, checked: 1 });
    // Reading again does not reset, and neither does a WR-375
    // allowlist revision.
    live.server.reviseOutboundSsrfAllowlist!({ "http://db.internal:5432/hook": true });
    const second = await fetchStats(live.port);
    assert.deepEqual(second.body, first.body);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal(
      (await get(noToken.port, "/outbound-ssrf-guard-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/outbound-ssrf-guard-stats", {
          authorization: "Bearer " + "not-the-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/outbound-ssrf-guard-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/outbound-ssrf-guard-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/outbound-ssrf-guard-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/outbound-ssrf-guard-stats"],
      "openapi.json holds /outbound-ssrf-guard-stats"
    );
    assert.equal(
      doc.paths["/outbound-ssrf-guard-stats"].get?.summary,
      "Outbound SSRF guard stats"
    );
    assert.equal(doc.paths["/outbound-ssrf-guard-stats"].post, undefined);
  });
});
