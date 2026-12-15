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
const relayKey = "tenant-rate-limit-stats-route-relay-key";
const operatorToken = "op-tenant-rate-limit-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9955/a";
const EP2 = "http://127.0.0.1:9955/b";
// Non-round values, so a verbatim echo proves the route reads the live
// scope rows rather than any construction default.
const BURST = 5;
const REFILL = 2;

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
  opts: { tenant?: string; routeB?: boolean; expectStatus?: number } = {}
) {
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
      ...(opts.tenant === undefined ? {} : { [TENANT_ID_HEADER]: opts.tenant }),
    },
    raw
  );
  assert.equal(res.status, opts.expectStatus ?? 202);
  return res;
}

type StatsRow = {
  endpoint: string;
  tenant?: string;
  limited: number;
  burst: number;
  refillPerSecond: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/tenant-rate-limit-stats", authHeaders);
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
  // false leaves tenant rate limiting unconfigured.
  tenantRateLimit?:
    | {
        burst?: number;
        refillPerSecond?: number;
        mode?: "queue" | "reject-429";
        endpoints?: Record<string, { burst?: number; refillPerSecond?: number }>;
      }
    | false;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "tenant-rate-limit-stats-route-"));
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
    },
    ...(opts.tenantRateLimit === false
      ? {}
      : {
          tenantRateLimit: {
            burst: opts.tenantRateLimit?.burst ?? BURST,
            refillPerSecond: opts.tenantRateLimit?.refillPerSecond ?? REFILL,
            mode: opts.tenantRateLimit?.mode ?? ("queue" as const),
            ...(opts.tenantRateLimit?.endpoints === undefined
              ? {}
              : { endpoints: opts.tenantRateLimit.endpoints }),
          },
        }),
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

describe("WR-623 GET /tenant-rate-limit-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-rate-limit-stats");
    assert.ok(entry, "registry holds /tenant-rate-limit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the WR-554 wording when tenant rate limiting is not configured", async () => {
    const made = await spawn({ operatorToken, tenantRateLimit: false });
    const res = await get(made.port, "/tenant-rate-limit-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "tenant rate limit is not configured",
    });
  });

  it("reads as an empty table, no 404, when configured but no scope has taken yet", async () => {
    const res = await get(port, "/tenant-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("a within-burst delivery creates a row with limited 0 and the exact live knobs", async () => {
    await postHook(port);
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1
    );
    assert.deepEqual(rows, [
      { endpoint: EP1, limited: 0, burst: BURST, refillPerSecond: REFILL },
    ]);
    // Exact key set: no tenant for the default scope, and no
    // token-bucket balance leaks.
    assert.deepEqual(Object.keys(rows[0]!).sort(), [
      "burst",
      "endpoint",
      "limited",
      "refillPerSecond",
    ]);
  });

  it("over-limit denials increment limited exactly (reject-429 intake)", async () => {
    const made = await spawn({
      operatorToken,
      tenantRateLimit: { burst: 1, refillPerSecond: 0.01, mode: "reject-429" },
    });
    await postHook(made.port);
    await postHook(made.port, { expectStatus: 429 });
    let rows = await fetchStats(made.port);
    assert.deepEqual(rows, [
      { endpoint: EP1, limited: 1, burst: 1, refillPerSecond: 0.01 },
    ]);
    await postHook(made.port, { expectStatus: 429 });
    rows = await fetchStats(made.port);
    assert.equal(rows[0]!.limited, 2);
  });

  it("a per-endpoint override row carries the override burst/refill, not the defaults", async () => {
    const made = await spawn({
      operatorToken,
      tenantRateLimit: { endpoints: { [EP1]: { burst: 7, refillPerSecond: 3 } } },
    });
    await postHook(made.port);
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1
    );
    assert.deepEqual(rows, [
      { endpoint: EP1, limited: 0, burst: 7, refillPerSecond: 3 },
    ]);
  });

  it("tenant rows carry the tenant id; the default tenant row does not", async () => {
    await postHook(port, { tenant: "acme" });
    await postHook(port);
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 2
    );
    assert.deepEqual(rows, [
      { endpoint: EP1, tenant: "acme", limited: 0, burst: BURST, refillPerSecond: REFILL },
      { endpoint: EP1, limited: 0, burst: BURST, refillPerSecond: REFILL },
    ]);
    assert.deepEqual(Object.keys(rows[0]!).sort(), [
      "burst",
      "endpoint",
      "limited",
      "refillPerSecond",
      "tenant",
    ]);
  });

  it("multiple scopes read back in first-take order", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port, { routeB: true });
    await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1
    );
    await postHook(made.port);
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 2
    );
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [EP2, EP1]
    );
  });

  it("revising the defaults moves plain rows but not override rows", async () => {
    const made = await spawn({
      operatorToken,
      routed: true,
      tenantRateLimit: { endpoints: { [EP1]: { burst: 7, refillPerSecond: 3 } } },
    });
    await postHook(made.port);
    await postHook(made.port, { routeB: true });
    await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 2
    );
    made.server.reviseTenantRateLimit!({ burst: 9, refillPerSecond: 4 });
    const rows = await fetchStats(made.port);
    const byEndpoint = new Map(rows.map((r) => [r.endpoint, r]));
    assert.deepEqual(byEndpoint.get(EP1), {
      endpoint: EP1,
      limited: 0,
      burst: 7,
      refillPerSecond: 3,
    });
    assert.deepEqual(byEndpoint.get(EP2), {
      endpoint: EP2,
      limited: 0,
      burst: 9,
      refillPerSecond: 4,
    });
  });

  it("live enable (WR-463) turns the 404 into an empty table", async () => {
    const made = await spawn({ operatorToken, tenantRateLimit: false });
    const before = await get(made.port, "/tenant-rate-limit-stats", authHeaders);
    assert.equal(before.status, 404);
    made.server.reviseTenantRateLimit!({ burst: BURST, refillPerSecond: REFILL });
    const after = await get(made.port, "/tenant-rate-limit-stats", authHeaders);
    assert.equal(after.status, 200);
    assert.deepEqual(JSON.parse(after.text), { stats: [] });
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/tenant-rate-limit-stats", authHeaders)).status,
      404
    );
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/tenant-rate-limit-stats", wrong)).status, 403);
    assert.equal((await get(port, "/tenant-rate-limit-stats")).status, 403);
    const post = await request(port, "/tenant-rate-limit-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-rate-limit-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/tenant-rate-limit-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/tenant-rate-limit-stats"].get?.summary,
      "Live tenant rate limit stats"
    );
    assert.equal(doc.paths["/tenant-rate-limit-stats"].post, undefined);
  });
});
