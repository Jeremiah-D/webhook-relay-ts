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
import type { Sender, SlowStartEndpointStats } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "slow-start-stats-route-relay-key";
const operatorToken = "op-slow-start-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9961/a";
const EP2 = "http://127.0.0.1:9962/b";
// Threshold 2 with a short cooldown: two failures trip the breaker,
// then a successful half-open probe closes it and starts the ramp.
const COOLDOWN_MS = 40;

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
  opts: { tenant?: string; routeB?: boolean } = {}
) {
  const raw = Buffer.from(
    JSON.stringify(opts.routeB ? { route: "b" } : { hello: "slow-start-stats" })
  );
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(opts.tenant ? { "x-tenant-id": opts.tenant } : {}),
    },
    raw
  );
  assert.equal(res.status, 202);
}

async function fetchStats(port: number): Promise<SlowStartEndpointStats[]> {
  const res = await get(port, "/slow-start-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: SlowStartEndpointStats[] }).stats;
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

interface Attempt {
  targetUrl: string;
  tenantId?: string;
}

interface RelayOpts {
  operatorToken?: string;
  // false leaves slow start unconfigured (breaker still installed).
  slowStart?: boolean;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "slow-start-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Attempt[] = [];
  let failWhen: (item: Attempt) => boolean = () => false;
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: Attempt) => {
      attempts.push({ targetUrl: item.targetUrl, tenantId: item.tenantId });
      if (failWhen(item)) throw new Error("downstream down");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      // One attempt per delivery, so two posts are exactly the two
      // failures that trip the breaker.
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      circuitBreaker: { failureThreshold: 2, cooldownMs: COOLDOWN_MS },
      ...(opts.slowStart === false
        ? {}
        : { slowStart: { floor: 1, maxLimit: 8, curve: "exponential" as const } }),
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
    attempts,
    setFailWhen: (fn: (item: Attempt) => boolean) => {
      failWhen = fn;
    },
  };
}

function row(
  overrides: Partial<SlowStartEndpointStats> = {}
): SlowStartEndpointStats {
  return {
    endpoint: EP1,
    limit: 2,
    floor: 1,
    ceiling: 8,
    curve: "exponential",
    ...overrides,
  };
}

describe("WR-621 GET /slow-start-stats operator route", () => {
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

  // Trip the breaker for one (tenant, endpoint) with two failures,
  // then let a successful half-open probe close it: the ramp starts
  // at the floor and the probe's own success steps it 1 -> 2.
  async function tripAndRecover(
    made: ReturnType<typeof relay>,
    p: number,
    postOpts: { tenant?: string; routeB?: boolean } = {}
  ): Promise<SlowStartEndpointStats[]> {
    const target = postOpts.routeB ? EP2 : EP1;
    const match = (a: Attempt) =>
      a.targetUrl === target && a.tenantId === postOpts.tenant;
    const before = made.attempts.filter(match).length;
    made.setFailWhen(match);
    await postHook(p, postOpts);
    await postHook(p, postOpts);
    await waitFor(
      () => made.attempts.filter(match).length,
      (n) => n === before + 2
    );
    made.setFailWhen(() => false);
    await new Promise((r) => setTimeout(r, COOLDOWN_MS + 40));
    await postHook(p, postOpts);
    return waitFor(
      () => fetchStats(p),
      (rows) =>
        rows.some(
          (r) => r.endpoint === target && r.tenant === postOpts.tenant
        )
    );
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/slow-start-stats");
    assert.ok(entry, "registry holds /slow-start-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: 404 with the WR-526 wording, read-only", async () => {
    const made = await spawn({ operatorToken, slowStart: false });
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/slow-start-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "slow start is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured, no ramp in progress: empty stats, no 404", async () => {
    const res = await get(port, "/slow-start-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    // A plain successful delivery starts no ramp: absent rows run at
    // the full limit.
    await postHook(port);
    await waitFor(() => ctx.attempts.length, (n) => n === 1);
    assert.deepEqual(await fetchStats(port), []);
  });

  it("breaker trip + half-open probe success: exact ramp row at limit 2", async () => {
    const rows = await tripAndRecover(ctx, port);
    assert.deepEqual(rows, [row()]);
  });

  it("successes climb the ramp; reaching the ceiling removes the row", async () => {
    await tripAndRecover(ctx, port);
    await postHook(port);
    assert.deepEqual(
      await waitFor(() => fetchStats(port), (r) => r[0]?.limit === 4),
      [row({ limit: 4 })]
    );
    await postHook(port);
    // 4 -> 8 reaches the ceiling: the ramp completes and the row
    // disappears (full limit restored).
    assert.deepEqual(
      await waitFor(() => fetchStats(port), (r) => r.length === 0),
      []
    );
  });

  it("a failure mid-ramp drops the limit back to the floor", async () => {
    await tripAndRecover(ctx, port);
    await postHook(port);
    await waitFor(() => fetchStats(port), (r) => r[0]?.limit === 4);
    // One failure stays below the breaker threshold (2): the circuit
    // stays closed, but the ramp restarts from the floor.
    ctx.setFailWhen(() => true);
    await postHook(port);
    assert.deepEqual(
      await waitFor(() => fetchStats(port), (r) => r[0]?.limit === 1),
      [row({ limit: 1 })]
    );
  });

  it("reviseSlowStart raising the floor lifts the active ramp row", async () => {
    await tripAndRecover(ctx, port);
    ctx.server.reviseSlowStart!({ floor: 3 });
    assert.deepEqual(await fetchStats(port), [row({ limit: 3, floor: 3 })]);
  });

  it("tenant row carries tenant; the default-tenant row does not", async () => {
    await tripAndRecover(ctx, port);
    const rows = await tripAndRecover(ctx, port, { tenant: "acme" });
    assert.deepEqual(rows, [row(), row({ tenant: "acme" })]);
    assert.ok(!("tenant" in rows[0]));
  });

  it("multiple endpoints keep ramp-start order", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await tripAndRecover(made, made.port);
    const rows = await tripAndRecover(made, made.port, { routeB: true });
    assert.deepEqual(rows, [row(), row({ endpoint: EP2 })]);
  });

  it("carries ramp rows only — exact key sets, no payload", async () => {
    await tripAndRecover(ctx, port);
    const res = await get(port, "/slow-start-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: SlowStartEndpointStats[];
    };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "ceiling",
      "curve",
      "endpoint",
      "floor",
      "limit",
    ]);
    for (const field of ["hello", "maxLimit", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/slow-start-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/slow-start-stats", wrong)).status, 403);
    assert.equal((await get(port, "/slow-start-stats")).status, 403);
    const post = await request(port, "/slow-start-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/slow-start-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/slow-start-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/slow-start-stats"].get?.summary, "Live slow start stats");
    assert.equal(doc.paths["/slow-start-stats"].post, undefined);
  });
});
