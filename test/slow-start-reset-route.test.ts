/**
 * WR-710: operator `POST /slow-start/reset` — manually end one
 * (tenant, endpoint) slow-start recovery ramp, the action
 * counterpart of the read-only GET /slow-start-stats rows
 * (WR-621), mirroring POST /adaptive-backoff/reset (WR-708).
 *
 * Tests:
 * 1. Slow start never configured: 404 with the WR-621 phrase,
 *    mount returns undefined, no audit.
 * 2. Mid-ramp reset: previousLimit 2 / limit 8 / wasRamping true
 *    exactly, the stats row disappears, and the slow_start_reset
 *    trigger audit is exact.
 * 3. Dispatch gate: at ramp limit 2 only two blocked deliveries
 *    run; after the reset new dispatches run up to maxLimit (8)
 *    in flight.
 * 4. Unknown endpoint: 200 no-op previousLimit === limit ===
 *    maxLimit, wasRamping false, no stats row created, trigger
 *    audit present.
 * 5. Tenant isolation: resetting tenant acme leaves tenant
 *    globex mid-ramp.
 * 6. Repeated reset: the second reset is a no-op with
 *    previousLimit === limit and wasRamping false.
 * 7. Live enable: after reviseSlowStart enables the controller on
 *    an unconfigured relay (WR-476), the reset route is reachable.
 * 8. Auth/scope/method/validation: read key 403, no credentials
 *    404, bad/missing credential 403, non-POST 405, missing/empty/
 *    non-string endpoint, bad tenant and bad JSON 400 — ramp
 *    untouched.
 * 9. OpenAPI registration: POST-only, admin scope, endpoint
 *    required.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { Sender, SlowStartEndpointStats } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "slow-start-reset-route-relay-key";
const operatorToken = "op-slow-start-reset-route-token";
const readerKey = "slow-start-reset-reader-key";
const EP1 = "http://127.0.0.1:9973/a";
const UNKNOWN = "http://127.0.0.1:9974/unknown";
// Threshold 2 with a short cooldown (the WR-621 stats-route
// shape): two failures trip the breaker, then a successful
// half-open probe closes it, starts the ramp at floor 1 and its
// own success steps the limit 1 -> 2 toward the ceiling 8.
const COOLDOWN_MS = 40;
const MAX_LIMIT = 8;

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

function req(
  port: number,
  method: string,
  path: string,
  body?: unknown,
  token?: string
) {
  const raw =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (raw !== undefined) headers["content-length"] = String(Buffer.byteLength(raw));
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

async function postHook(port: number, opts: { tenant?: string } = {}): Promise<void> {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
  const res = await new Promise<{ status: number }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/",
        method: "POST",
        headers: {
          "x-signature": signSha256(raw, relayKey),
          "content-type": "application/json",
          "content-length": String(raw.length),
          ...(opts.tenant ? { "x-tenant-id": opts.tenant } : {}),
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(raw);
  });
  assert.equal(res.status, 202);
}

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<SlowStartEndpointStats[]> {
  const res = await req(port, "GET", "/slow-start-stats", undefined, token);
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

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false leaves slow start unconfigured (breaker still installed).
  slowStart?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "slow-start-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ targetUrl: string; tenantId?: string }> = [];
  const flags = {
    down: false,
    downFor: new Set<string>(),
    block: false,
    blockers: [] as Array<() => void>,
  };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { targetUrl: string; tenantId?: string }) => {
      attempts.push({ targetUrl: item.targetUrl, tenantId: item.tenantId });
      if (flags.down || (item.tenantId !== undefined && flags.downFor.has(item.tenantId))) {
        throw new Error("downstream down");
      }
      if (flags.block) {
        await new Promise<void>((resolve) => flags.blockers.push(resolve));
      }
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
      maxConcurrentPerEndpoint: MAX_LIMIT,
      circuitBreaker: { failureThreshold: 2, cooldownMs: COOLDOWN_MS },
      ...(opts.slowStart === false
        ? {}
        : { slowStart: { floor: 1, maxLimit: MAX_LIMIT, curve: "exponential" as const } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const releaseBlockers = () => {
    flags.block = false;
    for (const resolve of flags.blockers.splice(0)) resolve();
  };
  return { server, audit, attempts, flags, releaseBlockers };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-710 POST /slow-start/reset operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.releaseBlockers();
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

  // Trip the breaker for one tenant with two failures, then let a
  // successful half-open probe close it: the ramp starts at the
  // floor and the probe's own success steps it 1 -> 2.
  async function tripAndRecover(
    made: ReturnType<typeof relay>,
    p: number,
    tenant?: string,
    token: string = operatorToken
  ): Promise<SlowStartEndpointStats[]> {
    const before = made.attempts.length;
    if (tenant === undefined) made.flags.down = true;
    else made.flags.downFor.add(tenant);
    await postHook(p, { tenant });
    await postHook(p, { tenant });
    await waitFor(
      () => made.attempts.length,
      (n) => n === before + 2
    );
    if (tenant === undefined) made.flags.down = false;
    else made.flags.downFor.delete(tenant);
    await new Promise((r) => setTimeout(r, COOLDOWN_MS + 40));
    await postHook(p, { tenant });
    return waitFor(
      () => fetchStats(p, token),
      (rows) =>
        rows.some((r) => r.endpoint === EP1 && r.tenant === tenant && r.limit === 2)
    );
  }

  it("404s when slow start was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, slowStart: false });
    assert.equal(made.server.resetSlowStart!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "slow start is not configured",
    });
    assert.equal(auditEvents(made.audit, "slow_start_reset").length, 0);
  });

  it("mid-ramp reset: previousLimit 2, limit 8, wasRamping, stats row gone, audit exact", async () => {
    const rows = await tripAndRecover(ctx, port);
    assert.deepEqual(rows, [
      { endpoint: EP1, limit: 2, floor: 1, ceiling: MAX_LIMIT, curve: "exponential" },
    ]);
    const res = await req(
      port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousLimit: 2,
      limit: MAX_LIMIT,
      wasRamping: true,
    });
    assert.deepEqual(await fetchStats(port), [], "ramp forgotten");
    const trigger = auditEvents(ctx.audit, "slow_start_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousLimit, 2);
    assert.equal(trigger[0].limit, MAX_LIMIT);
    assert.equal(trigger[0].wasRamping, true);
    assert.equal(trigger[0].keyId, "legacy");
    assert.ok(!("tenant" in trigger[0]));
  });

  it("after reset the dispatch gate allows up to maxLimit in flight", async () => {
    await tripAndRecover(ctx, port);
    const before = ctx.attempts.length;
    ctx.flags.block = true;
    try {
      // Ramp limit 2: of three blocked deliveries only two start.
      await postHook(port);
      await postHook(port);
      await postHook(port);
      await waitFor(
        () => ctx.attempts.length,
        (n) => n === before + 2
      );
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(ctx.attempts.length, before + 2, "third delivery held by the ramp");

      const res = await req(
        port,
        "POST",
        "/slow-start/reset",
        { endpoint: EP1 },
        operatorToken
      );
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        endpoint: EP1,
        previousLimit: 2,
        limit: MAX_LIMIT,
        wasRamping: true,
      });

      // New dispatches now gate on maxLimit: six more start while
      // the first two are still blocked, for 8 in flight.
      for (let i = 0; i < MAX_LIMIT - 2; i++) await postHook(port);
      await waitFor(
        () => ctx.attempts.length,
        (n) => n === before + MAX_LIMIT
      );
    } finally {
      ctx.releaseBlockers();
    }
    // The delivery queued behind the ramp runs once slots free up.
    await waitFor(
      () => ctx.attempts.length,
      (n) => n === before + MAX_LIMIT + 1
    );
  });

  it("unknown endpoint is a 200 no-op with trigger audit and no row created", async () => {
    const res = await req(
      port,
      "POST",
      "/slow-start/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: UNKNOWN,
      previousLimit: MAX_LIMIT,
      limit: MAX_LIMIT,
      wasRamping: false,
    });
    assert.deepEqual(await fetchStats(port), [], "no ramp row conjured");
    const trigger = auditEvents(ctx.audit, "slow_start_reset");
    assert.equal(trigger.length, 1, "no-op audited as a trigger");
    assert.equal(trigger[0].endpoint, UNKNOWN);
    assert.equal(trigger[0].previousLimit, MAX_LIMIT);
    assert.equal(trigger[0].limit, MAX_LIMIT);
    assert.equal(trigger[0].wasRamping, false);
  });

  it("tenant isolation: resetting acme leaves globex mid-ramp", async () => {
    await tripAndRecover(ctx, port, "acme");
    await tripAndRecover(ctx, port, "globex");
    const res = await req(
      port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1, tenant: "acme" },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      tenant: "acme",
      previousLimit: 2,
      limit: MAX_LIMIT,
      wasRamping: true,
    });
    const stats = await fetchStats(port);
    assert.equal(stats.find((r) => r.tenant === "acme"), undefined, "acme row gone");
    assert.equal(
      stats.find((r) => r.tenant === "globex")?.limit,
      2,
      "globex untouched"
    );
    const trigger = auditEvents(ctx.audit, "slow_start_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].tenant, "acme");
  });

  it("repeated reset: the second reset reports wasRamping false, previousLimit === limit", async () => {
    await tripAndRecover(ctx, port);
    const first = await req(
      port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.deepEqual(JSON.parse(first.text), {
      endpoint: EP1,
      previousLimit: 2,
      limit: MAX_LIMIT,
      wasRamping: true,
    });
    const second = await req(
      port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      endpoint: EP1,
      previousLimit: MAX_LIMIT,
      limit: MAX_LIMIT,
      wasRamping: false,
    });
    assert.deepEqual(await fetchStats(port), []);
    assert.equal(auditEvents(ctx.audit, "slow_start_reset").length, 2);
  });

  it("a live-enabled controller (WR-476) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, slowStart: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/slow-start/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    // Empty patch enables with all defaults (WR-476); the ceiling
    // defaults to the fixed cap (MAX_LIMIT in this harness).
    made.server.reviseSlowStart!({});
    const res = await req(
      made.port,
      "POST",
      "/slow-start/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousLimit: MAX_LIMIT,
      limit: MAX_LIMIT,
      wasRamping: false,
    });
  });

  it("auth/scope/method/validation failures leave the ramp untouched", async () => {
    await tripAndRecover(ctx, port);
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/slow-start/reset",
          { endpoint: EP1 },
          "wrong-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/slow-start/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (await req(port, "GET", "/slow-start/reset", undefined, operatorToken)).status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/slow-start/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/slow-start/reset",
          { endpoint: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/slow-start/reset",
          { endpoint: 42 },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/slow-start/reset",
          { endpoint: EP1, tenant: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/slow-start/reset", "not json", operatorToken)).status,
      400
    );
    assert.equal((await fetchStats(port))[0].limit, 2, "nothing reset");
    assert.equal(auditEvents(ctx.audit, "slow_start_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await tripAndRecover(reader, reader.port, undefined, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/slow-start/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal((await fetchStats(reader.port, readerKey))[0].limit, 2);
    assert.equal(auditEvents(reader.audit, "slow_start_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/slow-start/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/slow-start/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/slow-start/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /slow-start/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/slow-start/reset"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["endpoint"]);
    assert.ok("endpoint" in body.properties);
    assert.ok("tenant" in body.properties);
  });
});
