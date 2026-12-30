/**
 * WR-705: operator `POST /circuit-breaker/reset` — manually reset one
 * (tenant, endpoint) circuit breaker to closed, the action counterpart
 * of the read-only GET /circuit-stats rows (WR-614), mirroring
 * POST /failover/reset (WR-697).
 *
 * Tests:
 * 1. Breaker never configured: 404, mount returns undefined, no audit.
 * 2. Open endpoint: reset answers previousState "open", stats read
 *    closed with streak/window cleared and trips retained, the next
 *    delivery is admitted immediately (no cooldown wait), exactly one
 *    circuit_closed audit plus the circuit_breaker_reset trigger line.
 * 3. Half-open endpoint with a probe in flight: reset clears the
 *    probe slot (a later re-trip's probe is admitted, not parked on a
 *    stale slot), state reads closed, and the slow-start ramp starts
 *    via the existing half_open -> closed hook.
 * 4. Closed / unknown endpoint: 200 no-op previousState "closed", no
 *    circuit_closed audit, trigger audit present, no stats row created.
 * 5. Counters cleared: after a reset one fresh failure counts from
 *    zero and does not immediately re-trip; trips stay cumulative.
 * 6. Tenant isolation: resetting tenant acme leaves tenant globex open.
 * 7. Slow start: an open -> closed manual reset starts the ramp at
 *    the floor (visible on GET /slow-start-stats).
 * 8. Live enable: after reviseCircuitBreakerDefaults enables the
 *    breaker on an unconfigured relay, the reset route is reachable.
 * 9. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing bearer 403, non-POST 405, missing/empty/non-string
 *    endpoint, bad tenant and bad JSON 400 — state untouched.
 * 10. OpenAPI registration: POST-only, admin scope, endpoint required.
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
import type { Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "circuit-breaker-reset-route-relay-key";
const operatorToken = "op-circuit-breaker-reset-route-token";
const readerKey = "circuit-breaker-reset-reader-key";
const EP1 = "http://127.0.0.1:9963/a";
const UNKNOWN = "http://127.0.0.1:9969/unknown";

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

type StatsRow = {
  endpoint: string;
  tenant?: string;
  state: string;
  consecutiveFailures: number;
  openedAtMs?: number;
  trips: number;
  errorRateSamples: number;
};

async function fetchStats(port: number, token: string = operatorToken): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/circuit-stats", undefined, token);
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
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  breaker?: boolean;
  cooldownMs?: number;
  slowStart?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "circuit-breaker-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ tenantId?: string }> = [];
  const flags = {
    down: false,
    downFor: new Set<string>(),
    holdNext: false,
    release: (): void => {},
  };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { tenantId?: string }) => {
      attempts.push({ tenantId: item.tenantId });
      if (flags.holdNext) {
        flags.holdNext = false;
        await new Promise<void>((resolve) => {
          flags.release = resolve;
        });
      }
      if (flags.down || (item.tenantId !== undefined && flags.downFor.has(item.tenantId))) {
        throw new Error("downstream down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.breaker === false
        ? {}
        : {
            circuitBreaker: {
              failureThreshold: 2,
              cooldownMs: opts.cooldownMs ?? 60_000,
            },
          }),
      ...(opts.slowStart ? { slowStart: { floor: 1, maxLimit: 8 } } : {}),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts, flags };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-705 POST /circuit-breaker/reset operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.flags.release();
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

  // Two failing deliveries trip the threshold-2 breaker open.
  async function tripOpen(
    made: ReturnType<typeof relay>,
    p: number,
    tenant?: string,
    token: string = operatorToken
  ): Promise<void> {
    await postHook(p, { tenant });
    await postHook(p, { tenant });
    await waitFor(
      () => fetchStats(p, token),
      (s) =>
        s.some(
          (r) => r.state === "open" && (tenant === undefined || r.tenant === tenant)
        )
    );
    void made;
  }

  it("404s when the circuit breaker was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, breaker: false });
    assert.equal(made.server.resetCircuitBreaker!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "circuit breaker is not configured",
    });
    assert.equal(auditEvents(made.audit, "circuit_breaker_reset").length, 0);
  });

  it("open reset: previousState open, stats closed, next delivery admitted at once, audits exact", async () => {
    ctx.flags.down = true;
    await tripOpen(ctx, port);
    const res = await req(
      port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousState: "open",
      state: "closed",
    });
    const stats = await fetchStats(port);
    assert.equal(stats.length, 1);
    assert.equal(stats[0].state, "closed");
    assert.equal(stats[0].consecutiveFailures, 0);
    assert.equal(stats[0].errorRateSamples, 0);
    assert.equal(stats[0].trips, 1, "cumulative trips retained");
    assert.ok(!("openedAtMs" in stats[0]), "openedAtMs cleared");

    // The downstream is healthy again: the next delivery goes through
    // immediately, nowhere near the 60s cooldown.
    ctx.flags.down = false;
    const before = ctx.attempts.length;
    await postHook(port);
    await waitFor(() => ctx.attempts.length, (n) => n === before + 1);
    await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.state === "closed" && s[0]?.errorRateSamples === 1
    );

    const closed = auditEvents(ctx.audit, "circuit_closed");
    assert.equal(closed.length, 1, "exactly one circuit_closed, not duplicated");
    assert.equal(closed[0].endpoint, EP1);
    assert.equal(closed[0].from, "open");
    assert.equal(closed[0].to, "closed");
    const trigger = auditEvents(ctx.audit, "circuit_breaker_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousState, "open");
    assert.equal(trigger[0].keyId, "legacy");
    assert.ok(!("tenant" in trigger[0]));
  });

  it("half-open reset clears the probe slot and starts the slow-start ramp", async () => {
    const made = await spawn({ operatorToken, cooldownMs: 40, slowStart: true });
    made.flags.down = true;
    await tripOpen(made, made.port);
    // Let the cooldown elapse, then hold the half-open probe in flight.
    await new Promise((r) => setTimeout(r, 80));
    made.flags.down = false;
    made.flags.holdNext = true;
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 3);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "half_open"
    );

    const res = await req(
      made.port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).previousState, "half_open");
    assert.equal((await fetchStats(made.port))[0].state, "closed");

    // The ramp started through the existing half_open -> closed hook,
    // at the floor, exactly once.
    const ramp = await req(made.port, "GET", "/slow-start-stats", undefined, operatorToken);
    assert.equal(ramp.status, 200);
    const rampRows = (JSON.parse(ramp.text) as { stats: Array<Record<string, unknown>> })
      .stats;
    assert.equal(rampRows.length, 1);
    assert.equal(rampRows[0].endpoint, EP1);
    assert.equal(rampRows[0].limit, 1);
    assert.equal(rampRows[0].floor, 1);

    // Release the held probe: it succeeds against the now-closed
    // circuit. Then re-trip and let the cooldown elapse again — the
    // next half-open probe is admitted only if the reset cleared the
    // held probe's slot (a stale slot at halfOpenMaxInFlight 1 would
    // park it forever).
    made.flags.release();
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "closed" && s[0]?.errorRateSamples >= 1
    );
    made.flags.down = true;
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "open" && s[0]?.trips === 2
    );
    await new Promise((r) => setTimeout(r, 80));
    made.flags.down = false;
    const beforeProbe = made.attempts.length;
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === beforeProbe + 1);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "closed"
    );
    const closed = auditEvents(made.audit, "circuit_closed");
    assert.equal(closed.length, 2, "manual reset close + later probe close");
    assert.equal(closed[0].from, "half_open");
    assert.equal(closed[1].from, "half_open");
    assert.equal(auditEvents(made.audit, "circuit_breaker_reset")[0].previousState, "half_open");
  });

  it("closed and unknown endpoints are 200 no-ops with trigger audit only", async () => {
    // Unknown endpoint first: no record may be created.
    const unknown = await req(
      port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(unknown.status, 200);
    assert.deepEqual(JSON.parse(unknown.text), {
      endpoint: UNKNOWN,
      previousState: "closed",
      state: "closed",
    });
    assert.deepEqual(await fetchStats(port), [], "no stats row conjured");

    // Known closed endpoint (one successful delivery on record).
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.errorRateSamples === 1
    );
    const res = await req(
      port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).previousState, "closed");
    // The no-op leaves the live record untouched.
    const stats = await fetchStats(port);
    assert.equal(stats[0].errorRateSamples, 1);

    assert.equal(auditEvents(ctx.audit, "circuit_closed").length, 0);
    const trigger = auditEvents(ctx.audit, "circuit_breaker_reset");
    assert.equal(trigger.length, 2, "both no-ops audited as triggers");
    assert.ok(trigger.every((e) => e.previousState === "closed"));
    assert.deepEqual(ctx.server.resetCircuitBreaker!(EP1), {
      previousState: "closed",
    });
  });

  it("counters restart from zero after a reset; trips stay cumulative", async () => {
    ctx.flags.down = true;
    await tripOpen(ctx, port);
    const res = await req(
      port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    // One fresh failure: streak 1 of threshold 2, still closed — the
    // pre-reset streak/window did not carry over.
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.consecutiveFailures === 1
    );
    assert.equal(stats[0].state, "closed");
    assert.equal(stats[0].errorRateSamples, 1);
    assert.equal(stats[0].trips, 1);
    // A second consecutive failure trips again and trips accumulates.
    await postHook(port);
    const retripped = await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.state === "open"
    );
    assert.equal(retripped[0].trips, 2);
  });

  it("tenant isolation: resetting acme leaves globex open", async () => {
    ctx.flags.downFor.add("acme");
    ctx.flags.downFor.add("globex");
    await tripOpen(ctx, port, "acme");
    await tripOpen(ctx, port, "globex");
    const res = await req(
      port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1, tenant: "acme" },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      tenant: "acme",
      previousState: "open",
      state: "closed",
    });
    const stats = await fetchStats(port);
    assert.equal(stats.find((r) => r.tenant === "acme")?.state, "closed");
    assert.equal(stats.find((r) => r.tenant === "globex")?.state, "open");
    const trigger = auditEvents(ctx.audit, "circuit_breaker_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].tenant, "acme");
    const closed = auditEvents(ctx.audit, "circuit_closed");
    assert.equal(closed.length, 1);
    assert.equal(closed[0].tenant, "acme");
  });

  it("open reset starts the slow-start ramp at the floor", async () => {
    const made = await spawn({ operatorToken, slowStart: true });
    made.flags.down = true;
    await tripOpen(made, made.port);
    const before = await req(
      made.port,
      "GET",
      "/slow-start-stats",
      undefined,
      operatorToken
    );
    assert.deepEqual(JSON.parse(before.text), { stats: [] }, "no ramp while open");
    const res = await req(
      made.port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).previousState, "open");
    const after = await req(
      made.port,
      "GET",
      "/slow-start-stats",
      undefined,
      operatorToken
    );
    const rows = (JSON.parse(after.text) as { stats: Array<Record<string, unknown>> })
      .stats;
    assert.equal(rows.length, 1, "manual open reset starts the ramp");
    assert.equal(rows[0].endpoint, EP1);
    assert.equal(rows[0].limit, 1);
    assert.equal(rows[0].floor, 1);
    assert.equal(rows[0].ceiling, 8);
  });

  it("a live-enabled breaker (WR-455) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, breaker: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/circuit-breaker/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    made.server.reviseCircuitBreakerDefaults({ failureThreshold: 2 });
    const res = await req(
      made.port,
      "POST",
      "/circuit-breaker/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).previousState, "closed");
  });

  it("auth/scope/method/validation failures leave the open state untouched", async () => {
    ctx.flags.down = true;
    await tripOpen(ctx, port);
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", { endpoint: EP1 }, "wrong-token"))
        .status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (await req(port, "GET", "/circuit-breaker/reset", undefined, operatorToken)).status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", { endpoint: "" }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", { endpoint: 42 }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/circuit-breaker/reset",
          { endpoint: EP1, tenant: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/circuit-breaker/reset", "not json", operatorToken)).status,
      400
    );
    assert.equal((await fetchStats(port))[0].state, "open", "nothing reset");
    assert.equal(auditEvents(ctx.audit, "circuit_breaker_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    reader.flags.down = true;
    await tripOpen(reader, reader.port, undefined, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/circuit-breaker/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal((await fetchStats(reader.port, readerKey))[0].state, "open");
    assert.equal(auditEvents(reader.audit, "circuit_breaker_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/circuit-breaker/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/circuit-breaker/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/circuit-breaker/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /circuit-breaker/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/circuit-breaker/reset"].get, undefined);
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
