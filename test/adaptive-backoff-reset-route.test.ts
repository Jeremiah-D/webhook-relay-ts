/**
 * WR-708: operator `POST /adaptive-backoff/reset` — manually reset
 * one (tenant, endpoint) adaptive backoff base back to the resting
 * base, the action counterpart of the read-only
 * GET /adaptive-backoff-stats rows (WR-609), mirroring
 * POST /adaptive-concurrency/reset (WR-707).
 *
 * Tests:
 * 1. Adaptive backoff never configured: 404 with the WR-609
 *    phrase, mount returns undefined, no audit.
 * 2. Heated endpoint: two failures heat the base 400 -> 1600,
 *    reset answers previousBaseMs 1600 / baseMs 400 exactly, the
 *    stats row disappears, and the adaptive_backoff_reset trigger
 *    audit is exact.
 * 3. Retry interval: after the reset, the next scheduled retry
 *    delay is computed from the resting base (exact nextDelayMs),
 *    not from the heated base.
 * 4. Unknown endpoint: 200 no-op previousBaseMs === baseMs ===
 *    resting base, no stats row created, trigger audit present.
 * 5. Streaks clear with the base: a post-reset failure counts
 *    from zero (consecutiveFailures 1, base one step up from
 *    resting), not on top of the pre-reset streak.
 * 6. Tenant isolation: resetting tenant acme leaves tenant globex
 *    heated.
 * 7. Repeated reset: the second reset is a no-op with
 *    previousBaseMs === baseMs.
 * 8. Live enable: after reviseAdaptiveBackoff enables the
 *    controller on an unconfigured relay (WR-458), the reset route
 *    is reachable.
 * 9. Auth/scope/method/validation: read key 403, no credentials
 *    404, bad/missing credential 403, non-POST 405, missing/empty/
 *    non-string endpoint, bad tenant and bad JSON 400 — state
 *    untouched.
 * 10. OpenAPI registration: POST-only, admin scope, endpoint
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
import type { Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "adaptive-backoff-reset-route-relay-key";
const operatorToken = "op-adaptive-backoff-reset-route-token";
const readerKey = "adaptive-backoff-reset-reader-key";
const EP1 = "http://127.0.0.1:9966/a";
const UNKNOWN = "http://127.0.0.1:9972/unknown";
// Resting base 400 with up x2 / down x0.5 inside [100, 10000] (the
// WR-609 stats-route shape): one failure heats the base to 800, a
// second to 1600 with a failure streak of 2.
const BASE_DELAY_MS = 400;
const KNOBS = {
  minBaseMs: 100,
  maxBaseMs: 10_000,
  upFactor: 2,
  downFactor: 0.5,
};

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
  baseMs: number;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
};

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/adaptive-backoff-stats", undefined, token);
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
  adaptive?: boolean;
  baseDelayMs?: number;
  maxAttempts?: number;
  knobs?: typeof KNOBS;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-backoff-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const flags = {
    down: false,
    downFor: new Set<string>(),
  };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { tenantId?: string }) => {
      if (flags.down || (item.tenantId !== undefined && flags.downFor.has(item.tenantId))) {
        throw new Error("downstream down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: opts.baseDelayMs ?? BASE_DELAY_MS,
      maxDelayMs: 60_000,
      maxAttempts: opts.maxAttempts ?? 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.adaptive === false
        ? {}
        : { adaptiveBackoff: { ...(opts.knobs ?? KNOBS) } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, flags };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-708 POST /adaptive-backoff/reset operator route", () => {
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

  // Two failing deliveries heat the base 400 -> 800 -> 1600 with a
  // consecutive-failure streak of 2 (maxAttempts 1: one outcome per
  // post).
  async function heat(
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
          (r) =>
            r.baseMs === BASE_DELAY_MS * 4 &&
            r.consecutiveFailures === 2 &&
            (tenant === undefined ? r.tenant === undefined : r.tenant === tenant)
        )
    );
  }

  it("404s when adaptive backoff was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, adaptive: false });
    assert.equal(made.server.resetAdaptiveBackoff!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive backoff is not configured",
    });
    assert.equal(auditEvents(made.audit, "adaptive_backoff_reset").length, 0);
  });

  it("heated reset: previousBaseMs 1600, baseMs 400, stats row gone, audit exact", async () => {
    ctx.flags.down = true;
    await heat(port);
    const res = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousBaseMs: BASE_DELAY_MS * 4,
      baseMs: BASE_DELAY_MS,
    });
    assert.deepEqual(await fetchStats(port), [], "adapted state forgotten");
    const trigger = auditEvents(ctx.audit, "adaptive_backoff_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousBaseMs, BASE_DELAY_MS * 4);
    assert.equal(trigger[0].baseMs, BASE_DELAY_MS);
    assert.equal(trigger[0].keyId, "legacy");
    assert.ok(!("tenant" in trigger[0]));
  });

  it("after reset the next retry interval is computed from the resting base", async () => {
    // Resting base 50, one retry allowed. The outcome is recorded
    // before the delay is computed, so a failure heats the base
    // first and the scheduled delay is heatedBase * 2^1 (jitter 0).
    const made = await spawn({
      operatorToken,
      baseDelayMs: 50,
      maxAttempts: 2,
      knobs: { minBaseMs: 10, maxBaseMs: 10_000, upFactor: 2, downFactor: 0.5 },
    });
    made.flags.down = true;
    await postHook(made.port);
    // Attempt 1 heats 50 -> 100 (delay 200), attempt 2 heats
    // 100 -> 200 and dead-letters.
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0].baseMs === 200 && s[0].consecutiveFailures === 2
    );
    const res = await req(
      made.port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousBaseMs: 200,
      baseMs: 50,
    });
    await postHook(made.port);
    // From the resting base the failure heats 50 -> 100 and the
    // retry is scheduled 100 * 2 = 200ms out; had the heated base
    // survived, it would heat 200 -> 400 and schedule 800ms.
    const retrying = await waitFor(
      () => auditEvents(made.audit, "retrying"),
      (events) => events.length === 2
    );
    assert.equal(retrying[1].nextDelayMs, 200);
    // Drain the second delivery to its dead letter so no retry
    // timer outlives the test.
    await waitFor(
      () => auditEvents(made.audit, "dead_letter").length,
      (n) => n === 2
    );
  });

  it("unknown endpoint is a 200 no-op with trigger audit and no row created", async () => {
    const res = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: UNKNOWN,
      previousBaseMs: BASE_DELAY_MS,
      baseMs: BASE_DELAY_MS,
    });
    assert.deepEqual(await fetchStats(port), [], "no stats row conjured");
    const trigger = auditEvents(ctx.audit, "adaptive_backoff_reset");
    assert.equal(trigger.length, 1, "no-op audited as a trigger");
    assert.equal(trigger[0].endpoint, UNKNOWN);
    assert.equal(trigger[0].previousBaseMs, BASE_DELAY_MS);
    assert.equal(trigger[0].baseMs, BASE_DELAY_MS);
  });

  it("streaks clear with the base; a fresh failure counts from zero", async () => {
    ctx.flags.down = true;
    await heat(port);
    const res = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    // One fresh failure: had the streak carried over it would read
    // 3 and the base would heat 1600 -> 3200. From zero it reads 1
    // and the base heats one step from resting, 400 -> 800.
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        baseMs: BASE_DELAY_MS * 2,
        consecutiveFailures: 1,
        consecutiveSuccesses: 0,
      },
    ]);
  });

  it("tenant isolation: resetting acme leaves globex heated", async () => {
    ctx.flags.downFor.add("acme");
    ctx.flags.downFor.add("globex");
    await heat(port, "acme");
    await heat(port, "globex");
    const res = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1, tenant: "acme" },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      tenant: "acme",
      previousBaseMs: BASE_DELAY_MS * 4,
      baseMs: BASE_DELAY_MS,
    });
    const stats = await fetchStats(port);
    assert.equal(stats.find((r) => r.tenant === "acme"), undefined, "acme row gone");
    assert.equal(
      stats.find((r) => r.tenant === "globex")?.baseMs,
      BASE_DELAY_MS * 4,
      "globex untouched"
    );
    const trigger = auditEvents(ctx.audit, "adaptive_backoff_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].tenant, "acme");
  });

  it("repeated reset: the second reset reports previousBaseMs === baseMs", async () => {
    ctx.flags.down = true;
    await heat(port);
    const first = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.deepEqual(JSON.parse(first.text), {
      endpoint: EP1,
      previousBaseMs: BASE_DELAY_MS * 4,
      baseMs: BASE_DELAY_MS,
    });
    const second = await req(
      port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      endpoint: EP1,
      previousBaseMs: BASE_DELAY_MS,
      baseMs: BASE_DELAY_MS,
    });
    assert.deepEqual(await fetchStats(port), []);
    assert.equal(auditEvents(ctx.audit, "adaptive_backoff_reset").length, 2);
  });

  it("a live-enabled controller (WR-458) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, adaptive: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/adaptive-backoff/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    // Empty patch enables with the construction defaults (WR-458);
    // the resting base is still the queue's baseDelayMs.
    made.server.reviseAdaptiveBackoff!({});
    const res = await req(
      made.port,
      "POST",
      "/adaptive-backoff/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousBaseMs: BASE_DELAY_MS,
      baseMs: BASE_DELAY_MS,
    });
  });

  it("auth/scope/method/validation failures leave the heated base untouched", async () => {
    ctx.flags.down = true;
    await heat(port);
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-backoff/reset",
          { endpoint: EP1 },
          "wrong-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-backoff/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (await req(port, "GET", "/adaptive-backoff/reset", undefined, operatorToken))
        .status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-backoff/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-backoff/reset",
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
          "/adaptive-backoff/reset",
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
          "/adaptive-backoff/reset",
          { endpoint: EP1, tenant: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-backoff/reset", "not json", operatorToken))
        .status,
      400
    );
    assert.equal((await fetchStats(port))[0].baseMs, BASE_DELAY_MS * 4, "nothing reset");
    assert.equal(auditEvents(ctx.audit, "adaptive_backoff_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    reader.flags.down = true;
    await heat(reader.port, undefined, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/adaptive-backoff/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal((await fetchStats(reader.port, readerKey))[0].baseMs, BASE_DELAY_MS * 4);
    assert.equal(auditEvents(reader.audit, "adaptive_backoff_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/adaptive-backoff/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/adaptive-backoff/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/adaptive-backoff/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /adaptive-backoff/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/adaptive-backoff/reset"].get, undefined);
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
