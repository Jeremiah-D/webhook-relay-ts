/**
 * WR-707: operator `POST /adaptive-concurrency/reset` — manually reset
 * one (tenant, endpoint) adaptive concurrency limit back to
 * initialLimit, the action counterpart of the read-only
 * GET /adaptive-concurrency-stats rows (WR-608), mirroring
 * POST /circuit-breaker/reset (WR-705).
 *
 * Tests:
 * 1. Adaptive concurrency never configured: 404 with the WR-608
 *    phrase, mount returns undefined, no audit.
 * 2. Congested endpoint: a failing full window cuts the limit 4 -> 2,
 *    reset answers previousLimit 2 / limit 4 exactly, the stats row
 *    disappears, and the adaptive_concurrency_reset trigger audit is
 *    exact.
 * 3. Delivery gate: after the reset, initialLimit (4) concurrent
 *    deliveries are admitted at once against a held sender — the
 *    pre-reset cap of 2 no longer gates.
 * 4. Unknown endpoint: 200 no-op previousLimit === limit ===
 *    initialLimit, no stats row created, trigger audit present.
 * 5. Window outcomes clear with the limit: pre-reset partial-window
 *    failures do not carry over, so fresh failures count from an
 *    empty window and do not immediately re-shrink.
 * 6. Tenant isolation: resetting tenant acme leaves tenant globex
 *    shrunk.
 * 7. Repeated reset: the second reset is a no-op with
 *    previousLimit === limit.
 * 8. Live enable: after reviseAdaptiveConcurrency enables the
 *    controller on an unconfigured relay (WR-459), the reset route
 *    is reachable.
 * 9. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing credential 403, non-POST 405, missing/empty/
 *    non-string endpoint, bad tenant and bad JSON 400 — state
 *    untouched.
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
const relayKey = "adaptive-concurrency-reset-route-relay-key";
const operatorToken = "op-adaptive-concurrency-reset-route-token";
const readerKey = "adaptive-concurrency-reset-reader-key";
const EP1 = "http://127.0.0.1:9965/a";
const UNKNOWN = "http://127.0.0.1:9971/unknown";
// Non-default knobs (the WR-608 stats-route shape): a congested full
// window cuts the limit 4 -> 2 (x decreaseFactor), a healthy one
// lifts it by increaseStep, and rows echo windowSize 3 exactly.
const KNOBS = {
  minLimit: 1,
  maxLimit: 64,
  initialLimit: 4,
  increaseStep: 1,
  decreaseFactor: 0.5,
  failureRateThreshold: 0.5,
  windowSize: 3,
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
  limit: number;
  windowOutcomes: number;
  windowFailures: number;
  windowSize: number;
};

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/adaptive-concurrency-stats", undefined, token);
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
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ tenantId?: string }> = [];
  const flags = {
    down: false,
    downFor: new Set<string>(),
    hold: false,
    releases: [] as Array<() => void>,
  };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { tenantId?: string }) => {
      attempts.push({ tenantId: item.tenantId });
      if (flags.hold) {
        await new Promise<void>((resolve) => {
          flags.releases.push(resolve);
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
      ...(opts.adaptive === false ? {} : { adaptiveConcurrency: { ...KNOBS } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    attempts,
    flags,
    releaseAll() {
      flags.hold = false;
      for (const release of flags.releases.splice(0)) release();
    },
  };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-707 POST /adaptive-concurrency/reset operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.releaseAll();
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

  // One congested full window (windowSize failing deliveries) cuts
  // the limit 4 -> 2 and clears the window.
  async function shrink(
    p: number,
    tenant?: string,
    token: string = operatorToken
  ): Promise<void> {
    for (let i = 0; i < KNOBS.windowSize; i++) await postHook(p, { tenant });
    await waitFor(
      () => fetchStats(p, token),
      (s) =>
        s.some(
          (r) =>
            r.limit === 2 &&
            r.windowOutcomes === 0 &&
            (tenant === undefined ? r.tenant === undefined : r.tenant === tenant)
        )
    );
  }

  it("404s when adaptive concurrency was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, adaptive: false });
    assert.equal(made.server.resetAdaptiveConcurrency!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive concurrency is not configured",
    });
    assert.equal(auditEvents(made.audit, "adaptive_concurrency_reset").length, 0);
  });

  it("congested reset: previousLimit 2, limit 4, stats row gone, audit exact", async () => {
    ctx.flags.down = true;
    await shrink(port);
    const res = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousLimit: 2,
      limit: KNOBS.initialLimit,
    });
    assert.deepEqual(await fetchStats(port), [], "adapted state forgotten");
    const trigger = auditEvents(ctx.audit, "adaptive_concurrency_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousLimit, 2);
    assert.equal(trigger[0].limit, KNOBS.initialLimit);
    assert.equal(trigger[0].keyId, "legacy");
    assert.ok(!("tenant" in trigger[0]));
  });

  it("after reset the delivery gate admits initialLimit concurrent deliveries", async () => {
    ctx.flags.down = true;
    await shrink(port);
    const res = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    // Downstream repaired but slow: hold every sender call. The
    // pre-reset cap was 2; initialLimit is 4, so four concurrent
    // deliveries must all be admitted at once.
    ctx.flags.down = false;
    ctx.flags.hold = true;
    const before = ctx.attempts.length;
    for (let i = 0; i < KNOBS.initialLimit; i++) await postHook(port);
    await waitFor(() => ctx.attempts.length, (n) => n === before + KNOBS.initialLimit);
    ctx.releaseAll();
    // The four successes evaluate one healthy window (limit 4 -> 5)
    // and leave one outcome in the next window.
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0].windowOutcomes === 1
    );
    assert.equal(stats[0].limit, KNOBS.initialLimit + KNOBS.increaseStep);
    assert.equal(stats[0].windowFailures, 0);
  });

  it("unknown endpoint is a 200 no-op with trigger audit and no row created", async () => {
    const res = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: UNKNOWN,
      previousLimit: KNOBS.initialLimit,
      limit: KNOBS.initialLimit,
    });
    assert.deepEqual(await fetchStats(port), [], "no stats row conjured");
    const trigger = auditEvents(ctx.audit, "adaptive_concurrency_reset");
    assert.equal(trigger.length, 1, "no-op audited as a trigger");
    assert.equal(trigger[0].endpoint, UNKNOWN);
    assert.equal(trigger[0].previousLimit, KNOBS.initialLimit);
    assert.equal(trigger[0].limit, KNOBS.initialLimit);
  });

  it("window outcomes clear with the limit; fresh failures count from empty", async () => {
    ctx.flags.down = true;
    await shrink(port);
    // Two more failures sit in a partial window (2 of 3).
    await postHook(port);
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0].windowOutcomes === 2 && s[0].windowFailures === 2
    );
    const res = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousLimit: 2,
      limit: KNOBS.initialLimit,
    });
    // Two fresh failures: had the partial window carried over, the
    // first would have completed a congested window and re-shrunk
    // the limit. From an empty window they only fill 2 of 3.
    await postHook(port);
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0].windowOutcomes === 2
    );
    assert.equal(stats[0].limit, KNOBS.initialLimit, "no immediate re-shrink");
    assert.equal(stats[0].windowFailures, 2);
  });

  it("tenant isolation: resetting acme leaves globex shrunk", async () => {
    ctx.flags.downFor.add("acme");
    ctx.flags.downFor.add("globex");
    await shrink(port, "acme");
    await shrink(port, "globex");
    const res = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1, tenant: "acme" },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      tenant: "acme",
      previousLimit: 2,
      limit: KNOBS.initialLimit,
    });
    const stats = await fetchStats(port);
    assert.equal(stats.find((r) => r.tenant === "acme"), undefined, "acme row gone");
    assert.equal(stats.find((r) => r.tenant === "globex")?.limit, 2, "globex untouched");
    const trigger = auditEvents(ctx.audit, "adaptive_concurrency_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].tenant, "acme");
  });

  it("repeated reset: the second reset reports previousLimit === limit", async () => {
    ctx.flags.down = true;
    await shrink(port);
    const first = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.deepEqual(JSON.parse(first.text), {
      endpoint: EP1,
      previousLimit: 2,
      limit: KNOBS.initialLimit,
    });
    const second = await req(
      port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      endpoint: EP1,
      previousLimit: KNOBS.initialLimit,
      limit: KNOBS.initialLimit,
    });
    assert.deepEqual(await fetchStats(port), []);
    assert.equal(auditEvents(ctx.audit, "adaptive_concurrency_reset").length, 2);
  });

  it("a live-enabled controller (WR-459) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, adaptive: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/adaptive-concurrency/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    // Explicit finite knobs: the WR-459 defaults take initialLimit
    // from the (here unbounded) fixed cap.
    made.server.reviseAdaptiveConcurrency!({
      maxLimit: KNOBS.maxLimit,
      initialLimit: KNOBS.initialLimit,
      windowSize: KNOBS.windowSize,
    });
    const res = await req(
      made.port,
      "POST",
      "/adaptive-concurrency/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousLimit: KNOBS.initialLimit,
      limit: KNOBS.initialLimit,
    });
  });

  it("auth/scope/method/validation failures leave the shrunk limit untouched", async () => {
    ctx.flags.down = true;
    await shrink(port);
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-concurrency/reset",
          { endpoint: EP1 },
          "wrong-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-concurrency/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (await req(port, "GET", "/adaptive-concurrency/reset", undefined, operatorToken))
        .status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-concurrency/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-concurrency/reset",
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
          "/adaptive-concurrency/reset",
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
          "/adaptive-concurrency/reset",
          { endpoint: EP1, tenant: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-concurrency/reset", "not json", operatorToken))
        .status,
      400
    );
    assert.equal((await fetchStats(port))[0].limit, 2, "nothing reset");
    assert.equal(auditEvents(ctx.audit, "adaptive_concurrency_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    reader.flags.down = true;
    await shrink(reader.port, undefined, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/adaptive-concurrency/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal((await fetchStats(reader.port, readerKey))[0].limit, 2);
    assert.equal(auditEvents(reader.audit, "adaptive_concurrency_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/adaptive-concurrency/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/adaptive-concurrency/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/adaptive-concurrency/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /adaptive-concurrency/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/adaptive-concurrency/reset"].get, undefined);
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
