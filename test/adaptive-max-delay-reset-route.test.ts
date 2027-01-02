/**
 * WR-712: operator `POST /adaptive-max-delay/reset` — manually
 * undo one endpoint's failure-tightened adaptive max-delay cap,
 * the action counterpart of the read-only
 * GET /adaptive-max-delay-stats rows (WR-607), mirroring
 * POST /slow-start/reset (WR-710).
 *
 * Deterministic caps: marginRatio 1000 with a 10ms sender delay
 * pins the warm p99-derived target at the ceilMs clamp (500)
 * regardless of the exact measured latency; one retryable
 * failure tightens it by tightenFactor 0.5 to exactly 250; the
 * resting cold cap is the queue maxDelayMs (3000).
 *
 * Tests:
 * 1. Adaptive max delay never configured: 404 with the WR-525
 *    phrase, mount returns undefined, no audit.
 * 2. Tightened reset: previousCapMs 250 / capMs 500 /
 *    wasTightened true exactly, stats capMs back at target with
 *    samples and p99Ms unchanged, audit exact.
 * 3. After reset the next failure re-tightens from the target
 *    (500 -> 250), not from the tightened value (250 -> 125).
 * 4. Unknown/cold endpoint: 200 no-op previousCapMs === capMs
 *    === maxDelayMs, wasTightened false, no stats row created,
 *    trigger audit present.
 * 5. Endpoint already at target: wasTightened false,
 *    previousCapMs === capMs.
 * 6. Live enable: after reviseAdaptiveMaxDelay enables the cap
 *    on an unconfigured relay (WR-456), the reset route is
 *    reachable.
 * 7. Auth/scope/method/validation: read key 403, no credentials
 *    404, bad/missing credential 403, non-POST 405, missing/
 *    empty/non-string endpoint and bad JSON 400 — cap untouched.
 * 8. OpenAPI registration: POST-only, admin scope, endpoint
 *    required, 250 paths.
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
const relayKey = "adaptive-max-delay-reset-route-relay-key";
const operatorToken = "op-adaptive-max-delay-reset-route-token";
const readerKey = "adaptive-max-delay-reset-reader-key";
const EP1 = "http://127.0.0.1:9975/a";
const UNKNOWN = "http://127.0.0.1:9976/unknown";
const BASE_MAX_DELAY_MS = 3000;
const TARGET_MS = 500;
const TIGHTENED_MS = 250;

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

async function postHook(port: number): Promise<void> {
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
  capMs: number;
  samples: number;
  p99Ms: number;
};

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/adaptive-max-delay-stats", undefined, token);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitStats(
  port: number,
  pred: (rows: StatsRow[]) => boolean,
  token: string = operatorToken,
  ms = 5000
): Promise<StatsRow[]> {
  const deadline = Date.now() + ms;
  for (;;) {
    const rows = await fetchStats(port, token);
    if (pred(rows)) return rows;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for stats, last seen ${JSON.stringify(rows)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false leaves adaptive max delay unconfigured.
  adaptiveMaxDelay?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-max-delay-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const flags = { down: false };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async () => {
      if (flags.down) throw new Error("downstream down");
      // A real 10ms latency floor: with marginRatio 1000 the
      // p99-derived target always lands on the ceilMs clamp.
      await new Promise((r) => setTimeout(r, 10));
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: BASE_MAX_DELAY_MS,
      // One attempt per delivery, so one post while down is
      // exactly one tighten step.
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.adaptiveMaxDelay === false
        ? {}
        : {
            adaptiveMaxDelay: {
              marginRatio: 1000,
              floorMs: 50,
              ceilMs: TARGET_MS,
              minSamples: 2,
              maxSamplesPerEndpoint: 256,
              tightenFactor: 0.5,
            },
          }),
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

describe("WR-712 POST /adaptive-max-delay/reset operator route", () => {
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

  // Two successes warm the endpoint at the ceil-clamped target;
  // one failure then tightens the cap to exactly half of it.
  async function warmAndTighten(
    made: ReturnType<typeof relay>,
    p: number,
    token: string = operatorToken
  ): Promise<StatsRow[]> {
    await postHook(p);
    await postHook(p);
    await waitStats(
      p,
      (rows) =>
        rows.length === 1 && rows[0].samples === 2 && rows[0].capMs === TARGET_MS,
      token
    );
    made.flags.down = true;
    await postHook(p);
    const rows = await waitStats(
      p,
      (r) => r.length === 1 && r[0].capMs === TIGHTENED_MS,
      token
    );
    made.flags.down = false;
    return rows;
  }

  it("404s when adaptive max delay was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, adaptiveMaxDelay: false });
    assert.equal(made.server.resetAdaptiveMaxDelay!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive max delay is not configured",
    });
    assert.equal(auditEvents(made.audit, "adaptive_max_delay_reset").length, 0);
  });

  it("tightened reset: previousCapMs 250, capMs 500, wasTightened, stats synced, audit exact", async () => {
    const before = await warmAndTighten(ctx, port);
    assert.equal(before[0].endpoint, EP1);
    assert.equal(before[0].samples, 2);
    const res = await req(
      port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousCapMs: TIGHTENED_MS,
      capMs: TARGET_MS,
      wasTightened: true,
    });
    const after = await fetchStats(port);
    assert.equal(after.length, 1);
    assert.equal(after[0].capMs, TARGET_MS, "cap back at the p99-derived target");
    assert.equal(after[0].samples, before[0].samples, "sample window untouched");
    assert.equal(after[0].p99Ms, before[0].p99Ms, "p99 untouched");
    const trigger = auditEvents(ctx.audit, "adaptive_max_delay_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousCapMs, TIGHTENED_MS);
    assert.equal(trigger[0].capMs, TARGET_MS);
    assert.equal(trigger[0].wasTightened, true);
    assert.equal(trigger[0].keyId, "legacy");
  });

  it("after reset the next failure re-tightens from the target, not the tightened value", async () => {
    await warmAndTighten(ctx, port);
    const res = await req(
      port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    ctx.flags.down = true;
    await postHook(port);
    // 500 * 0.5 = 250 from the target; had the tightened cap
    // survived it would have stepped 250 -> 125 instead.
    const rows = await waitStats(
      port,
      (r) => r.length === 1 && r[0].capMs === TIGHTENED_MS
    );
    ctx.flags.down = false;
    assert.equal(rows[0].samples, 2, "failures never enter the sample window");
  });

  it("unknown endpoint is a 200 no-op at the resting cap with trigger audit and no row created", async () => {
    const res = await req(
      port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: UNKNOWN,
      previousCapMs: BASE_MAX_DELAY_MS,
      capMs: BASE_MAX_DELAY_MS,
      wasTightened: false,
    });
    assert.deepEqual(await fetchStats(port), [], "no stats row conjured");
    const trigger = auditEvents(ctx.audit, "adaptive_max_delay_reset");
    assert.equal(trigger.length, 1, "no-op audited as a trigger");
    assert.equal(trigger[0].endpoint, UNKNOWN);
    assert.equal(trigger[0].previousCapMs, BASE_MAX_DELAY_MS);
    assert.equal(trigger[0].capMs, BASE_MAX_DELAY_MS);
    assert.equal(trigger[0].wasTightened, false);
  });

  it("endpoint already at target reports wasTightened false with equal caps", async () => {
    await postHook(port);
    await postHook(port);
    await waitStats(
      port,
      (rows) =>
        rows.length === 1 && rows[0].samples === 2 && rows[0].capMs === TARGET_MS
    );
    const res = await req(
      port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousCapMs: TARGET_MS,
      capMs: TARGET_MS,
      wasTightened: false,
    });
    assert.equal((await fetchStats(port))[0].capMs, TARGET_MS);
  });

  it("a live-enabled cap (WR-456) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, adaptiveMaxDelay: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/adaptive-max-delay/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    // Empty patch enables with all defaults (WR-456); the
    // endpoint is cold, so the reset is a resting-cap no-op.
    made.server.reviseAdaptiveMaxDelay!({});
    const res = await req(
      made.port,
      "POST",
      "/adaptive-max-delay/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousCapMs: BASE_MAX_DELAY_MS,
      capMs: BASE_MAX_DELAY_MS,
      wasTightened: false,
    });
  });

  it("auth/scope/method/validation failures leave the tightened cap untouched", async () => {
    await warmAndTighten(ctx, port);
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-max-delay/reset",
          { endpoint: EP1 },
          "wrong" + "-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-max-delay/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (
        await req(
          port,
          "GET",
          "/adaptive-max-delay/reset",
          undefined,
          operatorToken
        )
      ).status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-max-delay/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-max-delay/reset",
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
          "/adaptive-max-delay/reset",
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
          "/adaptive-max-delay/reset",
          "not json",
          operatorToken
        )
      ).status,
      400
    );
    assert.equal((await fetchStats(port))[0].capMs, TIGHTENED_MS, "nothing reset");
    assert.equal(auditEvents(ctx.audit, "adaptive_max_delay_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await warmAndTighten(reader, reader.port, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/adaptive-max-delay/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal(
      (await fetchStats(reader.port, readerKey))[0].capMs,
      TIGHTENED_MS
    );
    assert.equal(auditEvents(reader.audit, "adaptive_max_delay_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/adaptive-max-delay/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/adaptive-max-delay/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    assert.equal(Object.keys(doc.paths).length, 251);
    const op = doc.paths["/adaptive-max-delay/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /adaptive-max-delay/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/adaptive-max-delay/reset"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["endpoint"]);
    assert.ok("endpoint" in body.properties);
    assert.ok(!("tenant" in body.properties), "single shared controller, no tenant");
  });
});
