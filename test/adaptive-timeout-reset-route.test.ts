/**
 * WR-714: operator `POST /adaptive-timeout/reset` — manually
 * clear one endpoint's spike-polluted adaptive-timeout rolling
 * samples so its per-attempt cap returns to the cold-start
 * baseTimeoutMs, the action counterpart of the read-only
 * GET /adaptive-timeout-stats rows (WR-606), mirroring
 * POST /adaptive-max-delay/reset (WR-712).
 *
 * Deterministic caps: marginRatio 1000 with a 10ms sender delay
 * pins the warm p99-derived cap at the maxTimeoutMs clamp
 * (5000) regardless of the exact measured latency; the
 * cold-start cap is baseTimeoutMs (1000).
 *
 * Tests:
 * 1. Adaptive timeout never configured: 404 with the WR-524
 *    phrase, mount returns undefined, no audit.
 * 2. Polluted reset: previousTimeoutMs 5000 / timeoutMs 1000 /
 *    clearedSamples 2 exactly, stats row gone, audit exact.
 * 3. Unknown/cold endpoint: 200 no-op previousTimeoutMs ===
 *    timeoutMs === baseTimeoutMs, clearedSamples 0, no stats
 *    row created, trigger audit present.
 * 4. Repeat reset: the second reset clears 0 samples.
 * 5. After reset new deliveries re-sample from an empty window
 *    and the cap re-derives once minSamples land (the guard is
 *    reset, never disabled).
 * 6. Controller level: another endpoint's samples are
 *    untouched, an in-flight accepted clock still samples after
 *    the clear, and LatencyTracker.clearEndpointSamples on an
 *    unknown endpoint returns 0 creating no row.
 * 7. Live enable: after reviseAdaptiveTimeout enables the
 *    timeout on an unconfigured relay (WR-452), the reset route
 *    is reachable.
 * 8. Auth/scope/method/validation: read key 403, no credentials
 *    404, bad/missing credential 403, non-POST 405, missing/
 *    empty/non-string endpoint and bad JSON 400 — samples
 *    untouched.
 * 9. OpenAPI registration: POST-only, admin scope, endpoint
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
import { AdaptiveTimeout } from "../src/adaptive-timeout.ts";
import { LatencyTracker } from "../src/latency.ts";
import type { Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "adaptive-timeout-reset-route-relay-key";
const operatorToken = "op-adaptive-timeout-reset-route-token";
const readerKey = "adaptive-timeout-reset-reader-key";
const EP1 = "http://127.0.0.1:9977/a";
const UNKNOWN = "http://127.0.0.1:9978/unknown";
const BASE_TIMEOUT_MS = 1000;
const POLLUTED_MS = 5000;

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
  timeoutMs: number;
  samples: number;
  p99Ms: number;
};

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/adaptive-timeout-stats", undefined, token);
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
  // false leaves adaptive timeout unconfigured.
  adaptiveTimeout?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-timeout-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async () => {
      // A real 10ms latency floor: with marginRatio 1000 the
      // p99-derived cap always lands on the maxTimeoutMs clamp.
      await new Promise((r) => setTimeout(r, 10));
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 3000,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.adaptiveTimeout === false
        ? {}
        : {
            adaptiveTimeout: {
              baseTimeoutMs: BASE_TIMEOUT_MS,
              marginRatio: 1000,
              minTimeoutMs: 100,
              maxTimeoutMs: POLLUTED_MS,
              minSamples: 2,
              maxSamplesPerEndpoint: 256,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-714 POST /adaptive-timeout/reset operator route", () => {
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

  // Two successes warm the endpoint at the clamp-pinned cap.
  async function warm(
    p: number,
    token: string = operatorToken
  ): Promise<StatsRow[]> {
    await postHook(p);
    await postHook(p);
    return waitStats(
      p,
      (rows) =>
        rows.length === 1 && rows[0].samples === 2 && rows[0].timeoutMs === POLLUTED_MS,
      token
    );
  }

  it("404s when adaptive timeout was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, adaptiveTimeout: false });
    assert.equal(made.server.resetAdaptiveTimeout!(EP1), undefined);
    const res = await req(
      made.port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive timeout is not configured",
    });
    assert.equal(auditEvents(made.audit, "adaptive_timeout_reset").length, 0);
  });

  it("polluted reset: previousTimeoutMs 5000, timeoutMs back at base, samples cleared, audit exact", async () => {
    const before = await warm(port);
    assert.equal(before[0].endpoint, EP1);
    const res = await req(
      port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousTimeoutMs: POLLUTED_MS,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 2,
    });
    assert.deepEqual(await fetchStats(port), [], "stats row gone with the samples");
    const trigger = auditEvents(ctx.audit, "adaptive_timeout_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP1);
    assert.equal(trigger[0].previousTimeoutMs, POLLUTED_MS);
    assert.equal(trigger[0].timeoutMs, BASE_TIMEOUT_MS);
    assert.equal(trigger[0].clearedSamples, 2);
    assert.equal(trigger[0].keyId, "legacy");
  });

  it("unknown endpoint is a 200 no-op at baseTimeoutMs with trigger audit and no row created", async () => {
    const res = await req(
      port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: UNKNOWN,
      previousTimeoutMs: BASE_TIMEOUT_MS,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 0,
    });
    assert.deepEqual(await fetchStats(port), [], "no stats row conjured");
    const trigger = auditEvents(ctx.audit, "adaptive_timeout_reset");
    assert.equal(trigger.length, 1, "no-op audited as a trigger");
    assert.equal(trigger[0].endpoint, UNKNOWN);
    assert.equal(trigger[0].previousTimeoutMs, BASE_TIMEOUT_MS);
    assert.equal(trigger[0].timeoutMs, BASE_TIMEOUT_MS);
    assert.equal(trigger[0].clearedSamples, 0);
    assert.equal(trigger[0].keyId, "legacy");
  });

  it("repeat reset: the second reset clears zero samples", async () => {
    await warm(port);
    const first = await req(
      port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(JSON.parse(first.text).clearedSamples, 2);
    const second = await req(
      port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      endpoint: EP1,
      previousTimeoutMs: BASE_TIMEOUT_MS,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 0,
    });
    assert.equal(auditEvents(ctx.audit, "adaptive_timeout_reset").length, 2);
  });

  it("after reset new deliveries re-sample and the cap re-derives at minSamples", async () => {
    await warm(port);
    await req(port, "POST", "/adaptive-timeout/reset", { endpoint: EP1 }, operatorToken);
    assert.deepEqual(await fetchStats(port), []);
    await postHook(port);
    const cold = await waitStats(
      port,
      (rows) => rows.length === 1 && rows[0].samples === 1
    );
    assert.equal(cold[0].timeoutMs, BASE_TIMEOUT_MS, "one sample is still cold");
    await postHook(port);
    const warmAgain = await waitStats(
      port,
      (rows) =>
        rows.length === 1 && rows[0].samples === 2 && rows[0].timeoutMs === POLLUTED_MS
    );
    assert.equal(warmAgain[0].endpoint, EP1, "guard re-derives, never disabled");
  });

  it("controller: other endpoint untouched, in-flight clock still samples, unknown clear is 0", () => {
    let now = 0;
    const at = new AdaptiveTimeout({
      baseTimeoutMs: BASE_TIMEOUT_MS,
      marginRatio: 0,
      minTimeoutMs: 100,
      maxTimeoutMs: 10000,
      minSamples: 2,
      now: () => now,
    });
    const ep2 = "http://127.0.0.1:9979/b";
    // EP1: two 400ms samples -> cap 400. EP2: two 200ms -> 200.
    at.recordAccepted("a1");
    now = 400;
    at.recordDelivered("a1", EP1);
    at.recordAccepted("a2");
    now = 800;
    at.recordDelivered("a2", EP1);
    at.recordAccepted("b1");
    now = 1000;
    at.recordDelivered("b1", ep2);
    at.recordAccepted("b2");
    now = 1200;
    at.recordDelivered("b2", ep2);
    assert.equal(at.timeoutFor(EP1), 400);
    assert.equal(at.timeoutFor(ep2), 200);
    // In-flight EP1 delivery accepted before the reset.
    at.recordAccepted("c1");
    assert.deepEqual(at.reset(EP1), {
      previousTimeoutMs: 400,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 2,
    });
    assert.equal(at.timeoutFor(ep2), 200, "other endpoint untouched");
    assert.deepEqual(
      at.stats().map((r) => [r.endpoint, r.samples]),
      [[ep2, 2]]
    );
    // The in-flight clock survived the clear and samples on delivery.
    now = 1500;
    at.recordDelivered("c1", EP1);
    const ep1Row = at.stats().find((r) => r.endpoint === EP1);
    assert.equal(ep1Row?.samples, 1);
    assert.equal(ep1Row?.timeoutMs, BASE_TIMEOUT_MS, "still cold below minSamples");
    // Unknown endpoint: no-op, no row.
    assert.deepEqual(at.reset(UNKNOWN), {
      previousTimeoutMs: BASE_TIMEOUT_MS,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 0,
    });
    assert.ok(!at.stats().some((r) => r.endpoint === UNKNOWN));

    const tracker = new LatencyTracker({ sloMs: 1000, now: () => now });
    assert.equal(tracker.clearEndpointSamples(UNKNOWN), 0);
    assert.deepEqual(tracker.stats(), [], "unknown clear creates no row");
  });

  it("a live-enabled timeout (WR-452) makes the reset route reachable", async () => {
    const made = await spawn({ operatorToken, adaptiveTimeout: false });
    assert.equal(
      (
        await req(
          made.port,
          "POST",
          "/adaptive-timeout/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
    made.server.reviseAdaptiveTimeout!({ baseTimeoutMs: BASE_TIMEOUT_MS });
    const res = await req(
      made.port,
      "POST",
      "/adaptive-timeout/reset",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP1,
      previousTimeoutMs: BASE_TIMEOUT_MS,
      timeoutMs: BASE_TIMEOUT_MS,
      clearedSamples: 0,
    });
  });

  it("auth/scope/method/validation failures leave the samples untouched", async () => {
    await warm(port);
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-timeout/reset",
          { endpoint: EP1 },
          "wrong" + "-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-timeout/reset", { endpoint: EP1 })).status,
      403
    );
    assert.equal(
      (
        await req(
          port,
          "GET",
          "/adaptive-timeout/reset",
          undefined,
          operatorToken
        )
      ).status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/adaptive-timeout/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/adaptive-timeout/reset",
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
          "/adaptive-timeout/reset",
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
          "/adaptive-timeout/reset",
          "not json",
          operatorToken
        )
      ).status,
      400
    );
    const rows = await fetchStats(port);
    assert.equal(rows[0].timeoutMs, POLLUTED_MS, "nothing reset");
    assert.equal(rows[0].samples, 2);
    assert.equal(auditEvents(ctx.audit, "adaptive_timeout_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await warm(reader.port, readerKey);
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/adaptive-timeout/reset",
          { endpoint: EP1 },
          readerKey
        )
      ).status,
      403
    );
    assert.equal(
      (await fetchStats(reader.port, readerKey))[0].timeoutMs,
      POLLUTED_MS
    );
    assert.equal(auditEvents(reader.audit, "adaptive_timeout_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/adaptive-timeout/reset",
          { endpoint: EP1 },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/adaptive-timeout/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    assert.equal(Object.keys(doc.paths).length, 252);
    const op = doc.paths["/adaptive-timeout/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /adaptive-timeout/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/adaptive-timeout/reset"].get, undefined);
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
