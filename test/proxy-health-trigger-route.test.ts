/**
 * WR-700: operator `POST /proxy-health/trigger` — manually run one
 * outbound proxy health probe round, the action counterpart of the
 * read-only GET /proxy-health snapshot (WR-518).
 *
 * Tests:
 * 1. Proxy health never configured: 404 "proxy health is not
 *    configured", server mount resolves undefined, no trigger audit.
 * 2. Full trigger: results per proxy exact, GET /proxy-health stats
 *    counters move in sync, one proxy_health_round_triggered audit
 *    with probed/ok counts and the operator keyId.
 * 3. Credential-bearing proxy URL: result row userinfo-stripped, no
 *    username/password anywhere in the response or the audit log.
 * 4. Failing proxy: ok:false, consecutiveFailures increments,
 *    proxy_unhealthy audited once, trigger audit counts the failure.
 * 5. Recovery: a manual round after the proxy heals emits
 *    proxy_recovered and clears the streak.
 * 6. All-failure round still audits the trigger (probed 2, ok 0).
 * 7. Configured but nothing tracked: 200 with empty results.
 * 8. Auth/scope/method: bad/missing bearer 403, read key 403, no
 *    credentials 404, non-POST 405 — zero probes throughout.
 * 9. OpenAPI registration: POST-only, admin scope, no request body.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import type { Socket } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { ProxyHealthStats } from "../src/proxy-health.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "proxy-health-trigger-route-relay-key";
const operatorToken = "op-proxy-health-trigger-route-token";
const readerKey = "proxy-health-trigger-reader-key";
const EP_A = "http://127.0.0.1:9921/a";
const EP_B = "http://127.0.0.1:9921/b";
const PROXY_A = "http://127.0.0.1:9911/proxy-a";
const PROXY_B = "http://127.0.0.1:9912/proxy-b";
// Userinfo-bearing twin of PROXY_A: results must carry the stripped
// form only, never the username or password.
const PROXY_A_WITH_USERINFO = "http://alice:hunter2@127.0.0.1:9911/proxy-a";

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
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
  /** Proxy URLs the fake CONNECT probe was asked to dial, in order. */
  dialed: string[];
  setHealthy: (proxyUrl: string, v: boolean) => void;
}

async function spawn(opts: {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  proxyHealth?: boolean;
  proxies?: Record<string, string>;
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "proxy-health-trigger-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const healthy = new Map<string, boolean>();
  const dialed: string[] = [];
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP_A,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    proxies: opts.proxies ?? { [EP_A]: PROXY_A, [EP_B]: PROXY_B },
    ...(opts.proxyHealth === false
      ? {}
      : {
          proxyHealth: {
            // Long interval: no scheduled round can fire mid-test, so
            // every probe counted is a manual one. Threshold 1: one
            // failed manual round marks the proxy unhealthy, one
            // successful round re-admits it.
            intervalMs: 60_000,
            probeTimeoutMs: 5000,
            failureThreshold: 1,
            connect: (proxyUrl: string): Promise<Socket> => {
              dialed.push(proxyUrl);
              if (healthy.get(proxyUrl) === false) {
                return Promise.reject(new Error("TCP connect to proxy failed: ECONNREFUSED"));
              }
              return Promise.resolve({ destroy: () => undefined } as unknown as Socket);
            },
          },
        }),
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return {
    server,
    port,
    audit,
    dialed,
    setHealthy: (proxyUrl, v) => {
      healthy.set(proxyUrl, v);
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

describe("WR-700 POST /proxy-health/trigger operator route", () => {
  let ctx: Spawned;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = await spawn({ operatorToken });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    for (const s of extra.splice(0)) await stop(s);
  });

  async function spawnTracked(
    opts: Parameters<typeof spawn>[0]
  ): Promise<Spawned> {
    const made = await spawn(opts);
    extra.push(made.server as unknown as Server);
    return made;
  }

  async function fetchStats(port: number): Promise<ProxyHealthStats[]> {
    const res = await req(port, "GET", "/proxy-health", undefined, operatorToken);
    assert.equal(res.status, 200);
    return (JSON.parse(res.text) as { stats: ProxyHealthStats[] }).stats;
  }

  it("404s when proxy health is not configured; mount resolves undefined", async () => {
    const made = await spawnTracked({ operatorToken, proxyHealth: false });
    assert.equal(await made.server.triggerProxyHealthRound!(), undefined);
    const res = await req(made.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "proxy health is not configured",
    });
    assert.equal(made.dialed.length, 0);
    assert.equal(auditEvents(made.audit, "proxy_health_round_triggered").length, 0);
  });

  it("full trigger: exact results, stats in sync, one trigger audit with counts", async () => {
    const res = await req(ctx.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { proxyUrl: PROXY_A, ok: true },
        { proxyUrl: PROXY_B, ok: true },
      ],
    });
    assert.deepEqual(ctx.dialed, [PROXY_A, PROXY_B]);
    const stats = await fetchStats(ctx.port);
    assert.deepEqual(
      stats.map((s) => [s.proxyUrl, s.healthy, s.success, s.failure, s.consecutiveFailures]),
      [
        [PROXY_A, true, 1, 0, 0],
        [PROXY_B, true, 1, 0, 0],
      ]
    );
    const triggers = auditEvents(ctx.audit, "proxy_health_round_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].probed, 2);
    assert.equal(triggers[0].ok, 2);
    assert.equal(auditEvents(ctx.audit, "proxy_recovered").length, 0);
    assert.equal(auditEvents(ctx.audit, "proxy_unhealthy").length, 0);
  });

  it("credential-bearing proxyUrl is redacted in results, response, and audit", async () => {
    const made = await spawnTracked({
      operatorToken,
      proxies: { [EP_A]: PROXY_A_WITH_USERINFO },
    });
    const res = await req(made.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [{ proxyUrl: PROXY_A, ok: true }],
    });
    assert.ok(!res.text.includes("alice"), "response carries no proxy username");
    assert.ok(!res.text.includes("hunter2"), "response carries no proxy password");
    // The probe itself still dials the real (credential-bearing) URL.
    assert.deepEqual(made.dialed, [PROXY_A_WITH_USERINFO]);
    const auditText = JSON.stringify(made.audit.readAll());
    assert.ok(!auditText.includes("alice"), "audit carries no proxy username");
    assert.ok(!auditText.includes("hunter2"), "audit carries no proxy password");
    // The programmatic mount redacts the same way.
    assert.deepEqual(await made.server.triggerProxyHealthRound!(), [
      { proxyUrl: PROXY_A, ok: true },
    ]);
  });

  it("failing proxy: ok:false, streak increments, proxy_unhealthy audited", async () => {
    ctx.setHealthy(PROXY_A, false);
    const res = await req(ctx.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { proxyUrl: PROXY_A, ok: false },
        { proxyUrl: PROXY_B, ok: true },
      ],
    });
    const stats = await fetchStats(ctx.port);
    assert.equal(stats[0].healthy, false);
    assert.equal(stats[0].failure, 1);
    assert.equal(stats[0].consecutiveFailures, 1);
    assert.equal(stats[1].success, 1);
    const unhealthy = auditEvents(ctx.audit, "proxy_unhealthy");
    assert.equal(unhealthy.length, 1);
    assert.equal(unhealthy[0].proxyUrl, PROXY_A);
    assert.equal(unhealthy[0].consecutiveFailures, 1);
    const triggers = auditEvents(ctx.audit, "proxy_health_round_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].probed, 2);
    assert.equal(triggers[0].ok, 1);
  });

  it("recovery: manual round after healing emits proxy_recovered, clears streak", async () => {
    ctx.setHealthy(PROXY_A, false);
    await req(ctx.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal((await fetchStats(ctx.port))[0].healthy, false);
    ctx.setHealthy(PROXY_A, true);
    const res = await req(ctx.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { proxyUrl: PROXY_A, ok: true },
        { proxyUrl: PROXY_B, ok: true },
      ],
    });
    const stats = await fetchStats(ctx.port);
    assert.equal(stats[0].healthy, true);
    assert.equal(stats[0].consecutiveFailures, 0);
    const recovered = auditEvents(ctx.audit, "proxy_recovered");
    assert.equal(recovered.length, 1);
    assert.equal(recovered[0].proxyUrl, PROXY_A);
    assert.equal(auditEvents(ctx.audit, "proxy_health_round_triggered").length, 2);
  });

  it("all-failure round still audits the trigger with exact counts", async () => {
    ctx.setHealthy(PROXY_A, false);
    ctx.setHealthy(PROXY_B, false);
    const res = await req(ctx.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { proxyUrl: PROXY_A, ok: false },
        { proxyUrl: PROXY_B, ok: false },
      ],
    });
    const triggers = auditEvents(ctx.audit, "proxy_health_round_triggered");
    assert.equal(triggers.length, 1, "all-failure rounds still audit the trigger");
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].probed, 2);
    assert.equal(triggers[0].ok, 0);
  });

  it("configured with nothing tracked: 200 with empty results", async () => {
    const made = await spawnTracked({ operatorToken, proxies: {} });
    const res = await req(made.port, "POST", "/proxy-health/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { results: [] });
    assert.equal(made.dialed.length, 0);
    const triggers = auditEvents(made.audit, "proxy_health_round_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].probed, 0);
    assert.equal(triggers[0].ok, 0);
  });

  it("auth/scope/method failures run zero probes", async () => {
    // Bad bearer and missing bearer: 403.
    assert.equal(
      (await req(ctx.port, "POST", "/proxy-health/trigger", {}, "wrong-token")).status,
      403
    );
    assert.equal((await req(ctx.port, "POST", "/proxy-health/trigger", {})).status, 403);
    // Non-POST: 405.
    assert.equal(
      (await req(ctx.port, "GET", "/proxy-health/trigger", undefined, operatorToken)).status,
      405
    );
    assert.equal(ctx.dialed.length, 0, "nothing probed");
    assert.equal(auditEvents(ctx.audit, "proxy_health_round_triggered").length, 0);

    // Read-scope key: POST is admin-only (403), still zero probes.
    const reader = await spawnTracked({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    assert.equal(
      (await req(reader.port, "POST", "/proxy-health/trigger", {}, readerKey)).status,
      403
    );
    assert.equal(reader.dialed.length, 0);
    assert.equal(auditEvents(reader.audit, "proxy_health_round_triggered").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawnTracked({});
    assert.equal(
      (await req(plain.port, "POST", "/proxy-health/trigger", {}, operatorToken)).status,
      404
    );
    assert.equal(plain.dialed.length, 0, "still nothing probed");
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/proxy-health/trigger");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.equal(route.requestBody, undefined);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/proxy-health/trigger"]?.post;
    assert.ok(op, "OpenAPI document carries POST /proxy-health/trigger");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/proxy-health/trigger"].get, undefined);
    assert.equal(op.requestBody, undefined);
  });
});
