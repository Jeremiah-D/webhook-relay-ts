import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "circuit-breaker-probe-config-route-relay-key";
const OPERATOR = "op-circuit-breaker-probe-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// config rather than any construction default.
const HALF_OPEN_MAX_IN_FLIGHT = 3;
const HALF_OPEN_RETRY_MS = 2500;
const OVERRIDE_ENDPOINT = "https://payments.example.test/hook";
const SNAPSHOT_KEYS = ["halfOpenMaxInFlight", "halfOpenRetryMs"];
const LIVE_DEFAULTS = {
  halfOpenMaxInFlight: HALF_OPEN_MAX_IN_FLIGHT,
  halfOpenRetryMs: HALF_OPEN_RETRY_MS,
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

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {}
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
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * A relay with the fleet-wide circuit breaker on, unless
 * `circuitBreaker: false` leaves it unconfigured. No event is ever
 * dispatched: the route reads the live defaults only, so no
 * per-endpoint probe state ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    circuitBreaker?: boolean;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
      ...(opts.circuitBreaker === false
        ? {}
        : {
            circuitBreaker: {
              failureThreshold: 7,
              cooldownMs: 45_000,
              tripMode: "error-rate",
              errorRateWindowSize: 30,
              errorRateThreshold: 0.25,
              errorRateMinSamples: 12,
              halfOpenMaxInFlight: HALF_OPEN_MAX_IN_FLIGHT,
              halfOpenRetryMs: HALF_OPEN_RETRY_MS,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-559 GET /circuit-breaker-probe-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "circuit-breaker-probe-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, circuitBreaker: true });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/circuit-breaker-probe-config");
    assert.ok(entry, "registry holds /circuit-breaker-probe-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    // A per-endpoint probe override is configured on purpose: the route
    // must still answer the two fleet-wide defaults only, never the row.
    server.reviseEndpointCircuitProbe(OVERRIDE_ENDPOINT, { halfOpenMaxInFlight: 5 });
    const res = await get(port, "/circuit-breaker-probe-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    const live = server.getCircuitBreakerProbeDefaults!();
    assert.deepEqual(body, {
      halfOpenMaxInFlight: live.halfOpenMaxInFlight,
      halfOpenRetryMs: live.halfOpenRetryMs,
    });
    // The two fields verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.deepEqual(body, LIVE_DEFAULTS);
    // No per-endpoint probe state rows are exposed here (those stay on
    // getCircuitProbes / reviseEndpointCircuitProbe — a separate item).
    assert.ok(!("endpoints" in body), "response carries no per-endpoint rows");
    assert.ok(!("state" in body), "response carries no probe state");
    assert.ok(!res.text.includes(OVERRIDE_ENDPOINT), "response names no override endpoint");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when the circuit breaker is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "circuit-breaker-probe-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getCircuitBreakerProbeDefaults is
      // only mounted once the breaker is configured (startup
      // `circuitBreaker`) or enabled live (WR-455, WR-559 mounts it
      // there too), so an absent getter is the unconfigured signal.
      assert.equal(plain.getCircuitBreakerProbeDefaults, undefined);
      const res = await get(plainPort, "/circuit-breaker-probe-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "circuit breaker is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "circuit-breaker-probe-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, { circuitBreaker: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/circuit-breaker-probe-config", AUTH)).status,
        404
      );
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549/550/551/552/553/554/555/556/557/558 route tests
    // assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/circuit-breaker-probe-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-circuit-breaker-probe-config-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/circuit-breaker-probe-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/circuit-breaker-probe-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/circuit-breaker-probe-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCircuitProbeDefaults revision: new probe knobs", async () => {
    server.reviseCircuitProbeDefaults({ halfOpenMaxInFlight: 4, halfOpenRetryMs: 700 });
    const res = await get(port, "/circuit-breaker-probe-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { ...LIVE_DEFAULTS, halfOpenMaxInFlight: 4, halfOpenRetryMs: 700 });
    const live = server.getCircuitBreakerProbeDefaults!();
    assert.deepEqual(body, {
      halfOpenMaxInFlight: live.halfOpenMaxInFlight,
      halfOpenRetryMs: live.halfOpenRetryMs,
    });
  });

  it("becomes visible after a WR-455 live enable on an unconfigured relay", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "circuit-breaker-probe-config-route-enable-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getCircuitBreakerProbeDefaults, undefined);
      assert.equal(
        (await get(plainPort, "/circuit-breaker-probe-config", AUTH)).status,
        404
      );
      // WR-455: the threshold patch resolves over the built-in defaults
      // (5 / 30000ms / consecutive-failures / 20 / 0.5 / 10); the probe
      // knobs it installs are likewise the built-ins (1 probe in
      // flight, 1000ms retry). WR-559 mounts the probe getter from the
      // same enable path, so the read-back follows the enable.
      plain.reviseCircuitBreakerDefaults({ failureThreshold: 3 });
      assert.ok(plain.getCircuitBreakerProbeDefaults, "enable mounts the getter");
      const res = await get(plainPort, "/circuit-breaker-probe-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        halfOpenMaxInFlight: 1,
        halfOpenRetryMs: 1000,
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/circuit-breaker-probe-config"],
      "openapi.json holds /circuit-breaker-probe-config"
    );
    assert.equal(
      doc.paths["/circuit-breaker-probe-config"].get?.summary,
      "Live circuit breaker probe config"
    );
    assert.equal(doc.paths["/circuit-breaker-probe-config"].post, undefined);
  });
});
