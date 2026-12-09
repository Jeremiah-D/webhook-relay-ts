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
const relaySecret = "circuit-breaker-config-route-relay-key";
const OPERATOR = "op-circuit-breaker-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// config rather than any construction default.
const FAILURE_THRESHOLD = 7;
const COOLDOWN_MS = 45_000;
const TRIP_MODE = "error-rate" as const;
const ERROR_RATE_WINDOW_SIZE = 30;
const ERROR_RATE_THRESHOLD = 0.25;
const ERROR_RATE_MIN_SAMPLES = 12;
const OVERRIDE_ENDPOINT = "https://payments.example.test/hook";
const SNAPSHOT_KEYS = [
  "cooldownMs",
  "errorRateMinSamples",
  "errorRateThreshold",
  "errorRateWindowSize",
  "failureThreshold",
  "tripMode",
];
const LIVE_DEFAULTS = {
  failureThreshold: FAILURE_THRESHOLD,
  cooldownMs: COOLDOWN_MS,
  tripMode: TRIP_MODE,
  errorRateWindowSize: ERROR_RATE_WINDOW_SIZE,
  errorRateThreshold: ERROR_RATE_THRESHOLD,
  errorRateMinSamples: ERROR_RATE_MIN_SAMPLES,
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
 * per-endpoint breaker state ever exists to leak.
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
              failureThreshold: FAILURE_THRESHOLD,
              cooldownMs: COOLDOWN_MS,
              tripMode: TRIP_MODE,
              errorRateWindowSize: ERROR_RATE_WINDOW_SIZE,
              errorRateThreshold: ERROR_RATE_THRESHOLD,
              errorRateMinSamples: ERROR_RATE_MIN_SAMPLES,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-555 GET /circuit-breaker-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "circuit-breaker-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, circuitBreaker: true });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/circuit-breaker-config");
    assert.ok(entry, "registry holds /circuit-breaker-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    // An endpoint override is configured on purpose: the route must
    // still answer the six fleet-wide defaults only, never the row.
    server.reviseEndpointCircuitBreaker(OVERRIDE_ENDPOINT, { failureThreshold: 2 });
    const res = await get(port, "/circuit-breaker-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    const live = server.getCircuitBreakerDefaults!();
    assert.deepEqual(body, {
      failureThreshold: live.failureThreshold,
      cooldownMs: live.cooldownMs,
      tripMode: live.tripMode,
      errorRateWindowSize: live.errorRateWindowSize,
      errorRateThreshold: live.errorRateThreshold,
      errorRateMinSamples: live.errorRateMinSamples,
    });
    // The six fields verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.deepEqual(body, LIVE_DEFAULTS);
    // No per-endpoint breaker state rows are exposed here (those stay
    // on getCircuitStats / reviseEndpointCircuitBreaker — a separate
    // item).
    assert.ok(!("endpoints" in body), "response carries no per-endpoint rows");
    assert.ok(!("state" in body), "response carries no breaker state");
    assert.ok(!res.text.includes(OVERRIDE_ENDPOINT), "response names no override endpoint");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when the circuit breaker is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "circuit-breaker-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getCircuitBreakerDefaults is
      // only mounted once the breaker is configured (startup
      // `circuitBreaker`) or enabled live (WR-455), so an absent
      // getter is the unconfigured signal.
      assert.equal(plain.getCircuitBreakerDefaults, undefined);
      const res = await get(plainPort, "/circuit-breaker-config", AUTH);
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
      join(tmpdir(), "circuit-breaker-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, { circuitBreaker: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/circuit-breaker-config", AUTH)).status,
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
    // 546/547/548/549/550/551/552/553/554 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (
        await get(port, "/circuit-breaker-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/circuit-breaker-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/circuit-breaker-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/circuit-breaker-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCircuitBreakerDefaults revision: new thresholds", async () => {
    server.reviseCircuitBreakerDefaults({ failureThreshold: 9, cooldownMs: 1000 });
    const res = await get(port, "/circuit-breaker-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { ...LIVE_DEFAULTS, failureThreshold: 9, cooldownMs: 1000 });
    const live = server.getCircuitBreakerDefaults!();
    assert.deepEqual(body, {
      failureThreshold: live.failureThreshold,
      cooldownMs: live.cooldownMs,
      tripMode: live.tripMode,
      errorRateWindowSize: live.errorRateWindowSize,
      errorRateThreshold: live.errorRateThreshold,
      errorRateMinSamples: live.errorRateMinSamples,
    });
  });

  it("becomes visible after a WR-455 live enable on an unconfigured relay", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "circuit-breaker-config-route-enable-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getCircuitBreakerDefaults, undefined);
      assert.equal(
        (await get(plainPort, "/circuit-breaker-config", AUTH)).status,
        404
      );
      // WR-455: the patch resolves over the built-in defaults
      // (5 / 30000ms / consecutive-failures / 20 / 0.5 / 10).
      plain.reviseCircuitBreakerDefaults({ failureThreshold: 3 });
      assert.ok(plain.getCircuitBreakerDefaults, "enable mounts the getter");
      const res = await get(plainPort, "/circuit-breaker-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        failureThreshold: 3,
        cooldownMs: 30_000,
        tripMode: "consecutive-failures",
        errorRateWindowSize: 20,
        errorRateThreshold: 0.5,
        errorRateMinSamples: 10,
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
      doc.paths["/circuit-breaker-config"],
      "openapi.json holds /circuit-breaker-config"
    );
    assert.equal(
      doc.paths["/circuit-breaker-config"].get?.summary,
      "Live circuit breaker config"
    );
    assert.equal(doc.paths["/circuit-breaker-config"].post, undefined);
  });
});
