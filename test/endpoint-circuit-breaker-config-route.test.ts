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
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "endpoint-circuit-breaker-config-route-relay-key";
const OPERATOR = "op-endpoint-circuit-breaker-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9933/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// config rather than any construction default (same six fields as the
// WR-555 fleet-wide defaults test).
const FAILURE_THRESHOLD = 7;
const COOLDOWN_MS = 45_000;
const TRIP_MODE = "error-rate" as const;
const ERROR_RATE_WINDOW_SIZE = 30;
const ERROR_RATE_THRESHOLD = 0.25;
const ERROR_RATE_MIN_SAMPLES = 12;
const EP_A_FAILURE_THRESHOLD = 3;
const NEW_COOLDOWN_MS = 1000;
const EP_B_FAILURE_THRESHOLD = 2;
const ACME_FAILURE_THRESHOLD = 2;
const LIVE_DEFAULTS = {
  failureThreshold: FAILURE_THRESHOLD,
  cooldownMs: COOLDOWN_MS,
  tripMode: TRIP_MODE,
  errorRateWindowSize: ERROR_RATE_WINDOW_SIZE,
  errorRateThreshold: ERROR_RATE_THRESHOLD,
  errorRateMinSamples: ERROR_RATE_MIN_SAMPLES,
};
const EP_A_THRESHOLDS = {
  ...LIVE_DEFAULTS,
  failureThreshold: EP_A_FAILURE_THRESHOLD,
};
const THRESHOLD_KEYS = [
  "cooldownMs",
  "errorRateMinSamples",
  "errorRateThreshold",
  "errorRateWindowSize",
  "failureThreshold",
  "tripMode",
];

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
 * A relay with the per-endpoint circuit breaker on (six-field
 * defaults, EP_A overridden to a 3-failure threshold via the
 * programmatic revise), unless `circuitBreaker: false` leaves it
 * unconfigured. No event is ever dispatched: the route reads the
 * live config only, so no per-endpoint breaker state ever exists to
 * leak.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; circuitBreaker?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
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
  if (opts.circuitBreaker !== false) {
    server.reviseEndpointCircuitBreaker(EP_A, {
      failureThreshold: EP_A_FAILURE_THRESHOLD,
    });
  }
  return server;
}

describe("WR-567 GET /endpoint-circuit-breaker-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-circuit-breaker-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-circuit-breaker-config");
    assert.ok(entry, "registry holds /endpoint-circuit-breaker-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/endpoint-circuit-breaker-config", AUTH);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(port, "/endpoint-circuit-breaker-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact thresholds + overridden snapshot for an overridden endpoint", async () => {
    const res = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      thresholds: EP_A_THRESHOLDS,
      overridden: true,
    });
    assert.deepEqual(server.getEndpointCircuitBreaker!(EP_A), {
      thresholds: EP_A_THRESHOLDS,
      overridden: true,
    });
    // The snapshot carries exactly two top-level keys, and the
    // thresholds object exactly the six fields — no per-endpoint
    // breaker live state (open/half_open/closed, openedAtMs) rows.
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ["overridden", "thresholds"]);
    assert.deepEqual(
      Object.keys(body.thresholds as Record<string, unknown>).sort(),
      THRESHOLD_KEYS
    );
    assert.ok(!("state" in body), "response carries no breaker state");
    assert.ok(!("openedAtMs" in body), "response carries no openedAtMs");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the default thresholds for an endpoint without an override (overridden false)", async () => {
    const res = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      thresholds: LIVE_DEFAULTS,
      overridden: false,
    });
  });

  it("404s when the circuit breaker is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-circuit-breaker-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once the breaker is configured
      // (startup `circuitBreaker`), so an absent getter is the
      // unconfigured signal.
      assert.equal(plain.getEndpointCircuitBreaker, undefined);
      const res = await get(
        plainPort,
        `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
        AUTH
      );
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "circuit breaker is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-circuit-breaker-config-route-notoken-"));
    const noToken = relay(noTokenDir, { circuitBreaker: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
            AUTH
          )
        ).status,
        404
      );
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(
          port,
          `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
          {
            // Built by concatenation on purpose: a literal `Bearer <wrong>`
            // value is rewritten by the runtime redaction pass (see
            // AGENTS.md), so the wrong token is assembled here instead.
            authorization: "Bearer " + "wrong-operator-token",
          }
        )
      ).status,
      403
    );
    assert.equal(
      (
        await get(
          port,
          `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`
        )
      ).status,
      403
    );
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointCircuitBreaker revision on both endpoints", async () => {
    server.reviseEndpointCircuitBreaker(EP_A, { cooldownMs: NEW_COOLDOWN_MS });
    const revisedOverride = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(revisedOverride.status, 200);
    assert.deepEqual(JSON.parse(revisedOverride.text), {
      thresholds: { ...EP_A_THRESHOLDS, cooldownMs: NEW_COOLDOWN_MS },
      overridden: true,
    });
    // Revising an endpoint without an override creates one.
    server.reviseEndpointCircuitBreaker(EP_B, {
      failureThreshold: EP_B_FAILURE_THRESHOLD,
    });
    const revisedNew = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(revisedNew.status, 200);
    assert.deepEqual(JSON.parse(revisedNew.text), {
      thresholds: { ...LIVE_DEFAULTS, failureThreshold: EP_B_FAILURE_THRESHOLD },
      overridden: true,
    });
  });

  it("follows a removeEndpointCircuitBreaker removal (endpoint falls back to the defaults)", async () => {
    assert.equal(server.removeEndpointCircuitBreaker(EP_A), true);
    const res = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      thresholds: LIVE_DEFAULTS,
      overridden: false,
    });
  });

  it("reads a tenant-scoped breaker when the tenant query parameter is given", async () => {
    server.reviseEndpointCircuitBreaker(
      EP_A,
      { failureThreshold: ACME_FAILURE_THRESHOLD },
      "acme"
    );
    const scoped = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}&tenant=acme`,
      AUTH
    );
    assert.equal(scoped.status, 200);
    assert.deepEqual(JSON.parse(scoped.text), {
      thresholds: { ...LIVE_DEFAULTS, failureThreshold: ACME_FAILURE_THRESHOLD },
      overridden: true,
    });
    // The default tenant is untouched by the tenant-scoped revision.
    const plain = await get(
      port,
      `/endpoint-circuit-breaker-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(plain.status, 200);
    assert.deepEqual(JSON.parse(plain.text), {
      thresholds: EP_A_THRESHOLDS,
      overridden: true,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-circuit-breaker-config"],
      "openapi.json holds /endpoint-circuit-breaker-config"
    );
    assert.equal(
      doc.paths["/endpoint-circuit-breaker-config"].get?.summary,
      "Live endpoint circuit breaker config"
    );
    assert.equal(doc.paths["/endpoint-circuit-breaker-config"].post, undefined);
  });
});
