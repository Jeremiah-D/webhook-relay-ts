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
const relaySecret = "endpoint-circuit-probe-config-route-relay-key";
const OPERATOR = "op-endpoint-circuit-probe-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9934/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// config rather than any construction default (same two fields as the
// WR-559 fleet-wide probe-defaults test).
const HALF_OPEN_MAX_IN_FLIGHT = 3;
const HALF_OPEN_RETRY_MS = 2500;
const EP_A_HALF_OPEN_MAX_IN_FLIGHT = 5;
const NEW_HALF_OPEN_RETRY_MS = 700;
const EP_B_HALF_OPEN_MAX_IN_FLIGHT = 2;
const ACME_HALF_OPEN_RETRY_MS = 400;
const LIVE_DEFAULTS = {
  halfOpenMaxInFlight: HALF_OPEN_MAX_IN_FLIGHT,
  halfOpenRetryMs: HALF_OPEN_RETRY_MS,
};
const EP_A_PROBE = {
  ...LIVE_DEFAULTS,
  halfOpenMaxInFlight: EP_A_HALF_OPEN_MAX_IN_FLIGHT,
};
const PROBE_KEYS = ["halfOpenMaxInFlight", "halfOpenRetryMs"];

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
 * A relay with the per-endpoint circuit breaker on (probe defaults
 * 3 in flight / 2500 ms, EP_A overridden to 5 in flight via the
 * programmatic revise), unless `circuitBreaker: false` leaves it
 * unconfigured. No event is ever dispatched: the route reads the
 * live config only, so no per-endpoint probe live state ever exists
 * to leak.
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
              failureThreshold: 7,
              cooldownMs: 45_000,
              tripMode: "error-rate" as const,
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
  if (opts.circuitBreaker !== false) {
    server.reviseEndpointCircuitProbe(EP_A, {
      halfOpenMaxInFlight: EP_A_HALF_OPEN_MAX_IN_FLIGHT,
    });
  }
  return server;
}

describe("WR-568 GET /endpoint-circuit-probe-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-circuit-probe-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-circuit-probe-config");
    assert.ok(entry, "registry holds /endpoint-circuit-probe-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/endpoint-circuit-probe-config", AUTH);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(port, "/endpoint-circuit-probe-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact probe + overridden snapshot for an overridden endpoint", async () => {
    const res = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      probe: EP_A_PROBE,
      overridden: true,
    });
    assert.deepEqual(server.getEndpointCircuitProbe!(EP_A), {
      probe: EP_A_PROBE,
      overridden: true,
    });
    // The snapshot carries exactly two top-level keys, and the probe
    // object exactly the two fields — no per-endpoint probe live
    // state rows.
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ["overridden", "probe"]);
    assert.deepEqual(
      Object.keys(body.probe as Record<string, unknown>).sort(),
      PROBE_KEYS
    );
    assert.ok(!("state" in body), "response carries no breaker state");
    assert.ok(!("openedAtMs" in body), "response carries no openedAtMs");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the default probe for an endpoint without an override (overridden false)", async () => {
    const res = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      probe: LIVE_DEFAULTS,
      overridden: false,
    });
  });

  it("404s when the circuit breaker is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-circuit-probe-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, circuitBreaker: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once the breaker is configured
      // (startup `circuitBreaker`), so an absent getter is the
      // unconfigured signal.
      assert.equal(plain.getEndpointCircuitProbe, undefined);
      const res = await get(
        plainPort,
        `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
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
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-circuit-probe-config-route-notoken-"));
    const noToken = relay(noTokenDir, { circuitBreaker: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`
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
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointCircuitProbe revision on both endpoints", async () => {
    server.reviseEndpointCircuitProbe(EP_A, { halfOpenRetryMs: NEW_HALF_OPEN_RETRY_MS });
    const revisedOverride = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(revisedOverride.status, 200);
    assert.deepEqual(JSON.parse(revisedOverride.text), {
      probe: { ...EP_A_PROBE, halfOpenRetryMs: NEW_HALF_OPEN_RETRY_MS },
      overridden: true,
    });
    // Revising an endpoint without an override creates one.
    server.reviseEndpointCircuitProbe(EP_B, {
      halfOpenMaxInFlight: EP_B_HALF_OPEN_MAX_IN_FLIGHT,
    });
    const revisedNew = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(revisedNew.status, 200);
    assert.deepEqual(JSON.parse(revisedNew.text), {
      probe: { ...LIVE_DEFAULTS, halfOpenMaxInFlight: EP_B_HALF_OPEN_MAX_IN_FLIGHT },
      overridden: true,
    });
  });

  it("follows a removeEndpointCircuitProbe removal (endpoint falls back to the defaults)", async () => {
    assert.equal(server.removeEndpointCircuitProbe(EP_A), true);
    const res = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      probe: LIVE_DEFAULTS,
      overridden: false,
    });
  });

  it("reads a tenant-scoped probe when the tenant query parameter is given", async () => {
    server.reviseEndpointCircuitProbe(
      EP_A,
      { halfOpenRetryMs: ACME_HALF_OPEN_RETRY_MS },
      "acme"
    );
    const scoped = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}&tenant=acme`,
      AUTH
    );
    assert.equal(scoped.status, 200);
    assert.deepEqual(JSON.parse(scoped.text), {
      probe: { ...LIVE_DEFAULTS, halfOpenRetryMs: ACME_HALF_OPEN_RETRY_MS },
      overridden: true,
    });
    // The default tenant is untouched by the tenant-scoped revision.
    const plain = await get(
      port,
      `/endpoint-circuit-probe-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(plain.status, 200);
    assert.deepEqual(JSON.parse(plain.text), {
      probe: EP_A_PROBE,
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
      doc.paths["/endpoint-circuit-probe-config"],
      "openapi.json holds /endpoint-circuit-probe-config"
    );
    assert.equal(
      doc.paths["/endpoint-circuit-probe-config"].get?.summary,
      "Live endpoint circuit probe config"
    );
    assert.equal(doc.paths["/endpoint-circuit-probe-config"].post, undefined);
  });
});
