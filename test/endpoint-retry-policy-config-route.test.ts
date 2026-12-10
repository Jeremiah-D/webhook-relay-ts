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
const relaySecret = "endpoint-retry-policy-config-route-relay-key";
const OPERATOR = "op-endpoint-retry-policy-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
const EP_C = "http://c.example/hook";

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
 * A relay with two named retry policies registered ("fast", "slow"),
 * EP_A on the named layer ("fast") plus a status layer
 * ("503" → 5000ms / 3 attempts), EP_B on the status layer only.
 * No event is ever dispatched: the route reads the live config only,
 * so the dummy forward URL is never dialled.
 */
function relay(dir: string, opts: { operatorToken?: string } = {}): RelayServer {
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
      retryPolicies: [
        { name: "fast", maxAttempts: 2, baseDelayMs: 100, maxDelayMs: 10000 },
        { name: "slow", maxAttempts: 4, baseDelayMs: 2000, maxDelayMs: 60000 },
      ],
      endpointRetryPolicies: { [EP_A]: "fast" },
      endpointStatusRetryPolicies: {
        [EP_A]: { "503": { baseDelayMs: 5000, maxAttempts: 3 } },
        [EP_B]: { "429": { baseDelayMs: 250, maxAttempts: 2 } },
      },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-564 GET /endpoint-retry-policy-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-retry-policy-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-retry-policy-config");
    assert.ok(entry, "registry holds /endpoint-retry-policy-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.deepEqual(
      entry.queryParams?.map((q) => q.name),
      ["endpoint"]
    );
  });

  it("returns the exact two-layer snapshot for a configured endpoint", async () => {
    const res = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    // The status layer is the normalized copy: the multiplier defaults
    // to 2, exactly as server.getEndpointRetryPolicy() returns it.
    assert.deepEqual(JSON.parse(res.text), {
      policyName: "fast",
      statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
    });
    assert.deepEqual(server.getEndpointRetryPolicy!(EP_A), {
      policyName: "fast",
      statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
    });
  });

  it("returns the status-only snapshot for an endpoint with no named policy", async () => {
    const res = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      statusPolicy: { "429": { baseDelayMs: 250, maxAttempts: 2, multiplier: 2 } },
    });
  });

  it("404s for an endpoint with no policy on either layer; getter returns undefined", async () => {
    assert.equal(server.getEndpointRetryPolicy!(EP_C), undefined);
    const res = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_C)}`,
      AUTH
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "endpoint retry policy is not configured",
    });
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/endpoint-retry-policy-config", AUTH);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(port, "/endpoint-retry-policy-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-retry-policy-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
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
      (await get(port, `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`))
        .status,
      403
    );
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointRetryPolicy revision on both layers", async () => {
    server.reviseEndpointRetryPolicy(EP_A, { policyName: "slow" });
    const renamed = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(renamed.status, 200);
    assert.deepEqual(JSON.parse(renamed.text), {
      policyName: "slow",
      statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
    });
    server.reviseEndpointRetryPolicy(EP_A, {
      statusPolicy: { "429": { baseDelayMs: 100, maxAttempts: 2 } },
    });
    const restatus = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(restatus.status, 200);
    assert.deepEqual(JSON.parse(restatus.text), {
      policyName: "slow",
      statusPolicy: { "429": { baseDelayMs: 100, maxAttempts: 2, multiplier: 2 } },
    });
  });

  it("follows a policyName detach (status-only snapshot) and a full removal (404)", async () => {
    server.reviseEndpointRetryPolicy(EP_A, { policyName: null });
    const detached = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(detached.status, 200);
    assert.deepEqual(JSON.parse(detached.text), {
      statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
    });
    assert.equal(server.removeEndpointRetryPolicy(EP_A), true);
    const removed = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(removed.status, 404);
    assert.deepEqual(JSON.parse(removed.text), {
      error: "endpoint retry policy is not configured",
    });
  });

  it("carries no global retry config rows (only the two snapshot layers)", async () => {
    const res = await get(
      port,
      `/endpoint-retry-policy-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ["policyName", "statusPolicy"]);
    assert.equal("baseDelayMs" in body, false);
    assert.equal("maxAttempts" in body, false);
    assert.equal("retryPolicies" in body, false);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-retry-policy-config"],
      "openapi.json holds /endpoint-retry-policy-config"
    );
    assert.equal(
      doc.paths["/endpoint-retry-policy-config"].get?.summary,
      "Live endpoint retry policy config"
    );
    assert.equal(doc.paths["/endpoint-retry-policy-config"].post, undefined);
  });
});
