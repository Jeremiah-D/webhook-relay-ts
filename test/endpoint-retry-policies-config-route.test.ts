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
const relaySecret = "endpoint-retry-policies-config-route-relay-key";
const OPERATOR = "op-endpoint-retry-policies-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9932/hook";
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
 * ("503" → 5000ms / 3 attempts), EP_B on the status layer only —
 * the same fixture as the WR-564 single-endpoint route test, so the
 * full table is the two rows that route answers one at a time. No
 * event is ever dispatched: the route reads the live config only,
 * so the dummy forward URL is never dialled. With `policies: false`
 * no endpoint carries a policy on either layer and the table is [].
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; policies?: boolean } = {}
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
      retryPolicies: [
        { name: "fast", maxAttempts: 2, baseDelayMs: 100, maxDelayMs: 10000 },
        { name: "slow", maxAttempts: 4, baseDelayMs: 2000, maxDelayMs: 60000 },
      ],
      ...(opts.policies === false
        ? {}
        : {
            endpointRetryPolicies: { [EP_A]: "fast" },
            endpointStatusRetryPolicies: {
              [EP_A]: { "503": { baseDelayMs: 5000, maxAttempts: 3 } },
              [EP_B]: { "429": { baseDelayMs: 250, maxAttempts: 2 } },
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

const EP_A_ROW = {
  endpoint: EP_A,
  policyName: "fast",
  statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
};
const EP_B_ROW = {
  endpoint: EP_B,
  statusPolicy: { "429": { baseDelayMs: 250, maxAttempts: 2, multiplier: 2 } },
};

describe("WR-576 GET /endpoint-retry-policies-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-retry-policies-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-retry-policies-config");
    assert.ok(entry, "registry holds /endpoint-retry-policies-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns [] when no endpoint carries a policy (no 404 state)", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-retry-policies-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, policies: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted (WR-320 — the per-endpoint
      // assignment maps are always present), so an empty table reads
      // back [] — never 404.
      assert.deepEqual(plain.getRetryPolicies(), []);
      const res = await get(plainPort, "/endpoint-retry-policies-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), []);
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("returns the exact full table (two rows, endpoint order)", async () => {
    const res = await get(port, "/endpoint-retry-policies-config", AUTH);
    assert.equal(res.status, 200);
    // The status layer is the normalized copy: the multiplier defaults
    // to 2, exactly as server.getRetryPolicies() returns it; rows sort
    // by endpoint, and endpoints on the global config are not listed.
    assert.deepEqual(JSON.parse(res.text), [EP_A_ROW, EP_B_ROW]);
    assert.deepEqual(server.getRetryPolicies(), [EP_A_ROW, EP_B_ROW]);
    // Each row carries exactly endpoint / policyName? / statusPolicy? —
    // no per-endpoint live retry-state rows (attempt counts, next
    // retry timestamps stay on the delivery path).
    const body = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.equal(body.length, 2);
    assert.deepEqual(Object.keys(body[0]).sort(), ["endpoint", "policyName", "statusPolicy"]);
    assert.deepEqual(Object.keys(body[1]).sort(), ["endpoint", "statusPolicy"]);
    assert.ok(!("attempts" in body[0]), "row carries no live retry-state rows");
    assert.ok(!("nextRetryAt" in body[0]), "row carries no live retry-state rows");
    assert.ok(!("lastAttemptMs" in body[1]), "row carries no live retry-state rows");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-retry-policies-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/endpoint-retry-policies-config", AUTH)).status, 404);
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
        await get(port, "/endpoint-retry-policies-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-endpoint-retry-policies-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/endpoint-retry-policies-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/endpoint-retry-policies-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-retry-policies-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointRetryPolicy revision (new endpoint joins, detach drops the row)", async () => {
    // A fresh endpoint joins the table, in endpoint order behind EP_B.
    server.reviseEndpointRetryPolicy(EP_C, { policyName: "slow" });
    const grown = await get(port, "/endpoint-retry-policies-config", AUTH);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), [
      EP_A_ROW,
      EP_B_ROW,
      { endpoint: EP_C, policyName: "slow" },
    ]);
    // Detaching EP_A's named layer leaves its status layer, so the row
    // stays — status-only, like the WR-564 single-endpoint read-back.
    server.reviseEndpointRetryPolicy(EP_A, { policyName: null });
    const detached = await get(port, "/endpoint-retry-policies-config", AUTH);
    assert.equal(detached.status, 200);
    assert.deepEqual(JSON.parse(detached.text), [
      {
        endpoint: EP_A,
        statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
      },
      EP_B_ROW,
      { endpoint: EP_C, policyName: "slow" },
    ]);
    // Detaching EP_B's only layer drops the endpoint from the table.
    server.reviseEndpointRetryPolicy(EP_B, { statusPolicy: null });
    const shrunk = await get(port, "/endpoint-retry-policies-config", AUTH);
    assert.equal(shrunk.status, 200);
    assert.deepEqual(JSON.parse(shrunk.text), [
      {
        endpoint: EP_A,
        statusPolicy: { "503": { baseDelayMs: 5000, maxAttempts: 3, multiplier: 2 } },
      },
      { endpoint: EP_C, policyName: "slow" },
    ]);
  });

  it("follows a removeEndpointRetryPolicy removal (endpoint leaves the table)", async () => {
    assert.equal(server.removeEndpointRetryPolicy(EP_A), true);
    const res = await get(port, "/endpoint-retry-policies-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [EP_B_ROW]);
    assert.deepEqual(server.getRetryPolicies(), [EP_B_ROW]);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-retry-policies-config"],
      "openapi.json holds /endpoint-retry-policies-config"
    );
    assert.equal(
      doc.paths["/endpoint-retry-policies-config"].get?.summary,
      "Live endpoint retry policies config"
    );
    assert.equal(doc.paths["/endpoint-retry-policies-config"].post, undefined);
  });
});
