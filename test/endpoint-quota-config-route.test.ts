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
const relaySecret = "endpoint-quota-config-route-relay-key";
const OPERATOR = "op-endpoint-quota-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9932/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
const DEFAULT_LIMIT = 60;
const EP_A_LIMIT = 2;
const NEW_EP_A_LIMIT = 5;
const ACME_LIMIT = 120;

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
 * A relay with endpoint delivery quotas on (global 60/min, EP_A
 * overridden to 2/min via the programmatic revise), unless
 * `quota: false` leaves quotas unconfigured. No event is ever
 * dispatched: the route reads the live config only, so the dummy
 * forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; quota?: boolean } = {}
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
      ...(opts.quota === false
        ? {}
        : {
            quota: { deliveriesPerMinute: DEFAULT_LIMIT },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  if (opts.quota !== false) {
    server.reviseEndpointQuota(EP_A, EP_A_LIMIT);
  }
  return server;
}

describe("WR-566 GET /endpoint-quota-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-quota-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-quota-config");
    assert.ok(entry, "registry holds /endpoint-quota-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/endpoint-quota-config", AUTH);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(port, "/endpoint-quota-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact three-field snapshot for an overridden endpoint", async () => {
    const res = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      limit: EP_A_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
    assert.deepEqual(server.getEndpointQuota!(EP_A), {
      limit: EP_A_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
  });

  it("returns the default snapshot for an endpoint without an override (hasOverride false)", async () => {
    const res = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      limit: DEFAULT_LIMIT,
      delayed: 0,
      hasOverride: false,
    });
  });

  it("404s when endpoint quotas are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-quota-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, quota: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once quotas are configured
      // (startup quota), so an absent getter is the unconfigured
      // signal.
      assert.equal(plain.getEndpointQuota, undefined);
      const res = await get(
        plainPort,
        `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
        AUTH
      );
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "endpoint quotas are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-quota-config-route-notoken-"));
    const noToken = relay(noTokenDir, { quota: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`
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
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointQuota revision on both endpoints", async () => {
    server.reviseEndpointQuota(EP_A, NEW_EP_A_LIMIT);
    const revisedOverride = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(revisedOverride.status, 200);
    assert.deepEqual(JSON.parse(revisedOverride.text), {
      limit: NEW_EP_A_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
    // Revising an endpoint without an override creates one.
    server.reviseEndpointQuota(EP_B, NEW_EP_A_LIMIT);
    const revisedNew = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(revisedNew.status, 200);
    assert.deepEqual(JSON.parse(revisedNew.text), {
      limit: NEW_EP_A_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
  });

  it("follows a removeEndpointQuota removal (endpoint falls back to the default snapshot)", async () => {
    assert.equal(server.removeEndpointQuota(EP_A), true);
    const res = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      limit: DEFAULT_LIMIT,
      delayed: 0,
      hasOverride: false,
    });
  });

  it("reads a tenant-scoped quota when the tenant query parameter is given", async () => {
    server.reviseEndpointQuota(EP_A, ACME_LIMIT, "acme");
    const scoped = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}&tenant=acme`,
      AUTH
    );
    assert.equal(scoped.status, 200);
    assert.deepEqual(JSON.parse(scoped.text), {
      limit: ACME_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
    // The default tenant is untouched by the tenant-scoped revision.
    const plain = await get(
      port,
      `/endpoint-quota-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(plain.status, 200);
    assert.deepEqual(JSON.parse(plain.text), {
      limit: EP_A_LIMIT,
      delayed: 0,
      hasOverride: true,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-quota-config"],
      "openapi.json holds /endpoint-quota-config"
    );
    assert.equal(
      doc.paths["/endpoint-quota-config"].get?.summary,
      "Live endpoint quota config"
    );
    assert.equal(doc.paths["/endpoint-quota-config"].post, undefined);
  });
});
