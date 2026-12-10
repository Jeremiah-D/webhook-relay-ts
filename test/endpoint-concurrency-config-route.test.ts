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
const relaySecret = "endpoint-concurrency-config-route-relay-key";
const OPERATOR = "op-endpoint-concurrency-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9934/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
// The queue default is 2 (retry.maxConcurrentPerEndpoint), EP_A is
// revised to 5 in the fixture, so a verbatim echo proves the route reads
// the live config rather than any construction default.
const QUEUE_DEFAULT = 2;
const EP_A_LIMIT = 5;
const NEW_EP_A_LIMIT = 3;
const EP_B_LIMIT = 4;
const ACME_LIMIT = 7;
const DEFAULT_SNAPSHOT = {
  configuredLimit: QUEUE_DEFAULT,
  effectiveLimit: QUEUE_DEFAULT,
  inFlight: 0,
  queued: 0,
};
const EP_A_SNAPSHOT = {
  configuredLimit: EP_A_LIMIT,
  effectiveLimit: EP_A_LIMIT,
  inFlight: 0,
  queued: 0,
};
const SNAPSHOT_KEYS = ["configuredLimit", "effectiveLimit", "inFlight", "queued"];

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
 * A relay whose queue default per-endpoint concurrency limit is 2,
 * with EP_A revised to 5 via the programmatic revise. No event is
 * ever dispatched: the route reads the live config only, so no
 * per-tenant concurrency breakdown ever exists to leak.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string } = {}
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
      maxConcurrentPerEndpoint: QUEUE_DEFAULT,
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  server.reviseEndpointConcurrency(EP_A, EP_A_LIMIT);
  return server;
}

describe("WR-569 GET /endpoint-concurrency-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-concurrency-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-concurrency-config");
    assert.ok(entry, "registry holds /endpoint-concurrency-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/endpoint-concurrency-config", AUTH);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(port, "/endpoint-concurrency-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact four-field snapshot for a revised endpoint", async () => {
    const res = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), EP_A_SNAPSHOT);
    assert.deepEqual(server.getEndpointConcurrency(EP_A), EP_A_SNAPSHOT);
    // The snapshot carries exactly the four fields — no per-tenant
    // concurrency breakdown rows.
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.ok(!("tenants" in body), "response carries no per-tenant breakdown");
    assert.ok(!("perTenant" in body), "response carries no per-tenant breakdown");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the queue default for an endpoint without an override", async () => {
    const res = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), DEFAULT_SNAPSHOT);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-concurrency-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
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
          `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`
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
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointConcurrency revision on both endpoints", async () => {
    server.reviseEndpointConcurrency(EP_A, NEW_EP_A_LIMIT);
    const revisedOverride = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(revisedOverride.status, 200);
    assert.deepEqual(JSON.parse(revisedOverride.text), {
      configuredLimit: NEW_EP_A_LIMIT,
      effectiveLimit: NEW_EP_A_LIMIT,
      inFlight: 0,
      queued: 0,
    });
    // Revising an endpoint without an override creates one.
    server.reviseEndpointConcurrency(EP_B, EP_B_LIMIT);
    const revisedNew = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(revisedNew.status, 200);
    assert.deepEqual(JSON.parse(revisedNew.text), {
      configuredLimit: EP_B_LIMIT,
      effectiveLimit: EP_B_LIMIT,
      inFlight: 0,
      queued: 0,
    });
  });

  it("follows a removeEndpointConcurrency removal (endpoint falls back to the default)", async () => {
    assert.equal(server.removeEndpointConcurrency(EP_A), true);
    const res = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), DEFAULT_SNAPSHOT);
  });

  it("reads a tenant-scoped snapshot when the tenant query parameter is given", async () => {
    server.reviseEndpointConcurrency(EP_A, ACME_LIMIT, "acme");
    const scoped = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}&tenant=acme`,
      AUTH
    );
    assert.equal(scoped.status, 200);
    assert.deepEqual(JSON.parse(scoped.text), {
      configuredLimit: ACME_LIMIT,
      effectiveLimit: ACME_LIMIT,
      inFlight: 0,
      queued: 0,
    });
    // The default tenant is untouched by the tenant-scoped revision.
    const plain = await get(
      port,
      `/endpoint-concurrency-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(plain.status, 200);
    assert.deepEqual(JSON.parse(plain.text), EP_A_SNAPSHOT);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-concurrency-config"],
      "openapi.json holds /endpoint-concurrency-config"
    );
    assert.equal(
      doc.paths["/endpoint-concurrency-config"].get?.summary,
      "Live endpoint concurrency config"
    );
    assert.equal(doc.paths["/endpoint-concurrency-config"].post, undefined);
  });
});
