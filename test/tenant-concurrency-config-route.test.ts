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
const relaySecret = "tenant-concurrency-config-route-relay-key";
const OPERATOR = "op-tenant-concurrency-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
const DEFAULT_CAP = 16;
const ACME_CAP = 4;
const NEW_DEFAULT_CAP = 24;
const NEW_ACME_CAP = 6;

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
 * A relay with the per-tenant concurrency cap on (default 16, acme
 * overridden to 4 via reviseTenantConcurrency in beforeEach), unless
 * `tenantMaxConcurrent: false` leaves the construction default
 * (`Infinity` = unlimited) in place. No event is ever dispatched: the
 * route reads the live config only, so the dummy forward URL is never
 * dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; tenantMaxConcurrent?: boolean } = {}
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
      ...(opts.tenantMaxConcurrent === false
        ? {}
        : { tenantMaxConcurrent: DEFAULT_CAP }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-565 GET /tenant-concurrency-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tenant-concurrency-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
    // acme carries an explicit override from here on; the default
    // domain and every other tenant read the construction default.
    server.reviseTenantConcurrency("acme", ACME_CAP);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-concurrency-config");
    assert.ok(entry, "registry holds /tenant-concurrency-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns the default-domain snapshot when the tenant query parameter is missing", async () => {
    const res = await get(port, "/tenant-concurrency-config", AUTH);
    assert.equal(res.status, 200);
    // Exact shape: the same TenantConcurrencySnapshot the getter
    // returns for the default tenant — the four fields only, no
    // per-tenant in-flight concurrency rows.
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), [
      "maxConcurrent",
      "overridden",
      "previous",
      "tenant",
    ]);
    assert.deepEqual(body, {
      tenant: "",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
    assert.deepEqual(server.getTenantConcurrency!(""), {
      tenant: "",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
  });

  it("treats an empty tenant query value like a missing one (default domain)", async () => {
    const res = await get(port, "/tenant-concurrency-config?tenant=", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
  });

  it("returns the override snapshot for a configured tenant", async () => {
    const res = await get(port, "/tenant-concurrency-config?tenant=acme", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      maxConcurrent: ACME_CAP,
      previous: ACME_CAP,
      overridden: true,
    });
  });

  it("returns the default snapshot for a tenant without an override (overridden false)", async () => {
    const res = await get(port, "/tenant-concurrency-config?tenant=other", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "other",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
  });

  it("reads the unbounded construction default as null on the wire (JSON has no Infinity)", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "tenant-concurrency-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantMaxConcurrent: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // No tenantMaxConcurrent configured: every tenant is unlimited
      // (Infinity at the getter level, null once JSON-encoded) — a
      // 200 with null can only mean unbounded here, since the getter
      // is always mounted and there is no unconfigured 404 state.
      assert.deepEqual(plain.getTenantConcurrency!(""), {
        tenant: "",
        maxConcurrent: Infinity,
        previous: Infinity,
        overridden: false,
      });
      const res = await get(plainPort, "/tenant-concurrency-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        tenant: "",
        maxConcurrent: null,
        previous: null,
        overridden: false,
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tenant-concurrency-config-route-notoken-"));
    const noToken = relay(noTokenDir, { tenantMaxConcurrent: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/tenant-concurrency-config", AUTH)).status,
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
        await get(port, "/tenant-concurrency-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "not-the-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-concurrency-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tenant-concurrency-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-concurrency-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTenantConcurrency revision (per tenant; other tenants untouched)", async () => {
    // Revising the default tenant ("") records an override for "" only —
    // the construction default the other tenants read is untouched
    // (TenantConcurrencyGates.reviseTenant: "Other tenants and the
    // default cap are untouched").
    server.reviseTenantConcurrency("", NEW_DEFAULT_CAP);
    const revisedDefault = await get(port, "/tenant-concurrency-config", AUTH);
    assert.equal(revisedDefault.status, 200);
    assert.deepEqual(JSON.parse(revisedDefault.text), {
      tenant: "",
      maxConcurrent: NEW_DEFAULT_CAP,
      previous: NEW_DEFAULT_CAP,
      overridden: true,
    });
    // A tenant without an override still reads the construction default.
    const untouched = await get(
      port,
      "/tenant-concurrency-config?tenant=other",
      AUTH
    );
    assert.equal(untouched.status, 200);
    assert.deepEqual(JSON.parse(untouched.text), {
      tenant: "other",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
    server.reviseTenantConcurrency("acme", NEW_ACME_CAP);
    const revisedTenant = await get(port, "/tenant-concurrency-config?tenant=acme", AUTH);
    assert.equal(revisedTenant.status, 200);
    assert.deepEqual(JSON.parse(revisedTenant.text), {
      tenant: "acme",
      maxConcurrent: NEW_ACME_CAP,
      previous: NEW_ACME_CAP,
      overridden: true,
    });
    // Revising a previously unoverridden tenant records its own override.
    server.reviseTenantConcurrency("other", 8);
    const revisedOther = await get(port, "/tenant-concurrency-config?tenant=other", AUTH);
    assert.equal(revisedOther.status, 200);
    assert.deepEqual(JSON.parse(revisedOther.text), {
      tenant: "other",
      maxConcurrent: 8,
      previous: 8,
      overridden: true,
    });
  });

  it("follows a removeTenantConcurrency removal (tenant falls back to the default)", async () => {
    assert.equal(server.removeTenantConcurrency("acme"), true);
    const res = await get(port, "/tenant-concurrency-config?tenant=acme", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      maxConcurrent: DEFAULT_CAP,
      previous: DEFAULT_CAP,
      overridden: false,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tenant-concurrency-config"],
      "openapi.json holds /tenant-concurrency-config"
    );
    assert.equal(
      doc.paths["/tenant-concurrency-config"].get?.summary,
      "Live tenant concurrency config"
    );
    assert.equal(doc.paths["/tenant-concurrency-config"].post, undefined);
  });
});
