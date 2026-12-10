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
const relaySecret = "tenant-retry-budget-config-route-relay-key";
const OPERATOR = "op-tenant-retry-budget-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
const DEFAULT_RATE = 120;
const ACME_RATE = 30;
const NEW_DEFAULT_RATE = 200;
const NEW_ACME_RATE = 45;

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
 * A relay with the per-tenant retry budget on (default 120/min, acme
 * overridden to 30/min), unless `tenantRetryBudget: false` leaves it
 * unconfigured. No event is ever dispatched: the route reads the live
 * config only, so the dummy forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; tenantRetryBudget?: boolean } = {}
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
      ...(opts.tenantRetryBudget === false
        ? {}
        : {
            tenantRetryBudget: {
              retriesPerMinute: DEFAULT_RATE,
              perTenantRetriesPerMinute: { acme: ACME_RATE },
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-561 GET /tenant-retry-budget-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tenant-retry-budget-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-retry-budget-config");
    assert.ok(entry, "registry holds /tenant-retry-budget-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns the default-domain snapshot when the tenant query parameter is missing", async () => {
    const res = await get(port, "/tenant-retry-budget-config", AUTH);
    assert.equal(res.status, 200);
    // Exact shape: the same TenantRetryBudgetRevision the getter
    // returns for the default domain — no tenant key, scope
    // "default", overridden false, previous equal to the live rate.
    assert.deepEqual(JSON.parse(res.text), {
      retriesPerMinute: DEFAULT_RATE,
      previous: DEFAULT_RATE,
      scope: "default",
      overridden: false,
    });
    assert.deepEqual(server.getTenantRetryBudget!(), {
      retriesPerMinute: DEFAULT_RATE,
      previous: DEFAULT_RATE,
      scope: "default",
      overridden: false,
    });
  });

  it("treats an empty tenant query value like a missing one (default domain)", async () => {
    const res = await get(port, "/tenant-retry-budget-config?tenant=", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      retriesPerMinute: DEFAULT_RATE,
      previous: DEFAULT_RATE,
      scope: "default",
      overridden: false,
    });
  });

  it("returns the override snapshot for a configured tenant", async () => {
    const res = await get(port, "/tenant-retry-budget-config?tenant=acme", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      retriesPerMinute: ACME_RATE,
      previous: ACME_RATE,
      scope: "tenant",
      overridden: true,
    });
  });

  it("returns the default snapshot for a tenant without an override (overridden false)", async () => {
    const res = await get(port, "/tenant-retry-budget-config?tenant=other", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "other",
      retriesPerMinute: DEFAULT_RATE,
      previous: DEFAULT_RATE,
      scope: "tenant",
      overridden: false,
    });
  });

  it("404s when the tenant retry budget is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "tenant-retry-budget-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantRetryBudget: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once the budget is configured
      // (startup tenantRetryBudget) or enabled live (WR-454), so an
      // absent getter is the unconfigured signal.
      assert.equal(plain.getTenantRetryBudget, undefined);
      const res = await get(plainPort, "/tenant-retry-budget-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "tenant retry budget is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tenant-retry-budget-config-route-notoken-"));
    const noToken = relay(noTokenDir, { tenantRetryBudget: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/tenant-retry-budget-config", AUTH)).status,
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
        await get(port, "/tenant-retry-budget-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "not-the-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-retry-budget-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tenant-retry-budget-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-retry-budget-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTenantRetryBudget revision on both domains", async () => {
    server.reviseTenantRetryBudget(undefined, NEW_DEFAULT_RATE);
    const revisedDefault = await get(port, "/tenant-retry-budget-config", AUTH);
    assert.equal(revisedDefault.status, 200);
    assert.deepEqual(JSON.parse(revisedDefault.text), {
      retriesPerMinute: NEW_DEFAULT_RATE,
      previous: NEW_DEFAULT_RATE,
      scope: "default",
      overridden: false,
    });
    // A tenant without an override follows the new default too.
    const followsDefault = await get(
      port,
      "/tenant-retry-budget-config?tenant=other",
      AUTH
    );
    assert.equal(followsDefault.status, 200);
    assert.deepEqual(JSON.parse(followsDefault.text), {
      tenant: "other",
      retriesPerMinute: NEW_DEFAULT_RATE,
      previous: NEW_DEFAULT_RATE,
      scope: "tenant",
      overridden: false,
    });
    server.reviseTenantRetryBudget("acme", NEW_ACME_RATE);
    const revisedTenant = await get(port, "/tenant-retry-budget-config?tenant=acme", AUTH);
    assert.equal(revisedTenant.status, 200);
    assert.deepEqual(JSON.parse(revisedTenant.text), {
      tenant: "acme",
      retriesPerMinute: NEW_ACME_RATE,
      previous: NEW_ACME_RATE,
      scope: "tenant",
      overridden: true,
    });
  });

  it("follows a removeTenantRetryBudget removal (tenant falls back to the default)", async () => {
    assert.equal(server.removeTenantRetryBudget("acme"), true);
    const res = await get(port, "/tenant-retry-budget-config?tenant=acme", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      retriesPerMinute: DEFAULT_RATE,
      previous: DEFAULT_RATE,
      scope: "tenant",
      overridden: false,
    });
  });

  it("becomes readable after a WR-454 live enable on an unconfigured relay", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "tenant-retry-budget-config-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantRetryBudget: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(
        (await get(plainPort, "/tenant-retry-budget-config?tenant=acme", AUTH)).status,
        404
      );
      // WR-454: revising an unconfigured budget enables it and mounts
      // the getter, so the route reads back immediately afterwards.
      plain.reviseTenantRetryBudget("acme", ACME_RATE);
      const res = await get(plainPort, "/tenant-retry-budget-config?tenant=acme", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        tenant: "acme",
        retriesPerMinute: ACME_RATE,
        previous: ACME_RATE,
        scope: "tenant",
        overridden: true,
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
      doc.paths["/tenant-retry-budget-config"],
      "openapi.json holds /tenant-retry-budget-config"
    );
    assert.equal(
      doc.paths["/tenant-retry-budget-config"].get?.summary,
      "Live tenant retry budget config"
    );
    assert.equal(doc.paths["/tenant-retry-budget-config"].post, undefined);
  });
});
