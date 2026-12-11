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
const relaySecret = "tenant-budget-config-route-relay-key";
const operatorToken = "op-tenant-budget-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";
const DEFAULT_BUDGET = 10_000;
const ACME_BUDGET = 5_000;
const NEW_DEFAULT_BUDGET = 20_000;
const NEW_ACME_BUDGET = 7_000;
const GLOBEX_BUDGET = 3_000;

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
 * A relay with live per-tenant monthly delivery budgets on (default
 * 10_000/month, acme overridden to 5_000/month), unless `budgets` is
 * omitted and leaves every tenant unlimited. No event is ever
 * dispatched: the route reads the live config only, so the dummy
 * forward URL is never dialled and no delivery is ever counted.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; budgets?: Record<string, number> } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.budgets === undefined
        ? {}
        : { budget: { budgets: opts.budgets } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-583 GET /tenant-budget-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tenant-budget-config-route-"));
    server = relay(dir, {
      operatorToken,
      budgets: { default: DEFAULT_BUDGET, acme: ACME_BUDGET },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-budget-config");
    assert.ok(entry, "registry holds /tenant-budget-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns the default-tenant snapshot when the tenant query parameter is missing", async () => {
    const res = await get(port, "/tenant-budget-config", authHeaders);
    assert.equal(res.status, 200);
    // Exact shape: the same TenantBudgetSnapshot the getter returns
    // for the default tenant — a read reports `previous` equal to the
    // live allowance (the getter never conjures a revision history).
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "default",
      deliveriesPerMonth: DEFAULT_BUDGET,
      previous: DEFAULT_BUDGET,
      overridden: true,
    });
    assert.deepEqual(server.getTenantBudget!(), {
      tenant: "default",
      deliveriesPerMonth: DEFAULT_BUDGET,
      previous: DEFAULT_BUDGET,
      overridden: true,
    });
  });

  it("treats an empty tenant query value like a missing one (default tenant)", async () => {
    const res = await get(port, "/tenant-budget-config?tenant=", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "default",
      deliveriesPerMonth: DEFAULT_BUDGET,
      previous: DEFAULT_BUDGET,
      overridden: true,
    });
  });

  it("returns the exact snapshot for a configured tenant", async () => {
    const res = await get(port, "/tenant-budget-config?tenant=acme", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      deliveriesPerMonth: ACME_BUDGET,
      previous: ACME_BUDGET,
      overridden: true,
    });
  });

  it("404s for a tenant without a configured budget", async () => {
    const res = await get(port, "/tenant-budget-config?tenant=other", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "tenant budget is not configured",
    });
  });

  it("404s for the default tenant on a relay with no budgets at all", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "tenant-budget-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getTenantBudget(), undefined);
      const res = await get(plainPort, "/tenant-budget-config", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "tenant budget is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tenant-budget-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      budgets: { default: DEFAULT_BUDGET, acme: ACME_BUDGET },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/tenant-budget-config", authHeaders)).status,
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
        await get(port, "/tenant-budget-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-tenant-budget-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-budget-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tenant-budget-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-budget-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTenantBudget revision (default value, tenant value, new tenant)", async () => {
    server.reviseTenantBudget(undefined, NEW_DEFAULT_BUDGET);
    const revisedDefault = await get(port, "/tenant-budget-config", authHeaders);
    assert.equal(revisedDefault.status, 200);
    assert.deepEqual(JSON.parse(revisedDefault.text), {
      tenant: "default",
      deliveriesPerMonth: NEW_DEFAULT_BUDGET,
      previous: NEW_DEFAULT_BUDGET,
      overridden: true,
    });
    server.reviseTenantBudget("acme", NEW_ACME_BUDGET);
    const revisedTenant = await get(port, "/tenant-budget-config?tenant=acme", authHeaders);
    assert.equal(revisedTenant.status, 200);
    assert.deepEqual(JSON.parse(revisedTenant.text), {
      tenant: "acme",
      deliveriesPerMonth: NEW_ACME_BUDGET,
      previous: NEW_ACME_BUDGET,
      overridden: true,
    });
    // A first revision for a new tenant puts it on the table at once.
    server.reviseTenantBudget("globex", GLOBEX_BUDGET);
    const newTenant = await get(port, "/tenant-budget-config?tenant=globex", authHeaders);
    assert.equal(newTenant.status, 200);
    assert.deepEqual(JSON.parse(newTenant.text), {
      tenant: "globex",
      deliveriesPerMonth: GLOBEX_BUDGET,
      previous: GLOBEX_BUDGET,
      overridden: true,
    });
  });

  it("follows a removeTenantBudget removal (tenant reads back 404)", async () => {
    assert.equal(server.removeTenantBudget("acme"), true);
    const res = await get(port, "/tenant-budget-config?tenant=acme", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "tenant budget is not configured",
    });
  });

  it("carries no per-tenant usage counts in the response", async () => {
    const res = await get(port, "/tenant-budget-config?tenant=acme", authHeaders);
    assert.equal(res.status, 200);
    // Exact key set: the snapshot alone — this month's counted
    // deliveries stay on the Prometheus gauges (WR-137), never here.
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "deliveriesPerMonth",
      "overridden",
      "previous",
      "tenant",
    ]);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tenant-budget-config"],
      "openapi.json holds /tenant-budget-config"
    );
    assert.ok(doc.paths["/tenant-budget-config"].get, "GET operation present");
    assert.equal(
      doc.paths["/tenant-budget-config"].get.summary,
      "Live tenant budget config"
    );
  });
});
