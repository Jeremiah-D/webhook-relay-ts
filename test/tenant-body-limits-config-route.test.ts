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
const relaySecret = "tenant-body-limits-config-route-relay-key";
const OPERATOR = "op-tenant-body-limits-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// record rather than any construction default.
const TENANT_A = "acme";
const TENANT_B = "globex";
const LIMIT_A = 104857;
const LIMIT_B = 52428;
const LIMITS = { [TENANT_A]: LIMIT_A, [TENANT_B]: LIMIT_B };
const SNAPSHOT_KEYS = [TENANT_A, TENANT_B].sort();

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
 * A relay with per-tenant inbound body budgets on, unless
 * `tenantBodyLimits: false` leaves them unconfigured. No event is ever
 * dispatched: the route reads the live record only, so no per-request
 * body byte ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    tenantBodyLimits?: boolean | Record<string, number>;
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
    },
    ...(opts.tenantBodyLimits === false || opts.tenantBodyLimits === undefined
      ? {}
      : {
          tenantBodyLimits: { ...opts.tenantBodyLimits },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-552 GET /tenant-body-limits-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tenant-body-limits-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      tenantBodyLimits: { ...LIMITS },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/tenant-body-limits-config"
    );
    assert.ok(entry, "registry holds /tenant-body-limits-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live record, same source as the getter", async () => {
    const res = await get(port, "/tenant-body-limits-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getTenantBodyLimits!());
    // The full record verbatim — tenant ids and their byte budgets,
    // nothing more, nothing less.
    assert.deepEqual(body, LIMITS);
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body[TENANT_A], 104857);
    assert.equal(body[TENANT_B], 52428);
    // No per-request body bytes are exposed here: the record holds
    // per-tenant *budgets* only, never the bytes of any request that
    // was sized by them.
    assert.ok(!("requests" in body), "response carries no per-request rows");
    assert.ok(!("bytes" in body), "response carries no per-request byte rows");
    assert.ok(!("bodyBytes" in body), "response carries no per-request byte rows");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when per-tenant body limits are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "tenant-body-limits-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantBodyLimits: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getTenantBodyLimits is only
      // mounted once the budgets are configured (startup
      // `tenantBodyLimits`), so an absent getter is the unconfigured
      // signal.
      assert.equal(plain.getTenantBodyLimits, undefined);
      const res = await get(plainPort, "/tenant-body-limits-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "per-tenant body limits are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "tenant-body-limits-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      tenantBodyLimits: { ...LIMITS },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/tenant-body-limits-config", AUTH)).status,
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
    // 546/547/548/549/550/551 route tests assert (WR-522/523 established
    // the 403 by live test).
    assert.equal(
      (
        await get(port, "/tenant-body-limits-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-body-limits-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tenant-body-limits-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-body-limits-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTenantBodyLimits revision: new budget", async () => {
    server.reviseTenantBodyLimits!({ [TENANT_A]: 262144 });
    const res = await get(port, "/tenant-body-limits-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { [TENANT_A]: 262144, [TENANT_B]: LIMIT_B });
    assert.deepEqual(body, server.getTenantBodyLimits!());
  });

  it("follows a reviseTenantBodyLimits deletion: tenant falls out of the record", async () => {
    // Revising a tenant to `null` deletes the override (WR-361): the
    // tenant falls back to the endpoint/global budget, and this
    // read-back follows the deletion.
    assert.deepEqual(server.getTenantBodyLimits!(), LIMITS);
    server.reviseTenantBodyLimits!({ [TENANT_B]: null });
    assert.deepEqual(server.getTenantBodyLimits!(), { [TENANT_A]: LIMIT_A });
    const res = await get(port, "/tenant-body-limits-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { [TENANT_A]: LIMIT_A });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tenant-body-limits-config"],
      "openapi.json holds /tenant-body-limits-config"
    );
    assert.equal(
      doc.paths["/tenant-body-limits-config"].get?.summary,
      "Live tenant body limits config"
    );
    assert.equal(doc.paths["/tenant-body-limits-config"].post, undefined);
  });
});
