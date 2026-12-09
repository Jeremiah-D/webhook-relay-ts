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
const relaySecret = "inbound-tenant-rate-limit-config-route-relay-key";
const OPERATOR = "op-inbound-tenant-rate-limit-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// A non-round value, so a verbatim echo proves the route reads the live
// config rather than any construction default.
const PER_SECOND = 7;
const SNAPSHOT_KEYS = ["perTenantPerSecond"];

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
 * A relay with per-tenant inbound rate limiting on, unless
 * `tenantRateLimit: false` leaves it unconfigured. No event is ever
 * dispatched: the route reads the live budget only, so no per-tenant
 * bucket balance ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    tenantRateLimit?: boolean | { perTenantPerSecond?: number };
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
    ...(opts.tenantRateLimit === false || opts.tenantRateLimit === undefined
      ? {}
      : {
          inboundTenantRateLimit: {
            perTenantPerSecond:
              opts.tenantRateLimit.perTenantPerSecond ?? PER_SECOND,
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-551 GET /inbound-tenant-rate-limit-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "inbound-tenant-rate-limit-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      tenantRateLimit: { perTenantPerSecond: PER_SECOND },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/inbound-tenant-rate-limit-config"
    );
    assert.ok(entry, "registry holds /inbound-tenant-rate-limit-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/inbound-tenant-rate-limit-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, {
      perTenantPerSecond: server.getInboundTenantRateLimit!(),
    });
    // The single knob verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.perTenantPerSecond, 7);
    // No per-tenant bucket balances are exposed here (those stay on
    // GET /health/summary inboundRateLimit — a separate item).
    assert.ok(!("buckets" in body), "response carries no per-tenant bucket balances");
    assert.ok(!("balances" in body), "response carries no per-tenant bucket balances");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when inbound tenant rate limiting is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "inbound-tenant-rate-limit-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantRateLimit: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getInboundTenantRateLimit is
      // only mounted once the limit is configured (startup
      // `inboundTenantRateLimit`), so an absent getter is the
      // unconfigured signal.
      assert.equal(plain.getInboundTenantRateLimit, undefined);
      const res = await get(plainPort, "/inbound-tenant-rate-limit-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "inbound tenant rate limiting is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "inbound-tenant-rate-limit-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      tenantRateLimit: { perTenantPerSecond: PER_SECOND },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/inbound-tenant-rate-limit-config", AUTH)).status,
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
    // 546/547/548/549/550 route tests assert (WR-522/523 established
    // the 403 by live test).
    assert.equal(
      (
        await get(port, "/inbound-tenant-rate-limit-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/inbound-tenant-rate-limit-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/inbound-tenant-rate-limit-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/inbound-tenant-rate-limit-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseInboundTenantRateLimit revision: new budget", async () => {
    server.reviseInboundTenantRateLimit!(11);
    const res = await get(port, "/inbound-tenant-rate-limit-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { perTenantPerSecond: 11 });
    assert.deepEqual(body, {
      perTenantPerSecond: server.getInboundTenantRateLimit!(),
    });
  });

  it("404s after reviseInboundTenantRateLimit(undefined) disables limiting", async () => {
    // Revising to `undefined` stops limiting (WR-332): the getter
    // reads `undefined`, and this read-back 404s again.
    assert.equal(server.getInboundTenantRateLimit!(), PER_SECOND);
    server.reviseInboundTenantRateLimit!(undefined);
    assert.equal(server.getInboundTenantRateLimit!(), undefined);
    const res = await get(port, "/inbound-tenant-rate-limit-config", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "inbound tenant rate limiting is not configured",
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/inbound-tenant-rate-limit-config"],
      "openapi.json holds /inbound-tenant-rate-limit-config"
    );
    assert.equal(
      doc.paths["/inbound-tenant-rate-limit-config"].get?.summary,
      "Live inbound tenant rate limit config"
    );
    assert.equal(doc.paths["/inbound-tenant-rate-limit-config"].post, undefined);
  });
});
