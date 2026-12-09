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
const relayKey = "egress-residency-config-route-relay-key";
const OPERATOR = "op-egress-residency-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
// Operator-curated table (TEST-NET ranges). No delivery ever happens
// here — the route only reads the gate's per-tenant table — but the
// gate still validates the table at construction.
const TABLE = [
  { cidr: "203.0.113.0/24", country: "DE" },
  { cidr: "198.51.100.0/24", country: "US" },
  { cidr: "192.0.2.0/24", country: "FR" },
];
const TENANT_EU = "tenant-eu";
const TENANT_US = "tenant-us";
const TENANT_NONE = "tenant-none";
const EU_COUNTRIES = ["DE", "FR"];
const US_COUNTRIES = ["US"];
const euPath = (tenant: string) =>
  `/egress-residency-config?tenant=${encodeURIComponent(tenant)}`;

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
 * A relay with the egress residency gate on, unless
 * `egressResidency: false` leaves it unconfigured. No event is ever
 * dispatched: the route reads the live per-tenant table only, so no
 * delivery or per-tenant delivery row ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    egressResidency?: false | { allowed: Record<string, string[]> };
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    // No `sender` stub here on purpose: the egress residency gate
    // lives on the default sender, and `createRelayServer` only
    // builds it when no custom sender is injected. No delivery ever
    // happens in these tests, so the default sender never dials.
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.egressResidency === false || opts.egressResidency === undefined
      ? {}
      : {
          egressResidency: {
            table: TABLE,
            allowedEgressCountries: opts.egressResidency.allowed,
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-557 GET /egress-residency-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "egress-residency-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      egressResidency: {
        allowed: { [TENANT_EU]: EU_COUNTRIES, [TENANT_US]: US_COUNTRIES },
      },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a tenant query param", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/egress-residency-config");
    assert.ok(entry, "registry holds /egress-residency-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.ok(
      (entry.queryParams ?? []).some((q) => q.name === "tenant"),
      "registry documents the tenant query param"
    );
  });

  it("returns the live allowlist, same source as getEgressResidency()", async () => {
    const res = await get(port, euPath(TENANT_EU), AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { tenant: TENANT_EU, countries: EU_COUNTRIES });
    assert.deepEqual(body, {
      tenant: TENANT_EU,
      countries: server.getEgressResidency!(TENANT_EU),
    });
    // The tenant echo plus the live list — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), ["countries", "tenant"]);
    assert.equal(body.tenant, TENANT_EU);
    // No other tenant's allowlist leaks into this tenant's read-back.
    assert.ok(!res.text.includes(TENANT_US), "response names no other tenant");
    assert.ok(!res.text.includes('"US"'), "response carries no other tenant's countries");
  });

  it("400s when the tenant query parameter is missing or empty", async () => {
    const res = await get(port, "/egress-residency-config", AUTH);
    assert.equal(res.status, 400);
    assert.deepEqual(JSON.parse(res.text), { error: "tenant query parameter is required" });
    const empty = await get(port, "/egress-residency-config?tenant=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), { error: "tenant query parameter is required" });
  });

  it("404s when the egress residency gate is not configured", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "egress-residency-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, egressResidency: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted; it returns undefined when the
      // gate was never configured, so an absent list is the signal.
      assert.equal(plain.getEgressResidency!(TENANT_EU), undefined);
      const res = await get(plainPort, euPath(TENANT_EU), AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "egress residency gate is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("404s for a tenant with no residency entry (unlimited)", async () => {
    assert.equal(server.getEgressResidency!(TENANT_NONE), undefined);
    const res = await get(port, euPath(TENANT_NONE), AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "egress residency gate is not configured",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "egress-residency-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      egressResidency: {
        allowed: { [TENANT_EU]: EU_COUNTRIES, [TENANT_US]: US_COUNTRIES },
      },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, euPath(TENANT_EU), AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549/550/551/552/553/554/555/556 route tests assert
    // (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, euPath(TENANT_EU), {
          // Built by concatenation on purpose: a literal wrong bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-egress-residency-config-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, euPath(TENANT_EU))).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/egress-residency-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/egress-residency-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEgressResidency revision: new list", async () => {
    server.reviseEgressResidency!(TENANT_EU, ["DE"]);
    const res = await get(port, euPath(TENANT_EU), AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { tenant: TENANT_EU, countries: ["DE"] });
    const live = server.getEgressResidency!(TENANT_EU);
    assert.deepEqual(JSON.parse(res.text), { tenant: TENANT_EU, countries: live });
  });

  it("404s again after reviseEgressResidency(null) clears the tenant", async () => {
    server.reviseEgressResidency!(TENANT_EU, null);
    assert.equal(server.getEgressResidency!(TENANT_EU), undefined);
    const res = await get(port, euPath(TENANT_EU), AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "egress residency gate is not configured",
    });
    // The other tenant's read-back is untouched by the clear.
    const other = await get(port, euPath(TENANT_US), AUTH);
    assert.equal(other.status, 200);
    assert.deepEqual(JSON.parse(other.text), { tenant: TENANT_US, countries: US_COUNTRIES });
  });
});
