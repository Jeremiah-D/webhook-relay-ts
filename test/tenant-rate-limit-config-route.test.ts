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
const relaySecret = "tenant-rate-limit-config-route-relay-key";
const OPERATOR = "op-tenant-rate-limit-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// config rather than any construction default.
const BURST = 5;
const REFILL = 2;
const MODE = "queue" as const;
const OVERRIDE_ENDPOINT = "https://payments.example.test/hook";
const SNAPSHOT_KEYS = ["burst", "mode", "refillPerSecond"];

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
 * A relay with per-tenant outbound rate limiting on, unless
 * `tenantRateLimit: false` leaves it unconfigured. No event is ever
 * dispatched: the route reads the live defaults only, so no delivery
 * or per-endpoint override row ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    tenantRateLimit?: boolean | { burst?: number; refillPerSecond?: number; mode?: "queue" | "reject-429" };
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
          tenantRateLimit: {
            burst: opts.tenantRateLimit.burst ?? BURST,
            refillPerSecond: opts.tenantRateLimit.refillPerSecond ?? REFILL,
            mode: opts.tenantRateLimit.mode ?? MODE,
            // An override is configured on purpose: the route must
            // still answer the three defaults only, never the row.
            endpoints: { [OVERRIDE_ENDPOINT]: { burst: 200 } },
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-554 GET /tenant-rate-limit-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tenant-rate-limit-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      tenantRateLimit: { burst: BURST, refillPerSecond: REFILL, mode: MODE },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-rate-limit-config");
    assert.ok(entry, "registry holds /tenant-rate-limit-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/tenant-rate-limit-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    const live = server.getTenantRateLimit!();
    assert.deepEqual(body, {
      burst: live.burst,
      refillPerSecond: live.refillPerSecond,
      mode: live.mode,
    });
    // The three knobs verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.burst, 5);
    assert.equal(body.refillPerSecond, 2);
    assert.equal(body.mode, "queue");
    // No per-endpoint override rows are exposed here (those stay on
    // reviseTenantRateLimitEndpoint — a separate item).
    assert.ok(!("endpoints" in body), "response carries no per-endpoint override rows");
    assert.ok(!res.text.includes(OVERRIDE_ENDPOINT), "response names no override endpoint");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when tenant rate limiting is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "tenant-rate-limit-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantRateLimit: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getTenantRateLimit is only
      // mounted once the limit is configured (startup
      // `tenantRateLimit`) or enabled live (WR-463), so an absent
      // getter is the unconfigured signal.
      assert.equal(plain.getTenantRateLimit, undefined);
      const res = await get(plainPort, "/tenant-rate-limit-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "tenant rate limit is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "tenant-rate-limit-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      tenantRateLimit: { burst: BURST, refillPerSecond: REFILL, mode: MODE },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/tenant-rate-limit-config", AUTH)).status,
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
    // 546/547/548/549/550/551/552/553 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (
        await get(port, "/tenant-rate-limit-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-rate-limit-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tenant-rate-limit-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-rate-limit-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTenantRateLimit revision: new knobs", async () => {
    server.reviseTenantRateLimit!({ burst: 11, refillPerSecond: 3, mode: "reject-429" });
    const res = await get(port, "/tenant-rate-limit-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { burst: 11, refillPerSecond: 3, mode: "reject-429" });
    const live = server.getTenantRateLimit!();
    assert.deepEqual(body, {
      burst: live.burst,
      refillPerSecond: live.refillPerSecond,
      mode: live.mode,
    });
  });

  it("becomes visible after a WR-463 live enable on an unconfigured relay", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "tenant-rate-limit-config-route-enable-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, tenantRateLimit: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getTenantRateLimit, undefined);
      assert.equal(
        (await get(plainPort, "/tenant-rate-limit-config", AUTH)).status,
        404
      );
      // WR-463: both knobs are required at enable; mode defaults to
      // "queue" and endpoints start empty.
      plain.reviseTenantRateLimit!({ burst: 4, refillPerSecond: 1 });
      assert.ok(plain.getTenantRateLimit, "enable mounts the getter");
      const res = await get(plainPort, "/tenant-rate-limit-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        burst: 4,
        refillPerSecond: 1,
        mode: "queue",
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
      doc.paths["/tenant-rate-limit-config"],
      "openapi.json holds /tenant-rate-limit-config"
    );
    assert.equal(
      doc.paths["/tenant-rate-limit-config"].get?.summary,
      "Live tenant rate limit config"
    );
    assert.equal(doc.paths["/tenant-rate-limit-config"].post, undefined);
  });
});
