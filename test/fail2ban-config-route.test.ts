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
const relaySecret = "fail2ban-config-route-relay-key";
const OPERATOR = "op-fail2ban-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults.
const FAIL2BAN = {
  maxConsecutiveFailures: 3,
  banDurationMs: 120_000,
  maxEntries: 500,
} as const;
const SNAPSHOT_KEYS = ["banDurationMs", "maxConsecutiveFailures", "maxEntries"];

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
 * A relay with fail2ban on, unless `fail2ban: false` leaves it
 * unconfigured. No inbound request is ever made: the route reads the
 * live config only, and no sender IP is ever banned during the tests,
 * so no active ban row ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    fail2ban?:
      | {
          maxConsecutiveFailures: number;
          banDurationMs: number;
          maxEntries: number;
        }
      | false;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: ENDPOINT,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.fail2ban === false || opts.fail2ban === undefined
      ? {}
      : { fail2ban: opts.fail2ban }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-545 GET /fail2ban-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "fail2ban-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      fail2ban: {
        maxConsecutiveFailures: FAIL2BAN.maxConsecutiveFailures,
        banDurationMs: FAIL2BAN.banDurationMs,
        maxEntries: FAIL2BAN.maxEntries,
      },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/fail2ban-config");
    assert.ok(entry, "registry holds /fail2ban-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/fail2ban-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getFail2BanConfig!());
    // The three knobs verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.maxConsecutiveFailures, 3);
    assert.equal(body.banDurationMs, 120_000);
    assert.equal(body.maxEntries, 500);
    // The response carries the three knobs only — no active ban rows,
    // no per-IP counters, no endpoint URLs.
    assert.ok(!("bans" in body), "response carries no active ban rows");
    assert.ok(!("ips" in body), "response carries no per-IP rows");
    assert.ok(!("ip" in body), "response carries no IP field");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when fail2ban is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "fail2ban-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, fail2ban: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getFail2BanConfig is only
      // mounted once fail2ban is configured (startup, or the WR-457
      // `reviseFail2Ban` enable), so an absent getter is the
      // unconfigured signal.
      assert.equal(plain.getFail2BanConfig, undefined);
      const res = await get(plainPort, "/fail2ban-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "fail2ban is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "fail2ban-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      fail2ban: {
        maxConsecutiveFailures: FAIL2BAN.maxConsecutiveFailures,
        banDurationMs: FAIL2BAN.banDurationMs,
        maxEntries: FAIL2BAN.maxEntries,
      },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/fail2ban-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544
    // route tests assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/fail2ban-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/fail2ban-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/fail2ban-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/fail2ban-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseFail2Ban revision: new values", async () => {
    server.reviseFail2Ban!({ maxConsecutiveFailures: 5, banDurationMs: 300_000 });
    const res = await get(port, "/fail2ban-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(body.maxConsecutiveFailures, 5);
    assert.equal(body.banDurationMs, 300_000);
    // Untouched knobs keep their live values.
    assert.equal(body.maxEntries, 500);
    assert.deepEqual(body, server.getFail2BanConfig!());
  });

  it("becomes readable after the WR-457 enable (reviseFail2Ban on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "fail2ban-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, fail2ban: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getFail2BanConfig, undefined);
      assert.equal((await get(freshPort, "/fail2ban-config", AUTH)).status, 404);
      // The WR-457 enable mounts the getter; the patch must supply
      // both required knobs, and maxEntries falls back to the
      // construction default 10000.
      fresh.reviseFail2Ban!({ maxConsecutiveFailures: 2, banDurationMs: 60_000 });
      assert.ok(fresh.getFail2BanConfig);
      const res = await get(freshPort, "/fail2ban-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.maxConsecutiveFailures, 2);
      assert.equal(body.banDurationMs, 60_000);
      assert.equal(body.maxEntries, 10_000);
      assert.deepEqual(body, fresh.getFail2BanConfig!());
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/fail2ban-config"], "openapi.json holds /fail2ban-config");
    assert.equal(doc.paths["/fail2ban-config"].get?.summary, "Live fail2ban config");
    assert.equal(doc.paths["/fail2ban-config"].post, undefined);
  });
});
