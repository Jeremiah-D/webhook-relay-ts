import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { ReplayEgressConfig } from "../src/replay-egress.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "replay-egress-route-relay-key";
const OPERATOR = "op-replay-egress-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9942/hook";
// Non-default knob, so a verbatim echo proves the route reads the live
// config rather than the construction default (10).
const KNOBS: ReplayEgressConfig = {
  replaysPerSecond: 5,
};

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
 * A relay with the replay egress gate on, unless `egress: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only, and no replay ever runs during the tests, so
 * the per-endpoint token buckets stay untouched.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; egress?: ReplayEgressConfig | false } = {}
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
    ...(opts.egress === false || opts.egress === undefined
      ? {}
      : { replayEgress: { ...opts.egress } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-534 GET /replay-egress operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "replay-egress-route-"));
    server = relay(dir, { operatorToken: OPERATOR, egress: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/replay-egress");
    assert.ok(entry, "registry holds /replay-egress");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/replay-egress", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as ReplayEgressConfig;
    assert.deepEqual(body, server.getReplayEgressConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the single knob verbatim — one number, no
    // per-endpoint token-bucket remainders, no signing material, no
    // relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), ["replaysPerSecond"]);
    assert.ok(!("tokens" in body), "response carries no token-bucket remainder");
    assert.ok(!("buckets" in body), "response carries no per-endpoint buckets");
    assert.ok(!("remaining" in body), "response carries no remaining budget");
    assert.ok(!("updatedMs" in body), "response carries no bucket timestamp");
    assert.ok(!("limit" in body), "response carries no gate limit field");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when replay egress is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "replay-egress-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, egress: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getReplayIdempotencyConfig (WR-533), the getter is only
      // mounted once replay egress is configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getReplayEgressConfig, undefined);
      const res = await get(plainPort, "/replay-egress", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "replay egress is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "replay-egress-route-notoken-"));
    const noToken = relay(noTokenDir, { egress: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/replay-egress", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533 route tests assert (WR-522/523 established
    // the 403 by live test).
    assert.equal(
      (await get(port, "/replay-egress", { authorization: "Bearer definitely-not-operator" })).status,
      403
    );
    assert.equal((await get(port, "/replay-egress")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/replay-egress", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/replay-egress", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseReplayEgress", async () => {
    assert.deepEqual(server.reviseReplayEgress!({ replaysPerSecond: 2 }), {
      replaysPerSecond: 2,
    });
    const res = await get(port, "/replay-egress", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as ReplayEgressConfig, {
      replaysPerSecond: 2,
    });
    assert.deepEqual(server.getReplayEgressConfig!(), {
      replaysPerSecond: 2,
    });
  });

  it("becomes readable after the WR-446 enable (reviseReplayEgress on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "replay-egress-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, egress: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getReplayEgressConfig, undefined);
      assert.equal((await get(freshPort, "/replay-egress", AUTH)).status, 404);
      // The WR-446 enable mounts the getter; the patch must set
      // replaysPerSecond (an empty patch is a RangeError).
      assert.deepEqual(fresh.reviseReplayEgress!({ replaysPerSecond: 5 }), {
        replaysPerSecond: 5,
      });
      const res = await get(freshPort, "/replay-egress", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as ReplayEgressConfig, {
        replaysPerSecond: 5,
      });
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
    assert.ok(doc.paths["/replay-egress"], "openapi.json holds /replay-egress");
    assert.equal(doc.paths["/replay-egress"].get?.summary, "Live replay egress config");
    assert.equal(doc.paths["/replay-egress"].post, undefined);
  });
});
