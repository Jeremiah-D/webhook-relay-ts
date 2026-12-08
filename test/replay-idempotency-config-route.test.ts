import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { ReplayIdempotencyConfig } from "../src/replay-idempotency.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "replay-idempotency-route-relay-key";
const OPERATOR = "op-replay-idempotency-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9941/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (86_400_000 / 10_000).
const KNOBS: ReplayIdempotencyConfig = {
  windowMs: 3_600_000,
  maxEntries: 500,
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
 * A relay with the dead-letter replay idempotency guard on, unless
 * `guard: false` leaves it unconfigured. No deliveries are needed:
 * the route reads the live config only, and the guard index stays
 * empty during the tests, so no replay is ever suppressed.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; guard?: ReplayIdempotencyConfig | false } = {}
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
    ...(opts.guard === false || opts.guard === undefined
      ? {}
      : { retry: { replayIdempotency: { ...opts.guard } } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-533 GET /replay-idempotency operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "replay-idempotency-route-"));
    server = relay(dir, { operatorToken: OPERATOR, guard: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/replay-idempotency");
    assert.ok(entry, "registry holds /replay-idempotency");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/replay-idempotency", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as ReplayIdempotencyConfig;
    assert.deepEqual(body, server.getReplayIdempotencyConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the two knobs verbatim — pure numbers, no
    // delivered records, no signing material, no relay signing key,
    // and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), ["maxEntries", "windowMs"]);
    assert.ok(!("oldestRecordAtMs" in body), "response carries no delivered-record timestamp");
    assert.ok(!("records" in body), "response carries no delivered records");
    assert.ok(!("delivered" in body), "response carries no delivered flag");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when replay idempotency is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "replay-idempotency-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, guard: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getAutoReplayScheduleConfig (WR-532), the getter is only
      // mounted once replay idempotency is configured, so the
      // unconfigured read is an optional call.
      assert.equal(plain.getReplayIdempotencyConfig, undefined);
      const res = await get(plainPort, "/replay-idempotency", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "replay idempotency is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "replay-idempotency-route-notoken-"));
    const noToken = relay(noTokenDir, { guard: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/replay-idempotency", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532 route tests assert (WR-522/523 established the
    // 403 by live test).
    assert.equal(
      (await get(port, "/replay-idempotency", { authorization: "Bearer definitely-not-operator" })).status,
      403
    );
    assert.equal((await get(port, "/replay-idempotency")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/replay-idempotency", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/replay-idempotency", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseReplayIdempotency", async () => {
    assert.deepEqual(server.reviseReplayIdempotency!({ maxEntries: 250 }), {
      ...KNOBS,
      maxEntries: 250,
    });
    const res = await get(port, "/replay-idempotency", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as ReplayIdempotencyConfig, {
      ...KNOBS,
      maxEntries: 250,
    });
    assert.deepEqual(server.getReplayIdempotencyConfig!(), {
      ...KNOBS,
      maxEntries: 250,
    });
  });

  it("becomes readable after the WR-460 enable (reviseReplayIdempotency on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "replay-idempotency-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, guard: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getReplayIdempotencyConfig, undefined);
      assert.equal((await get(freshPort, "/replay-idempotency", AUTH)).status, 404);
      // The WR-460 enable mounts the getter; missing fields take the
      // defaults (86_400_000 / 10_000).
      assert.deepEqual(fresh.reviseReplayIdempotency!({ windowMs: 3_600_000 }), {
        windowMs: 3_600_000,
        maxEntries: 10_000,
      });
      const res = await get(freshPort, "/replay-idempotency", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as ReplayIdempotencyConfig, {
        windowMs: 3_600_000,
        maxEntries: 10_000,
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
    assert.ok(doc.paths["/replay-idempotency"], "openapi.json holds /replay-idempotency");
    assert.equal(doc.paths["/replay-idempotency"].get?.summary, "Live replay idempotency guard config");
    assert.equal(doc.paths["/replay-idempotency"].post, undefined);
  });
});
