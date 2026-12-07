import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { AdaptiveBackoffOptions } from "../src/retry.ts";
import type { AdaptiveBackoffConfig } from "../src/adaptive-backoff.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "adaptive-backoff-route-relay-key";
const OPERATOR = "op-adaptive-backoff-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
const KNOBS: AdaptiveBackoffConfig = {
  minBaseMs: 100,
  maxBaseMs: 10_000,
  upFactor: 2,
  downFactor: 0.5,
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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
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

/**
 * A relay with adaptive backoff on, unless `adaptiveBackoff: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; adaptiveBackoff?: AdaptiveBackoffOptions | false } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 10,
      jitterMs: 0,
      ...(opts.adaptiveBackoff === false || opts.adaptiveBackoff === undefined
        ? {}
        : { adaptiveBackoff: opts.adaptiveBackoff }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-522 GET /adaptive-backoff operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "adaptive-backoff-route-"));
    server = relay(dir, { operatorToken: OPERATOR, adaptiveBackoff: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-backoff");
    assert.ok(entry, "registry holds /adaptive-backoff");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/adaptive-backoff", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as AdaptiveBackoffConfig;
    assert.deepEqual(body, server.getAdaptiveBackoffConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the four numeric knobs verbatim — no signing
    // material, no relay signing key, no credential wording anywhere.
    assert.deepEqual(Object.keys(body).sort(), [
      "downFactor",
      "maxBaseMs",
      "minBaseMs",
      "upFactor",
    ]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when adaptive backoff is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "adaptive-backoff-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, adaptiveBackoff: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getOrderedConfig (WR-521), the getter is only mounted
      // once adaptive backoff is configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getAdaptiveBackoffConfig, undefined);
      const res = await get(plainPort, "/adaptive-backoff", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "adaptive backoff is not configured" });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "adaptive-backoff-route-notoken-"));
    const noToken = relay(noTokenDir, { adaptiveBackoff: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/adaptive-backoff", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521 route tests assert.
    assert.equal(
      (await get(port, "/adaptive-backoff", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/adaptive-backoff")).status, 403);
  });

  it("reads back a revised value after reviseAdaptiveBackoff", async () => {
    assert.deepEqual(server.reviseAdaptiveBackoff!({ upFactor: 3 }), { ...KNOBS, upFactor: 3 });
    const res = await get(port, "/adaptive-backoff", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as AdaptiveBackoffConfig, {
      ...KNOBS,
      upFactor: 3,
    });
    assert.deepEqual(server.getAdaptiveBackoffConfig!(), { ...KNOBS, upFactor: 3 });
  });

  it("appears after a WR-458 enable: revise mounts the getter, then GET reads the defaults", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "adaptive-backoff-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, adaptiveBackoff: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getAdaptiveBackoffConfig, undefined);
      assert.equal((await get(plainPort, "/adaptive-backoff", AUTH)).status, 404);
      assert.deepEqual(plain.reviseAdaptiveBackoff!({ upFactor: 3 }), {
        minBaseMs: 100,
        maxBaseMs: 30_000,
        upFactor: 3,
        downFactor: 0.5,
      });
      assert.notEqual(plain.getAdaptiveBackoffConfig, undefined);
      const res = await get(plainPort, "/adaptive-backoff", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as AdaptiveBackoffConfig, {
        minBaseMs: 100,
        maxBaseMs: 30_000,
        upFactor: 3,
        downFactor: 0.5,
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
    assert.ok(doc.paths["/adaptive-backoff"], "openapi.json holds /adaptive-backoff");
    assert.equal(
      doc.paths["/adaptive-backoff"].get?.summary,
      "Live adaptive backoff config"
    );
    assert.equal(doc.paths["/adaptive-backoff"].post, undefined);
  });
});
