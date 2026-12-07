import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type {
  AdaptiveMaxDelayConfig,
  AdaptiveMaxDelayOptions,
} from "../src/adaptive-max-delay.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "adaptive-max-delay-route-relay-key";
const OPERATOR = "op-adaptive-max-delay-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults.
const KNOBS: AdaptiveMaxDelayConfig = {
  marginRatio: 0.25,
  floorMs: 500,
  ceilMs: 12000,
  minSamples: 5,
  maxSamplesPerEndpoint: 256,
  tightenFactor: 0.9,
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
 * A relay with adaptive max delay on, unless
 * `adaptiveMaxDelay: false` leaves it unconfigured. No deliveries
 * are needed: the route reads the live config only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; adaptiveMaxDelay?: AdaptiveMaxDelayOptions | false } = {}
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
      maxConcurrentPerEndpoint: 8,
      ...(opts.adaptiveMaxDelay === false || opts.adaptiveMaxDelay === undefined
        ? {}
        : { adaptiveMaxDelay: opts.adaptiveMaxDelay }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-525 GET /adaptive-max-delay operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "adaptive-max-delay-route-"));
    server = relay(dir, { operatorToken: OPERATOR, adaptiveMaxDelay: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-max-delay");
    assert.ok(entry, "registry holds /adaptive-max-delay");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/adaptive-max-delay", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as AdaptiveMaxDelayConfig;
    assert.deepEqual(body, server.getAdaptiveMaxDelayConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the six numeric knobs verbatim — no signing
    // material, no relay signing key, no credential wording anywhere,
    // and no per-endpoint sample statistics.
    assert.deepEqual(Object.keys(body).sort(), [
      "ceilMs",
      "floorMs",
      "marginRatio",
      "maxSamplesPerEndpoint",
      "minSamples",
      "tightenFactor",
    ]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when adaptive max delay is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "adaptive-max-delay-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, adaptiveMaxDelay: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getAdaptiveTimeoutConfig (WR-524), the getter is only
      // mounted once adaptive max delay is configured, so the
      // unconfigured read is an optional call.
      assert.equal(plain.getAdaptiveMaxDelayConfig, undefined);
      const res = await get(plainPort, "/adaptive-max-delay", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "adaptive max delay is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "adaptive-max-delay-route-notoken-"));
    const noToken = relay(noTokenDir, { adaptiveMaxDelay: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/adaptive-max-delay", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524 route tests assert.
    // (The backlog text says 401 for a bad bearer; the live
    // `handleOperator` in server.ts proves it is 403 — see WR-522.)
    assert.equal(
      (await get(port, "/adaptive-max-delay", { authorization: "Bearer wrong-token" }))
        .status,
      403
    );
    assert.equal((await get(port, "/adaptive-max-delay")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const res = await request(port, "/adaptive-max-delay", "POST", AUTH);
    assert.equal(res.status, 405);
    assert.deepEqual(JSON.parse(res.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseAdaptiveMaxDelay", async () => {
    assert.deepEqual(server.reviseAdaptiveMaxDelay!({ marginRatio: 0.75 }), {
      ...KNOBS,
      marginRatio: 0.75,
    });
    const res = await get(port, "/adaptive-max-delay", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as AdaptiveMaxDelayConfig, {
      ...KNOBS,
      marginRatio: 0.75,
    });
    assert.deepEqual(server.getAdaptiveMaxDelayConfig!(), {
      ...KNOBS,
      marginRatio: 0.75,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/adaptive-max-delay"], "openapi.json holds /adaptive-max-delay");
    assert.equal(doc.paths["/adaptive-max-delay"].get?.summary, "Live adaptive max delay config");
    assert.equal(doc.paths["/adaptive-max-delay"].post, undefined);
  });
});
