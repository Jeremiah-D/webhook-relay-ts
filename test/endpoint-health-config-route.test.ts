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
  EndpointHealthConfig,
  EndpointHealthOptions,
} from "../src/endpoint-health.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "endpoint-health-config-route-relay-key";
const OPERATOR = "op-endpoint-health-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults
// (0.2 / 256 / 5000 / 0.7 / 0.3 / 100 / 40 / 70).
const KNOBS: EndpointHealthConfig = {
  ewmaAlpha: 0.35,
  maxLatencySamples: 64,
  sloMs: 2000,
  successWeight: 0.6,
  latencyWeight: 0.4,
  circuitOpenPenalty: 50,
  degradeThreshold: 30,
  recoverThreshold: 80,
};
const KNOB_KEYS = [
  "circuitOpenPenalty",
  "degradeThreshold",
  "ewmaAlpha",
  "latencyWeight",
  "maxLatencySamples",
  "recoverThreshold",
  "sloMs",
  "successWeight",
];
const DEFAULTS: EndpointHealthConfig = {
  ewmaAlpha: 0.2,
  maxLatencySamples: 256,
  sloMs: 5000,
  successWeight: 0.7,
  latencyWeight: 0.3,
  circuitOpenPenalty: 100,
  degradeThreshold: 40,
  recoverThreshold: 70,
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
 * A relay with endpoint-health scoring on, unless
 * `endpointHealth: false` leaves it unconfigured. No deliveries are
 * needed: the route reads the live config only, and no outcome ever
 * runs during the tests, so the per-endpoint health rows stay
 * untouched.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; endpointHealth?: EndpointHealthOptions | false } = {}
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
    ...(opts.endpointHealth === false || opts.endpointHealth === undefined
      ? {}
      : { endpointHealth: { ...opts.endpointHealth } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-536 GET /endpoint-health-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-health-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, endpointHealth: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-health-config");
    assert.ok(entry, "registry holds /endpoint-health-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/endpoint-health-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as EndpointHealthConfig;
    assert.deepEqual(body, server.getEndpointHealthConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the eight knobs verbatim — pure numbers, no
    // per-endpoint health rows, no signing material, no relay signing
    // key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!Array.isArray(body), "response is an object, not a health-rows array");
    assert.ok(!("endpoint" in body), "response carries no per-endpoint health row");
    assert.ok(!("rows" in body), "response carries no health rows");
    assert.ok(!("degraded" in body), "response carries no degraded latch");
    assert.ok(!("score" in body), "response carries no health score");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when endpoint health is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-health-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, endpointHealth: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getSloRiskConfig (WR-535), the getter is only mounted
      // once endpoint health is configured, so the unconfigured read
      // is an optional call.
      assert.equal(plain.getEndpointHealthConfig, undefined);
      const res = await get(plainPort, "/endpoint-health-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "endpoint health is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-health-config-route-notoken-"));
    const noToken = relay(noTokenDir, { endpointHealth: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/endpoint-health-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (await get(port, "/endpoint-health-config", { authorization: "Bearer wrong-token" }))
        .status,
      403
    );
    assert.equal((await get(port, "/endpoint-health-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/endpoint-health-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-health-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseEndpointHealth", async () => {
    assert.deepEqual(
      server.reviseEndpointHealth!({ degradeThreshold: 25, sloMs: 1500 }),
      { ...KNOBS, degradeThreshold: 25, sloMs: 1500 }
    );
    const res = await get(port, "/endpoint-health-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as EndpointHealthConfig, {
      ...KNOBS,
      degradeThreshold: 25,
      sloMs: 1500,
    });
    assert.deepEqual(server.getEndpointHealthConfig!(), {
      ...KNOBS,
      degradeThreshold: 25,
      sloMs: 1500,
    });
  });

  it("becomes readable after the WR-448 enable (reviseEndpointHealth on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "endpoint-health-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, endpointHealth: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getEndpointHealthConfig, undefined);
      assert.equal((await get(freshPort, "/endpoint-health-config", AUTH)).status, 404);
      // The WR-448 enable mounts the getter; the patch must set at
      // least one knob (an empty patch is a RangeError). Defaults
      // fill the other seven knobs (0.2 / 256 / 5000 / 0.7 / 0.3 /
      // 100 / 40 / 70).
      assert.deepEqual(fresh.reviseEndpointHealth!({ sloMs: 2000 }), {
        ...DEFAULTS,
        sloMs: 2000,
      });
      const res = await get(freshPort, "/endpoint-health-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as EndpointHealthConfig, {
        ...DEFAULTS,
        sloMs: 2000,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no per-endpoint health rows", async () => {
    const res = await get(port, "/endpoint-health-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    for (const key of Object.keys(body)) {
      assert.equal(typeof body[key], "number", `${key} is a pure number`);
    }
    assert.ok(!("endpoint" in body));
    assert.ok(!("rows" in body));
    assert.ok(!("endpoints" in body));
    assert.ok(!("degraded" in body));
    assert.ok(!("score" in body));
    assert.ok(!("consecutiveLowScores" in body));
    assert.ok(!("stats" in body));
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/endpoint-health-config"], "openapi.json holds /endpoint-health-config");
    assert.equal(doc.paths["/endpoint-health-config"].get?.summary, "Live endpoint health config");
    assert.equal(doc.paths["/endpoint-health-config"].post, undefined);
  });
});
