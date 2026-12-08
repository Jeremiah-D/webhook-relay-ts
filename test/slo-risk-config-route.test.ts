import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { SloRiskConfig } from "../src/retry.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "slo-risk-config-route-relay-key";
const OPERATOR = "op-slo-risk-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9942/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults
// (0.8 / 0.2 / 3 / 0.7 / 3).
const KNOBS: SloRiskConfig = {
  warnRatio: 0.6,
  ewmaAlpha: 0.3,
  minSamples: 5,
  clearRatio: 0.5,
  trendHorizon: 7,
};
const KNOB_KEYS = [
  "clearRatio",
  "ewmaAlpha",
  "minSamples",
  "trendHorizon",
  "warnRatio",
];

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
 * A relay with the SLO-risk predictor on, unless `sloRisk: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only, and no observation ever runs during the
 * tests, so the per-endpoint risk rows stay untouched.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; sloRisk?: SloRiskConfig | false } = {}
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
      latency: {
        sloMs: 1000,
        ...(opts.sloRisk === false || opts.sloRisk === undefined
          ? {}
          : { sloRisk: { ...opts.sloRisk } }),
      },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-535 GET /slo-risk-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "slo-risk-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, sloRisk: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/slo-risk-config");
    assert.ok(entry, "registry holds /slo-risk-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/slo-risk-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as SloRiskConfig;
    assert.deepEqual(body, server.getSloRiskConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the five knobs verbatim — pure numbers, no
    // per-endpoint risk rows, no signing material, no relay signing
    // key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!Array.isArray(body), "response is an object, not a risk-rows array");
    assert.ok(!("endpoint" in body), "response carries no per-endpoint risk row");
    assert.ok(!("rows" in body), "response carries no risk rows");
    assert.ok(!("atRisk" in body), "response carries no at-risk latch");
    assert.ok(!("score" in body), "response carries no risk score");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when SLO risk is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "slo-risk-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, sloRisk: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getReplayEgressConfig (WR-534), the getter is only
      // mounted once SLO risk is configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getSloRiskConfig, undefined);
      const res = await get(plainPort, "/slo-risk-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "slo risk is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "slo-risk-config-route-notoken-"));
    const noToken = relay(noTokenDir, { sloRisk: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/slo-risk-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534 route tests assert (WR-522/523 established
    // the 403 by live test).
    assert.equal(
      (await get(port, "/slo-risk-config", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/slo-risk-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/slo-risk-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/slo-risk-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseSloRisk", async () => {
    assert.deepEqual(server.reviseSloRisk!({ warnRatio: 0.9, minSamples: 2 }), {
      ...KNOBS,
      warnRatio: 0.9,
      minSamples: 2,
    });
    const res = await get(port, "/slo-risk-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as SloRiskConfig, {
      ...KNOBS,
      warnRatio: 0.9,
      minSamples: 2,
    });
    assert.deepEqual(server.getSloRiskConfig!(), {
      ...KNOBS,
      warnRatio: 0.9,
      minSamples: 2,
    });
  });

  it("becomes readable after the WR-473 enable (reviseSloRisk on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "slo-risk-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, sloRisk: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getSloRiskConfig, undefined);
      assert.equal((await get(freshPort, "/slo-risk-config", AUTH)).status, 404);
      // The WR-473 enable mounts the getter; the patch must set at
      // least one knob (an empty patch is a RangeError). Defaults
      // fill the other four knobs (0.8 / 0.2 / 3 / 0.7 / 3).
      assert.deepEqual(fresh.reviseSloRisk!({ warnRatio: 0.6 }), {
        warnRatio: 0.6,
        ewmaAlpha: 0.2,
        minSamples: 3,
        clearRatio: 0.7,
        trendHorizon: 3,
      });
      const res = await get(freshPort, "/slo-risk-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as SloRiskConfig, {
        warnRatio: 0.6,
        ewmaAlpha: 0.2,
        minSamples: 3,
        clearRatio: 0.7,
        trendHorizon: 3,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no per-endpoint risk rows", async () => {
    const res = await get(port, "/slo-risk-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    for (const key of Object.keys(body)) {
      assert.equal(typeof body[key], "number", `${key} is a pure number`);
    }
    assert.ok(!("endpoint" in body));
    assert.ok(!("rows" in body));
    assert.ok(!("endpoints" in body));
    assert.ok(!("atRisk" in body));
    assert.ok(!("elevated" in body));
    assert.ok(!("score" in body));
    assert.ok(!("prediction" in body));
    assert.ok(!("stats" in body));
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/slo-risk-config"], "openapi.json holds /slo-risk-config");
    assert.equal(doc.paths["/slo-risk-config"].get?.summary, "Live SLO risk config");
    assert.equal(doc.paths["/slo-risk-config"].post, undefined);
  });
});
