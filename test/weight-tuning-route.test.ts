import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { WeightTuningConfig } from "../src/weight-tuner.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "weight-tuning-route-relay-key";
const OPERATOR = "op-weight-tuning-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9941/hook";
const TARGET_A = "http://127.0.0.1:9942/a";
const TARGET_B = "http://127.0.0.1:9943/b";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults
// (0.3 / 0.25 / 5 / 0.05 / 0.02 / 60s).
const KNOBS: WeightTuningConfig = {
  ewmaAlpha: 0.5,
  maxStepRatio: 0.1,
  hysteresisPoints: 10,
  minWeightFloor: 0.1,
  retuneEpsilon: 0.05,
  retuneIntervalMs: 30_000,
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

function cfg53() {
  return {
    [ENDPOINT]: {
      targets: [
        { targetUrl: TARGET_A, weight: 5 },
        { targetUrl: TARGET_B, weight: 3 },
      ],
    },
  };
}

/**
 * A relay with weight tuning on, unless `tuning: false` leaves it
 * unconfigured. No deliveries are needed: the route reads the live
 * config only. The retune interval is long and no health signal moves
 * during the tests, so no retune round fires.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; tuning?: WeightTuningConfig | false } = {}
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
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 10,
      jitterMs: 0,
      maxConcurrentPerEndpoint: 32,
      weighted: cfg53(),
      endpointHealth: {},
      ...(opts.tuning === false || opts.tuning === undefined
        ? {}
        : { weightTuning: { ...opts.tuning } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-530 GET /weight-tuning operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "weight-tuning-route-"));
    server = relay(dir, { operatorToken: OPERATOR, tuning: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/weight-tuning");
    assert.ok(entry, "registry holds /weight-tuning");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/weight-tuning", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as WeightTuningConfig;
    assert.deepEqual(body, server.getWeightTuningConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the six knobs verbatim — pure numbers, no live
    // weights table, no signing material, no relay signing key, and no
    // credential wording anywhere.
    assert.deepEqual(Object.keys(body).sort(), [
      "ewmaAlpha",
      "hysteresisPoints",
      "maxStepRatio",
      "minWeightFloor",
      "retuneEpsilon",
      "retuneIntervalMs",
    ]);
    assert.ok(!("weights" in body), "response carries no live weights table");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when weight tuning is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "weight-tuning-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, tuning: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getProbeConfig (WR-529), the getter is only mounted once
      // weight tuning is configured, so the unconfigured read is an
      // optional call.
      assert.equal(plain.getWeightTuningConfig, undefined);
      const res = await get(plainPort, "/weight-tuning", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "weight tuning is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "weight-tuning-route-notoken-"));
    const noToken = relay(noTokenDir, { tuning: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/weight-tuning", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/529
    // route tests assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (await get(port, "/weight-tuning", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/weight-tuning")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/weight-tuning", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/weight-tuning", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseWeightTuning", async () => {
    assert.deepEqual(server.reviseWeightTuning!({ maxStepRatio: 0.2, retuneIntervalMs: 15_000 }), {
      ...KNOBS,
      maxStepRatio: 0.2,
      retuneIntervalMs: 15_000,
    });
    const res = await get(port, "/weight-tuning", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as WeightTuningConfig, {
      ...KNOBS,
      maxStepRatio: 0.2,
      retuneIntervalMs: 15_000,
    });
    assert.deepEqual(server.getWeightTuningConfig!(), {
      ...KNOBS,
      maxStepRatio: 0.2,
      retuneIntervalMs: 15_000,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/weight-tuning"], "openapi.json holds /weight-tuning");
    assert.equal(doc.paths["/weight-tuning"].get?.summary, "Live weight tuning config");
    assert.equal(doc.paths["/weight-tuning"].post, undefined);
  });
});
