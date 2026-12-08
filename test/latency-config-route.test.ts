import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { LatencyTrackerOptions } from "../src/latency.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "latency-config-route-relay-key";
const OPERATOR = "op-latency-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (5000 / 1024).
const KNOBS: Required<Pick<LatencyTrackerOptions, "sloMs" | "maxSamplesPerEndpoint">> = {
  sloMs: 400,
  maxSamplesPerEndpoint: 7,
};
const KNOB_KEYS = ["maxSamplesPerEndpoint", "sloMs"];
// The phase window starts at a different value from the latency window,
// so the independence test can tell the two apart.
const PHASES_WINDOW = 5;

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
 * A relay with latency SLO tracking on, unless `latency: false` leaves
 * it unconfigured. Phase tracking is on too (a distinct window), so the
 * independence test can revise the phases without touching the latency
 * knobs. No deliveries are needed: the route reads the live config
 * only, and no item is ever enqueued during the tests, so no latency
 * sample is ever taken and the per-endpoint rows stay empty.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    latency?: LatencyTrackerOptions | false;
    phases?: number | false;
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
      ...(opts.latency === false || opts.latency === undefined
        ? {}
        : { latency: { ...opts.latency } }),
      ...(opts.phases === false || opts.phases === undefined
        ? {}
        : { latencyPhases: { maxSamplesPerEndpoint: opts.phases } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-540 GET /latency-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "latency-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      latency: KNOBS,
      phases: PHASES_WINDOW,
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/latency-config");
    assert.ok(entry, "registry holds /latency-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/latency-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as typeof KNOBS;
    assert.deepEqual(body, server.getLatencyConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the two knobs verbatim — pure numbers, no
    // per-endpoint latency rows, no endpoint URL, no signing material,
    // no relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!("endpoint" in body), "response carries no endpoint field");
    assert.ok(!("rows" in body), "response carries no per-endpoint rows");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!("events" in body), "response carries no sampled events");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("404s when latency tracking is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "latency-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, latency: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters (WR-333/WR-539), getLatencyConfig
      // is only mounted once tracking is configured (WR-474), so an
      // absent getter is the unconfigured signal.
      assert.equal(plain.getLatencyConfig, undefined);
      const res = await get(plainPort, "/latency-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "latency tracking is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "latency-config-route-notoken-"));
    const noToken = relay(noTokenDir, { latency: KNOBS, phases: PHASES_WINDOW });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/latency-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539 route tests assert
    // (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/latency-config", {
          authorization: "Bearer wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/latency-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/latency-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/latency-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("is NOT moved by a latency-phases revision (separate option objects)", async () => {
    // Backlog drift, corrected by source read: reviseLatencyPhases
    // (WR-360) mutates only `latencyPhasesOpts` (retry.ts:11959-11986)
    // while getLatencyConfig() reads only `latencyOpts`
    // (retry.ts:13407-13414) — the two `maxSamplesPerEndpoint` values
    // live in separate option objects, so a phases revision must leave
    // this read-back untouched. The phases read-back is the one that
    // follows the revision.
    assert.deepEqual(server.reviseLatencyPhases!(9), { maxSamplesPerEndpoint: 9 });
    assert.deepEqual(server.getLatencyPhaseOptions!(), { maxSamplesPerEndpoint: 9 });
    const res = await get(port, "/latency-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as typeof KNOBS, KNOBS);
    assert.deepEqual(server.getLatencyConfig!(), KNOBS);
  });

  it("becomes readable after the WR-474 enable (enableLatency on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "latency-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, latency: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getLatencyConfig, undefined);
      assert.equal((await get(freshPort, "/latency-config", AUTH)).status, 404);
      // The WR-474 enable installs the tracker and mounts the getter;
      // explicit knobs are resolved verbatim, omitted ones fall back
      // to the construction defaults (5000 / 1024).
      fresh.enableLatency!({ sloMs: 250, maxSamplesPerEndpoint: 3 });
      const res = await get(freshPort, "/latency-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as Record<string, unknown>, {
        sloMs: 250,
        maxSamplesPerEndpoint: 3,
      });
      assert.deepEqual(fresh.getLatencyConfig!(), {
        sloMs: 250,
        maxSamplesPerEndpoint: 3,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no per-endpoint latency rows", async () => {
    const res = await get(port, "/latency-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.equal(typeof body.sloMs, "number", "sloMs is a pure number");
    assert.equal(typeof body.maxSamplesPerEndpoint, "number", "maxSamplesPerEndpoint is a pure number");
    assert.ok(!("endpoint" in body));
    assert.ok(!("rows" in body));
    assert.ok(!("p50" in body), "response carries no p50 distribution");
    assert.ok(!("p95" in body), "response carries no p95 distribution");
    assert.ok(!("p99" in body), "response carries no p99 distribution");
    assert.ok(!("sloAttainment" in body), "response carries no SLO attainment rate");
    assert.ok(!("withinSlo" in body), "response carries no within-SLO count");
    assert.ok(!("count" in body), "response carries no sample count");
    assert.ok(!("stats" in body));
    assert.ok(!res.text.includes("9943"), "response carries no endpoint port");
    assert.ok(!res.text.includes("http"), "response carries no URL at all");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/latency-config"], "openapi.json holds /latency-config");
    assert.equal(doc.paths["/latency-config"].get?.summary, "Live latency SLO config");
    assert.equal(doc.paths["/latency-config"].post, undefined);
  });
});
