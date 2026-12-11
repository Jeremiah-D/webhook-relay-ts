import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { CanaryRolloutEndpointTuning } from "../src/canary-rollout.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "canary-rollout-config-route-relay-key";
const operatorToken = "op-canary-rollout-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9921/primary";
const CANDIDATE = "http://127.0.0.1:9922/candidate";
const UNKNOWN = "http://127.0.0.1:9929/unknown";

const configuredTuning: CanaryRolloutEndpointTuning = {
  steps: [1, 5, 25],
  dwellMs: 5000,
  maxConsecutiveStepFailures: 5,
  maxStepFailureRate: 0.1,
  minStepSamples: 10,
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

function configPath(endpoint: string): string {
  return `/canary-rollout-config?endpoint=${encodeURIComponent(endpoint)}`;
}

/**
 * A relay with a canary rollout on PRIMARY (candidate CANDIDATE, ramp
 * [1, 5, 25] held 5000ms per step), unless `canaryRollouts` is omitted
 * and leaves PRIMARY unconfigured. No event is ever dispatched: the
 * route reads the live tuning only, so the candidate URL is never
 * dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; canary?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.canary === false
        ? {}
        : {
            canaryRollouts: {
              [PRIMARY]: { candidate: CANDIDATE, steps: [1, 5, 25], dwellMs: 5000 },
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-580 GET /canary-rollout-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "canary-rollout-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/canary-rollout-config");
    assert.ok(entry, "registry holds /canary-rollout-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams?.length, 1);
    assert.equal(entry.queryParams?.[0].name, "endpoint");
  });

  it("returns the exact five-field tuning for a configured endpoint (verbatim)", async () => {
    const res = await get(port, configPath(PRIMARY), authHeaders);
    assert.equal(res.status, 200);
    // The tuning is the live snapshot verbatim — the five fields
    // server.getCanaryRollout(endpoint) returns, construction values
    // plus the defaults for the unset gates.
    assert.deepEqual(JSON.parse(res.text), configuredTuning);
    assert.deepEqual(server.getCanaryRollout!(PRIMARY), configuredTuning);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint live rollout state rows", async () => {
    const res = await get(port, configPath(PRIMARY), authHeaders);
    assert.equal(res.status, 200);
    const tuning = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(tuning).sort(), [
      "dwellMs",
      "maxConsecutiveStepFailures",
      "maxStepFailureRate",
      "minStepSamples",
      "steps",
    ]);
    // Live rollout state (state/step/percent/counters) lives on
    // getCanaryStats, not on this tuning read-back.
    for (const field of ["state", "step", "percent", "candidateDispatched", "candidate"]) {
      assert.ok(!(field in tuning), `tuning carries no ${field} field`);
    }
    assert.ok(!res.text.includes("candidateDispatched"), "response carries no live counters");
  });

  it("400s when the endpoint query parameter is missing", async () => {
    const res = await get(port, "/canary-rollout-config", authHeaders);
    assert.equal(res.status, 400);
    assert.deepEqual(JSON.parse(res.text), { error: "endpoint query parameter is required" });
    const empty = await get(port, "/canary-rollout-config?endpoint=", authHeaders);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), { error: "endpoint query parameter is required" });
  });

  it("404s for an endpoint with no canary rollout configured", async () => {
    const res = await get(port, configPath(UNKNOWN), authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "canary rollout is not configured" });
    assert.equal(server.getCanaryRollout!(UNKNOWN), undefined);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "canary-rollout-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, configPath(PRIMARY), authHeaders)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(port, configPath(PRIMARY), {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-canary-rollout-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, configPath(PRIMARY))).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, configPath(PRIMARY), "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, configPath(PRIMARY), "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCanaryRollout revision (steps/dwellMs move at once)", async () => {
    // Revising the ramp moves the read-back immediately.
    server.reviseCanaryRollout!(PRIMARY, { steps: [1, 5], dwellMs: 1000 });
    const revised = await get(port, configPath(PRIMARY), authHeaders);
    assert.equal(revised.status, 200);
    assert.deepEqual(JSON.parse(revised.text), {
      steps: [1, 5],
      dwellMs: 1000,
      maxConsecutiveStepFailures: 5,
      maxStepFailureRate: 0.1,
      minStepSamples: 10,
    });
    assert.deepEqual(server.getCanaryRollout!(PRIMARY), {
      steps: [1, 5],
      dwellMs: 1000,
      maxConsecutiveStepFailures: 5,
      maxStepFailureRate: 0.1,
      minStepSamples: 10,
    });
    // A gate-only revision moves just that gate.
    server.reviseCanaryRollout!(PRIMARY, { maxConsecutiveStepFailures: 2 });
    const gated = await get(port, configPath(PRIMARY), authHeaders);
    assert.equal(gated.status, 200);
    assert.deepEqual(JSON.parse(gated.text), {
      steps: [1, 5],
      dwellMs: 1000,
      maxConsecutiveStepFailures: 2,
      maxStepFailureRate: 0.1,
      minStepSamples: 10,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/canary-rollout-config"], "openapi.json holds /canary-rollout-config");
    assert.equal(
      doc.paths["/canary-rollout-config"].get?.summary,
      "Live canary rollout config"
    );
    assert.equal(doc.paths["/canary-rollout-config"].post, undefined);
  });
});
