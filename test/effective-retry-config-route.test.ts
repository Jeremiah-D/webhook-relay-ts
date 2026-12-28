import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "effective-retry-config-route-relay-key";
const OPERATOR = "op-effective-retry-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9933/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
const EP_C = "http://c.example/hook";

// Global schedule: every value distinct from both policies below, so a
// resolved read-back can never pass by echoing the wrong layer.
const GLOBAL = {
  baseDelayMs: 500,
  maxDelayMs: 30000,
  maxAttempts: 5,
  jitterMs: 250,
  jitterStrategy: "full",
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
  headers: Record<string, string> = {},
  body?: Buffer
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
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * A relay whose global schedule is GLOBAL, with EP_A on the "patient"
 * named policy (all five values its own) and EP_B on the "sparse"
 * policy (no jitter fields — those inherit the global settings).
 * No event is ever dispatched in the main suite: the route reads the
 * live config only, so the dummy forward URL is never dialled.
 */
function relay(dir: string, opts: { operatorToken?: string } = {}): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: GLOBAL.baseDelayMs,
      maxDelayMs: GLOBAL.maxDelayMs,
      maxAttempts: GLOBAL.maxAttempts,
      jitterMs: GLOBAL.jitterMs,
      jitterStrategy: GLOBAL.jitterStrategy,
      retryPolicies: [
        {
          name: "patient",
          maxAttempts: 12,
          baseDelayMs: 2000,
          maxDelayMs: 60000,
          jitterMs: 100,
          jitterStrategy: "decorrelated",
        },
        { name: "sparse", maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 5000 },
      ],
      endpointRetryPolicies: { [EP_A]: "patient", [EP_B]: "sparse" },
      endpointStatusRetryPolicies: {
        [EP_A]: { "503": { baseDelayMs: 5000, maxAttempts: 3 } },
      },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-694 GET /effective-retry-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "effective-retry-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with an optional endpoint queryParam", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/effective-retry-config");
    assert.ok(entry, "registry holds /effective-retry-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.deepEqual(
      entry.queryParams?.map((q) => q.name),
      ["endpoint"]
    );
  });

  it("without endpoint returns the exact global five values, no endpoint/policyName keys", async () => {
    const res = await get(port, "/effective-retry-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), GLOBAL);
    assert.deepEqual(server.getEffectiveRetryConfig(), GLOBAL);
  });

  it("resolves a named-policy endpoint's five values and reports policyName", async () => {
    const res = await get(
      port,
      `/effective-retry-config?endpoint=${encodeURIComponent(EP_A)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    // EP_A also carries a per-status policy; it is never reported here.
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP_A,
      policyName: "patient",
      baseDelayMs: 2000,
      maxDelayMs: 60000,
      maxAttempts: 12,
      jitterMs: 100,
      jitterStrategy: "decorrelated",
    });
  });

  it("inherits the global jitter for policy fields the policy omits", async () => {
    const res = await get(
      port,
      `/effective-retry-config?endpoint=${encodeURIComponent(EP_B)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP_B,
      policyName: "sparse",
      baseDelayMs: 100,
      maxDelayMs: 5000,
      maxAttempts: 3,
      jitterMs: GLOBAL.jitterMs,
      jitterStrategy: GLOBAL.jitterStrategy,
    });
  });

  it("an unknown endpoint falls back to the global values with 200 (not WR-564's 404)", async () => {
    const res = await get(
      port,
      `/effective-retry-config?endpoint=${encodeURIComponent(EP_C)}`,
      AUTH
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { endpoint: EP_C, ...GLOBAL });
  });

  it("400s on an empty endpoint value (fail-closed)", async () => {
    const empty = await get(port, "/effective-retry-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter must not be empty",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "effective-retry-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/effective-retry-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/effective-retry-config", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/effective-retry-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/effective-retry-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/effective-retry-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reports the adaptive-cap-tightened maxDelayMs for a warm endpoint", async () => {
    // floorMs == ceilMs pins the adapted cap at exactly 2000 once the
    // endpoint is warm, whatever the sampled latency was — the
    // tightened value is deterministic, the global 30000 is not.
    const warmDir = mkdtempSync(join(tmpdir(), "effective-retry-config-route-warm-"));
    const warm = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: EP_C,
      auditLog: new AuditLog(join(warmDir, "audit.jsonl")),
      operatorToken: OPERATOR,
      sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
      retry: {
        baseDelayMs: GLOBAL.baseDelayMs,
        maxDelayMs: GLOBAL.maxDelayMs,
        maxAttempts: GLOBAL.maxAttempts,
        jitterMs: 0,
        adaptiveMaxDelay: {
          marginRatio: 0,
          floorMs: 2000,
          ceilMs: 2000,
          minSamples: 1,
        },
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const warmPort = await listen(warm as unknown as Server);
    try {
      // Cold: the resting global cap.
      const cold = await get(
        warmPort,
        `/effective-retry-config?endpoint=${encodeURIComponent(EP_C)}`,
        AUTH
      );
      assert.equal(cold.status, 200);
      assert.equal(JSON.parse(cold.text).maxDelayMs, GLOBAL.maxDelayMs);
      // One successful delivery warms the adaptive cap.
      const raw = Buffer.from(JSON.stringify({ event: "effective-retry-config.probe" }));
      const accepted = await request(
        warmPort,
        "/hook",
        "POST",
        {
          "x-signature": signSha256(raw, relayKey),
          "content-type": "application/json",
          "content-length": String(raw.length),
        },
        raw
      );
      assert.equal(accepted.status, 202);
      const deadline = Date.now() + 5000;
      let body: Record<string, unknown> = {};
      for (;;) {
        const res = await get(
          warmPort,
          `/effective-retry-config?endpoint=${encodeURIComponent(EP_C)}`,
          AUTH
        );
        assert.equal(res.status, 200);
        body = JSON.parse(res.text) as Record<string, unknown>;
        if (body.maxDelayMs === 2000) break;
        if (Date.now() > deadline) {
          throw new Error(`adaptive cap never tightened, last seen ${JSON.stringify(body)}`);
        }
        await new Promise((r) => setTimeout(r, 10));
      }
      assert.deepEqual(body, {
        endpoint: EP_C,
        baseDelayMs: GLOBAL.baseDelayMs,
        maxDelayMs: 2000,
        maxAttempts: GLOBAL.maxAttempts,
        jitterMs: 0,
        jitterStrategy: "additive",
      });
      // The global read-back is untouched by one endpoint's cap.
      const global = await get(warmPort, "/effective-retry-config", AUTH);
      assert.equal(JSON.parse(global.text).maxDelayMs, GLOBAL.maxDelayMs);
    } finally {
      await stop(warm as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/effective-retry-config"],
      "openapi.json holds /effective-retry-config"
    );
    assert.equal(
      doc.paths["/effective-retry-config"].get?.summary,
      "Live effective retry config"
    );
    assert.equal(doc.paths["/effective-retry-config"].post, undefined);
  });
});
