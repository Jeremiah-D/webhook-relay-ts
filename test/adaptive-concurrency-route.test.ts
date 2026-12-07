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
  AdaptiveConcurrencyConfig,
  AdaptiveConcurrencyOptions,
} from "../src/adaptive-concurrency.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "adaptive-concurrency-route-relay-key";
const OPERATOR = "op-adaptive-concurrency-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
const KNOBS: AdaptiveConcurrencyConfig = {
  minLimit: 1,
  maxLimit: 64,
  initialLimit: 8,
  increaseStep: 1,
  decreaseFactor: 0.5,
  failureRateThreshold: 0.2,
  windowSize: 20,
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
 * A relay with adaptive concurrency on, unless
 * `adaptiveConcurrency: false` leaves it unconfigured. No deliveries
 * are needed: the route reads the live config only. The fixed cap is
 * 8 so the WR-459 enable path resolves its defaults deterministically
 * (maxLimit / initialLimit 8).
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; adaptiveConcurrency?: AdaptiveConcurrencyOptions | false } = {}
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
      ...(opts.adaptiveConcurrency === false || opts.adaptiveConcurrency === undefined
        ? {}
        : { adaptiveConcurrency: opts.adaptiveConcurrency }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-523 GET /adaptive-concurrency operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-route-"));
    server = relay(dir, { operatorToken: OPERATOR, adaptiveConcurrency: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-concurrency");
    assert.ok(entry, "registry holds /adaptive-concurrency");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/adaptive-concurrency", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as AdaptiveConcurrencyConfig;
    assert.deepEqual(body, server.getAdaptiveConcurrencyConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the seven numeric knobs verbatim — no signing
    // material, no relay signing key, no credential wording anywhere.
    assert.deepEqual(Object.keys(body).sort(), [
      "decreaseFactor",
      "failureRateThreshold",
      "increaseStep",
      "initialLimit",
      "maxLimit",
      "minLimit",
      "windowSize",
    ]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when adaptive concurrency is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, adaptiveConcurrency: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getAdaptiveBackoffConfig (WR-522), the getter is only
      // mounted once adaptive concurrency is configured, so the
      // unconfigured read is an optional call.
      assert.equal(plain.getAdaptiveConcurrencyConfig, undefined);
      const res = await get(plainPort, "/adaptive-concurrency", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "adaptive concurrency is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-route-notoken-"));
    const noToken = relay(noTokenDir, { adaptiveConcurrency: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/adaptive-concurrency", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522 route tests assert.
    // (The backlog text says 401 for a bad bearer; the live
    // `handleOperator` in server.ts proves it is 403 — see WR-522.)
    assert.equal(
      (await get(port, "/adaptive-concurrency", { authorization: "Bearer wrong-token" }))
        .status,
      403
    );
    assert.equal((await get(port, "/adaptive-concurrency")).status, 403);
  });

  it("reads back a revised value after reviseAdaptiveConcurrency", async () => {
    assert.deepEqual(server.reviseAdaptiveConcurrency!({ failureRateThreshold: 0.5 }), {
      ...KNOBS,
      failureRateThreshold: 0.5,
    });
    const res = await get(port, "/adaptive-concurrency", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as AdaptiveConcurrencyConfig, {
      ...KNOBS,
      failureRateThreshold: 0.5,
    });
    assert.deepEqual(server.getAdaptiveConcurrencyConfig!(), {
      ...KNOBS,
      failureRateThreshold: 0.5,
    });
  });

  it("appears after a WR-459 enable: revise mounts the getter, then GET reads the defaults", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, adaptiveConcurrency: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getAdaptiveConcurrencyConfig, undefined);
      assert.equal((await get(plainPort, "/adaptive-concurrency", AUTH)).status, 404);
      // The fixed cap is 8, so the enable defaults resolve to
      // maxLimit / initialLimit 8 (README: WR-459 defaults).
      assert.deepEqual(plain.reviseAdaptiveConcurrency!({ failureRateThreshold: 0.5 }), {
        minLimit: 1,
        maxLimit: 8,
        initialLimit: 8,
        increaseStep: 1,
        decreaseFactor: 0.5,
        failureRateThreshold: 0.5,
        windowSize: 20,
      });
      assert.notEqual(plain.getAdaptiveConcurrencyConfig, undefined);
      const res = await get(plainPort, "/adaptive-concurrency", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as AdaptiveConcurrencyConfig, {
        minLimit: 1,
        maxLimit: 8,
        initialLimit: 8,
        increaseStep: 1,
        decreaseFactor: 0.5,
        failureRateThreshold: 0.5,
        windowSize: 20,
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
    assert.ok(doc.paths["/adaptive-concurrency"], "openapi.json holds /adaptive-concurrency");
    assert.equal(
      doc.paths["/adaptive-concurrency"].get?.summary,
      "Live adaptive concurrency config"
    );
    assert.equal(doc.paths["/adaptive-concurrency"].post, undefined);
  });
});
