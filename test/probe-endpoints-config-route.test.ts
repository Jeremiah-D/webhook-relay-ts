import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "probe-endpoints-config-route-relay-key";
const OPERATOR = "op-probe-endpoints-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
const EP_A = "http://127.0.0.1:9/health";
const EP_B = "http://127.0.0.1:9/other";
const EP_C = "http://127.0.0.1:9/third";
// Non-default interval, so a verbatim echo proves the route reads the
// live list rather than any construction default; the probe request is
// stubbed and the interval long, so no probe round fires during the
// tests.
const INTERVAL_MS = 60_000;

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
 * A relay with downstream probing on, unless `probe: false` leaves it
 * unconfigured. No deliveries are needed: the route reads the live
 * target list only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; probe?: boolean } = {}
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
      maxConcurrentPerEndpoint: 32,
      ...(opts.probe === false
        ? {}
        : {
            probe: {
              endpoints: [EP_A, EP_B],
              intervalMs: INTERVAL_MS,
              timeoutMs: 2000,
              method: "GET",
              probeRequest: async () => true,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-575 GET /probe-endpoints-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "probe-endpoints-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/probe-endpoints-config");
    assert.ok(entry, "registry holds /probe-endpoints-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns the exact live target list, in live order", async () => {
    const res = await get(port, "/probe-endpoints-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [EP_A, EP_B]);
    assert.deepEqual(server.getProbeEndpoints!(), [EP_A, EP_B]);
    // The response is the string list verbatim — target URLs only, no
    // per-endpoint probe counts and none of the three cadence knobs
    // (those stay on GET /probe, WR-529).
    const body = JSON.parse(res.text) as Array<unknown>;
    assert.ok(body.every((row) => typeof row === "string"), "every row is a bare URL");
    assert.ok(!res.text.includes("intervalMs"), "response carries no cadence knob");
    assert.ok(!res.text.includes("timeoutMs"), "response carries no cadence knob");
    assert.ok(!res.text.includes("method"), "response carries no cadence knob");
    assert.ok(!res.text.includes("success"), "response carries no probe counts");
    assert.ok(!res.text.includes("failure"), "response carries no probe counts");
    assert.ok(
      !res.text.includes("consecutiveFailures"),
      "response carries no probe counts"
    );
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when downstream probing is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "probe-endpoints-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, probe: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getProbeConfig (WR-529), the getter is only mounted once
      // probing is configured, so the unconfigured read is an optional
      // call.
      assert.equal(plain.getProbeEndpoints, undefined);
      const res = await get(plainPort, "/probe-endpoints-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "downstream probing is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "probe-endpoints-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/probe-endpoints-config", AUTH)).status, 404);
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
        await get(port, "/probe-endpoints-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-probe-endpoints-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/probe-endpoints-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/probe-endpoints-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/probe-endpoints-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseProbeEndpoints revision (add joins, remove leaves)", async () => {
    assert.deepEqual(server.reviseProbeEndpoints!({ add: [EP_C] }), [EP_A, EP_B, EP_C]);
    const grown = await get(port, "/probe-endpoints-config", AUTH);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), [EP_A, EP_B, EP_C]);
    // A removed endpoint loses its probe record at once, so it leaves
    // the live list — unlike the WR-574 table, where a removed row
    // stays with overridden false.
    assert.deepEqual(server.reviseProbeEndpoints!({ remove: [EP_A] }), [EP_B, EP_C]);
    const shrunk = await get(port, "/probe-endpoints-config", AUTH);
    assert.equal(shrunk.status, 200);
    assert.deepEqual(JSON.parse(shrunk.text), [EP_B, EP_C]);
    assert.deepEqual(server.getProbeEndpoints!(), [EP_B, EP_C]);
  });

  it("reads back after the WR-466 enable on a relay that never configured probing", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "probe-endpoints-config-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, probe: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getProbeEndpoints, undefined);
      assert.equal(
        (await get(plainPort, "/probe-endpoints-config", AUTH)).status,
        404
      );
      // reviseProbeEndpoints({ add }) enables probing on an
      // unconfigured relay (WR-466) and mounts the getters at the
      // same time — the new target is readable immediately.
      assert.deepEqual(plain.reviseProbeEndpoints!({ add: [EP_A] }), [EP_A]);
      const res = await get(plainPort, "/probe-endpoints-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), [EP_A]);
      assert.deepEqual(plain.getProbeEndpoints!(), [EP_A]);
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("removing every endpoint is refused, so the live list is untouched", async () => {
    // A patch that would leave zero probe targets throws RangeError
    // (downstream-probe retuneEndpoints guards the non-empty list),
    // so the read-back still returns the full live list.
    assert.throws(
      () => server.reviseProbeEndpoints!({ remove: [EP_A, EP_B] }),
      RangeError
    );
    const res = await get(port, "/probe-endpoints-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [EP_A, EP_B]);
    assert.deepEqual(server.getProbeEndpoints!(), [EP_A, EP_B]);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/probe-endpoints-config"], "openapi.json holds /probe-endpoints-config");
    assert.equal(
      doc.paths["/probe-endpoints-config"].get?.summary,
      "Live probe endpoints config"
    );
    assert.equal(doc.paths["/probe-endpoints-config"].post, undefined);
  });
});
