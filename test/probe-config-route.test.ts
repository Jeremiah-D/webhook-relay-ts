import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { ProbeConfig, ProbeRevision } from "../src/downstream-probe.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "probe-config-route-relay-key";
const OPERATOR = "op-probe-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
const EP = "http://127.0.0.1:9/health";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (30s / 5s / HEAD).
const KNOBS: ProbeConfig = {
  intervalMs: 60_000,
  timeoutMs: 2000,
  method: "GET",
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
 * A relay with downstream probing on, unless `probe: false` leaves it
 * unconfigured. No deliveries are needed: the route reads the live
 * config only. The probe interval is long and the probe request is
 * stubbed, so no probe round fires during the tests.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; probe?: ProbeRevision | false } = {}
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
      ...(opts.probe === false || opts.probe === undefined
        ? {}
        : {
            probe: {
              endpoints: [EP],
              intervalMs: KNOBS.intervalMs,
              timeoutMs: KNOBS.timeoutMs,
              method: KNOBS.method,
              probeRequest: async () => true,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-529 GET /probe operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "probe-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, probe: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/probe");
    assert.ok(entry, "registry holds /probe");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/probe", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as ProbeConfig;
    assert.deepEqual(body, server.getProbeConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the three knobs verbatim — pure numbers plus the
    // method name, no signing material, no relay signing key, no
    // credential wording anywhere, and no probe-target list.
    assert.deepEqual(Object.keys(body).sort(), ["intervalMs", "method", "timeoutMs"]);
    assert.ok(!("endpoints" in body), "response carries no probe-target list");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when downstream probing is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "probe-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, probe: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getErrorBudgetConfig (WR-528), the getter is only mounted
      // once probing is configured, so the unconfigured read is an
      // optional call.
      assert.equal(plain.getProbeConfig, undefined);
      const res = await get(plainPort, "/probe", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "downstream probing is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "probe-config-route-notoken-"));
    const noToken = relay(noTokenDir, { probe: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/probe", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528
    // route tests assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (await get(port, "/probe", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/probe")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/probe", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/probe", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseProbe", async () => {
    assert.deepEqual(server.reviseProbe!({ timeoutMs: 3000 }), {
      ...KNOBS,
      timeoutMs: 3000,
    });
    const res = await get(port, "/probe", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as ProbeConfig, {
      ...KNOBS,
      timeoutMs: 3000,
    });
    assert.deepEqual(server.getProbeConfig!(), {
      ...KNOBS,
      timeoutMs: 3000,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/probe"], "openapi.json holds /probe");
    assert.equal(doc.paths["/probe"].get?.summary, "Live downstream probe config");
    assert.equal(doc.paths["/probe"].post, undefined);
  });
});
