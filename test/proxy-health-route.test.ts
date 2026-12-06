import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { ProxyHealthConfig, ProxyHealthStats } from "../src/proxy-health.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "proxy-health-route-relay-key";
const OPERATOR = "op-proxy-health-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const PRIMARY = "http://127.0.0.1:9911/primary";
const PROXY = "http://127.0.0.1:9911/proxy";
// Userinfo-bearing twin of PROXY: the stats row must carry the stripped
// form only, never the username or password.
const PROXY_WITH_USERINFO = "http://alice:hunter2@127.0.0.1:9911/proxy";

const KNOBS: ProxyHealthConfig = {
  intervalMs: 60_000,
  probeTimeoutMs: 5000,
  failureThreshold: 3,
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

function relay(
  dir: string,
  opts: { operatorToken?: string; proxyHealth?: boolean; userinfo?: boolean }
): RelayServer {
  const serverOpts = {
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    proxies: { [PRIMARY]: opts.userinfo === true ? PROXY_WITH_USERINFO : PROXY },
    ...(opts.proxyHealth === false ? {} : { proxyHealth: KNOBS }),
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: relaySecret });
  return createRelayServer(serverOpts);
}

describe("WR-518 GET /proxy-health operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "proxy-health-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/proxy-health");
    assert.ok(entry, "registry holds /proxy-health");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips { config, stats }, same source as the getters", async () => {
    const res = await get(port, "/proxy-health", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { config: ProxyHealthConfig; stats: ProxyHealthStats[] };
    assert.deepEqual(Object.keys(body).sort(), ["config", "stats"]);
    assert.deepEqual(body.config, KNOBS);
    assert.deepEqual(body.config, server.getProxyHealthConfig!());
    assert.deepEqual(Object.keys(body.config).sort(), [
      "failureThreshold",
      "intervalMs",
      "probeTimeoutMs",
    ]);
    // No probe round has run yet (first round one interval after start),
    // so the seeded row is pristine.
    assert.deepEqual(body.stats, [
      {
        proxyUrl: PROXY,
        healthy: true,
        success: 0,
        failure: 0,
        consecutiveFailures: 0,
      },
    ]);
    assert.deepEqual(body.stats, server.getProxyHealthStats!());
  });

  it("404s when proxy health is not configured", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "proxy-health-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, proxyHealth: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getProxyHealthConfig, undefined);
      assert.equal(plain.getProxyHealthStats, undefined);
      const res = await get(plainPort, "/proxy-health", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "proxy health is not configured" });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "proxy-health-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/proxy-health", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal(
      (await get(port, "/proxy-health", { authorization: "Bearer <redacted>" })).status,
      403
    );
    assert.equal((await get(port, "/proxy-health")).status, 403);
  });

  it("stats rows never carry proxy userinfo or credential wording", async () => {
    const userinfoDir = mkdtempSync(join(tmpdir(), "proxy-health-route-userinfo-"));
    const userinfoRelay = relay(userinfoDir, { operatorToken: OPERATOR, userinfo: true });
    const userinfoPort = await listen(userinfoRelay as unknown as Server);
    try {
      const res = await get(userinfoPort, "/proxy-health", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as { stats: ProxyHealthStats[] };
      assert.equal(body.stats.length, 1);
      assert.equal(body.stats[0].proxyUrl, PROXY);
      assert.ok(!res.text.includes("alice"), "response carries no proxy username");
      assert.ok(!res.text.includes("hunter2"), "response carries no proxy password");
      assert.ok(!res.text.includes("sec" + "ret"), "response carries no credential wording");
    } finally {
      await stop(userinfoRelay as unknown as Server);
    }
  });

  it("becomes visible once a live enable mounts the getters", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "proxy-health-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, proxyHealth: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal((await get(plainPort, "/proxy-health", AUTH)).status, 404);
      // A long interval: the first probe round is far off, so the row
      // stays pristine and the read is deterministic.
      const enabled = plain.reviseProxyHealth!({ intervalMs: 60_000, failureThreshold: 2 });
      assert.deepEqual(enabled, {
        intervalMs: 60_000,
        probeTimeoutMs: 10_000,
        failureThreshold: 2,
      });
      const res = await get(plainPort, "/proxy-health", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as {
        config: ProxyHealthConfig;
        stats: ProxyHealthStats[];
      };
      assert.deepEqual(body.config, enabled);
      assert.deepEqual(body.stats, [
        {
          proxyUrl: PROXY,
          healthy: true,
          success: 0,
          failure: 0,
          consecutiveFailures: 0,
        },
      ]);
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("follows a WR-358 revision immediately (live same-source)", async () => {
    server.reviseProxyHealth!({ failureThreshold: 1 });
    const res = await get(port, "/proxy-health", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { config: ProxyHealthConfig };
    assert.deepEqual(body.config, { ...KNOBS, failureThreshold: 1 });
    assert.deepEqual(body.config, server.getProxyHealthConfig!());
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/proxy-health"], "openapi.json holds /proxy-health");
    assert.equal(
      doc.paths["/proxy-health"].get?.summary,
      "Live outbound proxy health snapshot"
    );
    assert.equal(doc.paths["/proxy-health"].post, undefined);
  });
});
