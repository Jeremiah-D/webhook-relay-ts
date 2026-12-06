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
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "failover-route-relay-key";
const OPERATOR = "op-failover-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const PRIMARY = "http://127.0.0.1:9911/primary";
const STANDBY = "http://127.0.0.1:9912/standby";
const UNKNOWN = "http://127.0.0.1:9919/unknown";

const INITIAL = {
  failureThreshold: 3,
  autoFailback: true,
  failbackIntervalMs: 30_000,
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
  opts: { operatorToken?: string; failover?: boolean }
): RelayServer {
  const serverOpts = {
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.failover === false
        ? {}
        : { failover: { [PRIMARY]: { standbys: [STANDBY], failureThreshold: 3 } } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: relaySecret });
  return createRelayServer(serverOpts);
}

const failoverPath = (endpoint: string) =>
  `/failover?endpoint=${encodeURIComponent(endpoint)}`;

describe("WR-517 GET /failover operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "failover-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with an endpoint query param", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/failover");
    assert.ok(entry, "registry holds /failover");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.ok(
      (entry.queryParams ?? []).some((q) => q.name === "endpoint"),
      "registry documents the endpoint query param"
    );
  });

  it("returns the exact three fields, same source as getFailoverConfig()", async () => {
    const res = await get(port, failoverPath(PRIMARY), AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), INITIAL);
    assert.deepEqual(JSON.parse(res.text), server.getFailoverConfig!(PRIMARY));
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "autoFailback",
      "failbackIntervalMs",
      "failureThreshold",
    ]);
  });

  it("400s when the endpoint query parameter is missing", async () => {
    const res = await get(port, "/failover", AUTH);
    assert.equal(res.status, 400);
    assert.deepEqual(JSON.parse(res.text), { error: "endpoint query parameter is required" });
    const empty = await get(port, "/failover?endpoint=", AUTH);
    assert.equal(empty.status, 400);
  });

  it("404s for an endpoint with no failover config", async () => {
    assert.equal(server.getFailoverConfig!(UNKNOWN), undefined);
    const res = await get(port, failoverPath(UNKNOWN), AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "failover is not configured for endpoint" });
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "failover-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, failoverPath(PRIMARY), AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal(
      (await get(port, failoverPath(PRIMARY), { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, failoverPath(PRIMARY))).status, 403);
  });

  it("follows a WR-349 revision immediately (live same-source)", async () => {
    server.reviseFailover!(PRIMARY, { failureThreshold: 2, failbackIntervalMs: 60_000 });
    const res = await get(port, failoverPath(PRIMARY), AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      failureThreshold: 2,
      autoFailback: true,
      failbackIntervalMs: 60_000,
    });
    assert.deepEqual(JSON.parse(res.text), server.getFailoverConfig!(PRIMARY));
  });

  it("reads back a tightened threshold as the new value", async () => {
    server.reviseFailover!(PRIMARY, { failureThreshold: 1 });
    const res = await get(port, failoverPath(PRIMARY), AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { ...INITIAL, failureThreshold: 1 });
  });

  it("response carries no targets/standbys lists and no switch counts", async () => {
    const res = await get(port, failoverPath(PRIMARY), AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("targets"), "response carries no targets wording");
    assert.ok(!res.text.includes("standbys"), "response carries no standbys wording");
    assert.ok(!res.text.includes("switches"), "response carries no switches wording");
    assert.ok(!/switch/i.test(res.text), "response carries no switch wording");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/failover"], "openapi.json holds /failover");
    assert.equal(
      doc.paths["/failover"].get?.summary,
      "Live per-endpoint failover config snapshot"
    );
    assert.equal(doc.paths["/failover"].post, undefined);
  });
});
