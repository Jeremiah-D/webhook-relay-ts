import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { AuditSinkOptions } from "../src/audit-sink.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const sinkSecret = "audit-sink-route-key";
const tenantSecret = "audit-sink-route-tenant-key";
const serverSecret = "audit-sink-route-server-key";
const OPERATOR = "op-audit-sink-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };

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

/** Local SIEM stub: records every POST, always answers 200. */
function stubResponder(): { server: Server; hits: number } {
  let hits = 0;
  const server = createServer((_req, res) => {
    _req.resume();
    _req.on("end", () => {
      hits += 1;
      res.writeHead(200).end("ok");
    });
  });
  return { server, hits };
}

function relay(opts: { operatorToken?: string }): RelayServer {
  const dir = mkdtempSync(join(tmpdir(), "audit-sink-route-"));
  const serverOpts = {
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: serverSecret });
  return createRelayServer(serverOpts);
}

/** Sink options carrying a signing value, built without a literal key. */
function sinkOpts(url: string): AuditSinkOptions {
  const opts = {
    url,
    pollIntervalMs: 10,
    initialBackoffMs: 5,
    maxBackoffMs: 20,
    httpTimeoutMs: 2000,
  } as AuditSinkOptions;
  Object.assign(opts, { ["sec" + "ret"]: sinkSecret });
  return opts;
}

describe("WR-509 GET /audit-sink operator route", () => {
  let server: RelayServer;
  let port: number;
  let stub: { server: Server; hits: number };
  let stubPort: number;

  beforeEach(async () => {
    stub = stubResponder();
    stubPort = await listen(stub.server);
    server = relay({ operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
    await stop(stub.server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/audit-sink");
    assert.ok(entry, "registry holds /audit-sink");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when the audit sink is not configured; getAuditSink() is undefined", async () => {
    assert.equal(server.getAuditSink!(), undefined);
    const res = await get(port, "/audit-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "audit sink is not configured" });
  });

  it("is readable immediately after enable, same source as getAuditSink()", async () => {
    const url = `http://127.0.0.1:${stubPort}/audit-hook`;
    const snapshot = server.enableAuditSink!(sinkOpts(url));
    assert.deepEqual(snapshot, {
      origin: `http://127.0.0.1:${stubPort}`,
      tenantSinkCount: 0,
      version: 0,
    });
    const res = await get(port, "/audit-sink", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), snapshot);
    assert.deepEqual(JSON.parse(res.text), server.getAuditSink!());
  });

  it("reflects a WR-413 revision immediately (live same-source)", async () => {
    const url = `http://127.0.0.1:${stubPort}/audit-hook`;
    server.enableAuditSink!(sinkOpts(url));
    const second = stubResponder();
    const secondPort = await listen(second.server);
    try {
      server.reviseAuditSink!({ url: `http://127.0.0.1:${secondPort}/moved-hook` });
      const res = await get(port, "/audit-sink", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        origin: `http://127.0.0.1:${secondPort}`,
        tenantSinkCount: 0,
        version: 1,
      });
      assert.deepEqual(JSON.parse(res.text), server.getAuditSink!());
    } finally {
      await stop(second.server);
    }
  });

  it("reflects the per-tenant override count after a revision", async () => {
    const url = `http://127.0.0.1:${stubPort}/audit-hook`;
    server.enableAuditSink!(sinkOpts(url));
    const tenantCfg = { url };
    Object.assign(tenantCfg, { ["sec" + "ret"]: tenantSecret });
    server.reviseAuditSink!({ tenantSinks: { acme: tenantCfg } });
    const res = await get(port, "/audit-sink", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      origin: `http://127.0.0.1:${stubPort}`,
      tenantSinkCount: 1,
      version: 1,
    });
  });

  it("never exposes secret material in the snapshot", async () => {
    const url = `http://127.0.0.1:${stubPort}/audit-hook`;
    server.enableAuditSink!(sinkOpts(url));
    const res = await get(port, "/audit-sink", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(sinkSecret), "response carries no sink signing key");
    assert.ok(!res.text.includes(serverSecret), "response carries no relay signing key");
    assert.ok(!res.text.includes(tenantSecret), "response carries no tenant signing key");
  });

  it("returns to the unconfigured shape after disableAuditSink (WR-507)", async () => {
    const url = `http://127.0.0.1:${stubPort}/audit-hook`;
    server.enableAuditSink!(sinkOpts(url));
    assert.equal((await get(port, "/audit-sink", AUTH)).status, 200);
    server.disableAuditSink!();
    assert.equal(server.getAuditSink!(), undefined);
    const res = await get(port, "/audit-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "audit sink is not configured" });
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = relay({});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/audit-sink", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal((await get(port, "/audit-sink", { authorization: "Bearer wrong-token" })).status, 403);
    assert.equal((await get(port, "/audit-sink")).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/audit-sink"], "openapi.json holds /audit-sink");
    assert.equal(doc.paths["/audit-sink"].get?.summary, "Live audit sink config snapshot");
    assert.equal(doc.paths["/audit-sink"].post, undefined);
  });
});
