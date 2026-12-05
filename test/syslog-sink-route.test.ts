import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { createServer as createTcpServer, type Server as TcpServer, type Socket as TcpSocket } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { SyslogAuditSinkOptions } from "../src/syslog-sink.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const serverSecret = "syslog-sink-route-server-key";
const OPERATOR = "op-syslog-sink-route-token";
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

interface TcpRx {
  server: TcpServer;
  port: number;
  sockets: TcpSocket[];
}

/** Minimal TCP collector: accepts connections and discards frames. */
async function tcpReceiver(): Promise<TcpRx> {
  const sockets: TcpSocket[] = [];
  const server = createTcpServer((sock) => {
    sockets.push(sock);
    sock.resume();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return { server, port: addr.port, sockets };
}

async function closeReceiver(rx: TcpRx): Promise<void> {
  for (const sock of rx.sockets) sock.destroy();
  await new Promise<void>((resolve) => rx.server.close(() => resolve()));
}

function relay(opts: { operatorToken?: string }): RelayServer {
  const dir = mkdtempSync(join(tmpdir(), "syslog-sink-route-"));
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

function sinkOpts(port: number): SyslogAuditSinkOptions {
  return {
    host: "127.0.0.1",
    port,
    transport: "tcp",
    pollIntervalMs: 10,
    initialBackoffMs: 5,
    maxBackoffMs: 20,
    sendTimeoutMs: 2000,
    connectTimeoutMs: 1000,
    appName: "test-relay",
    hostname: "testhost",
  };
}

describe("WR-511 GET /syslog-sink operator route", () => {
  let server: RelayServer;
  let port: number;
  let rx: TcpRx;

  beforeEach(async () => {
    rx = await tcpReceiver();
    server = relay({ operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
    await closeReceiver(rx);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/syslog-sink");
    assert.ok(entry, "registry holds /syslog-sink");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when the syslog sink is not configured; getSyslogSink() is undefined", async () => {
    assert.equal(server.getSyslogSink!(), undefined);
    const res = await get(port, "/syslog-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "syslog sink is not configured" });
  });

  it("is readable immediately after enable, same source as getSyslogSink()", async () => {
    server.enableSyslogSink!(sinkOpts(rx.port));
    const res = await get(port, "/syslog-sink", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      host: "127.0.0.1",
      port: rx.port,
      transport: "tcp",
      facility: 16,
      format: "rfc5424",
      version: 0,
    });
    assert.deepEqual(JSON.parse(res.text), server.getSyslogSink!());
  });

  it("reflects a WR-489 revision immediately (live same-source)", async () => {
    server.enableSyslogSink!(sinkOpts(rx.port));
    const second = await tcpReceiver();
    try {
      server.reviseSyslogSink!({ port: second.port });
      const res = await get(port, "/syslog-sink", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        host: "127.0.0.1",
        port: second.port,
        transport: "tcp",
        facility: 16,
        format: "rfc5424",
        version: 1,
      });
      assert.deepEqual(JSON.parse(res.text), server.getSyslogSink!());
    } finally {
      await closeReceiver(second);
    }
  });

  it("returns a fresh snapshot: mutating it never moves the live sink", async () => {
    server.enableSyslogSink!(sinkOpts(rx.port));
    const snapshot = server.getSyslogSink!()!;
    (snapshot as { port: number }).port = 1;
    (snapshot as { format: string }).format = "cef";
    assert.deepEqual(server.getSyslogSink!(), {
      host: "127.0.0.1",
      port: rx.port,
      transport: "tcp",
      facility: 16,
      format: "rfc5424",
      version: 0,
    });
  });

  it("never exposes secret material in the snapshot", async () => {
    server.enableSyslogSink!(sinkOpts(rx.port));
    const res = await get(port, "/syslog-sink", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(serverSecret), "response carries no relay signing key");
    assert.ok(!res.text.includes("secret"), "response carries no secret material");
  });

  it("returns to the unconfigured shape after disableSyslogSink (WR-510)", async () => {
    server.enableSyslogSink!(sinkOpts(rx.port));
    assert.equal((await get(port, "/syslog-sink", AUTH)).status, 200);
    server.disableSyslogSink!();
    assert.equal(server.getSyslogSink!(), undefined);
    const res = await get(port, "/syslog-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "syslog sink is not configured" });
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = relay({});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/syslog-sink", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal((await get(port, "/syslog-sink", { authorization: "Bearer wrong-token" })).status, 403);
    assert.equal((await get(port, "/syslog-sink")).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/syslog-sink"], "openapi.json holds /syslog-sink");
    assert.equal(doc.paths["/syslog-sink"].get?.summary, "Live syslog sink config snapshot");
    assert.equal(doc.paths["/syslog-sink"].post, undefined);
  });
});
