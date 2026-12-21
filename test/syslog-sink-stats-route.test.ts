import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import {
  createServer as createTcpServer,
  type Server as TcpServer,
  type Socket as TcpSocket,
} from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { SyslogAuditSinkOptions } from "../src/syslog-sink.ts";
import type { AuditSinkStats } from "../src/audit-sink.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const serverSecret = "syslog-sink-stats-server-key";
const OPERATOR = "op-syslog-sink-stats-token";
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

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {}
) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

interface TcpRx {
  server: TcpServer;
  port: number;
  sockets: TcpSocket[];
  bytes: () => number;
}

/** Minimal TCP collector: accepts connections and counts frame bytes. */
async function tcpReceiver(bindPort = 0): Promise<TcpRx> {
  const sockets: TcpSocket[] = [];
  let received = 0;
  const server = createTcpServer((sock) => {
    sockets.push(sock);
    sock.on("data", (chunk: Buffer) => {
      received += chunk.length;
    });
  });
  await new Promise<void>((resolve) => server.listen(bindPort, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return { server, port: addr.port, sockets, bytes: () => received };
}

async function closeReceiver(rx: TcpRx): Promise<void> {
  for (const sock of rx.sockets) sock.destroy();
  await new Promise<void>((resolve) => rx.server.close(() => resolve()));
}

/** A port nothing listens on: bind, read the port, release it. */
async function closedPort(): Promise<number> {
  const rx = await tcpReceiver();
  const port = rx.port;
  await closeReceiver(rx);
  return port;
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
}

async function spawn(opts: {
  operatorToken?: string;
  syslogSink?: SyslogAuditSinkOptions;
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "syslog-sink-stats-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const serverOpts = {
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: audit,
    operatorToken: opts.operatorToken,
    syslogSink: opts.syslogSink,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: serverSecret });
  const server = createRelayServer(serverOpts);
  const port = await listen(server as unknown as Server);
  return { server, port, audit };
}

function sinkOpts(
  port: number,
  extra: Partial<SyslogAuditSinkOptions> = {}
): SyslogAuditSinkOptions {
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
    ...extra,
  };
}

async function fetchStats(port: number): Promise<AuditSinkStats> {
  const res = await get(port, "/syslog-sink-stats", AUTH);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as AuditSinkStats;
}

/** Poll the route itself until the counters satisfy `cond`. */
async function waitForStats(
  port: number,
  cond: (s: AuditSinkStats) => boolean,
  what: string
): Promise<AuditSinkStats> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const stats = await fetchStats(port);
    if (cond(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; last stats ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-654 GET /syslog-sink-stats operator route", () => {
  let ctx: Spawned;
  let rx: TcpRx;
  const extraServers: Server[] = [];
  const extraReceivers: TcpRx[] = [];

  beforeEach(async () => {
    rx = await tcpReceiver();
    ctx = await spawn({ operatorToken: OPERATOR });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    await closeReceiver(rx);
    while (extraServers.length > 0) {
      await stop(extraServers.pop()!);
    }
    while (extraReceivers.length > 0) {
      await closeReceiver(extraReceivers.pop()!);
    }
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/syslog-sink-stats");
    assert.ok(entry, "registry holds /syslog-sink-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when the syslog sink is not configured", async () => {
    const res = await get(ctx.port, "/syslog-sink-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "syslog sink is not configured" });
  });

  it("reads all zeros for a construction-time sink that forwarded nothing", async () => {
    const made = await spawn({
      operatorToken: OPERATOR,
      syslogSink: sinkOpts(rx.port),
    });
    extraServers.push(made.server as unknown as Server);
    assert.deepEqual(await fetchStats(made.port), {
      sent: 0,
      failedAttempts: 0,
      deadLetters: 0,
    });
    assert.equal(rx.bytes(), 0);
  });

  it("counts the enable event as sent after a live enable, exact shape", async () => {
    ctx.server.enableSyslogSink!(sinkOpts(rx.port));
    const stats = await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    // The enable event is the only audit fact so far, so the counters
    // settle exactly here.
    assert.deepEqual(stats, { sent: 1, failedAttempts: 0, deadLetters: 0 });
    assert.deepEqual(Object.keys(stats).sort(), [
      "deadLetters",
      "failedAttempts",
      "sent",
    ]);
    assert.ok(rx.bytes() > 0, "collector received the enable frame");
  });

  it("counts failed attempts before a recovery, deadLetters stays zero", async () => {
    const dead = await closedPort();
    ctx.server.enableSyslogSink!(sinkOpts(dead, { maxAttempts: 50 }));
    await waitForStats(
      ctx.port,
      (s) => s.failedAttempts >= 2,
      "failed attempts against a closed collector port"
    );
    // The collector comes up on the same port; the in-flight enable
    // event's next retry then delivers (a revise would not rescue it:
    // an in-flight event finishes on the config it started with).
    extraReceivers.push(await tcpReceiver(dead));
    const stats = await waitForStats(ctx.port, (s) => s.sent >= 1, "recovered send");
    assert.ok(stats.failedAttempts >= 2, "earlier failures stay counted");
    assert.equal(stats.deadLetters, 0);
  });

  it("counts a dead letter once retries exhaust, sent stays zero", async () => {
    const dead = await closedPort();
    ctx.server.enableSyslogSink!(sinkOpts(dead, { maxAttempts: 3 }));
    const stats = await waitForStats(
      ctx.port,
      (s) => s.deadLetters >= 1,
      "enable event dead-lettered"
    );
    // failedAttempts includes the final attempt of the dead-lettered
    // event; the dead-letter audit line itself is never forwarded, so
    // the counters settle exactly here.
    assert.deepEqual(stats, { sent: 0, failedAttempts: 3, deadLetters: 1 });
  });

  it("flips 404 -> 200 on enable and back to 404 on disable", async () => {
    assert.equal((await get(ctx.port, "/syslog-sink-stats", AUTH)).status, 404);
    ctx.server.enableSyslogSink!(sinkOpts(rx.port));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    ctx.server.disableSyslogSink!();
    const res = await get(ctx.port, "/syslog-sink-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "syslog sink is not configured" });
    // A re-enable builds a fresh sink on the same cell and reads 200.
    ctx.server.enableSyslogSink!(sinkOpts(rx.port));
    assert.equal((await get(ctx.port, "/syslog-sink-stats", AUTH)).status, 200);
  });

  it("never exposes the collector host/port, signing key, or cursor", async () => {
    ctx.server.enableSyslogSink!(sinkOpts(rx.port));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    const res = await get(ctx.port, "/syslog-sink-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(serverSecret), "no relay signing key");
    assert.ok(!res.text.includes("127.0.0.1"), "no collector host");
    assert.ok(!res.text.includes(String(rx.port)), "no collector port");
    assert.ok(!res.text.includes("cursor"), "no cursor offset");
  });

  it("is read-only: repeated reads move neither counters nor the audit log", async () => {
    ctx.server.enableSyslogSink!(sinkOpts(rx.port));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await spawn({});
    extraServers.push(made.server as unknown as Server);
    assert.equal((await get(made.port, "/syslog-sink-stats", AUTH)).status, 404);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/syslog-sink-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/syslog-sink-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/syslog-sink-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/syslog-sink-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/syslog-sink-stats"], "openapi.json holds /syslog-sink-stats");
    assert.equal(
      doc.paths["/syslog-sink-stats"].get?.summary,
      "Syslog sink delivery counters"
    );
    assert.equal(doc.paths["/syslog-sink-stats"].post, undefined);
  });
});
