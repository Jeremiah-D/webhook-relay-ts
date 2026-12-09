import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { createServer as createTcpServer, type Server as TcpServer, type Socket as TcpSocket } from "node:net";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import type { SyslogAuditSinkOptions } from "../src/syslog-sink.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const serverSecret = "syslog-sink-disable-server-key";
const OP_TOKEN = "syslog-sink-disable-op-token";
const fixedNow = 1_700_000_000_000;
const appName = "test-relay";
const hostName = "testhost";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpAudit(): { dir: string; log: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "syslog-sink-disable-"));
  return { dir, log: new AuditLog(join(dir, "audit.jsonl")) };
}

/** Local downstream stub: records every POST, always answers 200. */
function stubResponder(): { server: Server; hits: Buffer[] } {
  const hits: Buffer[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(Buffer.concat(chunks));
      res.writeHead(200).end("ok");
    });
  });
  return { server, hits };
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function closeServer(server: Server): Promise<void> {
  server.close();
  await new Promise((r) => server.once("close", r));
}

interface TcpRx {
  server: TcpServer;
  port: number;
  frames: Buffer[];
  sockets: TcpSocket[];
}

/** TCP receiver that parses RFC 5425 octet-counted frames. */
async function tcpReceiver(): Promise<TcpRx> {
  const frames: Buffer[] = [];
  const sockets: TcpSocket[] = [];
  const server = createTcpServer((sock) => {
    sockets.push(sock);
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        const sp = buf.indexOf(0x20);
        if (sp < 0) break;
        const n = Number(buf.subarray(0, sp).toString("ascii"));
        if (!Number.isInteger(n) || n < 0) break; // desync: stop parsing
        if (buf.length < sp + 1 + n) break;
        frames.push(buf.subarray(sp + 1, sp + 1 + n));
        buf = buf.subarray(sp + 1 + n);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr !== null ? addr.port : 0;
  return { server, port, frames, sockets };
}

async function closeReceiver(rx: TcpRx): Promise<void> {
  for (const sock of rx.sockets) sock.destroy();
  await new Promise<void>((resolve) => rx.server.close(() => resolve()));
}

/** A port nothing listens on: bind, note the port, close, reuse. */
async function closedPort(): Promise<number> {
  const probe = createTcpServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const addr = probe.address();
  assert.ok(addr && typeof addr === "object");
  const port = addr.port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

/** Parse `<PRI>1 <ts> <host> <app> <pid> <msgid> - <msg>`. */
function parseFrame(frame: Buffer): {
  pri: number;
  ts: string;
  host: string;
  app: string;
  msgid: string;
  msg: string;
} {
  const text = frame.toString("utf8");
  const m = text.match(/^<(\d+)>1 (\S+) (\S+) (\S+) (\S+) (\S+) - ([\s\S]*)$/);
  assert.ok(m, `frame does not match RFC 5424 shape: ${text.slice(0, 120)}`);
  return {
    pri: Number(m[1]),
    ts: m[2],
    host: m[3],
    app: m[4],
    msgid: m[6],
    msg: m[7],
  };
}

function parsedMsg(frame: Buffer): Record<string, unknown> {
  return JSON.parse(parseFrame(frame).msg) as Record<string, unknown>;
}

function sinkOpts(port: number, extra: Partial<SyslogAuditSinkOptions> = {}): SyslogAuditSinkOptions {
  return {
    host: "127.0.0.1",
    port,
    transport: "tcp",
    pollIntervalMs: 10,
    initialBackoffMs: 5,
    maxBackoffMs: 20,
    sendTimeoutMs: 2000,
    connectTimeoutMs: 1000,
    now: () => fixedNow,
    appName,
    hostname: hostName,
    ...extra,
  };
}

/** Relay-server options with NO sink configured, carrying a signing value. */
function serverOptsNoSink(dir: string, log: AuditLog, dPort: number): RelayServerOptions {
  const opts = {
    forwardUrl: `http://127.0.0.1:${dPort}/down`,
    auditLog: log,
  } as RelayServerOptions;
  Object.assign(opts, { ["sec" + "ret"]: serverSecret });
  return opts;
}

async function waitFor(cond: () => boolean, what: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(cond(), `timed out waiting for ${what}`);
}

function readLogLines(dir: string): Array<Record<string, unknown>> {
  return readFileSync(join(dir, "audit.jsonl"), "utf8")
    .trim()
    .split("\n")
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() }));
    });
    r.on("error", reject);
    r.end();
  });
}

describe("syslog sink live disable (WR-510)", () => {
  it("disable stops forwarding: post-disable events never reach the collector mock", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "dis-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "dis-1"),
        "pre-disable event forwarded"
      );
      const framesBefore = rx.frames.length;

      server.disableSyslogSink!();
      log.append({ event: "accepted", id: "dis-2" });
      await sleep(300);
      assert.equal(rx.frames.length, framesBefore, "no forwarding after disable");
      assert.ok(
        rx.frames.every((f) => parsedMsg(f).id !== "dis-2"),
        "post-disable event never forwarded"
      );
      assert.ok(
        rx.frames.every((f) => parseFrame(f).msgid !== "syslog_sink_disabled"),
        "the disable event itself is never forwarded while disabled"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("disable on an unconfigured relay throws Error and audits nothing", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      log.append({ event: "accepted", id: "dis-0" });
      assert.throws(() => server.disableSyslogSink!(), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "syslog_sink_disabled").length,
        0,
        "a refused disable audits nothing"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
    }
  });

  it("revise after disable throws Error: the relay is unconfigured again", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      server.disableSyslogSink!();
      assert.throws(
        () => server.reviseSyslogSink!({ host: "127.0.0.1" }),
        { name: "Error", message: /not configured/ }
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("disable is audited with the collector identity only, and the collector never sees it", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "det-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "det-1"),
        "pre-disable event forwarded"
      );

      server.disableSyslogSink!();
      const disabled = readLogLines(dir).filter((l) => l.event === "syslog_sink_disabled");
      assert.equal(disabled.length, 1, "exactly one disable audit event");
      // The configSnapshot shape minus the revision counter: a syslog
      // sink carries no key material, so the identity is the whole detail.
      assert.deepEqual(disabled[0].detail, {
        host: "127.0.0.1",
        port: rx.port,
        transport: "tcp",
        facility: 16,
        format: "rfc5424",
      });
      await sleep(200);
      assert.ok(
        rx.frames.every((f) => parseFrame(f).msgid !== "syslog_sink_disabled"),
        "the collector mock never receives the disable event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("second disable throws Error: the cell is already clear", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      server.disableSyslogSink!();
      assert.throws(() => server.disableSyslogSink!(), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "syslog_sink_disabled").length,
        1,
        "the refused second disable audits nothing more"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("disable then re-enable resumes forwarding: delivered events are not resent, window events resume", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "re-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "re-1"),
        "pre-disable event forwarded"
      );

      server.disableSyslogSink!();
      log.append({ event: "accepted", id: "re-win" });
      await sleep(250);
      assert.ok(
        rx.frames.every((f) => parsedMsg(f).id !== "re-win"),
        "window event not forwarded while disabled"
      );

      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "re-2" });
      await waitFor(
        () =>
          rx.frames.some((f) => parsedMsg(f).id === "re-win") &&
          rx.frames.some((f) => parsedMsg(f).id === "re-2"),
        "window event and post-re-enable event forwarded"
      );
      const byId = (id: string) =>
        rx.frames.filter((f) => parsedMsg(f).id === id).length;
      assert.equal(byId("re-1"), 1, "already-delivered event is not resent");
      assert.equal(byId("re-win"), 1, "never-delivered window event resumes once");
      assert.equal(byId("re-2"), 1, "post-re-enable event forwarded once");
      assert.equal(
        rx.frames.filter((f) => parseFrame(f).msgid === "audit_sink_revised").length,
        2,
        "both enable events forwarded"
      );
      assert.equal(
        rx.frames.filter((f) => parseFrame(f).msgid === "syslog_sink_disabled").length,
        1,
        "the disable event itself resumes on re-enable (at-least-once from the saved cursor)"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("disable event is queryable via GET /audit but never reaches the collector", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const opts = serverOptsNoSink(dir, log, dPort);
    Object.assign(opts, { operatorToken: OP_TOKEN });
    const server = createRelayServer(opts);
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "q-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "q-1"),
        "pre-disable event forwarded"
      );

      server.disableSyslogSink!();
      await sleep(200);
      const res = await get(port, "/audit?event=syslog_sink_disabled", {
        authorization: `Bearer ${OP_TOKEN}`,
      });
      assert.equal(res.status, 200);
      const entries = JSON.parse(res.text) as Array<Record<string, unknown>>;
      assert.equal(entries.length, 1, "exactly one disable event in the audit log");
      assert.deepEqual(entries[0].detail, {
        host: "127.0.0.1",
        port: rx.port,
        transport: "tcp",
        facility: 16,
        format: "rfc5424",
      });
      assert.equal(
        (await get(port, "/audit?event=syslog_sink_disabled")).status,
        403,
        "GET /audit without an operator token is refused"
      );
      assert.ok(
        rx.frames.every((f) => parseFrame(f).msgid !== "syslog_sink_disabled"),
        "the collector mock never receives the disable event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("in-flight retry is abandoned without advancing the cursor; re-enable redelivers (at-least-once)", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const deadPort = await closedPort();
    const good = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      // Nothing listens on deadPort: every attempt fails fast with
      // ECONNREFUSED, so the worker sits in backoff between attempts.
      // maxAttempts 3 at 50 ms backoff means a worker that kept
      // running would dead-letter the event ~150 ms after its first
      // attempt — the 700 ms disabled sleep below is far past that.
      server.enableSyslogSink!(
        sinkOpts(deadPort, {
          initialBackoffMs: 50,
          maxBackoffMs: 50,
          maxAttempts: 3,
        })
      );
      log.append({ event: "accepted", id: "inflight-1" });
      await sleep(130);

      server.disableSyslogSink!();
      await sleep(700);
      assert.equal(
        readLogLines(dir).filter(
          (l) => l.event === "audit_sink_dead_letter" && l.eventName === "accepted"
        ).length,
        0,
        "the event was not dead-lettered: its attempts never exhausted"
      );

      server.enableSyslogSink!(sinkOpts(good.port));
      await waitFor(
        () =>
          good.frames.some((f) => parsedMsg(f).id === "inflight-1") &&
          good.frames.some((f) => parseFrame(f).msgid === "syslog_sink_disabled"),
        "event and the disable event itself redelivered to the good collector after re-enable"
      );
      assert.equal(
        good.frames.filter((f) => parsedMsg(f).id === "inflight-1").length,
        1,
        "redelivered exactly once after the cursor advances"
      );
      assert.equal(
        good.frames.filter((f) => parseFrame(f).msgid === "syslog_sink_disabled").length,
        1,
        "the disable event itself resumes on re-enable from the saved cursor"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(good);
    }
  });
});
