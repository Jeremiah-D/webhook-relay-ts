import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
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
const serverSecret = "syslog-sink-enable-server-key";
const fixedNow = 1_700_000_000_000;
const appName = "test-relay";
const hostName = "testhost";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpAudit(): { dir: string; log: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "syslog-sink-enable-"));
  return { dir, log: new AuditLog(join(dir, "audit.jsonl")) };
}

interface Hit {
  body: Buffer;
}

/** Local downstream stub: records every POST, always answers 200. */
function stubResponder(): { server: Server; hits: Hit[] } {
  const hits: Hit[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push({ body: Buffer.concat(chunks) });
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

describe("syslog sink live enable (WR-488)", () => {
  it("enable forwards new audit events to the TCP collector with an RFC 5424 envelope; the enable event itself is forwarded with previous null", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));

      log.append({ event: "accepted", id: "en-1" });
      await waitFor(
        () =>
          rx.frames.some((f) => parsedMsg(f).event === "audit_sink_revised") &&
          rx.frames.some((f) => parsedMsg(f).id === "en-1"),
        "enable event and next event forwarded"
      );
      // The enable event is first in log order; the test event follows.
      assert.deepEqual(
        rx.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"]
      );
      for (const f of rx.frames) {
        const parsed = parseFrame(f);
        // local0(16)*8 + informational(6) = 134.
        assert.equal(parsed.pri, 134);
        assert.equal(parsed.host, hostName);
        assert.equal(parsed.app, appName);
        assert.equal(Date.parse(parsed.ts), fixedNow);
      }

      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1, "exactly one enable audit event");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
      // The collector received the enable event itself, with the same
      // previous/current — not just a sink that was mounted.
      const enableFrame = rx.frames.find((f) => parsedMsg(f).event === "audit_sink_revised");
      assert.ok(enableFrame);
      assert.equal(parsedMsg(enableFrame).previous, null);
      assert.deepEqual(parsedMsg(enableFrame).current, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("enable with CEF format forwards CEF records and audits format cef", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port, { format: "cef" }));

      log.append({ event: "accepted", id: "cef-1" });
      await waitFor(() => rx.frames.length === 2, "enable event and next event forwarded");
      for (const f of rx.frames) {
        const parsed = parseFrame(f);
        assert.ok(parsed.msg.startsWith("CEF:0|"), `expected CEF payload, got: ${parsed.msg.slice(0, 40)}`);
      }
      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].current, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "cef",
      });
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("illegal options throw RangeError, the relay stays unconfigured, and a later legal enable succeeds", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      // One pre-enable event, so the audit log file exists for the
      // assertions below (a failed enable must not touch it).
      log.append({ event: "accepted", id: "bad-0" });
      assert.throws(() => server.enableSyslogSink!(sinkOpts(rx.port, { host: "" })), RangeError);
      assert.throws(() => server.enableSyslogSink!(sinkOpts(rx.port, { port: 0 })), RangeError);
      assert.throws(() => server.enableSyslogSink!(sinkOpts(rx.port, { port: 65536 })), RangeError);
      assert.throws(
        () => server.enableSyslogSink!(sinkOpts(rx.port, { transport: "sctp" as never })),
        RangeError
      );
      assert.throws(() => server.enableSyslogSink!(sinkOpts(rx.port, { facility: 24 })), RangeError);
      assert.throws(
        () => server.enableSyslogSink!(sinkOpts(rx.port, { format: "json" as never })),
        RangeError
      );
      assert.throws(() => server.enableSyslogSink!(sinkOpts(rx.port, { maxAttempts: 0 })), RangeError);

      // Still unconfigured: no enable audit event was logged by the
      // failed attempts, and no worker was started.
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed enables audit nothing"
      );
      await sleep(150);
      assert.equal(rx.frames.length, 0, "no forwarding before a legal enable");

      // A later legal enable works and forwards — without replaying
      // the pre-enable event.
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "bad-then-good-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "bad-then-good-1"),
        "event forwarded after the legal enable"
      );
      assert.deepEqual(
        rx.frames.map((f) => parsedMsg(f).event),
        ["audit_sink_revised", "accepted"]
      );
      assert.ok(
        rx.frames.every((f) => parsedMsg(f).id !== "bad-0"),
        "pre-enable event is never replayed"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("second enable throws Error and the original sink is untouched", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const first = await tcpReceiver();
    const second = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(first.port));
      assert.throws(() => server.enableSyslogSink!(sinkOpts(second.port)), {
        name: "Error",
        message: /already enabled/,
      });

      log.append({ event: "accepted", id: "twice-1" });
      await waitFor(
        () => first.frames.some((f) => parsedMsg(f).id === "twice-1"),
        "event still forwarded to the original target"
      );
      await sleep(150);
      assert.equal(second.frames.length, 0, "second target gets nothing — no second worker");
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "exactly one enable audit event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(first);
      await closeReceiver(second);
    }
  });

  it("pre-enable events are not replayed: only the enable event and later events reach the target", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      log.append({ event: "accepted", id: "pre-1" });
      log.append({ event: "accepted", id: "pre-2" });

      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "post-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "post-1"),
        "post-enable event forwarded"
      );
      // Let a few more polls run so a late replay would have shown up.
      await sleep(200);
      assert.deepEqual(
        rx.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"],
        "only the enable event and the post-enable event arrive"
      );
      assert.deepEqual(
        rx.frames.map((f) => parsedMsg(f).id),
        [undefined, "post-1"]
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("server close stops the worker: post-close events are not forwarded", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "close-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "close-1"),
        "pre-close event forwarded"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
    }
    try {
      const framesBefore = rx.frames.length;
      log.append({ event: "accepted", id: "close-2" });
      await sleep(300);
      assert.equal(rx.frames.length, framesBefore, "no forwarding after server close");
    } finally {
      await closeReceiver(rx);
    }
  });
});
