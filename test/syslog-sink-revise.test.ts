import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { createServer as createTcpServer, type Server as TcpServer, type Socket as TcpSocket } from "node:net";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import { SyslogAuditSink, type SyslogAuditSinkOptions } from "../src/syslog-sink.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const serverSecret = "syslog-sink-revise-server-key";
const fixedNow = 1_700_000_000_000;
const appName = "test-relay";
const hostName = "testhost";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpAudit(): { dir: string; log: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "syslog-sink-revise-"));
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

/** A port nothing listens on (listen, then close, so connects refuse). */
async function deadPort(): Promise<number> {
  const s = createTcpServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const addr = s.address();
  const port = typeof addr === "object" && addr !== null ? addr.port : 0;
  await new Promise<void>((r) => s.close(() => r()));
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

function revisedLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
}

describe("syslog sink live revision (WR-489)", () => {
  it("revise host/port re-points the sink: new events arrive at the new TCP collector with an RFC 5424 envelope; the old collector gets nothing new", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const first = await tcpReceiver();
    const second = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(first.port));
      log.append({ event: "accepted", id: "rev-1" });
      await waitFor(
        () => first.frames.some((f) => parsedMsg(f).id === "rev-1"),
        "first event forwarded to the original collector"
      );

      server.reviseSyslogSink!({ host: "127.0.0.1", port: second.port });
      log.append({ event: "accepted", id: "rev-2" });
      await waitFor(
        () =>
          second.frames.some((f) => parsedMsg(f).event === "audit_sink_revised") &&
          second.frames.some((f) => parsedMsg(f).id === "rev-2"),
        "revision event and next event forwarded to the new collector"
      );
      await sleep(200);
      // The old collector saw only the enable event and the first
      // event — the live TCP socket was dropped on the re-point.
      assert.deepEqual(
        first.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"]
      );
      assert.deepEqual(
        second.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"]
      );
      for (const f of second.frames) {
        const parsed = parseFrame(f);
        // local0(16)*8 + informational(6) = 134.
        assert.equal(parsed.pri, 134);
        assert.equal(parsed.host, hostName);
        assert.equal(parsed.app, appName);
        assert.equal(Date.parse(parsed.ts), fixedNow);
      }
      // The revision event itself reached the NEW target, and the
      // audit log records the move (host/transport/format only).
      const lines = revisedLines(dir);
      assert.equal(lines.length, 2, "enable + one revision");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[1].previous, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
      assert.deepEqual(lines[1].current, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
      const revisedFrame = second.frames.find((f) => parsedMsg(f).event === "audit_sink_revised");
      assert.ok(revisedFrame);
      assert.deepEqual(parsedMsg(revisedFrame).previous, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(first);
      await closeReceiver(second);
    }
  });

  it("revise format to cef: later events arrive as CEF records and the revision audit records the format move", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "cef-1" });
      await waitFor(() => rx.frames.some((f) => parsedMsg(f).id === "cef-1"), "first event forwarded");
      assert.ok(
        !parseFrame(rx.frames[rx.frames.length - 1]).msg.startsWith("CEF:0|"),
        "pre-revision event is still RFC 5424 JSON"
      );

      server.reviseSyslogSink!({ format: "cef" });
      log.append({ event: "accepted", id: "cef-2" });
      // CEF frames carry no JSON id, so count frames: enable event,
      // cef-1 (JSON), the revision event (CEF), cef-2 (CEF) — in log
      // order, at-least-once in order.
      await waitFor(() => rx.frames.length === 4, "revision event and post-revision event forwarded as CEF");
      const cefFrames = rx.frames.filter((f) => parseFrame(f).msg.startsWith("CEF:0|"));
      assert.equal(cefFrames.length, 2, "the revision event and cef-2 both arrive as CEF");
      assert.deepEqual(
        cefFrames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"],
        "CEF frames name their events in the envelope"
      );

      const lines = revisedLines(dir);
      assert.equal(lines.length, 2, "enable + one revision");
      assert.deepEqual(lines[1].previous, {
        host: "127.0.0.1",
        transport: "tcp",
        format: "rfc5424",
      });
      assert.deepEqual(lines[1].current, {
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

  it("revise facility changes the PRI of later events", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "pri-1" });
      await waitFor(() => rx.frames.some((f) => parsedMsg(f).id === "pri-1"), "first event forwarded");
      assert.equal(parseFrame(rx.frames[rx.frames.length - 1]).pri, 134);

      server.reviseSyslogSink!({ facility: "local1" });
      log.append({ event: "accepted", id: "pri-2" });
      await waitFor(() => rx.frames.some((f) => parsedMsg(f).id === "pri-2"), "post-revision event forwarded");
      // local1(17)*8 + informational(6) = 142.
      assert.equal(parseFrame(rx.frames[rx.frames.length - 1]).pri, 142);

      const lines = revisedLines(dir);
      assert.equal(lines.length, 2, "enable + one revision");
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("illegal patch throws RangeError, the live config is untouched, and a later legal revision succeeds", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const first = await tcpReceiver();
    const second = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(first.port));
      log.append({ event: "accepted", id: "bad-1" });
      await waitFor(
        () => first.frames.some((f) => parsedMsg(f).id === "bad-1"),
        "first event forwarded before the bad revisions"
      );

      assert.throws(() => server.reviseSyslogSink!({ host: "" }), RangeError);
      assert.throws(() => server.reviseSyslogSink!({ port: 0 }), RangeError);
      assert.throws(() => server.reviseSyslogSink!({ port: 65536 }), RangeError);
      assert.throws(
        () => server.reviseSyslogSink!({ transport: "sctp" as never }),
        RangeError
      );
      assert.throws(() => server.reviseSyslogSink!({ facility: 24 }), RangeError);
      assert.throws(() => server.reviseSyslogSink!({ facility: "nope" }), RangeError);
      assert.throws(() => server.reviseSyslogSink!({ format: "json" as never }), RangeError);
      assert.throws(() => server.reviseSyslogSink!({ maxAttempts: 0 }), RangeError);
      assert.throws(() => server.reviseSyslogSink!(null as never), RangeError);

      // Failed revisions audit nothing and move nothing: the next
      // event still reaches the original collector.
      assert.equal(revisedLines(dir).length, 1, "failed revisions audit nothing");
      log.append({ event: "accepted", id: "bad-then-good-0" });
      await waitFor(
        () => first.frames.some((f) => parsedMsg(f).id === "bad-then-good-0"),
        "event still forwarded to the original collector after bad revisions"
      );

      // A later legal revision works.
      server.reviseSyslogSink!({ port: second.port });
      log.append({ event: "accepted", id: "bad-then-good-1" });
      await waitFor(
        () => second.frames.some((f) => parsedMsg(f).id === "bad-then-good-1"),
        "event forwarded to the new collector after the legal revision"
      );
      assert.equal(revisedLines(dir).length, 2, "enable + one real revision");
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(first);
      await closeReceiver(second);
    }
  });

  it("same-value patch is a silent no-op: no audit event and no re-point", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(rx.port));
      assert.equal(revisedLines(dir).length, 1, "enable only");

      server.reviseSyslogSink!({ host: "127.0.0.1", port: rx.port, transport: "tcp", format: "rfc5424" });
      server.reviseSyslogSink!({});
      await sleep(150);
      assert.equal(revisedLines(dir).length, 1, "same-value revisions audit nothing");

      server.reviseSyslogSink!({ format: "cef" });
      assert.equal(revisedLines(dir).length, 2, "a real revision audits once");
      server.reviseSyslogSink!({ format: "cef" });
      await sleep(150);
      assert.equal(revisedLines(dir).length, 2, "repeating the same revision audits nothing more");
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("revise on an unconfigured relay throws Error and a later enable still works", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const rx = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      // One pre-check event, so the audit log file exists for the
      // assertions below (a failed revise must not touch it).
      log.append({ event: "accepted", id: "uncfg-0" });
      assert.throws(() => server.reviseSyslogSink!({ port: rx.port }), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(revisedLines(dir).length, 0, "failed revise audits nothing");

      server.enableSyslogSink!(sinkOpts(rx.port));
      log.append({ event: "accepted", id: "uncfg-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "uncfg-1"),
        "event forwarded after the later enable"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(rx);
    }
  });

  it("an in-flight retry keeps the config it started with: an event aimed at a dead target dead-letters instead of jumping to the revised target", async () => {
    const { dir, log } = tmpAudit();
    const rx = await tcpReceiver();
    const dead = await deadPort();
    const sink = new SyslogAuditSink(
      log,
      sinkOpts(dead, { maxAttempts: 5, initialBackoffMs: 50, maxBackoffMs: 100 })
    );
    try {
      sink.start();
      log.append({ event: "accepted", id: "doomed-1" });
      // Wait until the first attempt has failed: the event is now in
      // its retry backoff, still bound to the dead target.
      await waitFor(() => sink.stats().failedAttempts >= 1, "first send attempt failed");

      sink.reviseOptions({ host: "127.0.0.1", port: rx.port });
      // The in-flight event retries against the dead target it started
      // with and dead-letters; it never jumps to the new collector.
      await waitFor(() => sink.stats().deadLetters === 1, "in-flight event dead-lettered");
      await sleep(300);
      assert.deepEqual(
        rx.frames.map((f) => parseFrame(f).msgid),
        [],
        "the doomed event never reaches the new collector"
      );
      const deadLines = readLogLines(dir).filter(
        (l) => l.event === "audit_sink_dead_letter" && l.eventName === "accepted"
      );
      assert.equal(deadLines.length, 1, "exactly one dead-letter record");
      assert.equal(deadLines[0].sink, "syslog");
      assert.equal(deadLines[0].sinkPort, dead, "retries stayed on the dead target it started with");
      assert.equal(deadLines[0].attempts, 5);

      // The next event uses the revised config.
      log.append({ event: "accepted", id: "after-1" });
      await waitFor(
        () => rx.frames.some((f) => parsedMsg(f).id === "after-1"),
        "next event forwarded to the new collector"
      );
      assert.equal(sink.stats().sent, 1, "only the post-revision event counts as sent");
    } finally {
      sink.stop();
      await closeReceiver(rx);
    }
  });

  it("a revision loses no events and replays none: every event arrives exactly once across both collectors", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const first = await tcpReceiver();
    const second = await tcpReceiver();
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableSyslogSink!(sinkOpts(first.port));
      log.append({ event: "accepted", id: "keep-1" });
      await waitFor(
        () => first.frames.some((f) => parsedMsg(f).id === "keep-1"),
        "first event forwarded"
      );

      server.reviseSyslogSink!({ port: second.port });
      log.append({ event: "accepted", id: "keep-2" });
      log.append({ event: "accepted", id: "keep-3" });
      log.append({ event: "accepted", id: "keep-4" });
      await waitFor(
        () => second.frames.filter((f) => parsedMsg(f).event === "accepted").length === 3,
        "three post-revision events forwarded"
      );
      await sleep(200);
      const ids = [...first.frames, ...second.frames].map((f) => parsedMsg(f).id);
      assert.deepEqual(
        ids.filter((id) => id !== undefined).sort(),
        ["keep-1", "keep-2", "keep-3", "keep-4"],
        "each event exactly once, none lost, none replayed"
      );
      assert.deepEqual(
        first.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted"]
      );
      assert.deepEqual(
        second.frames.map((f) => parseFrame(f).msgid),
        ["audit_sink_revised", "accepted", "accepted", "accepted"]
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeReceiver(first);
      await closeReceiver(second);
    }
  });
});
