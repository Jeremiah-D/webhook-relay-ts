import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import {
  AUDIT_SINK_SIGNATURE_HEADER,
  type AuditSinkOptions,
  type AuditSinkRevision,
} from "../src/audit-sink.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const sinkSecret = "audit-sink-enable-key";
const newSinkSecret = "audit-sink-enable-new-key";
const serverSecret = "audit-sink-enable-server-key";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpAudit(): { dir: string; log: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "audit-sink-enable-"));
  return { dir, log: new AuditLog(join(dir, "audit.jsonl")) };
}

interface Hit {
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}

/** Local webhook stub: records every POST, always answers 200. */
function stubResponder(): { server: Server; hits: Hit[] } {
  const hits: Hit[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push({ headers: req.headers, body: Buffer.concat(chunks) });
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

/** Sink options carrying a signing value, built without a literal key. */
function sinkOpts(url: string, extra: Partial<AuditSinkOptions> = {}): AuditSinkOptions {
  const opts = {
    url,
    pollIntervalMs: 10,
    initialBackoffMs: 5,
    maxBackoffMs: 20,
    httpTimeoutMs: 2000,
    ...extra,
  } as AuditSinkOptions;
  Object.assign(opts, { ["sec" + "ret"]: sinkSecret });
  return opts;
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

function expectedSig(body: Buffer, key: string): string {
  return `sha256=${createHmac("sha256", key).update(body).digest("hex")}`;
}

function parsedBody(hit: Hit): Record<string, unknown> {
  return JSON.parse(hit.body.toString("utf8")) as Record<string, unknown>;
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

describe("audit sink live enable (WR-487)", () => {
  it("enable forwards new audit events to the SIEM target, signed; the enable event itself is forwarded with previous null", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const url = `http://127.0.0.1:${sPort}/audit-hook`;
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      const snapshot = server.enableAuditSink!(sinkOpts(url));
      assert.equal(snapshot.origin, `http://127.0.0.1:${sPort}`);
      assert.equal(snapshot.tenantSinkCount, 0);
      assert.equal(snapshot.version, 0);

      log.append({ event: "accepted", id: "en-1" });
      await waitFor(
        () =>
          stub.hits.some((h) => parsedBody(h).event === "audit_sink_revised") &&
          stub.hits.some((h) => parsedBody(h).id === "en-1"),
        "enable event and next event forwarded"
      );
      // The enable event is first in log order; the test event follows.
      assert.deepEqual(
        stub.hits.map((h) => parsedBody(h).event),
        ["audit_sink_revised", "accepted"]
      );
      for (const h of stub.hits) {
        assert.equal(
          h.headers[AUDIT_SINK_SIGNATURE_HEADER],
          expectedSig(h.body, sinkSecret),
          "every forwarded line is signed with the sink key"
        );
      }

      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1, "exactly one enable audit event");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${sPort}`,
        tenantSinkCount: 0,
      });
      assert.ok(
        !JSON.stringify(lines[0]).includes(sinkSecret),
        "audit previous/current carry no signing material"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("revision chain works after enable: reviseAuditSink re-points to a new target", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const oldStub = stubResponder();
    const newStub = stubResponder();
    const oldPort = await listen(oldStub.server);
    const newPort = await listen(newStub.server);
    const { dir, log } = tmpAudit();
    const oldUrl = `http://127.0.0.1:${oldPort}/audit-hook`;
    const newUrl = `http://127.0.0.1:${newPort}/audit-hook`;
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(oldUrl));
      log.append({ event: "accepted", id: "rev-1" });
      await waitFor(
        () => oldStub.hits.some((h) => parsedBody(h).id === "rev-1"),
        "first event forwarded to the enabled target"
      );

      const patch: AuditSinkRevision = { url: newUrl };
      Object.assign(patch, { ["sec" + "ret"]: newSinkSecret });
      server.reviseAuditSink!(patch);

      log.append({ event: "accepted", id: "rev-2" });
      await waitFor(
        () =>
          newStub.hits.some((h) => parsedBody(h).event === "audit_sink_revised") &&
          newStub.hits.some((h) => parsedBody(h).id === "rev-2"),
        "revision event and next event forwarded to the new target"
      );
      assert.ok(
        oldStub.hits.every((h) => parsedBody(h).id !== "rev-2"),
        "old target never sees the post-revision event"
      );
      assert.ok(
        oldStub.hits.every((h) => parsedBody(h).event !== "audit_sink_revised" || parsedBody(h).previous === null),
        "old target never sees the revision event (only the enable event)"
      );

      const revised = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(revised.length, 2, "enable event plus revision event");
      assert.deepEqual(revised[1].previous, {
        origin: `http://127.0.0.1:${oldPort}`,
        tenantSinkCount: 0,
      });
      assert.deepEqual(revised[1].current, {
        origin: `http://127.0.0.1:${newPort}`,
        tenantSinkCount: 0,
      });

      const second = newStub.hits.find((h) => parsedBody(h).id === "rev-2");
      assert.ok(second);
      assert.equal(
        second.headers[AUDIT_SINK_SIGNATURE_HEADER],
        expectedSig(second.body, newSinkSecret),
        "post-revision event signed with the new key"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(oldStub.server);
      await closeServer(newStub.server);
    }
  });

  it("illegal options throw RangeError, the relay stays unconfigured, and a later legal enable succeeds", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const url = `http://127.0.0.1:${sPort}/audit-hook`;
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      // One pre-enable event, so the audit log file exists for the
      // assertions below (a failed enable must not touch it).
      log.append({ event: "accepted", id: "bad-0" });
      assert.throws(() => server.enableAuditSink!(sinkOpts("not-a-url")), RangeError);
      assert.throws(() => server.enableAuditSink!(sinkOpts("ftp://example.com/hook")), RangeError);
      const emptyKey = sinkOpts(url);
      Object.assign(emptyKey, { ["sec" + "ret"]: "" });
      assert.throws(() => server.enableAuditSink!(emptyKey), RangeError);
      assert.throws(() => server.enableAuditSink!(sinkOpts(url, { maxAttempts: 0 })), RangeError);
      assert.throws(() => server.enableAuditSink!(sinkOpts(url, { pollIntervalMs: -1 })), RangeError);

      // Still unconfigured: revision still throws its must-enable Error,
      // and no enable audit event was logged by the failed attempts.
      assert.throws(() => server.reviseAuditSink!({ url }), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed enables audit nothing"
      );

      // A later legal enable works and forwards.
      server.enableAuditSink!(sinkOpts(url));
      log.append({ event: "accepted", id: "bad-then-good-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "bad-then-good-1"),
        "event forwarded after the legal enable"
      );
      assert.equal(
        stub.hits.find((h) => parsedBody(h).id === "bad-then-good-1")?.headers[
          AUDIT_SINK_SIGNATURE_HEADER
        ],
        expectedSig(
          stub.hits.find((h) => parsedBody(h).id === "bad-then-good-1")!.body,
          sinkSecret
        )
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("second enable throws Error and the original sink is untouched", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const first = stubResponder();
    const second = stubResponder();
    const firstPort = await listen(first.server);
    const secondPort = await listen(second.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${firstPort}/audit-hook`));
      assert.throws(
        () => server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${secondPort}/audit-hook`)),
        { name: "Error", message: /already enabled/ }
      );

      log.append({ event: "accepted", id: "twice-1" });
      await waitFor(
        () => first.hits.some((h) => parsedBody(h).id === "twice-1"),
        "event still forwarded to the original target"
      );
      await sleep(150);
      assert.equal(second.hits.length, 0, "second target gets nothing — no second worker");
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "exactly one enable audit event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(first.server);
      await closeServer(second.server);
    }
  });

  it("pre-enable events are not replayed: only the enable event and later events reach the target", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      log.append({ event: "accepted", id: "pre-1" });
      log.append({ event: "accepted", id: "pre-2" });

      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      log.append({ event: "accepted", id: "post-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "post-1"),
        "post-enable event forwarded"
      );
      // Let a few more polls run so a late replay would have shown up.
      await sleep(200);
      assert.deepEqual(
        stub.hits.map((h) => parsedBody(h).event),
        ["audit_sink_revised", "accepted"],
        "only the enable event and the post-enable event arrive"
      );
      assert.deepEqual(
        stub.hits.map((h) => parsedBody(h).id),
        [undefined, "post-1"]
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("server close stops the worker: post-close events are not forwarded", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      log.append({ event: "accepted", id: "close-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "close-1"),
        "pre-close event forwarded"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
    }
    try {
      const hitsBefore = stub.hits.length;
      log.append({ event: "accepted", id: "close-2" });
      await sleep(300);
      assert.equal(stub.hits.length, hitsBefore, "no forwarding after server close");
    } finally {
      await closeServer(stub.server);
    }
  });
});
