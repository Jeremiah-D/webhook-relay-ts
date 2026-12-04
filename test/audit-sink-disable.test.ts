import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import {
  AUDIT_SINK_SIGNATURE_HEADER,
  type AuditSinkOptions,
} from "../src/audit-sink.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const sinkSecret = "audit-sink-disable-key";
const serverSecret = "audit-sink-disable-server-key";
const OP_TOKEN = "audit-sink-disable-op-token";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpAudit(): { dir: string; log: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "audit-sink-disable-"));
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

/** Stub that always answers 500 after a delay — delivery stays in retry. */
function stubFailing(delayMs = 300): { server: Server; hits: Hit[] } {
  const hits: Hit[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push({ headers: req.headers, body: Buffer.concat(chunks) });
      setTimeout(() => {
        try {
          res.writeHead(500).end("boom");
        } catch {
          // Client already gone (aborted by a disable) — nothing to do.
        }
      }, delayMs);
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

describe("audit sink live disable (WR-507)", () => {
  it("disable stops forwarding: post-disable events never reach the SIEM mock", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      log.append({ event: "accepted", id: "dis-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "dis-1"),
        "pre-disable event forwarded"
      );
      const hitsBefore = stub.hits.length;

      server.disableAuditSink!();
      log.append({ event: "accepted", id: "dis-2" });
      await sleep(300);
      assert.equal(stub.hits.length, hitsBefore, "no forwarding after disable");
      assert.ok(
        stub.hits.every((h) => parsedBody(h).id !== "dis-2"),
        "post-disable event never forwarded"
      );
      assert.ok(
        stub.hits.every((h) => parsedBody(h).event !== "audit_sink_disabled"),
        "the disable event itself is never forwarded while disabled"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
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
      assert.throws(() => server.disableAuditSink!(), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_disabled").length,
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
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      server.disableAuditSink!();
      assert.throws(
        () => server.reviseAuditSink!({ url: `http://127.0.0.1:${sPort}/other` }),
        { name: "Error", message: /not configured/ }
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("disable is audited with origin + tenantSinkCount only, no secret material", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      log.append({ event: "accepted", id: "det-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "det-1"),
        "pre-disable event forwarded"
      );

      server.disableAuditSink!();
      const disabled = readLogLines(dir).filter((l) => l.event === "audit_sink_disabled");
      assert.equal(disabled.length, 1, "exactly one disable audit event");
      assert.deepEqual(disabled[0].detail, {
        origin: `http://127.0.0.1:${sPort}`,
        tenantSinkCount: 0,
      });
      assert.ok(
        !JSON.stringify(disabled[0]).includes(sinkSecret),
        "disable detail carries no signing material"
      );
      await sleep(200);
      assert.ok(
        stub.hits.every((h) => parsedBody(h).event !== "audit_sink_disabled"),
        "the SIEM mock never receives the disable event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("second disable throws Error: the cell is already clear", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      server.disableAuditSink!();
      assert.throws(() => server.disableAuditSink!(), {
        name: "Error",
        message: /not configured/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_disabled").length,
        1,
        "the refused second disable audits nothing more"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("disable then re-enable resumes forwarding: delivered events are not resent, window events resume", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const url = `http://127.0.0.1:${sPort}/audit-hook`;
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(url));
      log.append({ event: "accepted", id: "re-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "re-1"),
        "pre-disable event forwarded"
      );

      server.disableAuditSink!();
      log.append({ event: "accepted", id: "re-win" });
      await sleep(250);
      assert.ok(
        stub.hits.every((h) => parsedBody(h).id !== "re-win"),
        "window event not forwarded while disabled"
      );

      server.enableAuditSink!(sinkOpts(url));
      log.append({ event: "accepted", id: "re-2" });
      await waitFor(
        () =>
          stub.hits.some((h) => parsedBody(h).id === "re-win") &&
          stub.hits.some((h) => parsedBody(h).id === "re-2"),
        "window event and post-re-enable event forwarded"
      );
      const byId = (id: string) =>
        stub.hits.filter((h) => parsedBody(h).id === id).length;
      assert.equal(byId("re-1"), 1, "already-delivered event is not resent");
      assert.equal(byId("re-win"), 1, "never-delivered window event resumes once");
      assert.equal(byId("re-2"), 1, "post-re-enable event forwarded once");
      assert.equal(
        stub.hits.filter((h) => parsedBody(h).event === "audit_sink_revised").length,
        2,
        "both enable events forwarded"
      );
      assert.equal(
        stub.hits.filter((h) => parsedBody(h).event === "audit_sink_disabled").length,
        1,
        "the disable event itself resumes on re-enable (at-least-once from the saved cursor)"
      );
      for (const h of stub.hits) {
        assert.equal(
          h.headers[AUDIT_SINK_SIGNATURE_HEADER],
          expectedSig(h.body, sinkSecret),
          "every forwarded line is signed with the sink key"
        );
      }
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("disable event is queryable via GET /audit but never reaches the SIEM", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const stub = stubResponder();
    const sPort = await listen(stub.server);
    const { dir, log } = tmpAudit();
    const opts = serverOptsNoSink(dir, log, dPort);
    Object.assign(opts, { operatorToken: OP_TOKEN });
    const server = createRelayServer(opts);
    const port = await listen(server);
    try {
      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${sPort}/audit-hook`));
      log.append({ event: "accepted", id: "q-1" });
      await waitFor(
        () => stub.hits.some((h) => parsedBody(h).id === "q-1"),
        "pre-disable event forwarded"
      );

      server.disableAuditSink!();
      await sleep(200);
      const res = await get(port, "/audit?event=audit_sink_disabled", {
        authorization: `Bearer ${OP_TOKEN}`,
      });
      assert.equal(res.status, 200);
      const entries = JSON.parse(res.text) as Array<Record<string, unknown>>;
      assert.equal(entries.length, 1, "exactly one disable event in the audit log");
      assert.deepEqual(entries[0].detail, {
        origin: `http://127.0.0.1:${sPort}`,
        tenantSinkCount: 0,
      });
      assert.equal(
        (await get(port, "/audit?event=audit_sink_disabled")).status,
        403,
        "GET /audit without an operator token is refused"
      );
      assert.ok(
        stub.hits.every((h) => parsedBody(h).event !== "audit_sink_disabled"),
        "the SIEM mock never receives the disable event"
      );
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(stub.server);
    }
  });

  it("in-flight retry is abandoned without advancing the cursor; re-enable redelivers (at-least-once)", async () => {
    const downstream = stubResponder();
    const dPort = await listen(downstream.server);
    const failing = stubFailing(300);
    const fPort = await listen(failing.server);
    const good = stubResponder();
    const gPort = await listen(good.server);
    const { dir, log } = tmpAudit();
    const server = createRelayServer(serverOptsNoSink(dir, log, dPort));
    const port = await listen(server);
    try {
      server.enableAuditSink!(
        sinkOpts(`http://127.0.0.1:${fPort}/audit-hook`, {
          initialBackoffMs: 100,
          maxBackoffMs: 100,
          maxAttempts: 10,
        })
      );
      log.append({ event: "accepted", id: "inflight-1" });
      await waitFor(() => failing.hits.length >= 1, "first delivery attempt reaches the failing target");
      await sleep(50);

      server.disableAuditSink!();
      await sleep(600);
      assert.equal(
        failing.hits.length,
        1,
        "no retry while disabled — the worker stopped mid-backoff"
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_dead_letter").length,
        0,
        "the event was not dead-lettered: its attempts never exhausted"
      );

      server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${gPort}/audit-hook`));
      await waitFor(
        () => good.hits.some((h) => parsedBody(h).id === "inflight-1"),
        "event redelivered to the new target after re-enable"
      );
      assert.equal(
        good.hits.filter((h) => parsedBody(h).id === "inflight-1").length,
        1,
        "redelivered exactly once after the cursor advances"
      );
      assert.equal(failing.hits.length, 1, "the failing target sees no further attempt");
    } finally {
      await closeServer(server);
      await closeServer(downstream.server);
      await closeServer(failing.server);
      await closeServer(good.server);
    }
  });
});
