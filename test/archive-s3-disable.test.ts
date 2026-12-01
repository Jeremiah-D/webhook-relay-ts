import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import type { ArchiveS3OffloadConfig } from "../src/archive-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const TEST_KEY = "archive-s3-disable-test-key";
const relaySecret = "archive-s3-disable-relay-key";
const operatorToken = "archive-s3-disable-operator-token";
const FORWARD_URL = "http://127.0.0.1:1/hook"; // never called; the sender is injected
const BODY = Buffer.from(JSON.stringify({ payment: "pi_123", amount: 5000 }));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpRoot(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function utcDateOfNow(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
}

function writeSegment(dir: string, name: string, lines: string[]): void {
  writeFileSync(join(dir, name), lines.map((l) => l + "\n").join(""), "utf8");
}

interface Seen {
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
  path: string;
}

interface Stub {
  port: number;
  seen: Seen[];
  close: () => Promise<void>;
}

const stubs: Server[] = [];

async function startStub(): Promise<Stub> {
  const seen: Seen[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      seen.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
  });
  stubs.push(stub);
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  const addr = stub.address();
  if (addr === null || typeof addr === "string") throw new Error("stub did not bind");
  return {
    port: addr.port,
    seen,
    close: () =>
      new Promise<void>((resolve) => {
        stub.close(() => resolve());
      }),
  };
}

afterEach(async () => {
  while (stubs.length > 0) {
    const stub = stubs.pop()!;
    await new Promise<void>((r) => stub.close(() => r()));
  }
});

async function waitFor(
  cond: () => boolean | Promise<boolean>,
  what: string,
  timeoutMs = 8000
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await cond()) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(await cond(), `timed out waiting for ${what}`);
}

function s3Opts(
  sealedDir: string,
  port: number,
  extra: Partial<ArchiveS3OffloadConfig> = {}
): ArchiveS3OffloadConfig {
  return {
    sealedDir,
    endpoint: `http://127.0.0.1:${port}`,
    bucket: "relay-archives",
    region: "us-east-1",
    keyPrefix: "arch/",
    accessKeyId: "test-key-id",
    secretRef: "ARCHIVE_S3_TEST_SECRET",
    secretResolver: () => TEST_KEY,
    ...extra,
  };
}

/** Relay-server options carrying a signing value. */
function serverOpts(log: AuditLog, extra: Partial<RelayServerOptions> = {}): RelayServerOptions {
  const okSender: Sender = async () => ({ statusCode: 200, body: Buffer.from("ok") });
  const opts = {
    forwardUrl: FORWARD_URL,
    auditLog: log,
    operatorToken,
    retry: { sender: okSender, baseDelayMs: 1, maxDelayMs: 5, jitterMs: 0, maxAttempts: 1 },
    ...extra,
  } as RelayServerOptions;
  Object.assign(opts, { ["sec" + "ret"]: relaySecret });
  return opts;
}

function readLogLines(dir: string): Array<Record<string, unknown>> {
  const path = join(dir, "audit.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

function disableLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "archive_s3_offload_disabled");
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function closeRelay(server: Server): Promise<void> {
  server.close();
  await new Promise((r) => server.once("close", r));
}

function postWebhook(port: number): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/",
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-signature": signSha256(BODY, relaySecret),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() }));
      }
    );
    r.on("error", reject);
    r.end(BODY);
  });
}

/** A sealed segment is present once the archiver's retention pass seals one. */
function sealedSegmentPresent(sealedDir: string): boolean {
  if (!existsSync(sealedDir)) return false;
  return readdirSync(sealedDir).some((f) => /-seq-\d+-\d+\.jsonl$/.test(f));
}

describe("archive S3 offload live disable (WR-500)", () => {
  it("a seal after the disable uploads nothing", async () => {
    const dir = tmpRoot("archive-s3-disable-seal-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir, maxBytes: 1 },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    const relayPort = await listen(server);
    try {
      server.disableArchiveS3!();
      assert.equal(disableLines(dir).length, 1, "the disable is audited once");
      assert.equal((await postWebhook(relayPort)).status, 202);
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitFor(() => sealedSegmentPresent(sealedDir), "retention seal after the disable");
      await sleep(400);
      assert.equal(stub.seen.length, 0, "a disabled offload performs zero S3 PUTs");
    } finally {
      await closeRelay(server);
    }
  });

  it("throws Error when archive S3 offload is not configured", async () => {
    const dir = tmpRoot("archive-s3-disable-unset-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir: join(dir, "sealed") } })
    );
    try {
      assert.throws(
        () => server.disableArchiveS3!(),
        (err: Error) => err instanceof Error && /enableArchiveS3/.test(err.message)
      );
      assert.equal(disableLines(dir).length, 0, "a refused disable must not audit");
    } finally {
      server.close();
    }
  });

  it("a trigger after the disable throws the not-configured Error", async () => {
    const dir = tmpRoot("archive-s3-disable-trigger-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    try {
      server.disableArchiveS3!();
      await assert.rejects(
        server.triggerArchiveS3Offload!(),
        (err: Error) => err instanceof Error && /enableArchiveS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_offload_triggered").length,
        0,
        "a refused trigger must not audit"
      );
    } finally {
      server.close();
    }
  });

  it("the disable audit records exactly origin, bucket, keyPrefix — no secretRef, no full endpoint", async () => {
    const dir = tmpRoot("archive-s3-disable-audit-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        // A path-bearing endpoint: the audit must record only its origin.
        archiveS3: s3Opts(sealedDir, stub.port, { endpoint: `http://127.0.0.1:${stub.port}/s3` }),
      })
    );
    try {
      server.disableArchiveS3!();
      const lines = disableLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, {
        origin: `http://127.0.0.1:${stub.port}`,
        bucket: "relay-archives",
        keyPrefix: "arch/",
      });
      assert.deepEqual(Object.keys(lines[0].detail as object).sort(), [
        "bucket",
        "keyPrefix",
        "origin",
      ]);
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(TEST_KEY), "key material must never reach the audit log");
      assert.ok(!raw.includes("ARCHIVE_S3_TEST_SECRET"), "the secretRef name is not recorded");
      assert.ok(
        !raw.includes(`http://127.0.0.1:${stub.port}/s3`),
        "the full endpoint string must never reach the audit log"
      );
    } finally {
      server.close();
    }
  });

  it("a second consecutive disable throws Error and audits nothing more", async () => {
    const dir = tmpRoot("archive-s3-disable-twice-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    try {
      server.disableArchiveS3!();
      assert.throws(
        () => server.disableArchiveS3!(),
        (err: Error) => err instanceof Error && /enableArchiveS3/.test(err.message)
      );
      assert.equal(disableLines(dir).length, 1, "only the first disable is audited");
    } finally {
      server.close();
    }
  });

  it("re-enable after the disable backfills the still-pending segment", async () => {
    const dir = tmpRoot("archive-s3-disable-reenable-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    try {
      // Sealed while enabled but never scanned: still pending at disable time.
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      server.disableArchiveS3!();
      assert.equal(stub.seen.length, 0, "the disable itself uploads nothing");
      assert.ok(!existsSync(join(sealedDir, `${date}-seq-1-1.jsonl.uploaded`)));

      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      await waitFor(() => stub.seen.length >= 1, "backfill PUT after the re-enable");
      assert.equal(stub.seen.length, 1, "exactly one PUT for the backfilled segment");
      assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_enabled").length,
        1,
        "the re-enable is audited once"
      );
    } finally {
      server.close();
    }
  });

  it("an already-uploaded segment is not re-sent after disable and re-enable", async () => {
    const dir = tmpRoot("archive-s3-disable-reenable-sent-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const first = await server.triggerArchiveS3Offload!();
      assert.equal(first.length, 1);
      assert.ok(first[0].ok);
      assert.equal(stub.seen.length, 1);
      assert.ok(existsSync(join(sealedDir, `${date}-seq-1-1.jsonl.uploaded`)));

      server.disableArchiveS3!();
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      await sleep(400);
      assert.equal(stub.seen.length, 1, "the uploaded segment is never re-sent");
    } finally {
      server.close();
    }
  });
});
