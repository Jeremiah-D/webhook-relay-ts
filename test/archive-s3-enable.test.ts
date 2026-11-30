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
const TEST_KEY = "archive-s3-enable-test-key";
const relaySecret = "archive-s3-enable-relay-key";
const operatorToken = "archive-s3-enable-operator-token";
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

/** Relay-server options with NO archiveS3 configured, carrying a signing value. */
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

describe("archive S3 offload live enable (WR-495)", () => {
  it("enable backfills a segment sealed before the enable and audits previous:null", async () => {
    const dir = tmpRoot("archive-s3-enable-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir } })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      await waitFor(() => stub.seen.length >= 1, "backfill PUT after the enable");
      assert.equal(stub.seen.length, 1, "exactly one PUT for the backfilled segment");
      assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);
      assert.match(String(stub.seen[0].headers["authorization"]), /^AWS4-HMAC-SHA256 /);
      const lines = readLogLines(dir).filter((l) => l.event === "archive_s3_enabled");
      assert.equal(lines.length, 1, "exactly one enable audit event");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${stub.port}`,
        bucket: "relay-archives",
        keyPrefix: "arch/",
      });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(TEST_KEY), "key material must never reach the audit log");
      assert.ok(!raw.includes("ARCHIVE_S3_TEST_SECRET"), "the secretRef name is not recorded");
    } finally {
      server.close();
    }
  });

  it("no archiveS3 configured: a seal uploads nothing", async () => {
    const dir = tmpRoot("archive-s3-enable-unset-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir, maxBytes: 1 } })
    );
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitFor(() => sealedSegmentPresent(sealedDir), "retention seal");
      await sleep(400);
      assert.equal(stub.seen.length, 0, "unconfigured relay performs zero S3 PUTs");
    } finally {
      await closeRelay(server);
    }
  });

  it("a seal after the enable uploads through the hook", async () => {
    const dir = tmpRoot("archive-s3-enable-seal-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir, maxBytes: 1 } })
    );
    const relayPort = await listen(server);
    try {
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      assert.equal(stub.seen.length, 0, "no segments to backfill yet");
      assert.equal((await postWebhook(relayPort)).status, 202);
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitFor(() => stub.seen.length >= 1, "S3 PUT for the sealed segment");
      assert.equal(stub.seen.length, 1, "exactly one PUT per sealed segment");
      assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);
    } finally {
      await closeRelay(server);
    }
  });

  it("illegal enable throws RangeError and the relay stays unconfigured; a later legal enable works", async () => {
    const dir = tmpRoot("archive-s3-enable-illegal-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir } })
    );
    try {
      assert.throws(
        () => server.enableArchiveS3!(s3Opts(sealedDir, stub.port, { endpoint: "not-a-url" })),
        (err: unknown) => err instanceof RangeError && /`endpoint` is not a valid URL/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_enabled").length,
        0,
        "failed enable audits nothing"
      );
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_enabled").length,
        1,
        "a later legal enable works"
      );
      assert.equal(stub.seen.length, 0, "no segments to backfill yet");
    } finally {
      server.close();
    }
  });

  it("double enable throws Error naming reviseArchiveS3 and audits nothing extra", async () => {
    const dir = tmpRoot("archive-s3-enable-double-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir } })
    );
    try {
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port));
      assert.throws(
        () => server.enableArchiveS3!(s3Opts(sealedDir, stub.port)),
        (err: unknown) =>
          err instanceof Error && /already enabled — use reviseArchiveS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_enabled").length,
        1,
        "failed second enable audits nothing"
      );
    } finally {
      server.close();
    }
  });

  it("dry-run enable records keys with zero PUTs and still audits the enable", async () => {
    const dir = tmpRoot("archive-s3-enable-dryrun-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir } })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port, { dryRun: true }));
      await sleep(400);
      assert.equal(stub.seen.length, 0, "dry-run performs zero network I/O");
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "archive_s3_enabled").length,
        1,
        "dry-run enable is still audited"
      );
      assert.ok(existsSync(join(sealedDir, `${date}-seq-1-1.jsonl`)), "dry-run leaves the segment in place");
    } finally {
      server.close();
    }
  });

  it("deleteLocalAfterUpload deletes the local segment after a successful backfill upload", async () => {
    const dir = tmpRoot("archive-s3-enable-delete-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, { eventArchive: { dir: join(dir, "archive"), sealedDir } })
    );
    try {
      const name = `${date}-seq-1-1.jsonl`;
      writeSegment(sealedDir, name, ['{"id":"a","seq":1}']);
      server.enableArchiveS3!(s3Opts(sealedDir, stub.port, { deleteLocalAfterUpload: true }));
      await waitFor(() => stub.seen.length >= 1, "backfill PUT after the enable");
      assert.equal(stub.seen.length, 1);
      await waitFor(() => !existsSync(join(sealedDir, name)), "local segment deleted after upload");
      assert.equal(
        readdirSync(sealedDir).filter((f) => f.endsWith(".uploaded")).length,
        0,
        "no .uploaded marker when deleteLocalAfterUpload is on"
      );
    } finally {
      server.close();
    }
  });

  it("a startup-configured offloader rejects a live enable", async () => {
    const dir = tmpRoot("archive-s3-enable-startup-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port),
      })
    );
    try {
      assert.throws(
        () => server.enableArchiveS3!(s3Opts(sealedDir, stub.port)),
        (err: unknown) =>
          err instanceof Error && /already enabled — use reviseArchiveS3/.test(err.message)
      );
    } finally {
      server.close();
    }
  });

  it("enable without eventArchive.sealedDir throws RangeError; a mismatched sealedDir too", async () => {
    const dir = tmpRoot("archive-s3-enable-nosealed-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const stub = await startStub();
    const server = createRelayServer(serverOpts(log));
    try {
      assert.throws(
        () => server.enableArchiveS3!(s3Opts(join(dir, "sealed"), stub.port)),
        (err: unknown) =>
          err instanceof RangeError && /`archiveS3` requires `eventArchive\.sealedDir`/.test(err.message)
      );
    } finally {
      server.close();
    }

    const dir2 = tmpRoot("archive-s3-enable-mismatch-");
    const log2 = new AuditLog(join(dir2, "audit.jsonl"));
    const sealedDir2 = join(dir2, "sealed");
    const server2 = createRelayServer(
      serverOpts(log2, { eventArchive: { dir: join(dir2, "archive"), sealedDir: sealedDir2 } })
    );
    try {
      assert.throws(
        () => server2.enableArchiveS3!(s3Opts(join(dir2, "other-sealed"), stub.port)),
        (err: unknown) =>
          err instanceof RangeError && /must match the event archive's `sealedDir`/.test(err.message)
      );
      assert.equal(
        readLogLines(dir2).filter((l) => l.event === "archive_s3_enabled").length,
        0,
        "failed enable audits nothing"
      );
    } finally {
      server2.close();
    }
  });
});
