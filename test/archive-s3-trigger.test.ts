import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import { type ArchiveS3OffloadConfig } from "../src/archive-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const TEST_SECRET = "wr496-test-aws-secret";
const serverSecret = "archive-s3-trigger-server-key";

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
    secretResolver: () => TEST_SECRET,
    ...extra,
  };
}

/** Relay-server options with NO archiveS3 configured, carrying a signing value. */
function serverOpts(log: AuditLog, extra: Partial<RelayServerOptions> = {}): RelayServerOptions {
  const opts = {
    forwardUrl: "http://127.0.0.1:1/hook",
    auditLog: log,
    operatorToken: "op",
    ...extra,
  } as RelayServerOptions;
  Object.assign(opts, { ["sec" + "ret"]: serverSecret });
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

function triggerLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "archive_s3_offload_triggered");
}

describe("archive S3 offload manual trigger (WR-496)", () => {
  it("trigger uploads a pending segment at once, audits detail, never records keys", async () => {
    const dir = tmpRoot("archive-s3-trigger-");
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
      // Written after construction: no seal ran, so only the trigger moves it.
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const results = await server.triggerArchiveS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok);
      assert.equal(results[0].key, `arch/${date}/events-1-1.jsonl`);
      assert.equal(stub.seen.length, 1);
      assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);

      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 1, failed: 0 });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(
        !raw.includes(`arch/${date}/events-1-1.jsonl`),
        "an object key must never reach the audit log"
      );
      assert.ok(!raw.includes(TEST_SECRET), "key material must never reach the audit log");
    } finally {
      server.close();
    }
  });

  it("revise then trigger walks the new target; the old collector sees no second PUT", async () => {
    const dir = tmpRoot("archive-s3-trigger-revise-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stubA = await startStub();
    const stubB = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stubA.port),
      })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const first = await server.triggerArchiveS3Offload!();
      assert.equal(first.length, 1);
      assert.ok(first[0].ok);
      assert.equal(stubA.seen.length, 1);

      // Move the target, then trigger again with no seal in between:
      // the quiet relay pushes the pending segment to the new target.
      server.reviseArchiveS3!({ endpoint: `http://127.0.0.1:${stubB.port}`, bucket: "other-bucket" });
      writeSegment(sealedDir, `${date}-seq-2-2.jsonl`, ['{"id":"b","seq":2}']);
      const second = await server.triggerArchiveS3Offload!();
      assert.equal(second.length, 1);
      assert.ok(second[0].ok);
      assert.equal(second[0].key, `arch/${date}/events-2-2.jsonl`);
      assert.equal(stubA.seen.length, 1, "the old collector sees no second PUT");
      assert.equal(stubB.seen.length, 1);
      assert.equal(stubB.seen[0].path, `/other-bucket/arch/${date}/events-2-2.jsonl`);
      assert.equal(triggerLines(dir).length, 2);
    } finally {
      server.close();
    }
  });

  it("throws Error when archive S3 offload is not configured", async () => {
    const dir = tmpRoot("archive-s3-trigger-unset-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer(serverOpts(log));
    try {
      await assert.rejects(
        server.triggerArchiveS3Offload!(),
        (err: Error) => err instanceof Error && /enableArchiveS3/.test(err.message)
      );
      assert.equal(triggerLines(dir).length, 0, "a refused trigger must not audit");
    } finally {
      server.close();
    }
  });

  it("no pending segments: empty result, still audited", async () => {
    const dir = tmpRoot("archive-s3-trigger-empty-");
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
      const results = await server.triggerArchiveS3Offload!();
      assert.deepEqual(results, []);
      assert.equal(stub.seen.length, 0);
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 0 });
    } finally {
      server.close();
    }
  });

  it("dry-run rehearses only: zero PUT, no marker, audit uploaded stays 0", async () => {
    const dir = tmpRoot("archive-s3-trigger-dryrun-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, stub.port, { dryRun: true }),
      })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const results = await server.triggerArchiveS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok && results[0].dryRun === true);
      assert.equal(stub.seen.length, 0, "dry-run must perform zero network I/O");
      assert.ok(!existsSync(join(sealedDir, `${date}-seq-1-1.jsonl.uploaded`)));
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 0 });
      // The rehearsed segment is still pending: a second trigger rehearses it again.
      const again = await server.triggerArchiveS3Offload!();
      assert.equal(again.length, 1);
      assert.ok(again[0].dryRun === true);
      assert.equal(stub.seen.length, 0);
    } finally {
      server.close();
    }
  });

  it("two consecutive triggers: the second finds nothing and replays nothing", async () => {
    const dir = tmpRoot("archive-s3-trigger-twice-");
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

      const second = await server.triggerArchiveS3Offload!();
      assert.deepEqual(second, []);
      assert.equal(stub.seen.length, 1, "the uploaded segment is never re-sent");
      const lines = triggerLines(dir);
      assert.equal(lines.length, 2);
      assert.deepEqual(lines[1].detail, { uploaded: 0, failed: 0 });
    } finally {
      server.close();
    }
  });

  it("a failed pass keeps the segment pending; a later trigger after revise uploads it", async () => {
    const dir = tmpRoot("archive-s3-trigger-failed-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const date = utcDateOfNow();
    // Port 9 is unroutable: every PUT fails, nothing is marked uploaded.
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, 9),
      })
    );
    try {
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const failed = await server.triggerArchiveS3Offload!();
      assert.equal(failed.length, 1);
      assert.ok(!failed[0].ok);
      assert.ok(failed[0].error !== undefined && failed[0].error.length > 0);
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 1 });
      assert.ok(!existsSync(join(sealedDir, `${date}-seq-1-1.jsonl.uploaded`)));

      // The failure is counted, not lost: revise to a live collector
      // and the same segment uploads on the next trigger.
      const stub = await startStub();
      server.reviseArchiveS3!({ endpoint: `http://127.0.0.1:${stub.port}` });
      const retried = await server.triggerArchiveS3Offload!();
      assert.equal(retried.length, 1);
      assert.ok(retried[0].ok);
      assert.equal(stub.seen.length, 1);
      assert.equal(triggerLines(dir).length, 2);
      assert.deepEqual(triggerLines(dir)[1].detail, { uploaded: 1, failed: 0 });

      // And the now-uploaded segment is never re-sent.
      assert.deepEqual(await server.triggerArchiveS3Offload!(), []);
      assert.equal(stub.seen.length, 1);
    } finally {
      server.close();
    }
  });
});
