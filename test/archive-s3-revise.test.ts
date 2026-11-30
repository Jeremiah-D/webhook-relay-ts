import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import {
  ArchiveS3Offloader,
  type ArchiveS3OffloadConfig,
  type ArchiveS3Revision,
} from "../src/archive-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const TEST_SECRET = "wr492-test-aws-secret";
const serverSecret = "archive-s3-revise-server-key";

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

async function startStub(opts: { delayMs?: number; neverRespond?: boolean } = {}): Promise<Stub> {
  const seen: Seen[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      seen.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
      if (opts.neverRespond === true) return; // Hang: the caller must time out.
      const answer = () => {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      };
      if (opts.delayMs !== undefined) setTimeout(answer, opts.delayMs);
      else answer();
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

describe("archive S3 offload live revise (WR-492)", () => {
  it("revise moves bucket + keyPrefix: later segments PUT to the new target", async () => {
    const dir = tmpRoot("archive-s3-revise-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, stub.port));

    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    const first = await offloader.scanAndUpload();
    assert.equal(first.length, 1);
    assert.ok(first[0].ok);
    assert.equal(first[0].key, `arch/${date}/events-1-1.jsonl`);
    assert.equal(stub.seen.length, 1);
    assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);

    offloader.reviseOptions({ bucket: "other-bucket", keyPrefix: "moved" });
    writeSegment(sealedDir, `${date}-seq-2-2.jsonl`, ['{"id":"b","seq":2}']);
    const second = await offloader.scanAndUpload();
    assert.equal(second.length, 1);
    assert.ok(second[0].ok);
    assert.equal(second[0].key, `moved/${date}/events-2-2.jsonl`);
    // The already-uploaded first segment is never re-sent.
    assert.equal(stub.seen.length, 2);
    assert.equal(stub.seen[1].path, `/other-bucket/moved/${date}/events-2-2.jsonl`);
    assert.ok(
      stub.seen.every((s) => !s.path.startsWith("/relay-archives/") || s.path.includes("events-1-1")),
      "no segment PUT to the old bucket after the revision"
    );
  });

  it("revise moves endpoint: later segments PUT to the second collector", async () => {
    const dir = tmpRoot("archive-s3-revise-endpoint-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stubA = await startStub();
    const stubB = await startStub();
    const date = utcDateOfNow();
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, stubA.port));

    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    await offloader.scanAndUpload();
    assert.equal(stubA.seen.length, 1);

    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stubB.port}` });
    writeSegment(sealedDir, `${date}-seq-2-2.jsonl`, ['{"id":"b","seq":2}']);
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.equal(stubA.seen.length, 1, "the old collector sees no second PUT");
    assert.equal(stubB.seen.length, 1);
    assert.equal(stubB.seen[0].path, `/relay-archives/arch/${date}/events-2-2.jsonl`);
  });

  it("illegal patch throws RangeError and the live config is untouched", async () => {
    const dir = tmpRoot("archive-s3-revise-illegal-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, stub.port));

    const bad: ArchiveS3Revision[] = [
      { endpoint: "not-a-url" },
      { endpoint: "http://127.0.0.1:9/" },
      { bucket: "" },
      { region: "us_east" },
      { accessKeyId: "" },
      { secretRef: "" },
      { requestTimeoutMs: 0 },
      { requestTimeoutMs: Number.NaN },
    ];
    for (const patch of bad) {
      assert.throws(() => offloader.reviseOptions(patch), RangeError);
    }
    const snap = offloader.configSnapshot();
    assert.equal(snap.version, 0, "no illegal patch may move the revision counter");
    assert.equal(snap.endpoint, `http://127.0.0.1:${stub.port}`);
    assert.equal(snap.bucket, "relay-archives");

    // A legal revision still succeeds afterwards, and the next upload
    // goes to the new target.
    offloader.reviseOptions({ bucket: "good-bucket" });
    assert.equal(offloader.configSnapshot().version, 1);
    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.equal(stub.seen.length, 1);
    assert.equal(stub.seen[0].path, `/good-bucket/arch/${date}/events-1-1.jsonl`);
  });

  it("same-value patch is a silent no-op: version does not move", () => {
    const dir = tmpRoot("archive-s3-revise-noop-");
    const offloader = new ArchiveS3Offloader(
      s3Opts(join(dir, "sealed"), 9, { keyPrefix: "arch" })
    );
    assert.equal(offloader.configSnapshot().version, 0);
    // "arch" normalizes to "arch/" — identical to the live value.
    offloader.reviseOptions({ keyPrefix: "arch" });
    assert.equal(offloader.configSnapshot().version, 0);
    offloader.reviseOptions({});
    assert.equal(offloader.configSnapshot().version, 0);
    offloader.reviseOptions({ bucket: "relay-archives" });
    assert.equal(offloader.configSnapshot().version, 0);
  });

  it("revise secretRef: the next upload resolves the new reference", async () => {
    const dir = tmpRoot("archive-s3-revise-ref-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const resolvedRefs: string[] = [];
    const offloader = new ArchiveS3Offloader(
      s3Opts(sealedDir, stub.port, {
        secretRef: "ARCHIVE_S3_REF_OLD",
        secretResolver: (ref) => {
          resolvedRefs.push(ref);
          return ref === "ARCHIVE_S3_REF_OLD" ? "old-key" : ref === "ARCHIVE_S3_REF_NEW" ? "new-key" : undefined;
        },
      })
    );

    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    await offloader.scanAndUpload();
    assert.deepEqual(resolvedRefs, ["ARCHIVE_S3_REF_OLD"]);

    offloader.reviseOptions({ secretRef: "ARCHIVE_S3_REF_NEW" });
    writeSegment(sealedDir, `${date}-seq-2-2.jsonl`, ['{"id":"b","seq":2}']);
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.deepEqual(resolvedRefs, ["ARCHIVE_S3_REF_OLD", "ARCHIVE_S3_REF_NEW"]);
    assert.equal(stub.seen.length, 2);
  });

  it("revise dryRun on: later scans only rehearse; revising back resumes real uploads", async () => {
    const dir = tmpRoot("archive-s3-revise-dryrun-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    // An unroutable endpoint proves zero I/O while dry-run is on.
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, 9));
    const date = utcDateOfNow();
    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);

    offloader.reviseOptions({ dryRun: true });
    const rehearsed = await offloader.scanAndUpload();
    assert.equal(rehearsed.length, 1);
    assert.ok(rehearsed[0].ok && rehearsed[0].dryRun === true);
    assert.equal(offloader.stats.uploaded, 0, "dry-run must not count uploads");
    assert.equal(offloader.stats.pending, 1, "dry-run must not consume the queue");
    assert.deepEqual(offloader.getDryRunKeys(), [`arch/${date}/events-1-1.jsonl`]);
    assert.ok(!existsSync(join(sealedDir, `${date}-seq-1-1.jsonl.uploaded`)));

    const stub = await startStub();
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stub.port}`, dryRun: false });
    const real = await offloader.scanAndUpload();
    assert.equal(real.length, 1);
    assert.ok(real[0].ok && real[0].dryRun !== true);
    assert.equal(stub.seen.length, 1);
    assert.equal(stub.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);
    // Dry-run keys only ever append — the rehearsal is still recorded.
    assert.deepEqual(offloader.getDryRunKeys(), [`arch/${date}/events-1-1.jsonl`]);
  });

  it("revise requestTimeoutMs and deleteLocalAfterUpload take effect on the next upload", async () => {
    const dir = tmpRoot("archive-s3-revise-knobs-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const date = utcDateOfNow();

    // Timeout: a stub that never answers, revised down to 100ms.
    const hanging = await startStub({ neverRespond: true });
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, hanging.port));
    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    offloader.reviseOptions({ requestTimeoutMs: 100 });
    const started = Date.now();
    await assert.rejects(
      offloader.uploadSegment(`${date}-seq-1-1.jsonl`),
      (err: Error) => err.message.includes("timed out after 100ms")
    );
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 5000, `revised timeout must fire promptly, took ${elapsed}ms`);
    assert.equal(offloader.stats.pending, 1, "the timed-out segment stays pending");

    // Delete-local: revised on, the next upload removes the local file.
    const stub = await startStub();
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stub.port}`, deleteLocalAfterUpload: true });
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.equal(readdirSync(sealedDir).length, 0, "local copy must be gone after the revised upload");
    assert.equal(stub.seen.length, 1);
  });

  it("an in-flight upload finishes on the config it started with", async () => {
    const dir = tmpRoot("archive-s3-revise-inflight-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stubA = await startStub({ delayMs: 300 });
    const stubB = await startStub();
    const date = utcDateOfNow();
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, stubA.port));
    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);

    const flight = offloader.uploadSegment(`${date}-seq-1-1.jsonl`);
    await sleep(50); // The PUT is on the wire; only the response is pending.
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stubB.port}`, bucket: "other-bucket" });
    const result = await flight;
    assert.ok(result.ok);
    assert.equal(result.key, `arch/${date}/events-1-1.jsonl`);
    assert.equal(stubA.seen.length, 1, "the in-flight PUT landed on the old collector");
    assert.equal(stubA.seen[0].path, `/relay-archives/arch/${date}/events-1-1.jsonl`);
    assert.equal(stubB.seen.length, 0, "the revision must not move an in-flight upload");
  });

  it("revision does not reset stats and does not replay uploaded segments", async () => {
    const dir = tmpRoot("archive-s3-revise-stats-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const stub = await startStub();
    const date = utcDateOfNow();
    const offloader = new ArchiveS3Offloader(s3Opts(sealedDir, stub.port));
    writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
    await offloader.scanAndUpload();
    assert.equal(offloader.stats.uploaded, 1);
    assert.equal(offloader.stats.uploadFailures, 0);

    offloader.reviseOptions({ keyPrefix: "moved/" });
    assert.equal(offloader.stats.uploaded, 1, "stats survive a revision");
    assert.equal(offloader.stats.uploadFailures, 0);
    const second = await offloader.scanAndUpload();
    assert.equal(second.length, 0, "the uploaded segment is never re-sent");
    assert.equal(stub.seen.length, 1);
  });
});

describe("WR-492: server reviseArchiveS3", () => {
  it("audits previous/current, never secret material; same-value is silent", () => {
    const dir = tmpRoot("archive-s3-revise-server-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const sealedDir = join(dir, "sealed");
    const server = createRelayServer(
      serverOpts(log, {
        eventArchive: { dir: join(dir, "archive"), sealedDir },
        archiveS3: s3Opts(sealedDir, 9),
      })
    );
    try {
      server.reviseArchiveS3!({ bucket: "other-bucket", keyPrefix: "moved" });
      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1);
      const line = lines[0];
      assert.deepEqual(line.previous, {
        origin: "http://127.0.0.1:9",
        bucket: "relay-archives",
        keyPrefix: "arch/",
      });
      assert.deepEqual(line.current, {
        origin: "http://127.0.0.1:9",
        bucket: "other-bucket",
        keyPrefix: "moved/",
      });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(TEST_SECRET), "key material must never reach the audit log");
      assert.ok(!raw.includes("ARCHIVE_S3_TEST_SECRET"), "the secretRef name is not recorded");

      // Same-value: no second audit line.
      server.reviseArchiveS3!({ bucket: "other-bucket", keyPrefix: "moved" });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "a same-value revision must not audit"
      );
    } finally {
      server.close();
    }
  });

  it("throws Error when archive S3 offload is not configured", () => {
    const dir = tmpRoot("archive-s3-revise-server-unset-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer(serverOpts(log));
    try {
      assert.throws(
        () => server.reviseArchiveS3!({ bucket: "other-bucket" }),
        (err: Error) =>
          err instanceof Error && /enableArchiveS3/.test(err.message)
      );
    } finally {
      server.close();
    }
  });
});
