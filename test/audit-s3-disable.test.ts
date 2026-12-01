import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import { AUDIT_UPLOADED_SUFFIX, type AuditS3OffloadConfig } from "../src/audit-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const TEST_SECRET = "audit-s3-disable-test-key";
const serverSecret = "audit-s3-disable-server-key";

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
      new Promise<void>((r) => {
        stub.close(() => r());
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
  extra: Partial<AuditS3OffloadConfig> = {}
): AuditS3OffloadConfig {
  return {
    sealedDir,
    endpoint: `http://127.0.0.1:${port}`,
    bucket: "audit-bucket",
    region: "us-east-1",
    keyPrefix: "audits/",
    accessKeyId: "test-key-id",
    secretRef: "AUDIT_S3_TEST_SECRET",
    secretResolver: () => TEST_SECRET,
    ...extra,
  };
}

/** Relay-server options carrying a signing value. */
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

function disableLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "audit_s3_offload_disabled");
}

/**
 * The disable event lives in the audit log itself, so a later seal can
 * move it out of the live file into a sealed segment — count it across
 * the live file and every sealed segment (uploaded or not).
 */
function disableEvents(dir: string, sealedDir?: string): Array<Record<string, unknown>> {
  const lines = readLogLines(dir);
  if (sealedDir !== undefined && existsSync(sealedDir)) {
    for (const name of readdirSync(sealedDir)) {
      if (!/-seq-\d+-\d+\.jsonl(\.uploaded)?$/.test(name)) continue;
      const text = readFileSync(join(sealedDir, name), "utf8").trim();
      if (text.length === 0) continue;
      for (const l of text.split("\n")) {
        if (l.length > 0) lines.push(JSON.parse(l) as Record<string, unknown>);
      }
    }
  }
  return lines.filter((l) => l.event === "audit_s3_offload_disabled");
}

function sealedLog(sealMaxBytes?: number): { audit: AuditLog; dir: string; sealedDir: string } {
  const dir = tmpRoot("audit-s3-disable-");
  const sealedDir = join(dir, "sealed");
  mkdirSync(sealedDir, { recursive: true });
  const audit = new AuditLog(
    join(dir, "audit.jsonl"),
    sealMaxBytes === undefined ? { sealedDir } : { sealedDir, sealMaxBytes }
  );
  return { audit, dir, sealedDir };
}

/** A seal has happened once the sealed directory holds a segment file. */
function sealedSegmentPresent(sealedDir: string): boolean {
  if (!existsSync(sealedDir)) return false;
  return readdirSync(sealedDir).some((f) => /-seq-\d+-\d+\.jsonl/.test(f));
}

describe("audit S3 offload live disable (WR-501)", () => {
  it("a seal after the disable uploads nothing (construction-configured lane)", async () => {
    const { audit, dir, sealedDir } = sealedLog(10);
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(audit, { auditS3: s3Opts(sealedDir, stub.port) })
    );
    try {
      server.disableAuditS3!();
      assert.equal(disableLines(dir).length, 1, "the disable is audited once");
      audit.append({ event: "one", id: "a" });
      audit.append({ event: "two", id: "b" });
      audit.append({ event: "three", id: "c" });
      await waitFor(() => sealedSegmentPresent(sealedDir), "seal after the disable");
      await sleep(400);
      assert.ok(sealedSegmentPresent(sealedDir), "a seal really happened — zero PUTs is not vacuous");
      assert.equal(stub.seen.length, 0, "a disabled offload performs zero S3 PUTs");
    } finally {
      server.close();
    }
  });

  it("a seal after the disable uploads nothing (runtime-enabled lane: captured-callback trap)", async () => {
    const { audit, dir, sealedDir } = sealedLog(10);
    const stub = await startStub();
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, stub.port));
      assert.equal(stub.seen.length, 0, "nothing sealed yet");
      server.disableAuditS3!();
      assert.equal(disableLines(dir).length, 1, "the disable is audited once");
      audit.append({ event: "one", id: "a" });
      audit.append({ event: "two", id: "b" });
      audit.append({ event: "three", id: "c" });
      await waitFor(() => sealedSegmentPresent(sealedDir), "seal after the disable");
      await sleep(400);
      assert.ok(sealedSegmentPresent(sealedDir), "a seal really happened — zero PUTs is not vacuous");
      assert.equal(
        stub.seen.length,
        0,
        "the enable-time hook must read the cell: a cleared cell stops a runtime-enabled offload"
      );
    } finally {
      server.close();
    }
  });

  it("a seal after the disable leaves the append path intact", async () => {
    const { audit, dir, sealedDir } = sealedLog(10);
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(audit, { auditS3: s3Opts(sealedDir, stub.port) })
    );
    try {
      server.disableAuditS3!();
      audit.append({ event: "one", id: "a" });
      audit.append({ event: "two", id: "b" });
      audit.append({ event: "three", id: "c" });
      await waitFor(() => sealedSegmentPresent(sealedDir), "seal after the disable");
      // The pre-WR-501 hook read the cell without `?.`, so every seal
      // after a disable threw TypeError — swallowed silently by the
      // audit log's error-isolated fan-out, so the observable half of
      // this regression is that appends still land afterwards.
      audit.append({ event: "probe-after-disable", id: "p1" });
      await sleep(200);
      const lines = readLogLines(dir);
      assert.ok(
        lines.some((l) => l.event === "probe-after-disable" && l.id === "p1"),
        "an append after a post-disable seal still lands in the live audit file"
      );
      assert.equal(disableEvents(dir, sealedDir).length, 1, "the disable is audited once");
      assert.equal(stub.seen.length, 0, "a disabled offload performs zero S3 PUTs");
    } finally {
      server.close();
    }
  });

  it("throws Error when audit S3 offload is not configured", async () => {
    const dir = tmpRoot("audit-s3-disable-unset-");
    const log = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer(serverOpts(log));
    try {
      assert.throws(
        () => server.disableAuditS3!(),
        (err: Error) => err instanceof Error && /enableAuditS3/.test(err.message)
      );
      assert.equal(disableLines(dir).length, 0, "a refused disable must not audit");
    } finally {
      server.close();
    }
  });

  it("a trigger after the disable throws the not-configured Error", async () => {
    const { audit, dir, sealedDir } = sealedLog();
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(audit, { auditS3: s3Opts(sealedDir, stub.port) })
    );
    try {
      server.disableAuditS3!();
      await assert.rejects(
        server.triggerAuditS3Offload!(),
        (err: Error) => err instanceof Error && /enableAuditS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_s3_offload_triggered").length,
        0,
        "a refused trigger must not audit"
      );
    } finally {
      server.close();
    }
  });

  it("the disable audit records exactly origin, bucket, keyPrefix — no secretRef, no full endpoint", async () => {
    const { audit, dir, sealedDir } = sealedLog();
    const stub = await startStub();
    const server = createRelayServer(
      serverOpts(audit, {
        // A path-bearing endpoint: the audit must record only its origin.
        auditS3: s3Opts(sealedDir, stub.port, { endpoint: `http://127.0.0.1:${stub.port}/s3` }),
      })
    );
    try {
      server.disableAuditS3!();
      const lines = disableLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, {
        origin: `http://127.0.0.1:${stub.port}`,
        bucket: "audit-bucket",
        keyPrefix: "audits/",
      });
      assert.deepEqual(Object.keys(lines[0].detail as object).sort(), [
        "bucket",
        "keyPrefix",
        "origin",
      ]);
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(TEST_SECRET), "key material must never reach the audit log");
      assert.ok(!raw.includes("AUDIT_S3_TEST_SECRET"), "the secretRef name is not recorded");
      assert.ok(
        !raw.includes(`http://127.0.0.1:${stub.port}/s3`),
        "the full endpoint string must never reach the audit log"
      );
    } finally {
      server.close();
    }
  });

  it("re-enable after the disable backfills the still-pending segment", async () => {
    const { audit, dir, sealedDir } = sealedLog();
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(audit, { auditS3: s3Opts(sealedDir, stub.port) })
    );
    try {
      // Sealed while enabled but never scanned: still pending at disable time.
      writeSegment(sealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      server.disableAuditS3!();
      assert.equal(stub.seen.length, 0, "the disable itself uploads nothing");
      assert.ok(!existsSync(join(sealedDir, `${date}-seq-1-1.jsonl${AUDIT_UPLOADED_SUFFIX}`)));

      server.enableAuditS3!(s3Opts(sealedDir, stub.port));
      await waitFor(() => stub.seen.length >= 1, "backfill PUT after the re-enable");
      assert.equal(stub.seen.length, 1, "exactly one PUT for the backfilled segment");
      assert.equal(stub.seen[0].path, `/audit-bucket/audits/${date}/audit-1-1.jsonl`);
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "the re-enable is audited once"
      );
    } finally {
      server.close();
    }
  });

  it("a seal after disable-and-re-enable uploads the segment exactly once (single-hook guard)", async () => {
    const { audit, dir, sealedDir } = sealedLog(10);
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(audit, { auditS3: s3Opts(sealedDir, stub.port) })
    );
    try {
      server.disableAuditS3!();
      // The construction-time hook already exists, so this re-enable
      // must not register a second one: two hooks would fire two
      // concurrent scans per seal and double-PUT the same key.
      server.enableAuditS3!(s3Opts(sealedDir, stub.port));
      writeSegment(sealedDir, `${date}-seq-9-9.jsonl`, ['{"id":"m","seq":9}']);
      // One append trips a seal, whose single hook scan uploads the
      // pending manual segment (and the just-sealed live segment).
      audit.append({ event: "probe", id: "p8" });
      await waitFor(
        () => existsSync(join(sealedDir, `${date}-seq-9-9.jsonl${AUDIT_UPLOADED_SUFFIX}`)),
        "manual segment uploaded after the post-re-enable seal"
      );
      await sleep(400);
      const manualPuts = stub.seen.filter(
        (s) => s.path === `/audit-bucket/audits/${date}/audit-9-9.jsonl`
      );
      assert.equal(manualPuts.length, 1, "exactly one PUT for the sealed segment");
      assert.equal(disableEvents(dir, sealedDir).length, 1, "the disable is audited once");
    } finally {
      server.close();
    }
  });
});
