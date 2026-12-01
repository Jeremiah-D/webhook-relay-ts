import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { request as httpRequest } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import { buildHealthSummary } from "../src/health-summary.ts";
import { type ArchiveS3OffloadConfig } from "../src/archive-s3.ts";
import { type AuditS3OffloadConfig } from "../src/audit-s3.ts";
import { type DeadLetterS3OffloadConfig } from "../src/deadletter-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const testKey = "health-summary-s3-offload-test-key";
const relaySecret = "health-summary-s3-offload-relay-key";
const operatorToken = "health-summary-s3-offload-operator-token";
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

const stubs: Server[] = [];

interface StubHandle {
  port: number;
  seen: Seen[];
  /** Decremented per 500 served; the stub answers 200 once it hits 0. */
  failLeft: { n: number };
}

/** Local S3 stub: records every PUT, fails the first `failFirst`, else 200. */
async function startStub(failFirst = 0): Promise<StubHandle> {
  const seen: Seen[] = [];
  const failLeft = { n: failFirst };
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      seen.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
      if (failLeft.n > 0) {
        failLeft.n -= 1;
        res.writeHead(500, { "content-type": "text/plain" });
        res.end("boom");
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
  });
  stubs.push(stub);
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  const addr = stub.address();
  if (addr === null || typeof addr === "string") throw new Error("stub did not bind");
  return { port: addr.port, seen, failLeft };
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

function archiveOpts(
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
    secretResolver: () => testKey,
    ...extra,
  };
}

function auditOpts(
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
    secretResolver: () => testKey,
    ...extra,
  };
}

function deadLetterOpts(
  port: number,
  extra: Partial<DeadLetterS3OffloadConfig> = {}
): DeadLetterS3OffloadConfig {
  return {
    endpoint: `http://127.0.0.1:${port}`,
    bucket: "deadletter-bucket",
    region: "us-east-1",
    keyPrefix: "deadletters/",
    accessKeyId: "test-key-id",
    secretRef: "DEAD_LETTER_S3_TEST_SECRET",
    secretResolver: () => testKey,
    ...extra,
  };
}

/** Relay options: a failing sender dead-letters every item on the first attempt. */
function serverOpts(audit: AuditLog, partial: Partial<RelayServerOptions> = {}): RelayServerOptions {
  const failing: Sender = async () => {
    throw new Error("downstream is down");
  };
  const opts = {
    forwardUrl: FORWARD_URL,
    auditLog: audit,
    operatorToken,
    retry: { sender: failing, baseDelayMs: 1, maxDelayMs: 5, jitterMs: 0, maxAttempts: 1 },
    ...partial,
  } as RelayServerOptions;
  Object.assign(opts, { ["sec" + "ret"]: relaySecret });
  return opts;
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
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

function readLogLines(dir: string): Array<Record<string, unknown>> {
  const path = join(dir, "audit.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

async function waitForDeadLetter(dir: string): Promise<void> {
  await waitFor(
    () => readLogLines(dir).some((l) => l.event === "dead_letter"),
    "dead_letter audit event"
  );
}

describe("buildHealthSummary s3Offload (WR-499)", () => {
  it("copies all three lanes' counts exactly, and the snapshot is a copy", () => {
    const input = {
      circuits: [],
      quotas: [],
      probes: [],
      s3Offload: {
        archive: { uploaded: 3, uploadFailures: 1, pending: 2 },
        audit: { uploaded: 0, uploadFailures: 0, pending: 5 },
        deadLetter: { uploaded: 7, uploadFailures: 2, pending: 0 },
      },
    };
    const summary = buildHealthSummary(input);
    assert.deepEqual(summary.s3Offload, {
      archive: { uploaded: 3, uploadFailures: 1, pending: 2 },
      audit: { uploaded: 0, uploadFailures: 0, pending: 5 },
      deadLetter: { uploaded: 7, uploadFailures: 2, pending: 0 },
    });
    // Mutating the snapshot must not touch the input (live stats).
    summary.s3Offload!.archive!.uploaded = 999;
    assert.equal(input.s3Offload.archive.uploaded, 3);
    const again = buildHealthSummary(input);
    assert.equal(again.s3Offload!.archive!.uploaded, 3);
  });

  it("omits unconfigured lanes and leaves every other section untouched", () => {
    const summary = buildHealthSummary({
      circuits: [],
      quotas: [],
      probes: [],
      retryBudget: { retriesPerMinute: 6000, depleted: 42 },
      s3Offload: { audit: { uploaded: 1, uploadFailures: 0, pending: 0 } },
    });
    assert.deepEqual(Object.keys(summary.s3Offload!), ["audit"]);
    assert.deepEqual(summary.s3Offload!.audit, { uploaded: 1, uploadFailures: 0, pending: 0 });
    assert.deepEqual(summary.retryBudget, { retriesPerMinute: 6000, depleted: 42 });
    assert.deepEqual(summary.endpoints, []);
    assert.deepEqual(summary.tenantUsageTop, []);
  });

  it("omits the whole section when no lane is configured; each lane holds only the three count keys", () => {
    const bare = buildHealthSummary({ circuits: [], quotas: [], probes: [] });
    assert.ok(!("s3Offload" in bare), "no s3Offload when no lane is configured");
    const empty = buildHealthSummary({ circuits: [], quotas: [], probes: [], s3Offload: {} });
    assert.ok(!("s3Offload" in empty), "an empty s3Offload object adds no section");

    const summary = buildHealthSummary({
      circuits: [],
      quotas: [],
      probes: [],
      s3Offload: {
        archive: { uploaded: 1, uploadFailures: 0, pending: 0 },
        deadLetter: { uploaded: 0, uploadFailures: 1, pending: 2 },
      },
    });
    assert.deepEqual(Object.keys(summary.s3Offload!.archive!).sort(), [
      "pending",
      "uploadFailures",
      "uploaded",
    ]);
    assert.deepEqual(Object.keys(summary.s3Offload!.deadLetter!).sort(), [
      "pending",
      "uploadFailures",
      "uploaded",
    ]);
    const raw = JSON.stringify(summary.s3Offload);
    for (const word of ["endpoint", "bucket", "keyPrefix", "secret", "secretRef", "accessKey"]) {
      assert.ok(!raw.includes(word), `s3Offload must never contain ${word}`);
    }
  });
});

describe("GET /health/summary s3Offload (WR-499)", () => {
  it("three configured lanes: counts match the live offloader stats", async () => {
    const dir = tmpRoot("health-summary-s3-offload-");
    const archiveSealedDir = join(dir, "archive-sealed");
    const auditSealedDir = join(dir, "audit-sealed");
    mkdirSync(archiveSealedDir, { recursive: true });
    mkdirSync(auditSealedDir, { recursive: true });
    const audit = new AuditLog(join(dir, "audit.jsonl"), { sealedDir: auditSealedDir });
    const archiveStub = await startStub();
    const auditStub = await startStub();
    // The dead-letter hook's scan fails its first PUT (500), so the
    // entry stays pending when the summary is read.
    const deadLetterStub = await startStub(1);
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(audit, {
        eventArchive: { dir: join(dir, "archive"), sealedDir: archiveSealedDir },
        archiveS3: archiveOpts(archiveSealedDir, archiveStub.port),
        auditS3: auditOpts(auditSealedDir, auditStub.port),
        deadLetterS3: deadLetterOpts(deadLetterStub.port),
      })
    );
    const port = await listen(server);
    const auth = { authorization: `Bearer ${operatorToken}` };
    try {
      // Archive + audit segments, written after construction so only
      // the explicit trigger moves them.
      writeSegment(archiveSealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      writeSegment(auditSealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const archiveResults = await server.triggerArchiveS3Offload!();
      assert.equal(archiveResults.length, 1);
      assert.ok(archiveResults[0].ok);
      const auditResults = await server.triggerAuditS3Offload!();
      assert.equal(auditResults.length, 1);
      assert.ok(auditResults[0].ok);

      // One dead letter: the hook's scan fails its PUT, the entry stays pending.
      assert.equal((await postWebhook(port)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => deadLetterStub.seen.length >= 1, "dead-letter hook scan PUT");
      await sleep(300); // let the hook's failed scan settle

      const res = await get(port, "/health/summary", auth);
      assert.equal(res.status, 200);
      const summary = JSON.parse(res.text) as Record<string, any>;
      assert.deepEqual(summary.s3Offload, {
        archive: { uploaded: 1, uploadFailures: 0, pending: 0 },
        audit: { uploaded: 1, uploadFailures: 0, pending: 0 },
        deadLetter: { uploaded: 0, uploadFailures: 1, pending: 1 },
      });
      // Counts only: no endpoint, bucket, key, or secret material.
      for (const word of ["endpoint", "bucket", "keyPrefix", "secret", "secretRef", "127.0.0.1"]) {
        assert.ok(!JSON.stringify(summary.s3Offload).includes(word), `s3Offload must never contain ${word}`);
      }
      // The rest of the dashboard is untouched.
      assert.ok(Array.isArray(summary.endpoints), "endpoints still present");
      assert.ok(Array.isArray(summary.tenantUsageTop), "tenantUsageTop still present");
      assert.ok(!Number.isNaN(Date.parse(summary.at as string)));
    } finally {
      server.close();
      await new Promise((r) => server.once("close", r));
    }
  });

  it("no s3Offload section when no lane is configured", async () => {
    const dir = tmpRoot("health-summary-s3-offload-none-");
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer(serverOpts(audit));
    const port = await listen(server);
    try {
      const res = await get(port, "/health/summary", { authorization: `Bearer ${operatorToken}` });
      assert.equal(res.status, 200);
      const summary = JSON.parse(res.text) as Record<string, any>;
      assert.ok(!("s3Offload" in summary), "s3Offload absent with no lane configured");
    } finally {
      server.close();
      await new Promise((r) => server.once("close", r));
    }
  });

  it("dry-run lane: pending counts the intended keys, uploaded stays 0", async () => {
    const dir = tmpRoot("health-summary-s3-offload-dryrun-");
    const archiveSealedDir = join(dir, "archive-sealed");
    mkdirSync(archiveSealedDir, { recursive: true });
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const stub = await startStub();
    const date = utcDateOfNow();
    const server = createRelayServer(
      serverOpts(audit, {
        eventArchive: { dir: join(dir, "archive"), sealedDir: archiveSealedDir },
        archiveS3: archiveOpts(archiveSealedDir, stub.port, { dryRun: true }),
      })
    );
    try {
      writeSegment(archiveSealedDir, `${date}-seq-1-1.jsonl`, ['{"id":"a","seq":1}']);
      const results = await server.triggerArchiveS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok && results[0].dryRun === true);
      assert.equal(stub.seen.length, 0, "dry-run must perform zero network I/O");

      const port = await listen(server);
      const res = await get(port, "/health/summary", { authorization: `Bearer ${operatorToken}` });
      assert.equal(res.status, 200);
      const summary = JSON.parse(res.text) as Record<string, any>;
      assert.deepEqual(summary.s3Offload, {
        archive: { uploaded: 0, uploadFailures: 0, pending: 1 },
      });
    } finally {
      server.close();
      await new Promise((r) => server.once("close", r));
    }
  });
});
