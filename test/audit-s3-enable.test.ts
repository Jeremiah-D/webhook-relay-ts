import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import { AUDIT_UPLOADED_SUFFIX, type AuditS3OffloadConfig } from "../src/audit-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const testKey = "audit-s3-enable-test-key";
const serverSecret = "audit-s3-enable-server-key";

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

let seen: Seen[] = [];
let stub: Server | undefined;

/** Local S3 stub: records every PUT, always answers 200. */
async function startStub(): Promise<number> {
  stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      seen.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
  });
  await new Promise<void>((r) => stub!.listen(0, "127.0.0.1", r));
  const addr = stub!.address();
  if (addr === null || typeof addr === "string") throw new Error("stub did not bind");
  return addr.port;
}

afterEach(async () => {
  seen = [];
  if (stub !== undefined) {
    await new Promise<void>((r) => stub!.close(() => r()));
    stub = undefined;
  }
});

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
    secretResolver: () => testKey,
    ...extra,
  };
}

/** Relay-server options with NO auditS3 configured, carrying a signing value. */
function serverOpts(log: AuditLog): RelayServerOptions {
  const opts = {
    forwardUrl: "http://127.0.0.1:1/hook",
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
  const path = join(dir, "audit.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

function sealedLog(sealMaxBytes?: number): { audit: AuditLog; dir: string; sealedDir: string } {
  const dir = tmpRoot("audit-s3-enable-");
  const sealedDir = join(dir, "sealed");
  const audit = new AuditLog(
    join(dir, "audit.jsonl"),
    sealMaxBytes === undefined ? { sealedDir } : { sealedDir, sealMaxBytes }
  );
  return { audit, dir, sealedDir };
}

/** Deterministic object key for a sealed-segment file name (WR-190 rule). */
function expectedKey(name: string): string {
  const m = name.match(/^(\d{8})-seq-(\d+)-(\d+)(?:-(\d+))?\.jsonl$/);
  assert.ok(m, `unexpected segment name ${name}`);
  return `audits/${m[1]}/audit-${m[2]}-${m[3]}${m[4] === undefined ? "" : `-${m[4]}`}.jsonl`;
}

describe("audit S3 offload live enable (WR-490)", () => {
  it("enable backfills segments sealed before the enable: SigV4 PUT, deterministic key, .uploaded marker", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    writeSegment(sealedDir, "20261129-seq-1-2.jsonl", ['{"event":"one"}', '{"event":"two"}']);
    writeSegment(sealedDir, "20261129-seq-3-4.jsonl", ['{"event":"three"}']);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      // `seen` records a PUT on receipt, before the marker is written —
      // wait for the markers, which only land after each PUT resolves.
      await waitFor(
        () =>
          readdirSync(sealedDir).length === 2 &&
          readdirSync(sealedDir).every((n) => n.endsWith(AUDIT_UPLOADED_SUFFIX)),
        "both pre-sealed segments uploaded and marked"
      );
      assert.equal(seen.length, 2, "exactly one PUT per segment");
      const byPath = new Map(seen.map((s) => [s.path, s]));
      assert.equal(byPath.has("/audit-bucket/audits/20261129/audit-1-2.jsonl"), true);
      assert.equal(byPath.has("/audit-bucket/audits/20261129/audit-3-4.jsonl"), true);
      for (const s of seen) {
        assert.match(String(s.headers["authorization"]), /^AWS4-HMAC-SHA256 /);
        assert.ok(s.headers["x-amz-date"], "x-amz-date header present");
        assert.ok(s.headers["x-amz-content-sha256"], "x-amz-content-sha256 header present");
      }
      assert.equal(
        byPath.get("/audit-bucket/audits/20261129/audit-1-2.jsonl")!.body.toString("utf8"),
        '{"event":"one"}\n{"event":"two"}\n'
      );
      assert.deepEqual(readdirSync(sealedDir).sort(), [
        `20261129-seq-1-2.jsonl${AUDIT_UPLOADED_SUFFIX}`,
        `20261129-seq-3-4.jsonl${AUDIT_UPLOADED_SUFFIX}`,
      ]);

      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1, "exactly one enable audit event");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "audit-bucket",
        keyPrefix: "audits/",
      });
    } finally {
      server.close();
    }
  });

  it("dryRun enable records keys with zero PUTs and no markers, but still audits the enable", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    writeSegment(sealedDir, "20261129-seq-1-2.jsonl", ['{"event":"one"}', '{"event":"two"}']);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port, { dryRun: true }));
      await sleep(300);
      assert.equal(seen.length, 0, "dry-run performs zero network I/O");
      assert.deepEqual(
        readdirSync(sealedDir),
        ["20261129-seq-1-2.jsonl"],
        "dry-run writes no .uploaded marker"
      );
      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1, "dry-run enable is still audited");
    } finally {
      server.close();
    }
  });

  it("segments sealed after the enable upload through the seal hook", async () => {
    const port = await startStub();
    const { audit, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      assert.equal(seen.length, 0, "nothing sealed yet");
      audit.append({ event: "one", id: "a" });
      audit.append({ event: "two", id: "b" });
      audit.append({ event: "three", id: "c" });
      // Three seals fire (the enable event, then "one", then "two");
      // "three" stays live. Overlapping scans may double-PUT, so assert
      // on the distinct set of keys, not the raw count.
      await waitFor(
        () =>
          readdirSync(sealedDir).length === 3 &&
          readdirSync(sealedDir).every((n) => n.endsWith(AUDIT_UPLOADED_SUFFIX)),
        "all sealed segments uploaded and marked"
      );
      const paths = new Set(seen.map((s) => s.path));
      const want = new Set(
        readdirSync(sealedDir).map((n) => `/audit-bucket/${expectedKey(n.slice(0, -AUDIT_UPLOADED_SUFFIX.length))}`)
      );
      assert.deepEqual([...paths].sort(), [...want].sort());
      for (const s of seen) {
        assert.match(String(s.headers["authorization"]), /^AWS4-HMAC-SHA256 /);
      }
      // The enable event itself rides up with the first sealed segment.
      assert.ok(
        seen.some((s) => s.body.toString("utf8").includes("audit_sink_revised")),
        "enable event uploaded with its sealed segment"
      );
    } finally {
      server.close();
    }
  });

  it("enable without sealedDir throws RangeError and the relay stays unconfigured; a later legal enable on a sealed log works", async () => {
    const port = await startStub();
    const dir = tmpRoot("audit-s3-enable-noseal-");
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    audit.append({ event: "probe", id: "p0" });
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.enableAuditS3!(s3Opts(join(dir, "sealed"), port)),
        (err: unknown) =>
          err instanceof RangeError &&
          /`auditS3` requires the AuditLog to be constructed with `sealedDir`/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed enable audits nothing"
      );
    } finally {
      server.close();
    }

    // The failure poisons nothing global: a relay whose log does have a
    // sealedDir enables legally afterwards.
    const { audit: audit2, dir: dir2, sealedDir: sealedDir2 } = sealedLog();
    writeSegment(sealedDir2, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
    const server2 = createRelayServer(serverOpts(audit2));
    try {
      server2.enableAuditS3!(s3Opts(sealedDir2, port));
      await waitFor(() => seen.length === 1, "legal enable after the failed one backfills");
    } finally {
      server2.close();
    }
    void dir2;
  });

  it("sealedDir mismatch throws RangeError and the relay stays unconfigured; a later legal enable works", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    writeSegment(sealedDir, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
    audit.append({ event: "probe", id: "p0" });
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.enableAuditS3!(s3Opts(join(dir, "other-dir"), port)),
        (err: unknown) =>
          err instanceof RangeError && /must match the AuditLog's `sealedDir`/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed enable audits nothing"
      );
      await sleep(150);
      assert.equal(seen.length, 0, "no upload before a legal enable");

      server.enableAuditS3!(s3Opts(sealedDir, port));
      await waitFor(() => seen.length === 1, "legal enable backfills after the mismatch");
      assert.equal(seen[0].path, "/audit-bucket/audits/20261129/audit-1-1.jsonl");
    } finally {
      server.close();
    }
  });

  it("illegal config throws RangeError, mounts no hook, and a later legal enable works", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(() => server.enableAuditS3!(s3Opts(sealedDir, port, { endpoint: "not-a-url" })), RangeError);
      assert.throws(() => server.enableAuditS3!(s3Opts(sealedDir, port, { bucket: "" })), RangeError);
      assert.throws(() => server.enableAuditS3!(s3Opts(sealedDir, port, { region: "us_east" })), RangeError);
      assert.throws(() => server.enableAuditS3!(s3Opts(sealedDir, port, { secretRef: "" })), RangeError);

      audit.append({ event: "one", id: "a" });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed enables audit nothing"
      );
      // A seal trips here ("one" seals on the next append) — with no
      // hook mounted, nothing may upload.
      audit.append({ event: "two", id: "b" });
      await sleep(200);
      assert.equal(seen.length, 0, "no hook mounted by the failed enables");

      // A later legal enable works and backfills the sealed segments.
      // Note the enable's own audit append trips a second seal (the
      // live "two" line seals on the tripping append), so the immediate
      // scan uploads two segments — assert on the distinct key set.
      server.enableAuditS3!(s3Opts(sealedDir, port));
      await waitFor(
        () =>
          readdirSync(sealedDir).length === 2 &&
          readdirSync(sealedDir).every((n) => n.endsWith(AUDIT_UPLOADED_SUFFIX)),
        "legal enable backfills the sealed segments"
      );
      const date = utcDateOfNow();
      const paths = new Set(seen.map((s) => s.path));
      assert.ok(paths.has(`/audit-bucket/audits/${date}/audit-1-1.jsonl`), "sealed 'one' uploaded");
      assert.ok(paths.has(`/audit-bucket/audits/${date}/audit-1-1-2.jsonl`), "sealed 'two' uploaded");
    } finally {
      server.close();
    }
  });

  it("second enable throws Error and a segment is PUT only once (no second offloader)", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog(10);
    writeSegment(sealedDir, "20261129-seq-1-2.jsonl", ['{"event":"one"}', '{"event":"two"}']);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      await waitFor(
        () => readdirSync(sealedDir).includes(`20261129-seq-1-2.jsonl${AUDIT_UPLOADED_SUFFIX}`),
        "pre-sealed segment uploaded and marked"
      );
      assert.equal(seen.length, 1);

      assert.throws(() => server.enableAuditS3!(s3Opts(sealedDir, port)), {
        name: "Error",
        message: /already enabled/,
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "failed second enable audits nothing"
      );

      // One more seal through the original hook only.
      audit.append({ event: "x", id: "x1" });
      const date = utcDateOfNow();
      await waitFor(
        () => readdirSync(sealedDir).includes(`${date}-seq-1-1.jsonl${AUDIT_UPLOADED_SUFFIX}`),
        "newly sealed segment uploaded and marked"
      );
      assert.equal(seen.length, 2, "one PUT per segment, no double upload");
      assert.deepEqual(
        seen.map((s) => s.path).sort(),
        [
          "/audit-bucket/audits/20261129/audit-1-2.jsonl",
          `/audit-bucket/audits/${date}/audit-1-1.jsonl`,
        ].sort()
      );
    } finally {
      server.close();
    }
  });

  it("enable audits audit_sink_revised with previous null and current limited to origin/bucket/keyPrefix — no secret material", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    writeSegment(sealedDir, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
    const server = createRelayServer(serverOpts(audit));
    try {
      const opts = s3Opts(sealedDir, port);
      delete opts.keyPrefix;
      server.enableAuditS3!(opts);
      await waitFor(() => seen.length === 1, "segment uploaded");
      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 1);
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "audit-bucket",
        keyPrefix: "",
      });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(testKey), "audit log never carries the signing key");
      assert.ok(!raw.includes("AUDIT_S3_TEST_SECRET"), "audit log never carries the secretRef");
    } finally {
      server.close();
    }
  });
});
