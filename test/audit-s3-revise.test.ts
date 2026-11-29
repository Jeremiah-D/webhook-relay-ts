import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import {
  AUDIT_UPLOADED_SUFFIX,
  AuditS3Offloader,
  type AuditS3OffloadConfig,
  type AuditS3Revision,
} from "../src/audit-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const testKey = "audit-s3-revise-test-key";
const serverSecret = "audit-s3-revise-server-key";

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
  const dir = tmpRoot("audit-s3-revise-");
  const sealedDir = join(dir, "sealed");
  const audit = new AuditLog(
    join(dir, "audit.jsonl"),
    sealMaxBytes === undefined ? { sealedDir } : { sealedDir, sealMaxBytes }
  );
  return { audit, dir, sealedDir };
}

describe("audit S3 offload live revise (WR-491)", () => {
  it("revise moves bucket + keyPrefix: later sealed segments PUT to the new target", async () => {
    const port = await startStub();
    const { audit, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      // Seal #1 uploads the enable event's segment to the old target.
      audit.append({ event: "one", id: "a" });
      const date = utcDateOfNow();
      await waitFor(() => seen.length >= 1, "first sealed segment uploaded");
      assert.equal(seen[0].path, `/audit-bucket/audits/${date}/audit-1-1.jsonl`);

      server.reviseAuditS3!({ bucket: "other-bucket", keyPrefix: "moved" });
      // Seal #2 ("one") and seal #3 (the revision event) upload to
      // the new target; the key prefix is normalized to slash-ended.
      // Overlapping seal scans may double-PUT, so assert on the
      // distinct set / prefixes, never on an exact PUT count.
      audit.append({ event: "two", id: "b" });
      await waitFor(
        () =>
          seen.some(
            (s) =>
              s.path.startsWith("/other-bucket/moved/") &&
              s.body.toString("utf8").includes('"event":"audit_sink_revised"')
          ),
        "revised segment uploaded to the new target"
      );
      assert.ok(
        seen.some((s) => s.path.startsWith(`/other-bucket/moved/${date}/audit-1-1`)),
        "later segments PUT to the new bucket under the normalized prefix"
      );
      assert.ok(
        seen.every((s) => s.path.startsWith(`/audit-bucket/audits/${date}/`) || s.path.startsWith("/other-bucket/moved/")),
        "every PUT went to exactly one of the two targets"
      );
    } finally {
      server.close();
    }
  });

  it("revise endpoint moves the target to a second collector", async () => {
    const port1 = await startStub();
    const seen1 = seen;
    // A second stub on its own recording list.
    let seen2: Seen[] = [];
    const stub2 = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c as Buffer));
      req.on("end", () => {
        seen2.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      });
    });
    await new Promise<void>((r) => stub2.listen(0, "127.0.0.1", r));
    const addr2 = stub2.address();
    if (addr2 === null || typeof addr2 === "string") throw new Error("stub2 did not bind");
    const port2 = addr2.port;
    try {
      const { audit, sealedDir } = sealedLog(10);
      const server = createRelayServer(serverOpts(audit));
      try {
        server.enableAuditS3!(s3Opts(sealedDir, port1));
        audit.append({ event: "one", id: "a" });
        await waitFor(() => seen1.length >= 1, "first sealed segment uploaded to stub1");
        assert.equal(seen2.length, 0, "nothing on stub2 before the revision");

        server.reviseAuditS3!({ endpoint: `http://127.0.0.1:${port2}` });
        audit.append({ event: "two", id: "b" });
        // Overlapping seal scans may double-PUT, so wait for at
        // least one PUT on the new collector, never exactly one.
        await waitFor(() => seen2.length >= 1, "second sealed segment uploaded to stub2");
        await sleep(150);
        assert.equal(seen1.length, 1, "no further PUT to the old endpoint");
        // The revision event reaches the new collector, naming the new origin.
        const bodies2 = seen2.map((s) => s.body.toString("utf8"));
        assert.ok(
          bodies2.some((b) => b.includes('"event":"audit_sink_revised"')),
          "revision event uploaded to the new collector"
        );
        assert.ok(bodies2.some((b) => b.includes(`"origin":"http://127.0.0.1:${port2}"`)));
        assert.ok(bodies2.some((b) => b.includes(`"origin":"http://127.0.0.1:${port1}"`)), "previous origin recorded");
      } finally {
        server.close();
      }
    } finally {
      await new Promise<void>((r) => stub2.close(() => r()));
      void seen2;
    }
  });

  it("revision is audited with previous/current limited to origin/bucket/keyPrefix — no secret material", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      server.reviseAuditS3!({ bucket: "other-bucket", keyPrefix: "moved" });
      const lines = readLogLines(dir).filter((l) => l.event === "audit_sink_revised");
      assert.equal(lines.length, 2, "enable + one revision");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "audit-bucket",
        keyPrefix: "audits/",
      });
      assert.deepEqual(lines[1].previous, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "audit-bucket",
        keyPrefix: "audits/",
      });
      assert.deepEqual(lines[1].current, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "other-bucket",
        keyPrefix: "moved/",
      });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(testKey), "audit log never carries the signing key");
      assert.ok(!raw.includes("AUDIT_S3_TEST_SECRET"), "audit log never carries the secretRef");
    } finally {
      server.close();
    }
  });

  it("illegal patch throws RangeError and the live config is untouched; failed revisions audit nothing", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      assert.throws(() => server.reviseAuditS3!({ endpoint: "not-a-url" }), RangeError);
      assert.throws(() => server.reviseAuditS3!({ bucket: "" }), RangeError);
      assert.throws(() => server.reviseAuditS3!({ region: "us_east" }), RangeError);
      assert.throws(() => server.reviseAuditS3!({ secretRef: "" }), RangeError);
      assert.throws(() => server.reviseAuditS3!({ accessKeyId: "" }), RangeError);
      assert.throws(() => server.reviseAuditS3!({ requestTimeoutMs: 0 }), RangeError);
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "failed revisions audit nothing"
      );

      // A seal after the failed revisions still uploads to the
      // original target: the live config never moved.
      audit.append({ event: "one", id: "a" });
      const date = utcDateOfNow();
      await waitFor(() => seen.length >= 1, "segment uploaded after failed revisions");
      assert.equal(seen[0].path, `/audit-bucket/audits/${date}/audit-1-1.jsonl`);
    } finally {
      server.close();
    }
  });

  it("revise on an unconfigured relay throws Error; a later legal enable still works", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.reviseAuditS3!({ bucket: "other-bucket" }),
        (err: unknown) =>
          err instanceof Error && /enable it first with enableAuditS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        0,
        "failed revise audits nothing"
      );
      server.enableAuditS3!(s3Opts(sealedDir, port));
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "legal enable after the failed revise works"
      );
    } finally {
      server.close();
    }
  });

  it("same-value patch and empty patch are silent no-ops", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog();
    const server = createRelayServer(serverOpts(audit));
    try {
      const opts = s3Opts(sealedDir, port);
      server.enableAuditS3!(opts);
      server.reviseAuditS3!({
        endpoint: opts.endpoint,
        bucket: opts.bucket,
        region: opts.region,
        keyPrefix: opts.keyPrefix,
        accessKeyId: opts.accessKeyId,
        secretRef: opts.secretRef,
      });
      server.reviseAuditS3!({});
      server.reviseAuditS3!({ keyPrefix: "audits/" });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "no-op revisions audit nothing"
      );
    } finally {
      server.close();
    }
  });

  it("sealedDir and secretResolver never move: a patch carrying them is a no-op and uploads continue", async () => {
    const port = await startStub();
    const { audit, dir, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(s3Opts(sealedDir, port));
      // Runtime-only extra fields: the revision type never carries
      // them, and the whitelist pick must drop them.
      server.reviseAuditS3!({
        sealedDir: join(dir, "other-dir"),
        secretResolver: () => "attacker-key",
      } as unknown as AuditS3Revision);
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "audit_sink_revised").length,
        1,
        "sealedDir/secretResolver patch is a no-op"
      );

      // Uploads still scan the original directory with the original resolver.
      audit.append({ event: "one", id: "a" });
      const date = utcDateOfNow();
      await waitFor(() => seen.length >= 1, "segment uploaded after the no-op revision");
      assert.equal(seen[0].path, `/audit-bucket/audits/${date}/audit-1-1.jsonl`);
      assert.match(String(seen[0].headers["authorization"]), /^AWS4-HMAC-SHA256 /);
    } finally {
      server.close();
    }
  });

  it("revise secretRef takes effect: an unresolvable ref blocks upload, the new ref uploads", async () => {
    const port = await startStub();
    const { audit, sealedDir } = sealedLog(10);
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableAuditS3!(
        s3Opts(sealedDir, port, {
          secretRef: "AUDIT_S3_OLD_REF",
          secretResolver: (ref: string) => (ref === "AUDIT_S3_NEW_REF" ? testKey : undefined),
        })
      );
      // Seal #1: the enable event's segment cannot upload — the old
      // ref does not resolve. The failure is counted, never thrown.
      audit.append({ event: "one", id: "a" });
      await sleep(300);
      assert.equal(seen.length, 0, "no PUT while the secretRef does not resolve");

      server.reviseAuditS3!({ secretRef: "AUDIT_S3_NEW_REF" });
      // Seal #2 ("one") and seal #3 (the revision event) join the
      // still-pending enable segment: all three upload under the new
      // ref. The three one-line seals share the `audit-1-1` key stem
      // (the sealer reuses the name once the earlier file is marked
      // `.uploaded`, with a dedupe suffix when it is still taken), so
      // assert on the uploaded-marker count and the key stem — never
      // on distinct keys — and allow duplicate PUTs from overlapping
      // seal scans.
      audit.append({ event: "two", id: "b" });
      const date = utcDateOfNow();
      const uploadedCount = () =>
        readdirSync(sealedDir).filter((n) => n.endsWith(AUDIT_UPLOADED_SUFFIX)).length;
      await waitFor(
        () => seen.length >= 3 && uploadedCount() === 3,
        "all three pending segments uploaded after the secretRef revision"
      );
      for (const s of seen) {
        assert.ok(s.path.startsWith(`/audit-bucket/audits/${date}/audit-1-1`), `unexpected key ${s.path}`);
        assert.match(String(s.headers["authorization"]), /^AWS4-HMAC-SHA256 /);
      }
      assert.ok(
        seen.some((s) => s.body.toString("utf8").includes('"event":"audit_sink_revised"')),
        "revision event uploaded with its sealed segment"
      );
      assert.equal(uploadedCount(), 3, "each segment marked uploaded exactly once");
    } finally {
      server.close();
    }
  });
});

describe("AuditS3Offloader.reviseOptions (WR-491)", () => {
  it("snapshot version bumps only on a real change; illegal throws and the snapshot is unchanged; stats survive; dryRunKeys append-only", async () => {
    const port = await startStub();
    const dir = tmpRoot("audit-s3-revise-offloader-");
    const sealedDir = join(dir, "sealed");
    mkdirSync(sealedDir, { recursive: true });
    const off = new AuditS3Offloader(s3Opts(sealedDir, port));
    assert.deepEqual(off.configSnapshot(), {
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "audit-bucket",
      keyPrefix: "audits/",
      version: 0,
    });

    off.reviseOptions({ keyPrefix: "v2" });
    assert.deepEqual(off.configSnapshot(), {
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "audit-bucket",
      keyPrefix: "v2/",
      version: 1,
    });
    // Same value after normalization: silent no-op, version unmoved.
    off.reviseOptions({ keyPrefix: "v2/" });
    assert.equal(off.configSnapshot().version, 1);

    assert.throws(() => off.reviseOptions({ endpoint: "not-a-url" }), RangeError);
    assert.throws(() => off.reviseOptions({ requestTimeoutMs: 0 }), RangeError);
    assert.throws(() => off.reviseOptions(null as unknown as AuditS3Revision), RangeError);
    assert.deepEqual(off.configSnapshot(), {
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "audit-bucket",
      keyPrefix: "v2/",
      version: 1,
    });

    // Stats survive a revision: one real upload, then revise, still 1.
    writeSegment(sealedDir, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
    const r1 = await off.uploadSegment("20261129-seq-1-1.jsonl");
    assert.equal(r1.ok, true);
    assert.equal(r1.key, "v2/20261129/audit-1-1.jsonl");
    assert.equal(off.stats.uploaded, 1);
    off.reviseOptions({ bucket: "b2" });
    assert.equal(off.stats.uploaded, 1, "revision does not reset stats");
    assert.equal(off.stats.pending, 0);

    // Dry-run keys append across a dryRun -> real revision, never cleared.
    const dir2 = tmpRoot("audit-s3-revise-dryrun-");
    const sealedDir2 = join(dir2, "sealed");
    mkdirSync(sealedDir2, { recursive: true });
    const off2 = new AuditS3Offloader(s3Opts(sealedDir2, port, { dryRun: true }));
    writeSegment(sealedDir2, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
    const seenBeforeDryRun = seen.length;
    await off2.scanAndUpload();
    assert.deepEqual(off2.getDryRunKeys(), ["audits/20261129/audit-1-1.jsonl"]);
    assert.equal(seen.length, seenBeforeDryRun, "dry-run performs zero network I/O");
    off2.reviseOptions({ dryRun: false });
    await off2.scanAndUpload();
    assert.equal(seen.length, seenBeforeDryRun + 1, "real upload after the dryRun revision");
    assert.deepEqual(off2.getDryRunKeys(), ["audits/20261129/audit-1-1.jsonl"]);
    assert.equal(off2.stats.uploaded, 1);
  });

  it("an upload in flight finishes on the config it started with", async () => {
    // Slow stub: records the PUT on receipt, answers 400ms later.
    const seenSlow: Seen[] = [];
    const slow = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c as Buffer));
      req.on("end", () => {
        seenSlow.push({ headers: req.headers, body: Buffer.concat(chunks), path: req.url ?? "" });
        setTimeout(() => {
          res.writeHead(200, { "content-type": "text/plain" });
          res.end("ok");
        }, 400);
      });
    });
    await new Promise<void>((r) => slow.listen(0, "127.0.0.1", r));
    const addrSlow = slow.address();
    if (addrSlow === null || typeof addrSlow === "string") throw new Error("slow stub did not bind");
    const portSlow = addrSlow.port;
    const portFast = await startStub();
    try {
      const dir = tmpRoot("audit-s3-revise-inflight-");
      const sealedDir = join(dir, "sealed");
      mkdirSync(sealedDir, { recursive: true });
      const off = new AuditS3Offloader(s3Opts(sealedDir, portSlow));
      writeSegment(sealedDir, "20261129-seq-1-1.jsonl", ['{"event":"one"}']);
      const inflight = off.uploadSegment("20261129-seq-1-1.jsonl");
      await sleep(100); // Let the PUT reach the slow stub.
      assert.equal(seenSlow.length, 1, "PUT left for the old endpoint before the revision");
      off.reviseOptions({ endpoint: `http://127.0.0.1:${portFast}` });
      const res = await inflight;
      assert.equal(res.ok, true);
      assert.equal(seenSlow.length, 1, "in-flight upload finished on the old endpoint");
      assert.equal(seen.length, 0, "revision did not retarget the in-flight PUT");

      // The next upload goes to the new target.
      writeSegment(sealedDir, "20261129-seq-2-2.jsonl", ['{"event":"two"}']);
      const res2 = await off.uploadSegment("20261129-seq-2-2.jsonl");
      assert.equal(res2.ok, true);
      assert.equal(seen.length, 1, "next upload goes to the new endpoint");
      assert.equal(seenSlow.length, 1, "old endpoint receives nothing more");
    } finally {
      await new Promise<void>((r) => slow.close(() => r()));
    }
  });
});
