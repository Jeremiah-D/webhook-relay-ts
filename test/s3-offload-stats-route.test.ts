import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { type ArchiveS3OffloadConfig } from "../src/archive-s3.ts";
import { type AuditS3OffloadConfig } from "../src/audit-s3.ts";
import { type DeadLetterS3OffloadConfig } from "../src/deadletter-s3.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "s3-offload-stats-route-relay-key";
const s3Key = "s3-offload-stats-route-s3-key";
const OPERATOR = "op-s3-offload-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";

interface LaneStats {
  uploaded: number;
  uploadFailures: number;
  pending: number;
}

type Stats = Partial<Record<"archive" | "audit" | "deadLetter", LaneStats>>;

function utcDateOfNow(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
  server.close();
  await new Promise((r) => server.once("close", r));
}

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {},
  body?: Buffer
) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-662 GET /s3-offload-stats operator route", () => {
  const servers: Server[] = [];
  const stubs: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
    while (stubs.length > 0) {
      await stop(stubs.pop()!);
    }
  });

  /** Local S3 stub: records every PUT, fails the first `failFirst`, else 200. */
  async function startStub(failFirst = 0): Promise<{ port: number; seen: string[] }> {
    const seen: string[] = [];
    const failLeft = { n: failFirst };
    const stub = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c as Buffer));
      req.on("end", () => {
        seen.push(req.url ?? "");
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
    const port = await listen(stub);
    return { port, seen };
  }

  function archiveOpts(sealedDir: string, port: number): ArchiveS3OffloadConfig {
    return {
      sealedDir,
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "relay-archives",
      region: "us-east-1",
      keyPrefix: "arch/",
      accessKeyId: "test-key-id",
      secretRef: "ARCHIVE_S3_TEST_SECRET",
      secretResolver: () => s3Key,
    };
  }

  function auditOpts(sealedDir: string, port: number): AuditS3OffloadConfig {
    return {
      sealedDir,
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "audit-bucket",
      region: "us-east-1",
      keyPrefix: "audits/",
      accessKeyId: "test-key-id",
      secretRef: "AUDIT_S3_TEST_SECRET",
      secretResolver: () => s3Key,
    };
  }

  function deadLetterOpts(port: number): DeadLetterS3OffloadConfig {
    return {
      endpoint: `http://127.0.0.1:${port}`,
      bucket: "deadletter-bucket",
      region: "us-east-1",
      keyPrefix: "deadletters/",
      accessKeyId: "test-key-id",
      secretRef: "DEAD_LETTER_S3_TEST_SECRET",
      secretResolver: () => s3Key,
    };
  }

  interface Dirs {
    root: string;
    archiveSealedDir: string;
    auditSealedDir: string;
  }

  function makeDirs(): Dirs {
    const root = mkdtempSync(join(tmpdir(), "s3-offload-stats-route-"));
    const archiveSealedDir = join(root, "archive-sealed");
    const auditSealedDir = join(root, "audit-sealed");
    mkdirSync(archiveSealedDir, { recursive: true });
    mkdirSync(auditSealedDir, { recursive: true });
    return { root, archiveSealedDir, auditSealedDir };
  }

  async function relay(
    dirs: Dirs,
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const audit = new AuditLog(join(dirs.root, "audit.jsonl"), {
      sealedDir: dirs.auditSealedDir,
    });
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: TARGET,
      auditLog: audit,
      operatorToken: OPERATOR,
      sender: async () => {},
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/s3-offload-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    for (const lane of Object.values(body)) {
      assert.deepEqual(Object.keys(lane).sort(), ["pending", "uploadFailures", "uploaded"]);
    }
    return body;
  }

  function writeSegment(dir: string): void {
    writeFileSync(
      join(dir, `${utcDateOfNow()}-seq-1-1.jsonl`),
      '{"id":"a","seq":1}\n',
      "utf8"
    );
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/s3-offload-stats");
    assert.ok(entry, "registry holds /s3-offload-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when no S3 offload lane is configured", async () => {
    const made = await relay(makeDirs());
    const res = await get(made.port, "/s3-offload-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "s3 offload is not configured",
    });
  });

  it("a single configured lane reads alone; unconfigured lanes are absent", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stub.port),
    });
    assert.deepEqual(await fetchStats(made.port), {
      archive: { uploaded: 0, uploadFailures: 0, pending: 0 },
    });
    // A sealed segment awaiting upload counts as pending, and the
    // read itself triggers no scan and no upload.
    writeSegment(dirs.archiveSealedDir);
    assert.deepEqual(await fetchStats(made.port), {
      archive: { uploaded: 0, uploadFailures: 0, pending: 1 },
    });
    assert.equal(stub.seen.length, 0, "reading uploads nothing");
  });

  it("three configured lanes: counts match the live offloader stats", async () => {
    const dirs = makeDirs();
    const archiveStub = await startStub();
    const auditStub = await startStub();
    const deadLetterStub = await startStub();
    const made = await relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, archiveStub.port),
      auditS3: auditOpts(dirs.auditSealedDir, auditStub.port),
      deadLetterS3: deadLetterOpts(deadLetterStub.port),
    });
    // Archive segment uploaded via the explicit trigger; the audit
    // segment is left pending; no dead letters exist yet.
    writeSegment(dirs.archiveSealedDir);
    writeSegment(dirs.auditSealedDir);
    const results = await made.server.triggerArchiveS3Offload!();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.deepEqual(await fetchStats(made.port), {
      archive: { uploaded: 1, uploadFailures: 0, pending: 0 },
      audit: { uploaded: 0, uploadFailures: 0, pending: 1 },
      deadLetter: { uploaded: 0, uploadFailures: 0, pending: 0 },
    });
  });

  it("failed uploads count as uploadFailures and stay pending; reads retry nothing", async () => {
    const dirs = makeDirs();
    const stub = await startStub(1);
    const made = await relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stub.port),
    });
    writeSegment(dirs.archiveSealedDir);
    const results = await made.server.triggerArchiveS3Offload!();
    assert.equal(results.length, 1);
    assert.equal(results[0].ok, false);
    const expected = { archive: { uploaded: 0, uploadFailures: 1, pending: 1 } };
    assert.deepEqual(await fetchStats(made.port), expected);
    assert.deepEqual(await fetchStats(made.port), expected);
    assert.equal(stub.seen.length, 1, "reading triggers no retry scan");
  });

  it("matches the s3Offload section folded into GET /health/summary", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stub.port),
      deadLetterS3: deadLetterOpts(stub.port),
    });
    writeSegment(dirs.archiveSealedDir);
    const stats = await fetchStats(made.port);
    const res = await get(made.port, "/health/summary", AUTH);
    assert.equal(res.status, 200);
    const summary = JSON.parse(res.text) as { s3Offload?: Stats };
    assert.deepEqual(summary.s3Offload, stats);
  });

  it("is read-only: repeated reads change nothing and record no audit event", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      deadLetterS3: deadLetterOpts(stub.port),
    });
    const first = await fetchStats(made.port);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
    }
    assert.equal(stub.seen.length, 0, "reading uploads nothing");
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes counts only: no endpoint, bucket, key prefix, or key material", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stub.port),
      auditS3: auditOpts(dirs.auditSealedDir, stub.port),
      deadLetterS3: deadLetterOpts(stub.port),
    });
    const res = await get(made.port, "/s3-offload-stats", AUTH);
    assert.equal(res.status, 200);
    for (const word of [
      "endpoint",
      "bucket",
      "keyPrefix",
      "secretRef",
      "accessKeyId",
      "relay-archives",
      "audit-bucket",
      "deadletter-bucket",
      "arch/",
      "127.0.0.1",
      s3Key,
      relayKey,
      dirs.root,
    ]) {
      assert.ok(!res.text.includes(word), `stats must never contain ${word}`);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, { deadLetterS3: deadLetterOpts(stub.port) });
    const plain = await get(made.port, "/s3-offload-stats", AUTH);
    const withQuery = await get(made.port, "/s3-offload-stats?lane=archive&foo=bar", AUTH);
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      operatorToken: undefined,
      deadLetterS3: deadLetterOpts(stub.port),
    });
    assert.equal((await get(made.port, "/s3-offload-stats", AUTH)).status, 404);
    const guarded = await relay(makeDirs(), {
      deadLetterS3: deadLetterOpts(stub.port),
    });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/s3-offload-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/s3-offload-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, { deadLetterS3: deadLetterOpts(stub.port) });
    const post = await request(made.port, "/s3-offload-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/s3-offload-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, { deadLetterS3: deadLetterOpts(stub.port) });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/s3-offload-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/s3-offload-stats"].get?.summary,
      "S3 cold-backup offload lane stats"
    );
    assert.equal(doc.paths["/s3-offload-stats"].post, undefined);
  });
});
