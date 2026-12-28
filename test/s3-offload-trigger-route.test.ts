import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES, buildOpenApiDocument } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { type ArchiveS3OffloadConfig } from "../src/archive-s3.ts";
import { type AuditS3OffloadConfig } from "../src/audit-s3.ts";
import { type DeadLetterS3OffloadConfig } from "../src/deadletter-s3.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "s3-offload-trigger-route-relay-key";
const s3Key = "s3-offload-trigger-route-s3-key";
const OPERATOR = "op-s3-offload-trigger-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";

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
  headers: Record<string, string> = {}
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
    r.end();
  });
}

const trigger = (port: number, lane: string, headers: Record<string, string> = AUTH) =>
  request(port, `/s3-offload/${lane}/trigger`, "POST", headers);

describe("WR-693 POST /s3-offload/{lane}/trigger operator route", () => {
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
      secretResolver: () => s3Key,
      ...extra,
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
    const root = mkdtempSync(join(tmpdir(), "s3-offload-trigger-route-"));
    const archiveSealedDir = join(root, "archive-sealed");
    const auditSealedDir = join(root, "audit-sealed");
    mkdirSync(archiveSealedDir, { recursive: true });
    mkdirSync(auditSealedDir, { recursive: true });
    return { root, archiveSealedDir, auditSealedDir };
  }

  async function relay(
    dirs: Dirs,
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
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
    return { server, port, audit };
  }

  function archiveRelay(dirs: Dirs, stubPort: number, extra: Partial<ArchiveS3OffloadConfig> = {}) {
    return relay(dirs, {
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stubPort, extra),
    });
  }

  function writeSegment(dir: string): string {
    const name = `${utcDateOfNow()}-seq-1-1.jsonl`;
    writeFileSync(join(dir, name), '{"id":"a","seq":1}\n', "utf8");
    return name;
  }

  async function archiveStats(port: number) {
    const res = await request(port, "/s3-offload-stats", "GET", AUTH);
    assert.equal(res.status, 200);
    return (JSON.parse(res.text) as { archive: Record<string, number> }).archive;
  }

  function triggerEvents(audit: AuditLog, event: string) {
    return audit.query({ event }) as Array<Record<string, unknown>>;
  }

  it("registers the route in the operator registry and the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/s3-offload/{lane}/trigger");
    assert.ok(entry, "registry holds /s3-offload/{lane}/trigger");
    assert.deepEqual(entry.methods, ["POST"]);
    for (const lane of ["archive", "audit", "dead-letter"]) {
      assert.ok(entry.pattern.test(`/s3-offload/${lane}/trigger`), lane);
    }
    assert.ok(!entry.pattern.test("/s3-offload/bogus/trigger"));
    assert.ok(!entry.pattern.test("/s3-offload-stats"));
    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/s3-offload/{lane}/trigger"]?.post;
    assert.ok(op, "OpenAPI document carries POST /s3-offload/{lane}/trigger");
    assert.equal(op["x-required-scope"], "admin");
    const params = op.parameters as Array<Record<string, unknown>>;
    assert.equal(params.length, 1);
    assert.equal(params[0].name, "lane");
    assert.deepEqual(params[0].schema, {
      type: "string",
      enum: ["archive", "audit", "dead-letter"],
    });
  });

  it("404s each lane when that lane is not configured, auditing nothing", async () => {
    const made = await relay(makeDirs());
    for (const lane of ["archive", "audit", "dead-letter"]) {
      const res = await trigger(made.port, lane);
      assert.equal(res.status, 404, lane);
      assert.deepEqual(JSON.parse(res.text), { error: "s3 offload is not configured" });
    }
    for (const event of [
      "archive_s3_offload_triggered",
      "audit_s3_offload_triggered",
      "dead_letter_s3_offload_triggered",
    ]) {
      assert.equal(triggerEvents(made.audit, event).length, 0, event);
    }
  });

  it("404s an unknown lane fail-closed, even with other lanes configured", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port);
    writeSegment(dirs.archiveSealedDir);
    for (const lane of ["bogus", "deadLetter", "all", "ARCHIVE"]) {
      const res = await trigger(made.port, lane);
      assert.equal(res.status, 404, lane);
    }
    assert.equal(stub.seen.length, 0, "an unknown lane triggers no scan");
    assert.deepEqual(await archiveStats(made.port), {
      uploaded: 0,
      uploadFailures: 0,
      pending: 1,
    });
  });

  it("uploads a pending archive segment at once; stats.pending drains to zero", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port);
    writeSegment(dirs.archiveSealedDir);
    assert.deepEqual(await archiveStats(made.port), {
      uploaded: 0,
      uploadFailures: 0,
      pending: 1,
    });

    const res = await trigger(made.port, "archive");
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { lane: "archive", uploaded: 1, failed: 0 });
    assert.equal(stub.seen.length, 1);
    assert.deepEqual(await archiveStats(made.port), {
      uploaded: 1,
      uploadFailures: 0,
      pending: 0,
    });

    // The existing per-lane trigger audit fires exactly once — the
    // route adds no second record.
    const events = triggerEvents(made.audit, "archive_s3_offload_triggered");
    assert.equal(events.length, 1);
    assert.deepEqual(events[0].detail, { uploaded: 1, failed: 0 });
  });

  it("a repeat trigger uploads nothing twice (.uploaded markers hold)", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port);
    writeSegment(dirs.archiveSealedDir);

    const first = await trigger(made.port, "archive");
    assert.deepEqual(JSON.parse(first.text), { lane: "archive", uploaded: 1, failed: 0 });
    const second = await trigger(made.port, "archive");
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), { lane: "archive", uploaded: 0, failed: 0 });
    assert.equal(stub.seen.length, 1, "the segment is never re-sent");

    const events = triggerEvents(made.audit, "archive_s3_offload_triggered");
    assert.equal(events.length, 2, "each trigger audits its own round");
    assert.deepEqual(events[1].detail, { uploaded: 0, failed: 0 });
  });

  it("a remote failure counts as failed without throwing and retries next trigger", async () => {
    const dirs = makeDirs();
    const stub = await startStub(1);
    const made = await archiveRelay(dirs, stub.port);
    writeSegment(dirs.archiveSealedDir);

    const first = await trigger(made.port, "archive");
    assert.equal(first.status, 200, "a remote failure never fails the request");
    assert.deepEqual(JSON.parse(first.text), { lane: "archive", uploaded: 0, failed: 1 });
    assert.deepEqual(await archiveStats(made.port), {
      uploaded: 0,
      uploadFailures: 1,
      pending: 1,
    });

    const second = await trigger(made.port, "archive");
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), { lane: "archive", uploaded: 1, failed: 0 });
    assert.equal(stub.seen.length, 2);
    assert.deepEqual(await archiveStats(made.port), {
      uploaded: 1,
      uploadFailures: 1,
      pending: 0,
    });
  });

  it("a dry-run lane rehearses with zero network I/O", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port, { dryRun: true });
    writeSegment(dirs.archiveSealedDir);

    const res = await trigger(made.port, "archive");
    assert.equal(res.status, 200);
    // uploaded excludes dry-run rehearsals, exactly like the audit detail.
    assert.deepEqual(JSON.parse(res.text), { lane: "archive", uploaded: 0, failed: 0 });
    assert.equal(stub.seen.length, 0, "dry-run performs no network I/O");
    const events = triggerEvents(made.audit, "archive_s3_offload_triggered");
    assert.equal(events.length, 1);
    assert.deepEqual(events[0].detail, { uploaded: 0, failed: 0 });
  });

  it("answers counts only: exact key set, no segment/entry/key/error detail", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port);
    const segment = writeSegment(dirs.archiveSealedDir);

    const res = await trigger(made.port, "archive");
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "failed",
      "lane",
      "uploaded",
    ]);
    for (const word of [
      segment,
      "segment",
      "entry",
      "key",
      "error",
      "arch/",
      "relay-archives",
      "127.0.0.1",
      s3Key,
      relayKey,
      dirs.root,
    ]) {
      assert.ok(!res.text.includes(word), `response must never contain ${word}`);
    }
  });

  it("dispatches the audit and dead-letter lanes to their own triggers", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      auditS3: auditOpts(dirs.auditSealedDir, stub.port),
      deadLetterS3: deadLetterOpts(stub.port),
    });
    writeSegment(dirs.auditSealedDir);

    const auditRes = await trigger(made.port, "audit");
    assert.equal(auditRes.status, 200);
    assert.deepEqual(JSON.parse(auditRes.text), { lane: "audit", uploaded: 1, failed: 0 });
    assert.equal(triggerEvents(made.audit, "audit_s3_offload_triggered").length, 1);

    // No dead letters pending: a configured zero-result round is 200.
    const dlRes = await trigger(made.port, "dead-letter");
    assert.equal(dlRes.status, 200);
    assert.deepEqual(JSON.parse(dlRes.text), {
      lane: "dead-letter",
      uploaded: 0,
      failed: 0,
    });
    assert.equal(triggerEvents(made.audit, "dead_letter_s3_offload_triggered").length, 1);
    assert.equal(stub.seen.length, 1, "only the audit segment uploaded");
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const noToken = await relay(dirs, {
      operatorToken: undefined,
      deadLetterS3: deadLetterOpts(stub.port),
    });
    assert.equal((await trigger(noToken.port, "dead-letter", AUTH)).status, 404);
    assert.equal(triggerEvents(noToken.audit, "dead_letter_s3_offload_triggered").length, 0);

    const guarded = await archiveRelay(makeDirs(), stub.port);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await trigger(guarded.port, "archive", { authorization: wrong })).status,
      403
    );
    assert.equal((await trigger(guarded.port, "archive", {})).status, 403);
    assert.equal(triggerEvents(guarded.audit, "archive_s3_offload_triggered").length, 0);
  });

  it("non-POST methods are 405 and trigger nothing", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await archiveRelay(dirs, stub.port);
    writeSegment(dirs.archiveSealedDir);
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await request(made.port, "/s3-offload/archive/trigger", method, AUTH);
      assert.equal(res.status, 405, `${method} should be 405`);
    }
    assert.equal(stub.seen.length, 0);
    assert.equal(triggerEvents(made.audit, "archive_s3_offload_triggered").length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin triggers", async () => {
    const dirs = makeDirs();
    const stub = await startStub();
    const made = await relay(dirs, {
      operatorToken: undefined,
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
      eventArchive: { dir: join(dirs.root, "archive"), sealedDir: dirs.archiveSealedDir },
      archiveS3: archiveOpts(dirs.archiveSealedDir, stub.port),
    });
    writeSegment(dirs.archiveSealedDir);

    const reader = { authorization: "Bearer " + "reader-key" };
    assert.equal((await trigger(made.port, "archive", reader)).status, 403);
    assert.equal(stub.seen.length, 0, "a read-only key triggers no scan");

    const admin = { authorization: "Bearer " + "admin-key" };
    const res = await trigger(made.port, "archive", admin);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { lane: "archive", uploaded: 1, failed: 0 });
  });
});
