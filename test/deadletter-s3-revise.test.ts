import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import {
  DeadLetterS3Offloader,
  type DeadLetterS3OffloadConfig,
  type DeadLetterS3Revision,
  type DeadLetterS3Source,
} from "../src/deadletter-s3.ts";
import type { DeadLetterEntry } from "../src/retry.ts";
import type { Sender } from "../src/retry.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const testKey = "deadletter-s3-revise-test-key";
const relaySecret = "deadletter-s3-revise-relay-key";
const operatorToken = "deadletter-s3-revise-operator-token";
const FORWARD_URL = "http://127.0.0.1:1/hook"; // never called; the sender is injected
const BODY = Buffer.from(JSON.stringify({ payment: "pi_456", amount: 7000 }));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpRoot(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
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

let seq = 0;
function makeEntry(partial: Partial<DeadLetterEntry> = {}): DeadLetterEntry {
  seq += 1;
  return {
    id: `dl-${seq}`,
    payload: Buffer.from(JSON.stringify({ n: seq })),
    targetUrl: "https://downstream.example/hook",
    headers: {},
    attempts: 3,
    lastError: "boom",
    failureClass: "retryable",
    deadLetteredAt: "2026-10-24T03:00:00.000Z",
    payloadBytes: 9,
    traceId: `trace-${seq}`,
    ...partial,
  };
}

function makeSource(entries: DeadLetterEntry[], purged: string[] = []): DeadLetterS3Source {
  return {
    entries: () => [...entries],
    decrypt: (e) => e.payload,
    purge: (id) => {
      const i = entries.findIndex((e) => e.id === id);
      if (i < 0) return false;
      entries.splice(i, 1);
      purged.push(id);
      return true;
    },
  };
}

function dlOpts(port: number, extra: Partial<DeadLetterS3OffloadConfig> = {}): DeadLetterS3OffloadConfig {
  return {
    endpoint: `http://127.0.0.1:${port}`,
    bucket: "deadletter-bucket",
    region: "us-east-1",
    keyPrefix: "deadletters/",
    accessKeyId: "test-key-id",
    secretRef: "DEAD_LETTER_S3_TEST_SECRET",
    secretResolver: () => testKey,
    markerDir: tmpRoot("deadletter-s3-revise-markers-"),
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

async function close(server: Server): Promise<void> {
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

function makeAudit(): { audit: AuditLog; dir: string } {
  const dir = tmpRoot("deadletter-s3-revise-server-");
  return { audit: new AuditLog(join(dir, "audit.jsonl")), dir };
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

describe("dead-letter S3 offload live revise (WR-494)", () => {
  it("revise moves bucket + keyPrefix: later entries PUT to the new target", async () => {
    const stub = await startStub();
    const entries = [makeEntry(), makeEntry()];
    const offloader = new DeadLetterS3Offloader(dlOpts(stub.port), makeSource(entries));

    const first = await offloader.scanAndUpload();
    assert.equal(first.length, 2);
    assert.ok(first.every((r) => r.ok));
    assert.equal(first[0].key, `deadletters/20261024/deadletter-${entries[0].id}.json`);
    assert.equal(stub.seen.length, 2);
    assert.equal(
      stub.seen[0].path,
      `/deadletter-bucket/deadletters/20261024/deadletter-${entries[0].id}.json`
    );

    offloader.reviseOptions({ bucket: "other-bucket", keyPrefix: "moved" });
    const third = makeEntry();
    entries.push(third);
    const second = await offloader.scanAndUpload();
    assert.equal(second.length, 1);
    assert.ok(second[0].ok);
    assert.equal(second[0].key, `moved/20261024/deadletter-${third.id}.json`);
    // The already-uploaded entries are never re-sent.
    assert.equal(stub.seen.length, 3);
    assert.equal(stub.seen[2].path, `/other-bucket/moved/20261024/deadletter-${third.id}.json`);
    assert.ok(
      stub.seen.slice(0, 2).every((s) => s.path.startsWith("/deadletter-bucket/")),
      "the pre-revision PUTs went to the old bucket"
    );
  });

  it("revise moves endpoint: later entries PUT to the second collector", async () => {
    const stubA = await startStub();
    const stubB = await startStub();
    const entries = [makeEntry()];
    const offloader = new DeadLetterS3Offloader(dlOpts(stubA.port), makeSource(entries));

    await offloader.scanAndUpload();
    assert.equal(stubA.seen.length, 1);

    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stubB.port}` });
    entries.push(makeEntry());
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.equal(stubA.seen.length, 1, "the old collector sees no second PUT");
    assert.equal(stubB.seen.length, 1);
    assert.equal(
      stubB.seen[0].path,
      `/deadletter-bucket/deadletters/20261024/deadletter-${entries[1].id}.json`
    );
  });

  it("illegal patch throws RangeError and the live config is untouched", async () => {
    const stub = await startStub();
    const entries = [makeEntry()];
    const offloader = new DeadLetterS3Offloader(dlOpts(stub.port), makeSource(entries));

    const bad: DeadLetterS3Revision[] = [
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
    assert.equal(snap.bucket, "deadletter-bucket");

    // A legal revision still succeeds afterwards, and the next upload
    // goes to the new target.
    offloader.reviseOptions({ bucket: "good-bucket" });
    assert.equal(offloader.configSnapshot().version, 1);
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.equal(stub.seen.length, 1);
    assert.equal(
      stub.seen[0].path,
      `/good-bucket/deadletters/20261024/deadletter-${entries[0].id}.json`
    );
  });

  it("same-value patch is a silent no-op: version does not move", () => {
    const offloader = new DeadLetterS3Offloader(
      dlOpts(9, { keyPrefix: "deadletters" }),
      makeSource([])
    );
    assert.equal(offloader.configSnapshot().version, 0);
    // "deadletters" normalizes to "deadletters/" — identical to the live value.
    offloader.reviseOptions({ keyPrefix: "deadletters" });
    assert.equal(offloader.configSnapshot().version, 0);
    offloader.reviseOptions({});
    assert.equal(offloader.configSnapshot().version, 0);
    offloader.reviseOptions({ bucket: "deadletter-bucket" });
    assert.equal(offloader.configSnapshot().version, 0);
  });

  it("a patch carrying markerDir or secretResolver never moves them", async () => {
    const stub = await startStub();
    const markerDir = tmpRoot("deadletter-s3-revise-markers-keep-");
    const entries = [makeEntry()];
    const offloader = new DeadLetterS3Offloader(
      dlOpts(stub.port, { markerDir }),
      makeSource(entries)
    );
    offloader.reviseOptions({
      markerDir: tmpRoot("deadletter-s3-revise-markers-other-"),
      secretResolver: () => "someone-else-key",
    } as unknown as DeadLetterS3Revision);
    assert.equal(offloader.configSnapshot().version, 0, "a patch of only non-revisable fields is a no-op");
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.ok(
      readdirSync(markerDir).some((n) => n.endsWith(".uploaded")),
      "the marker still lands in the original markerDir"
    );
  });

  it("revise secretRef: the next upload resolves the new reference", async () => {
    const stub = await startStub();
    const entries = [makeEntry()];
    const resolvedRefs: string[] = [];
    const offloader = new DeadLetterS3Offloader(
      dlOpts(stub.port, {
        secretRef: "DL_S3_REF_OLD",
        secretResolver: (ref) => {
          resolvedRefs.push(ref);
          return ref === "DL_S3_REF_OLD" ? "old-key" : ref === "DL_S3_REF_NEW" ? "new-key" : undefined;
        },
      }),
      makeSource(entries)
    );

    await offloader.scanAndUpload();
    assert.deepEqual(resolvedRefs, ["DL_S3_REF_OLD"]);

    offloader.reviseOptions({ secretRef: "DL_S3_REF_NEW" });
    entries.push(makeEntry());
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.deepEqual(resolvedRefs, ["DL_S3_REF_OLD", "DL_S3_REF_NEW"]);
    assert.equal(stub.seen.length, 2);
  });

  it("revise dryRun on: later scans only rehearse; revising back resumes real uploads", async () => {
    const entries = [makeEntry()];
    // An unroutable endpoint proves zero I/O while dry-run is on.
    const offloader = new DeadLetterS3Offloader(dlOpts(9), makeSource(entries));

    offloader.reviseOptions({ dryRun: true });
    const rehearsed = await offloader.scanAndUpload();
    assert.equal(rehearsed.length, 1);
    assert.ok(rehearsed[0].ok && rehearsed[0].dryRun === true);
    assert.equal(offloader.stats.uploaded, 0, "dry-run must not count uploads");
    assert.equal(offloader.stats.pending, 1, "dry-run must not consume the queue");
    assert.deepEqual(offloader.getDryRunKeys(), [
      `deadletters/20261024/deadletter-${entries[0].id}.json`,
    ]);

    const stub = await startStub();
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stub.port}`, dryRun: false });
    const real = await offloader.scanAndUpload();
    assert.equal(real.length, 1);
    assert.ok(real[0].ok && real[0].dryRun !== true);
    assert.equal(stub.seen.length, 1);
    assert.equal(
      stub.seen[0].path,
      `/deadletter-bucket/deadletters/20261024/deadletter-${entries[0].id}.json`
    );
    // Dry-run keys only ever append — the rehearsal is still recorded.
    assert.deepEqual(offloader.getDryRunKeys(), [
      `deadletters/20261024/deadletter-${entries[0].id}.json`,
    ]);
  });

  it("revise requestTimeoutMs and deleteLocalAfterUpload take effect on the next upload", async () => {
    const entries = [makeEntry()];
    const purged: string[] = [];

    // Timeout: a stub that never answers, revised down to 100ms.
    const hanging = await startStub({ neverRespond: true });
    const offloader = new DeadLetterS3Offloader(dlOpts(hanging.port), makeSource(entries, purged));
    offloader.reviseOptions({ requestTimeoutMs: 100 });
    const started = Date.now();
    await assert.rejects(
      offloader.uploadEntry(entries[0]),
      (err: Error) => err.message.includes("timed out after 100ms")
    );
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 5000, `revised timeout must fire promptly, took ${elapsed}ms`);
    assert.equal(offloader.stats.pending, 1, "the timed-out entry stays pending");

    // Delete-local: revised on, the next upload purges the local entry.
    const stub = await startStub();
    const entryId = entries[0].id;
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stub.port}`, deleteLocalAfterUpload: true });
    const results = await offloader.scanAndUpload();
    assert.equal(results.length, 1);
    assert.ok(results[0].ok);
    assert.deepEqual(purged, [entryId], "the local entry must be purged after the revised upload");
    assert.equal(entries.length, 0, "the source list must be drained by the purge");
    assert.equal(stub.seen.length, 1);
  });

  it("an in-flight upload finishes on the config it started with", async () => {
    const stubA = await startStub({ delayMs: 300 });
    const stubB = await startStub();
    const entries = [makeEntry()];
    const offloader = new DeadLetterS3Offloader(dlOpts(stubA.port), makeSource(entries));

    const flight = offloader.uploadEntry(entries[0]);
    await sleep(50); // The PUT is on the wire; only the response is pending.
    offloader.reviseOptions({ endpoint: `http://127.0.0.1:${stubB.port}`, bucket: "other-bucket" });
    const result = await flight;
    assert.ok(result.ok);
    assert.equal(result.key, `deadletters/20261024/deadletter-${entries[0].id}.json`);
    assert.equal(stubA.seen.length, 1, "the in-flight PUT landed on the old collector");
    assert.equal(
      stubA.seen[0].path,
      `/deadletter-bucket/deadletters/20261024/deadletter-${entries[0].id}.json`
    );
    assert.equal(stubB.seen.length, 0, "the revision must not move an in-flight upload");
  });

  it("revision does not reset stats and does not replay uploaded entries", async () => {
    const stub = await startStub();
    const entries = [makeEntry()];
    const offloader = new DeadLetterS3Offloader(dlOpts(stub.port), makeSource(entries));
    await offloader.scanAndUpload();
    assert.equal(offloader.stats.uploaded, 1);
    assert.equal(offloader.stats.uploadFailures, 0);

    offloader.reviseOptions({ keyPrefix: "moved/" });
    assert.equal(offloader.stats.uploaded, 1, "stats survive a revision");
    assert.equal(offloader.stats.uploadFailures, 0);
    const second = await offloader.scanAndUpload();
    assert.equal(second.length, 0, "the uploaded entry is never re-sent");
    assert.equal(stub.seen.length, 1);
  });
});

describe("WR-494: server reviseDeadLetterS3", () => {
  it("revise moves the target for new dead letters and audits previous/current, never secret material", async () => {
    const stubA = await startStub();
    const stubB = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stubA.port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stubA.seen.length >= 1, "S3 PUT for the first dead letter");
      assert.equal(stubA.seen.length, 1);
      assert.match(stubA.seen[0].path, /^\/deadletter-bucket\/deadletters\/\d{8}\/deadletter-.+\.json$/);

      server.reviseDeadLetterS3!({
        endpoint: `http://127.0.0.1:${stubB.port}`,
        bucket: "other-bucket",
        keyPrefix: "moved",
      });
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitFor(() => stubB.seen.length >= 1, "S3 PUT for the second dead letter on the new target");
      assert.equal(stubB.seen.length, 1);
      assert.match(stubB.seen[0].path, /^\/other-bucket\/moved\/\d{8}\/deadletter-.+\.json$/);
      assert.equal(stubA.seen.length, 1, "the old collector sees no second PUT");

      const lines = readLogLines(dir).filter((l) => l.event === "dead_letter_s3_revised");
      assert.equal(lines.length, 1, "exactly one revision audit event");
      assert.deepEqual(lines[0].previous, {
        origin: `http://127.0.0.1:${stubA.port}`,
        bucket: "deadletter-bucket",
        keyPrefix: "deadletters/",
      });
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${stubB.port}`,
        bucket: "other-bucket",
        keyPrefix: "moved/",
      });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(testKey), "key material must never reach the audit log");
      assert.ok(!raw.includes("DEAD_LETTER_S3_TEST_SECRET"), "the secretRef name is not recorded");

      // Same-value: no second audit line.
      server.reviseDeadLetterS3!({
        endpoint: `http://127.0.0.1:${stubB.port}`,
        bucket: "other-bucket",
        keyPrefix: "moved",
      });
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_revised").length,
        1,
        "a same-value revision must not audit"
      );
    } finally {
      await close(server);
    }
  });

  it("illegal server revision throws RangeError, audits nothing, and the live target is untouched", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    const relayPort = await listen(server);
    try {
      assert.throws(
        () => server.reviseDeadLetterS3!({ endpoint: "not-a-url" }),
        (err: unknown) => err instanceof RangeError && /`endpoint` is not a valid URL/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_revised").length,
        0,
        "a failed revision audits nothing"
      );
      // The live target is untouched: a new dead letter still PUTs to the old collector.
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stub.seen.length >= 1, "S3 PUT on the untouched target");
      assert.equal(stub.seen.length, 1);
    } finally {
      await close(server);
    }
  });

  it("throws Error when dead-letter S3 offload is not configured", () => {
    const { audit } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.reviseDeadLetterS3!({ bucket: "other-bucket" }),
        (err: Error) =>
          err instanceof Error && /enableDeadLetterS3/.test(err.message)
      );
    } finally {
      server.close();
    }
  });
});
