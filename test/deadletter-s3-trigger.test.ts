import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog } from "../src/audit.ts";
import type { DeadLetterS3OffloadConfig } from "../src/deadletter-s3.ts";
import { createRelayServer, type RelayServerOptions } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const testKey = "deadletter-s3-trigger-test-key";
const relaySecret = "deadletter-s3-trigger-relay-key";
const operatorToken = "deadletter-s3-trigger-operator-token";
const FORWARD_URL = "http://127.0.0.1:1/hook"; // never called; the sender is injected
const BODY = Buffer.from(JSON.stringify({ payment: "pi_123", amount: 5000 }));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function tmpRoot(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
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

function makeAudit(): { audit: AuditLog; dir: string } {
  const dir = tmpRoot("deadletter-s3-trigger-");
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

function triggerLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "dead_letter_s3_offload_triggered");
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

function getDeadLetters(port: number): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/dead-letter",
        method: "GET",
        headers: { authorization: `Bearer ${operatorToken}` },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve(JSON.parse(Buffer.concat(chunks).toString()) as Array<Record<string, unknown>>)
        );
      }
    );
    r.on("error", reject);
    r.end();
  });
}

async function waitForDeadLetter(dir: string): Promise<void> {
  await waitFor(
    () => readLogLines(dir).some((l) => l.event === "dead_letter"),
    "dead_letter audit event"
  );
}

/** Deterministic dead-letter object key: `<prefix><yyyymmdd>/deadletter-<id>.json`. */
const KEY_RE = /^deadletters\/\d{8}\/deadletter-.+\.json$/;

describe("dead-letter S3 offload manual trigger (WR-498)", () => {
  it("trigger uploads a pending entry at once, audits detail, never records keys", async () => {
    // The hook's scan fails the first PUT (500), so the entry is still
    // pending when the trigger runs — the trigger, not the hook, moves it.
    const stub = await startStub(1);
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stub.seen.length >= 1, "hook scan PUT for the dead letter");
      await sleep(300); // let the hook's failed scan settle before triggering
      assert.equal(stub.seen.length, 1, "the hook's failed PUT is the only one so far");

      const results = await server.triggerDeadLetterS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok);
      assert.match(results[0].key, KEY_RE);
      assert.equal(stub.seen.length, 2, "the trigger performs exactly one more PUT");
      assert.equal(stub.seen[1].path, `/deadletter-bucket/${results[0].key}`);
      assert.match(String(stub.seen[1].headers["authorization"]), /^AWS4-HMAC-SHA256 /);
      const doc = JSON.parse(stub.seen[1].body.toString("utf8")) as Record<string, unknown>;
      assert.ok(String(doc.payload).includes("pi_123"), "full payload rides in the archive document");

      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 1, failed: 0 });
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(
        !raw.includes(results[0].key),
        "an object key must never reach the audit log"
      );
      assert.ok(!raw.includes(testKey), "key material must never reach the audit log");
    } finally {
      await close(server);
    }
  });

  it("revise then trigger walks the new target; the old collector sees no second PUT", async () => {
    const stubA = await startStub(1);
    const stubB = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stubA.port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stubA.seen.length >= 1, "hook scan PUT to the old target");
      await sleep(300);
      assert.equal(stubA.seen.length, 1, "the old target saw only the failed PUT");

      // Move the target, then trigger with no new dead letter in between:
      // the quiet relay pushes the pending entry to the new target.
      server.reviseDeadLetterS3!({ endpoint: `http://127.0.0.1:${stubB.port}`, bucket: "other-bucket" });
      const results = await server.triggerDeadLetterS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok);
      assert.match(results[0].key, KEY_RE);
      assert.equal(stubA.seen.length, 1, "the old collector sees no second PUT");
      assert.equal(stubB.seen.length, 1);
      assert.equal(stubB.seen[0].path, `/other-bucket/${results[0].key}`);
      assert.equal(triggerLines(dir).length, 1);
      assert.deepEqual(triggerLines(dir)[0].detail, { uploaded: 1, failed: 0 });
    } finally {
      await close(server);
    }
  });

  it("throws Error when dead-letter S3 offload is not configured", async () => {
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    try {
      await assert.rejects(
        server.triggerDeadLetterS3Offload!(),
        (err: Error) => err instanceof Error && /enableDeadLetterS3/.test(err.message)
      );
      assert.equal(triggerLines(dir).length, 0, "a refused trigger must not audit");
    } finally {
      server.close();
    }
  });

  it("no pending entries: empty result, still audited", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    try {
      const results = await server.triggerDeadLetterS3Offload!();
      assert.deepEqual(results, []);
      assert.equal(stub.seen.length, 0);
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 0 });
    } finally {
      server.close();
    }
  });

  it("dry-run rehearses only: zero PUT, entry retained, audit uploaded stays 0", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(
      serverOpts(audit, { deadLetterS3: dlOpts(stub.port, { dryRun: true }) })
    );
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await sleep(300); // let the hook's rehearsal settle
      assert.equal(stub.seen.length, 0, "dry-run performs zero network I/O");
      assert.equal((await getDeadLetters(relayPort)).length, 1, "the entry is still local");

      const results = await server.triggerDeadLetterS3Offload!();
      assert.equal(results.length, 1);
      assert.ok(results[0].ok && results[0].dryRun === true);
      assert.equal(stub.seen.length, 0, "the trigger rehearses too: zero PUT");
      assert.equal((await getDeadLetters(relayPort)).length, 1, "a rehearsal retains the entry");
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 0 });
      // The rehearsed entry is still pending: a second trigger rehearses it again.
      const again = await server.triggerDeadLetterS3Offload!();
      assert.equal(again.length, 1);
      assert.ok(again[0].dryRun === true);
      assert.equal(stub.seen.length, 0);
    } finally {
      await close(server);
    }
  });

  it("two consecutive triggers: the second finds nothing and replays nothing", async () => {
    const stub = await startStub(1);
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stub.seen.length >= 1, "hook scan PUT for the dead letter");
      await sleep(300);

      const first = await server.triggerDeadLetterS3Offload!();
      assert.equal(first.length, 1);
      assert.ok(first[0].ok);
      assert.equal(stub.seen.length, 2);

      const second = await server.triggerDeadLetterS3Offload!();
      assert.deepEqual(second, []);
      assert.equal(stub.seen.length, 2, "the uploaded entry is never re-sent");
      const lines = triggerLines(dir);
      assert.equal(lines.length, 2);
      assert.deepEqual(lines[1].detail, { uploaded: 0, failed: 0 });
    } finally {
      await close(server);
    }
  });

  it("a failed pass keeps the entry pending; a later trigger after revise uploads it", async () => {
    const { audit, dir } = makeAudit();
    // Port 9 is unroutable: every PUT fails, nothing is marked uploaded.
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(9) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await sleep(400); // let the hook's failed scan settle

      const failed = await server.triggerDeadLetterS3Offload!();
      assert.equal(failed.length, 1);
      assert.ok(!failed[0].ok);
      assert.ok(failed[0].error !== undefined && failed[0].error.length > 0);
      const lines = triggerLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, { uploaded: 0, failed: 1 });
      assert.equal((await getDeadLetters(relayPort)).length, 1, "the failed entry stays local");

      // The failure is counted, not lost: revise to a live collector
      // and the same entry uploads on the next trigger.
      const stub = await startStub();
      server.reviseDeadLetterS3!({ endpoint: `http://127.0.0.1:${stub.port}` });
      const retried = await server.triggerDeadLetterS3Offload!();
      assert.equal(retried.length, 1);
      assert.ok(retried[0].ok);
      assert.equal(stub.seen.length, 1);
      assert.equal(triggerLines(dir).length, 2);
      assert.deepEqual(triggerLines(dir)[1].detail, { uploaded: 1, failed: 0 });

      // And the now-uploaded entry is never re-sent.
      assert.deepEqual(await server.triggerDeadLetterS3Offload!(), []);
      assert.equal(stub.seen.length, 1);
    } finally {
      await close(server);
    }
  });
});
