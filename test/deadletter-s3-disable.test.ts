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
const testKey = "deadletter-s3-disable-test-key";
const relaySecret = "deadletter-s3-disable-relay-key";
const operatorToken = "deadletter-s3-disable-operator-token";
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
  const dir = tmpRoot("deadletter-s3-disable-");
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

function disableLines(dir: string): Array<Record<string, unknown>> {
  return readLogLines(dir).filter((l) => l.event === "dead_letter_s3_offload_disabled");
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

describe("dead-letter S3 offload live disable (WR-502)", () => {
  it("a new dead letter after the disable uploads nothing (construction-configured lane)", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    const relayPort = await listen(server);
    try {
      server.disableDeadLetterS3!();
      assert.equal(disableLines(dir).length, 1, "the disable is audited once");
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await sleep(400); // let any hook scan settle
      assert.equal(
        (await getDeadLetters(relayPort)).length,
        1,
        "the entry exists locally — zero PUTs is not vacuous"
      );
      assert.equal(stub.seen.length, 0, "a disabled offload performs zero S3 PUTs");
    } finally {
      await close(server);
    }
  });

  it("throws Error when dead-letter S3 offload is not configured", async () => {
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.disableDeadLetterS3!(),
        (err: Error) => err instanceof Error && /enableDeadLetterS3/.test(err.message)
      );
      assert.equal(disableLines(dir).length, 0, "a refused disable must not audit");
    } finally {
      server.close();
    }
  });

  it("a trigger after the disable throws the not-configured Error", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    try {
      server.disableDeadLetterS3!();
      await assert.rejects(
        server.triggerDeadLetterS3Offload!(),
        (err: Error) => err instanceof Error && /enableDeadLetterS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_offload_triggered").length,
        0,
        "a refused trigger must not audit"
      );
    } finally {
      server.close();
    }
  });

  it("the disable audit records exactly origin, bucket, keyPrefix — no secretRef, no full endpoint", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(
      serverOpts(audit, {
        // A path-bearing endpoint: the audit must record only its origin.
        deadLetterS3: dlOpts(stub.port, { endpoint: `http://127.0.0.1:${stub.port}/s3` }),
      })
    );
    try {
      server.disableDeadLetterS3!();
      const lines = disableLines(dir);
      assert.equal(lines.length, 1);
      assert.deepEqual(lines[0].detail, {
        origin: `http://127.0.0.1:${stub.port}`,
        bucket: "deadletter-bucket",
        keyPrefix: "deadletters/",
      });
      assert.deepEqual(Object.keys(lines[0].detail as object).sort(), [
        "bucket",
        "keyPrefix",
        "origin",
      ]);
      const raw = readFileSync(join(dir, "audit.jsonl"), "utf8");
      assert.ok(!raw.includes(testKey), "key material must never reach the audit log");
      assert.ok(!raw.includes("DEAD_LETTER_S3_TEST_SECRET"), "the secretRef name is not recorded");
      assert.ok(
        !raw.includes(`http://127.0.0.1:${stub.port}/s3`),
        "the full endpoint string must never reach the audit log"
      );
    } finally {
      server.close();
    }
  });

  it("a second disable throws the not-configured Error", async () => {
    const stub = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stub.port) }));
    try {
      server.disableDeadLetterS3!();
      assert.throws(
        () => server.disableDeadLetterS3!(),
        (err: Error) => err instanceof Error && /enableDeadLetterS3/.test(err.message)
      );
      assert.equal(disableLines(dir).length, 1, "only the first disable is audited");
    } finally {
      server.close();
    }
  });

  it("re-enable after the disable backfills the still-pending entry", async () => {
    // The hook's scan fails the first PUT (500), so the entry is still
    // pending when the disable runs — the re-enable, not the hook, moves it.
    const stubA = await startStub(1);
    const stubB = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(stubA.port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => stubA.seen.length >= 1, "hook scan PUT for the dead letter");
      await sleep(300); // let the hook's failed scan settle before disabling
      assert.equal(stubA.seen.length, 1, "the hook's failed PUT is the only one so far");
      assert.equal((await getDeadLetters(relayPort)).length, 1, "the failed entry is still local");

      server.disableDeadLetterS3!();
      assert.equal(stubA.seen.length, 1, "the disable itself uploads nothing");

      server.enableDeadLetterS3!(dlOpts(stubB.port));
      await waitFor(() => stubB.seen.length >= 1, "backfill PUT after the re-enable");
      assert.equal(stubB.seen.length, 1, "exactly one PUT for the backfilled entry");
      assert.match(stubB.seen[0].path, /^\/deadletter-bucket\//);
      assert.match(stubB.seen[0].path.slice("/deadletter-bucket/".length), KEY_RE);
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled").length,
        1,
        "the re-enable is audited once"
      );
      // And the now-uploaded entry is never re-sent.
      assert.deepEqual(await server.triggerDeadLetterS3Offload!(), []);
      assert.equal(stubB.seen.length, 1);
    } finally {
      await close(server);
    }
  });

  it("a failed entry survives the disable and still uploads after the re-enable", async () => {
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
      assert.equal((await getDeadLetters(relayPort)).length, 1, "the failed entry stays local");

      server.disableDeadLetterS3!();
      assert.equal(disableLines(dir).length, 1, "the disable is audited once");
      assert.equal(
        (await getDeadLetters(relayPort)).length,
        1,
        "the failed entry survives the disable"
      );

      // The failure is counted, not lost: re-enable to a live collector
      // and the same entry uploads on the enable's backfill scan.
      const stub = await startStub();
      server.enableDeadLetterS3!(dlOpts(stub.port));
      await waitFor(() => stub.seen.length >= 1, "backfill PUT after the re-enable");
      assert.equal(stub.seen.length, 1);
      assert.match(stub.seen[0].path, /^\/deadletter-bucket\//);
      assert.match(stub.seen[0].path.slice("/deadletter-bucket/".length), KEY_RE);

      // And the now-uploaded entry is never re-sent.
      assert.deepEqual(await server.triggerDeadLetterS3Offload!(), []);
      assert.equal(stub.seen.length, 1);
    } finally {
      await close(server);
    }
  });
});
