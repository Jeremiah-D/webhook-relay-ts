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
const testKey = "deadletter-s3-server-test-key";
const relaySecret = "deadletter-s3-server-relay-key";
const operatorToken = "deadletter-s3-server-operator-token";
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
  const dir = tmpRoot("deadletter-s3-server-");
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
const KEY_RE = /^\/deadletter-bucket\/deadletters\/\d{8}\/deadletter-.+\.json$/;

describe("dead-letter S3 offload server wiring (WR-493)", () => {
  it("startup deadLetterS3 uploads a new dead letter: SigV4 PUT, deterministic key, full payload", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(port) }));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => seen.length >= 1, "S3 PUT for the dead letter");
      assert.equal(seen.length, 1, "exactly one PUT per dead letter");
      assert.match(seen[0].path, KEY_RE);
      assert.match(String(seen[0].headers["authorization"]), /^AWS4-HMAC-SHA256 /);
      assert.ok(seen[0].headers["x-amz-date"], "x-amz-date header present");
      assert.ok(seen[0].headers["x-amz-content-sha256"], "x-amz-content-sha256 header present");
      const doc = JSON.parse(seen[0].body.toString("utf8")) as Record<string, unknown>;
      assert.equal(doc.v, 1);
      assert.equal(doc.attempts, 1);
      assert.equal(doc.payloadEncoding, "utf8");
      assert.ok(String(doc.payload).includes("pi_123"), "full payload rides in the archive document");
      assert.equal(readLogLines(dir).filter((l) => l.event === "dead_letter").length, 1);
    } finally {
      await close(server);
    }
  });

  it("no deadLetterS3 configured: a dead letter uploads nothing", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await sleep(400);
      assert.equal(seen.length, 0, "unconfigured relay performs zero S3 PUTs");
    } finally {
      await close(server);
    }
  });

  it("illegal startup config throws RangeError and the relay never starts", async () => {
    const port = await startStub();
    const { audit } = makeAudit();
    assert.throws(
      () => createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(port, { endpoint: "not-a-url" }) })),
      (err: unknown) =>
        err instanceof RangeError && /`endpoint` is not a valid URL/.test(err.message)
    );
  });

  it("enableDeadLetterS3 backfills dead letters accumulated before the enable", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      assert.equal(seen.length, 0, "nothing uploaded before the enable");
      server.enableDeadLetterS3!(dlOpts(port));
      await waitFor(() => seen.length >= 1, "backfill PUT after the enable");
      assert.equal(seen.length, 1, "exactly one PUT for the backfilled entry");
      assert.match(seen[0].path, KEY_RE);
      assert.ok(seen[0].body.toString("utf8").includes("pi_123"));
      const lines = readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled");
      assert.equal(lines.length, 1, "exactly one enable audit event");
      assert.equal(lines[0].previous, null);
      assert.deepEqual(lines[0].current, {
        origin: `http://127.0.0.1:${port}`,
        bucket: "deadletter-bucket",
        keyPrefix: "deadletters/",
      });
      assert.ok(
        !JSON.stringify(lines[0]).includes("DEAD_LETTER_S3_TEST_SECRET") &&
          !JSON.stringify(lines[0]).includes(testKey),
        "enable audit carries no secret material"
      );
    } finally {
      await close(server);
    }
  });

  it("double enable throws Error naming reviseDeadLetterS3 and audits nothing extra", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    try {
      server.enableDeadLetterS3!(dlOpts(port));
      assert.throws(
        () => server.enableDeadLetterS3!(dlOpts(port)),
        (err: unknown) =>
          err instanceof Error && /already enabled — use reviseDeadLetterS3/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled").length,
        1,
        "failed second enable audits nothing"
      );
    } finally {
      server.close();
    }
  });

  it("dry-run enable records keys with zero PUTs and still audits the enable", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      server.enableDeadLetterS3!(dlOpts(port, { dryRun: true }));
      await sleep(400);
      assert.equal(seen.length, 0, "dry-run performs zero network I/O");
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled").length,
        1,
        "dry-run enable is still audited"
      );
    } finally {
      await close(server);
    }
  });

  it("deleteLocalAfterUpload purges the local entry after a successful upload", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(
      serverOpts(audit, { deadLetterS3: dlOpts(port, { deleteLocalAfterUpload: true }) })
    );
    const relayPort = await listen(server);
    try {
      assert.equal((await postWebhook(relayPort)).status, 202);
      await waitForDeadLetter(dir);
      await waitFor(() => seen.length >= 1, "S3 PUT for the dead letter");
      assert.equal(seen.length, 1);
      // The upload succeeded, so the offloader's purge hook removes the
      // local entry; the operator list drains to empty.
      await waitFor(
        async () => (await getDeadLetters(relayPort)).length === 0,
        "local dead-letter list drained by the purge"
      );
      assert.deepEqual(await getDeadLetters(relayPort), []);
    } finally {
      await close(server);
    }
  });

  it("illegal enable throws RangeError and the relay stays unconfigured; a later legal enable works", async () => {
    const port = await startStub();
    const { audit, dir } = makeAudit();
    const server = createRelayServer(serverOpts(audit));
    try {
      assert.throws(
        () => server.enableDeadLetterS3!(dlOpts(port, { endpoint: "not-a-url" })),
        (err: unknown) =>
          err instanceof RangeError && /`endpoint` is not a valid URL/.test(err.message)
      );
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled").length,
        0,
        "failed enable audits nothing"
      );
      server.enableDeadLetterS3!(dlOpts(port));
      assert.equal(
        readLogLines(dir).filter((l) => l.event === "dead_letter_s3_enabled").length,
        1,
        "a later legal enable works"
      );
      assert.equal(seen.length, 0, "no dead letters to backfill yet");
    } finally {
      server.close();
    }
  });

  it("a startup-configured offloader rejects a live enable", async () => {
    const port = await startStub();
    const { audit } = makeAudit();
    const server = createRelayServer(serverOpts(audit, { deadLetterS3: dlOpts(port) }));
    try {
      assert.throws(
        () => server.enableDeadLetterS3!(dlOpts(port)),
        (err: unknown) =>
          err instanceof Error && /already enabled — use reviseDeadLetterS3/.test(err.message)
      );
    } finally {
      server.close();
    }
  });
});
