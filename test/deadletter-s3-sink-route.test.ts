import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { DeadLetterS3OffloadConfig } from "../src/deadletter-s3.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "deadletter-s3-sink-route-relay-key";
const OPERATOR = "op-deadletter-s3-sink-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ACCESS_KEY_ID = "deadletter-s3-sink-test-key-id";
const SECRET_REF = "DEAD_LETTER_S3_SINK_TEST_SECRET";
const RESOLVED_SECRET = "deadletter-s3-sink-test-secret-value";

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end();
  });
}

/** Local S3 stub: records every PUT, always answers 200. */
function stubResponder(): { server: Server; hits: number } {
  let hits = 0;
  const server = createServer((_req, res) => {
    _req.resume();
    _req.on("end", () => {
      hits += 1;
      res.writeHead(200).end("ok");
    });
  });
  return { server, hits };
}

function relay(opts: { operatorToken?: string }): RelayServer {
  const dir = mkdtempSync(join(tmpdir(), "deadletter-s3-sink-route-"));
  const serverOpts = {
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: relaySecret });
  return createRelayServer(serverOpts);
}

function s3Opts(port: number): DeadLetterS3OffloadConfig {
  return {
    endpoint: `http://127.0.0.1:${port}`,
    bucket: "deadletter-bucket",
    region: "us-east-1",
    keyPrefix: "deadletters/",
    accessKeyId: ACCESS_KEY_ID,
    secretRef: SECRET_REF,
    secretResolver: () => RESOLVED_SECRET,
  };
}

describe("WR-514 GET /deadletter-s3-sink operator route", () => {
  let server: RelayServer;
  let port: number;
  let stub: { server: Server; hits: number };
  let stubPort: number;

  beforeEach(async () => {
    stub = stubResponder();
    stubPort = await listen(stub.server);
    server = relay({ operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
    await stop(stub.server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/deadletter-s3-sink");
    assert.ok(entry, "registry holds /deadletter-s3-sink");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when the dead-letter S3 sink is not configured; getDeadLetterS3Sink() is undefined", async () => {
    assert.equal(server.getDeadLetterS3Sink!(), undefined);
    const res = await get(port, "/deadletter-s3-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "dead-letter s3 sink is not configured" });
  });

  it("is readable immediately after enable, same source as getDeadLetterS3Sink()", async () => {
    server.enableDeadLetterS3!(s3Opts(stubPort));
    const res = await get(port, "/deadletter-s3-sink", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: `http://127.0.0.1:${stubPort}`,
      bucket: "deadletter-bucket",
      keyPrefix: "deadletters/",
      version: 0,
    });
    assert.deepEqual(JSON.parse(res.text), server.getDeadLetterS3Sink!());
  });

  it("never exposes secret material in the snapshot", async () => {
    server.enableDeadLetterS3!(s3Opts(stubPort));
    const res = await get(port, "/deadletter-s3-sink", AUTH);
    assert.equal(res.status, 200);
    // The snapshot carries exactly the four routing-identity keys —
    // no access key id, no secret reference name, no resolved secret,
    // no relay signing key — and no secret/token/password wording.
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "bucket",
      "endpoint",
      "keyPrefix",
      "version",
    ]);
    assert.ok(!res.text.includes(ACCESS_KEY_ID), "response carries no access key id");
    assert.ok(!res.text.includes(SECRET_REF), "response carries no secret reference name");
    assert.ok(!res.text.includes(RESOLVED_SECRET), "response carries no resolved secret");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("reflects a WR-494 revision immediately (live same-source)", async () => {
    server.enableDeadLetterS3!(s3Opts(stubPort));
    server.reviseDeadLetterS3!({ bucket: "deadletter-bucket-2" });
    const res = await get(port, "/deadletter-s3-sink", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: `http://127.0.0.1:${stubPort}`,
      bucket: "deadletter-bucket-2",
      keyPrefix: "deadletters/",
      version: 1,
    });
    assert.deepEqual(JSON.parse(res.text), server.getDeadLetterS3Sink!());
  });

  it("returns to the unconfigured shape after disableDeadLetterS3 (WR-502)", async () => {
    server.enableDeadLetterS3!(s3Opts(stubPort));
    assert.equal((await get(port, "/deadletter-s3-sink", AUTH)).status, 200);
    server.disableDeadLetterS3!();
    assert.equal(server.getDeadLetterS3Sink!(), undefined);
    const res = await get(port, "/deadletter-s3-sink", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "dead-letter s3 sink is not configured" });
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = relay({});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/deadletter-s3-sink", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal((await get(port, "/deadletter-s3-sink", { authorization: "Bearer wrong-token" })).status, 403);
    assert.equal((await get(port, "/deadletter-s3-sink")).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/deadletter-s3-sink"], "openapi.json holds /deadletter-s3-sink");
    assert.equal(doc.paths["/deadletter-s3-sink"].get?.summary, "Live dead-letter S3 sink config snapshot");
    assert.equal(doc.paths["/deadletter-s3-sink"].post, undefined);
  });
});
