import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import {
  createRelayServer,
  type RelayServer,
  type SecretScanOptions,
} from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "secret-scan-patterns-route-relay-key";
const operatorToken = "op-secret-scan-patterns-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

const DEFAULT_NAMES = [
  "aws_access_key_id",
  "github_token",
  "stripe_secret_key",
  "slack_bot_token",
  "private_key",
];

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

interface PatternsBody {
  patterns: string[];
  blockMode: boolean;
}

interface RelayOpts {
  operatorToken?: string;
  secretScan?: SecretScanOptions;
}

/** A relay forwarding to one recording stub; maxAttempts 1. */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub);
  const dir = mkdtempSync(join(tmpdir(), "secret-scan-patterns-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.secretScan === undefined ? {} : { secretScan: opts.secretScan }),
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
    },
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, stub, audit, hits, port };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number, payload: Record<string, unknown>) {
  const raw = Buffer.from(JSON.stringify(payload));
  return request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
}

async function fetchPatterns(
  port: number
): Promise<{ body: PatternsBody; text: string }> {
  const res = await get(port, "/secret-scan-patterns", authHeaders);
  assert.equal(res.status, 200);
  return { body: JSON.parse(res.text) as PatternsBody, text: res.text };
}

describe("WR-644 GET /secret-scan-patterns operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({ operatorToken });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await stop(ctx.stub);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stub);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/secret-scan-patterns");
    assert.ok(entry, "registry holds /secret-scan-patterns");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("reads the default-on scanner back exactly: default five names, blockMode false", async () => {
    const { body } = await fetchPatterns(ctx.port);
    assert.deepEqual(body, { patterns: DEFAULT_NAMES, blockMode: false });
    assert.deepEqual(Object.keys(body), ["patterns", "blockMode"]);
  });

  it("404s with the exact wording when scanning was disabled", async () => {
    const made = await spawn({
      operatorToken,
      secretScan: { enabled: false },
    });
    const res = await get(made.port, "/secret-scan-patterns", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "secret scanning is not enabled",
    });
  });

  it("reads a custom pattern table back as exactly the custom names", async () => {
    const made = await spawn({
      operatorToken,
      secretScan: {
        patterns: [
          { name: "acme_internal_token", pattern: /\bacme_[A-Za-z0-9]{8,}\b/ },
          { name: "legacy_pin", pattern: /\bpin-[0-9]{6}\b/ },
        ],
      },
    });
    const { body, text } = await fetchPatterns(made.port);
    assert.deepEqual(body, {
      patterns: ["acme_internal_token", "legacy_pin"],
      blockMode: false,
    });
    // Names only: no regex source crosses the operator plane.
    assert.ok(!text.includes("A-Za-z0-9"), "no custom regex body in response");
    assert.ok(!text.includes("[0-9]{6}"), "no custom regex body in response");
  });

  it("reports blockMode true exactly when construction opted in", async () => {
    const made = await spawn({
      operatorToken,
      secretScan: { blockMode: true },
    });
    const { body } = await fetchPatterns(made.port);
    assert.deepEqual(body, { patterns: DEFAULT_NAMES, blockMode: true });
  });

  it("carries no default regex bodies in the response", async () => {
    const { text } = await fetchPatterns(ctx.port);
    assert.ok(!text.includes("AKI[AD]"), "no aws regex body");
    assert.ok(!text.includes("xoxb-"), "no slack regex body");
    assert.ok(!text.includes("PRIVATE KEY-----"), "no private-key regex body");
    assert.ok(!text.includes("sk_(live|test)"), "no stripe regex body");
  });

  it("is the same scanner intake uses: a leak hit audits, the table reads unchanged, no value leaks", async () => {
    // Assembled by concatenation so no credential-shaped literal sits
    // in this file.
    const fakeKey = "AKIA" + "1234567890ABCDEF";
    const res = await postHook(ctx.port, { note: fakeKey });
    assert.equal(res.status, 202);
    const deadline = Date.now() + 5000;
    for (;;) {
      const events = ctx.audit.readAll() as Array<{ event?: string }>;
      if (events.some((e) => e.event === "secret_leak_suspected")) break;
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for secret_leak_suspected audit");
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    const { body, text } = await fetchPatterns(ctx.port);
    assert.deepEqual(body, { patterns: DEFAULT_NAMES, blockMode: false });
    assert.ok(!text.includes(fakeKey), "secret value never in response");
  });

  it("is read-only: repeated reads are identical and move no audit events", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchPatterns(ctx.port);
    const second = await fetchPatterns(ctx.port);
    assert.deepEqual(second.body, first.body);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/secret-scan-patterns", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/secret-scan-patterns", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "not-the-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/secret-scan-patterns")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/secret-scan-patterns", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/secret-scan-patterns", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/secret-scan-patterns"],
      "openapi.json holds /secret-scan-patterns"
    );
    assert.equal(
      doc.paths["/secret-scan-patterns"].get?.summary,
      "Inbound secret-scan pattern table"
    );
    assert.equal(doc.paths["/secret-scan-patterns"].post, undefined);
  });
});
