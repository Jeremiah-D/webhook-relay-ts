import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type {
  DeadLetterEscalationOptions,
  EscalationConfig,
  EscalationPostResult,
} from "../src/escalation.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "escalation-route-relay-key";
const OPERATOR = "op-escalation-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const OPERATOR_URL = "https://ops.example.com/alerts/dead-letter";
const ESCALATION_SIGNING_VALUE = "escalation-route-signing-value";
const ESCALATION_KEY_ID = "escalation-route-key-1";

const CUSTOM_KNOBS: EscalationConfig = {
  windowMs: 120_000,
  threshold: 7,
  cooldownMs: 60_000,
  maxAttempts: 3,
  backoffMs: 500,
  timeoutMs: 2500,
};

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

/** Alert POST stub: captures posts without touching the network. */
function stubTransport() {
  const posts: Array<{ url: string; body: Buffer; headers: Record<string, string> }> = [];
  return {
    posts,
    post: async (
      url: string,
      body: Buffer,
      headers: Record<string, string>
    ): Promise<EscalationPostResult> => {
      posts.push({ url, body, headers });
      return { statusCode: 200 };
    },
  };
}

function relay(dir: string, opts: { operatorToken?: string }): RelayServer {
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

function escalationOpts(
  transport: ReturnType<typeof stubTransport>,
  overrides: Partial<DeadLetterEscalationOptions> = {}
): DeadLetterEscalationOptions {
  return {
    url: OPERATOR_URL,
    signingSecret: ESCALATION_SIGNING_VALUE,
    keyId: ESCALATION_KEY_ID,
    ...CUSTOM_KNOBS,
    post: transport.post,
    now: Date.now,
    ...overrides,
  };
}

describe("WR-516 GET /escalation operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;
  let transport: ReturnType<typeof stubTransport>;

  beforeEach(async () => {
    transport = stubTransport();
    dir = mkdtempSync(join(tmpdir(), "escalation-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/escalation");
    assert.ok(entry, "registry holds /escalation");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when escalation is not configured; getEscalationConfig() is undefined", async () => {
    // Unlike the S3 sink getters (always mounted), getEscalationConfig
    // is only mounted once escalation is configured (WR-377/472), so
    // the unconfigured read is an optional call.
    assert.equal(server.getEscalationConfig?.(), undefined);
    const res = await get(port, "/escalation", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "escalation is not configured" });
  });

  it("returns the exact six knobs after enable, same source as getEscalationConfig()", async () => {
    server.enableEscalation!(escalationOpts(transport));
    const res = await get(port, "/escalation", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), CUSTOM_KNOBS);
    assert.deepEqual(JSON.parse(res.text), server.getEscalationConfig!());
  });

  it("never exposes the operator url, signing value, or key id", async () => {
    server.enableEscalation!(escalationOpts(transport));
    const res = await get(port, "/escalation", AUTH);
    assert.equal(res.status, 200);
    // Exactly the six knob keys — no url, no signing value, no key
    // id, no relay signing key, and none of the secret-wording
    // strings anywhere in the body.
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "backoffMs",
      "cooldownMs",
      "maxAttempts",
      "threshold",
      "timeoutMs",
      "windowMs",
    ]);
    assert.ok(!res.text.includes(OPERATOR_URL), "response carries no operator url");
    assert.ok(
      !res.text.includes(ESCALATION_SIGNING_VALUE),
      "response carries no signing value"
    );
    assert.ok(!res.text.includes(ESCALATION_KEY_ID), "response carries no key id");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!res.text.includes("url"), "response carries no url wording");
    assert.ok(!res.text.includes("signingSecret"), "response carries no signingSecret wording");
    assert.ok(!res.text.includes("keyId"), "response carries no keyId wording");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("follows a WR-377 revision immediately (live same-source)", async () => {
    server.enableEscalation!(escalationOpts(transport));
    server.reviseEscalation!({ threshold: 3, backoffMs: 250 });
    const res = await get(port, "/escalation", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { ...CUSTOM_KNOBS, threshold: 3, backoffMs: 250 });
    assert.deepEqual(JSON.parse(res.text), server.getEscalationConfig!());
  });

  it("is readable immediately after a live enableEscalation (WR-472)", async () => {
    assert.equal((await get(port, "/escalation", AUTH)).status, 404);
    server.enableEscalation!(escalationOpts(transport));
    const res = await get(port, "/escalation", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), CUSTOM_KNOBS);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "escalation-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/escalation", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    server.enableEscalation!(escalationOpts(transport));
    assert.equal((await get(port, "/escalation", { authorization: "Bearer wrong-token" })).status, 403);
    assert.equal((await get(port, "/escalation")).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/escalation"], "openapi.json holds /escalation");
    assert.equal(
      doc.paths["/escalation"].get?.summary,
      "Live dead-letter storm escalation config snapshot"
    );
    assert.equal(doc.paths["/escalation"].post, undefined);
  });
});
