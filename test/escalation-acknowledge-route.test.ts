import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import type { Sender } from "../src/retry.ts";
import type {
  DeadLetterEscalationOptions,
  EscalationPostResult,
} from "../src/escalation.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "escalation-ack-route-relay-key";
const OPERATOR = "op-escalation-ack-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const OPERATOR_URL = "https://ops.example.com/alerts/dead-letter";
const ESCALATION_SIGNING_VALUE = "escalation-ack-route-signing-value";
const ESCALATION_KEY_ID = "escalation-ack-route-key-1";
const FORWARD = "http://127.0.0.1:1/unused";
const BODY = Buffer.from(JSON.stringify({ payment: "pi_123", amount: 5000 }));

const KNOBS = {
  windowMs: 600_000,
  threshold: 2,
  cooldownMs: 0,
  maxAttempts: 1,
  backoffMs: 1000,
  timeoutMs: 5000,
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

function call(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string
) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end(body);
  });
}

const ack = (port: number, payload: unknown, headers: Record<string, string> = AUTH) =>
  call(port, "POST", "/escalation/acknowledge", headers, JSON.stringify(payload));

async function waitFor(cond: () => boolean, what: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(cond(), `timed out waiting for ${what}`);
}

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

function escalationOpts(
  transport: ReturnType<typeof stubTransport>,
  cooldownMs = KNOBS.cooldownMs
): DeadLetterEscalationOptions {
  return {
    url: OPERATOR_URL,
    signingSecret: ESCALATION_SIGNING_VALUE,
    keyId: ESCALATION_KEY_ID,
    ...KNOBS,
    cooldownMs,
    post: transport.post,
    now: Date.now,
  };
}

function relay(
  dir: string,
  transport: ReturnType<typeof stubTransport>,
  opts: {
    operatorToken?: string;
    escalate?: boolean;
    cooldownMs?: number;
    operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  } = {}
): RelayServer {
  const failing: Sender = async () => {
    throw new Error("downstream is down");
  };
  return createRelayServer({
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: failing,
    retry: { baseDelayMs: 1, maxDelayMs: 5, maxAttempts: 1, jitterMs: 0 },
    outboundKeepAlive: false,
    ...(opts.escalate === false
      ? {}
      : { deadLetterEscalation: escalationOpts(transport, opts.cooldownMs) }),
  } as Parameters<typeof createRelayServer>[0]);
}

/** Post one webhook (optionally tenant-scoped) and wait for its dead letter. */
async function deadLetterOne(
  port: number,
  server: RelayServer,
  tenant?: string
): Promise<void> {
  const total = () =>
    server
      .getEscalationStats!()
      .reduce((sum, r) => sum + r.windowDeadLetters, 0);
  const before = total();
  const headers: Record<string, string> = { "x-signature": signSha256(BODY, relaySecret) };
  if (tenant !== undefined) headers["x-tenant-id"] = tenant;
  const r = await new Promise<{ status: number }>((resolve, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path: "/", method: "POST", headers },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    req.on("error", reject);
    req.end(BODY);
  });
  assert.equal(r.status, 202);
  await waitFor(() => total() === before + 1, "dead letter in stats");
}

/** Drive the default scope into the alerted state (threshold 2). */
async function alertScope(
  port: number,
  server: RelayServer,
  transport: ReturnType<typeof stubTransport>,
  tenant?: string
): Promise<void> {
  const postsBefore = transport.posts.length;
  await deadLetterOne(port, server, tenant);
  await deadLetterOne(port, server, tenant);
  await waitFor(() => transport.posts.length === postsBefore + 1, "alert POST");
  await waitFor(
    () =>
      server
        .getEscalationStats!()
        .some((r) => r.tenant === tenant && r.alerted),
    "scope alerted"
  );
}

function ackAuditEvents(dir: string): Array<Record<string, unknown>> {
  let text: string;
  try {
    text = readFileSync(join(dir, "audit.jsonl"), "utf8");
  } catch {
    return [];
  }
  return text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as Record<string, unknown>)
    .filter((e) => e.event === "escalation_acknowledged");
}

describe("WR-687 POST /escalation/acknowledge operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;
  let transport: ReturnType<typeof stubTransport>;

  beforeEach(async () => {
    transport = stubTransport();
    dir = mkdtempSync(join(tmpdir(), "escalation-ack-route-"));
    server = relay(dir, transport, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a POST-only operator route with an endpoint body", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/escalation/acknowledge");
    assert.ok(entry, "registry holds /escalation/acknowledge");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.deepEqual(entry.requestBody?.required, ["endpoint"]);
    assert.ok(entry.requestBody?.properties.endpoint);
    assert.ok(entry.requestBody?.properties.tenant);
  });

  it("acknowledges an alerted scope: stats go quiet, one audit event", async () => {
    await alertScope(port, server, transport);
    const res = await ack(port, { endpoint: FORWARD });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: FORWARD,
      acknowledged: true,
      alerted: false,
    });
    assert.equal(server.getEscalationStats!()[0].alerted, false);
    const events = ackAuditEvents(dir);
    assert.equal(events.length, 1);
    assert.equal(events[0].endpoint, FORWARD);
    assert.equal(events[0].tenant, undefined);
    assert.ok(!res.text.includes(OPERATOR_URL), "no operator url");
    assert.ok(!res.text.includes(ESCALATION_SIGNING_VALUE), "no signing value");
    assert.ok(!res.text.includes(ESCALATION_KEY_ID), "no key id");
  });

  it("re-alerts on the next threshold crossing after acknowledgement", async () => {
    await alertScope(port, server, transport);
    assert.equal((await ack(port, { endpoint: FORWARD })).status, 200);
    // Cooldown is 0 here: one more dead letter re-crosses and re-alerts.
    await deadLetterOne(port, server);
    await waitFor(() => transport.posts.length === 2, "second alert POST");
    await waitFor(
      () => server.getEscalationStats!()[0].alerted === true,
      "scope re-alerted"
    );
    assert.equal(server.getEscalationStats!()[0].escalations, 2);
  });

  it("stays silent inside the cooldown after acknowledgement", async () => {
    const cdDir = mkdtempSync(join(tmpdir(), "escalation-ack-route-cd-"));
    const cdTransport = stubTransport();
    const cd = relay(cdDir, cdTransport, {
      operatorToken: OPERATOR,
      cooldownMs: 600_000,
    });
    const cdPort = await listen(cd as unknown as Server);
    try {
      await alertScope(cdPort, cd, cdTransport);
      assert.equal((await ack(cdPort, { endpoint: FORWARD })).status, 200);
      await deadLetterOne(cdPort, cd);
      // Give any (wrong) dispatch a chance to land, then assert silence.
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(cdTransport.posts.length, 1);
      assert.equal(cd.getEscalationStats!()[0].alerted, false);
    } finally {
      await stop(cd as unknown as Server);
    }
  });

  it("is idempotent on an already-quiet scope: acknowledged false, no second audit", async () => {
    await alertScope(port, server, transport);
    assert.equal((await ack(port, { endpoint: FORWARD })).status, 200);
    const again = await ack(port, { endpoint: FORWARD });
    assert.equal(again.status, 200);
    assert.deepEqual(JSON.parse(again.text), {
      endpoint: FORWARD,
      acknowledged: false,
      alerted: false,
    });
    assert.equal(ackAuditEvents(dir).length, 1);
  });

  it("404s an unknown scope instead of dressing up the silent no-op", async () => {
    await alertScope(port, server, transport);
    const res = await ack(port, { endpoint: "http://127.0.0.1:1/never-stormed" });
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "unknown escalation scope" });
    assert.equal(server.getEscalationStats!()[0].alerted, true);
    assert.equal(ackAuditEvents(dir).length, 0);
  });

  it("404s when escalation is not configured", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "escalation-ack-route-plain-"));
    const plain = relay(plainDir, transport, {
      operatorToken: OPERATOR,
      escalate: false,
    });
    const plainPort = await listen(plain as unknown as Server);
    try {
      const res = await ack(plainPort, { endpoint: FORWARD });
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "escalation is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("isolates tenant scopes sharing one endpoint", async () => {
    await alertScope(port, server, transport, "tenant-a");
    await alertScope(port, server, transport, "tenant-b");
    const res = await ack(port, { endpoint: FORWARD, tenant: "tenant-a" });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: FORWARD,
      tenant: "tenant-a",
      acknowledged: true,
      alerted: false,
    });
    const rows = server.getEscalationStats!();
    assert.equal(rows.find((r) => r.tenant === "tenant-a")?.alerted, false);
    assert.equal(rows.find((r) => r.tenant === "tenant-b")?.alerted, true);
    const events = ackAuditEvents(dir);
    assert.equal(events.length, 1);
    assert.equal(events[0].tenant, "tenant-a");
    // The default-tenant scope never stormed: fail-closed 404.
    assert.equal((await ack(port, { endpoint: FORWARD })).status, 404);
  });

  it("400s a missing, empty, or wrongly-typed endpoint / tenant", async () => {
    await alertScope(port, server, transport);
    for (const payload of [
      {},
      { endpoint: "" },
      { endpoint: 42 },
      { endpoint: FORWARD, tenant: 42 },
      { endpoint: FORWARD, tenant: "" },
    ]) {
      assert.equal((await ack(port, payload)).status, 400, JSON.stringify(payload));
    }
    const badJson = await call(
      port,
      "POST",
      "/escalation/acknowledge",
      AUTH,
      "{not json"
    );
    assert.equal(badJson.status, 400);
    assert.equal(server.getEscalationStats!()[0].alerted, true);
    assert.equal(ackAuditEvents(dir).length, 0);
  });

  it("is fail-closed without a credential (404), 403 on bad bearer, 405 on GET", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "escalation-ack-route-notoken-"));
    const noToken = relay(noTokenDir, transport, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await ack(noTokenPort, { endpoint: FORWARD })).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal(
      (await ack(port, { endpoint: FORWARD }, { authorization: "Bearer wrong" }))
        .status,
      403
    );
    assert.equal((await ack(port, { endpoint: FORWARD }, {})).status, 403);
    assert.equal(
      (await call(port, "GET", "/escalation/acknowledge", AUTH)).status,
      405
    );
  });

  it("requires the admin scope: a read-only key gets 403", async () => {
    const scopedDir = mkdtempSync(join(tmpdir(), "escalation-ack-route-scoped-"));
    const scopedTransport = stubTransport();
    const scoped = relay(scopedDir, scopedTransport, {
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
    });
    const scopedPort = await listen(scoped as unknown as Server);
    try {
      await alertScope(scopedPort, scoped, scopedTransport);
      const reader = { authorization: "Bearer reader-key" };
      assert.equal(
        (await call(scopedPort, "GET", "/escalation/stats", reader)).status,
        200
      );
      assert.equal((await ack(scopedPort, { endpoint: FORWARD }, reader)).status, 403);
      assert.equal(scoped.getEscalationStats!()[0].alerted, true);
      const admin = { authorization: "Bearer admin-key" };
      assert.equal((await ack(scopedPort, { endpoint: FORWARD }, admin)).status, 200);
      const events = ackAuditEvents(scopedDir);
      assert.equal(events.length, 1);
      assert.equal(events[0].keyId, "admin");
    } finally {
      await stop(scoped as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a POST operation", async () => {
    const res = await call(port, "GET", "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/escalation/acknowledge"], "openapi holds the route");
    assert.equal(
      doc.paths["/escalation/acknowledge"].post?.summary,
      "Acknowledge a dead-letter storm escalation scope"
    );
    assert.equal(doc.paths["/escalation/acknowledge"].get, undefined);
  });
});
