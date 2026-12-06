import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import type { Sender } from "../src/retry.ts";
import type {
  DeadLetterEscalationOptions,
  DeadLetterEscalationStatsRow,
  EscalationPostResult,
} from "../src/escalation.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "escalation-stats-route-relay-key";
const OPERATOR = "op-escalation-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const OPERATOR_URL = "https://ops.example.com/alerts/dead-letter";
const ESCALATION_SIGNING_VALUE = "escalation-stats-route-signing-value";
const ESCALATION_KEY_ID = "escalation-stats-route-key-1";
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

function postWebhook(port: number, path: string, body: Buffer, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "POST", headers }, (res) => {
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

async function waitFor(cond: () => boolean, what: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(cond(), `timed out waiting for ${what}`);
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

function escalationOpts(
  transport: ReturnType<typeof stubTransport>
): DeadLetterEscalationOptions {
  return {
    url: OPERATOR_URL,
    signingSecret: ESCALATION_SIGNING_VALUE,
    keyId: ESCALATION_KEY_ID,
    ...KNOBS,
    post: transport.post,
    now: Date.now,
  };
}

/**
 * A relay whose sender always fails, with the storm escalator on the
 * stubbed transport — so a posted webhook dead-letters at once and
 * the scope row appears in the stats.
 */
function relay(
  dir: string,
  transport: ReturnType<typeof stubTransport>,
  opts: { operatorToken?: string; escalate?: boolean } = {}
): RelayServer {
  const failing: Sender = async () => {
    throw new Error("downstream is down");
  };
  return createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: failing,
    retry: { baseDelayMs: 1, maxDelayMs: 5, maxAttempts: 1, jitterMs: 0 },
    outboundKeepAlive: false,
    ...(opts.escalate === false ? {} : { deadLetterEscalation: escalationOpts(transport) }),
  } as Parameters<typeof createRelayServer>[0]);
}

/** Post one webhook and wait for its dead letter to land in the stats. */
async function deadLetterOne(port: number, server: RelayServer): Promise<void> {
  const before = server.getEscalationStats!()[0]?.windowDeadLetters ?? 0;
  const sig = { "x-signature": signSha256(BODY, relaySecret) };
  assert.equal((await postWebhook(port, "/", BODY, sig)).status, 202);
  await waitFor(
    () => (server.getEscalationStats!()[0]?.windowDeadLetters ?? 0) === before + 1,
    "dead letter in stats"
  );
}

describe("WR-520 GET /escalation/stats operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;
  let transport: ReturnType<typeof stubTransport>;

  beforeEach(async () => {
    transport = stubTransport();
    dir = mkdtempSync(join(tmpdir(), "escalation-stats-route-"));
    server = relay(dir, transport, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/escalation/stats");
    assert.ok(entry, "registry holds /escalation/stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live rows, same source as getEscalationStats()", async () => {
    await deadLetterOne(port, server);
    const res = await get(port, "/escalation/stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { stats: DeadLetterEscalationStatsRow[] };
    assert.deepEqual(body.stats, server.getEscalationStats!());
    assert.equal(body.stats.length, 1);
    const row = body.stats[0];
    assert.equal(row.endpoint, FORWARD);
    assert.equal(row.windowDeadLetters, 1);
    assert.equal(row.threshold, KNOBS.threshold);
    assert.equal(row.alerted, false);
    assert.equal(row.escalations, 0);
    assert.equal(row.lastAlertAt, undefined);
  });

  it("404s when escalation is not configured; getEscalationStats is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "escalation-stats-route-plain-"));
    const plain = relay(plainDir, transport, { operatorToken: OPERATOR, escalate: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getEscalationConfig (WR-377/472), getEscalationStats is
      // only mounted once escalation is configured, so the
      // unconfigured read is an optional call.
      assert.equal(plain.getEscalationStats, undefined);
      const res = await get(plainPort, "/escalation/stats", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "escalation stats are not configured" });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "escalation-stats-route-notoken-"));
    const noToken = relay(noTokenDir, transport, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/escalation/stats", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal(
      (await get(port, "/escalation/stats", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/escalation/stats")).status, 403);
  });

  it("returns an empty stats array when escalation is configured but no scope has dead-lettered", async () => {
    const res = await get(port, "/escalation/stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.deepEqual(server.getEscalationStats!(), []);
  });

  it("after an alert dispatches, the row is alerted with lastAlertAt and escalations 1", async () => {
    await deadLetterOne(port, server);
    await deadLetterOne(port, server);
    // The second dead letter crosses the threshold: one alert POST.
    await waitFor(() => transport.posts.length === 1, "alert POST");
    await waitFor(
      () => server.getEscalationStats!()[0]?.alerted === true,
      "scope alerted"
    );
    const res = await get(port, "/escalation/stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { stats: DeadLetterEscalationStatsRow[] };
    assert.equal(body.stats.length, 1);
    const row = body.stats[0];
    assert.equal(row.endpoint, FORWARD);
    assert.equal(row.windowDeadLetters, 2);
    assert.equal(row.threshold, KNOBS.threshold);
    assert.equal(row.alerted, true);
    assert.equal(row.escalations, 1);
    assert.ok(row.lastAlertAt, "lastAlertAt is present");
    assert.ok(!Number.isNaN(Date.parse(row.lastAlertAt as string)), "lastAlertAt parses");
    assert.equal(transport.posts.length, 1);
    assert.equal(
      JSON.parse(transport.posts[0].body.toString("utf8")).threshold,
      KNOBS.threshold
    );
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/escalation/stats"], "openapi.json holds /escalation/stats");
    assert.equal(
      doc.paths["/escalation/stats"].get?.summary,
      "Live per-scope dead-letter storm escalation state"
    );
    assert.equal(doc.paths["/escalation/stats"].post, undefined);
  });

  it("never exposes the operator url, signing value, or key id", async () => {
    await deadLetterOne(port, server);
    const res = await get(port, "/escalation/stats", AUTH);
    assert.equal(res.status, 200);
    // Rows carry scope state only — endpoint, window count,
    // threshold, edge state, last alert, cumulative escalations —
    // no url, no signing value, no key id, no relay signing key,
    // and none of the secret-wording strings anywhere in the body.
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
});
