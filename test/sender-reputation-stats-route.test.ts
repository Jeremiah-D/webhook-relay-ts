import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import {
  SenderReputationTracker,
  type SenderReputationMetricsInput,
} from "../src/reputation.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "sender-reputation-stats-route-relay-key";
const OPERATOR = "op-sender-reputation-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
// One signature failure at a 70-point penalty drops the anonymous
// sender to ~30, below the 40 low threshold: degraded, one downgrade.
// The day-long half-life keeps decay negligible during the test.
const KNOBS = {
  halfLifeMs: 86_400_000,
  lowThreshold: 40,
  highThreshold: 70,
  verifyFailurePenalty: 70,
  rateLimitPenalty: 5,
  schemaViolationPenalty: 10,
};

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
  server.closeAllConnections();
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

describe("WR-673 GET /sender-reputation-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "sender-reputation-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: FORWARD,
      auditLog: audit,
      operatorToken: OPERATOR,
      sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      senderReputation: { ...KNOBS },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  async function fetchRows(port: number): Promise<SenderReputationMetricsInput[]> {
    const res = await get(port, "/sender-reputation-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as SenderReputationMetricsInput[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  // One bad-signature intake: 401 plus the verify-failure penalty
  // against the anonymous sender.
  async function seedBadSignature(port: number): Promise<SenderReputationMetricsInput[]> {
    const body = Buffer.from(JSON.stringify({ ok: true }));
    const res = await request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(body, "not-the-relay-key"),
        "content-type": "application/json",
      },
      body
    );
    assert.equal(res.status, 401);
    return fetchRows(port);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/sender-reputation-stats");
    assert.ok(entry, "registry holds /sender-reputation-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("metricsSnapshot() keeps first-seen order and a read triggers no transition", () => {
    let now = 1_000_000;
    const t = new SenderReputationTracker({ ...KNOBS, now: () => now });
    assert.deepEqual(t.metricsSnapshot(), []);
    assert.equal(t.renderMetrics(), "");
    t.recordPenalty("key-b", "rate_limit");
    const crossing = t.recordPenalty("key-a", "verify_failure");
    assert.equal(crossing?.kind, "downgraded");
    const rows = t.metricsSnapshot();
    assert.deepEqual(
      rows.map((r) => [r.key, r.degraded, r.downgrades]),
      [
        ["key-b", false, 0],
        ["key-a", true, 1],
      ]
    );
    assert.ok(Math.abs(rows[0].score - 95) < 1e-9);
    assert.ok(Math.abs(rows[1].score - 30) < 1e-9);
    const out = t.renderMetrics();
    assert.ok(out.indexOf("key-b") < out.indexOf("key-a"), "render order matches rows");
    // Two half-lives of quiet: the decayed score climbs above the high
    // threshold, but the snapshot read alone must not flip the latch —
    // only observe()/recordPenalty() report the upgrade transition.
    now += 2 * KNOBS.halfLifeMs;
    const recovered = t.metricsSnapshot();
    assert.ok(recovered[1].score > KNOBS.highThreshold);
    assert.equal(recovered[1].degraded, true, "read does not upgrade");
    assert.equal(t.observe("key-a").transition?.kind, "upgraded");
    assert.equal(t.metricsSnapshot()[1].degraded, false);
  });

  it("answers 200 [] while configured with no sender tracked yet", async () => {
    const made = await relay();
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("404s with the WR-544 wording when sender reputation is not configured", async () => {
    const made = await relay({ senderReputation: undefined });
    const res = await get(made.port, "/sender-reputation-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "sender reputation is not configured",
    });
  });

  it("answers immediately after a live reviseSenderReputation enable", async () => {
    const made = await relay({ senderReputation: undefined });
    assert.equal((await get(made.port, "/sender-reputation-stats", AUTH)).status, 404);
    made.server.reviseSenderReputation!({ verifyFailurePenalty: 70 });
    assert.deepEqual(await fetchRows(made.port), []);
    const rows = await seedBadSignature(made.port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].key, "anonymous");
    assert.equal(rows[0].degraded, true);
    assert.equal(rows[0].downgrades, 1);
  });

  it("returns the anonymous row after a bad-signature intake", async () => {
    const made = await relay();
    const rows = await seedBadSignature(made.port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].key, "anonymous");
    assert.ok(rows[0].score > 29 && rows[0].score < 31, `score ${rows[0].score}`);
    assert.equal(rows[0].degraded, true);
    assert.equal(rows[0].downgrades, 1);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay();
    const expected = await seedBadSignature(made.port);
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      const rows = await fetchRows(made.port);
      assert.equal(rows.length, expected.length);
      assert.equal(rows[0].key, expected[0].key);
      assert.equal(rows[0].degraded, expected[0].degraded);
      assert.equal(rows[0].downgrades, expected[0].downgrades);
    }
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "reads record no audit event"
    );
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes key id, score, latch, and downgrades only: no knobs or keys", async () => {
    const made = await relay();
    await seedBadSignature(made.port);
    const res = await get(made.port, "/sender-reputation-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("verifyFailurePenalty"), "no config knobs");
    assert.ok(!res.text.includes("halfLifeMs"), "no config knobs");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as SenderReputationMetricsInput[]) {
      assert.deepEqual(Object.keys(row).sort(), [
        "degraded",
        "downgrades",
        "key",
        "score",
      ]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay();
    await seedBadSignature(made.port);
    const plain = await get(made.port, "/sender-reputation-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/sender-reputation-stats?key=anonymous&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    // The score decays between reads, so compare the stable fields.
    const plainRows = JSON.parse(plain.text) as SenderReputationMetricsInput[];
    const queryRows = JSON.parse(withQuery.text) as SenderReputationMetricsInput[];
    assert.equal(queryRows.length, plainRows.length);
    assert.equal(queryRows[0].key, plainRows[0].key);
    assert.equal(queryRows[0].degraded, plainRows[0].degraded);
    assert.equal(queryRows[0].downgrades, plainRows[0].downgrades);
    assert.ok(Math.abs(queryRows[0].score - plainRows[0].score) < 0.01);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/sender-reputation-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/sender-reputation-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/sender-reputation-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/sender-reputation-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/sender-reputation-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay();
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/sender-reputation-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/sender-reputation-stats"].get?.summary,
      "Per-sender reputation score rows"
    );
    assert.equal(doc.paths["/sender-reputation-stats"].post, undefined);
  });
});
