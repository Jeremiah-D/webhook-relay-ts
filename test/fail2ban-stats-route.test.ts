import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { Fail2BanMetrics, type Fail2BanBlockedRow } from "../src/fail2ban.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "fail2ban-stats-route-relay-key";
const OPERATOR = "op-fail2ban-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
// Two consecutive auth failures arm the ban; the ban then outlives the
// test, so further intakes from this IP are blocked 403s.
const KNOBS = { maxConsecutiveFailures: 2, banDurationMs: 60_000 };

interface StatsBody {
  stats: Fail2BanBlockedRow[];
  banActivations: number;
}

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

describe("WR-674 GET /fail2ban-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "fail2ban-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: FORWARD,
      auditLog: audit,
      operatorToken: OPERATOR,
      sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      fail2ban: { ...KNOBS },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  async function fetchStats(port: number): Promise<StatsBody> {
    const res = await get(port, "/fail2ban-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.ok(Array.isArray(body.stats), "stats row array");
    assert.equal(typeof body.banActivations, "number");
    return body;
  }

  // One bad-signature intake: 401 while unbanned (counts toward the
  // ban), 403 once the IP is banned (counts as blocked).
  async function badSignature(port: number, path = "/hook"): Promise<number> {
    const body = Buffer.from(JSON.stringify({ ok: true }));
    const res = await request(
      port,
      path,
      "POST",
      {
        "x-signature": signSha256(body, "not-the-relay-key"),
        "content-type": "application/json",
      },
      body
    );
    return res.status;
  }

  // Arm the ban with two failures, then take three blocked hits:
  // /hook twice and /other-hook once, in that first-seen order.
  async function seedBanAndBlocked(port: number): Promise<StatsBody> {
    assert.equal(await badSignature(port), 401);
    assert.equal(await badSignature(port), 401);
    assert.equal(await badSignature(port), 403);
    assert.equal(await badSignature(port, "/other-hook"), 403);
    assert.equal(await badSignature(port), 403);
    return fetchStats(port);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/fail2ban-stats");
    assert.ok(entry, "registry holds /fail2ban-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("series() keeps first-seen order and render() prints the same rows", () => {
    const m = new Fail2BanMetrics();
    assert.deepEqual(m.series(), []);
    assert.equal(m.getBanActivations(), 0);
    assert.equal(m.render(), "");
    m.recordBlocked("/hook");
    m.recordBlocked("/other-hook");
    m.recordBlocked("/hook");
    m.recordBan();
    assert.deepEqual(m.series(), [
      { endpoint: "/hook", blocked: 2 },
      { endpoint: "/other-hook", blocked: 1 },
    ]);
    assert.equal(m.getBanActivations(), 1);
    assert.equal(
      m.render(),
      "# HELP relay_inbound_ip_banned_total Inbound webhook requests rejected because the sender IP is fail2ban-banned, by endpoint path.\n" +
        "# TYPE relay_inbound_ip_banned_total counter\n" +
        'relay_inbound_ip_banned_total{endpoint="/hook"} 2\n' +
        'relay_inbound_ip_banned_total{endpoint="/other-hook"} 1\n' +
        "# HELP relay_inbound_ip_ban_activations_total Sender-IP bans activated by consecutive inbound auth failures.\n" +
        "# TYPE relay_inbound_ip_ban_activations_total counter\n" +
        "relay_inbound_ip_ban_activations_total 1\n"
    );
    // Returned rows are copies: mutating one records nothing.
    m.series()[0].blocked = 99;
    assert.equal(m.series()[0].blocked, 2);
  });

  it("answers 200 empty counters while configured with no ban yet", async () => {
    const made = await relay();
    assert.deepEqual(await fetchStats(made.port), { stats: [], banActivations: 0 });
  });

  it("answers 200 empty counters when fail2ban is not configured (no 404 state)", async () => {
    const made = await relay({ fail2ban: undefined });
    assert.deepEqual(await fetchStats(made.port), { stats: [], banActivations: 0 });
    // Contrast: the config read-back does 404 while unconfigured.
    assert.equal((await get(made.port, "/fail2ban-config", AUTH)).status, 404);
  });

  it("returns blocked rows and the activation total after a ban", async () => {
    const made = await relay();
    assert.deepEqual(await seedBanAndBlocked(made.port), {
      stats: [
        { endpoint: "/hook", blocked: 2 },
        { endpoint: "/other-hook", blocked: 1 },
      ],
      banActivations: 1,
    });
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay();
    const expected = await seedBanAndBlocked(made.port);
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), expected);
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

  it("exposes endpoint paths and counts only: no IP, thresholds, or keys", async () => {
    const made = await relay();
    await seedBanAndBlocked(made.port);
    const res = await get(made.port, "/fail2ban-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("127.0.0.1"), "no sender IP");
    assert.ok(!res.text.includes("maxConsecutiveFailures"), "no thresholds");
    assert.ok(!res.text.includes("banDurationMs"), "no thresholds");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(Object.keys(body).sort(), ["banActivations", "stats"]);
    for (const row of body.stats) {
      assert.deepEqual(Object.keys(row).sort(), ["blocked", "endpoint"]);
    }
  });

  it("ignores query parameters (no 400 state)", async () => {
    const made = await relay();
    const expected = await seedBanAndBlocked(made.port);
    const res = await get(made.port, "/fail2ban-stats?endpoint=/hook&foo=bar", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), expected);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/fail2ban-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/fail2ban-stats", { ["author" + "ization"]: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/fail2ban-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/fail2ban-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/fail2ban-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/fail2ban-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/fail2ban-stats"].get?.summary,
      "Cumulative fail2ban blocked and activation counters"
    );
    assert.equal(doc.paths["/fail2ban-stats"].post, undefined);
  });
});
