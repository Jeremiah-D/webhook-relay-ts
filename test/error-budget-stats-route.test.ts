import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { ErrorBudgetMonitor, type ErrorBudgetStatsRow } from "../src/error-budget.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "error-budget-stats-route-relay-key";
const OPERATOR = "op-error-budget-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
// One failed attempt at a 50% budget burns at exactly 2.0 and, with
// minEvents 1 and threshold 1, latches the alert episode open.
const KNOBS = {
  fastWindowMs: 60_000,
  slowWindowMs: 120_000,
  budgetErrorRate: 0.5,
  alertThreshold: 1,
  minEvents: 1,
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

describe("WR-672 GET /error-budget-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "error-budget-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: FORWARD,
      auditLog: audit,
      operatorToken: OPERATOR,
      // Every delivery fails (a throwing sender is the failed-attempt
      // signal), so one intake records one failed outcome.
      sender: async () => {
        throw new Error("downstream down");
      },
      retry: {
        baseDelayMs: 5,
        maxDelayMs: 10,
        maxAttempts: 1,
        jitterMs: 0,
        errorBudget: { ...KNOBS },
      },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  async function fetchRows(port: number): Promise<ErrorBudgetStatsRow[]> {
    const res = await get(port, "/error-budget-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as ErrorBudgetStatsRow[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  // Post one signed intake and wait for its failed outcome to land.
  async function seedFailure(port: number): Promise<ErrorBudgetStatsRow[]> {
    const body = Buffer.from(JSON.stringify({ ok: true }));
    const res = await request(
      port,
      "/hook",
      "POST",
      { "x-signature": signSha256(body, relayKey), "content-type": "application/json" },
      body
    );
    assert.equal(res.status, 202);
    for (let i = 0; i < 100; i++) {
      const rows = await fetchRows(port);
      if (rows.length > 0) return rows;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.fail("failed outcome never reached the error-budget monitor");
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/error-budget-stats");
    assert.ok(entry, "registry holds /error-budget-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("ErrorBudgetMonitor.series() keeps first-seen order and render() derives from it", () => {
    let now = 1_000_000;
    const m = new ErrorBudgetMonitor({ ...KNOBS, now: () => now });
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
    m.recordOutcome("https://b.example/hook", true);
    m.recordOutcome("https://a.example/hook", false);
    m.recordOutcome("https://b.example/hook", false);
    // b: 1 of 2 failed at a 50% budget -> burn 1, not over threshold 1.
    // a: 1 of 1 failed -> burn 2, episode latched.
    assert.deepEqual(m.series(), [
      { endpoint: "https://b.example/hook", burnRatio: 1, alerting: false },
      { endpoint: "https://a.example/hook", burnRatio: 2, alerting: true },
    ]);
    const out = m.render();
    assert.match(
      out,
      /relay_error_budget_burn_ratio\{endpoint="https:\/\/a\.example\/hook"\} 2/
    );
    assert.ok(
      out.indexOf("b.example") < out.indexOf("a.example"),
      "render order matches series order"
    );
    // Past the fast window but inside the slow one: burnRatio reads 0
    // (the gauged value) while the latch stays as recorded.
    now += KNOBS.fastWindowMs + 1;
    assert.deepEqual(m.series(), [
      { endpoint: "https://b.example/hook", burnRatio: 0, alerting: false },
      { endpoint: "https://a.example/hook", burnRatio: 0, alerting: true },
    ]);
    // Past the slow window the rows age out entirely.
    now += KNOBS.slowWindowMs;
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
  });

  it("answers 200 [] while configured with no outcomes yet", async () => {
    const made = await relay();
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("404s with the WR-528 wording when the error budget is not configured", async () => {
    const made = await relay({
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
    });
    const res = await get(made.port, "/error-budget-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "error budget is not configured",
    });
  });

  it("reports a real failed delivery: burn ratio and latched alert", async () => {
    const made = await relay();
    const rows = await seedFailure(made.port);
    assert.deepEqual(rows, [{ endpoint: FORWARD, burnRatio: 2, alerting: true }]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay();
    const expected = await seedFailure(made.port);
    // Let the seed delivery's async audit entries land before the
    // snapshot, so only the reads below could grow the log.
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), expected);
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

  it("exposes endpoint, burn ratio, and latch only: no knobs or keys", async () => {
    const made = await relay();
    await seedFailure(made.port);
    const res = await get(made.port, "/error-budget-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("budgetErrorRate"), "no config knobs");
    assert.ok(!res.text.includes("fastWindowMs"), "no config knobs");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as ErrorBudgetStatsRow[]) {
      assert.deepEqual(Object.keys(row).sort(), ["alerting", "burnRatio", "endpoint"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay();
    await seedFailure(made.port);
    const plain = await get(made.port, "/error-budget-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/error-budget-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/error-budget-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/error-budget-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/error-budget-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/error-budget-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/error-budget-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/error-budget-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/error-budget-stats"].get?.summary,
      "Per-endpoint error budget burn rows"
    );
    assert.equal(doc.paths["/error-budget-stats"].post, undefined);
  });
});
