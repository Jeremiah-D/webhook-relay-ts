import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { QuotaStats, Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "quota-stats-route-relay-key";
const OPERATOR = "op-quota-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const EP = "http://127.0.0.1:9956/hook";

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

let hookSeq = 0;
async function postHook(port: number, opts: { tenant?: string } = {}) {
  hookSeq += 1;
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", seq: hookSeq }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(opts.tenant ? { "x-tenant-id": opts.tenant } : {}),
    },
    raw
  );
  assert.equal(res.status, 202);
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
  attempts: () => number;
}

/**
 * A relay with a 1-per-minute endpoint quota (one token in the bucket,
 * so the second dispatch to the same endpoint is delayed), unless
 * `quota: false` leaves quotas unconfigured.
 */
async function spawn(opts: {
  operatorToken?: string;
  quota?: boolean;
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "quota-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let attempts = 0;
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      attempts += 1;
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      random: () => 0,
      ...(opts.quota === false
        ? {}
        : { quota: { deliveriesPerMinute: 1 } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, port, audit, attempts: () => attempts };
}

async function fetchStats(port: number): Promise<QuotaStats[]> {
  const res = await get(port, "/quota-stats", AUTH);
  assert.equal(res.status, 200);
  const body = JSON.parse(res.text) as { stats: QuotaStats[] };
  assert.deepEqual(Object.keys(body), ["stats"]);
  return body.stats;
}

async function waitForStats(
  port: number,
  cond: (rows: QuotaStats[]) => boolean,
  what: string
): Promise<QuotaStats[]> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await fetchStats(port);
    if (cond(rows)) return rows;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; last rows ${JSON.stringify(rows)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-656 GET /quota-stats operator route", () => {
  let ctx: Spawned;
  const extraServers: Server[] = [];

  beforeEach(async () => {
    ctx = await spawn({ operatorToken: OPERATOR });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    while (extraServers.length > 0) {
      await stop(extraServers.pop()!);
    }
  });

  async function spawnTracked(
    opts: Parameters<typeof spawn>[0]
  ): Promise<Spawned> {
    const made = await spawn(opts);
    extraServers.push(made.server as unknown as Server);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/quota-stats");
    assert.ok(entry, "registry holds /quota-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("reads { stats: [] } with no 404 when quotas are not configured", async () => {
    const made = await spawnTracked({ operatorToken: OPERATOR, quota: false });
    assert.equal(made.server.getEndpointQuota, undefined);
    await postHook(made.port);
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.attempts() < 2 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(made.attempts(), 2, "unlimited: both dispatches went through");
    const res = await get(made.port, "/quota-stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("reads { stats: [] } when configured but never exhausted", async () => {
    assert.deepEqual(await fetchStats(ctx.port), []);
    await postHook(ctx.port);
    const deadline = Date.now() + 5000;
    while (ctx.attempts() < 1 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(ctx.attempts(), 1, "the one dispatch fit the budget");
    assert.deepEqual(await fetchStats(ctx.port), []);
  });

  it("shows the delayed row once the budget is exhausted (default tenant, no tenant key)", async () => {
    await postHook(ctx.port);
    await postHook(ctx.port);
    const rows = await waitForStats(
      ctx.port,
      (r) => r.length === 1 && r[0].delayed === 1,
      "one quota-delayed attempt"
    );
    assert.deepEqual(rows, [{ endpoint: EP, delayed: 1 }]);
    assert.ok(!("tenant" in rows[0]), "default-tenant row omits tenant");
    assert.equal(ctx.attempts(), 1, "the delayed attempt has not dispatched");
  });

  it("carries tenant only on tenant-scoped rows", async () => {
    await postHook(ctx.port);
    await postHook(ctx.port);
    await postHook(ctx.port, { tenant: "acme" });
    await postHook(ctx.port, { tenant: "acme" });
    const rows = await waitForStats(
      ctx.port,
      (r) => r.length === 2 && r.every((row) => row.delayed === 1),
      "default and acme rows both delayed once"
    );
    const byTenant = new Map(rows.map((r) => [r.tenant, r]));
    assert.deepEqual(byTenant.get(undefined), { endpoint: EP, delayed: 1 });
    assert.deepEqual(byTenant.get("acme"), {
      endpoint: EP,
      tenant: "acme",
      delayed: 1,
    });
    assert.equal(ctx.attempts(), 2, "one dispatch per tenant fit the budget");
  });

  it("is read-only: reading dispatches nothing, consumes no token, resets nothing", async () => {
    await postHook(ctx.port);
    await postHook(ctx.port);
    const first = await waitForStats(
      ctx.port,
      (r) => r.length === 1 && r[0].delayed === 1,
      "one quota-delayed attempt"
    );
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal(ctx.attempts(), 1, "reads never dispatch");
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("exposes counters only: no limit, no override state, no signing key", async () => {
    await postHook(ctx.port);
    await postHook(ctx.port);
    await waitForStats(
      ctx.port,
      (r) => r.length === 1,
      "one quota-delayed attempt"
    );
    const res = await get(ctx.port, "/quota-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("limit"), "no limit (stays on /endpoint-quota-config)");
    assert.ok(!res.text.includes("hasOverride"), "no override state");
    assert.ok(!res.text.includes("deliveriesPerMinute"), "no quota config");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const plain = await get(ctx.port, "/quota-stats", AUTH);
    const withQuery = await get(
      ctx.port,
      `/quota-stats?endpoint=${encodeURIComponent(EP)}&tenant=acme&foo=bar`,
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await spawnTracked({});
    assert.equal((await get(made.port, "/quota-stats", AUTH)).status, 404);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/quota-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/quota-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/quota-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/quota-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/quota-stats"], "openapi.json holds /quota-stats");
    assert.equal(
      doc.paths["/quota-stats"].get?.summary,
      "Live per-endpoint quota delay counters"
    );
    assert.equal(doc.paths["/quota-stats"].post, undefined);
  });
});
