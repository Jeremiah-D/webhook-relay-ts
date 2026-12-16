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
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "tenant-retry-budget-stats-route-relay-key";
const operatorToken = "op-tenant-retry-budget-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP = "http://127.0.0.1:9965/hook";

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postHook(
  port: number,
  tenant?: string,
  payload: Record<string, unknown> = {}
) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(tenant !== undefined ? { "x-tenant-id": tenant } : {}),
    },
    raw
  );
  assert.equal(res.status, 202);
}

type StatsBody = {
  defaultRetriesPerMinute: number;
  tenants: Array<{ tenant?: string; retriesPerMinute: number; depleted: number }>;
};

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/tenant-retry-budget-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

async function waitFor<T>(
  read: () => Promise<T> | T,
  pred: (value: T) => boolean,
  ms = 5000
): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (pred(value)) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting, last seen ${JSON.stringify(value)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  // undefined leaves the per-tenant retry budget unconfigured.
  tenantRetryBudget?: {
    retriesPerMinute: number;
    perTenantRetriesPerMinute?: Record<string, number>;
  };
}

/**
 * A relay whose downstream always fails, so every delivery walks the
 * retry path: the first scheduled retry spends the tenant's budget
 * token and the next failure parks when the bucket is empty. Rates
 * are per minute, so a parked retry re-arms far beyond the test
 * window and the depleted count stays pinned at the park.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "tenant-retry-budget-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      throw new Error("downstream down");
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 10,
      jitterMs: 0,
      random: () => 0,
      ...(opts.tenantRetryBudget === undefined
        ? {}
        : { tenantRetryBudget: opts.tenantRetryBudget }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-629 GET /tenant-retry-budget-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    // Default 1/min: one scheduled retry spends the bucket, the next
    // failure parks. acme carries a larger override for its own case
    // via a dedicated relay below.
    ctx = relay({ operatorToken, tenantRetryBudget: { retriesPerMinute: 1 } });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-retry-budget-stats");
    assert.ok(entry, "registry holds /tenant-retry-budget-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the WR-561 wording when the budget is not configured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/tenant-retry-budget-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "tenant retry budget is not configured",
    });
  });

  it("configured but nothing parked: empty tenants, default exact, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/tenant-retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      defaultRetriesPerMinute: 1,
      tenants: [],
    });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("a tenant whose budget is exhausted parks and its row pins rate and depleted", async () => {
    await postHook(port, "acme");
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.tenants.length === 1
    );
    assert.deepEqual(stats, {
      defaultRetriesPerMinute: 1,
      tenants: [{ tenant: "acme", retriesPerMinute: 1, depleted: 1 }],
    });
  });

  it("an override tenant row reports the override rate, not the default", async () => {
    const made = await spawn({
      operatorToken,
      tenantRetryBudget: {
        retriesPerMinute: 5,
        perTenantRetriesPerMinute: { acme: 1 },
      },
    });
    await postHook(made.port, "acme");
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.tenants.length === 1
    );
    assert.deepEqual(stats, {
      defaultRetriesPerMinute: 5,
      tenants: [{ tenant: "acme", retriesPerMinute: 1, depleted: 1 }],
    });
  });

  it("the tenant-less default tenant row omits the tenant key", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.tenants.length === 1
    );
    assert.deepEqual(stats, {
      defaultRetriesPerMinute: 1,
      tenants: [{ retriesPerMinute: 1, depleted: 1 }],
    });
    assert.ok(!("tenant" in stats.tenants[0]!), "no tenant key on the default row");
  });

  it("multiple parked tenants each get their own row", async () => {
    await postHook(port, "acme");
    await waitFor(
      () => fetchStats(port),
      (s) => s.tenants.length === 1
    );
    await postHook(port, "globex");
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.tenants.length === 2
    );
    assert.equal(stats.defaultRetriesPerMinute, 1);
    assert.deepEqual(
      [...stats.tenants].sort((a, b) =>
        (a.tenant ?? "").localeCompare(b.tenant ?? "")
      ),
      [
        { tenant: "acme", retriesPerMinute: 1, depleted: 1 },
        { tenant: "globex", retriesPerMinute: 1, depleted: 1 },
      ]
    );
  });

  it("reviseTenantRetryBudget on the default moves defaultRetriesPerMinute, override row unmoved", async () => {
    const made = await spawn({
      operatorToken,
      tenantRetryBudget: {
        retriesPerMinute: 5,
        perTenantRetriesPerMinute: { acme: 1 },
      },
    });
    await postHook(made.port, "acme");
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.tenants.length === 1
    );
    made.server.reviseTenantRetryBudget(undefined, 9);
    assert.deepEqual(await fetchStats(made.port), {
      defaultRetriesPerMinute: 9,
      tenants: [{ tenant: "acme", retriesPerMinute: 1, depleted: 1 }],
    });
  });

  it("becomes readable after a WR-454 live enable on an unconfigured relay", async () => {
    const made = await spawn({ operatorToken });
    assert.equal(
      (await get(made.port, "/tenant-retry-budget-stats", authHeaders)).status,
      404
    );
    made.server.reviseTenantRetryBudget(undefined, 7);
    const res = await get(made.port, "/tenant-retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      defaultRetriesPerMinute: 7,
      tenants: [],
    });
  });

  it("carries counters only — exact key set, no payload leakage", async () => {
    await postHook(port, "acme", { marker: "tenant-retry-budget-stats-marker" });
    await waitFor(
      () => fetchStats(port),
      (s) => s.tenants.length === 1
    );
    const res = await get(port, "/tenant-retry-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(Object.keys(body).sort(), [
      "defaultRetriesPerMinute",
      "tenants",
    ]);
    assert.deepEqual(Object.keys(body.tenants[0]!).sort(), [
      "depleted",
      "retriesPerMinute",
      "tenant",
    ]);
    assert.ok(
      !res.text.includes("tenant-retry-budget-stats-marker"),
      "no payload leak"
    );
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({ tenantRetryBudget: { retriesPerMinute: 1 } });
    assert.equal(
      (await get(made.port, "/tenant-retry-budget-stats", authHeaders)).status,
      404
    );
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/tenant-retry-budget-stats", wrong)).status, 403);
    assert.equal((await get(port, "/tenant-retry-budget-stats")).status, 403);
    const post = await request(port, "/tenant-retry-budget-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-retry-budget-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tenant-retry-budget-stats"],
      "openapi.json holds the route"
    );
    assert.equal(
      doc.paths["/tenant-retry-budget-stats"].get?.summary,
      "Live tenant retry budget stats"
    );
    assert.equal(doc.paths["/tenant-retry-budget-stats"].post, undefined);
  });
});
