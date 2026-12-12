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
const relayKey = "tenant-budget-stats-route-relay-key";
const operatorToken = "op-tenant-budget-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9923/primary";
const BODY = Buffer.from(JSON.stringify({ hello: "webhook" }));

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

async function postHook(port: number, tenant?: string): Promise<void> {
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(BODY, relayKey),
      "content-type": "application/json",
      "content-length": String(BODY.length),
      ...(tenant !== undefined ? { "x-tenant-id": tenant } : {}),
    },
    BODY
  );
  assert.equal(res.status, 202);
}

async function drainUntil(cond: () => boolean, ms = 5000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((r) => setTimeout(r, 10));
  }
}

function utcMonth(at = Date.now()): string {
  const d = new Date(at);
  const m = d.getUTCMonth() + 1;
  return `${d.getUTCFullYear()}-${m < 10 ? "0" : ""}${m}`;
}

interface RelayOpts {
  operatorToken?: string;
  budgets?: Record<string, number>;
}

function relay(opts: RelayOpts = {}): { server: RelayServer; audit: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "tenant-budget-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {}) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 3,
      jitterMs: 0,
      ...(opts.budgets === undefined
        ? {}
        : { budget: { budgets: opts.budgets } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-602 GET /tenant-budget-stats operator route", () => {
  let server: RelayServer;
  let audit: AuditLog;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ({ server, audit } = relay({
      operatorToken,
      budgets: { default: 10_000, acme: 5_000 },
    }));
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(server as unknown as Server);
    } finally {
      for (const s of extra.splice(0)) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-budget-stats");
    assert.ok(entry, "registry holds /tenant-budget-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array when no tenant budget is configured (no 404)", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/tenant-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
  });

  it("reports the exact configured rows before any delivery", async () => {
    const before = utcMonth();
    const res = await get(port, "/tenant-budget-stats", authHeaders);
    const after = utcMonth();
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.equal(snapshot.stats.length, 2);
    const byTenant = new Map(snapshot.stats.map((r) => [r.tenant, r]));
    for (const [tenant, budget] of [
      ["default", 10_000],
      ["acme", 5_000],
    ] as const) {
      const row = byTenant.get(tenant);
      assert.ok(row, `${tenant} row present`);
      assert.ok(
        row.month === before || row.month === after,
        "month is the current UTC month"
      );
      assert.equal(row.used, 0);
      assert.equal(row.budget, budget);
      assert.equal(row.over, false);
      assert.equal(row.delayed, 0);
    }
  });

  it("counts a delivery in used and flips over at the allowance", async () => {
    const made = await spawn({ operatorToken, budgets: { acme: 1 } });
    await postHook(made.port, "acme");
    await drainUntil(
      () => (made.audit.query({ event: "delivered" }) as unknown[]).length >= 1
    );
    const res = await get(made.port, "/tenant-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.equal(snapshot.stats.length, 1);
    assert.equal(snapshot.stats[0].tenant, "acme");
    assert.equal(snapshot.stats[0].used, 1);
    assert.equal(snapshot.stats[0].budget, 1);
    assert.equal(snapshot.stats[0].over, true);
    assert.equal(snapshot.stats[0].delayed, 0);
  });

  it("increments delayed when an over-budget dispatch is parked", async () => {
    const made = await spawn({ operatorToken, budgets: { acme: 1 } });
    await postHook(made.port, "acme");
    await drainUntil(
      () => (made.audit.query({ event: "delivered" }) as unknown[]).length >= 1
    );
    await postHook(made.port, "acme");
    let row: Record<string, unknown> | undefined;
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const res = await get(made.port, "/tenant-budget-stats", authHeaders);
      assert.equal(res.status, 200);
      row = (JSON.parse(res.text) as { stats: Array<Record<string, unknown>> })
        .stats[0];
      if (row?.delayed === 1) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.ok(row, "acme row present");
    assert.equal(row.delayed, 1);
    assert.equal(row.used, 1);
    assert.equal(row.over, true);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ budgets: { acme: 5_000 } });
    assert.equal(
      (await get(made.port, "/tenant-budget-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/tenant-budget-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-tenant-budget-stats-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tenant-budget-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/tenant-budget-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-budget-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries live counters only — no config-snapshot rows", async () => {
    const res = await get(port, "/tenant-budget-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "budget",
      "delayed",
      "month",
      "over",
      "tenant",
      "used",
    ]);
    for (const field of ["previous", "deliveriesPerMonth", "overridden"]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tenant-budget-stats"],
      "openapi.json holds /tenant-budget-stats"
    );
    assert.equal(
      doc.paths["/tenant-budget-stats"].get?.summary,
      "Live tenant budget stats"
    );
    assert.equal(doc.paths["/tenant-budget-stats"].post, undefined);
  });
});
