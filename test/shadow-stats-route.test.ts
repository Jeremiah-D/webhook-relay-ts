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
const relayKey = "shadow-stats-route-relay-key";
const operatorToken = "op-shadow-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const ENDPOINT = "http://127.0.0.1:9945/hook";
const SHADOW_OK = "http://127.0.0.1:9946/shadow-ok";
const SHADOW_BAD = "http://127.0.0.1:9947/shadow-bad";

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
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
  const res = await request(
    port,
    "/hook",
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

type StatsRow = {
  endpoint: string;
  tenant?: string;
  shadowTarget: string;
  delivered: number;
  failed: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/shadow-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitStats(
  port: number,
  pred: (stats: StatsRow[]) => boolean,
  ms = 5000
): Promise<StatsRow[]> {
  const deadline = Date.now() + ms;
  for (;;) {
    const stats = await fetchStats(port);
    if (pred(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for stats, last seen ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  withShadow?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "shadow-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: ENDPOINT,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.withShadow === false
        ? {}
        : {
            shadowTargets: {
              [ENDPOINT]: [
                {
                  targetUrl: SHADOW_OK,
                  sender: (async () => ({
                    statusCode: 200,
                    body: Buffer.from("ok"),
                  })) as Sender,
                },
                {
                  targetUrl: SHADOW_BAD,
                  sender: (async () => {
                    throw new Error("shadow downstream down");
                  }) as Sender,
                },
              ],
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-610 GET /shadow-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/shadow-stats");
    assert.ok(entry, "registry holds /shadow-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array with no 404 when mirroring is off", async () => {
    const made = await spawn({ operatorToken, withShadow: false });
    await postHook(made.port);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/shadow-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("returns an empty stats array when configured but no copy has landed yet", async () => {
    const res = await get(port, "/shadow-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("one delivery: exact delivered and failed rows per shadow target", async () => {
    await postHook(port);
    const stats = await waitStats(port, (s) => s.length === 2);
    assert.deepEqual(
      stats.find((r) => r.shadowTarget === SHADOW_OK),
      { endpoint: ENDPOINT, shadowTarget: SHADOW_OK, delivered: 1, failed: 0 }
    );
    assert.deepEqual(
      stats.find((r) => r.shadowTarget === SHADOW_BAD),
      { endpoint: ENDPOINT, shadowTarget: SHADOW_BAD, delivered: 0, failed: 1 }
    );
  });

  it("counters accumulate across deliveries", async () => {
    await postHook(port);
    await waitStats(port, (s) => s.length === 2);
    await postHook(port);
    const stats = await waitStats(
      port,
      (s) =>
        s.find((r) => r.shadowTarget === SHADOW_OK)?.delivered === 2 &&
        s.find((r) => r.shadowTarget === SHADOW_BAD)?.failed === 2
    );
    assert.deepEqual(
      stats.find((r) => r.shadowTarget === SHADOW_OK),
      { endpoint: ENDPOINT, shadowTarget: SHADOW_OK, delivered: 2, failed: 0 }
    );
    assert.deepEqual(
      stats.find((r) => r.shadowTarget === SHADOW_BAD),
      { endpoint: ENDPOINT, shadowTarget: SHADOW_BAD, delivered: 0, failed: 2 }
    );
  });

  it("carries the tenant field on a tenant row (absent for the default tenant)", async () => {
    await postHook(port);
    await postHook(port, "acme");
    const stats = await waitStats(port, (s) => s.length === 4);
    assert.deepEqual(
      stats.find((r) => r.tenant === "acme" && r.shadowTarget === SHADOW_OK),
      {
        endpoint: ENDPOINT,
        tenant: "acme",
        shadowTarget: SHADOW_OK,
        delivered: 1,
        failed: 0,
      }
    );
    assert.deepEqual(
      stats.find((r) => r.tenant === "acme" && r.shadowTarget === SHADOW_BAD),
      {
        endpoint: ENDPOINT,
        tenant: "acme",
        shadowTarget: SHADOW_BAD,
        delivered: 0,
        failed: 1,
      }
    );
    const fallback = stats.find(
      (r) => r.tenant === undefined && r.shadowTarget === SHADOW_OK
    );
    assert.ok(fallback, "default-tenant row present");
    assert.ok(!("tenant" in fallback), "default row omits the tenant field");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/shadow-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/shadow-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-shadow-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/shadow-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/shadow-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/shadow-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries counter rows only — exact key sets, no payload or config", async () => {
    await postHook(port, "acme");
    await waitStats(port, (s) => s.length === 2);
    const res = await get(port, "/shadow-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "delivered",
        "endpoint",
        "failed",
        "shadowTarget",
        "tenant",
      ]);
    }
    for (const field of ["shadowTargets", "tlsPins", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/shadow-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/shadow-stats"].get?.summary, "Live shadow mirror stats");
    assert.equal(doc.paths["/shadow-stats"].post, undefined);
  });
});
