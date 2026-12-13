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
const relayKey = "adaptive-backoff-stats-route-relay-key";
const operatorToken = "op-adaptive-backoff-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const ENDPOINT = "http://127.0.0.1:9944/hook";
// Resting base 400 with up x2 / down x0.5 inside [100, 10000]: one
// failure heats the base to 800, a second to 1600, and a success
// halves it back while resetting the failure streak.
const BASE_DELAY_MS = 400;
const KNOBS = {
  minBaseMs: 100,
  maxBaseMs: 10_000,
  upFactor: 2,
  downFactor: 0.5,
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
  baseMs: number;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/adaptive-backoff-stats", authHeaders);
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
  withAdaptiveBackoff?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-backoff-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  // Mutable downstream health: failing deliveries throw, so each post
  // records exactly one retryable failure outcome (maxAttempts 1).
  let failing = false;
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: ENDPOINT,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      if (failing) throw new Error("downstream down");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: BASE_DELAY_MS,
      maxDelayMs: 60_000,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.withAdaptiveBackoff === false
        ? {}
        : { adaptiveBackoff: { ...KNOBS } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    setFailing(v: boolean) {
      failing = v;
    },
  };
}

describe("WR-609 GET /adaptive-backoff-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-backoff-stats");
    assert.ok(entry, "registry holds /adaptive-backoff-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact phrase when adaptive backoff is not configured", async () => {
    const made = await spawn({ operatorToken, withAdaptiveBackoff: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/adaptive-backoff-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive backoff is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
    // The config route keeps the same unconfigured phrase (WR-522).
    const config = await get(made.port, "/adaptive-backoff", authHeaders);
    assert.equal(config.status, 404);
    assert.deepEqual(JSON.parse(config.text), JSON.parse(res.text));
  });

  it("returns an empty stats array when configured but no outcome yet", async () => {
    const res = await get(port, "/adaptive-backoff-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("one successful delivery: base halves from the resting base", async () => {
    await postHook(port);
    const stats = await waitStats(port, (s) => s.length === 1);
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        baseMs: BASE_DELAY_MS * KNOBS.downFactor,
        consecutiveFailures: 0,
        consecutiveSuccesses: 1,
      },
    ]);
  });

  it("consecutive failures double the base and grow the streak", async () => {
    ctx.setFailing(true);
    await postHook(port);
    const first = await waitStats(port, (s) => s[0]?.consecutiveFailures === 1);
    assert.deepEqual(first, [
      {
        endpoint: ENDPOINT,
        baseMs: BASE_DELAY_MS * KNOBS.upFactor,
        consecutiveFailures: 1,
        consecutiveSuccesses: 0,
      },
    ]);
    await postHook(port);
    const second = await waitStats(port, (s) => s[0]?.consecutiveFailures === 2);
    assert.deepEqual(second, [
      {
        endpoint: ENDPOINT,
        baseMs: BASE_DELAY_MS * KNOBS.upFactor * KNOBS.upFactor,
        consecutiveFailures: 2,
        consecutiveSuccesses: 0,
      },
    ]);
  });

  it("a success after failures halves the base and resets the streak", async () => {
    ctx.setFailing(true);
    await postHook(port);
    await postHook(port);
    await waitStats(port, (s) => s[0]?.consecutiveFailures === 2);
    ctx.setFailing(false);
    await postHook(port);
    const stats = await waitStats(port, (s) => s[0]?.consecutiveSuccesses === 1);
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        baseMs: BASE_DELAY_MS * KNOBS.upFactor,
        consecutiveFailures: 0,
        consecutiveSuccesses: 1,
      },
    ]);
  });

  it("carries the tenant field on a tenant row (absent for the default tenant)", async () => {
    await postHook(port);
    await postHook(port, "acme");
    const stats = await waitStats(port, (s) => s.length === 2);
    const acme = stats.find((r) => r.tenant === "acme");
    assert.ok(acme, "tenant row present");
    assert.equal(acme.endpoint, ENDPOINT);
    assert.equal(acme.baseMs, BASE_DELAY_MS * KNOBS.downFactor);
    assert.equal(acme.consecutiveSuccesses, 1);
    const fallback = stats.find((r) => r.tenant === undefined);
    assert.ok(fallback, "default-tenant row present");
    assert.ok(!("tenant" in fallback), "default row omits the tenant field");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/adaptive-backoff-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/adaptive-backoff-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-adaptive-backoff-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/adaptive-backoff-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/adaptive-backoff-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/adaptive-backoff-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries base rows only — exact key sets, no knobs or payload", async () => {
    await postHook(port, "acme");
    await waitStats(port, (s) => s.length === 1);
    const res = await get(port, "/adaptive-backoff-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "baseMs",
      "consecutiveFailures",
      "consecutiveSuccesses",
      "endpoint",
      "tenant",
    ]);
    for (const field of [
      "minBaseMs",
      "maxBaseMs",
      "upFactor",
      "downFactor",
      "capMs",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/adaptive-backoff-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/adaptive-backoff-stats"].get?.summary,
      "Live adaptive backoff stats"
    );
    assert.equal(doc.paths["/adaptive-backoff-stats"].post, undefined);
  });
});
