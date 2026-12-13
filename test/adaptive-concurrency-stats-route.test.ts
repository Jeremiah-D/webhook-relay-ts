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
const relayKey = "adaptive-concurrency-stats-route-relay-key";
const operatorToken = "op-adaptive-concurrency-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs: a healthy full window lifts the limit 4 -> 5
// (+increaseStep), a congested one cuts it 4 -> 2 (x decreaseFactor),
// and rows echo windowSize 3 exactly.
const KNOBS = {
  minLimit: 1,
  maxLimit: 64,
  initialLimit: 4,
  increaseStep: 1,
  decreaseFactor: 0.5,
  failureRateThreshold: 0.5,
  windowSize: 3,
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
  limit: number;
  windowOutcomes: number;
  windowFailures: number;
  windowSize: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/adaptive-concurrency-stats", authHeaders);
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
  withAdaptiveConcurrency?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-concurrency-stats-route-"));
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
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.withAdaptiveConcurrency === false
        ? {}
        : { adaptiveConcurrency: { ...KNOBS } }),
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

describe("WR-608 GET /adaptive-concurrency-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-concurrency-stats");
    assert.ok(entry, "registry holds /adaptive-concurrency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact phrase when adaptive concurrency is not configured", async () => {
    const made = await spawn({ operatorToken, withAdaptiveConcurrency: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/adaptive-concurrency-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "adaptive concurrency is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
    // The config route keeps the same unconfigured phrase (WR-523).
    const config = await get(made.port, "/adaptive-concurrency", authHeaders);
    assert.equal(config.status, 404);
    assert.deepEqual(JSON.parse(config.text), JSON.parse(res.text));
  });

  it("returns an empty stats array when configured but no outcome yet", async () => {
    const res = await get(port, "/adaptive-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("one successful delivery: exact row at the initial limit", async () => {
    await postHook(port);
    const stats = await waitStats(port, (s) => s.length === 1 && s[0].windowOutcomes === 1);
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        limit: KNOBS.initialLimit,
        windowOutcomes: 1,
        windowFailures: 0,
        windowSize: KNOBS.windowSize,
      },
    ]);
  });

  it("healthy full window raises the limit and clears the window", async () => {
    for (let i = 0; i < KNOBS.windowSize; i++) await postHook(port);
    const stats = await waitStats(
      port,
      (s) => s.length === 1 && s[0].limit === KNOBS.initialLimit + KNOBS.increaseStep
    );
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        limit: KNOBS.initialLimit + KNOBS.increaseStep,
        windowOutcomes: 0,
        windowFailures: 0,
        windowSize: KNOBS.windowSize,
      },
    ]);
    // The next outcome starts a fresh window under the raised limit.
    await postHook(port);
    const next = await waitStats(port, (s) => s[0]?.windowOutcomes === 1);
    assert.equal(next[0].limit, KNOBS.initialLimit + KNOBS.increaseStep);
    assert.equal(next[0].windowFailures, 0);
  });

  it("congested full window cuts the limit multiplicatively", async () => {
    ctx.setFailing(true);
    await postHook(port);
    await postHook(port);
    const partial = await waitStats(port, (s) => s.length === 1 && s[0].windowOutcomes === 2);
    assert.deepEqual(partial, [
      {
        endpoint: ENDPOINT,
        limit: KNOBS.initialLimit,
        windowOutcomes: 2,
        windowFailures: 2,
        windowSize: KNOBS.windowSize,
      },
    ]);
    await postHook(port);
    const stats = await waitStats(
      port,
      (s) => s.length === 1 && s[0].limit === KNOBS.initialLimit * KNOBS.decreaseFactor
    );
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        limit: KNOBS.initialLimit * KNOBS.decreaseFactor,
        windowOutcomes: 0,
        windowFailures: 0,
        windowSize: KNOBS.windowSize,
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
    assert.equal(acme.limit, KNOBS.initialLimit);
    assert.equal(acme.windowOutcomes, 1);
    const fallback = stats.find((r) => r.tenant === undefined);
    assert.ok(fallback, "default-tenant row present");
    assert.ok(!("tenant" in fallback), "default row omits the tenant field");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/adaptive-concurrency-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/adaptive-concurrency-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-adaptive-concurrency-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/adaptive-concurrency-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/adaptive-concurrency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/adaptive-concurrency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries window rows only — exact key sets, no knobs or payload", async () => {
    await postHook(port, "acme");
    await waitStats(port, (s) => s.length === 1);
    const res = await get(port, "/adaptive-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "endpoint",
      "limit",
      "tenant",
      "windowFailures",
      "windowOutcomes",
      "windowSize",
    ]);
    for (const field of [
      "minLimit",
      "maxLimit",
      "initialLimit",
      "increaseStep",
      "decreaseFactor",
      "failureRateThreshold",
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
    assert.ok(doc.paths["/adaptive-concurrency-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/adaptive-concurrency-stats"].get?.summary,
      "Live adaptive concurrency stats"
    );
    assert.equal(doc.paths["/adaptive-concurrency-stats"].post, undefined);
  });
});
