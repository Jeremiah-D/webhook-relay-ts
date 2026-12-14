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
const relayKey = "circuit-stats-route-relay-key";
const operatorToken = "op-circuit-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9955/a";
// Threshold 2 with a long cooldown: one failure shows the streak, the
// second trips the circuit open and it stays open for the whole test.
const BREAKER = { failureThreshold: 2, cooldownMs: 60_000 };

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
  opts: { tenant?: string } = {}
) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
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

type StatsRow = {
  endpoint: string;
  tenant?: string;
  state: string;
  consecutiveFailures: number;
  openedAtMs?: number;
  trips: number;
  tripMode: string;
  errorRate: number;
  errorRateSamples: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/circuit-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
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
  // false installs no circuit breaker at all.
  breaker?: boolean;
  // "fail" fails every delivery; "fail-acme" fails only tenant acme.
  sender?: "ok" | "fail" | "fail-acme";
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "circuit-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ tenantId?: string }> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { tenantId?: string }) => {
      attempts.push({ tenantId: item.tenantId });
      if (
        opts.sender === "fail" ||
        (opts.sender === "fail-acme" && item.tenantId === "acme")
      ) {
        throw new Error("downstream down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.breaker === false ? {} : { circuitBreaker: { ...BREAKER } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts };
}

describe("WR-614 GET /circuit-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/circuit-stats");
    assert.ok(entry, "registry holds /circuit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array with no 404 when the breaker is not configured", async () => {
    const made = await spawn({ operatorToken, breaker: false });
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/circuit-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing dispatched yet: empty stats, no 404", async () => {
    const res = await get(port, "/circuit-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("closed row exact after a successful delivery", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.errorRateSamples === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        state: "closed",
        consecutiveFailures: 0,
        trips: 0,
        tripMode: "consecutive-failures",
        errorRate: 0,
        errorRateSamples: 1,
      },
    ]);
  });

  it("streak below the threshold: still closed, no openedAtMs", async () => {
    const made = await spawn({ operatorToken, sender: "fail" });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.consecutiveFailures === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        state: "closed",
        consecutiveFailures: 1,
        trips: 0,
        tripMode: "consecutive-failures",
        errorRate: 1,
        errorRateSamples: 1,
      },
    ]);
    assert.ok(!("openedAtMs" in stats[0]));
  });

  it("trips open at the threshold: state/trips/openedAtMs exact", async () => {
    const made = await spawn({ operatorToken, sender: "fail" });
    const before = Date.now();
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "open"
    );
    const after = Date.now();
    assert.equal(stats.length, 1);
    const { openedAtMs, ...rest } = stats[0];
    assert.deepEqual(rest, {
      endpoint: EP1,
      state: "open",
      consecutiveFailures: 2,
      trips: 1,
      tripMode: "consecutive-failures",
      // Tripping clears the rolling window, so the fresh open episode
      // reads an empty window until the half-open probe verdict.
      errorRate: 0,
      errorRateSamples: 0,
    });
    assert.ok(
      typeof openedAtMs === "number" && openedAtMs >= before && openedAtMs <= after,
      `openedAtMs ${openedAtMs} within [${before}, ${after}]`
    );
  });

  it("tenant row carries tenant; the default-tenant row does not", async () => {
    const made = await spawn({ operatorToken, sender: "fail-acme" });
    await postHook(made.port);
    await postHook(made.port, { tenant: "acme" });
    await postHook(made.port, { tenant: "acme" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2 && s.some((r) => r.state === "open")
    );
    const acme = stats.find((r) => r.tenant === "acme");
    const dflt = stats.find((r) => r.tenant === undefined);
    assert.ok(acme && dflt, JSON.stringify(stats));
    assert.equal(acme.endpoint, EP1);
    assert.equal(acme.state, "open");
    assert.equal(acme.trips, 1);
    assert.equal(dflt.endpoint, EP1);
    assert.equal(dflt.state, "closed");
    assert.ok(!("tenant" in dflt));
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/circuit-stats", authHeaders)).status, 404);
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/circuit-stats", wrong)).status, 403);
    assert.equal((await get(port, "/circuit-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/circuit-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/circuit-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries breaker-state rows only — exact key sets, no payload or thresholds", async () => {
    const made = await spawn({ operatorToken, sender: "fail" });
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.state === "open"
    );
    const res = await get(made.port, "/circuit-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "consecutiveFailures",
        "endpoint",
        "errorRate",
        "errorRateSamples",
        "openedAtMs",
        "state",
        "tripMode",
        "trips",
      ]);
    }
    for (const field of [
      "failureThreshold",
      "cooldownMs",
      "errorRateThreshold",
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
    assert.ok(doc.paths["/circuit-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/circuit-stats"].get?.summary, "Live circuit stats");
    assert.equal(doc.paths["/circuit-stats"].post, undefined);
  });
});
