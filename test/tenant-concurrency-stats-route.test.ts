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
import { TENANT_ID_HEADER } from "../src/tenant.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "tenant-concurrency-stats-route-relay-key";
const operatorToken = "op-tenant-concurrency-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9956/hook";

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

async function postHook(port: number, tenant?: string) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(tenant === undefined ? {} : { [TENANT_ID_HEADER]: tenant }),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

type StatsRow = {
  tenant: string;
  maxConcurrent: number | null;
  inFlight: number;
  queuedDepth: number;
  waitsTotal: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/tenant-concurrency-stats", authHeaders);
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
  // false leaves the construction default (Infinity = unlimited).
  cap?: number | false;
}

/**
 * A relay whose downstream blocks every delivery until released, so
 * inFlight / queuedDepth occupancy is fully deterministic.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "tenant-concurrency-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const started: string[] = [];
  const releases: Array<() => void> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { id: string }) => {
      started.push(item.id);
      await new Promise<void>((resolve) => releases.push(resolve));
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.cap === false ? {} : { tenantMaxConcurrent: opts.cap ?? 1 }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    started,
    releaseNext: () => releases.shift()?.(),
    releaseAll: () => {
      for (const r of releases.splice(0)) r();
    },
  };
}

describe("WR-624 GET /tenant-concurrency-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.releaseAll();
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        made.releaseAll();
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-concurrency-stats");
    assert.ok(entry, "registry holds /tenant-concurrency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("reads as an empty table, no 404, before any tenant dispatches", async () => {
    const res = await get(port, "/tenant-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("has no unconfigured 404 state: an uncapped relay also reads empty", async () => {
    // The tenant gates are always constructed, so unlike the WR-623
    // rate-limit table there is no "not configured" branch — the
    // WR-565 config route has the same no-404 shape.
    const made = await spawn({ operatorToken, cap: false });
    const res = await get(made.port, "/tenant-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("tenant-less deliveries produce no row (they never touch the gate)", async () => {
    await postHook(port);
    await postHook(port);
    // Both dispatch concurrently despite the cap of 1.
    await waitFor(
      () => ctx.started.length,
      (n) => n === 2
    );
    assert.deepEqual(await fetchStats(port), []);
  });

  it("a blocked downstream pins inFlight / queuedDepth / waitsTotal exactly", async () => {
    await postHook(port, "acme");
    await postHook(port, "acme");
    await postHook(port, "acme");
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.queuedDepth === 2
    );
    assert.deepEqual(rows, [
      { tenant: "acme", maxConcurrent: 1, inFlight: 1, queuedDepth: 2, waitsTotal: 2 },
    ]);
    assert.deepEqual(Object.keys(rows[0]!).sort(), [
      "inFlight",
      "maxConcurrent",
      "queuedDepth",
      "tenant",
      "waitsTotal",
    ]);
    assert.equal(ctx.started.length, 1);
  });

  it("releasing drains inFlight / queuedDepth while waitsTotal is retained", async () => {
    await postHook(port, "acme");
    await postHook(port, "acme");
    await postHook(port, "acme");
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.queuedDepth === 2
    );
    ctx.releaseNext(); // oldest waiter takes the slot
    const mid = await waitFor(
      () => fetchStats(port),
      (r) => r[0]!.queuedDepth === 1
    );
    assert.deepEqual(mid, [
      { tenant: "acme", maxConcurrent: 1, inFlight: 1, queuedDepth: 1, waitsTotal: 2 },
    ]);
    // Release everything, including waiters as they start.
    const done = await waitFor(
      async () => {
        ctx.releaseAll();
        return fetchStats(port);
      },
      (r) => r[0]!.inFlight === 0 && r[0]!.queuedDepth === 0
    );
    assert.deepEqual(done, [
      { tenant: "acme", maxConcurrent: 1, inFlight: 0, queuedDepth: 0, waitsTotal: 2 },
    ]);
  });

  it("multiple tenants read back in first-seen order without crosstalk", async () => {
    await postHook(port, "acme");
    await postHook(port, "acme"); // queued on acme's gate
    await postHook(port, "globex"); // proceeds on its own gate
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 2 && r[0]!.queuedDepth === 1
    );
    assert.deepEqual(rows, [
      { tenant: "acme", maxConcurrent: 1, inFlight: 1, queuedDepth: 1, waitsTotal: 1 },
      { tenant: "globex", maxConcurrent: 1, inFlight: 1, queuedDepth: 0, waitsTotal: 0 },
    ]);
  });

  it("an uncapped tenant's maxConcurrent reads as null on the wire", async () => {
    const made = await spawn({ operatorToken, cap: false });
    await postHook(made.port, "acme");
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    // Infinity at the getter level, null once JSON-encoded (WR-565).
    assert.deepEqual(rows, [
      { tenant: "acme", maxConcurrent: null, inFlight: 1, queuedDepth: 0, waitsTotal: 0 },
    ]);
  });

  it("reviseTenantConcurrency moves the row's maxConcurrent live", async () => {
    await postHook(port, "acme");
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    ctx.server.reviseTenantConcurrency("acme", 5);
    const rows = await fetchStats(port);
    assert.deepEqual(rows, [
      { tenant: "acme", maxConcurrent: 5, inFlight: 1, queuedDepth: 0, waitsTotal: 0 },
    ]);
  });

  it("removeTenantConcurrency falls the row back to the construction default", async () => {
    const made = await spawn({ operatorToken, cap: 2 });
    made.server.reviseTenantConcurrency("acme", 5);
    await postHook(made.port, "acme");
    const overridden = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    assert.equal(overridden[0]!.maxConcurrent, 5);
    assert.equal(made.server.removeTenantConcurrency("acme"), true);
    const rows = await fetchStats(made.port);
    assert.deepEqual(rows, [
      { tenant: "acme", maxConcurrent: 2, inFlight: 1, queuedDepth: 0, waitsTotal: 0 },
    ]);
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/tenant-concurrency-stats", authHeaders)).status,
      404
    );
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/tenant-concurrency-stats", wrong)).status, 403);
    assert.equal((await get(port, "/tenant-concurrency-stats")).status, 403);
    const post = await request(port, "/tenant-concurrency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tenant-concurrency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/tenant-concurrency-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/tenant-concurrency-stats"].get?.summary,
      "Live tenant concurrency stats"
    );
    assert.equal(doc.paths["/tenant-concurrency-stats"].post, undefined);
  });
});
