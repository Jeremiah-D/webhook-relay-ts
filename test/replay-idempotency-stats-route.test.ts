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
import type {
  ReplayIdempotencyConfig,
  ReplayIdempotencyStats,
  Sender,
} from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "replay-idempotency-stats-route-relay-key";
const operatorToken = "op-replay-idempotency-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP = "http://127.0.0.1:9971/hook";
const KNOBS: ReplayIdempotencyConfig = { windowMs: 3_600_000, maxEntries: 500 };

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
  payload: Record<string, unknown>,
  opts: { tenant?: string } = {}
) {
  const raw = Buffer.from(JSON.stringify(payload));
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

async function fetchStats(port: number): Promise<ReplayIdempotencyStats[]> {
  const res = await get(port, "/replay-idempotency-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: ReplayIdempotencyStats[] }).stats;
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
  // false leaves the guard unconfigured.
  guard?: ReplayIdempotencyConfig | false;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "replay-idempotency-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let attempts = 0;
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      attempts += 1;
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    ...(opts.guard === false
      ? {}
      : { retry: { replayIdempotency: { ...(opts.guard ?? KNOBS) } } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts: () => attempts };
}

describe("WR-622 GET /replay-idempotency-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/replay-idempotency-stats"
    );
    assert.ok(entry, "registry holds /replay-idempotency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: 404 with the WR-533 wording, read-only", async () => {
    const made = await spawn({ operatorToken, guard: false });
    await postHook(made.port, { hello: "unconfigured" });
    await waitFor(() => made.attempts(), (n) => n === 1);
    await new Promise((r) => setTimeout(r, 20));
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/replay-idempotency-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "replay idempotency is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured, nothing indexed yet: empty stats, no 404", async () => {
    const res = await get(port, "/replay-idempotency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("one successful delivery: trackedPairs 1 with a numeric oldest record", async () => {
    const before = Date.now();
    await postHook(port, { hello: "first" });
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0].trackedPairs === 1
    );
    assert.equal(rows.length, 1);
    assert.equal(typeof rows[0].oldestRecordAtMs, "number");
    assert.ok(rows[0].oldestRecordAtMs! >= before);
    assert.ok(rows[0].oldestRecordAtMs! <= Date.now());
    assert.ok(!("tenant" in rows[0]));
  });

  it("distinct payloads increment trackedPairs; the oldest record stays", async () => {
    await postHook(port, { hello: "one" });
    const first = await waitFor(
      () => fetchStats(port),
      (r) => r[0]?.trackedPairs === 1
    );
    await postHook(port, { hello: "two" });
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r[0]?.trackedPairs === 2
    );
    assert.equal(rows.length, 1);
    assert.equal(rows[0].oldestRecordAtMs, first[0].oldestRecordAtMs);
  });

  it("re-delivering the same pair does not double-count", async () => {
    await postHook(port, { hello: "same" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);
    await postHook(port, { hello: "same" });
    await waitFor(() => ctx.attempts(), (n) => n === 2);
    await new Promise((r) => setTimeout(r, 20));
    const rows = await fetchStats(port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].trackedPairs, 1);
  });

  it("tenant row carries tenant; the default-tenant row does not", async () => {
    await postHook(port, { hello: "default" });
    await waitFor(() => fetchStats(port), (r) => r.length === 1);
    await postHook(port, { hello: "acme" }, { tenant: "acme" });
    const rows = await waitFor(() => fetchStats(port), (r) => r.length === 2);
    assert.equal(rows[0].trackedPairs, 1);
    assert.ok(!("tenant" in rows[0]));
    assert.equal(rows[1].tenant, "acme");
    assert.equal(rows[1].trackedPairs, 1);
    assert.equal(typeof rows[1].oldestRecordAtMs, "number");
  });

  it("maxEntries cap evicts the oldest: trackedPairs caps, oldest moves forward", async () => {
    const made = await spawn({
      operatorToken,
      guard: { windowMs: 3_600_000, maxEntries: 2 },
    });
    await postHook(made.port, { n: 1 });
    const first = await waitFor(
      () => fetchStats(made.port),
      (r) => r[0]?.trackedPairs === 1
    );
    await new Promise((r) => setTimeout(r, 10));
    await postHook(made.port, { n: 2 });
    await waitFor(() => fetchStats(made.port), (r) => r[0]?.trackedPairs === 2);
    await new Promise((r) => setTimeout(r, 10));
    await postHook(made.port, { n: 3 });
    await waitFor(() => made.attempts(), (n) => n === 3);
    await new Promise((r) => setTimeout(r, 20));
    const rows = await fetchStats(made.port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].trackedPairs, 2, "cap holds at maxEntries");
    assert.ok(
      rows[0].oldestRecordAtMs! > first[0].oldestRecordAtMs!,
      "the oldest record was evicted"
    );
  });

  it("reviseReplayIdempotency tightening maxEntries is reflected at once", async () => {
    await postHook(port, { n: 1 });
    const first = await waitFor(
      () => fetchStats(port),
      (r) => r[0]?.trackedPairs === 1
    );
    await new Promise((r) => setTimeout(r, 10));
    await postHook(port, { n: 2 });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 2);
    await new Promise((r) => setTimeout(r, 10));
    await postHook(port, { n: 3 });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 3);
    assert.deepEqual(ctx.server.reviseReplayIdempotency!({ maxEntries: 2 }), {
      ...KNOBS,
      maxEntries: 2,
    });
    const rows = await fetchStats(port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].trackedPairs, 2);
    assert.ok(rows[0].oldestRecordAtMs! > first[0].oldestRecordAtMs!);
  });

  it("carries counts only — exact key sets, no payload, hash, or endpoint", async () => {
    await postHook(port, { marker: "payload-marker-622" });
    await waitFor(() => fetchStats(port), (r) => r.length === 1);
    const res = await get(port, "/replay-idempotency-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: ReplayIdempotencyStats[];
    };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "oldestRecordAtMs",
      "trackedPairs",
    ]);
    for (const field of ["payload-marker-622", EP, relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
    assert.ok(!/[0-9a-f]{64}/.test(res.text), "response carries no payload hash");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/replay-idempotency-stats", authHeaders)).status,
      404
    );
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/replay-idempotency-stats", wrong)).status, 403);
    assert.equal((await get(port, "/replay-idempotency-stats")).status, 403);
    const post = await request(port, "/replay-idempotency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/replay-idempotency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/replay-idempotency-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/replay-idempotency-stats"].get?.summary,
      "Live replay idempotency stats"
    );
    assert.equal(doc.paths["/replay-idempotency-stats"].post, undefined);
  });
});
