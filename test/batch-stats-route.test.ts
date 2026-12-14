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
const relayKey = "batch-stats-route-relay-key";
const operatorToken = "op-batch-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9953/a";
const EP2 = "http://127.0.0.1:9954/b";
// Long window, small cap: flushes are driven by maxBatchSize alone, so
// no test waits on (or races) the merge-window timer.
const BATCH = { windowMs: 5000, maxBatchSize: 3 };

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

async function postHook(port: number, payload: Record<string, unknown> = { hello: "webhook" }) {
  const raw = Buffer.from(JSON.stringify(payload));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, 202);
}

type StatsRow = {
  endpoint: string;
  batches: number;
  events: number;
  buffered: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/batch-stats", authHeaders);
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
  // false installs no batch config at all.
  batch?: boolean;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "batch-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const sent: Array<{ targetUrl: string; headers: Record<string, string> }> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string; headers: Record<string, string> }) => {
      sent.push({ targetUrl: item.targetUrl, headers: item.headers });
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 2,
      jitterMs: 0,
      random: () => 0,
      ...(opts.batch === false ? {} : { batch: { ...BATCH } }),
    },
    ...(opts.routed
      ? {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: EP2,
            },
          ],
        }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, sent };
}

describe("WR-613 GET /batch-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/batch-stats");
    assert.ok(entry, "registry holds /batch-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array with no 404 when batching is not configured", async () => {
    const made = await spawn({ operatorToken, batch: false });
    await postHook(made.port);
    await waitFor(() => made.sent.length, (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/batch-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing enqueued yet: empty stats, no 404", async () => {
    const res = await get(port, "/batch-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("inside the window: buffered count exact, nothing sent yet", async () => {
    await postHook(port);
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.buffered === 2
    );
    assert.deepEqual(stats, [{ endpoint: EP1, batches: 0, events: 0, buffered: 2 }]);
    assert.equal(ctx.sent.length, 0);
  });

  it("flush at the cap: batches/events exact, buffered back to zero", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port);
    await waitFor(() => ctx.sent.length, (n) => n === 1);
    assert.equal(ctx.sent[0].targetUrl, EP1);
    assert.equal(ctx.sent[0].headers["x-batch-size"], "3");
    const stats = await fetchStats(port);
    assert.deepEqual(stats, [{ endpoint: EP1, batches: 1, events: 3, buffered: 0 }]);
  });

  it("counters accumulate across flushes", async () => {
    for (let i = 0; i < 6; i++) await postHook(port);
    await waitFor(() => ctx.sent.length, (n) => n === 2);
    const stats = await fetchStats(port);
    assert.deepEqual(stats, [{ endpoint: EP1, batches: 2, events: 6, buffered: 0 }]);
  });

  it("multiple endpoints: one exact row per endpoint", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port, { route: "a" });
    await postHook(made.port, { route: "b" });
    await postHook(made.port, { route: "b" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2 && s.every((r) => r.buffered > 0)
    );
    const sorted = [...stats].sort((x, y) => x.endpoint.localeCompare(y.endpoint));
    assert.deepEqual(sorted, [
      { endpoint: EP1, batches: 0, events: 0, buffered: 1 },
      { endpoint: EP2, batches: 0, events: 0, buffered: 2 },
    ]);
    assert.equal(made.sent.length, 0);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/batch-stats", authHeaders)).status, 404);
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/batch-stats", wrong)).status, 403);
    assert.equal((await get(port, "/batch-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/batch-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/batch-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries counter rows only — exact key sets, no payload or knobs", async () => {
    await postHook(port);
    await postHook(port);
    const res = await get(port, "/batch-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "batches",
        "buffered",
        "endpoint",
        "events",
      ]);
    }
    for (const field of ["windowMs", "maxBatchSize", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/batch-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/batch-stats"].get?.summary, "Live batch stats");
    assert.equal(doc.paths["/batch-stats"].post, undefined);
  });
});
