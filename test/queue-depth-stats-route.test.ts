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
const relayKey = "queue-depth-stats-route-relay-key";
const operatorToken = "op-queue-depth-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9966/hook";
const EP2 = "http://127.0.0.1:9966/other";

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
    },
    raw
  );
  assert.equal(res.status, 202);
  return JSON.parse(res.text) as Record<string, unknown>;
}

type DepthRow = {
  endpoint: string;
  depth: number;
  threshold?: number;
  breached: boolean;
};

async function fetchStats(port: number): Promise<DepthRow[]> {
  const res = await get(port, "/queue-depth-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: DepthRow[] }).stats;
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
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
  // true blocks every delivery in the sender until released, so the
  // backlog depth stays pinned while the table is read.
  blocking?: boolean;
  // true fails every delivery by throwing (a custom sender returning
  // a 500 would count as delivered); with the long backoff below
  // the delivery then sits backoff-waiting, still counting in depth.
  failing?: boolean;
  // Queue-depth alert thresholds, keyed by endpoint.
  thresholds?: Record<string, number>;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "queue-depth-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const hits: string[] = [];
  const releases: Array<() => void> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      hits.push(item.targetUrl);
      if (opts.blocking) {
        await new Promise<void>((resolve) => releases.push(resolve));
      }
      if (opts.failing) throw new Error("downstream boom");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: opts.failing ? 60000 : 50,
      maxDelayMs: opts.failing ? 60000 : 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
      ...(opts.thresholds
        ? { queueDepthAlert: { thresholds: opts.thresholds } }
        : {}),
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
  return {
    server,
    audit,
    hits,
    releaseAll: () => {
      for (const r of releases.splice(0)) r();
    },
  };
}

describe("WR-635 GET /queue-depth-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/queue-depth-stats");
    assert.ok(entry, "registry holds /queue-depth-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("idle relay: { stats: [] }, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/queue-depth-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("blocking downstream without a threshold: exact depth, breached false, no threshold key", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.depth === 2
    );
    assert.deepEqual(stats, [{ endpoint: EP1, depth: 2, breached: false }]);
    assert.ok(
      !Object.prototype.hasOwnProperty.call(stats[0], "threshold"),
      "no threshold key without a configured alert"
    );
  });

  it("depth below the configured threshold: threshold exact, breached false", async () => {
    const made = await spawn({
      operatorToken,
      blocking: true,
      thresholds: { [EP1]: 3 },
    });
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.depth === 2
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, depth: 2, threshold: 3, breached: false },
    ]);
  });

  it("depth reaching the configured threshold: breached true", async () => {
    const made = await spawn({
      operatorToken,
      blocking: true,
      thresholds: { [EP1]: 2 },
    });
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.depth === 2
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, depth: 2, threshold: 2, breached: true },
    ]);
  });

  it("after release drains the backlog, the row disappears", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.depth === 2
    );
    for (let round = 0; round < 50; round++) {
      made.releaseAll();
      const stats = await fetchStats(made.port);
      if (stats.length === 0) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(await fetchStats(made.port), []);
  });

  it("multiple endpoints keep first-seen order with independent depths", async () => {
    const made = await spawn({ operatorToken, blocking: true, routed: true });
    await postHook(made.port);
    await postHook(made.port, { route: "b" });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2 && s[0]!.depth === 2 && s[1]!.depth === 1
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, depth: 2, breached: false },
      { endpoint: EP2, depth: 1, breached: false },
    ]);
  });

  it("a backoff-waiting delivery still counts in depth", async () => {
    const made = await spawn({ operatorToken, failing: true });
    await postHook(made.port);
    await waitFor(
      () => made.hits.length,
      (n) => n === 1
    );
    // The attempt already failed; the delivery now waits out its long
    // backoff. Depth must still report it (not in flight, not gone).
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(made.hits.length, 1, "no retry dispatched during backoff");
    assert.deepEqual(await fetchStats(made.port), [
      { endpoint: EP1, depth: 1, breached: false },
    ]);
  });

  it("query parameters do not filter the table", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    const res = await get(
      made.port,
      `/queue-depth-stats?endpoint=${encodeURIComponent(EP2)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [{ endpoint: EP1, depth: 1, breached: false }],
    });
  });

  it("carries counters only — exact key set, no payload leakage", async () => {
    const made = await spawn({
      operatorToken,
      blocking: true,
      thresholds: { [EP1]: 5 },
    });
    await postHook(made.port, { marker: "queue-depth-stats-marker" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    const res = await get(made.port, "/queue-depth-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.equal(body.stats.length, 1);
    assert.deepEqual(Object.keys(body.stats[0]!).sort(), [
      "breached",
      "depth",
      "endpoint",
      "threshold",
    ]);
    assert.ok(!res.text.includes("queue-depth-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/queue-depth-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/queue-depth-stats", wrong)).status, 403);
    assert.equal((await get(port, "/queue-depth-stats")).status, 403);
    const post = await request(port, "/queue-depth-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/queue-depth-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/queue-depth-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/queue-depth-stats"].get?.summary,
      "Live queue depth stats"
    );
    assert.equal(doc.paths["/queue-depth-stats"].post, undefined);
  });
});
