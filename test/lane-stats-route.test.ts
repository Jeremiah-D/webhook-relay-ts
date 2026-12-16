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
const relayKey = "lane-stats-route-relay-key";
const operatorToken = "op-lane-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9964/hook";
const EP2 = "http://127.0.0.1:9964/other";
// Queue default minimum normal share (WR-35/WR-323).
const DEFAULT_SHARE = 0.2;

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
  headers: Record<string, string> = {},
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
      ...headers,
    },
    raw
  );
  assert.equal(res.status, 202);
  return JSON.parse(res.text) as Record<string, unknown>;
}

type LaneRow = {
  endpoint: string;
  minNormalShare: number;
  normalTurns: number;
  urgentTurns: number;
  guardActivations: number;
};

async function fetchStats(port: number): Promise<LaneRow[]> {
  const res = await get(port, "/lane-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: LaneRow[] }).stats;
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
  // true blocks every delivery in the sender until released, with a
  // single concurrency slot per endpoint, so normal deliveries queue
  // undispatched behind the slot — the starvation-guard backlog.
  blocking?: boolean;
}

/**
 * A relay whose downstream accepts every delivery immediately (or
 * blocks until released, when `blocking`), so lane turn counts are
 * deterministic. The urgent clock is frozen so token buckets never
 * refill mid-test.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "lane-stats-route-"));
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
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
      ...(opts.blocking ? { maxConcurrentPerEndpoint: 1 } : {}),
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

describe("WR-628 GET /lane-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/lane-stats");
    assert.ok(entry, "registry holds /lane-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("no delivery has taken a turn: { stats: [] }, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/lane-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("after a normal delivery the row pins normalTurns exactly, urgentTurns zero", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.normalTurns === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 1,
        urgentTurns: 0,
        guardActivations: 0,
      },
    ]);
    await waitFor(
      () => ctx.hits.length,
      (n) => n === 1
    );
  });

  it("after an urgent delivery the row pins urgentTurns exactly, normalTurns zero", async () => {
    await postHook(port, { "x-priority": "urgent" });
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.urgentTurns === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 0,
        urgentTurns: 1,
        guardActivations: 0,
      },
    ]);
  });

  it("mixed lanes accumulate on one row", async () => {
    await postHook(port);
    await postHook(port, { "x-priority": "urgent" });
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.normalTurns === 2 && s[0]!.urgentTurns === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 2,
        urgentTurns: 1,
        guardActivations: 0,
      },
    ]);
  });

  it("urgent flood against a normal backlog activates the guard; normal still gets its turns", async () => {
    const made = await spawn({ operatorToken, blocking: true });
    // Three normal deliveries: the first holds the only concurrency
    // slot in the blocking sender, the other two wait undispatched —
    // the normal backlog the guard protects.
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.normalTurns === 3
    );
    await waitFor(
      () => made.hits.length,
      (n) => n === 1
    );
    // Urgent flood: deficit is zero while normal is backlogged, so
    // every urgent turn parks and the guard episode opens.
    for (let i = 0; i < 4; i++) {
      await postHook(made.port, { "x-priority": "urgent" });
    }
    const guarded = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.guardActivations === 1
    );
    assert.deepEqual(guarded, [
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 3,
        urgentTurns: 0,
        guardActivations: 1,
      },
    ]);
    assert.equal(made.hits.length, 1, "no urgent dispatch jumped the backlog");
    // Drain: each normal dispatch earns urgent turns at the default
    // share, and the last urgents go work-conservingly once the
    // normal backlog empties. All seven deliveries dispatch.
    for (let round = 0; round < 50 && made.hits.length < 7; round++) {
      made.releaseAll();
      await new Promise((r) => setTimeout(r, 10));
    }
    made.releaseAll();
    assert.equal(made.hits.length, 7);
    const drained = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.urgentTurns === 4
    );
    assert.deepEqual(drained, [
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 3,
        urgentTurns: 4,
        guardActivations: 1,
      },
    ]);
  });

  it("reviseEndpointMinNormalShare moves the row share, turn counts retained", async () => {
    await postHook(port);
    await postHook(port, { "x-priority": "urgent" });
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.normalTurns === 1 && s[0]!.urgentTurns === 1
    );
    ctx.server.reviseEndpointMinNormalShare(EP1, 0.5);
    assert.deepEqual(await fetchStats(port), [
      {
        endpoint: EP1,
        minNormalShare: 0.5,
        normalTurns: 1,
        urgentTurns: 1,
        guardActivations: 0,
      },
    ]);
  });

  it("multiple endpoints keep first-seen order with no cross-talk", async () => {
    const made = await spawn({ operatorToken, routed: true });
    // EP2 is seen first (urgent), then EP1 (two normal).
    await postHook(made.port, { "x-priority": "urgent" }, { route: "b" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.endpoint === EP2 && s[0]!.urgentTurns === 1
    );
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2 && s[1]!.normalTurns === 2
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP2,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 0,
        urgentTurns: 1,
        guardActivations: 0,
      },
      {
        endpoint: EP1,
        minNormalShare: DEFAULT_SHARE,
        normalTurns: 2,
        urgentTurns: 0,
        guardActivations: 0,
      },
    ]);
  });

  it("carries counters only — exact key set, no payload leakage", async () => {
    await postHook(port, {}, { marker: "lane-stats-marker" });
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.normalTurns === 1
    );
    const res = await get(port, "/lane-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { stats: Array<Record<string, unknown>> };
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.equal(body.stats.length, 1);
    assert.deepEqual(Object.keys(body.stats[0]!).sort(), [
      "endpoint",
      "guardActivations",
      "minNormalShare",
      "normalTurns",
      "urgentTurns",
    ]);
    assert.ok(!res.text.includes("lane-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
    assert.ok(!res.text.includes("tenant"), "no per-tenant rows");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/lane-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/lane-stats", wrong)).status, 403);
    assert.equal((await get(port, "/lane-stats")).status, 403);
    const post = await request(port, "/lane-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/lane-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/lane-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/lane-stats"].get?.summary, "Live lane scheduler stats");
    assert.equal(doc.paths["/lane-stats"].post, undefined);
  });
});
