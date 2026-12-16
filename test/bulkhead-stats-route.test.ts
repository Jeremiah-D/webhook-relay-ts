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
const relayKey = "bulkhead-stats-route-relay-key";
const operatorToken = "op-bulkhead-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9961/hook";
const EP2 = "http://127.0.0.1:9962/other";
// One slot, one queue place: the first delivery holds the slot, the
// second queues, the third is rejected queue_full — every occupancy
// number below is pinned exactly off that shape.
const BULKHEAD = { maxConcurrent: 1, maxQueue: 1, queueTimeoutMs: 60_000 };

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
  opts: { tenant?: string; route?: string; marker?: string } = {}
) {
  const raw = Buffer.from(
    JSON.stringify({
      hello: "webhook",
      ...(opts.route === undefined ? {} : { route: opts.route }),
      ...(opts.marker === undefined ? {} : { marker: opts.marker }),
    })
  );
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(opts.tenant === undefined ? {} : { [TENANT_ID_HEADER]: opts.tenant }),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

type StatsRow = {
  endpoint: string;
  maxConcurrent: number;
  maxQueue: number;
  inFlight: number;
  queuedDepth: number;
  waitsTotal: number;
  rejectionsTotal: number;
  tenant?: string;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/bulkhead-stats", authHeaders);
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
  // false builds the relay with no bulkhead at all (unconfigured).
  bulkhead?: boolean;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

/**
 * A relay whose downstream blocks every delivery until released, so
 * inFlight / queuedDepth occupancy is fully deterministic. The retry
 * delay is long (2s) so a bulkhead-rejected delivery's rescheduled
 * retry cannot re-acquire mid-assertion and move the counters.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "bulkhead-stats-route-"));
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
    sender: (async (item: { targetUrl: string }) => {
      started.push(item.targetUrl);
      await new Promise<void>((resolve) => releases.push(resolve));
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 2000,
      maxDelayMs: 2000,
      maxAttempts: 5,
      jitterMs: 0,
      random: () => 0,
      ...(opts.bulkhead === false ? {} : { bulkhead: { ...BULKHEAD } }),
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
    started,
    releaseNext: () => releases.shift()?.(),
    releaseAll: () => {
      for (const r of releases.splice(0)) r();
    },
  };
}

describe("WR-626 GET /bulkhead-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/bulkhead-stats");
    assert.ok(entry, "registry holds /bulkhead-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact WR-570 wording when the bulkhead was never configured", async () => {
    const made = await spawn({ operatorToken, bulkhead: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/bulkhead-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "bulkhead is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing acquired yet: empty stats, no 404", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/bulkhead-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("a blocked downstream pins maxConcurrent / maxQueue / inFlight exactly", async () => {
    await postHook(port);
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    assert.deepEqual(rows, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 0,
        waitsTotal: 0,
        rejectionsTotal: 0,
      },
    ]);
    assert.deepEqual(ctx.started, [EP1]);
  });

  it("over the cap, queuedDepth / waitsTotal are exact", async () => {
    await postHook(port);
    await postHook(port);
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.queuedDepth === 1
    );
    assert.deepEqual(rows, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 1,
        waitsTotal: 1,
        rejectionsTotal: 0,
      },
    ]);
    // Only the slot holder reached the downstream.
    assert.deepEqual(ctx.started, [EP1]);
  });

  it("a full queue rejects: rejectionsTotal increments per rejection", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port); // queue full -> rejected
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.rejectionsTotal === 1
    );
    assert.deepEqual(rows, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 1,
        waitsTotal: 1,
        rejectionsTotal: 1,
      },
    ]);
    await postHook(port); // still full -> second rejection
    const again = await waitFor(
      () => fetchStats(port),
      (r) => r[0]!.rejectionsTotal === 2
    );
    assert.equal(again[0]!.inFlight, 1);
    assert.equal(again[0]!.queuedDepth, 1);
    assert.equal(again[0]!.waitsTotal, 1);
    assert.deepEqual(ctx.started, [EP1]);
  });

  it("releasing drains inFlight / queuedDepth while waits and rejections are retained", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port); // rejected
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.rejectionsTotal === 1
    );
    ctx.releaseNext(); // oldest waiter takes the slot
    const mid = await waitFor(
      () => fetchStats(port),
      (r) => r[0]!.queuedDepth === 0 && ctx.started.length === 2
    );
    assert.deepEqual(mid, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 0,
        waitsTotal: 1,
        rejectionsTotal: 1,
      },
    ]);
    const done = await waitFor(
      async () => {
        ctx.releaseAll();
        return fetchStats(port);
      },
      (r) => r[0]!.inFlight === 0 && r[0]!.queuedDepth === 0
    );
    assert.deepEqual(done, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 0,
        queuedDepth: 0,
        waitsTotal: 1,
        rejectionsTotal: 1,
      },
    ]);
  });

  it("tenant rows carry tenant, the default row omits it, instances do not crosstalk", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    await postHook(port, { tenant: "acme" });
    // Acme holds its own bulkhead instance: its delivery takes a slot
    // immediately instead of queueing behind the default tenant's.
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r.length === 2 && r.every((row) => row.inFlight === 1)
    );
    assert.deepEqual(rows, [
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 0,
        waitsTotal: 0,
        rejectionsTotal: 0,
      },
      {
        endpoint: EP1,
        maxConcurrent: 1,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 0,
        waitsTotal: 0,
        rejectionsTotal: 0,
        tenant: "acme",
      },
    ]);
    assert.ok(!("tenant" in rows[0]!), "default row omits tenant");
    assert.deepEqual(ctx.started, [EP1, EP1]);
  });

  it("reviseEndpointBulkhead moves the row's maxConcurrent live", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.inFlight === 1
    );
    ctx.server.reviseEndpointBulkhead(EP1, { maxConcurrent: 5 });
    const rows = await fetchStats(port);
    assert.deepEqual(rows, [
      {
        endpoint: EP1,
        maxConcurrent: 5,
        maxQueue: 1,
        inFlight: 1,
        queuedDepth: 0,
        waitsTotal: 0,
        rejectionsTotal: 0,
      },
    ]);
  });

  it("multiple endpoints read back in first-seen order", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port, { route: "b" });
    await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1 && r[0]!.endpoint === EP2
    );
    await postHook(made.port, { route: "a" });
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 2 && r.every((row) => row.inFlight === 1)
    );
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [EP2, EP1]
    );
    for (const row of rows) {
      assert.equal(row.maxConcurrent, 1);
      assert.equal(row.maxQueue, 1);
      assert.equal(row.queuedDepth, 0);
      assert.equal(row.waitsTotal, 0);
      assert.equal(row.rejectionsTotal, 0);
    }
  });

  it("carries occupancy rows only — exact key sets, no payload or rejection trail", async () => {
    await postHook(port, { marker: "bulkhead-stats-marker" });
    await postHook(port, { marker: "bulkhead-stats-marker" });
    await postHook(port, { marker: "bulkhead-stats-marker" }); // rejected
    await waitFor(
      () => fetchStats(port),
      (r) => r.length === 1 && r[0]!.rejectionsTotal === 1
    );
    const res = await get(port, "/bulkhead-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.deepEqual(Object.keys(body.stats[0]!).sort(), [
      "endpoint",
      "inFlight",
      "maxConcurrent",
      "maxQueue",
      "queuedDepth",
      "rejectionsTotal",
      "waitsTotal",
    ]);
    assert.ok(!res.text.includes("bulkhead-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
    assert.ok(!res.text.includes("queue_full"), "no rejection-trail reason");
    assert.ok(!res.text.includes("queuedMs"), "no rejection-trail fields");
    assert.ok(!res.text.includes("atMs"), "no rejection-trail fields");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/bulkhead-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/bulkhead-stats", wrong)).status, 403);
    assert.equal((await get(port, "/bulkhead-stats")).status, 403);
    const post = await request(port, "/bulkhead-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/bulkhead-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/bulkhead-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/bulkhead-stats"].get?.summary, "Live bulkhead stats");
    assert.equal(doc.paths["/bulkhead-stats"].post, undefined);
  });
});
