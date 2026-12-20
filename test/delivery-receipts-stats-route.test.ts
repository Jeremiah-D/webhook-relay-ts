import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import type { DeliveryReceiptStats } from "../src/delivery-receipt.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "delivery-receipts-stats-route-relay-key";
const operatorToken = "op-delivery-receipts-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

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
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
  dir: string;
}

/**
 * A relay forwarding to `forwardUrl`, with delivery receipts as given
 * (`false` leaves receipts unconfigured). Deliveries are real signed
 * webhook POSTs, so receipts come from the terminal-delivery path.
 */
async function spawn(
  forwardUrl: string,
  opts: {
    operatorToken?: string;
    receipts?: { maxEntries?: number; journalDir?: string } | false;
  } = {}
): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "delivery-receipts-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    ["sec" + "ret"]: relaySecret,
    forwardUrl,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.receipts === false || opts.receipts === undefined
        ? {}
        : { deliveryReceipts: opts.receipts }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, port, audit, dir };
}

let deliverySeq = 0;

/** One signed webhook POST; the stub answers 200, so one receipt lands. */
async function deliver(port: number): Promise<void> {
  deliverySeq += 1;
  const body = Buffer.from(JSON.stringify({ hello: "webhook", seq: deliverySeq }));
  const res = await request(port, "/", "POST", {
    "x-signature": signSha256(body, relaySecret),
    "content-type": "application/json",
  }, body);
  assert.equal(res.status, 202, `webhook accepted: ${res.text}`);
}

async function fetchStats(port: number): Promise<DeliveryReceiptStats> {
  const res = await get(port, "/delivery-receipts-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as DeliveryReceiptStats;
}

/** Poll the route itself until the counters satisfy `cond`. */
async function waitForStats(
  port: number,
  cond: (s: DeliveryReceiptStats) => boolean,
  what: string
): Promise<DeliveryReceiptStats> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const stats = await fetchStats(port);
    if (cond(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; last stats ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-653 GET /delivery-receipts-stats operator route", () => {
  let stub: Server;
  let stubPort: number;
  const extraServers: Server[] = [];

  beforeEach(async () => {
    stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    stubPort = await listen(stub);
  });

  afterEach(async () => {
    await stop(stub);
    while (extraServers.length > 0) {
      await stop(extraServers.pop()!);
    }
  });

  function forwardUrl(): string {
    return `http://127.0.0.1:${stubPort}/hook`;
  }

  async function tracked(
    opts: Parameters<typeof spawn>[1]
  ): Promise<Spawned> {
    const made = await spawn(forwardUrl(), opts);
    extraServers.push(made.server as unknown as Server);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-receipts-stats");
    assert.ok(entry, "registry holds /delivery-receipts-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s when delivery receipts are not configured", async () => {
    const ctx = await tracked({ operatorToken, receipts: false });
    const res = await get(ctx.port, "/delivery-receipts-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "delivery receipts are not configured",
    });
    assert.equal(ctx.server.getDeliveryReceiptStats!(), undefined);
  });

  it("reads a zero snapshot for a configured empty ring, exact shape", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const stats = await fetchStats(ctx.port);
    assert.deepEqual(stats, { stored: 0, dropped: 0, journalEnabled: false });
    assert.deepEqual(Object.keys(stats).sort(), ["dropped", "journalEnabled", "stored"]);
    assert.deepEqual(ctx.server.getDeliveryReceiptStats!(), stats);
  });

  it("reads journalEnabled true with a journal, never the directory path", async () => {
    const dir = mkdtempSync(join(tmpdir(), "delivery-receipts-stats-journal-"));
    const journalDir = join(dir, "receipts");
    const ctx = await tracked({
      operatorToken,
      receipts: { maxEntries: 500, journalDir },
    });
    const res = await get(ctx.port, "/delivery-receipts-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stored: 0,
      dropped: 0,
      journalEnabled: true,
    });
    assert.ok(!res.text.includes(journalDir), "no journal directory path");
    assert.ok(!res.text.includes(relaySecret), "no relay signing key");
    assert.ok(!res.text.includes("deliveryId"), "no per-receipt rows");
  });

  it("counts stored as terminal deliveries land receipts", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    await deliver(ctx.port);
    const one = await waitForStats(ctx.port, (s) => s.stored >= 1, "first receipt");
    assert.deepEqual(one, { stored: 1, dropped: 0, journalEnabled: false });
    await deliver(ctx.port);
    const two = await waitForStats(ctx.port, (s) => s.stored >= 2, "second receipt");
    assert.deepEqual(two, { stored: 2, dropped: 0, journalEnabled: false });
  });

  it("counts dropped once receipts evict past maxEntries", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 2 } });
    for (let i = 0; i < 4; i++) await deliver(ctx.port);
    const stats = await waitForStats(ctx.port, (s) => s.dropped >= 2, "evictions");
    // The ring holds the newest two; the oldest two were evicted and
    // counted as dropped evidence.
    assert.deepEqual(stats, { stored: 2, dropped: 2, journalEnabled: false });
  });

  it("flips 404 -> 200 zero snapshot on a live enable", async () => {
    const ctx = await tracked({ operatorToken, receipts: false });
    assert.equal((await get(ctx.port, "/delivery-receipts-stats", authHeaders)).status, 404);
    ctx.server.enableDeliveryReceipts!({ maxEntries: 5 });
    assert.deepEqual(await fetchStats(ctx.port), {
      stored: 0,
      dropped: 0,
      journalEnabled: false,
    });
    // And the newly enabled ring records from the next delivery.
    await deliver(ctx.port);
    const stats = await waitForStats(ctx.port, (s) => s.stored >= 1, "post-enable receipt");
    assert.equal(stats.stored, 1);
  });

  it("is read-only: repeated reads move neither counters nor the audit log", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    await deliver(ctx.port);
    await waitForStats(ctx.port, (s) => s.stored >= 1, "first receipt");
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = await tracked({ receipts: { maxEntries: 500 } });
    assert.equal((await get(noToken.port, "/delivery-receipts-stats", authHeaders)).status, 404);
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/delivery-receipts-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/delivery-receipts-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const post = await request(ctx.port, "/delivery-receipts-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/delivery-receipts-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/delivery-receipts-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/delivery-receipts-stats"].get?.summary,
      "Delivery receipt store counters"
    );
    assert.equal(doc.paths["/delivery-receipts-stats"].post, undefined);
  });
});
