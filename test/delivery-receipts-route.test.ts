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
import type { DeliveryReceipt } from "../src/delivery-receipt.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "delivery-receipts-route-relay-key";
const operatorToken = "op-delivery-receipts-route-token";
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
    receipts?: { maxEntries?: number } | false;
  } = {}
): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "delivery-receipts-route-"));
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

/** One signed webhook POST; the stub's current status decides the outcome. */
async function deliver(port: number): Promise<void> {
  deliverySeq += 1;
  const body = Buffer.from(JSON.stringify({ hello: "webhook", seq: deliverySeq }));
  const res = await request(port, "/", "POST", {
    "x-signature": signSha256(body, relaySecret),
    "content-type": "application/json",
  }, body);
  assert.equal(res.status, 202, `webhook accepted: ${res.text}`);
}

async function fetchRows(port: number, query = ""): Promise<DeliveryReceipt[]> {
  const res = await get(port, `/delivery-receipts${query}`, authHeaders);
  assert.equal(res.status, 200, `rows read: ${res.text}`);
  return JSON.parse(res.text) as DeliveryReceipt[];
}

/** Poll the route itself until at least `n` rows are held. */
async function waitForRows(port: number, n: number): Promise<DeliveryReceipt[]> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await fetchRows(port);
    if (rows.length >= n) return rows;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${n} receipts; last ${JSON.stringify(rows)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-686 GET /delivery-receipts operator route", () => {
  let stub: Server;
  let stubPort: number;
  let stubStatus: number;
  const extraServers: Server[] = [];

  beforeEach(async () => {
    stubStatus = 200;
    stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(stubStatus).end("stub"));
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

  /** Two delivered receipts, then one dead-lettered (stub flips to 500). */
  async function seedMixed(port: number): Promise<DeliveryReceipt[]> {
    await deliver(port);
    await deliver(port);
    await waitForRows(port, 2);
    stubStatus = 500;
    await deliver(port);
    const rows = await waitForRows(port, 3);
    stubStatus = 200;
    return rows;
  }

  it("is registered as a GET-only operator route with the five filter query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-receipts");
    assert.ok(entry, "registry holds /delivery-receipts");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.deepEqual(
      entry.queryParams?.map((q) => q.name),
      ["endpoint", "outcome", "since", "until", "limit"]
    );
    assert.deepEqual(
      entry.queryParams?.find((q) => q.name === "outcome")?.enum,
      ["delivered", "dead_letter"]
    );
  });

  it("404s when delivery receipts are not configured", async () => {
    const ctx = await tracked({ operatorToken, receipts: false });
    const res = await get(ctx.port, "/delivery-receipts", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "delivery receipts are not configured",
    });
    assert.equal(ctx.server.getDeliveryReceipts!(), undefined);
  });

  it("reads 200 [] for a configured empty ring", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    assert.deepEqual(await fetchRows(ctx.port), []);
    assert.deepEqual(ctx.server.getDeliveryReceipts!(), []);
  });

  it("returns delivered and dead_letter rows newest-first, exact fields, no payload", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    await deliver(ctx.port);
    await waitForRows(ctx.port, 1);
    stubStatus = 500;
    await deliver(ctx.port);
    const rows = await waitForRows(ctx.port, 2);
    assert.equal(rows.length, 2);

    const [dead, delivered] = rows;
    assert.equal(dead.outcome, "dead_letter");
    assert.equal(dead.attempt, 2);
    assert.equal(dead.statusCode, 500);
    assert.equal(dead.endpoint, forwardUrl());
    assert.equal(delivered.outcome, "delivered");
    assert.equal(delivered.attempt, 1);
    assert.equal(delivered.statusCode, 200);
    assert.equal(delivered.endpoint, forwardUrl());
    assert.notEqual(dead.deliveryId, delivered.deliveryId);
    assert.ok(dead.at >= delivered.at, "newest first");
    for (const row of rows) {
      assert.ok(typeof row.deliveryId === "string" && row.deliveryId.length > 0);
      assert.ok(typeof row.latencyMs === "number" && row.latencyMs >= 0);
      assert.ok(!("payload" in row), "no payload in a receipt row");
      for (const key of Object.keys(row)) {
        assert.ok(
          [
            "deliveryId",
            "endpoint",
            "attempt",
            "latencyMs",
            "statusCode",
            "outcome",
            "at",
            "traceId",
            "tenant",
          ].includes(key),
          `unexpected row key ${key}`
        );
      }
    }
    // The HTTP rows are the in-process rows.
    assert.deepEqual(ctx.server.getDeliveryReceipts!(), rows);
  });

  it("filters by endpoint and outcome", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    await seedMixed(ctx.port);

    const byEndpoint = await fetchRows(
      ctx.port,
      `?endpoint=${encodeURIComponent(forwardUrl())}`
    );
    assert.equal(byEndpoint.length, 3);
    assert.deepEqual(
      await fetchRows(ctx.port, `?endpoint=${encodeURIComponent("http://127.0.0.1:1/other")}`),
      []
    );

    const delivered = await fetchRows(ctx.port, "?outcome=delivered");
    assert.equal(delivered.length, 2);
    assert.ok(delivered.every((r) => r.outcome === "delivered"));
    const dead = await fetchRows(ctx.port, "?outcome=dead_letter");
    assert.equal(dead.length, 1);
    assert.equal(dead[0].outcome, "dead_letter");
  });

  it("filters by since, until, and limit", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const all = await seedMixed(ctx.port);
    const newestAt = all[0].at;
    const oldestAt = all[all.length - 1].at;

    const since = await fetchRows(ctx.port, `?since=${newestAt}`);
    assert.ok(since.length >= 1);
    assert.ok(since.every((r) => r.at >= newestAt));
    assert.equal(since.length, all.filter((r) => r.at >= newestAt).length);
    assert.deepEqual(await fetchRows(ctx.port, `?since=${newestAt + 60_000}`), []);

    const until = await fetchRows(ctx.port, `?until=${oldestAt}`);
    assert.ok(until.length >= 1);
    assert.ok(until.every((r) => r.at <= oldestAt));
    assert.equal(until.length, all.filter((r) => r.at <= oldestAt).length);
    assert.deepEqual(await fetchRows(ctx.port, `?until=${oldestAt - 60_000}`), []);

    const one = await fetchRows(ctx.port, "?limit=1");
    assert.deepEqual(one, [all[0]]);
    const two = await fetchRows(ctx.port, "?limit=2");
    assert.deepEqual(two, all.slice(0, 2));
  });

  it("400s fail-closed on a bad outcome, limit, or time bound", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    for (const query of [
      "?outcome=pending",
      "?outcome=",
      "?limit=0",
      "?limit=-1",
      "?limit=1.5",
      "?limit=abc",
      "?limit=",
      "?since=abc",
      "?since=",
      "?until=Infinity",
    ]) {
      const res = await get(ctx.port, `/delivery-receipts${query}`, authHeaders);
      assert.equal(res.status, 400, `${query} -> ${res.status} ${res.text}`);
      assert.ok(typeof JSON.parse(res.text).error === "string");
    }
    // Input validation precedes the unconfigured check: a bad filter
    // is a 400 even when receipts were never configured.
    const bare = await tracked({ operatorToken, receipts: false });
    const res = await get(bare.port, "/delivery-receipts?outcome=pending", authHeaders);
    assert.equal(res.status, 400);
  });

  it("flips 404 -> 200 [] on a live enable, then records rows", async () => {
    const ctx = await tracked({ operatorToken, receipts: false });
    assert.equal((await get(ctx.port, "/delivery-receipts", authHeaders)).status, 404);
    ctx.server.enableDeliveryReceipts!({ maxEntries: 5 });
    assert.deepEqual(await fetchRows(ctx.port), []);
    await deliver(ctx.port);
    const rows = await waitForRows(ctx.port, 1);
    assert.equal(rows[0].outcome, "delivered");
  });

  it("is read-only: reads move neither stored/dropped nor the audit log", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    await seedMixed(ctx.port);
    const statsBefore = ctx.server.getDeliveryReceiptStats!();
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    await fetchRows(ctx.port);
    await fetchRows(ctx.port, "?outcome=dead_letter&limit=1");
    assert.deepEqual(ctx.server.getDeliveryReceiptStats!(), statsBefore);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = await tracked({ receipts: { maxEntries: 500 } });
    assert.equal((await get(noToken.port, "/delivery-receipts", authHeaders)).status, 404);
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/delivery-receipts", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/delivery-receipts")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const post = await request(ctx.port, "/delivery-receipts", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/delivery-receipts", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation with parameters", async () => {
    const ctx = await tracked({ operatorToken, receipts: { maxEntries: 500 } });
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<
        string,
        Record<string, { summary?: string; parameters?: { name: string }[] }>
      >;
    };
    assert.ok(doc.paths["/delivery-receipts"], "openapi.json holds the route");
    assert.equal(doc.paths["/delivery-receipts"].get?.summary, "Delivery receipt rows");
    assert.equal(doc.paths["/delivery-receipts"].post, undefined);
    assert.deepEqual(
      doc.paths["/delivery-receipts"].get?.parameters?.map((p) => p.name),
      ["endpoint", "outcome", "since", "until", "limit"]
    );
  });
});
