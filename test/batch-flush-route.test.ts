/**
 * WR-699: operator `POST /batch/flush` — manually flush the batch
 * merge buffers ahead of the window, the action counterpart of the
 * read-only GET /batch-config (WR-539) and GET /batch-stats (WR-613)
 * surfaces.
 *
 * Tests:
 * 1. Batching never configured: 404 "batching is not configured",
 *    server mount returns null, no trigger audit.
 * 2. Full flush of two buffered endpoints: exact results, merged
 *    items actually delivered (one batch per endpoint, x-batch-size
 *    exact), batch-stats buffered back to zero.
 * 3. Single-endpoint flush drains only that endpoint.
 * 4. Unknown endpoint: distinct 404, buffers untouched, mount throws
 *    RangeError, no trigger audit.
 * 5. Empty buffers: full flush 200 with no rows, a named
 *    known-but-empty endpoint 200 with flushed 0 — trigger audits
 *    still appended with flushed 0.
 * 6. Audit counts exact: one batch_flushed per flushed batch (no
 *    duplicates), one batch_flush_triggered with the flushed total
 *    and the operator keyId.
 * 7. No body at all flushes every buffered endpoint.
 * 8. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing bearer 403, non-POST 405, empty/non-string endpoint
 *    and bad JSON 400 — buffers untouched throughout.
 * 9. OpenAPI registration: POST-only, admin scope, endpoint optional.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "batch-flush-route-relay-key";
const operatorToken = "op-batch-flush-route-token";
const readerKey = "batch-flush-reader-key";
const EP1 = "http://127.0.0.1:9955/a";
const EP2 = "http://127.0.0.1:9956/b";
const UNKNOWN = "http://127.0.0.1:9957/unknown";
// Long window, high cap: nothing flushes on its own mid-test, so every
// flush counted is a manual one.
const BATCH = { windowMs: 60_000, maxBatchSize: 50 };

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

function req(
  port: number,
  method: string,
  path: string,
  body?: unknown,
  token?: string
) {
  const raw =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (raw !== undefined) headers["content-length"] = String(Buffer.byteLength(raw));
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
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
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

async function postHook(port: number, payload: Record<string, unknown>) {
  const raw = Buffer.from(JSON.stringify(payload));
  const res = await new Promise<{ status: number }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/",
        method: "POST",
        agent: false,
        headers: {
          "x-signature": signSha256(raw, relayKey),
          "content-type": "application/json",
          "content-length": String(raw.length),
        },
      },
      (resp) => {
        resp.resume();
        resp.on("end", () => resolve({ status: resp.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(raw);
  });
  assert.equal(res.status, 202);
}

type StatsRow = {
  endpoint: string;
  batches: number;
  events: number;
  buffered: number;
};

async function fetchStats(port: number, token: string = operatorToken): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/batch-stats", undefined, token);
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
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false installs no batch config at all.
  batch?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "batch-flush-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const sent: Array<{
    targetUrl: string;
    headers: Record<string, string>;
    payload: Buffer;
  }> = [];
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: {
      targetUrl: string;
      headers: Record<string, string>;
      payload: Buffer;
    }) => {
      sent.push({
        targetUrl: item.targetUrl,
        headers: item.headers,
        payload: item.payload,
      });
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
    // { route: "b" } payloads land on EP2; everything else on EP1.
    contentRoutes: [
      {
        id: "to-b",
        matchers: [{ field: "route", op: "equals", value: "b" }],
        targetUrl: EP2,
      },
    ],
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, sent };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-699 POST /batch/flush operator route", () => {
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

  /** Buffer 2 items on EP1 and 1 on EP2; nothing sent yet. */
  async function bufferTwoEndpoints(p: number) {
    await postHook(p, { route: "a", n: 1 });
    await postHook(p, { route: "a", n: 2 });
    await postHook(p, { route: "b", n: 3 });
    const stats = await waitFor(
      () => fetchStats(p),
      (s) => s.length === 2 && s.every((r) => r.buffered > 0)
    );
    const sorted = [...stats].sort((x, y) => x.endpoint.localeCompare(y.endpoint));
    assert.deepEqual(sorted, [
      { endpoint: EP1, batches: 0, events: 0, buffered: 2 },
      { endpoint: EP2, batches: 0, events: 0, buffered: 1 },
    ]);
  }

  it("404s when batching is not configured; mount returns null", async () => {
    const made = await spawn({ operatorToken, batch: false });
    assert.equal(made.server.flushBatchBuffers!(), null);
    const res = await req(made.port, "POST", "/batch/flush", {}, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "batching is not configured" });
    assert.equal(auditEvents(made.audit, "batch_flush_triggered").length, 0);
  });

  it("full flush: exact results, merged items delivered, buffered zero", async () => {
    await bufferTwoEndpoints(port);
    assert.equal(ctx.sent.length, 0, "nothing sent before the flush");

    const res = await req(port, "POST", "/batch/flush", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { endpoint: EP1, flushed: 2 },
        { endpoint: EP2, flushed: 1 },
      ],
    });

    // One merged delivery per endpoint, sizes exact, envelope events
    // carry every buffered item.
    await waitFor(() => ctx.sent.length, (n) => n === 2);
    const byTarget = new Map(ctx.sent.map((s) => [s.targetUrl, s]));
    assert.equal(byTarget.get(EP1)?.headers["x-batch-size"], "2");
    assert.equal(byTarget.get(EP2)?.headers["x-batch-size"], "1");
    const envelope = JSON.parse(byTarget.get(EP1)!.payload.toString()) as {
      events: unknown[];
    };
    assert.equal(envelope.events.length, 2);

    const stats = await fetchStats(port);
    const sorted = [...stats].sort((x, y) => x.endpoint.localeCompare(y.endpoint));
    assert.deepEqual(sorted, [
      { endpoint: EP1, batches: 1, events: 2, buffered: 0 },
      { endpoint: EP2, batches: 1, events: 1, buffered: 0 },
    ]);
  });

  it("single-endpoint flush drains only that endpoint", async () => {
    await bufferTwoEndpoints(port);
    const res = await req(
      port,
      "POST",
      "/batch/flush",
      { endpoint: EP2 },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [{ endpoint: EP2, flushed: 1 }],
    });
    await waitFor(() => ctx.sent.length, (n) => n === 1);
    assert.equal(ctx.sent[0].targetUrl, EP2);
    const stats = await fetchStats(port);
    const sorted = [...stats].sort((x, y) => x.endpoint.localeCompare(y.endpoint));
    assert.deepEqual(sorted, [
      { endpoint: EP1, batches: 0, events: 0, buffered: 2 },
      { endpoint: EP2, batches: 1, events: 1, buffered: 0 },
    ]);
  });

  it("unknown endpoint: distinct 404, buffers untouched, no trigger audit", async () => {
    await bufferTwoEndpoints(port);
    const res = await req(
      port,
      "POST",
      "/batch/flush",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "batch endpoint is not known" });
    assert.equal(ctx.sent.length, 0, "nothing was flushed");
    const stats = await fetchStats(port);
    assert.equal(
      stats.reduce((sum, r) => sum + r.buffered, 0),
      3,
      "every buffered item is still buffered"
    );
    assert.equal(auditEvents(ctx.audit, "batch_flush_triggered").length, 0);
    assert.throws(() => ctx.server.flushBatchBuffers!(UNKNOWN), RangeError);
  });

  it("empty buffers: 200 all-zero, trigger audit still appended", async () => {
    // Nothing ever buffered: full flush is an empty result set.
    const empty = await req(port, "POST", "/batch/flush", {}, operatorToken);
    assert.equal(empty.status, 200);
    assert.deepEqual(JSON.parse(empty.text), { results: [] });

    // A known endpoint whose buffer already drained reads flushed 0.
    await postHook(port, { route: "a" });
    await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.buffered === 1
    );
    const first = await req(
      port,
      "POST",
      "/batch/flush",
      { endpoint: EP1 },
      operatorToken
    );
    assert.deepEqual(JSON.parse(first.text), {
      results: [{ endpoint: EP1, flushed: 1 }],
    });
    const second = await req(
      port,
      "POST",
      "/batch/flush",
      { endpoint: EP1 },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      results: [{ endpoint: EP1, flushed: 0 }],
    });

    const triggers = auditEvents(ctx.audit, "batch_flush_triggered");
    assert.deepEqual(
      triggers.map((t) => t.flushed),
      [0, 1, 0],
      "every trigger audits, including the all-zero ones"
    );
  });

  it("audit counts exact: one batch_flushed per batch, one trigger line", async () => {
    await bufferTwoEndpoints(port);
    const res = await req(port, "POST", "/batch/flush", {}, operatorToken);
    assert.equal(res.status, 200);
    await waitFor(() => ctx.sent.length, (n) => n === 2);

    const flushed = auditEvents(ctx.audit, "batch_flushed");
    assert.equal(flushed.length, 2, "one per flushed batch, no duplicates");
    assert.deepEqual(
      flushed.map((f) => [f.targetUrl, f.size]).sort(),
      [
        [EP1, 2],
        [EP2, 1],
      ].sort()
    );
    const triggers = auditEvents(ctx.audit, "batch_flush_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].flushed, 3);
  });

  it("no body at all flushes every buffered endpoint", async () => {
    await bufferTwoEndpoints(port);
    const res = await req(port, "POST", "/batch/flush", undefined, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { endpoint: EP1, flushed: 2 },
        { endpoint: EP2, flushed: 1 },
      ],
    });
    await waitFor(() => ctx.sent.length, (n) => n === 2);
  });

  it("auth/scope/method/validation failures flush nothing", async () => {
    await postHook(port, { route: "a" });
    await waitFor(
      () => fetchStats(port),
      (s) => s[0]?.buffered === 1
    );
    // Bad bearer and missing bearer: 403.
    assert.equal(
      (await req(port, "POST", "/batch/flush", {}, "wrong-token")).status,
      403
    );
    assert.equal((await req(port, "POST", "/batch/flush", {})).status, 403);
    // Non-POST: 405.
    assert.equal(
      (await req(port, "GET", "/batch/flush", undefined, operatorToken)).status,
      405
    );
    // Empty / non-string endpoint and bad JSON: 400.
    assert.equal(
      (await req(port, "POST", "/batch/flush", { endpoint: "" }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/batch/flush", { endpoint: 42 }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/batch/flush", "not json", operatorToken)).status,
      400
    );
    assert.equal(ctx.sent.length, 0, "nothing flushed");
    assert.equal((await fetchStats(port))[0].buffered, 1, "buffer untouched");
    assert.equal(auditEvents(ctx.audit, "batch_flush_triggered").length, 0);

    // Read-scope key: POST is admin-only (403), buffer still untouched.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await postHook(reader.port, { route: "a" });
    await waitFor(
      () => fetchStats(reader.port, readerKey),
      (s) => s[0]?.buffered === 1
    );
    assert.equal(
      (await req(reader.port, "POST", "/batch/flush", {}, readerKey)).status,
      403
    );
    assert.equal(reader.sent.length, 0);
    assert.equal(auditEvents(reader.audit, "batch_flush_triggered").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    await postHook(plain.port, { route: "a" });
    assert.equal(
      (await req(plain.port, "POST", "/batch/flush", {}, operatorToken)).status,
      404
    );
    assert.equal(plain.sent.length, 0, "still nothing flushed");
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/batch/flush");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, []);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/batch/flush"]?.post;
    assert.ok(op, "OpenAPI document carries POST /batch/flush");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/batch/flush"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, []);
    assert.ok("endpoint" in body.properties);
  });
});
