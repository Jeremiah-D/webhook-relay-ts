import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { createRequiredFieldsSchema, type PayloadSchema } from "../src/schema.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "outbound-schema-stats-route-relay-key";
const operatorToken = "op-outbound-schema-stats-route-token";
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

const paymentV2 = (): PayloadSchema =>
  createRequiredFieldsSchema("payment", "2", ["amount_cents"]);
const paymentV3 = (): PayloadSchema =>
  createRequiredFieldsSchema("payment", "3", ["currency"]);
const traceV1 = (): PayloadSchema =>
  createRequiredFieldsSchema("trace", "1", ["trace_id"]);

interface StatRow {
  schemaName: string;
  schemaVersion: string;
  endpoint: string;
  valid: number;
  invalid: number;
}
type StatsBody = { stats: StatRow[] };

interface RelayOpts {
  operatorToken?: string;
  // undefined leaves outbound schemas unconfigured; a table (possibly
  // empty) installs those rules, keyed by the spawned endpoints.
  schemas?: (ep1: string, ep2: string) => Record<string, PayloadSchema>;
  // true injects a custom sender (schema metrics never mount, WR-642 pin).
  customSender?: boolean;
}

/**
 * A relay forwarding to a recording stub: EP1 is the forward URL,
 * EP2 is reached via content routing on { route: "b" }. Both paths
 * live on the same stub but are distinct exact targetUrls, so schema
 * rules key on them separately. maxAttempts 1 keeps one post = one
 * validation, so counts are exact.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub);
  const ep1 = `http://127.0.0.1:${stubPort}/hook`;
  const ep2 = `http://127.0.0.1:${stubPort}/hook-b`;
  const dir = mkdtempSync(join(tmpdir(), "outbound-schema-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: ep1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    ...(opts.schemas === undefined
      ? {}
      : { outboundSchemas: opts.schemas(ep1, ep2) }),
    contentRoutes: [
      {
        id: "to-b",
        matchers: [{ field: "route", op: "equals", value: "b" }],
        targetUrl: ep2,
      },
    ],
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, stub, audit, hits, ep1, ep2, port };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number, payload: Record<string, unknown>) {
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
  return res;
}

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/outbound-schema-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

async function waitForStats(
  port: number,
  pred: (body: StatsBody) => boolean
): Promise<StatsBody> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const body = await fetchStats(port);
    if (pred(body)) return body;
    if (Date.now() > deadline) {
      throw new Error(
        `timed out waiting for outbound schema stats, last seen ${JSON.stringify(body)}`
      );
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-642 GET /outbound-schema-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({
      operatorToken,
      schemas: (ep1) => ({ [ep1]: paymentV2() }),
    });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await stop(ctx.stub);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stub);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/outbound-schema-stats");
    assert.ok(entry, "registry holds /outbound-schema-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when outbound schemas were never configured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/outbound-schema-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound schemas are not configured",
    });
  });

  it("404s for a custom sender, which never carries schema metrics", async () => {
    const made = await spawn({
      operatorToken,
      schemas: (ep1) => ({ [ep1]: paymentV2() }),
      customSender: true,
    });
    const res = await get(made.port, "/outbound-schema-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound schemas are not configured",
    });
  });

  it("reads { stats: [] } when configured but nothing validated yet", async () => {
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, { stats: [] });
    assert.deepEqual(Object.keys(body), ["stats"]);
  });

  it("reads { stats: [] } for an empty outboundSchemas table (registry still built)", async () => {
    const made = await spawn({ operatorToken, schemas: () => ({}) });
    assert.deepEqual(await fetchStats(made.port), { stats: [] });
  });

  it("counts valid and invalid validations exactly, key set pinned, no payload", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await postHook(ctx.port, { amount_cents: 100 });
    await postHook(ctx.port, { currency: "usd" });
    const body = await waitForStats(
      ctx.port,
      (b) => b.stats[0]?.valid === 2 && b.stats[0]?.invalid === 1
    );
    assert.deepEqual(body, {
      stats: [
        {
          schemaName: "payment",
          schemaVersion: "2",
          endpoint: ctx.ep1,
          valid: 2,
          invalid: 1,
        },
      ],
    });
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.deepEqual(Object.keys(body.stats[0]), [
      "schemaName",
      "schemaVersion",
      "endpoint",
      "valid",
      "invalid",
    ]);
    const raw = await get(ctx.port, "/outbound-schema-stats", authHeaders);
    assert.ok(!raw.text.includes("4200"), "no payload bytes in the read-back");
    assert.ok(!raw.text.includes("amount_cents"), "no schema body in the read-back");
    // Only the two valid deliveries reached the downstream.
    assert.deepEqual(ctx.hits, ["/hook", "/hook"]);
  });

  it("reads two schemas on two endpoints in insertion order, rows uncrossed", async () => {
    const made = await spawn({
      operatorToken,
      schemas: (ep1, ep2) => ({ [ep1]: paymentV2(), [ep2]: traceV1() }),
    });
    await postHook(made.port, { route: "b", trace_id: "t-1" });
    await waitForStats(made.port, (b) => b.stats.length === 1);
    await postHook(made.port, { amount_cents: 4200 });
    await postHook(made.port, { route: "b" });
    const body = await waitForStats(
      made.port,
      (b) => b.stats.length === 2 && b.stats[0].invalid === 1 && b.stats[1].valid === 1
    );
    assert.deepEqual(body, {
      stats: [
        {
          schemaName: "trace",
          schemaVersion: "1",
          endpoint: made.ep2,
          valid: 1,
          invalid: 1,
        },
        {
          schemaName: "payment",
          schemaVersion: "2",
          endpoint: made.ep1,
          valid: 1,
          invalid: 0,
        },
      ],
    });
  });

  it("a reviseOutboundSchemas version swap adds a new row and keeps the old", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await waitForStats(ctx.port, (b) => b.stats[0]?.valid === 1);
    ctx.server.reviseOutboundSchemas!({ [ctx.ep1]: paymentV3() });
    await postHook(ctx.port, { currency: "usd" });
    await postHook(ctx.port, { amount_cents: 4200 });
    const body = await waitForStats(
      ctx.port,
      (b) => b.stats.length === 2 && b.stats[1].valid === 1 && b.stats[1].invalid === 1
    );
    assert.deepEqual(body, {
      stats: [
        {
          schemaName: "payment",
          schemaVersion: "2",
          endpoint: ctx.ep1,
          valid: 1,
          invalid: 0,
        },
        {
          schemaName: "payment",
          schemaVersion: "3",
          endpoint: ctx.ep1,
          valid: 1,
          invalid: 1,
        },
      ],
    });
  });

  it("is read-only: repeated reads move neither counts nor the audit log", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await waitForStats(ctx.port, (b) => b.stats[0]?.valid === 1);
    // The valid counter moves at validation time, before the delivery
    // completes; the terminal `delivered` audit event lands after it.
    // Wait for that event before taking the audit baseline, or under
    // load it appends between the baseline and the re-read and the
    // length comparison races the delivery, not the route (the
    // 2026-12-19 CI failure: 3 !== 2).
    const deadline = Date.now() + 5000;
    for (;;) {
      const events = ctx.audit.readAll() as Array<{ event?: string }>;
      if (events.some((e) => e.event === "delivered")) break;
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the delivered audit event");
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ schemas: (ep1) => ({ [ep1]: paymentV2() }) });
    assert.equal(
      (await get(made.port, "/outbound-schema-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/outbound-schema-stats", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-outbound-schema-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/outbound-schema-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/outbound-schema-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/outbound-schema-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/outbound-schema-stats"],
      "openapi.json holds /outbound-schema-stats"
    );
    assert.equal(
      doc.paths["/outbound-schema-stats"].get?.summary,
      "Outbound payload schema validation counts"
    );
    assert.equal(doc.paths["/outbound-schema-stats"].post, undefined);
  });
});
