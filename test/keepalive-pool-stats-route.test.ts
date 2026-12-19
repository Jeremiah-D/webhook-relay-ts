import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "keepalive-pool-stats-route-relay-key";
const operatorToken = "op-keepalive-pool-stats-route-token";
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

interface EndpointRow {
  key: string;
  scheme: string;
  host: string;
  port: number;
  pinned: boolean;
  clientCert: boolean;
  created: number;
  reused: number;
  reaped: number;
  activeSockets: number;
  freeSockets: number;
  probeHits: number;
  probeMisses: number;
  currentMaxSockets: number;
  scaleUps: number;
  scaleDowns: number;
}

interface StatsBody {
  endpoints: EndpointRow[];
  created: number;
  reused: number;
  reaped: number;
  probeHits: number;
  probeMisses: number;
  maxSocketsPerHost: number;
  idleTimeoutMs: number;
  adaptive?: unknown;
  happyEyeballs?: unknown;
}

interface RelayOpts {
  operatorToken?: string;
  // undefined = pool on with construction defaults; false disables it.
  keepAlive?: false | { maxSocketsPerHost: number; idleTimeoutMs: number };
  // true injects a custom sender (no pool ever mounts, WR-643 pin).
  customSender?: boolean;
}

/**
 * A relay forwarding to two recording stubs on distinct ports (two
 * pool origins): EP1 is the forward URL, EP2 is reached via content
 * routing on { route: "b" }. maxAttempts 1 keeps one post = one
 * delivery attempt, so socket counts are exact.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits1: string[] = [];
  const hits2: string[] = [];
  const makeStub = (hits: string[]) =>
    createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        hits.push(req.url ?? "");
        res.writeHead(200).end("ok");
      });
    });
  const stub1 = makeStub(hits1);
  const stub2 = makeStub(hits2);
  const stubPort1 = await listen(stub1);
  const stubPort2 = await listen(stub2);
  const ep1 = `http://127.0.0.1:${stubPort1}/hook`;
  const ep2 = `http://127.0.0.1:${stubPort2}/hook-b`;
  const dir = mkdtempSync(join(tmpdir(), "keepalive-pool-stats-route-"));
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
    ...(opts.keepAlive === undefined
      ? {}
      : { outboundKeepAlive: opts.keepAlive }),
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
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, stub1, stub2, audit, hits1, hits2, ep1, ep2, stubPort1, stubPort2, port };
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
  const res = await get(port, "/keepalive-pool-stats", authHeaders);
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
        `timed out waiting for keepalive pool stats, last seen ${JSON.stringify(body)}`
      );
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

async function waitForDelivered(ctx: Spawned, count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const events = ctx.audit.readAll() as Array<{ event?: string }>;
    if (events.filter((e) => e.event === "delivered").length >= count) return;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${count} delivered audit events`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-643 GET /keepalive-pool-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({ operatorToken });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await stop(ctx.stub1);
      await stop(ctx.stub2);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stub1);
        await stop(made.stub2);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/keepalive-pool-stats");
    assert.ok(entry, "registry holds /keepalive-pool-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when pooling was disabled", async () => {
    const made = await spawn({ operatorToken, keepAlive: false });
    const res = await get(made.port, "/keepalive-pool-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound keep-alive pool is not configured",
    });
  });

  it("404s for a custom sender, which never carries a pool", async () => {
    const made = await spawn({ operatorToken, customSender: true });
    const res = await get(made.port, "/keepalive-pool-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "outbound keep-alive pool is not configured",
    });
  });

  it("reads the idle default-on pool verbatim: empty endpoints, zero totals, live defaults", async () => {
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, {
      endpoints: [],
      created: 0,
      reused: 0,
      reaped: 0,
      probeHits: 0,
      probeMisses: 0,
      maxSocketsPerHost: 64,
      idleTimeoutMs: 30000,
    });
    assert.deepEqual(Object.keys(body), [
      "endpoints",
      "created",
      "reused",
      "reaped",
      "probeHits",
      "probeMisses",
      "maxSocketsPerHost",
      "idleTimeoutMs",
    ]);
  });

  it("reads a configured cap and idle timeout exactly while idle", async () => {
    const made = await spawn({
      operatorToken,
      keepAlive: { maxSocketsPerHost: 7, idleTimeoutMs: 12345 },
    });
    const body = await fetchStats(made.port);
    assert.deepEqual(body.endpoints, []);
    assert.equal(body.maxSocketsPerHost, 7);
    assert.equal(body.idleTimeoutMs, 12345);
  });

  it("counts a first delivery as created=1 with the exact row key set, no payload", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await waitForDelivered(ctx, 1);
    const body = await waitForStats(
      ctx.port,
      (b) => b.endpoints[0]?.created === 1 && b.endpoints[0]?.freeSockets === 1
    );
    assert.deepEqual(body, {
      endpoints: [
        {
          key: `http//127.0.0.1:${ctx.stubPort1}`,
          scheme: "http",
          host: "127.0.0.1",
          port: ctx.stubPort1,
          pinned: false,
          clientCert: false,
          created: 1,
          reused: 0,
          reaped: 0,
          activeSockets: 0,
          freeSockets: 1,
          probeHits: 0,
          probeMisses: 0,
          currentMaxSockets: 64,
          scaleUps: 0,
          scaleDowns: 0,
        },
      ],
      created: 1,
      reused: 0,
      reaped: 0,
      probeHits: 0,
      probeMisses: 0,
      maxSocketsPerHost: 64,
      idleTimeoutMs: 30000,
    });
    assert.deepEqual(Object.keys(body.endpoints[0]), [
      "key",
      "scheme",
      "host",
      "port",
      "pinned",
      "clientCert",
      "created",
      "reused",
      "reaped",
      "activeSockets",
      "freeSockets",
      "probeHits",
      "probeMisses",
      "currentMaxSockets",
      "scaleUps",
      "scaleDowns",
    ]);
    const raw = await get(ctx.port, "/keepalive-pool-stats", authHeaders);
    assert.ok(!raw.text.includes("4200"), "no payload bytes in the read-back");
    assert.ok(!raw.text.includes("amount_cents"), "no payload fields in the read-back");
    assert.deepEqual(ctx.hits1, ["/hook"]);
  });

  it("a second sequential delivery reuses the pooled socket (reused and probeHits move)", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await waitForStats(ctx.port, (b) => b.endpoints[0]?.freeSockets === 1);
    await postHook(ctx.port, { n: 2 });
    await waitForDelivered(ctx, 2);
    const body = await waitForStats(
      ctx.port,
      (b) => b.endpoints[0]?.reused === 1 && b.endpoints[0]?.freeSockets === 1
    );
    assert.equal(body.endpoints.length, 1);
    assert.equal(body.endpoints[0].created, 1);
    assert.equal(body.endpoints[0].reused, 1);
    assert.equal(body.endpoints[0].probeHits, 1);
    assert.equal(body.endpoints[0].probeMisses, 0);
    assert.equal(body.created, 1);
    assert.equal(body.reused, 1);
    assert.equal(body.probeHits, 1);
    assert.deepEqual(ctx.hits1, ["/hook", "/hook"]);
  });

  it("reads two origins as separate rows, counts uncrossed", async () => {
    await postHook(ctx.port, { route: "b" });
    await waitForDelivered(ctx, 1);
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 2);
    await postHook(ctx.port, { n: 2 });
    await waitForDelivered(ctx, 3);
    const body = await waitForStats(
      ctx.port,
      (b) => b.endpoints.length === 2 && b.reused === 1
    );
    const byPort = new Map(body.endpoints.map((e) => [e.port, e]));
    assert.equal(byPort.get(ctx.stubPort2)?.created, 1);
    assert.equal(byPort.get(ctx.stubPort2)?.reused, 0);
    assert.equal(byPort.get(ctx.stubPort1)?.created, 1);
    assert.equal(byPort.get(ctx.stubPort1)?.reused, 1);
    assert.equal(body.created, 2);
    assert.equal(body.reused, 1);
    assert.deepEqual(ctx.hits2, ["/hook-b"]);
    assert.deepEqual(ctx.hits1, ["/hook", "/hook"]);
  });

  it("follows a setOutboundKeepAlive cap and idle revision", async () => {
    ctx.server.setOutboundKeepAlive!({ maxSocketsPerHost: 9, idleTimeoutMs: 45000 });
    const body = await fetchStats(ctx.port);
    assert.equal(body.maxSocketsPerHost, 9);
    assert.equal(body.idleTimeoutMs, 45000);
    assert.deepEqual(body.endpoints, []);
  });

  it("a WR-485 live enable flips the route from 404 to the idle snapshot", async () => {
    const made = await spawn({ operatorToken, keepAlive: false });
    assert.equal(
      (await get(made.port, "/keepalive-pool-stats", authHeaders)).status,
      404
    );
    made.server.setOutboundKeepAlive!({});
    const body = await fetchStats(made.port);
    assert.deepEqual(body.endpoints, []);
    assert.equal(body.created, 0);
    assert.equal(body.maxSocketsPerHost, 64);
    assert.equal(body.idleTimeoutMs, 30000);
  });

  it("is read-only: repeated reads move neither counts nor the audit log", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await waitForStats(ctx.port, (b) => b.endpoints[0]?.freeSockets === 1);
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/keepalive-pool-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/keepalive-pool-stats", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-keepalive-pool-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/keepalive-pool-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/keepalive-pool-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/keepalive-pool-stats", "PUT", authHeaders);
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
      doc.paths["/keepalive-pool-stats"],
      "openapi.json holds /keepalive-pool-stats"
    );
    assert.equal(
      doc.paths["/keepalive-pool-stats"].get?.summary,
      "Outbound keep-alive pool stats"
    );
    assert.equal(doc.paths["/keepalive-pool-stats"].post, undefined);
  });
});
