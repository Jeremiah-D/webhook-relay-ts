import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { createServer as createNetServer, type Server as NetServer, type Socket } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { encodeWsFrame, wsAcceptKey } from "../src/websocket.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "websocket-pool-stats-route-relay-key";
const operatorToken = "op-websocket-pool-stats-route-token";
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

// --- minimal RFC 6455 stub: handshake, echo text frames, auto-pong ------
// (same shape as test/websocket-stats.test.ts)

interface WsStub {
  port: number;
  url: (path?: string) => string;
  received: string[];
  close: () => Promise<void>;
}

async function startWsStub(): Promise<WsStub> {
  const received: string[] = [];
  const sockets = new Set<Socket>();
  const server: NetServer = createNetServer();
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    // Tolerate our own socket errors: when the pool destroys its side
    // while a pong is still unread, the peer sees an RST, and without
    // this handler that surfaces as an uncaught exception.
    socket.on("error", () => {});
    let head = Buffer.alloc(0);
    let handshook = false;
    let buf = Buffer.alloc(0);
    const drain = (): void => {
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        const len = buf[1] & 0x7f;
        let hlen = 2;
        let plen = len;
        if (len === 126) {
          if (buf.length < 4) return;
          plen = buf.readUInt16BE(2);
          hlen = 4;
        }
        const mlen = buf[1] & 0x80 ? 4 : 0;
        if (buf.length < hlen + mlen + plen) return;
        let payload = buf.subarray(hlen + mlen, hlen + mlen + plen);
        if (mlen === 4) {
          const mask = buf.subarray(hlen, hlen + 4);
          const out = Buffer.alloc(plen);
          for (let i = 0; i < plen; i++) out[i] = payload[i] ^ mask[i % 4];
          payload = out;
        }
        buf = buf.subarray(hlen + mlen + plen);
        if (opcode === 0x1) {
          received.push(payload.toString());
          socket.write(encodeWsFrame(0x1, payload, false));
        } else if (opcode === 0x9) socket.write(encodeWsFrame(0xa, payload, false));
        else if (opcode === 0x8) socket.end();
      }
    };
    socket.on("data", (chunk: Buffer) => {
      if (!handshook) {
        head = Buffer.concat([head, chunk]);
        const end = head.indexOf("\r\n\r\n");
        if (end < 0) return;
        const key = head
          .subarray(0, end)
          .toString("latin1")
          .split("\r\n")
          .find((l) => l.toLowerCase().startsWith("sec-websocket-key:"))
          ?.split(":")[1]
          .trim();
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            `Sec-WebSocket-Accept: ${wsAcceptKey(key ?? "")}\r\n\r\n`
        );
        handshook = true;
        buf = head.subarray(end + 4);
        drain();
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      drain();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    port: addr.port,
    url: (path = "/hook") => `ws://127.0.0.1:${addr.port}${path}`,
    received,
    close: async () => {
      for (const s of sockets) s.destroy();
      server.close();
      await new Promise((r) => server.once("close", r));
    },
  };
}

interface OriginRow {
  origin: string;
  activeConnections: number;
  messagesOut: number;
  messagesIn: number;
  created: number;
  reused: number;
  deflatedOut: number;
  deflatedIn: number;
  pingRttMs?: number;
  compressionRatio?: number;
  muxOut?: number;
  muxIn?: number;
}

interface StatsBody {
  created: number;
  reused: number;
  destroyed: number;
  pingTimeouts: number;
  deflatedOut: number;
  deflatedIn: number;
  muxOut: number;
  muxIn: number;
  muxQueued: number;
  idle: number;
  busy: number;
  muxInFlight: number;
  origins: OriginRow[];
}

const STATS_KEYS = [
  "created",
  "reused",
  "destroyed",
  "pingTimeouts",
  "deflatedOut",
  "deflatedIn",
  "muxOut",
  "muxIn",
  "muxQueued",
  "idle",
  "busy",
  "muxInFlight",
  "origins",
];

const ORIGIN_KEYS = [
  "origin",
  "activeConnections",
  "messagesOut",
  "messagesIn",
  "created",
  "reused",
  "deflatedOut",
  "deflatedIn",
];

interface RelayOpts {
  operatorToken?: string;
  customSender?: boolean;
  // Second ws origin reached via a content route on { route: "b" }.
  secondOrigin?: boolean;
}

/**
 * A relay forwarding to a ws stub. maxAttempts 1 keeps one post = one
 * delivery attempt, so pool counters are exact. The relay-level pool
 * probes idle connections every 30s by default, far beyond a test's
 * lifetime, so no ping RTT can appear mid-test.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const stub = await startWsStub();
  const stubB = opts.secondOrigin ? await startWsStub() : undefined;
  const dir = mkdtempSync(join(tmpdir(), "websocket-pool-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: stub.url(),
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(stubB === undefined
      ? {}
      : {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: stubB.url(),
            },
          ],
        }),
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  const close = async () => {
    await stop(server as unknown as Server);
    await stub.close();
    await stubB?.close();
  };
  return { server, audit, stub, stubB, port, close };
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
  const res = await get(port, "/websocket-pool-stats", authHeaders);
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
        `timed out waiting for websocket pool stats, last seen ${JSON.stringify(body)}`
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

describe("WR-646 GET /websocket-pool-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({ operatorToken });
  });

  afterEach(async () => {
    try {
      await ctx.close();
    } finally {
      for (const made of extra.splice(0)) await made.close();
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/websocket-pool-stats");
    assert.ok(entry, "registry holds /websocket-pool-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("reads a fresh relay as an all-zero snapshot with origins: [], not 404", async () => {
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, {
      created: 0,
      reused: 0,
      destroyed: 0,
      pingTimeouts: 0,
      deflatedOut: 0,
      deflatedIn: 0,
      muxOut: 0,
      muxIn: 0,
      muxQueued: 0,
      idle: 0,
      busy: 0,
      muxInFlight: 0,
      origins: [],
    });
    assert.deepEqual(Object.keys(body), STATS_KEYS);
  });

  it("404s with the exact wording for a custom sender, which carries no pool", async () => {
    const made = await spawn({ operatorToken, customSender: true });
    const res = await get(made.port, "/websocket-pool-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "websocket pool is not available",
    });
  });

  it("counts a first ws delivery as created=1 with the exact origin row, no payload", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await waitForDelivered(ctx, 1);
    const body = await waitForStats(
      ctx.port,
      (b) => b.created === 1 && b.idle === 1 && b.busy === 0
    );
    assert.deepEqual(body, {
      created: 1,
      reused: 0,
      destroyed: 0,
      pingTimeouts: 0,
      deflatedOut: 0,
      deflatedIn: 0,
      muxOut: 0,
      muxIn: 0,
      muxQueued: 0,
      idle: 1,
      busy: 0,
      muxInFlight: 0,
      origins: [
        {
          origin: `ws://127.0.0.1:${ctx.stub.port}`,
          activeConnections: 1,
          messagesOut: 1,
          messagesIn: 1,
          created: 1,
          reused: 0,
          deflatedOut: 0,
          deflatedIn: 0,
        },
      ],
    });
    assert.deepEqual(Object.keys(body), STATS_KEYS);
    assert.deepEqual(Object.keys(body.origins[0]), ORIGIN_KEYS);
    const raw = await get(ctx.port, "/websocket-pool-stats", authHeaders);
    assert.ok(!raw.text.includes("4200"), "no payload bytes in the read-back");
    assert.ok(!raw.text.includes("amount_cents"), "no payload fields in the read-back");
    assert.equal(ctx.stub.received.length, 1);
  });

  it("a second sequential delivery reuses the connection and idle settles back to 1", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await postHook(ctx.port, { n: 2 });
    await waitForDelivered(ctx, 2);
    const body = await waitForStats(
      ctx.port,
      (b) => b.reused === 1 && b.idle === 1 && b.busy === 0
    );
    assert.equal(body.created, 1);
    assert.equal(body.reused, 1);
    assert.equal(body.destroyed, 0);
    assert.equal(body.idle, 1);
    assert.equal(body.busy, 0);
    assert.deepEqual(body.origins, [
      {
        origin: `ws://127.0.0.1:${ctx.stub.port}`,
        activeConnections: 1,
        messagesOut: 2,
        messagesIn: 2,
        created: 1,
        reused: 1,
        deflatedOut: 0,
        deflatedIn: 0,
      },
    ]);
    assert.equal(ctx.stub.received.length, 2);
  });

  it("keeps two origins sorted by origin with no cross-talk", async () => {
    const made = await spawn({ operatorToken, secondOrigin: true });
    assert.ok(made.stubB);
    // Origin A once, origin B twice (second B delivery reuses).
    await postHook(made.port, { n: 1 });
    await waitForDelivered(made, 1);
    await postHook(made.port, { route: "b", n: 2 });
    await waitForDelivered(made, 2);
    await postHook(made.port, { route: "b", n: 3 });
    await waitForDelivered(made, 3);
    const body = await waitForStats(
      made.port,
      (b) => b.created === 2 && b.reused === 1 && b.idle === 2 && b.busy === 0
    );
    const originA = `ws://127.0.0.1:${made.stub.port}`;
    const originB = `ws://127.0.0.1:${made.stubB.port}`;
    const expected = [
      {
        origin: originA,
        activeConnections: 1,
        messagesOut: 1,
        messagesIn: 1,
        created: 1,
        reused: 0,
        deflatedOut: 0,
        deflatedIn: 0,
      },
      {
        origin: originB,
        activeConnections: 1,
        messagesOut: 2,
        messagesIn: 2,
        created: 1,
        reused: 1,
        deflatedOut: 0,
        deflatedIn: 0,
      },
    ].sort((x, y) => (x.origin < y.origin ? -1 : 1));
    assert.deepEqual(body.origins, expected);
    assert.deepEqual(
      body.origins.map((r) => r.origin),
      [originA, originB].sort()
    );
    assert.equal(body.destroyed, 0);
    assert.equal(made.stub.received.length, 1);
    assert.equal(made.stubB.received.length, 2);
  });

  it("omits ping/deflate/mux optional origin fields before any of them run", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    const body = await waitForStats(ctx.port, (b) => b.created === 1);
    assert.equal(body.origins.length, 1);
    const row = body.origins[0] as unknown as Record<string, unknown>;
    for (const key of ["pingRttMs", "compressionRatio", "muxOut", "muxIn"]) {
      assert.ok(!(key in row), `${key} absent before use`);
    }
    assert.deepEqual(Object.keys(row), ORIGIN_KEYS);
    // Pool-level deflate/mux counters are always present, still zero.
    assert.equal(body.deflatedOut, 0);
    assert.equal(body.deflatedIn, 0);
    assert.equal(body.muxOut, 0);
    assert.equal(body.muxIn, 0);
    assert.equal(body.muxQueued, 0);
    assert.equal(body.muxInFlight, 0);
    assert.equal(body.pingTimeouts, 0);
  });

  it("is read-only: repeated reads move neither counts nor the audit log", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await waitForStats(ctx.port, (b) => b.created === 1 && b.idle === 1);
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/websocket-pool-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const bad = "Bearer " + ["wrong", "token"].join("-");
    assert.equal(
      (await get(ctx.port, "/websocket-pool-stats", { authorization: bad })).status,
      403
    );
    assert.equal((await get(ctx.port, "/websocket-pool-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/websocket-pool-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/websocket-pool-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/websocket-pool-stats"], "openapi.json holds /websocket-pool-stats");
    assert.equal(
      doc.paths["/websocket-pool-stats"].get?.summary,
      "Outbound WebSocket connection pool stats"
    );
    assert.equal(doc.paths["/websocket-pool-stats"].post, undefined);
  });
});
