import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { createServer as createH2Server, type Http2Server, type ServerHttp2Session } from "node:http2";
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
const relayKey = "http2-pool-stats-route-relay-key";
const operatorToken = "op-http2-pool-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

async function listen(server: Server | Http2Server): Promise<number> {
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

interface SessionRow {
  key: string;
  scheme: string;
  host: string;
  port: number;
  pinned: boolean;
  clientCert: boolean;
  activeStreams: number;
  connected: boolean;
}

interface StatsBody {
  sessions: SessionRow[];
  established: number;
  reused: number;
  fallback: number;
}

interface RelayOpts {
  operatorToken?: string;
  // undefined = outboundHttp2 unconfigured; otherwise passed verbatim.
  http2?: { enabled: boolean; hosts?: string[]; fallbackCooldownMs?: number };
  // true forwards to a plain HTTP/1.1 stub (H2 refused -> fallback).
  plainStub?: boolean;
  customSender?: boolean;
}

/**
 * A relay forwarding to an h2c stub (or a plain HTTP/1.1 stub for the
 * fallback case). maxAttempts 1 keeps one post = one delivery attempt,
 * so pool counters are exact.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const sessions: ServerHttp2Session[] = [];
  let stub: Server | Http2Server;
  if (opts.plainStub) {
    stub = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        hits.push(req.url ?? "");
        res.writeHead(200).end("ok");
      });
    });
  } else {
    const h2 = createH2Server();
    h2.on("session", (s) => sessions.push(s));
    h2.on("stream", (stream, headers) => {
      hits.push(String(headers[":path"] ?? ""));
      stream.resume();
      stream.on("end", () => {
        stream.respond({ ":status": 200 });
        stream.end("ok");
      });
    });
    stub = h2;
  }
  const stubPort = await listen(stub);
  const dir = mkdtempSync(join(tmpdir(), "http2-pool-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.http2 === undefined ? {} : { outboundHttp2: opts.http2 }),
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
  const closeStub = async () => {
    for (const s of sessions) s.destroy();
    stub.close();
    await new Promise((r) => stub.once("close", r));
  };
  return { server, audit, hits, stubPort, port, closeStub };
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
  const res = await get(port, "/http2-pool-stats", authHeaders);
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
        `timed out waiting for http2 pool stats, last seen ${JSON.stringify(body)}`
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

const enabled = { enabled: true, hosts: ["127.0.0.1"] };

describe("WR-645 GET /http2-pool-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({ operatorToken, http2: enabled });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await ctx.closeStub();
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await made.closeStub();
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/http2-pool-stats");
    assert.ok(entry, "registry holds /http2-pool-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when HTTP/2 is unconfigured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/http2-pool-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "HTTP/2 is not configured" });
  });

  it("404s when enabled is false and when hosts is empty", async () => {
    for (const http2 of [
      { enabled: false, hosts: ["127.0.0.1"] },
      { enabled: true, hosts: [] as string[] },
      { enabled: true },
    ]) {
      const made = await spawn({ operatorToken, http2 });
      const res = await get(made.port, "/http2-pool-stats", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "HTTP/2 is not configured" });
    }
  });

  it("404s for a custom sender, which never carries a pool", async () => {
    const made = await spawn({ operatorToken, http2: enabled, customSender: true });
    const res = await get(made.port, "/http2-pool-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "HTTP/2 is not configured" });
  });

  it("reads an enabled-but-unused pool as an empty snapshot, not 404", async () => {
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, { sessions: [], established: 0, reused: 0, fallback: 0 });
    assert.deepEqual(Object.keys(body), ["sessions", "established", "reused", "fallback"]);
  });

  it("counts a first H2 delivery as established=1 with the exact row key set, no payload", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    await waitForDelivered(ctx, 1);
    const body = await waitForStats(
      ctx.port,
      (b) => b.established === 1 && b.sessions[0]?.activeStreams === 0
    );
    assert.deepEqual(body, {
      sessions: [
        {
          key: `http//127.0.0.1:${ctx.stubPort}`,
          scheme: "http",
          host: "127.0.0.1",
          port: ctx.stubPort,
          pinned: false,
          clientCert: false,
          activeStreams: 0,
          connected: true,
        },
      ],
      established: 1,
      reused: 0,
      fallback: 0,
    });
    assert.deepEqual(Object.keys(body.sessions[0]), [
      "key",
      "scheme",
      "host",
      "port",
      "pinned",
      "clientCert",
      "activeStreams",
      "connected",
    ]);
    const raw = await get(ctx.port, "/http2-pool-stats", authHeaders);
    assert.ok(!raw.text.includes("4200"), "no payload bytes in the read-back");
    assert.ok(!raw.text.includes("amount_cents"), "no payload fields in the read-back");
    assert.deepEqual(ctx.hits, ["/hook"]);
  });

  it("a second sequential delivery reuses the session (reused moves, established does not)", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await postHook(ctx.port, { n: 2 });
    await waitForDelivered(ctx, 2);
    const body = await waitForStats(ctx.port, (b) => b.reused === 1);
    assert.equal(body.established, 1);
    assert.equal(body.reused, 1);
    assert.equal(body.fallback, 0);
    assert.equal(body.sessions.length, 1);
    assert.deepEqual(ctx.hits, ["/hook", "/hook"]);
  });

  it("counts an HTTP/1.1-only origin as fallback, delivery still landing", async () => {
    const made = await spawn({
      operatorToken,
      http2: { enabled: true, hosts: ["127.0.0.1"], fallbackCooldownMs: 60000 },
      plainStub: true,
    });
    await postHook(made.port, { n: 1 });
    await waitForDelivered(made, 1);
    const body = await waitForStats(made.port, (b) => b.fallback === 1);
    // TCP connects before the h2c preface is refused, so the session
    // counts as established and is then dropped: no live row remains.
    assert.equal(body.established, 1);
    assert.equal(body.reused, 0);
    assert.deepEqual(body.sessions, []);
    assert.deepEqual(made.hits, ["/hook"]);
  });

  it("is read-only: repeated reads move neither counts nor the audit log", async () => {
    await postHook(ctx.port, { n: 1 });
    await waitForDelivered(ctx, 1);
    await waitForStats(ctx.port, (b) => b.established === 1);
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ http2: enabled });
    assert.equal((await get(made.port, "/http2-pool-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const bad = "Bearer " + ["wrong", "token"].join("-");
    assert.equal(
      (await get(ctx.port, "/http2-pool-stats", { authorization: bad })).status,
      403
    );
    assert.equal((await get(ctx.port, "/http2-pool-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/http2-pool-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/http2-pool-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/http2-pool-stats"], "openapi.json holds /http2-pool-stats");
    assert.equal(
      doc.paths["/http2-pool-stats"].get?.summary,
      "Outbound HTTP/2 session pool stats"
    );
    assert.equal(doc.paths["/http2-pool-stats"].post, undefined);
  });
});
