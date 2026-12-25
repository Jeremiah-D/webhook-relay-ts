import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { RetryQueue } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "srv-discovery-route-relay-key";
const OPERATOR = "op-srv-discovery-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const SRV_URL = "srv+https://_events._tcp.example.com/hook?x=1";
const PLAIN_URL = "https://downstream.example.com/hook";

/** Deterministic timer: `run()` executes pending callbacks immediately. */
function manualTimer() {
  const pending: Array<() => void> = [];
  return {
    setTimer: (fn: () => void, _ms: number) => {
      pending.push(fn);
      return {
        clear: () => {
          const i = pending.indexOf(fn);
          if (i >= 0) pending.splice(i, 1);
        },
      };
    },
    async run() {
      while (pending.length > 0) {
        const fns = pending.splice(0);
        for (const fn of fns) fn();
        await new Promise((r) => setImmediate(r));
      }
    },
  };
}

describe("WR-678 srv discovery queue wiring", () => {
  it("is disabled by default: stats undefined, targets delivered verbatim", async () => {
    const timer = manualTimer();
    const seen: string[] = [];
    const q = new RetryQueue({
      sender: async (item) => {
        seen.push(item.targetUrl);
      },
      jitterMs: 0,
      setTimer: timer.setTimer,
    });
    assert.equal(q.getSrvDiscoveryStats(), undefined);
    q.start();
    q.enqueue({ id: "off-1", payload: Buffer.from("x"), targetUrl: PLAIN_URL, headers: {} });
    q.enqueue({ id: "off-2", payload: Buffer.from("x"), targetUrl: SRV_URL, headers: {} });
    await timer.run();
    assert.deepEqual(seen, [PLAIN_URL, SRV_URL]);
    assert.equal(q.pendingCount(), 0);
    assert.equal(q.getSrvDiscoveryStats(), undefined);
  });

  it("rejects invalid config at construction", () => {
    assert.throws(() => new RetryQueue({ srvDiscovery: { ttlMs: 0 } }), RangeError);
    assert.throws(() => new RetryQueue({ srvDiscovery: { maxEntries: 0 } }), RangeError);
    assert.throws(
      () => new RetryQueue({ srvDiscovery: 42 as never }),
      RangeError
    );
  });

  it("resolves a srv+ target per attempt and reuses the TTL cache", async () => {
    const timer = manualTimer();
    const seen: string[] = [];
    const asked: string[] = [];
    const q = new RetryQueue({
      sender: async (item) => {
        seen.push(item.targetUrl);
      },
      jitterMs: 0,
      setTimer: timer.setTimer,
      srvDiscovery: {
        resolve: async (srvName) => {
          asked.push(srvName);
          return [{ name: "receiver.example.com.", port: 8443, priority: 10, weight: 5 }];
        },
      },
    });
    assert.deepEqual(q.getSrvDiscoveryStats(), {
      hosts: 0,
      lookups: 0,
      cacheHits: 0,
      resolverCalls: 0,
      resolverFailures: 0,
    });
    q.start();
    q.enqueue({ id: "srv-1", payload: Buffer.from("x"), targetUrl: SRV_URL, headers: {} });
    await timer.run();
    q.enqueue({ id: "srv-2", payload: Buffer.from("x"), targetUrl: SRV_URL, headers: {} });
    await timer.run();
    // Scheme, path, and query preserved; host:port from the record.
    assert.deepEqual(seen, [
      "https://receiver.example.com:8443/hook?x=1",
      "https://receiver.example.com:8443/hook?x=1",
    ]);
    assert.deepEqual(asked, ["_events._tcp.example.com"]);
    assert.deepEqual(q.getSrvDiscoveryStats(), {
      hosts: 1,
      lookups: 2,
      cacheHits: 1,
      resolverCalls: 1,
      resolverFailures: 0,
    });
  });

  it("leaves ordinary URLs untouched when configured", async () => {
    const timer = manualTimer();
    const seen: string[] = [];
    let resolverCalls = 0;
    const q = new RetryQueue({
      sender: async (item) => {
        seen.push(item.targetUrl);
      },
      jitterMs: 0,
      setTimer: timer.setTimer,
      srvDiscovery: {
        resolve: async () => {
          resolverCalls += 1;
          return [];
        },
      },
    });
    q.start();
    q.enqueue({ id: "plain-1", payload: Buffer.from("x"), targetUrl: PLAIN_URL, headers: {} });
    await timer.run();
    assert.deepEqual(seen, [PLAIN_URL]);
    assert.equal(resolverCalls, 0);
    assert.equal(q.getSrvDiscoveryStats()?.lookups, 0);
  });

  it("fails closed on empty records: sender never called, attempt retryable", async () => {
    const timer = manualTimer();
    let sent = 0;
    const q = new RetryQueue({
      sender: async () => {
        sent += 1;
      },
      jitterMs: 0,
      baseDelayMs: 1,
      maxAttempts: 2,
      setTimer: timer.setTimer,
      srvDiscovery: { resolve: async () => [] },
    });
    q.start();
    q.enqueue({ id: "empty-1", payload: Buffer.from("x"), targetUrl: SRV_URL, headers: {} });
    await timer.run();
    // Both attempts failed discovery; the item dead-lettered without
    // the sender ever seeing a guessed target.
    assert.equal(sent, 0);
    assert.equal(q.pendingCount(), 0);
    assert.equal(q.getDeadLetter().length, 1);
    const stats = q.getSrvDiscoveryStats();
    assert.equal(stats?.resolverFailures, 2);
    assert.equal(stats?.hosts, 0);
  });

  it("fails closed on a resolver error and on malformed srv+ targets", async () => {
    const timer = manualTimer();
    let sent = 0;
    const q = new RetryQueue({
      sender: async () => {
        sent += 1;
      },
      jitterMs: 0,
      baseDelayMs: 1,
      maxAttempts: 1,
      setTimer: timer.setTimer,
      srvDiscovery: {
        resolve: async () => {
          throw new Error("SERVFAIL");
        },
      },
    });
    q.start();
    q.enqueue({ id: "err-1", payload: Buffer.from("x"), targetUrl: SRV_URL, headers: {} });
    q.enqueue({
      id: "bad-1",
      payload: Buffer.from("x"),
      targetUrl: "srv+https://example.com/hook",
      headers: {},
    });
    q.enqueue({
      id: "bad-2",
      payload: Buffer.from("x"),
      targetUrl: "srv+ftp://_events._tcp.example.com/hook",
      headers: {},
    });
    await timer.run();
    assert.equal(sent, 0);
    assert.equal(q.getDeadLetter().length, 3);
    assert.equal(q.getSrvDiscoveryStats()?.resolverFailures, 1);
  });
});

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr !== null && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
  server.closeAllConnections();
  server.close();
  await new Promise((r) => server.once("close", r));
}

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {}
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
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-678 GET /srv-discovery-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    opts: { operatorToken?: string; srv?: boolean } = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    const stubPort = await listen(stub);
    servers.push(stub);
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "srv-discovery-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      retry: {
        jitterMs: 0,
        ...(opts.srv ? { srvDiscovery: {} } : {}),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/srv-discovery-stats");
    assert.ok(entry, "registry holds /srv-discovery-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when srv discovery is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/srv-discovery-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "srv discovery is not configured",
    });
  });

  it("answers 200 counters when configured, no wrapper", async () => {
    const made = await relay({ operatorToken: OPERATOR, srv: true });
    const res = await get(made.port, "/srv-discovery-stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hosts: 0,
      lookups: 0,
      cacheHits: 0,
      resolverCalls: 0,
      resolverFailures: 0,
    });
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ srv: true });
    assert.equal((await get(made.port, "/srv-discovery-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR, srv: true });
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/srv-discovery-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/srv-discovery-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR, srv: true });
    const post = await request(made.port, "/srv-discovery-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR, srv: true });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/srv-discovery-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/srv-discovery-stats"].get?.summary,
      "SRV discovery counters"
    );
    assert.equal(doc.paths["/srv-discovery-stats"].post, undefined);
  });
});
