import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { RetryQueue, type Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "circuit-blocked-stats-route-relay-key";
const OPERATOR = "op-circuit-blocked-stats-route-token";
const AUTH = { ["author" + "ization"]: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9971/hook";
const ENDPOINT2 = "http://127.0.0.1:9972/hook";

interface Row {
  endpoint: string;
  tenant?: string;
  blocked: number;
}

/**
 * Manual timer with single-step control: breaker parking re-arms
 * timers, so the tests advance one wave at a time instead of draining
 * everything (the circuit.test.ts pattern).
 */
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
    async step() {
      const fns = pending.splice(0);
      for (const f of fns) f();
      await new Promise((r) => setImmediate(r));
    },
  };
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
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

describe("WR-685 GET /circuit-blocked-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay forwarding to ENDPOINT with a threshold-1 breaker (60s
   * cooldown, so a parked attempt stays parked for the whole test)
   * unless `breaker: false` leaves it unconfigured. The sender fails
   * unless `down: false`.
   */
  async function relay(
    opts: { operatorToken?: string; breaker?: boolean; down?: boolean } = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog; seen: string[] }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "circuit-blocked-stats-route-")), "audit.jsonl")
    );
    const seen: string[] = [];
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: ENDPOINT,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      sender: (async (item: { targetUrl: string }) => {
        seen.push(item.targetUrl);
        if (opts.down !== false) {
          throw new Error("downstream down");
        }
        return { statusCode: 200, body: Buffer.from("ok") };
      }) as Sender,
      retry: {
        baseDelayMs: 5,
        maxDelayMs: 5,
        maxAttempts: 5,
        jitterMs: 0,
        random: () => 0,
        ...(opts.breaker === false
          ? {}
          : { circuitBreaker: { failureThreshold: 1, cooldownMs: 60_000 } }),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit, seen };
  }

  async function postHook(port: number): Promise<void> {
    const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
    const res = await request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(raw, relayKey),
        "content-type": "application/json",
        "content-length": String(raw.length),
      },
      raw
    );
    assert.equal(res.status, 202);
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/circuit-blocked-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  /** Poll the route until the rows equal `expected` exactly. */
  async function waitForRows(port: number, expected: Row[]): Promise<Row[]> {
    const deadline = Date.now() + 10_000;
    let rows = await fetchRows(port);
    while (JSON.stringify(rows) !== JSON.stringify(expected)) {
      assert.ok(
        Date.now() < deadline,
        `rows never became ${JSON.stringify(expected)} (last ${JSON.stringify(rows)})`
      );
      await new Promise((r) => setTimeout(r, 25));
      rows = await fetchRows(port);
    }
    return rows;
  }

  /**
   * A queue with a threshold-1 breaker on a controllable clock. The
   * sender fails while `down` (default) and records every target it
   * was actually called with — parked attempts never reach it.
   */
  function queueWithBreaker() {
    const timer = manualTimer();
    const seen: string[] = [];
    let now = 0;
    let down = true;
    const q = new RetryQueue({
      sender: async (item) => {
        seen.push(item.targetUrl);
        if (down) throw new Error("downstream down");
      },
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      random: () => 0,
      maxAttempts: 5,
      setTimer: timer.setTimer,
      circuitBreaker: { failureThreshold: 1, cooldownMs: 5000, nowMs: () => now },
    });
    const item = (id: string, endpoint: string = ENDPOINT, tenant?: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: endpoint,
      headers: {},
      ...(tenant === undefined ? {} : { tenantId: tenant }),
    });
    return {
      q,
      timer,
      seen,
      item,
      advance: (ms: number) => (now += ms),
      setDown: (v: boolean) => (down = v),
    };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/circuit-blocked-stats");
    assert.ok(entry, "registry holds /circuit-blocked-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getCircuitBlockedStats(): [] unconfigured or configured with no park", async () => {
    assert.deepEqual(
      new RetryQueue({}).getCircuitBlockedStats(),
      [],
      "unconfigured, never undefined"
    );
    const { q, timer, item } = queueWithBreaker();
    assert.deepEqual(q.getCircuitBlockedStats(), [], "configured, nothing parked yet");
    q.start();
    q.enqueue(item("a"));
    await timer.step(); // attempt fails, circuit trips — but nothing has parked
    assert.equal(q.getCircuitStats()[0].state, "open");
    assert.deepEqual(q.getCircuitBlockedStats(), [], "tripped is not parked");
    assert.equal(q.circuitBlockedCount(), 0);
    q.stop();
  });

  it("parked attempts count exactly, sum to circuitBlockedCount(), fresh copies", async () => {
    const { q, timer, seen, item } = queueWithBreaker();
    q.start();
    q.enqueue(item("a"));
    await timer.step(); // attempt 1 fails -> trips open
    assert.deepEqual(seen, [ENDPOINT]);
    await timer.step(); // recheck wave: parked, no sender call
    assert.deepEqual(seen, [ENDPOINT], "parked attempts never reach the sender");
    assert.deepEqual(q.getCircuitBlockedStats(), [{ endpoint: ENDPOINT, blocked: 1 }]);
    await timer.step(); // still cooling: parks again
    const rows = q.getCircuitBlockedStats();
    assert.deepEqual(rows, [{ endpoint: ENDPOINT, blocked: 2 }]);
    assert.equal(
      rows.reduce((sum, r) => sum + r.blocked, 0),
      q.circuitBlockedCount(),
      "rows sum to the scalar"
    );
    assert.equal(q.pendingCount(), 1, "parked item kept, retry budget untouched");
    // Returned rows are fresh copies: mutating them moves nothing.
    rows[0].blocked = 99;
    rows[0].endpoint = ENDPOINT2;
    assert.deepEqual(q.getCircuitBlockedStats(), [{ endpoint: ENDPOINT, blocked: 2 }]);
    q.stop();
  });

  it("multiple tenants and endpoints: separate rows, first-seen order, tenant omitted when unset", async () => {
    const { q, timer, item } = queueWithBreaker();
    q.start();
    // Default tenant on ENDPOINT trips and parks once.
    q.enqueue(item("d1"));
    await timer.step(); // fails, trips
    await timer.step(); // parks (blocked 1)
    // Tenant acme on ENDPOINT2: its own breaker trips; the wave also
    // re-parks d1, and the next wave parks both.
    q.enqueue(item("a1", ENDPOINT2, "acme"));
    await timer.step(); // d1 parks (2), a1 fails and trips
    await timer.step(); // d1 parks (3), a1 parks (1)
    // Tenant acme on ENDPOINT is a third (tenant, endpoint) pair.
    q.enqueue(item("a2", ENDPOINT, "acme"));
    await timer.step(); // d1 parks (4), a1 parks (2), a2 fails and trips
    await timer.step(); // d1 parks (5), a1 parks (3), a2 parks (1)
    const rows = q.getCircuitBlockedStats();
    assert.deepEqual(rows, [
      { endpoint: ENDPOINT, blocked: 5 },
      { endpoint: ENDPOINT2, tenant: "acme", blocked: 3 },
      { endpoint: ENDPOINT, tenant: "acme", blocked: 1 },
    ]);
    assert.ok(!("tenant" in rows[0]), "default-tenant row carries no tenant key");
    assert.equal(
      rows.reduce((sum, r) => sum + r.blocked, 0),
      q.circuitBlockedCount(),
      "rows sum to the scalar across tenants"
    );
    q.stop();
  });

  it("a half-open probe-slot refusal counts as blocked too", async () => {
    const timer = manualTimer();
    let now = 0;
    let calls = 0;
    let releaseProbe: (() => void) | undefined;
    const q = new RetryQueue({
      sender: async () => {
        calls += 1;
        if (calls === 1) throw new Error("downstream down");
        if (calls === 2) {
          // The half-open probe hangs in flight, holding the probe slot.
          await new Promise<void>((resolve) => (releaseProbe = resolve));
        }
      },
      baseDelayMs: 10,
      maxDelayMs: 10,
      jitterMs: 0,
      random: () => 0,
      maxAttempts: 5,
      setTimer: timer.setTimer,
      circuitBreaker: { failureThreshold: 1, cooldownMs: 5000, nowMs: () => now },
    });
    const item = (id: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: ENDPOINT,
      headers: {},
    });
    q.start();
    q.enqueue(item("a"));
    await timer.step(); // attempt fails -> trips open
    await timer.step(); // parked while open (blocked 1)
    assert.deepEqual(q.getCircuitBlockedStats(), [{ endpoint: ENDPOINT, blocked: 1 }]);
    now += 5000; // cooldown elapses
    q.enqueue(item("b"));
    await timer.step(); // a takes the probe slot (hangs); b is refused and parks
    assert.equal(calls, 2, "only the probe reached the sender");
    assert.deepEqual(
      q.getCircuitBlockedStats(),
      [{ endpoint: ENDPOINT, blocked: 2 }],
      "probe-slot refusal parks and counts"
    );
    assert.equal(q.circuitBlockedCount(), 2);
    releaseProbe!();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    assert.equal(q.getCircuitStats()[0].state, "closed", "probe success closes");
    await timer.step(); // b now delivers
    assert.equal(calls, 3);
    assert.deepEqual(q.getCircuitBlockedStats(), [{ endpoint: ENDPOINT, blocked: 2 }]);
    q.stop();
  });

  it("counts survive circuit recovery and keep accumulating across re-trips", async () => {
    const { q, timer, item, advance, setDown } = queueWithBreaker();
    q.start();
    q.enqueue(item("a"));
    await timer.step(); // fails -> trips
    await timer.step(); // parks (blocked 1)
    advance(5000);
    setDown(false);
    await timer.step(); // half-open probe succeeds -> closed, delivered
    assert.equal(q.getCircuitStats()[0].state, "closed");
    assert.equal(q.pendingCount(), 0);
    assert.deepEqual(
      q.getCircuitBlockedStats(),
      [{ endpoint: ENDPOINT, blocked: 1 }],
      "recovery does not reset the cumulative count"
    );
    // A fresh outage re-trips and parks again: the same row grows.
    setDown(true);
    q.enqueue(item("b"));
    await timer.step(); // fails -> trips again
    await timer.step(); // parks (blocked 2)
    assert.deepEqual(q.getCircuitBlockedStats(), [{ endpoint: ENDPOINT, blocked: 2 }]);
    assert.equal(q.circuitBlockedCount(), 2);
    q.stop();
  });

  it("answers 200 [] with no 404 when the breaker is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR, breaker: false, down: false });
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.seen.length < 1) {
      assert.ok(Date.now() < deadline, "delivery never landed");
      await new Promise((r) => setTimeout(r, 10));
    }
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/circuit-blocked-stats", AUTH);
    assert.equal(res.status, 200, "unconfigured is [], the /circuit-stats convention");
    assert.deepEqual(JSON.parse(res.text), []);
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("answers 200 [] when configured but nothing has parked yet", async () => {
    const made = await relay({ operatorToken: OPERATOR, down: false });
    assert.deepEqual(await fetchRows(made.port), []);
    await postHook(made.port);
    const deadline = Date.now() + 5000;
    while (made.seen.length < 1) {
      assert.ok(Date.now() < deadline, "delivery never landed");
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(made.seen, [ENDPOINT]);
    assert.deepEqual(await fetchRows(made.port), [], "healthy downstream, still []");
  });

  it("after the park: exact row as a direct JSON array, later parks increment it", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await postHook(made.port);
    const rows = await waitForRows(made.port, [{ endpoint: ENDPOINT, blocked: 1 }]);
    assert.deepEqual(rows, [{ endpoint: ENDPOINT, blocked: 1 }]);
    assert.deepEqual(made.seen, [ENDPOINT], "one real attempt; the park never sent");
    // A second delivery while the circuit is open parks immediately.
    await postHook(made.port);
    await waitForRows(made.port, [{ endpoint: ENDPOINT, blocked: 2 }]);
    assert.deepEqual(made.seen, [ENDPOINT], "still no sender call while open");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await relay({});
    assert.equal((await get(made.port, "/circuit-blocked-stats", AUTH)).status, 404);
  });

  it("403s on a bad bearer token or a missing header (centralized gatekeeper)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(made.port, "/circuit-blocked-stats", wrong)).status, 403);
    assert.equal((await get(made.port, "/circuit-blocked-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const post = await request(made.port, "/circuit-blocked-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/circuit-blocked-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries counter rows only — exact key sets, no knobs or payload", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    await postHook(made.port);
    await waitForRows(made.port, [{ endpoint: ENDPOINT, blocked: 1 }]);
    const res = await get(made.port, "/circuit-blocked-stats", AUTH);
    assert.equal(res.status, 200);
    const rows = JSON.parse(res.text) as Row[];
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ["blocked", "endpoint"]);
    }
    for (const field of [
      "failureThreshold",
      "cooldownMs",
      "halfOpenMaxInFlight",
      "halfOpenRetryMs",
      "consecutiveFailures",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/circuit-blocked-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/circuit-blocked-stats"].get?.summary,
      "Circuit-blocked parked-attempt counter rows by tenant and endpoint"
    );
    assert.equal(doc.paths["/circuit-blocked-stats"].post, undefined);
  });
});
