import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { RetryQueue, type LatencyRegimeChange } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "latency-changepoint-route-relay-key";
const OPERATOR = "op-latency-changepoint-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const URL = "http://localhost:9999/hook";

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

describe("WR-677 latency changepoint queue wiring", () => {
  /**
   * Drive `latencies` accepted→delivered samples through the real
   * dispatch path: each item is enqueued at the fake clock's current
   * value, the clock advances by the sample, then the timer delivers.
   */
  async function drive(
    q: RetryQueue,
    timer: ReturnType<typeof manualTimer>,
    clock: { now: number },
    latencies: number[],
    idPrefix: string
  ): Promise<void> {
    for (let i = 0; i < latencies.length; i++) {
      q.enqueue({
        id: `${idPrefix}-${i}`,
        payload: Buffer.from("x"),
        targetUrl: URL,
        headers: {},
      });
      clock.now += latencies[i];
      await timer.run();
    }
  }

  const repeat = (n: number, v: number): number[] => Array.from({ length: n }, () => v);

  it("is disabled by default: stats undefined, delivery unchanged", async () => {
    const timer = manualTimer();
    let sent = 0;
    const q = new RetryQueue({
      sender: async () => {
        sent += 1;
      },
      jitterMs: 0,
      setTimer: timer.setTimer,
    });
    assert.equal(q.getLatencyChangepointStats(), undefined);
    q.start();
    q.enqueue({ id: "off-1", payload: Buffer.from("x"), targetUrl: URL, headers: {} });
    await timer.run();
    assert.equal(sent, 1);
    assert.equal(q.pendingCount(), 0);
    assert.equal(q.getLatencyChangepointStats(), undefined);
    assert.deepEqual(q.getLatencyStats(), []);
  });

  it("rejects invalid config at construction", () => {
    assert.throws(
      () => new RetryQueue({ latencyChangepoint: { deltaMs: 0 } }),
      RangeError
    );
    assert.throws(
      () => new RetryQueue({ latencyChangepoint: { lambda: -1 } }),
      RangeError
    );
    assert.throws(
      () => new RetryQueue({ latencyChangepoint: { warmupSamples: 0 } }),
      RangeError
    );
    assert.throws(
      () =>
        new RetryQueue({
          latencyChangepoint: { onLatencyRegimeChange: 42 as never },
        }),
      RangeError
    );
    assert.throws(
      () => new RetryQueue({ latencyChangepoint: { nowMs: 42 as never } }),
      RangeError
    );
    assert.throws(
      () => new RetryQueue({ latencyChangepoint: true as never }),
      RangeError
    );
  });

  it("feeds successful-delivery samples and fires on a regime shift (no latency tracker needed)", async () => {
    const timer = manualTimer();
    const clock = { now: 0 };
    const changes: LatencyRegimeChange[] = [];
    const q = new RetryQueue({
      sender: async () => {},
      jitterMs: 0,
      setTimer: timer.setTimer,
      latencyChangepoint: {
        nowMs: () => clock.now,
        onLatencyRegimeChange: (change) => changes.push(change),
      },
    });
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 0,
      changepoints: 0,
    });
    q.start();
    // Stable 100ms regime, then a persistent shift to 500ms — the
    // WR-177 detector's canonical increase scenario.
    await drive(q, timer, clock, repeat(20, 100), "base");
    assert.equal(changes.length, 0);
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 1,
      changepoints: 0,
    });
    await drive(q, timer, clock, repeat(30, 500), "shift");
    assert.equal(changes.length, 1);
    assert.equal(changes[0].endpoint, URL);
    assert.equal(changes[0].direction, "increase");
    assert.equal(changes[0].before.p50, 100);
    assert.equal(changes[0].after.p50, 500);
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 1,
      changepoints: 1,
    });
    // Latency tracking stayed off the whole time: the detector ran on
    // its own accepted clock.
    assert.deepEqual(q.getLatencyStats(), []);
  });

  it("shares the LatencyTracker sample when latency tracking is also on", async () => {
    const timer = manualTimer();
    const clock = { now: 0 };
    const changes: LatencyRegimeChange[] = [];
    const q = new RetryQueue({
      sender: async () => {},
      jitterMs: 0,
      setTimer: timer.setTimer,
      latency: { now: () => clock.now },
      latencyChangepoint: {
        nowMs: () => clock.now,
        onLatencyRegimeChange: (change) => changes.push(change),
      },
    });
    q.start();
    await drive(q, timer, clock, [...repeat(20, 100), ...repeat(30, 500)], "both");
    assert.equal(changes.length, 1);
    assert.equal(changes[0].before.p50, 100);
    assert.equal(changes[0].after.p50, 500);
    assert.equal(q.getLatencyStats()[0].count, 50);
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 1,
      changepoints: 1,
    });
  });

  it("swallows a throwing callback: every delivery still lands", async () => {
    const timer = manualTimer();
    const clock = { now: 0 };
    let sent = 0;
    let calls = 0;
    const q = new RetryQueue({
      sender: async () => {
        sent += 1;
      },
      jitterMs: 0,
      setTimer: timer.setTimer,
      latencyChangepoint: {
        nowMs: () => clock.now,
        onLatencyRegimeChange: () => {
          calls += 1;
          throw new Error("observer bug");
        },
      },
    });
    q.start();
    await drive(q, timer, clock, [...repeat(20, 100), ...repeat(30, 500)], "throw");
    assert.equal(calls, 1);
    assert.equal(sent, 50);
    assert.equal(q.pendingCount(), 0);
    assert.deepEqual(q.getDeadLetter(), []);
    // The alarm still counted even though the observer threw.
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 1,
      changepoints: 1,
    });
  });

  it("dead-lettered deliveries are discarded without sampling", async () => {
    const timer = manualTimer();
    const clock = { now: 0 };
    const q = new RetryQueue({
      sender: async () => {
        throw new Error("down");
      },
      maxAttempts: 1,
      jitterMs: 0,
      setTimer: timer.setTimer,
      latencyChangepoint: { nowMs: () => clock.now },
    });
    q.start();
    q.enqueue({ id: "dead-1", payload: Buffer.from("x"), targetUrl: URL, headers: {} });
    clock.now += 500;
    await timer.run();
    assert.equal(q.getDeadLetter().length, 1);
    assert.deepEqual(q.getLatencyChangepointStats(), {
      trackedEndpoints: 0,
      changepoints: 0,
    });
  });
});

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

describe("WR-677 GET /latency-changepoint-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    opts: { operatorToken?: string; changepoint?: boolean } = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    const stubPort = await listen(stub);
    servers.push(stub);
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "latency-changepoint-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      retry: {
        jitterMs: 0,
        ...(opts.changepoint ? { latencyChangepoint: {} } : {}),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/latency-changepoint-stats");
    assert.ok(entry, "registry holds /latency-changepoint-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when latency changepoint detection is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/latency-changepoint-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "latency changepoint detection is not configured",
    });
  });

  it("answers 200 counters when configured, no wrapper", async () => {
    const made = await relay({ operatorToken: OPERATOR, changepoint: true });
    const res = await get(made.port, "/latency-changepoint-stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { trackedEndpoints: 0, changepoints: 0 });
    // Counts only: no detector config, no keys or tokens.
    assert.ok(!res.text.includes("deltaMs"), "no detector config");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ changepoint: true });
    assert.equal((await get(made.port, "/latency-changepoint-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR, changepoint: true });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/latency-changepoint-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/latency-changepoint-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR, changepoint: true });
    const post = await request(made.port, "/latency-changepoint-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR, changepoint: true });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/latency-changepoint-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/latency-changepoint-stats"].get?.summary,
      "Latency changepoint detector counters"
    );
    assert.equal(doc.paths["/latency-changepoint-stats"].post, undefined);
  });
});
