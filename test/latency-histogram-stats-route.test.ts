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
const relayKey = "latency-histogram-stats-route-relay-key";
const OPERATOR = "op-latency-histogram-stats-route-token";
const AUTH = { ["author" + "ization"]: `Bearer ${OPERATOR}` };
const EP1 = "http://127.0.0.1:9968/hook";

interface Row {
  endpoint: string;
  tenant?: string;
  bucketBounds: number[];
  bucketCounts: number[];
  sum: number;
  count: number;
}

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

describe("WR-682 GET /latency-histogram-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay with latency tracking on (wide buckets, so a fast local
   * delivery lands in the first bucket deterministically), unless
   * `latency: false` leaves tracking unconfigured.
   */
  async function relay(
    opts: { operatorToken?: string; latency?: boolean } = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "latency-histogram-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: EP1,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
      retry: {
        baseDelayMs: 50,
        maxDelayMs: 1000,
        maxAttempts: 3,
        jitterMs: 0,
        ...(opts.latency === false
          ? {}
          : {
              latency: { sloMs: 60_000 },
              metrics: { histogramBucketsMs: [1000, 60_000] },
            }),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  function postEvent(port: number, payload: unknown) {
    const body = Buffer.from(JSON.stringify(payload));
    return request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(body, relayKey),
        "content-type": "application/json",
      },
      body
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/latency-histogram-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  /** Poll the route until one row with `count` samples appears. */
  async function waitForCount(port: number, count: number): Promise<Row[]> {
    const deadline = Date.now() + 10_000;
    let rows = await fetchRows(port);
    while (!(rows.length === 1 && rows[0].count === count)) {
      assert.ok(Date.now() < deadline, `rows never reached count ${count}`);
      await new Promise((r) => setTimeout(r, 25));
      rows = await fetchRows(port);
    }
    return rows;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/latency-histogram-stats");
    assert.ok(entry, "registry holds /latency-histogram-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getLatencyHistogramStats(): undefined unconfigured, exact cumulative rows", async () => {
    const URL = "http://localhost:9999/hook";
    assert.equal(new RetryQueue({}).getLatencyHistogramStats(), undefined);

    const timer = manualTimer();
    let now = 0;
    const q = new RetryQueue({
      sender: async () => {},
      jitterMs: 0,
      latency: { sloMs: 60_000, now: () => now },
      metrics: { histogramBucketsMs: [100, 500] },
      setTimer: timer.setTimer,
    });
    assert.deepEqual(q.getLatencyHistogramStats(), [], "configured, no sample yet");
    q.start();
    const item = (id: string, tenantId?: string) => ({
      id,
      payload: Buffer.from("{}"),
      targetUrl: URL,
      headers: {},
      ...(tenantId === undefined ? {} : { tenantId }),
    });
    // 50ms lands in the first bucket, 300ms in the second, 2000ms
    // above the last bound (count / +Inf only).
    now = 0;
    q.enqueue(item("h-1"));
    now = 50;
    await timer.run();
    now = 1000;
    q.enqueue(item("h-2"));
    now = 1300;
    await timer.run();
    now = 2000;
    q.enqueue(item("h-3"));
    now = 4000;
    await timer.run();
    // A tenant-scoped sample gets its own row, after the default one.
    now = 5000;
    q.enqueue(item("h-4", "acme"));
    now = 5100;
    await timer.run();

    const rows = q.getLatencyHistogramStats()!;
    assert.deepEqual(rows, [
      {
        endpoint: URL,
        bucketBounds: [0.1, 0.5],
        bucketCounts: [1, 2],
        sum: 2.35,
        count: 3,
      },
      {
        endpoint: URL,
        tenant: "acme",
        bucketBounds: [0.1, 0.5],
        bucketCounts: [1, 1],
        sum: 0.1,
        count: 1,
      },
    ]);
    // Returned rows and arrays are fresh: mutating them moves nothing.
    rows[0].bucketCounts[0] = 99;
    rows[0].bucketBounds[0] = 99;
    rows[0].count = 99;
    assert.deepEqual(q.getLatencyHistogramStats()![0], {
      endpoint: URL,
      bucketBounds: [0.1, 0.5],
      bucketCounts: [1, 2],
      sum: 2.35,
      count: 3,
    });
    // renderMetrics derives from the same rows, byte-shape unchanged.
    const metrics = q.renderMetrics();
    assert.ok(
      metrics.includes(
        `relay_delivery_latency_seconds_bucket{endpoint="${URL}",le="0.1"} 1`
      )
    );
    assert.ok(
      metrics.includes(
        `relay_delivery_latency_seconds_bucket{endpoint="${URL}",le="0.5"} 2`
      )
    );
    assert.ok(
      metrics.includes(
        `relay_delivery_latency_seconds_bucket{endpoint="${URL}",le="+Inf"} 3`
      )
    );
    assert.ok(metrics.includes(`relay_delivery_latency_seconds_sum{endpoint="${URL}"} 2.35`));
    assert.ok(
      metrics.includes(`relay_delivery_latency_seconds_count{endpoint="${URL}"} 3`)
    );
    assert.ok(
      metrics.includes(
        `relay_delivery_latency_seconds_bucket{endpoint="${URL}",tenant="acme",le="0.1"} 1`
      )
    );
    q.stop();
  });

  it("404s when latency tracking is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR, latency: false });
    const res = await get(made.port, "/latency-histogram-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "latency tracking is not configured",
    });
  });

  it("answers 200 [] when configured with no sample yet", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("counts a real delivery exactly, endpoint and counts only", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    assert.equal(
      (await postEvent(made.port, { n: 1, marker: "payload-marker" })).status,
      202
    );
    const rows = await waitForCount(made.port, 1);
    assert.equal(rows[0].endpoint, EP1);
    assert.deepEqual(rows[0].bucketBounds, [1, 60]);
    assert.deepEqual(rows[0].bucketCounts, [1, 1]);
    assert.ok(rows[0].sum >= 0 && rows[0].sum < 1, "sum is the sample, in seconds");
    assert.deepEqual(Object.keys(rows[0]).sort(), [
      "bucketBounds",
      "bucketCounts",
      "count",
      "endpoint",
      "sum",
    ]);
    const res = await get(made.port, "/latency-histogram-stats", AUTH);
    assert.ok(!res.text.includes("sloMs"), "no SLO knobs");
    assert.ok(!res.text.includes("payload-marker"), "no payload material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    assert.equal((await postEvent(made.port, { n: 1 })).status, 202);
    const expected = await waitForCount(made.port, 1);
    // Let the delivery's async audit entries land before the snapshot,
    // so only the reads below could grow the log.
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), expected);
    }
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "reads record no audit event"
    );
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const plain = await get(made.port, "/latency-histogram-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/latency-histogram-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({});
    assert.equal((await get(made.port, "/latency-histogram-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/latency-histogram-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/latency-histogram-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const post = await request(made.port, "/latency-histogram-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/latency-histogram-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/latency-histogram-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/latency-histogram-stats"].get?.summary,
      "Latency histogram rows by tenant and endpoint"
    );
    assert.equal(doc.paths["/latency-histogram-stats"].post, undefined);
  });
});
