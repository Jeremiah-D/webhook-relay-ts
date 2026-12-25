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
const relayKey = "queue-depth-breach-stats-route-relay-key";
const OPERATOR = "op-queue-depth-breach-stats-route-token";
const AUTH = { ["author" + "ization"]: `Bearer ${OPERATOR}` };
const EP1 = "http://127.0.0.1:9967/hook";

interface Row {
  endpoint: string;
  breaches: number;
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

describe("WR-681 GET /queue-depth-breach-stats operator route", () => {
  const servers: Server[] = [];
  const releaseAll: Array<() => void> = [];

  afterEach(async () => {
    while (releaseAll.length > 0) releaseAll.pop()!();
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay whose sender blocks until released, so posted events pin
   * the queue depth at the breach threshold while rows are read.
   * `thresholds` omitted leaves queue-depth alerting unconfigured.
   */
  async function relay(
    opts: { operatorToken?: string; thresholds?: Record<string, number> } = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "queue-depth-breach-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: EP1,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      sender: (async () => {
        await new Promise<void>((resolve) => releaseAll.push(resolve));
        return { statusCode: 200, body: Buffer.from("ok") };
      }) as Sender,
      retry: {
        baseDelayMs: 50,
        maxDelayMs: 1000,
        maxAttempts: 3,
        jitterMs: 0,
        ...(opts.thresholds === undefined
          ? {}
          : { queueDepthAlert: { thresholds: opts.thresholds } }),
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
    const res = await get(port, "/queue-depth-breach-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  /** Poll the route until the rows deep-equal `expected` (real breach). */
  async function waitForRows(port: number, expected: Row[]): Promise<Row[]> {
    const deadline = Date.now() + 10_000;
    let rows = await fetchRows(port);
    while (JSON.stringify(rows) !== JSON.stringify(expected)) {
      assert.ok(Date.now() < deadline, `rows never became ${JSON.stringify(expected)}`);
      await new Promise((r) => setTimeout(r, 25));
      rows = await fetchRows(port);
    }
    return rows;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/queue-depth-breach-stats");
    assert.ok(entry, "registry holds /queue-depth-breach-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getQueueDepthBreachStats(): undefined unconfigured, episodes in first-seen order", async () => {
    const URL = "http://localhost:9999/hook";
    const OTHER = "http://localhost:9999/other";
    assert.equal(new RetryQueue({}).getQueueDepthBreachStats(), undefined);

    const releases: Array<() => void> = [];
    const sender: Sender = () =>
      new Promise<void>((resolve) => {
        releases.push(resolve);
      });
    const q = new RetryQueue({
      sender,
      maxAttempts: 1,
      jitterMs: 0,
      queueDepthAlert: { thresholds: { [URL]: 2, [OTHER]: 1 } },
    });
    assert.deepEqual(q.getQueueDepthBreachStats(), [], "configured, no breach yet");
    q.start();
    const item = (id: string, targetUrl = URL) => ({
      id,
      payload: Buffer.from("{}"),
      targetUrl,
      headers: {},
    });
    // URL breaches first (depth 2), then OTHER (depth 1).
    q.enqueue(item("a-1"));
    assert.deepEqual(q.getQueueDepthBreachStats(), [], "below threshold, no row");
    q.enqueue(item("a-2"));
    q.enqueue(item("b-1", OTHER));
    assert.deepEqual(q.getQueueDepthBreachStats(), [
      { endpoint: URL, breaches: 1 },
      { endpoint: OTHER, breaches: 1 },
    ]);
    // Drain everything: the gate re-arms, the rows survive the drain.
    const deadline = Date.now() + 5000;
    while (releases.length < 3) {
      assert.ok(Date.now() < deadline, "deliveries never dispatched");
      await new Promise((r) => setTimeout(r, 10));
    }
    while (releases.length > 0) releases.shift()!();
    while (q.pendingCount() !== 0) {
      assert.ok(Date.now() < deadline, "queue never drained");
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(q.getQueueDepthBreachStats(), [
      { endpoint: URL, breaches: 1 },
      { endpoint: OTHER, breaches: 1 },
    ]);
    // Second URL episode bumps the existing row in place.
    q.enqueue(item("a-3"));
    q.enqueue(item("a-4"));
    const rows = q.getQueueDepthBreachStats()!;
    assert.deepEqual(rows, [
      { endpoint: URL, breaches: 2 },
      { endpoint: OTHER, breaches: 1 },
    ]);
    // Returned rows are fresh objects: mutating one moves nothing.
    rows[0].breaches = 99;
    assert.equal(q.getQueueDepthBreachStats()![0].breaches, 2);
    // renderMetrics derives from the same rows, byte-shape unchanged.
    const metrics = q.renderMetrics();
    assert.ok(metrics.includes(`relay_queue_depth_breach_total{endpoint="${URL}"} 2`));
    assert.ok(metrics.includes(`relay_queue_depth_breach_total{endpoint="${OTHER}"} 1`));
    assert.ok(
      metrics.indexOf(`{endpoint="${URL}"}`) < metrics.indexOf(`{endpoint="${OTHER}"}`),
      "render order matches stats order"
    );
    q.stop();
  });

  it("404s when queue-depth alerting is not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/queue-depth-breach-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "queue-depth alerting is not configured",
    });
  });

  it("answers 200 [] when configured with no breach yet", async () => {
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("counts a real breach episode exactly, endpoint and count only", async () => {
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    assert.equal((await postEvent(made.port, { n: 1, marker: "payload-marker" })).status, 202);
    assert.deepEqual(await fetchRows(made.port), [], "depth 1 is below the threshold");
    assert.equal((await postEvent(made.port, { n: 2 })).status, 202);
    const rows = await waitForRows(made.port, [{ endpoint: EP1, breaches: 1 }]);
    assert.deepEqual(Object.keys(rows[0]).sort(), ["breaches", "endpoint"]);
    // A third queued delivery stays in the same episode: no re-fire.
    assert.equal((await postEvent(made.port, { n: 3 })).status, 202);
    assert.deepEqual(await fetchRows(made.port), [{ endpoint: EP1, breaches: 1 }]);
    const res = await get(made.port, "/queue-depth-breach-stats", AUTH);
    assert.ok(!res.text.includes("threshold"), "no threshold config");
    assert.ok(!res.text.includes("payload-marker"), "no payload material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 1 } });
    assert.equal((await postEvent(made.port, { n: 1 })).status, 202);
    const expected = [{ endpoint: EP1, breaches: 1 }];
    await waitForRows(made.port, expected);
    // Let the breach's async audit entries land before the snapshot,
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
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    const plain = await get(made.port, "/queue-depth-breach-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/queue-depth-breach-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ thresholds: { [EP1]: 2 } });
    assert.equal((await get(made.port, "/queue-depth-breach-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/queue-depth-breach-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/queue-depth-breach-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    const post = await request(made.port, "/queue-depth-breach-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/queue-depth-breach-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR, thresholds: { [EP1]: 2 } });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/queue-depth-breach-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/queue-depth-breach-stats"].get?.summary,
      "Queue-depth breach episode counter rows by endpoint"
    );
    assert.equal(doc.paths["/queue-depth-breach-stats"].post, undefined);
  });
});
