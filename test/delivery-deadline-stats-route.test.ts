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
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "delivery-deadline-stats-route-relay-key";
const OPERATOR = "op-delivery-deadline-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
// Short enough that a failing delivery expires after a few 20ms
// retries, long enough that the first attempt always dispatches.
const DEADLINE_MS = 60;

interface Row {
  endpoint: string;
  tenant?: string;
  exceeded: number;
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

describe("WR-676 GET /delivery-deadline-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  /**
   * A relay whose downstream always fails (500), so a posted event
   * retries until its delivery deadline expires and dead-letters.
   * `deadlineMs` omitted leaves delivery deadlines unconfigured.
   */
  async function relay(
    opts: { operatorToken?: string; deadlineMs?: number } = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog; forwardUrl: string }> {
    const stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(500).end("boom"));
    });
    const stubPort = await listen(stub);
    servers.push(stub);
    const forwardUrl = `http://127.0.0.1:${stubPort}/hook`;
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "delivery-deadline-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      retry: {
        baseDelayMs: 20,
        maxDelayMs: 20,
        maxAttempts: 50,
        jitterMs: 0,
        ...(opts.deadlineMs === undefined
          ? {}
          : { deliveryDeadline: { deadlines: { [forwardUrl]: opts.deadlineMs } } }),
      },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit, forwardUrl };
  }

  function postEvent(port: number, payload: unknown, tenant?: string) {
    const body = Buffer.from(JSON.stringify(payload));
    return request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(body, relayKey),
        "content-type": "application/json",
        ...(tenant === undefined ? {} : { "x-tenant-id": tenant }),
      },
      body
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/delivery-deadline-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  /** Poll the route until the rows deep-equal `expected` (real expiry). */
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-deadline-stats");
    assert.ok(entry, "registry holds /delivery-deadline-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("RetryQueue.getDeliveryDeadlineStats(): undefined unconfigured, tenant rows in first-seen order", async () => {
    const URL = "http://localhost:9999/hook";
    assert.equal(new RetryQueue({}).getDeliveryDeadlineStats(), undefined);

    // Steppable timer + injected clock, the delivery-deadline.test.ts
    // harness: expiry is driven through the real dispatch path.
    const pending: Array<() => void> = [];
    const step = async () => {
      for (const fn of pending.splice(0)) fn();
      await new Promise((r) => setImmediate(r));
    };
    let nowMs = 0;
    const q = new RetryQueue({
      sender: async () => {
        throw new Error("boom");
      },
      baseDelayMs: 100,
      maxDelayMs: 10_000,
      maxAttempts: 5,
      jitterMs: 0,
      setTimer: (fn: () => void) => {
        pending.push(fn);
        return {
          clear: () => {
            const i = pending.indexOf(fn);
            if (i >= 0) pending.splice(i, 1);
          },
        };
      },
      clearTimer: (h: { clear(): void }) => h.clear(),
      deliveryDeadline: { deadlines: { [URL]: 250 }, now: () => nowMs },
    });
    assert.deepEqual(q.getDeliveryDeadlineStats(), [], "configured, no expiry yet");
    q.start();
    const item = (id: string, tenantId?: string) => ({
      id,
      payload: Buffer.from("hello"),
      targetUrl: URL,
      headers: { "content-type": "application/json" },
      ...(tenantId === undefined ? {} : { tenantId }),
    });
    // Tenant-less delivery expires first, then a tenant one, then a
    // second tenant-less one bumps the existing row in place.
    q.enqueue(item("a"));
    await step();
    nowMs = 300;
    await step();
    assert.deepEqual(q.getDeliveryDeadlineStats(), [{ endpoint: URL, exceeded: 1 }]);
    q.enqueue(item("b", "t1"));
    await step();
    nowMs = 600;
    await step();
    q.enqueue(item("c"));
    await step();
    nowMs = 900;
    await step();
    assert.deepEqual(q.getDeliveryDeadlineStats(), [
      { endpoint: URL, exceeded: 2 },
      { endpoint: URL, tenant: "t1", exceeded: 1 },
    ]);
    // renderMetrics derives from the same rows, byte-shape unchanged.
    const metrics = q.renderMetrics();
    assert.ok(metrics.includes(`relay_delivery_deadline_exceeded_total{endpoint="${URL}"} 2`));
    assert.ok(
      metrics.includes(`relay_delivery_deadline_exceeded_total{endpoint="${URL}",tenant="t1"} 1`)
    );
    assert.ok(
      metrics.indexOf(`{endpoint="${URL}"}`) <
        metrics.indexOf(`{endpoint="${URL}",tenant="t1"}`),
      "render order matches stats order"
    );
  });

  it("404s when delivery deadlines are not configured", async () => {
    const made = await relay({ operatorToken: OPERATOR });
    const res = await get(made.port, "/delivery-deadline-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "delivery deadline is not configured",
    });
  });

  it("answers 200 [] when configured with no expiry yet", async () => {
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("counts real expiries exactly, tenant row appended in first-seen order", async () => {
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    assert.equal((await postEvent(made.port, { n: 1, marker: "payload-marker" })).status, 202);
    await waitForRows(made.port, [{ endpoint: made.forwardUrl, exceeded: 1 }]);
    assert.equal((await postEvent(made.port, { n: 2 }, "acme")).status, 202);
    const rows = await waitForRows(made.port, [
      { endpoint: made.forwardUrl, exceeded: 1 },
      { endpoint: made.forwardUrl, tenant: "acme", exceeded: 1 },
    ]);
    assert.deepEqual(Object.keys(rows[0]).sort(), ["endpoint", "exceeded"]);
    assert.deepEqual(Object.keys(rows[1]).sort(), ["endpoint", "exceeded", "tenant"]);
    // Endpoint, tenant, and count only: no deadlines config, no
    // payload, no keys or tokens.
    const res = await get(made.port, "/delivery-deadline-stats", AUTH);
    assert.ok(!res.text.includes("propagateBudget"), "no deadlines config");
    assert.ok(!res.text.includes("minAttemptBudgetMs"), "no deadlines config");
    assert.ok(!res.text.includes("payload-marker"), "no payload material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    assert.equal((await postEvent(made.port, { n: 1 })).status, 202);
    const expected = [{ endpoint: made.forwardUrl, exceeded: 1 }];
    await waitForRows(made.port, expected);
    // Let the expiry's async audit entries land before the snapshot,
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
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    const plain = await get(made.port, "/delivery-deadline-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/delivery-deadline-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ deadlineMs: DEADLINE_MS });
    assert.equal((await get(made.port, "/delivery-deadline-stats", AUTH)).status, 404);
    const guarded = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/delivery-deadline-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/delivery-deadline-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    const post = await request(made.port, "/delivery-deadline-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/delivery-deadline-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ operatorToken: OPERATOR, deadlineMs: DEADLINE_MS });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/delivery-deadline-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/delivery-deadline-stats"].get?.summary,
      "Delivery deadline expiry counter rows by endpoint"
    );
    assert.equal(doc.paths["/delivery-deadline-stats"].post, undefined);
  });
});
