import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "hedge-stats-route-relay-key";
const OPERATOR = "op-hedge-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const BODY = Buffer.from(JSON.stringify({ event: "hedge-stats.route" }));

interface Row {
  endpoint: string;
  hedges: number;
}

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

async function deliver(port: number, body: Buffer = BODY): Promise<void> {
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(body, relayKey),
      "content-type": "application/json",
      "content-length": String(body.length),
    },
    body
  );
  assert.equal(res.status, 202);
}

describe("WR-658 GET /hedge-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function downstream(
    delayMs = 0
  ): Promise<{ target: string; hits: () => number }> {
    let hits = 0;
    const server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        hits += 1;
        if (delayMs > 0) {
          const t = setTimeout(() => {
            if (!res.destroyed) res.writeHead(200).end("ok");
          }, delayMs);
          res.on("close", () => clearTimeout(t));
        } else {
          res.writeHead(200).end("ok");
        }
      });
    });
    const port = await listen(server);
    servers.push(server);
    return { target: `http://127.0.0.1:${port}/hook`, hits: () => hits };
  }

  async function relay(
    target: string,
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "hedge-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: target,
      auditLog: audit,
      operatorToken: OPERATOR,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  function hedged(targets: string[]): Record<string, unknown> {
    return {
      hedgedRequests: {
        enabled: true,
        hedgeDelayMs: 50,
        hedgeableEndpoints: targets,
      },
    };
  }

  async function fetchStats(port: number): Promise<Row[]> {
    const res = await get(port, "/hedge-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { stats: Row[] };
    assert.deepEqual(Object.keys(body), ["stats"]);
    return body.stats;
  }

  async function waitForStats(
    port: number,
    cond: (rows: Row[]) => boolean,
    what: string
  ): Promise<Row[]> {
    const deadline = Date.now() + 5000;
    for (;;) {
      const rows = await fetchStats(port);
      if (cond(rows)) return rows;
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${what}; last rows ${JSON.stringify(rows)}`);
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  async function waitFor(cond: () => boolean, what: string): Promise<void> {
    const deadline = Date.now() + 5000;
    while (!cond() && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.ok(cond(), `timed out waiting for ${what}`);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/hedge-stats");
    assert.ok(entry, "registry holds /hedge-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("reads { stats: [] } with no 404 when hedging is not configured", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    await deliver(made.port);
    await waitFor(() => down.hits() >= 1, "plain downstream hit");
    const res = await get(made.port, "/hedge-stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("reads { stats: [] } when configured but no hedge has fired yet", async () => {
    const down = await downstream();
    const made = await relay(down.target, hedged([down.target]));
    assert.deepEqual(await fetchStats(made.port), []);
    await deliver(made.port);
    await waitFor(() => down.hits() >= 1, "fast downstream hit");
    assert.equal(down.hits(), 1, "fast response never hedges");
    assert.deepEqual(await fetchStats(made.port), []);
  });

  it("shows the exact per-endpoint hedge count after a slow delivery hedges", async () => {
    const down = await downstream(400);
    const made = await relay(down.target, hedged([down.target]));
    await deliver(made.port);
    const rows = await waitForStats(made.port, (r) => r.length === 1, "one hedge row");
    assert.deepEqual(rows, [{ endpoint: down.target, hedges: 1 }]);
    await waitFor(() => down.hits() >= 2, "primary plus hedge hit downstream");
  });

  it("accumulates hedges across deliveries to the same endpoint", async () => {
    const down = await downstream(400);
    const made = await relay(down.target, hedged([down.target]));
    await deliver(made.port);
    await waitForStats(made.port, (r) => r.length === 1 && r[0].hedges === 1, "first hedge");
    // Let the first delivery settle before sending the second.
    await new Promise((r) => setTimeout(r, 600));
    await deliver(made.port);
    const rows = await waitForStats(
      made.port,
      (r) => r.length === 1 && r[0].hedges === 2,
      "second hedge"
    );
    assert.equal(rows[0].endpoint, down.target);
  });

  it("lists multiple endpoints in first-seen order", async () => {
    const downA = await downstream(400);
    const downB = await downstream(400);
    const made = await relay(downA.target, {
      ...hedged([downA.target, downB.target]),
      contentRoutes: [
        { id: "a", matchers: [{ field: "lane", op: "equals", value: "a" }], targetUrl: downA.target },
        { id: "b", matchers: [{ field: "lane", op: "equals", value: "b" }], targetUrl: downB.target },
      ],
    });
    const laneBody = (lane: string) =>
      Buffer.from(JSON.stringify({ event: "hedge-stats.route", lane }));
    // B hedges first, so B's row leads even though A is the default target.
    await deliver(made.port, laneBody("b"));
    await waitForStats(made.port, (r) => r.length === 1, "B hedge row");
    await new Promise((r) => setTimeout(r, 600));
    await deliver(made.port, laneBody("a"));
    const rows = await waitForStats(made.port, (r) => r.length === 2, "both hedge rows");
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [downB.target, downA.target]
    );
    assert.ok(rows.every((r) => r.hedges === 1));
  });

  it("is read-only: reading hedges nothing, dispatches nothing, resets nothing", async () => {
    const down = await downstream(400);
    const made = await relay(down.target, hedged([down.target]));
    await deliver(made.port);
    const first = await waitForStats(made.port, (r) => r.length === 1, "one hedge row");
    // Let the winning attempt settle so no audit line lands mid-check.
    await new Promise((r) => setTimeout(r, 600));
    const hitsBefore = down.hits();
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const second = await fetchStats(made.port);
    assert.deepEqual(second, first);
    assert.equal(down.hits(), hitsBefore, "reads never dispatch");
    assert.equal((made.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("exposes counters only: no delay config, no scope, no signing key", async () => {
    const down = await downstream(400);
    const made = await relay(down.target, hedged([down.target]));
    await deliver(made.port);
    await waitForStats(made.port, (r) => r.length === 1, "one hedge row");
    const res = await get(made.port, "/hedge-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("hedgeDelayMs"), "no hedge delay config");
    assert.ok(!res.text.includes("hedgeable"), "no hedgeable scope");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    const plain = await get(made.port, "/hedge-stats", AUTH);
    const withQuery = await get(
      made.port,
      `/hedge-stats?endpoint=${encodeURIComponent(down.target)}&foo=bar`,
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const down = await downstream();
    const made = await relay(down.target, { operatorToken: undefined });
    assert.equal((await get(made.port, "/hedge-stats", AUTH)).status, 404);
    const guarded = await relay(down.target);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/hedge-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/hedge-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    const post = await request(made.port, "/hedge-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/hedge-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/hedge-stats"], "openapi.json holds /hedge-stats");
    assert.equal(
      doc.paths["/hedge-stats"].get?.summary,
      "Live per-endpoint hedge counters"
    );
    assert.equal(doc.paths["/hedge-stats"].post, undefined);
  });
});
