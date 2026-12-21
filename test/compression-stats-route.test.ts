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
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "compression-stats-route-relay-key";
const OPERATOR = "op-compression-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };

interface Row {
  endpoint: string;
  bytesSaved: number;
}

interface Captured {
  contentEncoding: string | undefined;
  body: Buffer;
}

function padBody(padLen: number, lane?: string): Buffer {
  return Buffer.from(
    JSON.stringify({
      event: "compression-stats.route",
      ...(lane !== undefined ? { lane } : {}),
      pad: "a".repeat(padLen),
    })
  );
}
const LARGE = padBody(2500);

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

async function deliver(port: number, body: Buffer): Promise<void> {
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

describe("WR-657 GET /compression-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function downstream(): Promise<{ target: string; captured: Captured[] }> {
    const captured: Captured[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        captured.push({
          contentEncoding: req.headers["content-encoding"],
          body: Buffer.concat(chunks),
        });
        res.writeHead(200).end("ok");
      });
    });
    const port = await listen(server);
    servers.push(server);
    return { target: `http://127.0.0.1:${port}/hook`, captured };
  }

  async function relay(
    target: string,
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "compression-stats-route-")), "audit.jsonl")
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

  async function fetchStats(port: number): Promise<Row[]> {
    const res = await get(port, "/compression-stats", AUTH);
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/compression-stats");
    assert.ok(entry, "registry holds /compression-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("reads { stats: [] } with no 404 when compression is not configured", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    await deliver(made.port, LARGE);
    await waitFor(() => down.captured.length >= 1, "plain downstream capture");
    assert.equal(down.captured[0].contentEncoding, undefined);
    const res = await get(made.port, "/compression-stats", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("reads { stats: [] } when configured but nothing has compressed yet", async () => {
    const down = await downstream();
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
    });
    assert.deepEqual(await fetchStats(made.port), []);
    await deliver(made.port, padBody(10));
    await waitFor(() => down.captured.length >= 1, "below-threshold capture");
    assert.equal(down.captured[0].contentEncoding, undefined);
    assert.deepEqual(await fetchStats(made.port), []);
  });

  it("shows the exact per-endpoint bytes saved after a compressed delivery", async () => {
    const down = await downstream();
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
    });
    await deliver(made.port, LARGE);
    await waitFor(() => down.captured.length >= 1, "gzipped downstream capture");
    assert.equal(down.captured[0].contentEncoding, "gzip");
    const rows = await waitForStats(made.port, (r) => r.length === 1, "one savings row");
    assert.deepEqual(rows, [
      { endpoint: down.target, bytesSaved: LARGE.length - down.captured[0].body.length },
    ]);
    assert.ok(rows[0].bytesSaved > 0);
  });

  it("accumulates savings across deliveries to the same endpoint", async () => {
    const down = await downstream();
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
    });
    await deliver(made.port, LARGE);
    const first = await waitForStats(made.port, (r) => r.length === 1, "first savings row");
    await deliver(made.port, LARGE);
    const rows = await waitForStats(
      made.port,
      (r) => r.length === 1 && r[0].bytesSaved === first[0].bytesSaved * 2,
      "doubled cumulative savings"
    );
    assert.equal(rows[0].endpoint, down.target);
    // Savings are noted at compression time, possibly before the
    // second capture lands downstream; wait for it before counting.
    await waitFor(() => down.captured.length >= 2, "second downstream capture");
    assert.equal(down.captured.length, 2);
  });

  it("lists multiple endpoints in first-seen order", async () => {
    const downA = await downstream();
    const downB = await downstream();
    const made = await relay(downA.target, {
      compressThreshold: {
        [downA.target]: { thresholdBytes: 100 },
        [downB.target]: { thresholdBytes: 100 },
      },
      contentRoutes: [
        { id: "a", matchers: [{ field: "lane", op: "equals", value: "a" }], targetUrl: downA.target },
        { id: "b", matchers: [{ field: "lane", op: "equals", value: "b" }], targetUrl: downB.target },
      ],
    });
    // B saves first, so B's row leads even though A is the default target.
    await deliver(made.port, padBody(2500, "b"));
    await waitForStats(made.port, (r) => r.length === 1, "B savings row");
    await deliver(made.port, padBody(2500, "a"));
    const rows = await waitForStats(made.port, (r) => r.length === 2, "both savings rows");
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [downB.target, downA.target]
    );
    assert.ok(rows.every((r) => r.bytesSaved > 0));
  });

  it("reads { stats: [] } under a custom sender (built-in compression bypassed)", async () => {
    const down = await downstream();
    let attempts = 0;
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
      sender: (async () => {
        attempts += 1;
        return { statusCode: 200, body: Buffer.from("ok") };
      }) as Sender,
    });
    await deliver(made.port, LARGE);
    await waitFor(() => attempts >= 1, "custom sender attempt");
    assert.deepEqual(await fetchStats(made.port), []);
  });

  it("is read-only: reading compresses nothing, dispatches nothing, resets nothing", async () => {
    const down = await downstream();
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
    });
    await deliver(made.port, LARGE);
    const first = await waitForStats(made.port, (r) => r.length === 1, "one savings row");
    // The savings row is noted at compression time, before the
    // `delivered` audit line lands; wait for that line so the audit
    // snapshot below cannot race the in-flight delivery (CI flake:
    // auditBefore read 1, then `delivered` made it 2 mid-read).
    await waitFor(
      () =>
        (made.audit.readAll() as Array<Record<string, unknown>>).some(
          (e) => e.event === "delivered"
        ),
      "delivered audit line"
    );
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const second = await fetchStats(made.port);
    assert.deepEqual(second, first);
    assert.equal(down.captured.length, 1, "reads never dispatch");
    assert.equal((made.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("exposes counters only: no config, no payload content, no signing key", async () => {
    const down = await downstream();
    const made = await relay(down.target, {
      compressThreshold: { [down.target]: { thresholdBytes: 100 } },
    });
    await deliver(made.port, LARGE);
    await waitForStats(made.port, (r) => r.length === 1, "one savings row");
    const res = await get(made.port, "/compression-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("thresholdBytes"), "no compression config");
    assert.ok(!res.text.includes("contentTypeWhitelist"), "no whitelist config");
    assert.ok(!res.text.includes("aaaa"), "no payload content");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    const plain = await get(made.port, "/compression-stats", AUTH);
    const withQuery = await get(
      made.port,
      `/compression-stats?endpoint=${encodeURIComponent(down.target)}&foo=bar`,
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const down = await downstream();
    const made = await relay(down.target, { operatorToken: undefined });
    assert.equal((await get(made.port, "/compression-stats", AUTH)).status, 404);
    const guarded = await relay(down.target);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/compression-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/compression-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const down = await downstream();
    const made = await relay(down.target);
    const post = await request(made.port, "/compression-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/compression-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/compression-stats"], "openapi.json holds /compression-stats");
    assert.equal(
      doc.paths["/compression-stats"].get?.summary,
      "Live per-endpoint compression byte savings"
    );
    assert.equal(doc.paths["/compression-stats"].post, undefined);
  });
});
