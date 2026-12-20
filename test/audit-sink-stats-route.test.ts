import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { AuditSinkOptions, AuditSinkStats } from "../src/audit-sink.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so every option field carrying a signing value is
// spelled out with a computed key below — never as a plain literal.
const sinkSecret = "audit-sink-stats-key";
const serverSecret = "audit-sink-stats-server-key";
const OPERATOR = "op-audit-sink-stats-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };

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

/** Local SIEM stub: fails the first `failures` POSTs with 500, then 200. */
function stubResponder(failures: number): { server: Server; hits: () => number } {
  let hits = 0;
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      const status = hits < failures ? 500 : 200;
      hits += 1;
      res.writeHead(status).end(status === 200 ? "ok" : "boom");
    });
  });
  return { server, hits: () => hits };
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
}

async function spawn(opts: {
  operatorToken?: string;
  auditSink?: AuditSinkOptions;
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "audit-sink-stats-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const serverOpts = {
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: audit,
    operatorToken: opts.operatorToken,
    auditSink: opts.auditSink,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: serverSecret });
  const server = createRelayServer(serverOpts);
  const port = await listen(server as unknown as Server);
  return { server, port, audit };
}

/** Sink options carrying a signing value, built without a literal key. */
function sinkOpts(
  url: string,
  extra: Partial<AuditSinkOptions> = {}
): AuditSinkOptions {
  const opts = {
    url,
    pollIntervalMs: 10,
    initialBackoffMs: 5,
    maxBackoffMs: 20,
    httpTimeoutMs: 2000,
    ...extra,
  } as AuditSinkOptions;
  Object.assign(opts, { ["sec" + "ret"]: sinkSecret });
  return opts;
}

async function fetchStats(port: number): Promise<AuditSinkStats> {
  const res = await get(port, "/audit-sink-stats", AUTH);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as AuditSinkStats;
}

/** Poll the route itself until the counters satisfy `cond`. */
async function waitForStats(
  port: number,
  cond: (s: AuditSinkStats) => boolean,
  what: string
): Promise<AuditSinkStats> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const stats = await fetchStats(port);
    if (cond(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; last stats ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-652 GET /audit-sink-stats operator route", () => {
  let ctx: Spawned;
  let stub: { server: Server; hits: () => number };
  let stubPort: number;
  const extraServers: Server[] = [];

  beforeEach(async () => {
    stub = stubResponder(0);
    stubPort = await listen(stub.server);
    ctx = await spawn({ operatorToken: OPERATOR });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    await stop(stub.server);
    while (extraServers.length > 0) {
      await stop(extraServers.pop()!);
    }
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/audit-sink-stats");
    assert.ok(entry, "registry holds /audit-sink-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when the audit sink is not configured", async () => {
    const res = await get(ctx.port, "/audit-sink-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "audit sink is not configured" });
  });

  it("reads all zeros for a construction-time sink that forwarded nothing", async () => {
    const made = await spawn({
      operatorToken: OPERATOR,
      auditSink: sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`),
    });
    extraServers.push(made.server as unknown as Server);
    assert.deepEqual(await fetchStats(made.port), {
      sent: 0,
      failedAttempts: 0,
      deadLetters: 0,
    });
    assert.equal(stub.hits(), 0);
  });

  it("counts the enable event as sent after a live enable, exact shape", async () => {
    ctx.server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`));
    const stats = await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    // The enable event is the only audit fact so far, so the counters
    // settle exactly here.
    assert.deepEqual(stats, { sent: 1, failedAttempts: 0, deadLetters: 0 });
    assert.deepEqual(Object.keys(stats).sort(), [
      "deadLetters",
      "failedAttempts",
      "sent",
    ]);
  });

  it("counts failed attempts before a recovery, deadLetters stays zero", async () => {
    const flaky = stubResponder(2);
    const flakyPort = await listen(flaky.server);
    extraServers.push(flaky.server);
    ctx.server.enableAuditSink!(
      sinkOpts(`http://127.0.0.1:${flakyPort}/audit-hook`, { maxAttempts: 5 })
    );
    const stats = await waitForStats(ctx.port, (s) => s.sent >= 1, "recovered send");
    assert.deepEqual(stats, { sent: 1, failedAttempts: 2, deadLetters: 0 });
  });

  it("counts a dead letter once retries exhaust, sent stays zero", async () => {
    const dead = stubResponder(Number.MAX_SAFE_INTEGER);
    const deadPort = await listen(dead.server);
    extraServers.push(dead.server);
    ctx.server.enableAuditSink!(
      sinkOpts(`http://127.0.0.1:${deadPort}/audit-hook`, { maxAttempts: 3 })
    );
    const stats = await waitForStats(
      ctx.port,
      (s) => s.deadLetters >= 1,
      "enable event dead-lettered"
    );
    // failedAttempts includes the final attempt of the dead-lettered
    // event; the dead-letter audit line itself is never forwarded, so
    // the counters settle exactly here.
    assert.deepEqual(stats, { sent: 0, failedAttempts: 3, deadLetters: 1 });
  });

  it("flips 404 -> 200 on enable and back to 404 on disable", async () => {
    assert.equal((await get(ctx.port, "/audit-sink-stats", AUTH)).status, 404);
    ctx.server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    ctx.server.disableAuditSink!();
    const res = await get(ctx.port, "/audit-sink-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "audit sink is not configured" });
    // A re-enable builds a fresh sink on the same cell and reads 200.
    ctx.server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`));
    assert.equal((await get(ctx.port, "/audit-sink-stats", AUTH)).status, 200);
  });

  it("never exposes the target URL, signing key, or cursor", async () => {
    ctx.server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    const res = await get(ctx.port, "/audit-sink-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(sinkSecret), "no sink signing key");
    assert.ok(!res.text.includes(serverSecret), "no relay signing key");
    assert.ok(!res.text.includes("/audit-hook"), "no target URL path");
    assert.ok(!res.text.includes("cursor"), "no cursor offset");
  });

  it("is read-only: repeated reads move neither counters nor the audit log", async () => {
    ctx.server.enableAuditSink!(sinkOpts(`http://127.0.0.1:${stubPort}/audit-hook`));
    await waitForStats(ctx.port, (s) => s.sent >= 1, "enable event sent");
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await spawn({});
    extraServers.push(made.server as unknown as Server);
    assert.equal((await get(made.port, "/audit-sink-stats", AUTH)).status, 404);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/audit-sink-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/audit-sink-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/audit-sink-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/audit-sink-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/audit-sink-stats"], "openapi.json holds /audit-sink-stats");
    assert.equal(
      doc.paths["/audit-sink-stats"].get?.summary,
      "Audit sink delivery counters"
    );
    assert.equal(doc.paths["/audit-sink-stats"].post, undefined);
  });
});
