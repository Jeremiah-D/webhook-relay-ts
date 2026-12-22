import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "event-archive-stats-route-relay-key";
const OPERATOR = "op-event-archive-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";
const BODY = Buffer.from(JSON.stringify({ event: "payment.succeeded" }));

interface Stats {
  appends: number;
  writeErrors: number;
  bytes: number;
  sealedSegments: number;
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

describe("WR-663 GET /event-archive-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "event-archive-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: TARGET,
      auditLog: audit,
      operatorToken: OPERATOR,
      sender: async () => {},
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  function archiveDir(): string {
    return mkdtempSync(join(tmpdir(), "event-archive-stats-dir-"));
  }

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/event-archive-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    // The archiver .stats object directly, no wrapper.
    assert.deepEqual(Object.keys(body).sort(), [
      "appends",
      "bytes",
      "sealedSegments",
      "writeErrors",
    ]);
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/event-archive-stats");
    assert.ok(entry, "registry holds /event-archive-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when no event archive is configured", async () => {
    const made = await relay();
    const res = await get(made.port, "/event-archive-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "event archive is not configured",
    });
  });

  it("reads zero counts for a fresh archive", async () => {
    const made = await relay({ eventArchive: { dir: archiveDir() } });
    assert.deepEqual(await fetchStats(made.port), {
      appends: 0,
      writeErrors: 0,
      bytes: 0,
      sealedSegments: 0,
    });
  });

  it("counts a real delivery append and the live file size", async () => {
    const dir = archiveDir();
    const made = await relay({ eventArchive: { dir } });
    const posted = await request(made.port, "/", "POST", {
      "x-signature": signSha256(BODY, relayKey),
    }, BODY);
    assert.equal(posted.status, 202);
    const deadline = Date.now() + 5000;
    let stats = await fetchStats(made.port);
    while (stats.appends < 1) {
      assert.ok(Date.now() < deadline, "timed out waiting for archive append");
      await new Promise((r) => setTimeout(r, 25));
      stats = await fetchStats(made.port);
    }
    assert.equal(stats.writeErrors, 0);
    assert.equal(stats.sealedSegments, 0);
    assert.ok(stats.bytes > 0);
    assert.equal(stats.bytes, statSync(join(dir, "events.jsonl")).size);
  });

  it("is read-only: repeated reads change nothing and record no audit event", async () => {
    const made = await relay({ eventArchive: { dir: archiveDir() } });
    const first = await fetchStats(made.port);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
    }
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes counts only: no archive path, no event contents, no signing key", async () => {
    const dir = archiveDir();
    const made = await relay({ eventArchive: { dir } });
    const posted = await request(made.port, "/", "POST", {
      "x-signature": signSha256(BODY, relayKey),
    }, BODY);
    assert.equal(posted.status, 202);
    const res = await get(made.port, "/event-archive-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(dir), "no archive path");
    assert.ok(!res.text.includes("events.jsonl"), "no archive file name");
    assert.ok(!res.text.includes("payment.succeeded"), "no event contents");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(TARGET), "no target contents");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ eventArchive: { dir: archiveDir() } });
    const plain = await get(made.port, "/event-archive-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/event-archive-stats?event=delivered&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({
      operatorToken: undefined,
      eventArchive: { dir: archiveDir() },
    });
    assert.equal((await get(made.port, "/event-archive-stats", AUTH)).status, 404);
    const guarded = await relay({ eventArchive: { dir: archiveDir() } });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/event-archive-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/event-archive-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ eventArchive: { dir: archiveDir() } });
    const post = await request(made.port, "/event-archive-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/event-archive-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ eventArchive: { dir: archiveDir() } });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/event-archive-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/event-archive-stats"].get?.summary,
      "Delivery event archive durability stats"
    );
    assert.equal(doc.paths["/event-archive-stats"].post, undefined);
  });
});
