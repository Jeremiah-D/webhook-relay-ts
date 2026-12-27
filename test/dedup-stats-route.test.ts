import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dedup-stats-route-relay-key";
const OPERATOR = "op-dedup-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";
const BODY = Buffer.from(JSON.stringify({ event: "dedup-stats.probe", id: "evt-1" }));
const BODY2 = Buffer.from(JSON.stringify({ event: "dedup-stats.probe", id: "evt-2" }));

interface Stats {
  checked: number;
  suppressed: number;
  tracked: number;
  windowMs: number;
  maxEntries: number;
  journal?: {
    recovered: number;
    corruptLines: number;
    writeErrors: number;
    journaled: number;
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

async function waitFor(pred: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!pred()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-666 GET /dedup-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "dedup-stats-route-")), "audit.jsonl")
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
    return { server, port, audit };
  }

  async function postEvent(
    port: number,
    body: Buffer
  ): Promise<{ status: number; text: string }> {
    return request(
      port,
      "/",
      "POST",
      {
        "x-signature": signSha256(body, relayKey),
        "content-type": "application/json",
      },
      body
    );
  }

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/dedup-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    assert.ok(body && typeof body === "object" && !Array.isArray(body), "stats object, no wrapper");
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dedup-stats");
    assert.ok(entry, "registry holds /dedup-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("answers 404 while dedup was never configured", async () => {
    const made = await relay();
    const res = await get(made.port, "/dedup-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "delivery deduplication is not configured",
    });
  });

  it("answers the zeroed stats object when configured but nothing checked yet", async () => {
    const made = await relay({ dedup: { windowMs: 60_000, maxEntries: 500 } });
    assert.deepEqual(await fetchStats(made.port), {
      checked: 0,
      suppressed: 0,
      tracked: 0,
      windowMs: 60_000,
      maxEntries: 500,
    });
  });

  it("counts checks, suppressions, and tracked pairs exactly", async () => {
    const made = await relay({ dedup: { windowMs: 60_000, maxEntries: 500 } });
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    const dup = await postEvent(made.port, BODY);
    assert.equal(dup.status, 202);
    assert.equal(JSON.parse(dup.text).duplicate, true);
    assert.equal((await postEvent(made.port, BODY2)).status, 202);
    assert.deepEqual(await fetchStats(made.port), {
      checked: 3,
      suppressed: 1,
      tracked: 2,
      windowMs: 60_000,
      maxEntries: 500,
    });
  });

  it("includes the journal sub-object only when journalDir is configured", async () => {
    const journalDir = mkdtempSync(join(tmpdir(), "dedup-stats-journal-"));
    const made = await relay({ dedup: { journalDir } });
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    assert.deepEqual(await fetchStats(made.port), {
      checked: 1,
      suppressed: 0,
      tracked: 1,
      windowMs: 300_000,
      maxEntries: 10_000,
      journal: { recovered: 0, corruptLines: 0, writeErrors: 0, journaled: 1 },
    });
  });

  it("follows a live setDedupWindow enable (404 before, stats after)", async () => {
    const made = await relay();
    assert.equal((await get(made.port, "/dedup-stats", AUTH)).status, 404);
    made.server.setDedupWindow({ windowMs: 45_000 });
    assert.deepEqual(await fetchStats(made.port), {
      checked: 0,
      suppressed: 0,
      tracked: 0,
      windowMs: 45_000,
      maxEntries: 10_000,
    });
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ dedup: {} });
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    const first = await fetchStats(made.port);
    // The `accepted` audit line lands at intake, but `delivered` is
    // appended asynchronously once the in-flight delivery completes;
    // wait for it so the snapshot below cannot race that delivery
    // (CI flake: auditBefore read 1, then `delivered` made it 2
    // mid-read).
    await waitFor(
      () =>
        (made.audit.readAll() as Array<Record<string, unknown>>).some(
          (e) => e.event === "delivered"
        ),
      "delivered audit line"
    );
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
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

  it("exposes counts only: no payload hash, event id, or keys", async () => {
    const made = await relay({ dedup: {} });
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    const res = await get(made.port, "/dedup-stats", AUTH);
    assert.equal(res.status, 200);
    const hash = createHash("sha256").update(BODY).digest("hex");
    assert.ok(!res.text.includes(hash), "no payload hash");
    assert.ok(!res.text.includes("evt-1"), "no suppressed delivery id");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ dedup: {} });
    assert.equal((await postEvent(made.port, BODY)).status, 202);
    const plain = await get(made.port, "/dedup-stats", AUTH);
    const withQuery = await get(made.port, "/dedup-stats?windowMs=1&foo=bar", AUTH);
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined, dedup: {} });
    assert.equal((await get(made.port, "/dedup-stats", AUTH)).status, 404);
    const guarded = await relay({ dedup: {} });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/dedup-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/dedup-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ dedup: {} });
    const post = await request(made.port, "/dedup-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/dedup-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay();
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/dedup-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/dedup-stats"].get?.summary,
      "Inbound delivery deduplication stats"
    );
    assert.equal(doc.paths["/dedup-stats"].post, undefined);
  });
});
