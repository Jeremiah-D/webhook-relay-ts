import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { ReplayGuard, REPLAY_JOURNAL_FILE } from "../src/replay.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "replay-journal-stats-route-relay-key";
const OPERATOR = "op-replay-journal-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";

interface Stats {
  enabled: boolean;
  recovered: number;
  corruptLines: number;
  journalErrors: number;
  pendingLines: number;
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

describe("WR-661 GET /replay-journal-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "replay-journal-stats-route-")), "audit.jsonl")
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

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/replay-journal-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    // The journalStats() object directly, no wrapper.
    assert.deepEqual(Object.keys(body).sort(), [
      "corruptLines",
      "enabled",
      "journalErrors",
      "pendingLines",
      "recovered",
    ]);
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/replay-journal-stats");
    assert.ok(entry, "registry holds /replay-journal-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when no replay guard is configured", async () => {
    const made = await relay();
    const res = await get(made.port, "/replay-journal-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "replay protection is not configured",
    });
  });

  it("reads enabled: false with zero counts for a journal-less guard", async () => {
    const made = await relay({ replay: new ReplayGuard() });
    assert.deepEqual(await fetchStats(made.port), {
      enabled: false,
      recovered: 0,
      corruptLines: 0,
      journalErrors: 0,
      pendingLines: 0,
    });
  });

  it("reports recovered and corrupt lines from a pre-seeded journal", async () => {
    const dir = mkdtempSync(join(tmpdir(), "replay-journal-stats-seed-"));
    const future = Date.now() + 300_000;
    writeFileSync(
      join(dir, REPLAY_JOURNAL_FILE),
      [
        JSON.stringify({ v: 1, nonce: "seeded-nonce-a", scope: TARGET, expiresAtMs: future }),
        "not json at all",
        JSON.stringify({ v: 1, nonce: "seeded-nonce-b", scope: "", expiresAtMs: future }),
        JSON.stringify({ v: 1, nonce: "missing-expiry", scope: "" }),
        "",
      ].join("\n")
    );
    const guard = new ReplayGuard({ journalDir: dir });
    const made = await relay({ replay: guard });
    assert.deepEqual(await fetchStats(made.port), {
      enabled: true,
      recovered: 2,
      corruptLines: 2,
      journalErrors: 0,
      pendingLines: 0,
    });
  });

  it("counts accepted nonces as pending until the async flush lands", async () => {
    const dir = mkdtempSync(join(tmpdir(), "replay-journal-stats-live-"));
    const guard = new ReplayGuard({ journalDir: dir });
    const made = await relay({ replay: guard });
    assert.equal(guard.check("live-nonce-1", undefined, TARGET).ok, true);
    // check() never blocks on disk: the line is pending in the same
    // tick (asserted synchronously -- the setImmediate flush may land
    // before an HTTP round-trip completes).
    assert.equal(guard.journalStats().pendingLines, 1);
    await guard.flush();
    assert.equal((await fetchStats(made.port)).pendingLines, 0);
  });

  it("is read-only: repeated reads change nothing and record no audit event", async () => {
    const dir = mkdtempSync(join(tmpdir(), "replay-journal-stats-ro-"));
    const guard = new ReplayGuard({ journalDir: dir });
    const made = await relay({ replay: guard });
    const first = await fetchStats(made.port);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
    }
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes counts only: no nonce contents, no journal path, no signing key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "replay-journal-stats-leak-"));
    const guard = new ReplayGuard({ journalDir: dir });
    guard.check("do-not-leak-this-nonce", undefined, TARGET);
    await guard.flush();
    const made = await relay({ replay: guard });
    const res = await get(made.port, "/replay-journal-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("do-not-leak-this-nonce"), "no nonce contents");
    assert.ok(!res.text.includes(dir), "no journal path");
    assert.ok(!res.text.includes(REPLAY_JOURNAL_FILE), "no journal file name");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(TARGET), "no scope contents");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ replay: new ReplayGuard() });
    const plain = await get(made.port, "/replay-journal-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/replay-journal-stats?nonce=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({
      operatorToken: undefined,
      replay: new ReplayGuard(),
    });
    assert.equal((await get(made.port, "/replay-journal-stats", AUTH)).status, 404);
    const guarded = await relay({ replay: new ReplayGuard() });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/replay-journal-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/replay-journal-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ replay: new ReplayGuard() });
    const post = await request(made.port, "/replay-journal-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/replay-journal-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ replay: new ReplayGuard() });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/replay-journal-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/replay-journal-stats"].get?.summary,
      "Replay nonce journal durability stats"
    );
    assert.equal(doc.paths["/replay-journal-stats"].post, undefined);
  });
});
