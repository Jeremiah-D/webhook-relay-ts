import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "operator-audit-stats-route-relay-key";
const OPERATOR = "op-operator-audit-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";

interface Stats {
  entries: number;
  maxEntries: number;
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

describe("WR-659 GET /operator-audit-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "operator-audit-stats-route-")), "audit.jsonl")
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

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/operator-audit-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    // The stats() object directly, no wrapper.
    assert.deepEqual(Object.keys(body).sort(), ["entries", "maxEntries"]);
    return body;
  }

  async function operatorAction(port: number, path: string): Promise<void> {
    const body = Buffer.from(JSON.stringify({ endpoint: TARGET }));
    const res = await request(
      port,
      path,
      "POST",
      { ...AUTH, "content-type": "application/json", "content-length": String(body.length) },
      body
    );
    assert.equal(res.status, 200);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/operator-audit-stats");
    assert.ok(entry, "registry holds /operator-audit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("reads the empty ledger with the default bound and no 404", async () => {
    const made = await relay();
    assert.deepEqual(await fetchStats(made.port), { entries: 0, maxEntries: 10_000 });
  });

  it("reads back a configured maxEntries bound", async () => {
    const made = await relay({ operatorAuditLog: { maxEntries: 25 } });
    assert.deepEqual(await fetchStats(made.port), { entries: 0, maxEntries: 25 });
  });

  it("entries increase after recorded operator actions", async () => {
    const made = await relay();
    await operatorAction(made.port, "/endpoints/pause");
    assert.deepEqual(await fetchStats(made.port), { entries: 1, maxEntries: 10_000 });
    await operatorAction(made.port, "/endpoints/resume");
    assert.deepEqual(await fetchStats(made.port), { entries: 2, maxEntries: 10_000 });
  });

  it("entries cap at maxEntries once the ring evicts", async () => {
    const made = await relay({ operatorAuditLog: { maxEntries: 2 } });
    await operatorAction(made.port, "/endpoints/pause");
    await operatorAction(made.port, "/endpoints/resume");
    await operatorAction(made.port, "/endpoints/pause");
    assert.deepEqual(await fetchStats(made.port), { entries: 2, maxEntries: 2 });
  });

  it("is read-only: repeated reads never enter the ledger", async () => {
    const made = await relay();
    await operatorAction(made.port, "/endpoints/pause");
    const first = await fetchStats(made.port);
    assert.equal(first.entries, 1);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
    }
    // The entry query agrees: still exactly the one recorded action.
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 1);
    assert.deepEqual(await fetchStats(made.port), first);
  });

  it("exposes capacity only: no entry contents, no signing key", async () => {
    const made = await relay();
    await operatorAction(made.port, "/endpoints/pause");
    const res = await get(made.port, "/operator-audit-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("endpoints.pause"), "no entry action names");
    assert.ok(!res.text.includes(TARGET), "no entry targets");
    assert.ok(!res.text.includes("keyId"), "no entry actor ids");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay();
    const plain = await get(made.port, "/operator-audit-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/operator-audit-stats?action=endpoints.pause&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/operator-audit-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/operator-audit-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/operator-audit-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/operator-audit-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/operator-audit-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
    // The rejected writes recorded nothing either.
    assert.deepEqual(await fetchStats(made.port), { entries: 0, maxEntries: 10_000 });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay();
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/operator-audit-stats"], "openapi.json holds /operator-audit-stats");
    assert.equal(
      doc.paths["/operator-audit-stats"].get?.summary,
      "Operator audit ledger capacity"
    );
    assert.equal(doc.paths["/operator-audit-stats"].post, undefined);
  });
});
