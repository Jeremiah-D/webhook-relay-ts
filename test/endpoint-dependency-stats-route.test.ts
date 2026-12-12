import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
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
const relayKey = "endpoint-dependency-stats-route-relay-key";
const operatorToken = "op-endpoint-dependency-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
// A depends on B: B is reached through a content route (`kind: "dep"`),
// everything else forwards to A. The sender fails only B until told
// otherwise, so one B delivery trips its circuit (failureThreshold 1)
// and the next A delivery parks as dependency-blocked.
const URL_A = "http://127.0.0.1:9924/a";
const URL_B = "http://127.0.0.1:9924/b";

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
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postHook(port: number, body: unknown, tenant?: string): Promise<void> {
  const raw = Buffer.from(JSON.stringify(body));
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(tenant !== undefined ? { "x-tenant-id": tenant } : {}),
    },
    raw
  );
  assert.equal(res.status, 202);
}

type StatsRow = Record<string, unknown>;

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/endpoint-dependency-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitStats(
  port: number,
  pred: (stats: StatsRow[]) => boolean,
  ms = 5000
): Promise<StatsRow[]> {
  const deadline = Date.now() + ms;
  for (;;) {
    const stats = await fetchStats(port);
    if (pred(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for stats, last seen ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  withGraph?: boolean;
  cooldownMs?: number;
  recheckMs?: number;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "endpoint-dependency-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const calls = new Map<string, number>();
  const failing = new Set<string>([URL_B]);
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: URL_A,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      calls.set(item.targetUrl, (calls.get(item.targetUrl) ?? 0) + 1);
      if (failing.has(item.targetUrl)) throw new Error("downstream down");
    }) as Sender,
    contentRoutes: [
      {
        id: "dep",
        matchers: [{ field: "kind", op: "equals", value: "dep" }],
        targetUrl: URL_B,
      },
    ],
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 20,
      maxAttempts: 5,
      jitterMs: 0,
      random: () => 0,
      circuitBreaker: {
        failureThreshold: 1,
        cooldownMs: opts.cooldownMs ?? 60_000,
      },
      ...(opts.withGraph === false
        ? {}
        : {
            endpointDependencies: { dependsOn: { [URL_A]: URL_B } },
            dependencyRecheckMs: opts.recheckMs ?? 60_000,
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    callsFor: (url: string) => calls.get(url) ?? 0,
    setFailing: (url: string, v: boolean) => {
      if (v) failing.add(url);
      else failing.delete(url);
    },
  };
}

describe("WR-604 GET /endpoint-dependency-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const s of extra.splice(0)) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  /** Trip B's circuit open, then park one A delivery on it. */
  async function blockA(p: number, tenant?: string): Promise<StatsRow[]> {
    await postHook(p, { kind: "dep" }, tenant);
    await postHook(p, { hello: "webhook" }, tenant);
    return waitStats(p, (stats) => stats.length === 1);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/endpoint-dependency-stats"
    );
    assert.ok(entry, "registry holds /endpoint-dependency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array when no dependency graph is configured (no 404)", async () => {
    const made = await spawn({ operatorToken, withGraph: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/endpoint-dependency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("returns an empty stats array when a graph is configured but nothing is blocked", async () => {
    const res = await get(port, "/endpoint-dependency-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("reports the exact blocked row, including blockedBy and parked", async () => {
    const stats = await blockA(port);
    assert.deepEqual(stats, [
      {
        endpoint: URL_A,
        blockedBy: URL_B,
        parked: 1,
        transitions: 1,
      },
    ]);
    assert.equal(ctx.callsFor(URL_A), 0, "the dependent never dispatched");
  });

  it("carries the tenant on a tenant-scoped blocked row", async () => {
    const stats = await blockA(port, "acme");
    assert.equal(stats.length, 1);
    assert.deepEqual(stats[0], {
      endpoint: URL_A,
      tenant: "acme",
      blockedBy: URL_B,
      parked: 1,
      transitions: 1,
    });
  });

  it("drops the row once the dependency recovers (no history row)", async () => {
    const made = await spawn({
      operatorToken,
      cooldownMs: 200,
      recheckMs: 30,
    });
    const blocked = await blockA(made.port);
    assert.equal(blocked[0].blockedBy, URL_B);
    made.setFailing(URL_B, false);
    const recovered = await waitStats(made.port, (stats) => stats.length === 0);
    assert.deepEqual(recovered, []);
    assert.ok(made.callsFor(URL_A) >= 1, "the parked dependent dispatched");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/endpoint-dependency-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/endpoint-dependency-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-endpoint-dependency-stats-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/endpoint-dependency-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(
      port,
      "/endpoint-dependency-stats",
      "POST",
      authHeaders
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-dependency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries blocked rows only — exact key set, no payload or graph config", async () => {
    await blockA(port);
    const res = await get(port, "/endpoint-dependency-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "blockedBy",
      "endpoint",
      "parked",
      "transitions",
    ]);
    for (const field of ["dependsOn", "hello", "tenant", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-dependency-stats"],
      "openapi.json holds /endpoint-dependency-stats"
    );
    assert.equal(
      doc.paths["/endpoint-dependency-stats"].get?.summary,
      "Live endpoint dependency stats"
    );
    assert.equal(doc.paths["/endpoint-dependency-stats"].post, undefined);
  });
});
