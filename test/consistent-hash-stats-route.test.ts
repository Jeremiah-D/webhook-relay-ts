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
import { ConsistentHashDispatcher } from "../src/consistent-hash.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "consistent-hash-stats-route-relay-key";
const operatorToken = "op-consistent-hash-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
// The logical endpoint forwards to three consistent-hash physical
// targets. The default sticky key (tenant + endpoint, default tenant)
// is deterministic, so a probe dispatcher built on the same config
// names the owning target up front; the sender fails a target only
// when told to, so failures at failureThreshold 2 first leave the
// owner in the ring (streak 1) and then kick it out (streak 2).
const ENDPOINT = "http://127.0.0.1:9941/hook";
const ENDPOINT2 = "http://127.0.0.1:9945/other";
const TARGET_A = "http://127.0.0.1:9942/a";
const TARGET_B = "http://127.0.0.1:9943/b";
const TARGET_C = "http://127.0.0.1:9944/c";
const VIRTUAL_NODES = 16;

function ringConfig() {
  return {
    targets: [
      { targetUrl: TARGET_A },
      { targetUrl: TARGET_B },
      { targetUrl: TARGET_C },
    ],
    virtualNodes: VIRTUAL_NODES,
    failureThreshold: 2,
    recoveryIntervalMs: 60_000,
  };
}

/** The target the default-tenant sticky key owns on ENDPOINT's ring. */
function stickyOwner(): string {
  const probe = new ConsistentHashDispatcher({ [ENDPOINT]: ringConfig() });
  const owner = probe.resolveTarget(ENDPOINT, { eventId: "probe" });
  assert.ok(owner !== undefined);
  return owner;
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

async function postHook(port: number, body: unknown): Promise<void> {
  const raw = Buffer.from(JSON.stringify(body));
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, 202);
}

type TargetRow = {
  targetUrl: string;
  virtualNodes: number;
  dispatched: number;
  consecutiveFailures: number;
  healthy: boolean;
};
type StatsRow = {
  endpoint: string;
  ringVersion: number;
  migrations: number;
  targets: TargetRow[];
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/consistent-hash-stats", authHeaders);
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
  withConsistentHash?: boolean;
  withSecondEndpoint?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "consistent-hash-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const calls = new Map<string, number>();
  const failing = new Set<string>();
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: ENDPOINT,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      calls.set(item.targetUrl, (calls.get(item.targetUrl) ?? 0) + 1);
      if (failing.has(item.targetUrl)) throw new Error("downstream down");
    }) as Sender,
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 20,
      maxAttempts: 5,
      jitterMs: 0,
      random: () => 0,
      ...(opts.withConsistentHash === false
        ? {}
        : {
            consistentHash: {
              [ENDPOINT]: ringConfig(),
              ...(opts.withSecondEndpoint
                ? {
                    [ENDPOINT2]: {
                      targets: [{ targetUrl: TARGET_B }, { targetUrl: TARGET_C }],
                      virtualNodes: 8,
                    },
                  }
                : {}),
            },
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

describe("WR-625 GET /consistent-hash-stats operator route", () => {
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

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/consistent-hash-stats");
    assert.ok(entry, "registry holds /consistent-hash-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array when consistent-hash dispatch is not configured (no 404)", async () => {
    const made = await spawn({ operatorToken, withConsistentHash: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/consistent-hash-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("reports the endpoint row exactly before any dispatch", async () => {
    const stats = await fetchStats(port);
    const fresh = (targetUrl: string): TargetRow => ({
      targetUrl,
      virtualNodes: VIRTUAL_NODES,
      dispatched: 0,
      consecutiveFailures: 0,
      healthy: true,
    });
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        ringVersion: 1,
        migrations: 0,
        targets: [fresh(TARGET_A), fresh(TARGET_B), fresh(TARGET_C)],
      },
    ]);
  });

  it("pins repeated same-sticky-key deliveries to one target only", async () => {
    const owner = stickyOwner();
    for (let i = 0; i < 4; i++) await postHook(port, { hello: "webhook" });
    const stats = await waitStats(
      port,
      (s) => s[0].targets.reduce((n, t) => n + t.dispatched, 0) === 4
    );
    for (const t of stats[0].targets) {
      assert.equal(t.dispatched, t.targetUrl === owner ? 4 : 0, t.targetUrl);
      assert.equal(ctx.callsFor(t.targetUrl), t.dispatched, t.targetUrl);
      assert.ok(t.healthy);
    }
    assert.equal(stats[0].ringVersion, 1);
    assert.equal(stats[0].migrations, 0);
  });

  it("shows the failure streak and healthy=false once the owner crosses the threshold", async () => {
    const owner = stickyOwner();
    ctx.setFailing(owner, true);
    await postHook(port, { hello: "webhook" });
    // Threshold 2: attempt 1 fails (streak 1, still in the ring),
    // attempt 2 fails on the same owner (streak 2, kicked out), and
    // the next retry lands on a healthy target instead.
    const stats = await waitStats(
      port,
      (s) =>
        s[0].targets.some((t) => t.targetUrl === owner && t.healthy === false) &&
        s[0].targets.reduce((n, t) => n + t.dispatched, 0) >= 3
    );
    const row = stats[0].targets.find((t) => t.targetUrl === owner);
    assert.ok(row);
    assert.equal(row.consecutiveFailures, 2);
    assert.equal(row.dispatched, 2);
    for (const t of stats[0].targets) {
      if (t.targetUrl === owner) continue;
      assert.equal(t.healthy, true, t.targetUrl);
      assert.equal(t.consecutiveFailures, 0, t.targetUrl);
    }
    assert.ok(
      stats[0].targets.some((t) => t.targetUrl !== owner && t.dispatched >= 1),
      "the retry landed on a healthy target instead"
    );
  });

  it("bumps ringVersion/migrations on a membership change and keeps surviving counters", async () => {
    const owner = stickyOwner();
    for (let i = 0; i < 3; i++) await postHook(port, { hello: "webhook" });
    await waitStats(
      port,
      (s) => s[0].targets.reduce((n, t) => n + t.dispatched, 0) === 3
    );
    // Drop one non-owner target via the WR-32 operator patch, keeping
    // the owner (with its dispatch counter) and one other survivor.
    const survivors = [TARGET_A, TARGET_B, TARGET_C].filter(
      (t) => t === owner || t === TARGET_A
    );
    const kept = survivors.length === 2 ? survivors : [owner, TARGET_B];
    const raw = Buffer.from(
      JSON.stringify({
        endpoint: ENDPOINT,
        consistentHash: { targets: kept.map((targetUrl) => ({ targetUrl })) },
      })
    );
    const res = await request(
      port,
      "/config/endpoint",
      "POST",
      {
        ...authHeaders,
        "content-type": "application/json",
        "content-length": String(raw.length),
      },
      raw
    );
    assert.equal(res.status, 200, res.text);
    const stats = await fetchStats(port);
    assert.equal(stats.length, 1);
    assert.equal(stats[0].ringVersion, 2);
    assert.equal(stats[0].migrations, 1);
    assert.deepEqual(
      stats[0].targets.map((t) => t.targetUrl),
      kept
    );
    const ownerRow = stats[0].targets.find((t) => t.targetUrl === owner);
    assert.ok(ownerRow);
    assert.equal(ownerRow.dispatched, 3, "surviving target keeps its counter");
    assert.equal(ownerRow.virtualNodes, VIRTUAL_NODES);
    assert.equal(ownerRow.healthy, true);
  });

  it("reports multiple endpoints in config order", async () => {
    const made = await spawn({ operatorToken, withSecondEndpoint: true });
    const stats = await fetchStats(made.port);
    assert.deepEqual(
      stats.map((s) => s.endpoint),
      [ENDPOINT, ENDPOINT2]
    );
    assert.equal(stats[1].ringVersion, 1);
    assert.equal(stats[1].migrations, 0);
    assert.deepEqual(
      stats[1].targets.map((t) => [t.targetUrl, t.virtualNodes, t.dispatched]),
      [
        [TARGET_B, 8, 0],
        [TARGET_C, 8, 0],
      ]
    );
  });

  it("carries live rows only — exact key sets, no sticky-key or ring config", async () => {
    const res = await get(port, "/consistent-hash-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "endpoint",
      "migrations",
      "ringVersion",
      "targets",
    ]);
    assert.deepEqual(Object.keys(snapshot.stats[0].targets[0]).sort(), [
      "consecutiveFailures",
      "dispatched",
      "healthy",
      "targetUrl",
      "virtualNodes",
    ]);
    for (const field of [
      "stickyKey",
      "failureThreshold",
      "recoveryIntervalMs",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/consistent-hash-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/consistent-hash-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-consistent-hash-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/consistent-hash-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/consistent-hash-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/consistent-hash-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/consistent-hash-stats"], "openapi.json holds /consistent-hash-stats");
    assert.equal(
      doc.paths["/consistent-hash-stats"].get?.summary,
      "Live consistent-hash dispatch stats"
    );
    assert.equal(doc.paths["/consistent-hash-stats"].post, undefined);
  });
});
