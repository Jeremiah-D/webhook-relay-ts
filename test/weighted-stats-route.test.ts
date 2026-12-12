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
const relayKey = "weighted-stats-route-relay-key";
const operatorToken = "op-weighted-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
// The logical endpoint forwards to two weighted physical targets.
// Target A carries the larger weight, so the first dispatch lands on
// it; the sender fails A only when told to, so one failure at
// failureThreshold 1 kicks A out of the rotation.
const ENDPOINT = "http://127.0.0.1:9931/hook";
const TARGET_A = "http://127.0.0.1:9932/a";
const TARGET_B = "http://127.0.0.1:9933/b";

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
  weight: number;
  effectiveWeight: number;
  dispatched: number;
  consecutiveFailures: number;
  healthy: boolean;
};
type StatsRow = { endpoint: string; targets: TargetRow[] };

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/weighted-stats", authHeaders);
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
  withWeighted?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "weighted-stats-route-"));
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
      ...(opts.withWeighted === false
        ? {}
        : {
            weighted: {
              [ENDPOINT]: {
                targets: [
                  { targetUrl: TARGET_A, weight: 3 },
                  { targetUrl: TARGET_B, weight: 1 },
                ],
                failureThreshold: 1,
                recoveryIntervalMs: 60_000,
              },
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

describe("WR-605 GET /weighted-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/weighted-stats");
    assert.ok(entry, "registry holds /weighted-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array when weighted dispatch is not configured (no 404)", async () => {
    const made = await spawn({ operatorToken, withWeighted: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/weighted-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("reports both target rows exactly before any dispatch", async () => {
    const stats = await fetchStats(port);
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        targets: [
          {
            targetUrl: TARGET_A,
            weight: 3,
            effectiveWeight: 3,
            dispatched: 0,
            consecutiveFailures: 0,
            healthy: true,
          },
          {
            targetUrl: TARGET_B,
            weight: 1,
            effectiveWeight: 1,
            dispatched: 0,
            consecutiveFailures: 0,
            healthy: true,
          },
        ],
      },
    ]);
  });

  it("counts dispatches per target after deliveries land", async () => {
    for (let i = 0; i < 4; i++) await postHook(port, { hello: "webhook" });
    const stats = await waitStats(
      port,
      (s) => s[0].targets.reduce((n, t) => n + t.dispatched, 0) === 4
    );
    // Smooth WRR at 3:1 over four dispatches is exactly 3 + 1.
    assert.deepEqual(
      stats[0].targets.map((t) => t.dispatched),
      [3, 1]
    );
    assert.ok(stats[0].targets.every((t) => t.healthy));
    assert.equal(ctx.callsFor(TARGET_A), 3);
    assert.equal(ctx.callsFor(TARGET_B), 1);
  });

  it("shows healthy=false and the failure count once a target is kicked out", async () => {
    ctx.setFailing(TARGET_A, true);
    await postHook(port, { hello: "webhook" });
    const stats = await waitStats(port, (s) => s[0].targets[0].healthy === false);
    const [a, b] = stats[0].targets;
    assert.equal(a.targetUrl, TARGET_A);
    assert.ok(a.consecutiveFailures >= 1, "failure count is visible, not just a stall");
    assert.equal(b.healthy, true);
    assert.equal(b.consecutiveFailures, 0);
    // The retry landed on the healthy target instead.
    await waitStats(port, (s) => s[0].targets[1].dispatched >= 1);
    assert.ok(ctx.callsFor(TARGET_B) >= 1);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/weighted-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/weighted-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-weighted-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/weighted-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/weighted-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/weighted-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries live rows only — exact key sets, no payload or weight-table config", async () => {
    const res = await get(port, "/weighted-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), ["endpoint", "targets"]);
    assert.deepEqual(Object.keys(snapshot.stats[0].targets[0]).sort(), [
      "consecutiveFailures",
      "dispatched",
      "effectiveWeight",
      "healthy",
      "targetUrl",
      "weight",
    ]);
    for (const field of ["failureThreshold", "recoveryIntervalMs", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/weighted-stats"], "openapi.json holds /weighted-stats");
    assert.equal(doc.paths["/weighted-stats"].get?.summary, "Live weighted dispatch stats");
    assert.equal(doc.paths["/weighted-stats"].post, undefined);
  });
});
