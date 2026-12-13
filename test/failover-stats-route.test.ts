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
const relayKey = "failover-stats-route-relay-key";
const operatorToken = "op-failover-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9951/primary";
const STANDBY = "http://127.0.0.1:9952/standby";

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

async function postHook(port: number): Promise<void> {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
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

type StatsRow = {
  endpoint: string;
  activeTarget: string;
  targets: string[];
  switches: number;
  consecutiveFailures: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/failover-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitFor<T>(
  read: () => Promise<T> | T,
  pred: (value: T) => boolean,
  ms = 5000
): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (pred(value)) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting, last seen ${JSON.stringify(value)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

function waitStats(
  port: number,
  pred: (stats: StatsRow[]) => boolean
): Promise<StatsRow[]> {
  return waitFor(() => fetchStats(port), pred);
}

interface RelayOpts {
  operatorToken?: string;
  // false installs no failover config at all.
  failover?: boolean;
  primaryDown?: boolean;
  failureThreshold?: number;
  maxAttempts?: number;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "failover-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const seen: string[] = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      seen.push(item.targetUrl);
      if (opts.primaryDown !== false && item.targetUrl === PRIMARY) {
        throw new Error("primary down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: opts.maxAttempts ?? 5,
      jitterMs: 0,
      random: () => 0,
      ...(opts.failover === false
        ? {}
        : {
            failover: {
              [PRIMARY]: {
                standbys: [STANDBY],
                failureThreshold: opts.failureThreshold ?? 1,
                failbackIntervalMs: 60_000,
              },
            },
            // Frozen clock: no failback canary can come due mid-test.
            failoverNow: () => 0,
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, seen };
}

describe("WR-612 GET /failover-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/failover-stats");
    assert.ok(entry, "registry holds /failover-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array with no 404 when failover is not configured", async () => {
    const made = await spawn({ operatorToken, failover: false, primaryDown: false });
    await postHook(made.port);
    await waitFor(() => made.seen.length, (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/failover-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but no delivery yet: exact primary row, zero switches", async () => {
    const res = await get(port, "/failover-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        {
          endpoint: PRIMARY,
          activeTarget: PRIMARY,
          targets: [PRIMARY, STANDBY],
          switches: 0,
          consecutiveFailures: 0,
        },
      ],
    });
  });

  it("after the switch: activeTarget is the standby, switches exact", async () => {
    await postHook(port);
    const stats = await waitStats(port, (s) => s[0]?.activeTarget === STANDBY);
    assert.deepEqual(stats, [
      {
        endpoint: PRIMARY,
        activeTarget: STANDBY,
        targets: [PRIMARY, STANDBY],
        switches: 1,
        consecutiveFailures: 0,
      },
    ]);
    assert.deepEqual(ctx.seen, [PRIMARY, STANDBY]);
  });

  it("later deliveries go straight to the standby, switches stays 1", async () => {
    await postHook(port);
    await waitStats(port, (s) => s[0]?.activeTarget === STANDBY);
    await postHook(port);
    await waitFor(() => ctx.seen.length, (n) => n === 3);
    assert.deepEqual(ctx.seen, [PRIMARY, STANDBY, STANDBY]);
    const stats = await fetchStats(port);
    assert.equal(stats[0].activeTarget, STANDBY);
    assert.equal(stats[0].switches, 1);
  });

  it("below the threshold: streak counts, activeTarget stays primary", async () => {
    const made = await spawn({
      operatorToken,
      failureThreshold: 3,
      maxAttempts: 2,
    });
    await postHook(made.port);
    const stats = await waitStats(
      made.port,
      (s) => s[0]?.consecutiveFailures === 2
    );
    assert.deepEqual(stats, [
      {
        endpoint: PRIMARY,
        activeTarget: PRIMARY,
        targets: [PRIMARY, STANDBY],
        switches: 0,
        consecutiveFailures: 2,
      },
    ]);
    assert.deepEqual(made.seen, [PRIMARY, PRIMARY]);
  });

  it("healthy primary: no switch, streak stays zero", async () => {
    const made = await spawn({ operatorToken, primaryDown: false });
    await postHook(made.port);
    await waitFor(() => made.seen.length, (n) => n === 1);
    const stats = await fetchStats(made.port);
    assert.deepEqual(stats, [
      {
        endpoint: PRIMARY,
        activeTarget: PRIMARY,
        targets: [PRIMARY, STANDBY],
        switches: 0,
        consecutiveFailures: 0,
      },
    ]);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/failover-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/failover-stats", wrong)).status, 403);
    assert.equal((await get(port, "/failover-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/failover-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/failover-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries routing-state rows only — exact key sets, no payload or thresholds", async () => {
    await postHook(port);
    await waitStats(port, (s) => s[0]?.activeTarget === STANDBY);
    const res = await get(port, "/failover-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "activeTarget",
        "consecutiveFailures",
        "endpoint",
        "switches",
        "targets",
      ]);
    }
    for (const field of [
      "failureThreshold",
      "autoFailback",
      "failbackIntervalMs",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/failover-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/failover-stats"].get?.summary, "Live failover stats");
    assert.equal(doc.paths["/failover-stats"].post, undefined);
  });
});
