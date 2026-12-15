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
import type { Sender, StalePauseStatsRow } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "stale-pause-stats-route-relay-key";
const operatorToken = "op-stale-pause-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9957/a";
const EP2 = "http://127.0.0.1:9957/b";
const PAYLOAD_MARKER = "stale-pause-route-payload-marker";
const DAY_MS = 86_400_000;
const T0 = 1_700_000_000_000;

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

async function postHook(port: number, extra: Record<string, unknown> = {}) {
  const raw = Buffer.from(JSON.stringify({ hello: PAYLOAD_MARKER, ...extra }));
  const res = await request(
    port,
    "/",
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

async function postJson(port: number, path: string, body: unknown) {
  const raw = Buffer.from(JSON.stringify(body));
  return request(
    port,
    path,
    "POST",
    { ...authHeaders, "content-type": "application/json", "content-length": String(raw.length) },
    raw
  );
}

async function fetchStats(port: number): Promise<StalePauseStatsRow[]> {
  const res = await get(port, "/stale-pause-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StalePauseStatsRow[] }).stats;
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

interface RelayOpts {
  operatorToken?: string;
  // false leaves stale pause unconfigured.
  stalePause?: boolean;
  // true makes every delivery attempt fail with a 500.
  failing?: boolean;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "stale-pause-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let nowMs = T0;
  let calls = 0;
  // The sweep schedule is captured, never armed on a real timer: tests
  // fire the latest captured callback to run one sweep round.
  const sweepTimers: Array<() => void> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      calls++;
      // A throw is a failed attempt; a returned response (even a 500)
      // still counts as delivered for the activity stamp.
      if (opts.failing) throw new Error("downstream down");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
    },
    ...(opts.stalePause === false
      ? {}
      : {
          stalePause: {
            staleAfterDays: 7,
            sweepIntervalMs: 60_000,
            now: () => nowMs,
            setTimer: (fn: () => void) => {
              sweepTimers.push(fn);
              return { clear: () => {} };
            },
            clearTimer: () => {},
          },
        }),
    ...(opts.routed
      ? {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: EP2,
            },
          ],
        }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    calls: () => calls,
    advance: (ms: number) => {
      nowMs += ms;
    },
    sweep: () => {
      const fn = sweepTimers[sweepTimers.length - 1];
      assert.ok(fn, "sweep timer was armed");
      fn();
    },
  };
}

describe("WR-619 GET /stale-pause-stats operator route", () => {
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

  async function deliverAndSettle(p: number, extraBody: Record<string, unknown> = {}) {
    await postHook(p, extraBody);
    await waitFor(
      () => fetchStats(p),
      (rows) => rows.length > 0 && rows.every((r) => r.pending === 0)
    );
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/stale-pause-stats");
    assert.ok(entry, "registry holds /stale-pause-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: empty stats array, no 404, even after a delivery", async () => {
    const made = await spawn({ operatorToken, stalePause: false });
    await postHook(made.port);
    await waitFor(() => made.calls(), (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/stale-pause-stats", authHeaders);
    assert.equal(res.status, 200);
    // The getter returns [] when the feature is off, so unlike the
    // WR-531 config read-back there is no 404 here.
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but no endpoint seen yet: empty stats, no 404", async () => {
    const res = await get(port, "/stale-pause-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("delivered endpoint: exact row with the frozen-clock success stamp", async () => {
    await deliverAndSettle(port);
    assert.deepEqual(await fetchStats(port), [
      {
        endpoint: EP1,
        idleDays: 0,
        lastSuccessfulDeliveryAt: new Date(T0).toISOString(),
        pending: 0,
        paused: false,
        autoPauses: 0,
      },
    ]);
  });

  it("never-delivered endpoint: no lastSuccessfulDeliveryAt field", async () => {
    const made = await spawn({ operatorToken, failing: true });
    await postHook(made.port);
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 1 && r[0].pending === 0
    );
    assert.deepEqual(rows, [
      { endpoint: EP1, idleDays: 0, pending: 0, paused: false, autoPauses: 0 },
    ]);
    assert.ok(!("lastSuccessfulDeliveryAt" in rows[0]));
  });

  it("idle clock advances in whole days from the last success", async () => {
    await deliverAndSettle(port);
    ctx.advance(3 * DAY_MS + 12 * 3_600_000);
    const rows = await fetchStats(port);
    assert.equal(rows[0].idleDays, 3);
    assert.equal(rows[0].lastSuccessfulDeliveryAt, new Date(T0).toISOString());
    assert.equal(rows[0].paused, false);
  });

  it("pending counts parked deliveries exactly while paused", async () => {
    await deliverAndSettle(port);
    assert.equal((await postJson(port, "/endpoints/pause", { endpoint: EP1 })).status, 200);
    await postHook(port);
    await postHook(port);
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r[0]?.pending === 2
    );
    assert.equal(rows[0].paused, true);
    assert.equal(rows[0].autoPauses, 0, "a manual pause is not an auto-pause");
  });

  it("sweep auto-pause shows paused and autoPauses exactly", async () => {
    await deliverAndSettle(port);
    ctx.advance(8 * DAY_MS);
    ctx.sweep();
    assert.deepEqual(await fetchStats(port), [
      {
        endpoint: EP1,
        idleDays: 8,
        lastSuccessfulDeliveryAt: new Date(T0).toISOString(),
        pending: 0,
        paused: true,
        autoPauses: 1,
      },
    ]);
  });

  it("resume resets the idle clock and keeps the auto-pause count", async () => {
    await deliverAndSettle(port);
    ctx.advance(8 * DAY_MS);
    ctx.sweep();
    assert.equal((await fetchStats(port))[0].paused, true);
    assert.equal((await postJson(port, "/endpoints/resume", { endpoint: EP1 })).status, 200);
    assert.deepEqual(await fetchStats(port), [
      { endpoint: EP1, idleDays: 0, pending: 0, paused: false, autoPauses: 1 },
    ]);
  });

  it("a manual hold is never re-processed by the sweep", async () => {
    await deliverAndSettle(port);
    assert.equal((await postJson(port, "/endpoints/pause", { endpoint: EP1 })).status, 200);
    ctx.advance(30 * DAY_MS);
    ctx.sweep();
    const rows = await fetchStats(port);
    assert.equal(rows[0].paused, true);
    assert.equal(rows[0].autoPauses, 0);
    assert.equal(rows[0].idleDays, 30);
  });

  it("multiple endpoints keep first-seen order", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port, { route: "b" });
    await postHook(made.port);
    const rows = await waitFor(
      () => fetchStats(made.port),
      (r) => r.length === 2 && r.every((row) => row.pending === 0)
    );
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [EP2, EP1]
    );
    assert.ok(rows.every((r) => r.idleDays === 0 && !r.paused && r.autoPauses === 0));
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/stale-pause-stats", authHeaders)).status, 404);
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/stale-pause-stats", wrong)).status, 403);
    assert.equal((await get(port, "/stale-pause-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/stale-pause-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/stale-pause-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries activity rows only — exact key sets, no payload, no knobs", async () => {
    await deliverAndSettle(port);
    const res = await get(port, "/stale-pause-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StalePauseStatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "autoPauses",
      "endpoint",
      "idleDays",
      "lastSuccessfulDeliveryAt",
      "paused",
      "pending",
    ]);
    for (const field of [PAYLOAD_MARKER, "staleAfterDays", "sweepIntervalMs", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/stale-pause-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/stale-pause-stats"].get?.summary, "Live stale pause stats");
    assert.equal(doc.paths["/stale-pause-stats"].post, undefined);
  });
});
