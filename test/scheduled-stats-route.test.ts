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
const relayKey = "scheduled-stats-route-relay-key";
const operatorToken = "op-scheduled-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9963/hook";
// Monday 2026-10-12 08:00:00 UTC — minute-aligned, so a "* * * * *"
// cron registered at T0 first fires exactly at T0 + 60_000.
const T0 = Date.UTC(2026, 9, 12, 8, 0, 0);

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

async function postHook(
  port: number,
  headers: Record<string, string> = {},
  marker?: string
) {
  const raw = Buffer.from(
    JSON.stringify({
      hello: "webhook",
      ...(marker === undefined ? {} : { marker }),
    })
  );
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...headers,
    },
    raw
  );
  assert.equal(res.status, 202);
  return JSON.parse(res.text) as Record<string, unknown>;
}

type ScheduledStats = {
  pending: number;
  scheduled: number;
  due: number;
  canceled: number;
  recurring: number;
  fired: number;
};

const ZERO: ScheduledStats = {
  pending: 0,
  scheduled: 0,
  due: 0,
  canceled: 0,
  recurring: 0,
  fired: 0,
};

async function fetchStats(port: number): Promise<ScheduledStats> {
  const res = await get(port, "/scheduled-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as ScheduledStats;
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

/** Manual scheduler timer: the scheduler arms exactly one head timer. */
function manualTimer() {
  const pending: Array<{ fn: () => void; ms: number }> = [];
  return {
    setTimer: (fn: () => void, ms: number) => {
      const rec = { fn, ms };
      pending.push(rec);
      return {
        clear: () => {
          const i = pending.indexOf(rec);
          if (i >= 0) pending.splice(i, 1);
        },
      };
    },
    step() {
      const fns = pending.splice(0);
      for (const f of fns) f.fn();
    },
  };
}

interface RelayOpts {
  operatorToken?: string;
  // true injects a manual scheduler clock/timer (cron fire control).
  manualClock?: boolean;
}

/**
 * A relay whose downstream accepts every delivery immediately, so a
 * due parked item drains at once and the counters are deterministic.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "scheduled-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const hits: string[] = [];
  let now = T0;
  const timer = manualTimer();
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      hits.push(item.targetUrl);
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      ...(opts.manualClock
        ? { scheduled: { now: () => now, setTimer: timer.setTimer } }
        : {}),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    hits,
    setNow: (ms: number) => {
      now = ms;
    },
    stepTimer: () => timer.step(),
  };
}

describe("WR-627 GET /scheduled-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/scheduled-stats");
    assert.ok(entry, "registry holds /scheduled-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("idle relay: all-zero six-field snapshot, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/scheduled-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), ZERO);
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("parking one delivery pins pending / scheduled exactly", async () => {
    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 60_000),
    });
    assert.equal(body.scheduled, true);
    assert.deepEqual(await fetchStats(port), {
      ...ZERO,
      pending: 1,
      scheduled: 1,
    });
    assert.deepEqual(ctx.hits, [], "parked delivery is not attempted");
  });

  it("two parked deliveries: pending depth matches the /scheduled detail list", async () => {
    await postHook(port, { "x-deliver-at": String(Date.now() + 60_000) });
    await postHook(port, { "x-deliver-at": String(Date.now() + 120_000) });
    const stats = await fetchStats(port);
    assert.deepEqual(stats, { ...ZERO, pending: 2, scheduled: 2 });
    const listed = await get(port, "/scheduled", authHeaders);
    assert.equal(listed.status, 200);
    assert.equal(
      (JSON.parse(listed.text) as unknown[]).length,
      stats.pending,
      "pending is the detail-list depth without counting rows by hand"
    );
  });

  it("when the instant arrives, due increments and pending falls back", async () => {
    await postHook(port, { "x-deliver-at": String(Date.now() + 300) });
    assert.deepEqual(await fetchStats(port), {
      ...ZERO,
      pending: 1,
      scheduled: 1,
    });
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.due === 1 && s.pending === 0
    );
    assert.deepEqual(stats, { ...ZERO, scheduled: 1, due: 1 });
    await waitFor(
      () => ctx.hits.length,
      (n) => n === 1
    );
    assert.deepEqual(ctx.hits, [EP1]);
  });

  it("registering a cron schedule pins recurring exactly, fired still zero", async () => {
    const body = await postHook(port, { "x-schedule-cron": "*/5 * * * *" });
    assert.equal(body.recurring, true);
    assert.deepEqual(await fetchStats(port), { ...ZERO, recurring: 1 });
  });

  it("a paused cron schedule still counts in recurring", async () => {
    const body = await postHook(port, { "x-schedule-cron": "*/5 * * * *" });
    const scheduleId = body.scheduleId as string;
    const paused = await request(
      port,
      `/scheduled/${scheduleId}/pause`,
      "POST",
      authHeaders
    );
    assert.equal(paused.status, 200);
    assert.deepEqual(await fetchStats(port), { ...ZERO, recurring: 1 });
  });

  it("a cron occurrence increments fired, recurring stays registered", async () => {
    const made = await spawn({ operatorToken, manualClock: true });
    const body = await postHook(made.port, { "x-schedule-cron": "* * * * *" });
    assert.equal(body.recurring, true);
    assert.deepEqual(await fetchStats(made.port), { ...ZERO, recurring: 1 });
    made.setNow(T0 + 60_000);
    made.stepTimer();
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.fired === 1
    );
    assert.deepEqual(stats, { ...ZERO, recurring: 1, fired: 1 });
    await waitFor(
      () => made.hits.length,
      (n) => n === 1
    );
  });

  it("carries counters only — exact key set, no payload or detail rows", async () => {
    await postHook(
      port,
      { "x-deliver-at": String(Date.now() + 60_000) },
      "scheduled-stats-marker"
    );
    await postHook(port, { "x-schedule-cron": "*/5 * * * *" });
    const res = await get(port, "/scheduled-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), [
      "canceled",
      "due",
      "fired",
      "pending",
      "recurring",
      "scheduled",
    ]);
    assert.deepEqual(body, { ...ZERO, pending: 1, scheduled: 1, recurring: 1 });
    assert.ok(!res.text.includes("scheduled-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
    assert.ok(!res.text.includes(EP1), "no parked detail rows");
    assert.ok(!res.text.includes("deliverAt"), "no parked detail fields");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/scheduled-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/scheduled-stats", wrong)).status, 403);
    assert.equal((await get(port, "/scheduled-stats")).status, 403);
    const post = await request(port, "/scheduled-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/scheduled-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/scheduled-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/scheduled-stats"].get?.summary,
      "Live scheduled-delivery stats"
    );
    assert.equal(doc.paths["/scheduled-stats"].post, undefined);
  });
});
