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
const relayKey = "scheduled-cancel-route-relay-key";
const operatorToken = "op-scheduled-cancel-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9964/hook";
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

async function postHook(port: number, headers: Record<string, string> = {}) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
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

const cancel = (
  port: number,
  id: string,
  headers: Record<string, string> = authHeaders
) => request(port, `/scheduled/${encodeURIComponent(id)}/cancel`, "POST", headers);

async function fetchStats(port: number): Promise<Record<string, number>> {
  const res = await request(port, "/scheduled-stats", "GET", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as Record<string, number>;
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
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  manualClock?: boolean;
}

/**
 * A relay whose downstream accepts every delivery immediately, so a
 * due parked item drains at once and the counters are deterministic.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "scheduled-cancel-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const hits: string[] = [];
  let now = T0;
  const timer = manualTimer();
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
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

describe("WR-688 POST /scheduled/{id}/cancel operator route", () => {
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

  it("extends the scheduled action registry entry with cancel (no new route)", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/scheduled/{id}/{action}");
    assert.ok(entry, "registry holds /scheduled/{id}/{action}");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.pattern.test("/scheduled/abc/cancel"));
    assert.ok(entry.pattern.test("/scheduled/abc/pause"));
    assert.ok(entry.pattern.test("/scheduled/abc/resume"));
    const action = entry.pathParams?.find((p) => p.name === "action");
    assert.deepEqual(action?.enum, ["pause", "resume", "cancel"]);
  });

  it("cancels a parked delivery: 200, list drains, stats and audit move once", async () => {
    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 60_000),
    });
    assert.equal(body.scheduled, true);
    const id = body.id as string;

    const res = await cancel(port, id);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { id, canceled: true });

    const listed = await request(port, "/scheduled", "GET", authHeaders);
    assert.deepEqual(JSON.parse(listed.text), []);
    const stats = await fetchStats(port);
    assert.equal(stats.pending, 0);
    assert.equal(stats.scheduled, 1);
    assert.equal(stats.canceled, 1);
    assert.equal(stats.due, 0);

    const events = ctx.audit.query({ event: "scheduled_cancelled" }) as Array<
      Record<string, unknown>
    >;
    assert.equal(events.length, 1);
    assert.equal(events[0].id, id);
    assert.equal(events[0].keyId, "legacy");
  });

  it("a canceled delivery never fires when its instant arrives", async () => {
    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 300),
    });
    assert.equal((await cancel(port, body.id as string)).status, 200);
    await new Promise((r) => setTimeout(r, 700));
    assert.deepEqual(ctx.hits, []);
    const stats = await fetchStats(port);
    assert.equal(stats.due, 0);
    assert.equal(stats.canceled, 1);
  });

  it("unknown id is a fail-closed 404 and audits nothing", async () => {
    const res = await cancel(port, "no-such-id");
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "unknown schedule" });
    assert.equal(ctx.audit.query({ event: "scheduled_cancelled" }).length, 0);
    assert.equal((await fetchStats(port)).canceled, 0);
  });

  it("an already-fired id is 404 (the delivery already went out)", async () => {
    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 250),
    });
    await waitFor(
      () => ctx.hits.length,
      (n) => n === 1
    );
    const res = await cancel(port, body.id as string);
    assert.equal(res.status, 404);
    assert.equal(ctx.audit.query({ event: "scheduled_cancelled" }).length, 0);
    assert.equal((await fetchStats(port)).canceled, 0);
  });

  it("a second cancel of the same id is 404 and does not re-audit", async () => {
    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 60_000),
    });
    assert.equal((await cancel(port, body.id as string)).status, 200);
    assert.equal((await cancel(port, body.id as string)).status, 404);
    assert.equal(ctx.audit.query({ event: "scheduled_cancelled" }).length, 1);
    assert.equal((await fetchStats(port)).canceled, 1);
  });

  it("a recurring schedule id is 404 and the plan is unaffected", async () => {
    const body = await postHook(port, { "x-schedule-cron": "*/5 * * * *" });
    assert.equal(body.recurring, true);
    const scheduleId = body.scheduleId as string;

    const res = await cancel(port, scheduleId);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "unknown schedule" });

    const listed = await request(port, "/scheduled", "GET", authHeaders);
    const rows = JSON.parse(listed.text) as Array<Record<string, unknown>>;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].id, scheduleId);
    assert.equal(rows[0].recurring, true);
    const stats = await fetchStats(port);
    assert.equal(stats.recurring, 1);
    assert.equal(stats.canceled, 0);
    assert.equal(ctx.audit.query({ event: "scheduled_cancelled" }).length, 0);

    // Pause still governs the plan itself.
    const paused = await request(
      port,
      `/scheduled/${scheduleId}/pause`,
      "POST",
      authHeaders
    );
    assert.equal(paused.status, 200);
  });

  it("a generated occurrence id is 404 (already in the normal path)", async () => {
    const made = await spawn({ operatorToken, manualClock: true });
    const body = await postHook(made.port, { "x-schedule-cron": "* * * * *" });
    const scheduleId = body.scheduleId as string;
    made.setNow(T0 + 60_000);
    made.stepTimer();
    await waitFor(
      () => made.hits.length,
      (n) => n === 1
    );
    // Occurrence ids are `<scheduleId>#<n>` and never park, so cancel
    // cannot recall one; the recurring plan itself stays registered.
    const res = await cancel(made.port, `${scheduleId}#1`);
    assert.equal(res.status, 404);
    assert.equal(made.audit.query({ event: "scheduled_cancelled" }).length, 0);
    const stats = await fetchStats(made.port);
    assert.equal(stats.recurring, 1);
    assert.equal(stats.fired, 1);
    assert.equal(stats.canceled, 0);
  });

  it("canceling one parked row leaves the other parked rows intact", async () => {
    const a = await postHook(port, { "x-deliver-at": String(Date.now() + 60_000) });
    const b = await postHook(port, { "x-deliver-at": String(Date.now() + 120_000) });
    assert.equal((await cancel(port, a.id as string)).status, 200);
    const listed = await request(port, "/scheduled", "GET", authHeaders);
    const rows = JSON.parse(listed.text) as Array<Record<string, unknown>>;
    assert.deepEqual(
      rows.map((r) => r.id),
      [b.id]
    );
    const stats = await fetchStats(port);
    assert.equal(stats.pending, 1);
    assert.equal(stats.canceled, 1);
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer, 405 on GET", async () => {
    const noToken = await spawn({});
    assert.equal((await cancel(noToken.port, "anything", {})).status, 404);

    const body = await postHook(port, {
      "x-deliver-at": String(Date.now() + 60_000),
    });
    const id = body.id as string;
    assert.equal(
      (await cancel(port, id, { ["author" + "ization"]: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await cancel(port, id, {})).status, 403);
    assert.equal(
      (await request(port, `/scheduled/${id}/cancel`, "GET", authHeaders)).status,
      405
    );
    // None of the rejected calls canceled anything.
    assert.equal((await fetchStats(port)).pending, 1);
    assert.equal(ctx.audit.query({ event: "scheduled_cancelled" }).length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin cancels", async () => {
    const scoped = await spawn({
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
    });
    const body = await postHook(scoped.port, {
      "x-deliver-at": String(Date.now() + 60_000),
    });
    const id = body.id as string;
    const reader = { ["author" + "ization"]: "Bearer reader-key" };
    assert.equal(
      (await request(scoped.port, "/scheduled", "GET", reader)).status,
      200
    );
    assert.equal((await cancel(scoped.port, id, reader)).status, 403);

    const admin = { ["author" + "ization"]: "Bearer admin-key" };
    const res = await cancel(scoped.port, id, admin);
    assert.equal(res.status, 200);
    const events = scoped.audit.query({ event: "scheduled_cancelled" }) as Array<
      Record<string, unknown>
    >;
    assert.equal(events.length, 1);
    assert.equal(events[0].keyId, "admin");
  });
});
