import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES, buildOpenApiDocument } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { Sender } from "../src/retry.ts";
import type { StalePauseSweepResult } from "../src/stale-pause.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "stale-pause-sweep-route-relay-key";
const operatorToken = "op-stale-pause-sweep-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9967/hook";
const DAY_MS = 86_400_000;
// A sweep interval far beyond any test's lifetime: every pause observed
// here comes from the manual trigger, never the schedule.
const NO_SCHEDULED_SWEEP = 3_600_000;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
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

const sweep = (port: number, headers: Record<string, string> = authHeaders) =>
  request(port, "/stale-pause/sweep", "POST", headers);

interface StatsRow {
  endpoint: string;
  idleDays: number;
  pending: number;
  paused: boolean;
  autoPauses: number;
}

async function fetchStats(
  port: number,
  headers: Record<string, string> = authHeaders
): Promise<StatsRow[]> {
  const res = await request(port, "/stale-pause-stats", "GET", headers);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

/** Wait until the activity table shows EP1 delivered and fully settled. */
async function waitSettled(
  port: number,
  headers: Record<string, string> = authHeaders
): Promise<StatsRow> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await fetchStats(port, headers);
    const row = rows.find((r) => r.endpoint === EP1);
    if (row && row.pending === 0) return row;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for settled stats, saw ${JSON.stringify(rows)}`);
    }
    await sleep(10);
  }
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  staleAfterDays?: number;
  sender?: Sender;
}

/**
 * A relay whose downstream succeeds, with stale pause armed on an
 * injectable clock so idle time advances deterministically.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "stale-pause-sweep-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let nowMs = 1_700_000_000_000;
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    stalePause:
      opts.staleAfterDays === undefined
        ? undefined
        : {
            staleAfterDays: opts.staleAfterDays,
            sweepIntervalMs: NO_SCHEDULED_SWEEP,
            now: () => nowMs,
          },
    sender: opts.sender ?? (async () => {}),
    retry: { baseDelayMs: 5, maxDelayMs: 50, maxAttempts: 1, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    advance: (ms: number) => {
      nowMs += ms;
    },
  };
}

function triggerEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "stale_pause_sweep_triggered" }) as Array<
    Record<string, unknown>
  >;
}

function autoPausedEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "endpoint_auto_paused" }) as Array<Record<string, unknown>>;
}

describe("WR-691 POST /stale-pause/sweep operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken, staleAfterDays: 30 });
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

  /** Deliver one webhook to EP1 and wait for it to settle (idle clock stamped). */
  async function seedDelivered(
    p: number = port,
    headers: Record<string, string> = authHeaders
  ): Promise<void> {
    await postHook(p);
    const row = await waitSettled(p, headers);
    assert.equal(row.idleDays, 0);
    assert.equal(row.paused, false);
  }

  it("registers the route in the operator registry and the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/stale-pause/sweep");
    assert.ok(entry, "registry holds /stale-pause/sweep");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.pattern.test("/stale-pause/sweep"));
    assert.ok(!entry.pattern.test("/stale-pause"));
    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/stale-pause/sweep"]?.post;
    assert.ok(op, "OpenAPI document carries POST /stale-pause/sweep");
    assert.equal(op["x-required-scope"], "admin");
  });

  it("answers 404 when stale pause is not configured and audits nothing", async () => {
    const bare = await spawn({ operatorToken });
    const res = await sweep(bare.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "stale pause is not configured" });
    assert.equal(triggerEvents(bare.audit).length, 0);
  });

  it("configured with nothing stale: 200 empty detail, zero-result trigger audited", async () => {
    await seedDelivered();
    ctx.advance(29 * DAY_MS);
    const res = await sweep(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { paused: [] });

    const events = triggerEvents(ctx.audit);
    assert.equal(events.length, 1, "even a zero-result sweep audits the trigger");
    assert.equal(events[0].paused, 0);
    assert.equal(events[0].keyId, "legacy");
    assert.equal(autoPausedEvents(ctx.audit).length, 0);
    assert.equal((await fetchStats(port))[0].paused, false);
  });

  it("pauses a stale endpoint with exact idleMs, one auto-pause audit, stats in sync", async () => {
    await seedDelivered();
    ctx.advance(31 * DAY_MS);

    const res = await sweep(port);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StalePauseSweepResult;
    assert.deepEqual(body, { paused: [{ endpoint: EP1, idleMs: 31 * DAY_MS }] });
    assert.ok(!res.text.includes("hello"), "response must not carry the payload");

    const row = (await fetchStats(port))[0];
    assert.equal(row.paused, true);
    assert.equal(row.autoPauses, 1, "autoPauses count moves with the manual sweep");

    // The pause keeps its existing audit exactly once (no double-logging).
    const pauses = autoPausedEvents(ctx.audit);
    assert.equal(pauses.length, 1);
    assert.equal(pauses[0].endpoint, EP1);
    assert.equal(pauses[0].idleDays, 31);

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].paused, 1);
    assert.equal(triggers[0].keyId, "legacy");
  });

  it("a second sweep is empty and audits its own zero count", async () => {
    await seedDelivered();
    ctx.advance(31 * DAY_MS);
    const first = JSON.parse((await sweep(port)).text) as StalePauseSweepResult;
    assert.equal(first.paused.length, 1);

    const res = await sweep(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { paused: [] });
    assert.equal(autoPausedEvents(ctx.audit).length, 1, "no second auto-pause audit");
    assert.equal((await fetchStats(port))[0].autoPauses, 1);

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[1].paused, 0);
  });

  it("never pauses an endpoint with pending work; pauses once it settles and goes stale", async () => {
    let release!: () => void;
    let invoked!: () => void;
    const invokedP = new Promise<void>((r) => {
      invoked = r;
    });
    const blocked = await spawn({
      operatorToken,
      staleAfterDays: 30,
      sender: (async () => {
        invoked();
        await new Promise<void>((r) => {
          release = r;
        });
      }) as Sender,
    });
    await postHook(blocked.port);
    await invokedP; // delivery in flight: pending, idle clock at first sighting
    blocked.advance(60 * DAY_MS);

    const res = await sweep(blocked.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { paused: [] });
    assert.equal(autoPausedEvents(blocked.audit).length, 0);

    release(); // settles -> delivered, idle clock restarts at the advanced now
    await waitSettled(blocked.port);
    blocked.advance(31 * DAY_MS);
    const body = JSON.parse((await sweep(blocked.port)).text) as StalePauseSweepResult;
    assert.deepEqual(body, { paused: [{ endpoint: EP1, idleMs: 31 * DAY_MS }] });

    const triggers = triggerEvents(blocked.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[0].paused, 0);
    assert.equal(triggers[1].paused, 1);
  });

  it("a manually held endpoint is skipped without a duplicate auto-pause audit", async () => {
    await seedDelivered();
    ctx.advance(31 * DAY_MS);
    const raw = Buffer.from(JSON.stringify({ endpoint: EP1 }));
    const pause = await request(
      port,
      "/endpoints/pause",
      "POST",
      { ...authHeaders, "content-type": "application/json" },
      raw
    );
    assert.equal(pause.status, 200);

    const res = await sweep(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { paused: [] });
    assert.equal(autoPausedEvents(ctx.audit).length, 0, "manual hold wins, no re-processing");
    const row = (await fetchStats(port))[0];
    assert.equal(row.paused, true);
    assert.equal(row.autoPauses, 0);

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].paused, 0);
  });

  it("shortening staleAfterDays then sweeping manually takes effect immediately", async () => {
    await seedDelivered();
    ctx.advance(10 * DAY_MS);
    // Under the live 30-day threshold the manual sweep pauses nothing.
    assert.deepEqual(JSON.parse((await sweep(port)).text), { paused: [] });

    ctx.server.reviseStalePause?.({ staleAfterDays: 7 });
    const body = JSON.parse((await sweep(port)).text) as StalePauseSweepResult;
    assert.deepEqual(body, { paused: [{ endpoint: EP1, idleMs: 10 * DAY_MS }] });
    assert.equal((await fetchStats(port))[0].paused, true);

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[0].paused, 0);
    assert.equal(triggers[1].paused, 1);
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer", async () => {
    const noToken = await spawn({ staleAfterDays: 30 });
    assert.equal((await sweep(noToken.port, {})).status, 404);

    await seedDelivered();
    ctx.advance(31 * DAY_MS);
    assert.equal(
      (await sweep(port, { ["author" + "ization"]: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await sweep(port, {})).status, 403);
    // None of the rejected calls paused or audited anything.
    assert.equal((await fetchStats(port))[0].paused, false);
    assert.equal(triggerEvents(ctx.audit).length, 0);
    assert.equal(autoPausedEvents(ctx.audit).length, 0);
  });

  it("non-POST methods are 405 and pause nothing", async () => {
    await seedDelivered();
    ctx.advance(31 * DAY_MS);
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await request(port, "/stale-pause/sweep", method, authHeaders);
      assert.equal(res.status, 405, `${method} should be 405`);
    }
    assert.equal((await fetchStats(port))[0].paused, false);
    assert.equal(triggerEvents(ctx.audit).length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin sweeps", async () => {
    const scoped = await spawn({
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
      staleAfterDays: 30,
    });
    const reader = { ["author" + "ization"]: "Bearer reader-key" };
    await seedDelivered(scoped.port, reader);
    scoped.advance(31 * DAY_MS);

    assert.equal((await sweep(scoped.port, reader)).status, 403);
    assert.equal(triggerEvents(scoped.audit).length, 0);
    assert.equal((await fetchStats(scoped.port, reader))[0].paused, false);

    const admin = { ["author" + "ization"]: "Bearer admin-key" };
    const res = await sweep(scoped.port, admin);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StalePauseSweepResult;
    assert.deepEqual(body, { paused: [{ endpoint: EP1, idleMs: 31 * DAY_MS }] });
    const triggers = triggerEvents(scoped.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].paused, 1);
    assert.equal(triggers[0].keyId, "admin");
  });
});
