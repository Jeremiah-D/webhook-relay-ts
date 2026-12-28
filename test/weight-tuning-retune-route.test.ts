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
import type { WeightsRetunedInfo } from "../src/weight-tuner.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "weight-tuning-retune-route-relay-key";
const operatorToken = "op-weight-tuning-retune-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const ENDPOINT = "http://127.0.0.1:9968/hook";
const TARGET_A = "http://127.0.0.1:9969/a";
const TARGET_B = "http://127.0.0.1:9970/b";
// A retune interval far beyond any test's lifetime: every retune round
// observed here comes from the manual trigger, never the schedule.
const NO_SCHEDULED_RETUNE = 3_600_000;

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

const retune = (port: number, headers: Record<string, string> = authHeaders) =>
  request(port, "/weight-tuning/retune", "POST", headers);

interface TargetRow {
  targetUrl: string;
  weight: number;
  dispatched: number;
  consecutiveFailures: number;
}

async function fetchTargets(
  port: number,
  headers: Record<string, string> = authHeaders
): Promise<TargetRow[]> {
  const res = await request(port, "/weighted-stats", "GET", headers);
  assert.equal(res.status, 200);
  const stats = (JSON.parse(res.text) as { stats: Array<{ targets: TargetRow[] }> }).stats;
  assert.equal(stats.length, 1);
  return stats[0].targets;
}

/** Wait until 8 hooks have dispatched and target B has recorded a failure. */
async function waitDrifted(port: number): Promise<TargetRow[]> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const targets = await fetchTargets(port);
    const dispatched = targets.reduce((n, t) => n + t.dispatched, 0);
    const b = targets.find((t) => t.targetUrl === TARGET_B)!;
    if (dispatched >= 8 && b.consecutiveFailures >= 1) {
      await sleep(50); // let the last outcomes land in the health scores
      return fetchTargets(port);
    }
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for drift, saw ${JSON.stringify(targets)}`);
    }
    await sleep(10);
  }
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  tuning?: { hysteresisPoints: number } | false;
  failB?: boolean;
}

/**
 * A relay with weighted 5:3 dispatch and weight tuning armed on a
 * schedule that never fires; target B optionally always fails so its
 * health score (and only its) drifts.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "weight-tuning-retune-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: ENDPOINT,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { targetUrl: string }) => {
      if (opts.failB && item.targetUrl === TARGET_B) throw new Error("target b down");
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 50,
      maxAttempts: 1,
      jitterMs: 0,
      weighted: {
        [ENDPOINT]: {
          targets: [
            { targetUrl: TARGET_A, weight: 5 },
            { targetUrl: TARGET_B, weight: 3 },
          ],
        },
      },
      endpointHealth: {},
      ...(opts.tuning === false
        ? {}
        : {
            weightTuning: {
              ewmaAlpha: 1,
              maxStepRatio: 1,
              hysteresisPoints: opts.tuning?.hysteresisPoints ?? 0,
              retuneEpsilon: 0,
              retuneIntervalMs: NO_SCHEDULED_RETUNE,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

function triggerEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "weight_tuning_retune_triggered" }) as Array<
    Record<string, unknown>
  >;
}

function retunedEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "weight_retuned" }) as Array<Record<string, unknown>>;
}

describe("WR-692 POST /weight-tuning/retune operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken, failB: true });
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

  it("registers the route in the operator registry and the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/weight-tuning/retune");
    assert.ok(entry, "registry holds /weight-tuning/retune");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.pattern.test("/weight-tuning/retune"));
    assert.ok(!entry.pattern.test("/weight-tuning"));
    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/weight-tuning/retune"]?.post;
    assert.ok(op, "OpenAPI document carries POST /weight-tuning/retune");
    assert.equal(op["x-required-scope"], "admin");
  });

  it("answers 404 when weight tuning is not configured and audits nothing", async () => {
    const bare = await spawn({ operatorToken, tuning: false });
    const res = await retune(bare.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "weight tuning is not configured" });
    assert.equal(triggerEvents(bare.audit).length, 0);
    assert.equal(retunedEvents(bare.audit).length, 0);
  });

  it("seed round: 200 empty detail, zero-result trigger audited, weights untouched", async () => {
    const res = await retune(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { retuned: [] });
    assert.deepEqual(
      (await fetchTargets(port)).map((t) => t.weight),
      [5, 3]
    );

    const events = triggerEvents(ctx.audit);
    assert.equal(events.length, 1, "even a zero-result round audits the trigger");
    assert.equal(events[0].retuned, 0);
    assert.equal(events[0].keyId, "legacy");
    assert.equal(retunedEvents(ctx.audit).length, 0);
  });

  it("retunes a drifted target with before/after detail; weighted-stats in sync", async () => {
    // Seed the baseline while both targets are still healthy-scored.
    assert.deepEqual(JSON.parse((await retune(port)).text), { retuned: [] });
    for (let i = 0; i < 8; i++) await postHook(port);
    await waitDrifted(port);

    const res = await retune(port);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { retuned: WeightsRetunedInfo[] };
    assert.deepEqual(Object.keys(body), ["retuned"], "no knobs read back here");
    assert.equal(body.retuned.length, 1);
    const info = body.retuned[0];
    assert.deepEqual(Object.keys(info).sort(), [
      "after",
      "at",
      "before",
      "endpoint",
      "scores",
      "smoothed",
    ]);
    assert.equal(info.endpoint, ENDPOINT);
    assert.deepEqual(info.before, [
      { targetUrl: TARGET_A, weight: 5 },
      { targetUrl: TARGET_B, weight: 3 },
    ]);
    const afterB = info.after.find((t) => t.targetUrl === TARGET_B)!.weight;
    assert.ok(afterB < 3, `sick target loses share, after B weight ${afterB}`);
    assert.equal(info.after.find((t) => t.targetUrl === TARGET_A)!.weight, 5);
    assert.equal(info.scores[TARGET_A], 100);
    assert.ok(info.scores[TARGET_B] < 100, `B score ${info.scores[TARGET_B]}`);
    assert.ok(!res.text.includes("hello"), "response must not carry the payload");

    const targets = await fetchTargets(port);
    assert.equal(targets.find((t) => t.targetUrl === TARGET_B)!.weight, afterB);

    // The retune keeps its existing audit exactly once (no double-logging),
    // stamped with the operator keyId.
    const retunes = retunedEvents(ctx.audit);
    assert.equal(retunes.length, 1);
    assert.equal(retunes[0].endpoint, ENDPOINT);
    assert.equal(retunes[0].keyId, "legacy");

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[0].retuned, 0);
    assert.equal(triggers[1].retuned, 1);
    assert.equal(triggers[1].keyId, "legacy");
  });

  it("a repeat retune with no new drift is empty and audits its own zero count", async () => {
    assert.deepEqual(JSON.parse((await retune(port)).text), { retuned: [] });
    for (let i = 0; i < 8; i++) await postHook(port);
    await waitDrifted(port);
    const first = JSON.parse((await retune(port)).text) as { retuned: unknown[] };
    assert.equal(first.retuned.length, 1);

    const res = await retune(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { retuned: [] });
    assert.equal(retunedEvents(ctx.audit).length, 1, "no second weight_retuned audit");

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 3);
    assert.equal(triggers[2].retuned, 0);
  });

  it("drift inside the hysteresis retunes nothing", async () => {
    const calm = await spawn({
      operatorToken,
      failB: true,
      tuning: { hysteresisPoints: 1000 },
    });
    assert.deepEqual(JSON.parse((await retune(calm.port)).text), { retuned: [] });
    for (let i = 0; i < 8; i++) await postHook(calm.port);
    await waitDrifted(calm.port);

    const res = await retune(calm.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { retuned: [] });
    assert.deepEqual(
      (await fetchTargets(calm.port)).map((t) => t.weight),
      [5, 3]
    );
    assert.equal(retunedEvents(calm.audit).length, 0);
    const triggers = triggerEvents(calm.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[1].retuned, 0);
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer", async () => {
    const noToken = await spawn({ failB: true });
    assert.equal((await retune(noToken.port, {})).status, 404);
    assert.equal(triggerEvents(noToken.audit).length, 0);

    const bad = { ["author" + "ization"]: "Bearer " + "wrong-token" };
    assert.equal((await retune(port, bad)).status, 403);
    assert.equal((await retune(port, {})).status, 403);
    assert.equal(triggerEvents(ctx.audit).length, 0);
    assert.equal(retunedEvents(ctx.audit).length, 0);
  });

  it("non-POST methods are 405 and retune nothing", async () => {
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await request(port, "/weight-tuning/retune", method, authHeaders);
      assert.equal(res.status, 405, `${method} should be 405`);
    }
    assert.equal(triggerEvents(ctx.audit).length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin retunes", async () => {
    const scoped = await spawn({
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
      failB: true,
    });
    const reader = { ["author" + "ization"]: "Bearer " + "reader-key" };
    assert.equal((await retune(scoped.port, reader)).status, 403);
    assert.equal(triggerEvents(scoped.audit).length, 0);

    const admin = { ["author" + "ization"]: "Bearer " + "admin-key" };
    const res = await retune(scoped.port, admin);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { retuned: [] });
    const triggers = triggerEvents(scoped.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].retuned, 0);
    assert.equal(triggers[0].keyId, "admin");
  });
});
