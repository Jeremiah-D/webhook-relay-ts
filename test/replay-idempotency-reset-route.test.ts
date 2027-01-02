/**
 * WR-713: operator `POST /replay-idempotency/reset` — manually
 * drop one (tenant, endpoint)'s delivered-pair index from the
 * dead-letter replay idempotency guard, the action counterpart
 * of the read-only `GET /replay-idempotency-stats` rows
 * (WR-622).
 *
 * 1. Unconfigured: 404 with the WR-533/622 wording, mount
 *    returns undefined, no audit.
 * 2. Indexed endpoint reset: clearedPairs exact, stats row
 *    drops in step, trigger audit with keyId.
 * 3. Tenant isolation: resetting the default tenant leaves the
 *    other tenant's same-endpoint index untouched.
 * 4. Suppression lifted: a dead letter whose replay was
 *    suppressed (replay_skipped_delivered) replays normally
 *    after the reset, with no force and no replay_forced.
 * 5. Unknown endpoint / tenant with no guard: 200 no-op,
 *    clearedPairs 0, no stats row created, still audited.
 * 6. Repeat reset: second call clears 0.
 * 7. Re-indexing: a new successful delivery after the reset is
 *    indexed again (the guard is never disabled).
 * 8. Operator guard: no credential 404 (fail closed), bad /
 *    missing bearer 403, read-scope key 403, non-POST 405,
 *    missing/empty/non-string endpoint and bad JSON 400 —
 *    index untouched, no audit.
 * 9. OpenAPI registration: POST-only, admin scope, endpoint
 *    required, tenant optional, 250 paths.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { ReplayIdempotencyStats, Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "replay-idempotency-reset-route-relay-key";
const operatorToken = "op-replay-idempotency-reset-route-token";
const readerKey = "replay-idempotency-reset-reader-key";
const EP = "http://127.0.0.1:9977/hook";
const UNKNOWN = "http://127.0.0.1:9978/unknown";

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

function req(
  port: number,
  method: string,
  path: string,
  body?: unknown,
  token?: string
) {
  const raw =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (raw !== undefined) headers["content-length"] = String(Buffer.byteLength(raw));
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

async function postHook(
  port: number,
  payload: Record<string, unknown>,
  opts: { tenant?: string } = {}
): Promise<void> {
  const raw = Buffer.from(JSON.stringify(payload));
  const res = await new Promise<{ status: number }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/",
        method: "POST",
        headers: {
          "x-signature": signSha256(raw, relayKey),
          "content-type": "application/json",
          "content-length": String(raw.length),
          ...(opts.tenant ? { "x-tenant-id": opts.tenant } : {}),
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(raw);
  });
  assert.equal(res.status, 202);
}

async function fetchStats(
  port: number,
  token: string = operatorToken
): Promise<ReplayIdempotencyStats[]> {
  const res = await req(port, "GET", "/replay-idempotency-stats", undefined, token);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: ReplayIdempotencyStats[] }).stats;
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
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // false leaves the guard unconfigured.
  guard?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "replay-idempotency-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const flags = { down: false };
  let attempts = 0;
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async () => {
      attempts += 1;
      if (flags.down) throw new Error("downstream down");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      // One attempt per delivery, so one post while down
      // dead-letters immediately.
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.guard === false
        ? {}
        : { replayIdempotency: { windowMs: 3_600_000, maxEntries: 500 } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, flags, attempts: () => attempts };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-713 POST /replay-idempotency/reset operator route", () => {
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

  it("404s when the guard was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, guard: false });
    assert.equal(made.server.resetReplayIdempotency!(EP), undefined);
    const res = await req(
      made.port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "replay idempotency is not configured",
    });
    assert.equal(auditEvents(made.audit, "replay_idempotency_reset").length, 0);
  });

  it("clears the indexed endpoint exactly and stats drop in step", async () => {
    await postHook(port, { hello: "one" });
    await postHook(port, { hello: "two" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 2);
    const res = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP,
      clearedPairs: 2,
      trackedPairs: 0,
    });
    assert.deepEqual(await fetchStats(port), [], "index empty after reset");
    const trigger = auditEvents(ctx.audit, "replay_idempotency_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].endpoint, EP);
    assert.ok(!("tenant" in trigger[0]));
    assert.equal(trigger[0].clearedPairs, 2);
    assert.equal(trigger[0].trackedPairs, 0);
    assert.equal(trigger[0].keyId, "legacy");
  });

  it("tenant isolation: resetting the default tenant leaves the other tenant indexed", async () => {
    await postHook(port, { hello: "shared" });
    await postHook(port, { hello: "shared" }, { tenant: "acme" });
    await waitFor(() => fetchStats(port), (r) => r.length === 2);
    const res = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: EP,
      clearedPairs: 1,
      trackedPairs: 0,
    });
    const rows = await fetchStats(port);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].tenant, "acme");
    assert.equal(rows[0].trackedPairs, 1, "acme index untouched");

    const tenantRes = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP, tenant: "acme" },
      operatorToken
    );
    assert.equal(tenantRes.status, 200);
    assert.deepEqual(JSON.parse(tenantRes.text), {
      endpoint: EP,
      tenant: "acme",
      clearedPairs: 1,
      trackedPairs: 0,
    });
    assert.deepEqual(await fetchStats(port), []);
    const trigger = auditEvents(ctx.audit, "replay_idempotency_reset");
    assert.equal(trigger.length, 2);
    assert.equal(trigger[1].tenant, "acme");
  });

  it("lifts suppression: a skipped dead letter replays after reset, no force", async () => {
    ctx.flags.down = true;
    await postHook(port, { payment: "pi_713" });
    const dead = await waitFor(
      async () => {
        const res = await req(port, "GET", "/dead-letter", undefined, operatorToken);
        assert.equal(res.status, 200);
        return JSON.parse(res.text) as Array<{ id: string }>;
      },
      (entries) => entries.length === 1
    );
    const id = dead[0].id;
    // Deliver the same pair after dead-lettering (strictly newer
    // record), so the replay is suppressed.
    await new Promise((r) => setTimeout(r, 10));
    ctx.flags.down = false;
    await postHook(port, { payment: "pi_713" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);

    const suppressed = await req(
      port,
      "POST",
      `/dead-letter/${id}/replay`,
      {},
      operatorToken
    );
    assert.equal(suppressed.status, 200);
    assert.deepEqual(JSON.parse(suppressed.text), {
      id,
      replayed: false,
      skipped: true,
      reason: "replay_suppressed_delivered",
    });
    assert.equal(auditEvents(ctx.audit, "replay_skipped_delivered").length, 1);

    const reset = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(reset.status, 200);
    assert.equal(JSON.parse(reset.text).clearedPairs, 1);

    const replayed = await req(
      port,
      "POST",
      `/dead-letter/${id}/replay`,
      {},
      operatorToken
    );
    assert.equal(replayed.status, 200);
    assert.deepEqual(JSON.parse(replayed.text), { id, replayed: true });
    assert.equal(
      auditEvents(ctx.audit, "replay_forced").length,
      0,
      "no force needed after the reset"
    );
  });

  it("unknown endpoint and tenant with no guard are audited 200 no-ops, no row created", async () => {
    await postHook(port, { hello: "kept" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);

    const unknown = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(unknown.status, 200);
    assert.deepEqual(JSON.parse(unknown.text), {
      endpoint: UNKNOWN,
      clearedPairs: 0,
      trackedPairs: 1,
    });

    const noGuard = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP, tenant: "ghost" },
      operatorToken
    );
    assert.equal(noGuard.status, 200);
    assert.deepEqual(JSON.parse(noGuard.text), {
      endpoint: EP,
      tenant: "ghost",
      clearedPairs: 0,
      trackedPairs: 0,
    });

    const rows = await fetchStats(port);
    assert.equal(rows.length, 1, "no stats row conjured for the ghost tenant");
    assert.equal(rows[0].trackedPairs, 1, "real index untouched by no-ops");
    const trigger = auditEvents(ctx.audit, "replay_idempotency_reset");
    assert.equal(trigger.length, 2, "no-ops audited as triggers");
    assert.equal(trigger[0].clearedPairs, 0);
    assert.equal(trigger[1].tenant, "ghost");
    assert.equal(trigger[1].clearedPairs, 0);
  });

  it("repeat reset clears 0 the second time", async () => {
    await postHook(port, { hello: "once" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);
    const first = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(JSON.parse(first.text).clearedPairs, 1);
    const second = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      endpoint: EP,
      clearedPairs: 0,
      trackedPairs: 0,
    });
  });

  it("new deliveries re-index after a reset (guard not disabled)", async () => {
    await postHook(port, { hello: "before" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);
    await req(port, "POST", "/replay-idempotency/reset", { endpoint: EP }, operatorToken);
    assert.deepEqual(await fetchStats(port), []);
    await postHook(port, { hello: "after" });
    const rows = await waitFor(
      () => fetchStats(port),
      (r) => r[0]?.trackedPairs === 1
    );
    assert.equal(rows.length, 1);
    const again = await req(
      port,
      "POST",
      "/replay-idempotency/reset",
      { endpoint: EP },
      operatorToken
    );
    assert.equal(JSON.parse(again.text).clearedPairs, 1);
  });

  it("operator guard: 404/403/405/400 leave the index untouched", async () => {
    await postHook(port, { hello: "guarded" });
    await waitFor(() => fetchStats(port), (r) => r[0]?.trackedPairs === 1);

    assert.equal(
      (
        await req(port, "POST", "/replay-idempotency/reset", { endpoint: EP }, "wrong" + "-token")
      ).status,
      403
    );
    assert.equal(
      (await req(port, "POST", "/replay-idempotency/reset", { endpoint: EP })).status,
      403
    );
    assert.equal(
      (await req(port, "GET", "/replay-idempotency/reset", undefined, operatorToken)).status,
      405
    );
    assert.equal(
      (await req(port, "POST", "/replay-idempotency/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(port, "POST", "/replay-idempotency/reset", { endpoint: "" }, operatorToken)
      ).status,
      400
    );
    assert.equal(
      (
        await req(port, "POST", "/replay-idempotency/reset", { endpoint: 42 }, operatorToken)
      ).status,
      400
    );
    assert.equal(
      (
        await req(
          port,
          "POST",
          "/replay-idempotency/reset",
          { endpoint: EP, tenant: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/replay-idempotency/reset", "not json", operatorToken)).status,
      400
    );
    assert.equal((await fetchStats(port))[0].trackedPairs, 1, "nothing reset");
    assert.equal(auditEvents(ctx.audit, "replay_idempotency_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await postHook(reader.port, { hello: "reader" });
    await waitFor(
      () => fetchStats(reader.port, readerKey),
      (r) => r[0]?.trackedPairs === 1
    );
    assert.equal(
      (
        await req(reader.port, "POST", "/replay-idempotency/reset", { endpoint: EP }, readerKey)
      ).status,
      403
    );
    assert.equal((await fetchStats(reader.port, readerKey))[0].trackedPairs, 1);
    assert.equal(auditEvents(reader.audit, "replay_idempotency_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (
        await req(plain.port, "POST", "/replay-idempotency/reset", { endpoint: EP }, operatorToken)
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/replay-idempotency/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    assert.equal(Object.keys(doc.paths).length, 250);
    const op = doc.paths["/replay-idempotency/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /replay-idempotency/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/replay-idempotency/reset"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["endpoint"]);
    assert.ok("endpoint" in body.properties);
    assert.ok("tenant" in body.properties);
  });
});
