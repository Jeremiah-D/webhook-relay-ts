/**
 * WR-701: operator `POST /audit/prune` — manually run one
 * audit-retention prune, the action counterpart of the read-only
 * GET /audit and GET /audit/verify surfaces. Retention (WR-209) is
 * operator-driven with no background sweep timer; before this route
 * the library prune had no caller outside the process, so a
 * configured retention never actually executed.
 *
 * Tests:
 * 1. Retention never configured: 404 "audit retention is not
 *    configured", server mount returns null, predicate false, the
 *    ancient entry stays, no trigger/pruned audit.
 * 2. Expired rows pruned with exact per-tenant counts (tenant
 *    override beats the global default in both directions), one
 *    audit_pruned plus one audit_prune_triggered with the total
 *    and the operator keyId.
 * 3. GET /audit/verify chain (and HMAC chain) still clean after.
 * 4. Unexpired, unparseable-ts, and malformed lines untouched;
 *    sealed segment byte-identical.
 * 5. Zero expired: 200 all-zero, no audit_pruned, trigger audit
 *    still present with pruned 0.
 * 6. Second prune after a real one: all-zero again.
 * 7. Auth/scope/method: bad/missing bearer 403, read key 403, no
 *    credential 404, non-POST 405 — expired rows untouched.
 * 8. Programmatic mount: predicate true, pruneAuditLog() returns
 *    the counts and appends no trigger audit (library audit only).
 * 9. OpenAPI registration: POST-only, admin scope, no request body.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog, type AuditRetentionOptions } from "../src/audit.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "audit-prune-route-relay-key";
const operatorToken = "op-audit-prune-route-token";
const readerKey = "audit-prune-reader-key";
const DAY_MS = 86400_000;

function daysAgo(days: number): string {
  return new Date(Date.now() - days * DAY_MS).toISOString();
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
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
  auditPath: string;
  sealedDir: string;
}

async function spawn(opts: {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  auditRetention?: AuditRetentionOptions;
  sealed?: boolean;
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "audit-prune-route-"));
  const auditPath = join(dir, "audit.jsonl");
  const sealedDir = join(dir, "sealed");
  const audit = new AuditLog(auditPath, {
    ...(opts.auditRetention !== undefined
      ? { auditRetention: opts.auditRetention }
      : {}),
    ...(opts.sealed === true ? { sealedDir } : {}),
  });
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: "http://127.0.0.1:9921/a",
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, port, audit, auditPath, sealedDir };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

function acceptedIds(audit: AuditLog): string[] {
  return audit
    .query({ event: "accepted" })
    .map((e) => (e as { id: string }).id);
}

describe("WR-701 POST /audit/prune operator route", () => {
  let ctx: Spawned;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = await spawn({
      operatorToken,
      auditRetention: { defaultDays: 30, tenants: { short: 7, long: 90 } },
    });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    for (const s of extra.splice(0)) await stop(s);
  });

  async function spawnTracked(
    opts: Parameters<typeof spawn>[0]
  ): Promise<Spawned> {
    const made = await spawn(opts);
    extra.push(made.server as unknown as Server);
    return made;
  }

  it("404s when audit retention is not configured; mount returns null", async () => {
    const made = await spawnTracked({ operatorToken });
    made.audit.append({ ts: daysAgo(400), event: "accepted", id: "ancient" });
    assert.equal(made.audit.auditRetentionConfigured(), false);
    assert.equal(made.server.pruneAuditLog!(), null);
    const res = await req(made.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "audit retention is not configured",
    });
    assert.deepEqual(acceptedIds(made.audit), ["ancient"], "nothing pruned");
    assert.equal(auditEvents(made.audit, "audit_prune_triggered").length, 0);
    assert.equal(auditEvents(made.audit, "audit_pruned").length, 0);
  });

  it("prunes expired rows with exact per-tenant counts and both audits", async () => {
    // defaultDays 30, short override 7, long override 90.
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "acme-old-1", tenant: "acme" });
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "acme-old-2", tenant: "acme" });
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "plain-old" });
    ctx.audit.append({ ts: daysAgo(10), event: "accepted", id: "short-old", tenant: "short" });
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "long-young", tenant: "long" });
    ctx.audit.append({ ts: daysAgo(1), event: "accepted", id: "acme-recent", tenant: "acme" });

    const res = await req(ctx.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      pruned: 4,
      prunedByTenant: { acme: 2, short: 1 },
      prunedWithoutTenant: 1,
    });
    assert.deepEqual(acceptedIds(ctx.audit), ["long-young", "acme-recent"]);

    const prunedEvents = auditEvents(ctx.audit, "audit_pruned");
    assert.equal(prunedEvents.length, 1, "library audit_pruned fires once");
    assert.equal(prunedEvents[0].pruned, 4);
    assert.deepEqual(prunedEvents[0].prunedByTenant, { acme: 2, short: 1 });
    assert.equal(prunedEvents[0].prunedWithoutTenant, 1);

    const triggers = auditEvents(ctx.audit, "audit_prune_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].pruned, 4);
  });

  it("GET /audit/verify chain is still clean after a prune", async () => {
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "gone", tenant: "acme" });
    ctx.audit.append({ ts: daysAgo(1), event: "accepted", id: "survivor", tenant: "acme" });
    const res = await req(ctx.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).pruned, 1);

    const verify = await req(ctx.port, "GET", "/audit/verify", undefined, operatorToken);
    assert.equal(verify.status, 200);
    const report = JSON.parse(verify.text) as {
      ok: boolean;
      hmacChain: { ok: boolean };
    };
    assert.equal(report.ok, true, "hash chain clean across the cut");
    assert.equal(report.hmacChain.ok, true, "HMAC chain clean across the cut");
  });

  it("unexpired, unparseable-ts, and malformed lines stay; sealed segment untouched", async () => {
    const made = await spawnTracked({
      operatorToken,
      auditRetention: { defaultDays: 30 },
      sealed: true,
    });
    const sealedPath = join(made.sealedDir, "20260101-seq-1-1.jsonl");
    const sealedBefore =
      JSON.stringify({ ts: daysAgo(400), event: "accepted", id: "sealed-ancient" }) + "\n";
    writeFileSync(sealedPath, sealedBefore);

    made.audit.append({ ts: daysAgo(1), event: "accepted", id: "recent" });
    made.audit.append({ ts: "not-a-date", event: "accepted", id: "bad-ts" });
    made.audit.append({ ts: daysAgo(40), event: "accepted", id: "expired" });
    appendFileSync(made.auditPath, "this is not json\n", "utf8");

    const res = await req(made.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      pruned: 1,
      prunedByTenant: {},
      prunedWithoutTenant: 1,
    });
    assert.deepEqual(acceptedIds(made.audit), ["recent", "bad-ts"]);
    assert.ok(
      readFileSync(made.auditPath, "utf8").includes("this is not json\n"),
      "malformed line rides through verbatim"
    );
    assert.equal(
      readFileSync(sealedPath, "utf8"),
      sealedBefore,
      "sealed segment byte-identical"
    );
  });

  it("zero expired: 200 all-zero, no audit_pruned, trigger audit present", async () => {
    ctx.audit.append({ ts: daysAgo(1), event: "accepted", id: "recent", tenant: "acme" });
    const res = await req(ctx.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      pruned: 0,
      prunedByTenant: {},
      prunedWithoutTenant: 0,
    });
    assert.deepEqual(acceptedIds(ctx.audit), ["recent"]);
    assert.equal(
      auditEvents(ctx.audit, "audit_pruned").length,
      0,
      "library appends nothing on a zero prune"
    );
    const triggers = auditEvents(ctx.audit, "audit_prune_triggered");
    assert.equal(triggers.length, 1, "zero-prune trigger still audited");
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].pruned, 0);
  });

  it("second prune after a real one is all-zero", async () => {
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "gone", tenant: "acme" });
    ctx.audit.append({ ts: daysAgo(1), event: "accepted", id: "survivor", tenant: "acme" });
    const first = await req(ctx.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(first.status, 200);
    assert.equal(JSON.parse(first.text).pruned, 1);

    const second = await req(ctx.port, "POST", "/audit/prune", {}, operatorToken);
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), {
      pruned: 0,
      prunedByTenant: {},
      prunedWithoutTenant: 0,
    });
    assert.equal(auditEvents(ctx.audit, "audit_pruned").length, 1);
    const triggers = auditEvents(ctx.audit, "audit_prune_triggered");
    assert.equal(triggers.length, 2);
    assert.deepEqual(
      triggers.map((t) => t.pruned),
      [1, 0]
    );
  });

  it("auth/scope/method failures prune nothing", async () => {
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "expired", tenant: "acme" });
    // Bad bearer and missing bearer: 403.
    assert.equal(
      (await req(ctx.port, "POST", "/audit/prune", {}, "wrong-token")).status,
      403
    );
    assert.equal((await req(ctx.port, "POST", "/audit/prune", {})).status, 403);
    // Non-POST: 405.
    assert.equal(
      (await req(ctx.port, "GET", "/audit/prune", undefined, operatorToken)).status,
      405
    );
    assert.deepEqual(acceptedIds(ctx.audit), ["expired"], "nothing pruned");
    assert.equal(auditEvents(ctx.audit, "audit_prune_triggered").length, 0);

    // Read-scope key: POST is admin-only (403), still nothing pruned.
    const reader = await spawnTracked({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
      auditRetention: { defaultDays: 30 },
    });
    reader.audit.append({ ts: daysAgo(40), event: "accepted", id: "expired" });
    assert.equal(
      (await req(reader.port, "POST", "/audit/prune", {}, readerKey)).status,
      403
    );
    assert.deepEqual(acceptedIds(reader.audit), ["expired"]);
    assert.equal(auditEvents(reader.audit, "audit_prune_triggered").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawnTracked({ auditRetention: { defaultDays: 30 } });
    plain.audit.append({ ts: daysAgo(40), event: "accepted", id: "expired" });
    assert.equal(
      (await req(plain.port, "POST", "/audit/prune", {}, operatorToken)).status,
      404
    );
    assert.deepEqual(acceptedIds(plain.audit), ["expired"], "still nothing pruned");
  });

  it("programmatic mount prunes without a trigger audit", async () => {
    assert.equal(ctx.audit.auditRetentionConfigured(), true);
    ctx.audit.append({ ts: daysAgo(40), event: "accepted", id: "gone", tenant: "acme" });
    assert.deepEqual(ctx.server.pruneAuditLog!(), {
      pruned: 1,
      prunedByTenant: { acme: 1 },
      prunedWithoutTenant: 0,
    });
    assert.equal(auditEvents(ctx.audit, "audit_pruned").length, 1);
    assert.equal(
      auditEvents(ctx.audit, "audit_prune_triggered").length,
      0,
      "trigger audit is the HTTP route's, not the mount's"
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/audit/prune");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.equal(route.requestBody, undefined);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/audit/prune"]?.post;
    assert.ok(op, "OpenAPI document carries POST /audit/prune");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/audit/prune"].get, undefined);
    assert.equal(op.requestBody, undefined);
  });
});
