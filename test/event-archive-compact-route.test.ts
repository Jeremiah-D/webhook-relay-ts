/**
 * WR-702: operator `POST /event-archive/compact` — manually force one
 * delivery-event-archive retention pass, the action counterpart of the
 * read-only GET /event-archive-stats (WR-663) and GET /events/archive
 * surfaces. Retention runs amortized on the append path (a full pass
 * at most every 64 appends) plus once at construction, and the
 * library `compactNow()` had no caller outside the process, so a
 * low-frequency deployment with only `maxAgeMs` configured could
 * leave expired rows in the live archive file indefinitely.
 *
 * Rows are seeded by appending lines to `events.jsonl` after the
 * server (and its archiver) is constructed: that is exactly the
 * aged-in-place state the route exists for — rows whose `at` has
 * fallen past `maxAgeMs` since they were recorded, with too few
 * appends since to trigger an amortized pass.
 *
 * Tests:
 * 1. No `eventArchive` configured: 404 "event archive is not
 *    configured", no trigger audit.
 * 2. Archive configured without retention (and with `sealedDir`
 *    alone): distinct 404 "event archive retention is not
 *    configured", the ancient row stays, no trigger audit.
 * 3. Expired rows evicted exactly (evicted count, before/after byte
 *    sizes matching the file on disk, one sealed segment holding
 *    the evicted lines), readback via GET /events/archive no longer
 *    returns them, unexpired and corrupt lines untouched, one
 *    `event_archive_compact_triggered` audit with the counts and
 *    the operator keyId; a second pass evicts zero and the
 *    sealed-segment total stays cumulative.
 * 4. Zero expired: 200 with `evicted: 0` and equal before/after
 *    sizes, trigger audit still present.
 * 5. Auth/scope/method: bad/missing bearer 403 (the shared operator
 *    auth convention, as WR-701), read key 403, no credential 404,
 *    non-POST 405 — expired rows untouched throughout.
 * 6. Library surface: `retentionConfigured()` predicate and the
 *    `compactNow()` result counts.
 * 7. OpenAPI registration: POST-only, admin scope, no request body.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import {
  appendFileSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { DeliveryEventArchiver } from "../src/event-archive.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "event-archive-compact-route-relay-key";
const operatorToken = "op-event-archive-compact-route-token";
const readerKey = "event-archive-compact-reader-key";
const DAY_MS = 86400_000;
const MAX_AGE_MS = 30 * DAY_MS;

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
  archivePath: string;
  sealedDir: string;
}

async function spawn(opts: {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // undefined: no eventArchive at all; {}: archive without retention.
  archive?: { retention?: boolean; sealed?: boolean };
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "event-archive-compact-route-"));
  const archiveDir = join(dir, "archive");
  const sealedDir = join(dir, "sealed");
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: "http://127.0.0.1:9922/a",
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    ...(opts.archive !== undefined
      ? {
          eventArchive: {
            dir: archiveDir,
            ...(opts.archive.retention === true ? { maxAgeMs: MAX_AGE_MS } : {}),
            ...(opts.archive.sealed === true ? { sealedDir } : {}),
          },
        }
      : {}),
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return {
    server,
    port,
    audit,
    archivePath: join(archiveDir, "events.jsonl"),
    sealedDir,
  };
}

/** Append one archived-event line directly, as an aged-in-place row. */
function seedRow(ctx: Spawned, seq: number, id: string, at: string): void {
  appendFileSync(
    ctx.archivePath,
    JSON.stringify({
      seq,
      type: "delivered",
      id,
      traceId: `trace-${id}`,
      targetUrl: "http://127.0.0.1:9922/a",
      attempts: 1,
      at,
    }) + "\n",
    "utf8"
  );
}

async function archivedIds(port: number, token: string): Promise<string[]> {
  const res = await req(port, "GET", "/events/archive", undefined, token);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as Array<{ id: string }>).map((e) => e.id);
}

function triggerAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "event_archive_compact_triggered"
  );
}

describe("WR-702 POST /event-archive/compact operator route", () => {
  let ctx: Spawned;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = await spawn({
      operatorToken,
      archive: { retention: true, sealed: true },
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

  it("404s when no eventArchive is configured", async () => {
    const made = await spawnTracked({ operatorToken });
    const res = await req(made.port, "POST", "/event-archive/compact", {}, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "event archive is not configured",
    });
    assert.equal(triggerAudits(made.audit).length, 0);
  });

  it("404s distinctly when the archive has no retention configured", async () => {
    for (const archive of [{}, { sealed: true }]) {
      const made = await spawnTracked({ operatorToken, archive });
      seedRow(made, 1, "ancient", daysAgo(400));
      const res = await req(made.port, "POST", "/event-archive/compact", {}, operatorToken);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "event archive retention is not configured",
      });
      assert.deepEqual(
        await archivedIds(made.port, operatorToken),
        ["ancient"],
        "nothing evicted without retention"
      );
      assert.equal(triggerAudits(made.audit).length, 0);
    }
  });

  it("evicts expired rows exactly; unexpired and corrupt lines stay", async () => {
    seedRow(ctx, 1, "expired-1", daysAgo(40));
    seedRow(ctx, 2, "expired-2", daysAgo(31));
    seedRow(ctx, 3, "recent", daysAgo(1));
    appendFileSync(ctx.archivePath, "this is not json\n", "utf8");
    const bytesBefore = statSync(ctx.archivePath).size;

    const res = await req(ctx.port, "POST", "/event-archive/compact", {}, operatorToken);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, number>;
    assert.equal(body.evicted, 2);
    assert.equal(body.bytesBefore, bytesBefore);
    assert.equal(body.bytesAfter, statSync(ctx.archivePath).size);
    assert.ok(body.bytesAfter < body.bytesBefore, "live file shrank");
    assert.equal(body.sealedSegments, 1);

    assert.deepEqual(await archivedIds(ctx.port, operatorToken), ["recent"]);
    assert.ok(
      readFileSync(ctx.archivePath, "utf8").includes("this is not json\n"),
      "corrupt line rides through verbatim"
    );
    const sealed = readdirSync(ctx.sealedDir);
    assert.equal(sealed.length, 1, "one sealed segment written");
    const sealedText = readFileSync(join(ctx.sealedDir, sealed[0]), "utf8");
    assert.ok(sealedText.includes('"expired-1"'));
    assert.ok(sealedText.includes('"expired-2"'));
    assert.ok(!sealedText.includes('"recent"'));

    const triggers = triggerAudits(ctx.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].evicted, 2);
    assert.equal(triggers[0].bytesBefore, body.bytesBefore);
    assert.equal(triggers[0].bytesAfter, body.bytesAfter);
    assert.equal(triggers[0].sealedSegments, 1);

    // Second pass: nothing left to evict; the sealed total is the
    // cumulative counter stats reports, so it stays at 1.
    const again = await req(ctx.port, "POST", "/event-archive/compact", {}, operatorToken);
    assert.equal(again.status, 200);
    const againBody = JSON.parse(again.text) as Record<string, number>;
    assert.equal(againBody.evicted, 0);
    assert.equal(againBody.bytesBefore, againBody.bytesAfter);
    assert.equal(againBody.sealedSegments, 1);
    assert.equal(triggerAudits(ctx.audit).length, 2);
  });

  it("zero expired: 200 evicted 0, trigger audit still present", async () => {
    seedRow(ctx, 1, "recent", daysAgo(1));
    const res = await req(ctx.port, "POST", "/event-archive/compact", {}, operatorToken);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, number>;
    assert.equal(body.evicted, 0);
    assert.equal(body.bytesBefore, body.bytesAfter);
    assert.equal(body.sealedSegments, 0);
    assert.deepEqual(await archivedIds(ctx.port, operatorToken), ["recent"]);
    const triggers = triggerAudits(ctx.audit);
    assert.equal(triggers.length, 1, "zero-eviction trigger still audited");
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].evicted, 0);
  });

  it("auth/scope/method failures evict nothing", async () => {
    seedRow(ctx, 1, "expired", daysAgo(40));
    // Bad bearer and missing bearer: 403 (shared operator auth).
    assert.equal(
      (await req(ctx.port, "POST", "/event-archive/compact", {}, "wrong-token")).status,
      403
    );
    assert.equal((await req(ctx.port, "POST", "/event-archive/compact", {})).status, 403);
    // Non-POST: 405.
    assert.equal(
      (await req(ctx.port, "GET", "/event-archive/compact", undefined, operatorToken)).status,
      405
    );
    assert.deepEqual(await archivedIds(ctx.port, operatorToken), ["expired"]);
    assert.equal(triggerAudits(ctx.audit).length, 0);

    // Read-scope key: POST is admin-only (403), still nothing evicted.
    const reader = await spawnTracked({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
      archive: { retention: true },
    });
    seedRow(reader, 1, "expired", daysAgo(40));
    assert.equal(
      (await req(reader.port, "POST", "/event-archive/compact", {}, readerKey)).status,
      403
    );
    assert.deepEqual(await archivedIds(reader.port, readerKey), ["expired"]);
    assert.equal(triggerAudits(reader.audit).length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawnTracked({ archive: { retention: true } });
    seedRow(plain, 1, "expired", daysAgo(40));
    assert.equal(
      (await req(plain.port, "POST", "/event-archive/compact", {}, operatorToken)).status,
      404
    );
    assert.ok(
      readFileSync(plain.archivePath, "utf8").includes('"expired"'),
      "still nothing evicted"
    );
  });

  it("library predicate and compactNow result counts", () => {
    const dir = mkdtempSync(join(tmpdir(), "event-archive-compact-lib-"));
    const noRetention = new DeliveryEventArchiver({
      dir: join(dir, "plain"),
      sealedDir: join(dir, "sealed"),
    });
    assert.equal(noRetention.retentionConfigured(), false);
    noRetention.close();

    const archiver = new DeliveryEventArchiver({
      dir: join(dir, "archive"),
      maxAgeMs: MAX_AGE_MS,
    });
    assert.equal(archiver.retentionConfigured(), true);
    const path = join(dir, "archive", "events.jsonl");
    appendFileSync(
      path,
      JSON.stringify({
        seq: 1,
        type: "delivered",
        id: "expired",
        traceId: "trace-expired",
        targetUrl: "http://127.0.0.1:9922/a",
        attempts: 1,
        at: daysAgo(40),
      }) + "\n",
      "utf8"
    );
    const result = archiver.compactNow();
    assert.equal(result.evicted, 1);
    assert.ok(result.bytesBefore > 0);
    assert.equal(result.bytesAfter, 0);
    assert.equal(result.sealedSegments, 0);
    assert.equal(archiver.compactNow().evicted, 0);
    archiver.close();
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/event-archive/compact");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.equal(route.requestBody, undefined);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/event-archive/compact"]?.post;
    assert.ok(op, "OpenAPI document carries POST /event-archive/compact");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/event-archive/compact"].get, undefined);
    assert.equal(op.requestBody, undefined);
  });
});
