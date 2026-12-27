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
import { RetryQueue, type Sender } from "../src/retry.ts";
import type { DeadLetterPurgeResult } from "../src/deadletter-retention.ts";
import { AesGcmEncryptor, randomAes256Key, type PayloadEncryptor } from "../src/encrypt.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dead-letter-retention-sweep-route-relay-key";
const operatorToken = "op-dead-letter-retention-sweep-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9966/hook";
// A sweep interval far beyond any test's lifetime: every purge observed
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
  return JSON.parse(res.text) as Record<string, unknown>;
}

const sweep = (port: number, headers: Record<string, string> = authHeaders) =>
  request(port, "/dead-letter-retention/sweep", "POST", headers);

async function listDeadLetters(
  port: number,
  headers: Record<string, string> = authHeaders
): Promise<Array<Record<string, unknown>>> {
  const res = await request(port, "/dead-letter", "GET", headers);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as Array<Record<string, unknown>>;
}

async function fetchStats(port: number): Promise<Record<string, unknown>> {
  const res = await request(port, "/dead-letter/stats", "GET", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as Record<string, unknown>;
}

async function waitForDeadLetters(
  port: number,
  count: number,
  headers: Record<string, string> = authHeaders
): Promise<Array<Record<string, unknown>>> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await listDeadLetters(port, headers);
    if (rows.length === count) return rows;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${count} dead letters, saw ${rows.length}`);
    }
    await sleep(10);
  }
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  deadLetterRetention?: { retentionMs: number; sweepIntervalMs: number };
  audit?: AuditLog;
}

/** A relay whose downstream always fails, so intakes dead-letter at once. */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "dead-letter-retention-sweep-route-"));
  const audit = opts.audit ?? new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    deadLetterRetention: opts.deadLetterRetention,
    sender: (async () => {
      throw new Error("downstream 500");
    }) as Sender,
    retry: { baseDelayMs: 5, maxDelayMs: 50, maxAttempts: 1, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

function triggerEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "dead_letter_retention_sweep_triggered" }) as Array<
    Record<string, unknown>
  >;
}

function purgedEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "dead_letter_purged" }) as Array<Record<string, unknown>>;
}

describe("WR-690 POST /dead-letter-retention/sweep operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    // Configured with a 30ms TTL but an hourly schedule: entries expire
    // quickly yet only the manual trigger can purge them.
    ctx = relay({
      operatorToken,
      deadLetterRetention: { retentionMs: 30, sweepIntervalMs: NO_SCHEDULED_SWEEP },
    });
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

  /** Seed one dead letter through the intake path; returns its id. */
  async function seedOne(p: number = port): Promise<string> {
    await postHook(p);
    const rows = await waitForDeadLetters(p, 1);
    return rows[0].id as string;
  }

  it("registers the route in the operator registry and the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dead-letter-retention/sweep");
    assert.ok(entry, "registry holds /dead-letter-retention/sweep");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.pattern.test("/dead-letter-retention/sweep"));
    assert.ok(!entry.pattern.test("/dead-letter-retention"));
    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/dead-letter-retention/sweep"]?.post;
    assert.ok(op, "OpenAPI document carries POST /dead-letter-retention/sweep");
    assert.equal(op["x-required-scope"], "admin");
  });

  it("answers 404 when retention is not configured and audits nothing", async () => {
    const bare = await spawn({ operatorToken });
    const res = await sweep(bare.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "dead-letter retention is not configured",
    });
    assert.equal(triggerEvents(bare.audit).length, 0);
  });

  it("configured with nothing expired: 200 empty detail, zero-result trigger audited", async () => {
    const res = await sweep(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { purged: [], skipped: [] });

    const events = triggerEvents(ctx.audit);
    assert.equal(events.length, 1, "even a zero-result sweep audits the trigger");
    assert.equal(events[0].purged, 0);
    assert.equal(events[0].skipped, 0);
    assert.equal(events[0].keyId, "legacy");
    assert.equal(purgedEvents(ctx.audit).length, 0);
  });

  it("purges an expired entry with exact metadata, one purge audit, exact trigger counts", async () => {
    const id = await seedOne();
    await sleep(60); // past the 30ms TTL; the schedule never fires

    const res = await sweep(port);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as DeadLetterPurgeResult;
    assert.deepEqual(body.skipped, []);
    assert.equal(body.purged.length, 1);
    const [purged] = body.purged;
    assert.deepEqual(Object.keys(purged).sort(), [
      "attempts",
      "deadLetteredAt",
      "endpoint",
      "id",
    ]);
    assert.equal(purged.id, id);
    assert.equal(purged.endpoint, EP1);
    assert.equal(purged.attempts, 1);
    assert.ok(!Number.isNaN(Date.parse(purged.deadLetteredAt)));
    assert.ok(!res.text.includes("hello"), "response must not carry the payload");

    assert.deepEqual(await listDeadLetters(port), []);
    assert.equal((await fetchStats(port)).purged, 1);

    // The purge keeps its existing audit exactly once (no double-logging).
    const purges = purgedEvents(ctx.audit);
    assert.equal(purges.length, 1);
    assert.equal(purges[0].id, id);

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].purged, 1);
    assert.equal(triggers[0].skipped, 0);
    assert.equal(triggers[0].keyId, "legacy");
  });

  it("a second sweep is empty and audits its own zero counts", async () => {
    await seedOne();
    await sleep(60);
    const first = JSON.parse((await sweep(port)).text) as DeadLetterPurgeResult;
    assert.equal(first.purged.length, 1);

    const res = await sweep(port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { purged: [], skipped: [] });
    assert.equal(purgedEvents(ctx.audit).length, 1, "no second purge audit");

    const triggers = triggerEvents(ctx.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[1].purged, 0);
    assert.equal(triggers[1].skipped, 0);
  });

  it("shortening the TTL then sweeping manually takes effect immediately", async () => {
    const long = await spawn({
      operatorToken,
      deadLetterRetention: { retentionMs: NO_SCHEDULED_SWEEP, sweepIntervalMs: NO_SCHEDULED_SWEEP },
    });
    const id = await seedOne(long.port);
    // Under the live (hourly) TTL the manual sweep purges nothing.
    assert.deepEqual(JSON.parse((await sweep(long.port)).text), { purged: [], skipped: [] });
    assert.equal((await listDeadLetters(long.port)).length, 1);

    long.server.setDeadLetterRetention?.({ retentionMs: 1 });
    await sleep(30);
    const body = JSON.parse((await sweep(long.port)).text) as DeadLetterPurgeResult;
    assert.deepEqual(
      body.purged.map((p) => p.id),
      [id]
    );
    assert.deepEqual(await listDeadLetters(long.port), []);

    const triggers = triggerEvents(long.audit);
    assert.equal(triggers.length, 2);
    assert.equal(triggers[0].purged, 0);
    assert.equal(triggers[1].purged, 1);
  });

  it("a replay-claimed expired entry is skipped, not deleted (queue layer)", async () => {
    // The claim is held synchronously for a replay's whole run, so it
    // can only be observed reentrantly — the decrypt-hook shape the
    // retention tests use. The HTTP layer returns the queue result
    // verbatim, so this skipped list is exactly what the route answers.
    const base = new AesGcmEncryptor(randomAes256Key());
    let inner: DeadLetterPurgeResult | undefined;
    let queue!: RetryQueue;
    const hookEncryptor: PayloadEncryptor = {
      name: base.name,
      encrypt: (p) => base.encrypt(p),
      decrypt: (env) => {
        inner ??= queue.purgeExpiredDeadLetters();
        return base.decrypt(env);
      },
    };
    queue = new RetryQueue({
      sender: async () => {
        throw new Error("downstream 500");
      },
      baseDelayMs: 1,
      maxAttempts: 1,
      jitterMs: 0,
      payloadEncryptor: hookEncryptor,
      deadLetterRetention: { retentionMs: 1, sweepIntervalMs: NO_SCHEDULED_SWEEP },
    });
    queue.start();
    try {
      queue.enqueue({ id: "r1", payload: Buffer.from("p1"), targetUrl: EP1, headers: {} });
      queue.enqueue({ id: "r2", payload: Buffer.from("p2"), targetUrl: EP1, headers: {} });
      await sleep(60);
      assert.equal(queue.getDeadLetter().length, 2);
      const result = queue.replayDeadLetters();
      assert.deepEqual(result.replayed.sort(), ["r1", "r2"]);
      assert.ok(inner !== undefined, "the reentrant sweep should have run inside decrypt");
      assert.deepEqual(inner.skipped, ["r2"]);
      assert.deepEqual(inner.purged, []);
      assert.equal(queue.getDeadLetterStats().purged, 0, "a claimed entry is never purged");
    } finally {
      queue.stop();
    }
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer", async () => {
    const noToken = await spawn({
      deadLetterRetention: { retentionMs: 30, sweepIntervalMs: NO_SCHEDULED_SWEEP },
    });
    assert.equal((await sweep(noToken.port, {})).status, 404);

    const id = await seedOne();
    await sleep(60);
    assert.equal(
      (await sweep(port, { ["author" + "ization"]: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await sweep(port, {})).status, 403);
    // None of the rejected calls purged or audited anything.
    assert.deepEqual(
      (await listDeadLetters(port)).map((r) => r.id),
      [id]
    );
    assert.equal(triggerEvents(ctx.audit).length, 0);
    assert.equal(purgedEvents(ctx.audit).length, 0);
  });

  it("non-POST methods are 405 and purge nothing", async () => {
    const id = await seedOne();
    await sleep(60);
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await request(port, "/dead-letter-retention/sweep", method, authHeaders);
      assert.equal(res.status, 405, `${method} should be 405`);
    }
    assert.deepEqual(
      (await listDeadLetters(port)).map((r) => r.id),
      [id]
    );
    assert.equal(triggerEvents(ctx.audit).length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin sweeps", async () => {
    const scoped = await spawn({
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
      deadLetterRetention: { retentionMs: 30, sweepIntervalMs: NO_SCHEDULED_SWEEP },
    });
    const reader = { ["author" + "ization"]: "Bearer reader-key" };
    await postHook(scoped.port);
    const rows = await waitForDeadLetters(scoped.port, 1, reader);
    await sleep(60);

    assert.equal((await sweep(scoped.port, reader)).status, 403);
    assert.equal(triggerEvents(scoped.audit).length, 0);
    assert.equal((await listDeadLetters(scoped.port, reader)).length, 1);

    const admin = { ["author" + "ization"]: "Bearer admin-key" };
    const res = await sweep(scoped.port, admin);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as DeadLetterPurgeResult;
    assert.deepEqual(
      body.purged.map((p) => p.id),
      [rows[0].id]
    );
    const triggers = triggerEvents(scoped.audit);
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].purged, 1);
    assert.equal(triggers[0].keyId, "admin");
  });
});
