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
import { AesGcmEncryptor, randomAes256Key, type PayloadEncryptor } from "../src/encrypt.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "dead-letter-purge-route-relay-key";
const operatorToken = "op-dead-letter-purge-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9965/hook";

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

const purge = (
  port: number,
  id: string,
  headers: Record<string, string> = authHeaders
) => request(port, `/dead-letter/${encodeURIComponent(id)}/purge`, "POST", headers);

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
  count: number
): Promise<Array<Record<string, unknown>>> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await listDeadLetters(port);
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
  durableQueueDir?: string;
  audit?: AuditLog;
}

/** A relay whose downstream always fails, so intakes dead-letter at once. */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "dead-letter-purge-route-"));
  const audit = opts.audit ?? new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    durableQueueDir: opts.durableQueueDir,
    sender: (async () => {
      throw new Error("downstream 500");
    }) as Sender,
    retry: { baseDelayMs: 5, maxDelayMs: 50, maxAttempts: 1, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

function purgeEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.query({ event: "dead_letter_manually_purged" }) as Array<
    Record<string, unknown>
  >;
}

describe("WR-689 POST /dead-letter/{id}/purge operator route", () => {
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

  /** Seed one dead letter through the intake path; returns its id. */
  async function seedOne(p: number = port): Promise<string> {
    await postHook(p);
    const rows = await waitForDeadLetters(p, 1);
    return rows[0].id as string;
  }

  it("registers the route in the operator registry and the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dead-letter/{id}/purge");
    assert.ok(entry, "registry holds /dead-letter/{id}/purge");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.pattern.test("/dead-letter/abc/purge"));
    assert.ok(!entry.pattern.test("/dead-letter/abc/replay"));
    assert.ok(!entry.pattern.test("/dead-letter/purge"));
    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/dead-letter/{id}/purge"]?.post;
    assert.ok(op, "OpenAPI document carries POST /dead-letter/{id}/purge");
    assert.equal(op["x-required-scope"], "admin");
  });

  it("purges one entry: 200, list drains, stats.purged +1, one audit event", async () => {
    const id = await seedOne();
    assert.equal((await fetchStats(port)).purged, 0);

    const res = await purge(port, id);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { id, purged: true });

    assert.deepEqual(await listDeadLetters(port), []);
    const stats = await fetchStats(port);
    assert.equal(stats.total, 0);
    assert.equal(stats.purged, 1);

    const events = purgeEvents(ctx.audit);
    assert.equal(events.length, 1);
    assert.equal(events[0].id, id);
    assert.equal(events[0].keyId, "legacy");
    assert.ok(!("payload" in events[0]), "audit must not carry the payload");
    assert.ok(!("endpoint" in events[0]), "audit must not carry endpoint material");
    assert.ok(!("targetUrl" in events[0]), "audit must not carry endpoint material");
  });

  it("unknown id is a fail-closed 404 and audits nothing", async () => {
    const res = await purge(port, "no-such-id");
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "unknown dead-letter id" });
    assert.equal(purgeEvents(ctx.audit).length, 0);
    assert.equal((await fetchStats(port)).purged, 0);
  });

  it("a second purge of the same id is 404 and does not re-audit", async () => {
    const id = await seedOne();
    assert.equal((await purge(port, id)).status, 200);
    assert.equal((await purge(port, id)).status, 404);
    assert.equal(purgeEvents(ctx.audit).length, 1);
    assert.equal((await fetchStats(port)).purged, 1);
  });

  it("purging one entry leaves the other dead letters intact", async () => {
    await postHook(port);
    await postHook(port);
    const rows = await waitForDeadLetters(port, 2);
    const [first, second] = rows.map((r) => r.id as string);
    assert.equal((await purge(port, first)).status, 200);
    const remaining = await listDeadLetters(port);
    assert.deepEqual(
      remaining.map((r) => r.id),
      [second]
    );
    assert.equal((await fetchStats(port)).purged, 1);
    assert.equal(purgeEvents(ctx.audit).length, 1);
  });

  it("the queue guard refuses a replay-claimed entry (the 409 signal) and retains it", async () => {
    // The claim is held synchronously for a replay's whole run, so the
    // only way to observe it is reentrantly — the same decrypt-hook
    // shape WR-397 uses for the retention-sweep claim skip. The HTTP
    // layer maps this "claimed" outcome to 409 (see server.ts).
    const base = new AesGcmEncryptor(randomAes256Key());
    let inner: string | undefined;
    let queue!: RetryQueue;
    const hookEncryptor: PayloadEncryptor = {
      name: base.name,
      encrypt: (p) => base.encrypt(p),
      decrypt: (env) => {
        // Fired inside the batch replay, which claims every matched id
        // for its whole run: r2 is still listed but claimed.
        inner ??= queue.purgeDeadLetterManually("r2");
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
    });
    queue.start();
    try {
      queue.enqueue({ id: "r1", payload: Buffer.from("p1"), targetUrl: EP1, headers: {} });
      queue.enqueue({ id: "r2", payload: Buffer.from("p2"), targetUrl: EP1, headers: {} });
      await sleep(50);
      assert.equal(queue.getDeadLetter().length, 2);
      const result = queue.replayDeadLetters();
      assert.deepEqual(result.replayed.sort(), ["r1", "r2"]);
      assert.equal(inner, "claimed");
      assert.equal(queue.getDeadLetterStats().purged, 0, "a claimed entry is never purged");
      // The entry was retained through the replay (not lost): it
      // re-dead-letters when the replayed delivery fails again, and a
      // manual purge then succeeds.
      const deadline = Date.now() + 5000;
      while (queue.getDeadLetter().length < 2 && Date.now() < deadline) {
        await sleep(10);
      }
      assert.deepEqual(
        queue.getDeadLetter().map((e) => e.id).sort(),
        ["r1", "r2"]
      );
      assert.equal(queue.purgeDeadLetterManually("r2"), "purged");
      assert.equal(queue.purgeDeadLetterManually("r2"), "not_found");
    } finally {
      queue.stop();
    }
  });

  it("the WR-493 S3-offloader hook keeps its boolean semantics", async () => {
    const queue = new RetryQueue({
      sender: async () => {
        throw new Error("downstream 500");
      },
      baseDelayMs: 1,
      maxAttempts: 1,
      jitterMs: 0,
    });
    queue.start();
    try {
      queue.enqueue({ id: "s1", payload: Buffer.from("p1"), targetUrl: EP1, headers: {} });
      await sleep(50);
      assert.equal(queue.getDeadLetter().length, 1);
      assert.equal(queue.purgeDeadLetter("s1"), true);
      assert.equal(queue.purgeDeadLetter("s1"), false);
      assert.equal(queue.purgeDeadLetter("never-existed"), false);
    } finally {
      queue.stop();
    }
  });

  it("the journal tombstone keeps a purged entry dead across a restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "dead-letter-purge-journal-"));
    const queueDir = join(dir, "queue");
    const first = await spawn({ operatorToken, durableQueueDir: queueDir });
    const id = await seedOne(first.port);
    assert.equal((await purge(first.port, id)).status, 200);
    await stop(first.server as unknown as Server);
    extra.splice(extra.indexOf(first), 1);

    const second = await spawn({ operatorToken, durableQueueDir: queueDir });
    // Give any (incorrect) restore a chance to surface, then check.
    await sleep(100);
    assert.deepEqual(await listDeadLetters(second.port), []);
  });

  it("is fail-closed without a credential (404), 403 on bad/missing bearer", async () => {
    const noToken = await spawn({});
    assert.equal((await purge(noToken.port, "anything", {})).status, 404);

    const id = await seedOne();
    assert.equal(
      (await purge(port, id, { ["author" + "ization"]: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await purge(port, id, {})).status, 403);
    // None of the rejected calls purged anything.
    assert.equal((await listDeadLetters(port)).length, 1);
    assert.equal(purgeEvents(ctx.audit).length, 0);
  });

  it("non-POST methods are 405 and purge nothing", async () => {
    const id = await seedOne();
    for (const method of ["GET", "PUT", "DELETE"]) {
      const res = await request(port, `/dead-letter/${id}/purge`, method, authHeaders);
      assert.equal(res.status, 405, `${method} should be 405`);
    }
    assert.equal((await listDeadLetters(port)).length, 1);
    assert.equal(purgeEvents(ctx.audit).length, 0);
  });

  it("requires the admin scope: a read-only key gets 403, admin purges", async () => {
    const scoped = await spawn({
      operatorKeys: [
        { id: "reader", key: "reader-key", scopes: ["read"] },
        { id: "admin", key: "admin-key", scopes: ["admin"] },
      ],
    });
    await postHook(scoped.port);
    const reader = { ["author" + "ization"]: "Bearer reader-key" };
    const deadline = Date.now() + 5000;
    let rows = await listDeadLetters(scoped.port, reader);
    while (rows.length < 1 && Date.now() < deadline) {
      await sleep(10);
      rows = await listDeadLetters(scoped.port, reader);
    }
    assert.equal(rows.length, 1);
    const id = rows[0].id as string;
    assert.equal((await purge(scoped.port, id, reader)).status, 403);
    assert.equal(purgeEvents(scoped.audit).length, 0);

    const admin = { ["author" + "ization"]: "Bearer admin-key" };
    const res = await purge(scoped.port, id, admin);
    assert.equal(res.status, 200);
    const events = purgeEvents(scoped.audit);
    assert.equal(events.length, 1);
    assert.equal(events[0].keyId, "admin");
  });
});
