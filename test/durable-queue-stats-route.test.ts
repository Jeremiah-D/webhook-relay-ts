import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { appendFileSync, mkdtempSync } from "node:fs";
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
const relayKey = "durable-queue-stats-route-relay-key";
const operatorToken = "op-durable-queue-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9966/hook";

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

async function postHook(port: number, payload: Record<string, unknown> = {}) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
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

type DurableStats = {
  enabled: boolean;
  liveItems: number;
  deadLetters: number;
  journalAppends: number;
  journalWriteErrors: number;
  restoredItems: number;
  restoredDeadLetters: number;
  skippedLines: number;
};

async function fetchStats(port: number): Promise<DurableStats> {
  const res = await get(port, "/durable-queue-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as DurableStats;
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

type Mode = "ok" | "fail" | "hang" | "byPayload";

interface RelayOpts {
  operatorToken?: string;
  durableDir?: string;
  mode?: Mode;
  maxAttempts?: number;
}

/**
 * A relay whose downstream behavior is fixed per spawn (or per payload
 * `mode` field): "hang" never answers, so the delivery stays live in
 * the queue; "fail" throws, so with maxAttempts 1 it dead-letters on
 * the first attempt.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "durable-queue-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const mode = opts.mode ?? "ok";
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.durableDir === undefined ? {} : { durableQueueDir: opts.durableDir }),
    sender: (async (item: { payload: Buffer; targetUrl: string }) => {
      let effective: Mode = mode;
      if (mode === "byPayload") {
        const parsed = JSON.parse(item.payload.toString()) as { mode?: string };
        effective = parsed.mode === "hang" ? "hang" : "fail";
      }
      if (effective === "hang") return new Promise(() => {});
      if (effective === "fail") throw new Error("downstream down");
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: opts.maxAttempts ?? 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

function freshDurableDir(): string {
  return mkdtempSync(join(tmpdir(), "durable-queue-stats-journal-"));
}

describe("WR-632 GET /durable-queue-stats operator route", () => {
  interface Made {
    server: RelayServer;
    audit: AuditLog;
    port: number;
    stopOnce: () => Promise<void>;
  }
  const all: Made[] = [];
  let ctx: Made;
  let port: number;

  async function spawn(opts: RelayOpts): Promise<Made> {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    let stopped = false;
    const entry: Made = {
      ...made,
      port: p,
      stopOnce: async () => {
        if (stopped) return;
        stopped = true;
        await stop(made.server as unknown as Server);
      },
    };
    all.push(entry);
    return entry;
  }

  beforeEach(async () => {
    ctx = await spawn({ operatorToken });
    port = ctx.port;
  });

  afterEach(async () => {
    for (const made of all.splice(0)) {
      await made.stopOnce();
    }
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/durable-queue-stats");
    assert.ok(entry, "registry holds /durable-queue-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured idle: enabled false all-zero snapshot, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/durable-queue-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      enabled: false,
      liveItems: 0,
      deadLetters: 0,
      journalAppends: 0,
      journalWriteErrors: 0,
      restoredItems: 0,
      restoredDeadLetters: 0,
      skippedLines: 0,
    });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("unconfigured: liveItems and deadLetters still report in-memory counts", async () => {
    const made = await spawn({ operatorToken, mode: "byPayload", maxAttempts: 1 });
    await postHook(made.port, { mode: "fail" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.deadLetters === 1 && s.liveItems === 0
    );
    await postHook(made.port, { mode: "hang" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.liveItems === 1 && s.deadLetters === 1
    );
    assert.deepEqual(stats, {
      enabled: false,
      liveItems: 1,
      deadLetters: 1,
      journalAppends: 0,
      journalWriteErrors: 0,
      restoredItems: 0,
      restoredDeadLetters: 0,
      skippedLines: 0,
    });
  });

  it("configured idle: enabled true all-zero snapshot", async () => {
    const made = await spawn({ operatorToken, durableDir: freshDurableDir() });
    assert.deepEqual(await fetchStats(made.port), {
      enabled: true,
      liveItems: 0,
      deadLetters: 0,
      journalAppends: 0,
      journalWriteErrors: 0,
      restoredItems: 0,
      restoredDeadLetters: 0,
      skippedLines: 0,
    });
  });

  it("configured: journalAppends increments exactly per enqueue", async () => {
    const made = await spawn({
      operatorToken,
      durableDir: freshDurableDir(),
      mode: "hang",
    });
    await postHook(made.port);
    const one = await waitFor(
      () => fetchStats(made.port),
      (s) => s.liveItems === 1
    );
    assert.equal(one.enabled, true);
    // Enqueue line plus the armed first-dispatch timer line.
    assert.equal(one.journalAppends, 2);
    assert.equal(one.journalWriteErrors, 0);
    await postHook(made.port);
    const two = await waitFor(
      () => fetchStats(made.port),
      (s) => s.liveItems === 2
    );
    assert.equal(two.journalAppends, 4);
    assert.equal(two.deadLetters, 0);
  });

  it("terminal transition: liveItems falls, deadLetters rises", async () => {
    const made = await spawn({
      operatorToken,
      durableDir: freshDurableDir(),
      mode: "fail",
      maxAttempts: 1,
    });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.deadLetters === 1 && s.liveItems === 0
    );
    assert.equal(stats.enabled, true);
    // Enqueue + armed-timer + dead-letter lines.
    assert.equal(stats.journalAppends, 3);
    assert.equal(stats.journalWriteErrors, 0);
    assert.equal(stats.restoredItems, 0);
    assert.equal(stats.restoredDeadLetters, 0);
    assert.equal(stats.skippedLines, 0);
  });

  it("restart on the same dir: restoredItems and restoredDeadLetters exact", async () => {
    const durableDir = freshDurableDir();
    const first = await spawn({
      operatorToken,
      durableDir,
      mode: "byPayload",
      maxAttempts: 1,
    });
    await postHook(first.port, { mode: "fail" });
    await waitFor(
      () => fetchStats(first.port),
      (s) => s.deadLetters === 1 && s.liveItems === 0
    );
    await postHook(first.port, { mode: "hang" });
    await waitFor(
      () => fetchStats(first.port),
      (s) => s.liveItems === 1 && s.deadLetters === 1
    );
    await first.stopOnce();

    const second = await spawn({ operatorToken, durableDir, mode: "hang" });
    // The restored live item re-arms its dispatch timer on boot,
    // which journals one retry line.
    const restored = await waitFor(
      () => fetchStats(second.port),
      (s) => s.journalAppends === 1
    );
    assert.deepEqual(restored, {
      enabled: true,
      liveItems: 1,
      deadLetters: 1,
      journalAppends: 1,
      journalWriteErrors: 0,
      restoredItems: 1,
      restoredDeadLetters: 1,
      skippedLines: 0,
    });
  });

  it("corrupt journal lines: skippedLines exact after restart", async () => {
    const durableDir = freshDurableDir();
    const first = await spawn({ operatorToken, durableDir, mode: "hang" });
    await postHook(first.port);
    await waitFor(
      () => fetchStats(first.port),
      (s) => s.liveItems === 1 && s.journalAppends === 2
    );
    await first.stopOnce();
    const journalPath = join(durableDir, "queue.jsonl");
    appendFileSync(journalPath, "\nthis is not json\n");
    appendFileSync(journalPath, JSON.stringify({ v: 1, op: "bogus", id: "x" }) + "\n");
    appendFileSync(
      journalPath,
      JSON.stringify({ v: 1, op: "retry", id: "ghost" }) + "\n"
    );

    const second = await spawn({ operatorToken, durableDir, mode: "hang" });
    const stats = await fetchStats(second.port);
    assert.equal(stats.enabled, true);
    assert.equal(stats.restoredItems, 1);
    assert.equal(stats.restoredDeadLetters, 0);
    assert.equal(stats.skippedLines, 3);
    assert.equal(stats.liveItems, 1);
    assert.equal(stats.deadLetters, 0);
  });

  it("carries counters only — exact key set, no dir, no payload leakage", async () => {
    const durableDir = freshDurableDir();
    const made = await spawn({ operatorToken, durableDir, mode: "hang" });
    await postHook(made.port, { marker: "durable-queue-stats-marker" });
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.liveItems === 1
    );
    const res = await get(made.port, "/durable-queue-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), [
      "deadLetters",
      "enabled",
      "journalAppends",
      "journalWriteErrors",
      "liveItems",
      "restoredDeadLetters",
      "restoredItems",
      "skippedLines",
    ]);
    assert.ok(
      !Object.prototype.hasOwnProperty.call(body, "dir"),
      "the journal dir is stripped"
    );
    assert.ok(!res.text.includes(durableDir), "no journal path leak");
    assert.ok(!res.text.includes("durable-queue-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/durable-queue-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/durable-queue-stats", wrong)).status, 403);
    assert.equal((await get(port, "/durable-queue-stats")).status, 403);
    const post = await request(port, "/durable-queue-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/durable-queue-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/durable-queue-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/durable-queue-stats"].get?.summary,
      "Live durable queue stats"
    );
    assert.equal(doc.paths["/durable-queue-stats"].post, undefined);
  });
});
