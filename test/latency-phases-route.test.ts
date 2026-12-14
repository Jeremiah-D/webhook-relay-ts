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
const relayKey = "latency-phases-route-relay-key";
const operatorToken = "op-latency-phases-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9955/hook";
// Frozen tracker clock: lastSampleAt is exact, not wall-clock dependent.
const FROZEN = 1_700_000_000_000;
const PAYLOAD_MARKER = "phase-route-payload-marker";

type PhaseDurations = {
  dnsMs?: number;
  connectMs?: number;
  tlsMs?: number;
  firstByteMs?: number;
  bodyMs?: number;
};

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

let hookSeq = 0;
async function postHook(port: number, opts: { tenant?: string } = {}) {
  // Distinct payload per post so deduplication can never swallow one.
  const raw = Buffer.from(
    JSON.stringify({ hello: PAYLOAD_MARKER, seq: ++hookSeq })
  );
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(opts.tenant !== undefined ? { "x-tenant-id": opts.tenant } : {}),
    },
    raw
  );
  assert.equal(res.status, 202);
}

type PhaseDist = { count: number; p50: number; p95: number; latest: number };
type StatsRow = {
  endpoint: string;
  tenant?: string;
  phases: Partial<Record<"dns" | "connect" | "tls" | "firstByte" | "body", PhaseDist>>;
  lastSampleAt: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/latency-phases", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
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
  // false leaves latency phase tracking unconfigured.
  phases?: { maxSamplesPerEndpoint?: number } | false;
  // Phase durations the synthetic sender reports, one entry per
  // delivery attempt in order; the last entry repeats. An entry of
  // undefined means the sender measured nothing at all.
  senderPhases?: Array<PhaseDurations | undefined>;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "latency-phases-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ targetUrl: string }> = [];
  const sequence = [...(opts.senderPhases ?? [{ firstByteMs: 120, bodyMs: 9 }])];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      attempts.push({ targetUrl: item.targetUrl });
      const phases = sequence.length > 1 ? sequence.shift() : sequence[0];
      return {
        statusCode: 200,
        body: Buffer.from("ok"),
        ...(phases !== undefined ? { phases } : {}),
      };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.phases === false
        ? {}
        : {
            latencyPhases: {
              ...(opts.phases ?? {}),
              now: () => FROZEN,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts };
}

describe("WR-617 GET /latency-phases operator route", () => {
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

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/latency-phases");
    assert.ok(entry, "registry holds /latency-phases");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s when latency phase tracking is not configured", async () => {
    const made = await spawn({ operatorToken, phases: false });
    const res = await get(made.port, "/latency-phases", authHeaders);
    assert.equal(res.status, 404);
    // Same error as the WR-548 config read-back: one unconfigured
    // signal across both latency-phases routes.
    assert.deepEqual(JSON.parse(res.text), {
      error: "latency phase tracking is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
  });

  it("configured but no samples yet: empty stats, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/latency-phases", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("one delivery: exact row with per-phase distributions and lastSampleAt", async () => {
    const made = await spawn({
      operatorToken,
      senderPhases: [{ connectMs: 8, tlsMs: 21, firstByteMs: 120, bodyMs: 9 }],
    });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        phases: {
          connect: { count: 1, p50: 8, p95: 8, latest: 8 },
          tls: { count: 1, p50: 21, p95: 21, latest: 21 },
          firstByte: { count: 1, p50: 120, p95: 120, latest: 120 },
          body: { count: 1, p50: 9, p95: 9, latest: 9 },
        },
        lastSampleAt: FROZEN,
      },
    ]);
    // dns is never attributable per-request: absent, never fabricated.
    assert.equal(stats[0].phases.dns, undefined);
    // Default tenant: no tenant key at all.
    assert.ok(!("tenant" in stats[0]), "default-tenant row carries no tenant key");
  });

  it("multiple deliveries: nearest-rank p50/p95/latest are exact", async () => {
    const made = await spawn({
      operatorToken,
      senderPhases: [
        { connectMs: 10, firstByteMs: 100, bodyMs: 10 },
        { firstByteMs: 200, bodyMs: 20 },
        { connectMs: 30, firstByteMs: 300, bodyMs: 30 },
      ],
    });
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.phases.firstByte?.count === 3
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        phases: {
          // connect measured on deliveries 1 and 3 only.
          connect: { count: 2, p50: 10, p95: 30, latest: 30 },
          firstByte: { count: 3, p50: 200, p95: 300, latest: 300 },
          body: { count: 3, p50: 20, p95: 30, latest: 30 },
        },
        lastSampleAt: FROZEN,
      },
    ]);
  });

  it("tenant row carries tenant; the default-tenant row does not", async () => {
    const made = await spawn({
      operatorToken,
      senderPhases: [{ bodyMs: 7 }],
    });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    await postHook(made.port, { tenant: "acme" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2
    );
    const byTenant = new Map(stats.map((r) => [r.tenant ?? "", r]));
    assert.deepEqual([...byTenant.keys()].sort(), ["", "acme"]);
    const acme = byTenant.get("acme")!;
    assert.equal(acme.endpoint, EP1);
    assert.deepEqual(acme.phases, {
      body: { count: 1, p50: 7, p95: 7, latest: 7 },
    });
    assert.equal(acme.lastSampleAt, FROZEN);
    const dflt = byTenant.get("")!;
    assert.ok(!("tenant" in dflt), "default-tenant row carries no tenant key");
    assert.deepEqual(dflt.phases, {
      body: { count: 1, p50: 7, p95: 7, latest: 7 },
    });
  });

  it("unmeasurable phases fabricate no row and no phase entry", async () => {
    const made = await spawn({
      operatorToken,
      // First delivery measures nothing; second measures body only.
      senderPhases: [undefined, { bodyMs: 40 }],
    });
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 1);
    // Give the queue a beat to record (or, here, not record) phases.
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(await fetchStats(made.port), []);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1
    );
    assert.deepEqual(Object.keys(stats[0].phases), ["body"]);
    assert.deepEqual(stats[0].phases.body, {
      count: 1,
      p50: 40,
      p95: 40,
      latest: 40,
    });
  });

  it("follows a reviseLatencyPhases window shrink: distribution recomputes", async () => {
    const made = await spawn({
      operatorToken,
      phases: { maxSamplesPerEndpoint: 10 },
      senderPhases: [
        { bodyMs: 10 },
        { bodyMs: 20 },
        { bodyMs: 30 },
        { bodyMs: 40 },
      ],
    });
    for (let i = 0; i < 4; i++) await postHook(made.port);
    const before = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.phases.body?.count === 4
    );
    assert.deepEqual(before[0].phases.body, {
      count: 4,
      p50: 20,
      p95: 40,
      latest: 40,
    });
    made.server.reviseLatencyPhases!(2);
    const after = await fetchStats(made.port);
    // Oldest samples evicted; percentiles follow the survivors.
    assert.deepEqual(after, [
      {
        endpoint: EP1,
        phases: { body: { count: 2, p50: 30, p95: 40, latest: 40 } },
        lastSampleAt: FROZEN,
      },
    ]);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/latency-phases", authHeaders)).status, 404);
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/latency-phases", wrong)).status, 403);
    assert.equal((await get(port, "/latency-phases")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/latency-phases", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/latency-phases", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries phase rows only — exact key sets, no payload, no knob", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    const res = await get(port, "/latency-phases", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "endpoint",
        "lastSampleAt",
        "phases",
      ]);
      for (const dist of Object.values(row.phases)) {
        assert.deepEqual(Object.keys(dist).sort(), [
          "count",
          "latest",
          "p50",
          "p95",
        ]);
      }
    }
    for (const field of [
      PAYLOAD_MARKER,
      "maxSamplesPerEndpoint",
      "hello",
      relayKey,
    ]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/latency-phases"], "openapi.json holds the route");
    assert.equal(doc.paths["/latency-phases"].get?.summary, "Live latency phase stats");
    assert.equal(doc.paths["/latency-phases"].post, undefined);
  });
});
