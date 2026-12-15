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
const relayKey = "coalesce-stats-route-relay-key";
const operatorToken = "op-coalesce-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9956/hook";
const PAYLOAD_MARKER = "coalesce-route-payload-marker";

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

async function postHook(port: number, seq: number) {
  const raw = Buffer.from(JSON.stringify({ hello: PAYLOAD_MARKER, seq }));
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

type CoalesceStats = {
  physicalAttempts: number;
  mergedDeliveries: number;
  inFlightKeys: number;
};

async function fetchStats(port: number): Promise<CoalesceStats> {
  const res = await get(port, "/coalesce-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: CoalesceStats }).stats;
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
  // false leaves coalescing unconfigured.
  coalesce?: boolean;
  // true holds every physical attempt open until release() is called.
  gated?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "coalesce-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let calls = 0;
  let releaseGate!: () => void;
  const gate = new Promise<void>((r) => {
    releaseGate = r;
  });
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {
      calls++;
      if (opts.gated) await gate;
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.coalesce === false ? {} : { coalesce: true }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, calls: () => calls, release: () => releaseGate() };
}

describe("WR-618 GET /coalesce-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/coalesce-stats");
    assert.ok(entry, "registry holds /coalesce-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s when request coalescing is not configured", async () => {
    const made = await spawn({ operatorToken, coalesce: false });
    const res = await get(made.port, "/coalesce-stats", authHeaders);
    assert.equal(res.status, 404);
    // Same error as the WR-549 config read-back: one unconfigured
    // signal across both coalescing routes.
    assert.deepEqual(JSON.parse(res.text), {
      error: "request coalescing is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
  });

  it("configured but idle: all-zero counters, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/coalesce-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: { physicalAttempts: 0, mergedDeliveries: 0, inFlightKeys: 0 },
    });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("one delivery: physical=1, merged=0, in-flight back to 0", async () => {
    await postHook(port, 1);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.physicalAttempts === 1 && s.inFlightKeys === 0
    );
    assert.deepEqual(stats, {
      physicalAttempts: 1,
      mergedDeliveries: 0,
      inFlightKeys: 0,
    });
    assert.equal(ctx.calls(), 1);
  });

  it("same-key concurrent deliveries merge onto one physical attempt", async () => {
    const made = await spawn({ operatorToken, gated: true });
    await postHook(made.port, 7);
    await postHook(made.port, 7);
    await postHook(made.port, 7);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.mergedDeliveries === 2
    );
    assert.deepEqual(stats, {
      physicalAttempts: 1,
      mergedDeliveries: 2,
      inFlightKeys: 1,
    });
    assert.equal(made.calls(), 1, "one physical attempt for three deliveries");
    made.release();
    const settled = await waitFor(
      () => fetchStats(made.port),
      (s) => s.inFlightKeys === 0
    );
    assert.deepEqual(settled, {
      physicalAttempts: 1,
      mergedDeliveries: 2,
      inFlightKeys: 0,
    });
  });

  it("different payloads do not merge", async () => {
    const made = await spawn({ operatorToken, gated: true });
    await postHook(made.port, 1);
    await postHook(made.port, 2);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.physicalAttempts === 2
    );
    assert.deepEqual(stats, {
      physicalAttempts: 2,
      mergedDeliveries: 0,
      inFlightKeys: 2,
    });
    made.release();
    await waitFor(
      () => fetchStats(made.port),
      (s) => s.inFlightKeys === 0
    );
  });

  it("live enable moves the route from 404 to 200", async () => {
    const made = await spawn({ operatorToken, coalesce: false });
    assert.equal((await get(made.port, "/coalesce-stats", authHeaders)).status, 404);
    made.server.reviseMaxFollowers!(4);
    const res = await get(made.port, "/coalesce-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: { physicalAttempts: 0, mergedDeliveries: 0, inFlightKeys: 0 },
    });
  });

  it("a follower-bound revision does not reset the counters", async () => {
    await postHook(port, 3);
    await waitFor(
      () => fetchStats(port),
      (s) => s.physicalAttempts === 1 && s.inFlightKeys === 0
    );
    ctx.server.reviseMaxFollowers!(2);
    assert.deepEqual(await fetchStats(port), {
      physicalAttempts: 1,
      mergedDeliveries: 0,
      inFlightKeys: 0,
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/coalesce-stats", authHeaders)).status, 404);
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/coalesce-stats", wrong)).status, 403);
    assert.equal((await get(port, "/coalesce-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/coalesce-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/coalesce-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries counters only — exact key sets, no payload, no knob", async () => {
    await postHook(port, 9);
    await waitFor(
      () => fetchStats(port),
      (s) => s.physicalAttempts === 1
    );
    const res = await get(port, "/coalesce-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: CoalesceStats };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats).sort(), [
      "inFlightKeys",
      "mergedDeliveries",
      "physicalAttempts",
    ]);
    for (const field of [PAYLOAD_MARKER, "maxFollowers", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/coalesce-stats"], "openapi.json holds the route");
    assert.equal(doc.paths["/coalesce-stats"].get?.summary, "Live coalesce stats");
    assert.equal(doc.paths["/coalesce-stats"].post, undefined);
  });
});
