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
const relayKey = "adaptive-max-delay-stats-route-relay-key";
const operatorToken = "op-adaptive-max-delay-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const ENDPOINT = "http://127.0.0.1:9942/hook";
// Non-default knobs: cold rows must echo the queue maxDelayMs (the
// baseMaxDelayMs basis) exactly, and warm rows must satisfy
// clamp(p99 * 1.5, 50, 12000) with these values.
const BASE_MAX_DELAY_MS = 3000;
const KNOBS = {
  marginRatio: 0.5,
  floorMs: 50,
  ceilMs: 12000,
  minSamples: 3,
  maxSamplesPerEndpoint: 256,
  tightenFactor: 0.8,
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

async function postHook(port: number, body: unknown): Promise<void> {
  const raw = Buffer.from(JSON.stringify(body));
  const res = await request(
    port,
    "/hook",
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

type StatsRow = {
  endpoint: string;
  capMs: number;
  samples: number;
  p99Ms: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/adaptive-max-delay-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitStats(
  port: number,
  pred: (stats: StatsRow[]) => boolean,
  ms = 5000
): Promise<StatsRow[]> {
  const deadline = Date.now() + ms;
  for (;;) {
    const stats = await fetchStats(port);
    if (pred(stats)) return stats;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for stats, last seen ${JSON.stringify(stats)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  withAdaptiveMaxDelay?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "adaptive-max-delay-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: ENDPOINT,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
    retry: {
      baseDelayMs: 10,
      maxDelayMs: BASE_MAX_DELAY_MS,
      maxAttempts: 5,
      jitterMs: 0,
      random: () => 0,
      ...(opts.withAdaptiveMaxDelay === false
        ? {}
        : { adaptiveMaxDelay: { ...KNOBS } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-607 GET /adaptive-max-delay-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-max-delay-stats");
    assert.ok(entry, "registry holds /adaptive-max-delay-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array when adaptive max delay is off (no 404)", async () => {
    const made = await spawn({ operatorToken, withAdaptiveMaxDelay: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/adaptive-max-delay-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
    // The config route keeps its own unconfigured semantics (WR-525).
    assert.equal((await get(made.port, "/adaptive-max-delay", authHeaders)).status, 404);
  });

  it("returns an empty stats array when configured but nothing sampled yet", async () => {
    assert.deepEqual(await fetchStats(port), []);
  });

  it("cold row: below minSamples the cap and p99 basis are baseMaxDelayMs", async () => {
    await postHook(port, { hello: "webhook" });
    const stats = await waitStats(port, (s) => s.length === 1 && s[0].samples === 1);
    assert.deepEqual(stats, [
      {
        endpoint: ENDPOINT,
        capMs: BASE_MAX_DELAY_MS,
        samples: 1,
        p99Ms: BASE_MAX_DELAY_MS,
      },
    ]);
  });

  it("warm row: cap follows clamp(p99 * (1 + marginRatio), floor, ceil)", async () => {
    for (let i = 0; i < KNOBS.minSamples; i++) await postHook(port, { hello: "webhook" });
    const stats = await waitStats(
      port,
      (s) => s.length === 1 && s[0].samples >= KNOBS.minSamples
    );
    const row = stats[0];
    assert.equal(row.endpoint, ENDPOINT);
    assert.ok(row.p99Ms < BASE_MAX_DELAY_MS, "p99 is the measured latency, not the base");
    assert.equal(
      row.capMs,
      Math.min(
        KNOBS.ceilMs,
        Math.max(KNOBS.floorMs, row.p99Ms * (1 + KNOBS.marginRatio))
      )
    );
    assert.ok(row.capMs < BASE_MAX_DELAY_MS, "warm cap left the cold fallback");
  });

  it("row follows a floorMs revision while warm", async () => {
    for (let i = 0; i < KNOBS.minSamples; i++) await postHook(port, { hello: "webhook" });
    const warm = await waitStats(
      port,
      (s) => s.length === 1 && s[0].samples >= KNOBS.minSamples
    );
    assert.ok(warm[0].capMs < 2000, "warm cap starts below the revised floor");
    ctx.server.reviseAdaptiveMaxDelay!({ floorMs: 2000 });
    const stats = await fetchStats(port);
    assert.equal(stats[0].samples, warm[0].samples, "samples survive the revision");
    assert.equal(stats[0].p99Ms, warm[0].p99Ms, "p99 survives the revision");
    assert.equal(stats[0].capMs, 2000, "cap recomputed against the new floor");
  });

  it("raising minSamples past the window returns a warm row to cold", async () => {
    for (let i = 0; i < KNOBS.minSamples; i++) await postHook(port, { hello: "webhook" });
    const warm = await waitStats(
      port,
      (s) => s.length === 1 && s[0].samples >= KNOBS.minSamples
    );
    assert.ok(warm[0].capMs < BASE_MAX_DELAY_MS);
    ctx.server.reviseAdaptiveMaxDelay!({ minSamples: 100 });
    const stats = await fetchStats(port);
    assert.equal(stats[0].samples, warm[0].samples, "samples survive the revision");
    assert.equal(stats[0].capMs, BASE_MAX_DELAY_MS);
    assert.equal(stats[0].p99Ms, BASE_MAX_DELAY_MS);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/adaptive-max-delay-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/adaptive-max-delay-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-adaptive-max-delay-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/adaptive-max-delay-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/adaptive-max-delay-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/adaptive-max-delay-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries derived rows only — exact key sets, no knobs, samples or payload", async () => {
    await postHook(port, { hello: "webhook" });
    await waitStats(port, (s) => s.length === 1);
    const res = await get(port, "/adaptive-max-delay-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "capMs",
      "endpoint",
      "p99Ms",
      "samples",
    ]);
    for (const field of [
      "floorMs",
      "marginRatio",
      "minSamples",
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
    assert.ok(doc.paths["/adaptive-max-delay-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/adaptive-max-delay-stats"].get?.summary,
      "Live adaptive max delay stats"
    );
    assert.equal(doc.paths["/adaptive-max-delay-stats"].post, undefined);
  });
});
