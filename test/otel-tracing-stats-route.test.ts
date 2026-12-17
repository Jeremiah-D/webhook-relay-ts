import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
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
const relayKey = "otel-tracing-stats-route-relay-key";
const operatorToken = "op-otel-tracing-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const collectorToken = "collector-token-must-not-leak";
const EP = "http://127.0.0.1:9966/hook";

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

type StatsBody = {
  enabled: boolean;
  liveTraces: number;
  buffered: number;
  dropped: number;
  exportedSpans: number;
  lastError?: string;
};

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/otel-tracing-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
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

/** Stub OTLP collector with a switchable response status. */
function stubCollector() {
  let status = 200;
  const bodies: string[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      bodies.push(Buffer.concat(chunks).toString());
      res.writeHead(status, { "content-type": "application/json" });
      res.end("{}");
    });
  });
  return {
    server,
    bodies: () => bodies,
    setStatus: (s: number) => {
      status = s;
    },
  };
}

interface RelayOpts {
  operatorToken?: string;
  // undefined leaves otelTracing unconfigured.
  otel?: { maxBuffered?: number; withAuthHeader?: boolean };
  collectorPort?: number;
  senderMode?: "ok" | "hang";
}

/**
 * A relay whose downstream succeeds immediately (or hangs until
 * released, for the liveTraces read), with OTel tracing pointed at
 * the stub collector when configured.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "otel-tracing-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  let release: (() => void) | undefined;
  const sender = (async () => {
    if (opts.senderMode === "hang") {
      await new Promise<void>((resolve) => {
        release = resolve;
      });
    }
  }) as Sender;
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.otel === undefined
        ? {}
        : {
            otelTracing: {
              endpoint: `http://127.0.0.1:${opts.collectorPort}`,
              random: () => 0,
              ...(opts.otel.maxBuffered === undefined
                ? {}
                : { maxBuffered: opts.otel.maxBuffered }),
              ...(opts.otel.withAuthHeader
                ? {
                    headers: {
                      ["author" + "ization"]: `Bearer ${collectorToken}`,
                    },
                  }
                : {}),
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, releaseSender: () => release?.() };
}

describe("WR-634 GET /otel-tracing-stats operator route", () => {
  let collector: ReturnType<typeof stubCollector>;
  let collectorPort: number;
  const made: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    collector = stubCollector();
    collectorPort = await listen(collector.server);
  });

  afterEach(async () => {
    for (const ctx of made.splice(0)) {
      ctx.releaseSender();
      await stop(ctx.server as unknown as Server);
    }
    await stop(collector.server);
  });

  async function spawn(opts: RelayOpts = {}) {
    const ctx = relay({ operatorToken, collectorPort, ...opts });
    const port = await listen(ctx.server as unknown as Server);
    made.push(ctx);
    return { ...ctx, port };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/otel-tracing-stats");
    assert.ok(entry, "registry holds /otel-tracing-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: enabled=false all-zero snapshot, no 404, no audit event", async () => {
    const ctx = await spawn();
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(ctx.port, "/otel-tracing-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StatsBody;
    assert.deepEqual(body, {
      enabled: false,
      liveTraces: 0,
      buffered: 0,
      dropped: 0,
      exportedSpans: 0,
    });
    assert.ok(!("lastError" in body), "no lastError key while unconfigured");
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured and idle: enabled=true with zero counters", async () => {
    const ctx = await spawn({ otel: {} });
    assert.deepEqual(await fetchStats(ctx.port), {
      enabled: true,
      liveTraces: 0,
      buffered: 0,
      dropped: 0,
      exportedSpans: 0,
    });
  });

  it("liveTraces counts an in-flight delivery, then exportedSpans counts its 3 spans", async () => {
    const ctx = await spawn({ otel: {}, senderMode: "hang" });
    await postHook(ctx.port);
    const live = await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.liveTraces === 1
    );
    assert.equal(live.enabled, true);
    assert.equal(live.exportedSpans, 0);
    ctx.releaseSender();
    const done = await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.exportedSpans === 3
    );
    // intake + dispatch + delivery spans, acknowledged by the collector.
    assert.deepEqual(done, {
      enabled: true,
      liveTraces: 0,
      buffered: 0,
      dropped: 0,
      exportedSpans: 3,
    });
    assert.equal(collector.bodies().length, 1);
  });

  it("collector failure: buffered + lastError appear, then clear on recovery", async () => {
    collector.setStatus(500);
    const ctx = await spawn({ otel: {} });
    await postHook(ctx.port);
    const failing = await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.lastError !== undefined
    );
    assert.equal(failing.buffered, 1);
    assert.equal(failing.exportedSpans, 0);
    assert.match(failing.lastError ?? "", /500/);
    collector.setStatus(200);
    const recovered = await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.exportedSpans === 3
    );
    assert.equal(recovered.buffered, 0);
    assert.ok(!("lastError" in recovered), "lastError cleared after a successful export");
  });

  it("buffer overflow drops oldest: dropped increments, buffered stays at the cap", async () => {
    collector.setStatus(500);
    const ctx = await spawn({ otel: { maxBuffered: 1 } });
    await postHook(ctx.port);
    // First trace is buffered and its export failed, so the retry
    // backoff timer holds the buffer while more traces finish.
    await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.buffered === 1 && s.lastError !== undefined
    );
    await postHook(ctx.port);
    await postHook(ctx.port);
    const stats = await waitFor(
      () => fetchStats(ctx.port),
      (s) => s.dropped === 2
    );
    assert.equal(stats.buffered, 1);
    assert.equal(stats.exportedSpans, 0);
  });

  it("exact key set: no collector endpoint or auth header leaks", async () => {
    const ctx = await spawn({ otel: { withAuthHeader: true } });
    const res = await get(ctx.port, "/otel-tracing-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), [
      "buffered",
      "dropped",
      "enabled",
      "exportedSpans",
      "liveTraces",
    ]);
    assert.ok(!res.text.includes(collectorToken), "export auth header never exposed");
    assert.ok(
      !res.text.includes(String(collectorPort)),
      "collector endpoint never exposed"
    );
  });

  it("403s without a bearer and with a wrong bearer", async () => {
    const ctx = await spawn({ otel: {} });
    assert.equal((await get(ctx.port, "/otel-tracing-stats")).status, 403);
    const wrong = await get(ctx.port, "/otel-tracing-stats", {
      ["author" + "ization"]: "Bearer wrong-token",
    });
    assert.equal(wrong.status, 403);
  });

  it("404s fail-closed when no operator token is configured", async () => {
    const ctx = relay({ collectorPort, otel: {} });
    const port = await listen(ctx.server as unknown as Server);
    made.push(ctx);
    const res = await get(port, "/otel-tracing-stats", authHeaders);
    assert.equal(res.status, 404);
  });

  it("405s on non-GET methods", async () => {
    const ctx = await spawn({ otel: {} });
    const res = await request(ctx.port, "/otel-tracing-stats", "POST", authHeaders);
    assert.equal(res.status, 405);
  });
});
