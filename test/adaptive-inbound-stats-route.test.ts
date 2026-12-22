import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "adaptive-inbound-stats-route-relay-key";
const OPERATOR = "op-adaptive-inbound-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";
const BODY = Buffer.from(JSON.stringify({ event: "adaptive.probe" }));
// Full budget 4/s, floor 1/s, throttle engages at depth 2, releases
// below depth 1 (WR-136 semantics, scaled down for the route test).
const ADAPTIVE = {
  perEndpointPerSecond: 4,
  adaptiveInbound: {
    minPerEndpointPerSecond: 1,
    queueDepthHigh: 2,
    queueDepthLow: 1,
  },
};

interface Stats {
  enabled: boolean;
  throttled: boolean;
  effectivePerEndpointPerSecond?: number;
  pendingDepth?: number;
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

function request(
  port: number,
  path: string,
  method: string,
  headers: Record<string, string> = {},
  body?: Buffer
) {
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
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-660 GET /adaptive-inbound-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "adaptive-inbound-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: TARGET,
      auditLog: audit,
      operatorToken: OPERATOR,
      rateLimit: ADAPTIVE,
      sender: async () => {},
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  async function fetchStats(port: number): Promise<Stats> {
    const res = await get(port, "/adaptive-inbound-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Stats;
    // The adaptiveStats() object directly, no wrapper.
    assert.deepEqual(Object.keys(body).sort(), [
      "effectivePerEndpointPerSecond",
      "enabled",
      "pendingDepth",
      "throttled",
    ]);
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/adaptive-inbound-stats");
    assert.ok(entry, "registry holds /adaptive-inbound-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("reads the unthrottled state at full budget on an idle relay", async () => {
    const made = await relay();
    assert.deepEqual(await fetchStats(made.port), {
      enabled: true,
      throttled: false,
      effectivePerEndpointPerSecond: 4,
      pendingDepth: 0,
    });
  });

  it("404s when adaptiveInbound is unconfigured, with or without rateLimit", async () => {
    const noRateLimit = await relay({ rateLimit: undefined });
    const res1 = await get(noRateLimit.port, "/adaptive-inbound-stats", AUTH);
    assert.equal(res1.status, 404);
    assert.deepEqual(JSON.parse(res1.text), {
      error: "adaptive inbound rate limiting is not configured",
    });
    const plainLimit = await relay({ rateLimit: { perEndpointPerSecond: 4 } });
    const res2 = await get(plainLimit.port, "/adaptive-inbound-stats", AUTH);
    assert.equal(res2.status, 404);
    assert.deepEqual(JSON.parse(res2.text), {
      error: "adaptive inbound rate limiting is not configured",
    });
  });

  it("reports throttled at the floor once pending depth reaches the high mark", async () => {
    // Sender always fails and the retry delay is long, so admitted
    // deliveries stay pending and drive the queue depth.
    const made = await relay({
      sender: async () => {
        throw new Error("downstream down");
      },
      retry: { baseDelayMs: 60_000, maxDelayMs: 60_000, maxAttempts: 3, jitterMs: 0 },
    });
    for (let i = 0; i < 2; i++) {
      const res = await request(made.port, "/hook", "POST", {
        "x-signature": signSha256(BODY, relayKey),
        "content-type": "application/json",
        "content-length": String(BODY.length),
      }, BODY);
      assert.equal(res.status, 202);
    }
    let stats = await fetchStats(made.port);
    for (let i = 0; i < 100 && stats.pendingDepth !== 2; i++) {
      await new Promise((r) => setTimeout(r, 10));
      stats = await fetchStats(made.port);
    }
    assert.deepEqual(stats, {
      enabled: true,
      throttled: true,
      effectivePerEndpointPerSecond: 1,
      pendingDepth: 2,
    });
  });

  it("is read-only: repeated reads change nothing and record no audit event", async () => {
    const made = await relay();
    const first = await fetchStats(made.port);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchStats(made.port), first);
    }
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes state only: no knobs, no bucket state, no signing key", async () => {
    const made = await relay();
    const res = await get(made.port, "/adaptive-inbound-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("queueDepthHigh"), "no threshold knob");
    assert.ok(!res.text.includes("queueDepthLow"), "no threshold knob");
    assert.ok(!res.text.includes("minPerEndpointPerSecond"), "no floor knob");
    assert.ok(!res.text.includes(TARGET), "no endpoint bucket keys");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay();
    const plain = await get(made.port, "/adaptive-inbound-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/adaptive-inbound-stats?endpoint=x&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/adaptive-inbound-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/adaptive-inbound-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/adaptive-inbound-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/adaptive-inbound-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/adaptive-inbound-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay();
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/adaptive-inbound-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/adaptive-inbound-stats"].get?.summary,
      "Adaptive inbound rate-limit throttle state"
    );
    assert.equal(doc.paths["/adaptive-inbound-stats"].post, undefined);
  });
});
