import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "global-rate-limit-stats-route-relay-key";
const operatorToken = "op-global-rate-limit-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9921/primary";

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
  headers: Record<string, string> = {}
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
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * A relay with the global outbound rate limit configured at 2
 * messages/second with a burst of 2, unless `rateLimit` is `false`
 * and leaves the limit unconfigured. No delivery is ever dispatched:
 * the route reads the live rate-bucket snapshot only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; rateLimit?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.rateLimit === false
        ? {}
        : { globalRateLimit: { messagesPerSec: 2, maxBurst: 2 } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-587 GET /global-rate-limit-stats operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "global-rate-limit-stats-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/global-rate-limit-stats");
    assert.ok(entry, "registry holds /global-rate-limit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact five-field stats snapshot for a configured relay (verbatim)", async () => {
    const res = await get(port, "/global-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    // The bucket starts full (GlobalRateLimiter starts at maxBurst),
    // nothing has been dispatched, so the live values are exact: rate
    // 2, burst 2, no delayed dispatches, no waiters, 2 tokens banked.
    assert.deepEqual(JSON.parse(res.text), {
      messagesPerSec: 2,
      maxBurst: 2,
      delayedTotal: 0,
      queuedDepth: 0,
      availableTokens: 2,
    });
    assert.deepEqual(server.getGlobalRateLimitStats!(), {
      messagesPerSec: 2,
      maxBurst: 2,
      delayedTotal: 0,
      queuedDepth: 0,
      availableTokens: 2,
    });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint limiter rows", async () => {
    const res = await get(port, "/global-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [
      "availableTokens",
      "delayedTotal",
      "maxBurst",
      "messagesPerSec",
      "queuedDepth",
    ]);
    // Per-endpoint limiter state lives on getOutboundRateLimit, not on
    // this relay-level read-back.
    for (const field of ["endpoint", "perEndpoint", "limiters", "tenant"]) {
      assert.ok(!(field in snapshot), `snapshot carries no ${field} field`);
    }
    assert.ok(!res.text.includes("endpoint"), "response carries no per-endpoint rows");
  });

  it("404s when the global rate limit is not configured", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "global-rate-limit-stats-route-off-"));
    const off = relay(offDir, { operatorToken, rateLimit: false });
    const offPort = await listen(off as unknown as Server);
    try {
      const res = await get(offPort, "/global-rate-limit-stats", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "global rate limit is not configured",
      });
      assert.equal(off.getGlobalRateLimitStats, undefined);
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "global-rate-limit-stats-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/global-rate-limit-stats", authHeaders)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(port, "/global-rate-limit-stats", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "op-wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/global-rate-limit-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/global-rate-limit-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/global-rate-limit-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a WR-310 revision (rate and burst move, live values follow)", async () => {
    // Revising the rate and burst moves the read-back immediately.
    // availableTokens is wall-clock live (the bucket refills between
    // any two reads), so it is checked as a range, not pinned: the
    // pre-revision 2 tokens are never revoked by widening, and the
    // new cap 10 is never exceeded.
    server.setGlobalRateLimit!({ messagesPerSec: 5, maxBurst: 10 });
    const res = await get(port, "/global-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(snapshot.messagesPerSec, 5);
    assert.equal(snapshot.maxBurst, 10);
    assert.equal(snapshot.delayedTotal, 0);
    assert.equal(snapshot.queuedDepth, 0);
    assert.equal(typeof snapshot.availableTokens, "number");
    assert.ok((snapshot.availableTokens as number) >= 2);
    assert.ok((snapshot.availableTokens as number) <= 10);
  });

  it("follows a live WR-451 enable (unconfigured relay reads back after enabling)", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "global-rate-limit-stats-route-enable-"));
    const off = relay(offDir, { operatorToken, rateLimit: false });
    const offPort = await listen(off as unknown as Server);
    try {
      assert.equal((await get(offPort, "/global-rate-limit-stats", authHeaders)).status, 404);
      off.setGlobalRateLimit!({ messagesPerSec: 3 });
      const enabled = await get(offPort, "/global-rate-limit-stats", authHeaders);
      assert.equal(enabled.status, 200);
      // A fresh limiter starts full at maxBurst (== messagesPerSec
      // when omitted), so the snapshot is exact.
      assert.deepEqual(JSON.parse(enabled.text), {
        messagesPerSec: 3,
        maxBurst: 3,
        delayedTotal: 0,
        queuedDepth: 0,
        availableTokens: 3,
      });
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/global-rate-limit-stats"], "openapi.json holds /global-rate-limit-stats");
    assert.equal(
      doc.paths["/global-rate-limit-stats"].get?.summary,
      "Live global rate limit stats"
    );
    assert.equal(doc.paths["/global-rate-limit-stats"].post, undefined);
  });
});
