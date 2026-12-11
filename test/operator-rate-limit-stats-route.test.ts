import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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
const relaySecret = "operator-rate-limit-stats-route-relay-key";
const operatorToken = "op-operator-rate-limit-stats-route-token";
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

type RateLimitOpts =
  | false
  | { requestsPerMinute?: number; keyBy?: "token" | "ip" };

/**
 * A relay with the operator-plane rate limiter configured (60
 * requests/minute, `keyBy: "ip"` by default) unless `rateLimit` is
 * `false` and leaves the limiter unconfigured. No delivery is ever
 * dispatched: the route reads the live limiter snapshot only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; rateLimit?: RateLimitOpts } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    ...(opts.rateLimit === false
      ? {}
      : {
          operatorRateLimit:
            opts.rateLimit === undefined
              ? { requestsPerMinute: 60 }
              : opts.rateLimit,
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-590 GET /operator-rate-limit-stats operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "operator-rate-limit-stats-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/operator-rate-limit-stats");
    assert.ok(entry, "registry holds /operator-rate-limit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact stats snapshot for a configured relay (verbatim)", async () => {
    const res = await get(port, "/operator-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    // The limiter's take() runs before the handler, so this very GET is
    // the one admission in the window: one client row, keyed by the
    // loopback IP (default `keyBy: "ip"`), on the single plane, with a
    // 60/min budget. windowResetsInMs is wall-clock live (the window
    // resets 60s after the admission), so it is checked as a range.
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [
      "budgetPerMinute",
      "clients",
      "enabled",
      "keyBy",
    ]);
    assert.equal(snapshot.enabled, true);
    assert.equal(snapshot.budgetPerMinute, 60);
    assert.equal(snapshot.keyBy, "ip");
    const clients = snapshot.clients as Record<string, unknown>[];
    assert.equal(clients.length, 1);
    assert.deepEqual(Object.keys(clients[0]).sort(), [
      "admittedInWindow",
      "budgetPerMinute",
      "clientKey",
      "plane",
      "windowResetsInMs",
    ]);
    assert.equal(clients[0].clientKey, "127.0.0.1");
    assert.equal(clients[0].plane, "single");
    assert.equal(clients[0].admittedInWindow, 1);
    assert.equal(clients[0].budgetPerMinute, 60);
    assert.equal(typeof clients[0].windowResetsInMs, "number");
    assert.ok((clients[0].windowResetsInMs as number) > 0);
    assert.ok((clients[0].windowResetsInMs as number) <= 60_000);
    // The getter mirrors the wire snapshot (same admission, same row).
    const viaGetter = server.getOperatorRateLimitStats!();
    assert.equal(viaGetter.enabled, true);
    assert.equal(viaGetter.budgetPerMinute, 60);
    assert.equal(viaGetter.keyBy, "ip");
    assert.equal(viaGetter.clients.length, 1);
    assert.equal(viaGetter.clients[0].clientKey, "127.0.0.1");
    assert.equal(viaGetter.clients[0].plane, "single");
    assert.equal(viaGetter.clients[0].admittedInWindow, 1);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-plane denial counts (counts stay on /metrics)", async () => {
    const res = await get(port, "/operator-rate-limit-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    for (const field of ["denied", "denials", "rejected", "relay_operator_ratelimited_total"]) {
      assert.ok(!(field in snapshot), `snapshot carries no ${field} field`);
    }
    assert.ok(!res.text.includes("relay_operator_ratelimited_total"));
  });

  it("keys token-mode clients by the SHA-256 digest, never the raw credential", async () => {
    const tokenDir = mkdtempSync(join(tmpdir(), "operator-rate-limit-stats-route-token-"));
    const tokenRelay = relay(tokenDir, {
      operatorToken,
      rateLimit: { requestsPerMinute: 60, keyBy: "token" },
    });
    const tokenPort = await listen(tokenRelay as unknown as Server);
    try {
      const res = await get(tokenPort, "/operator-rate-limit-stats", authHeaders);
      assert.equal(res.status, 200);
      const snapshot = JSON.parse(res.text) as Record<string, unknown>;
      assert.equal(snapshot.keyBy, "token");
      const clients = snapshot.clients as Record<string, unknown>[];
      assert.equal(clients.length, 1);
      const expected = createHash("sha256").update(operatorToken, "utf8").digest("hex");
      assert.equal(clients[0].clientKey, expected);
      assert.ok(!res.text.includes(operatorToken), "raw bearer never crosses the wire");
    } finally {
      await stop(tokenRelay as unknown as Server);
    }
  });

  it("404s when the operator rate limit is not configured", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "operator-rate-limit-stats-route-off-"));
    const off = relay(offDir, { operatorToken, rateLimit: false });
    const offPort = await listen(off as unknown as Server);
    try {
      const res = await get(offPort, "/operator-rate-limit-stats", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "operator rate limit is not configured",
      });
      assert.equal(off.getOperatorRateLimitStats, undefined);
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "operator-rate-limit-stats-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/operator-rate-limit-stats", authHeaders)).status, 404);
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
        await get(port, "/operator-rate-limit-stats", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "op-wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/operator-rate-limit-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/operator-rate-limit-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/operator-rate-limit-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads the startup budget back (requestsPerMinute moves the snapshot)", async () => {
    const wideDir = mkdtempSync(join(tmpdir(), "operator-rate-limit-stats-route-wide-"));
    const wide = relay(wideDir, {
      operatorToken,
      rateLimit: { requestsPerMinute: 120 },
    });
    const widePort = await listen(wide as unknown as Server);
    try {
      const res = await get(widePort, "/operator-rate-limit-stats", authHeaders);
      assert.equal(res.status, 200);
      const snapshot = JSON.parse(res.text) as Record<string, unknown>;
      assert.equal(snapshot.budgetPerMinute, 120);
      const clients = snapshot.clients as Record<string, unknown>[];
      assert.equal(clients.length, 1);
      assert.equal(clients[0].budgetPerMinute, 120);
    } finally {
      await stop(wide as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/operator-rate-limit-stats"], "openapi.json holds /operator-rate-limit-stats");
    assert.equal(
      doc.paths["/operator-rate-limit-stats"].get?.summary,
      "Live operator rate limit stats"
    );
    assert.equal(doc.paths["/operator-rate-limit-stats"].post, undefined);
  });
});
