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
const relaySecret = "global-concurrency-stats-route-relay-key";
const operatorToken = "op-global-concurrency-stats-route-token";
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
 * A relay with the global concurrency cap configured at 4, unless
 * `concurrency` is `false` and leaves the cap at the default
 * `Infinity` (unlimited). No delivery is ever dispatched: the route
 * reads the live gate snapshot only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; concurrency?: boolean } = {}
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
      ...(opts.concurrency === false ? {} : { globalMaxConcurrent: 4 }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-588 GET /global-concurrency-stats operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "global-concurrency-stats-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/global-concurrency-stats");
    assert.ok(entry, "registry holds /global-concurrency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact four-field stats snapshot for a configured relay (verbatim)", async () => {
    const res = await get(port, "/global-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    // The gate starts empty (nothing dispatched), so the live values
    // are exact: cap 4, no in-flight dispatches, no FIFO waiters, no
    // dispatches ever waited.
    assert.deepEqual(JSON.parse(res.text), {
      maxConcurrent: 4,
      inFlight: 0,
      queuedDepth: 0,
      waitsTotal: 0,
    });
    assert.deepEqual(server.getGlobalConcurrencyStats!(), {
      maxConcurrent: 4,
      inFlight: 0,
      queuedDepth: 0,
      waitsTotal: 0,
    });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint concurrency rows", async () => {
    const res = await get(port, "/global-concurrency-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [
      "inFlight",
      "maxConcurrent",
      "queuedDepth",
      "waitsTotal",
    ]);
    // Per-endpoint concurrency state lives on
    // getEndpointConcurrency, not on this relay-level read-back.
    for (const field of ["endpoint", "perEndpoint", "endpoints", "tenant"]) {
      assert.ok(!(field in snapshot), `snapshot carries no ${field} field`);
    }
    assert.ok(!res.text.includes("endpoint"), "response carries no per-endpoint rows");
  });

  it("reads back an unbounded relay as null on the wire (getter stays Infinity)", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "global-concurrency-stats-route-unbounded-"));
    const off = relay(offDir, { operatorToken, concurrency: false });
    const offPort = await listen(off as unknown as Server);
    try {
      // JSON has no Infinity, so the unbounded cap reads as `null`
      // on the wire (the WR-475 coalesce precedent); the getter
      // itself still returns Infinity. There is no 404 state — the
      // gate is always constructed (WR-313), so the route answers
      // 200 even for the default unlimited relay.
      const res = await get(offPort, "/global-concurrency-stats", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        maxConcurrent: null,
        inFlight: 0,
        queuedDepth: 0,
        waitsTotal: 0,
      });
      assert.equal(off.getGlobalConcurrencyStats!().maxConcurrent, Infinity);
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "global-concurrency-stats-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/global-concurrency-stats", authHeaders)).status, 404);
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
        await get(port, "/global-concurrency-stats", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "op-wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/global-concurrency-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/global-concurrency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/global-concurrency-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a WR-313 revision (cap moves, Infinity rollback reads back as null)", async () => {
    // Tightening the cap moves the read-back immediately; rolling
    // back to Infinity reads back as null on the wire (JSON has no
    // Infinity) while the getter returns Infinity.
    server.setGlobalConcurrency!(2);
    const tightened = await get(port, "/global-concurrency-stats", authHeaders);
    assert.equal(tightened.status, 200);
    assert.deepEqual(JSON.parse(tightened.text), {
      maxConcurrent: 2,
      inFlight: 0,
      queuedDepth: 0,
      waitsTotal: 0,
    });
    assert.equal(server.getGlobalConcurrencyStats!().maxConcurrent, 2);
    server.setGlobalConcurrency!(Infinity);
    const unbounded = await get(port, "/global-concurrency-stats", authHeaders);
    assert.equal(unbounded.status, 200);
    assert.deepEqual(JSON.parse(unbounded.text), {
      maxConcurrent: null,
      inFlight: 0,
      queuedDepth: 0,
      waitsTotal: 0,
    });
    assert.equal(server.getGlobalConcurrencyStats!().maxConcurrent, Infinity);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/global-concurrency-stats"], "openapi.json holds /global-concurrency-stats");
    assert.equal(
      doc.paths["/global-concurrency-stats"].get?.summary,
      "Live global concurrency stats"
    );
    assert.equal(doc.paths["/global-concurrency-stats"].post, undefined);
  });
});
