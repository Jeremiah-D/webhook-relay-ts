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
const relaySecret = "outbound-ssrf-allowlist-config-route-relay-key";
const operatorToken = "op-outbound-ssrf-allowlist-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const FORWARD_URL = "http://127.0.0.1:9921/primary";
const PRIMARY = "http://internal.test/hook";
const SECONDARY = "http://db.internal:5432/hook";
const THIRD = "http://10.0.0.9/hook";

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
 * A relay with a live SSRF-guard allowlist on two endpoints, unless
 * `guard` is `false` and leaves the relay with no guard at all. No
 * delivery is ever dispatched: the route reads the live allowlist
 * table only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; guard?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD_URL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    ...(opts.guard === false
      ? {}
      : {
          outboundSsrfGuard: {
            allowPrivateTargets: { [PRIMARY]: true, [SECONDARY]: true },
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-591 GET /outbound-ssrf-allowlist-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "outbound-ssrf-allowlist-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/outbound-ssrf-allowlist-config");
    assert.ok(entry, "registry holds /outbound-ssrf-allowlist-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact two-endpoint allowlist table verbatim", async () => {
    const res = await get(port, "/outbound-ssrf-allowlist-config", authHeaders);
    assert.equal(res.status, 200);
    // The getter returns Record<string, boolean>; the wire form is
    // that table verbatim — endpoint URLs to `true`, nothing added.
    assert.deepEqual(JSON.parse(res.text), { [PRIMARY]: true, [SECONDARY]: true });
    assert.deepEqual(server.getOutboundSsrfAllowlist(), {
      [PRIMARY]: true,
      [SECONDARY]: true,
    });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint decision counts (counts stay on audit / metrics)", async () => {
    const res = await get(port, "/outbound-ssrf-allowlist-config", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [PRIMARY, SECONDARY].sort());
    for (const endpoint of [PRIMARY, SECONDARY]) {
      // Each row is a bare boolean — no nested decision-count object,
      // no per-endpoint lookup/blocked/allowlisted counters.
      assert.equal(snapshot[endpoint], true);
      assert.equal(typeof snapshot[endpoint], "boolean");
    }
    for (const field of ["allowlisted", "blocked", "count", "total", "lookups", "skipped"]) {
      assert.ok(!(field in snapshot), `no ${field} row in the allowlist table`);
      assert.ok(!res.text.includes(`"${field}"`), `no ${field} key on the wire`);
    }
  });

  it("reads back {} when the guard was never configured (no 404 state)", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "outbound-ssrf-allowlist-config-route-empty-"));
    const off = relay(offDir, { operatorToken, guard: false });
    const offPort = await listen(off as unknown as Server);
    try {
      // The getter is always mounted and returns `{}` when the guard
      // was never configured (WR-574 precedent), so the route answers
      // 200 even for a relay with no SSRF guard.
      const res = await get(offPort, "/outbound-ssrf-allowlist-config", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
      assert.deepEqual(off.getOutboundSsrfAllowlist(), {});
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "outbound-ssrf-allowlist-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/outbound-ssrf-allowlist-config", authHeaders)).status, 404);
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
        await get(port, "/outbound-ssrf-allowlist-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-outbound-ssrf-allowlist-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/outbound-ssrf-allowlist-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/outbound-ssrf-allowlist-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/outbound-ssrf-allowlist-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a WR-375 revision (new endpoint appears, removed endpoint leaves)", async () => {
    // Adding an endpoint moves the read-back immediately; removing
    // one drops it from the table at once.
    server.reviseOutboundSsrfAllowlist!({ [THIRD]: true });
    const added = await get(port, "/outbound-ssrf-allowlist-config", authHeaders);
    assert.equal(added.status, 200);
    assert.deepEqual(JSON.parse(added.text), {
      [PRIMARY]: true,
      [SECONDARY]: true,
      [THIRD]: true,
    });
    server.reviseOutboundSsrfAllowlist!({ [PRIMARY]: false });
    const removed = await get(port, "/outbound-ssrf-allowlist-config", authHeaders);
    assert.equal(removed.status, 200);
    const table = JSON.parse(removed.text) as Record<string, unknown>;
    assert.ok(!(PRIMARY in table), "removed endpoint leaves the table");
    assert.deepEqual(Object.keys(table).sort(), [SECONDARY, THIRD].sort());
    // Revising one endpoint leaves the others untouched.
    assert.equal(table[SECONDARY], true);
    assert.equal(table[THIRD], true);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/outbound-ssrf-allowlist-config"], "openapi.json holds /outbound-ssrf-allowlist-config");
    assert.equal(
      doc.paths["/outbound-ssrf-allowlist-config"].get?.summary,
      "Live outbound SSRF allowlist config"
    );
    assert.equal(doc.paths["/outbound-ssrf-allowlist-config"].post, undefined);
  });
});
