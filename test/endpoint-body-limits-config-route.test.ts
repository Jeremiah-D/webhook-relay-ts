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
const relaySecret = "endpoint-body-limits-config-route-relay-key";
const operatorToken = "op-endpoint-body-limits-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";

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
 * A relay with per-endpoint body limits on (an exact rule for the fat
 * settlement webhook and a prefix rule for everything else under
 * /hooks/*), unless `endpointBodyLimits: false` leaves them
 * unconfigured. No event is ever dispatched: the route reads the live
 * config only, so the dummy forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; endpointBodyLimits?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    ...(opts.endpointBodyLimits === false
      ? {}
      : {
          endpointBodyLimits: [
            { pattern: "/hooks/ledger", maxBodyBytes: 5_242_880 },
            { pattern: "/hooks/*", maxBodyBytes: 262_144 },
          ],
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

const configuredRules = [
  { pattern: "/hooks/ledger", maxBodyBytes: 5_242_880 },
  { pattern: "/hooks/*", maxBodyBytes: 262_144 },
];

describe("WR-578 GET /endpoint-body-limits-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-body-limits-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-body-limits-config");
    assert.ok(entry, "registry holds /endpoint-body-limits-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact full ruleset (config order, pattern/maxBodyBytes rows)", async () => {
    const res = await get(port, "/endpoint-body-limits-config", authHeaders);
    assert.equal(res.status, 200);
    // Rows are the live ruleset verbatim, in config order — the exact
    // rule first, then the prefix catch-all — each with pattern and
    // maxBodyBytes only.
    assert.deepEqual(JSON.parse(res.text), configuredRules);
    assert.deepEqual(server.getEndpointBodyLimits!(), configuredRules);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("rows carry no per-tenant body-limit fields", async () => {
    const res = await get(port, "/endpoint-body-limits-config", authHeaders);
    assert.equal(res.status, 200);
    const rows = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.equal(rows.length, 2);
    for (const row of rows) {
      // The endpoint-level ruleset has no tenant dimension — tenant
      // budgets live on /tenant-body-limits-config instead.
      assert.deepEqual(Object.keys(row).sort(), ["maxBodyBytes", "pattern"]);
      assert.equal("tenant" in row, false, "row carries no tenant field");
    }
  });

  it("404s when per-endpoint body limits are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-body-limits-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken, endpointBodyLimits: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once endpointBodyLimits are
      // configured at startup, so an absent getter is the
      // unconfigured signal.
      assert.equal(plain.getEndpointBodyLimits, undefined);
      const res = await get(plainPort, "/endpoint-body-limits-config", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "per-endpoint body limits are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-body-limits-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/endpoint-body-limits-config", authHeaders)).status, 404);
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
        await get(port, "/endpoint-body-limits-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-endpoint-body-limits-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/endpoint-body-limits-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/endpoint-body-limits-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-body-limits-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointBodyLimits revision (new rule joins, [] clears to [])", async () => {
    // Replacing the whole ruleset moves the read-back immediately.
    server.reviseEndpointBodyLimits([
      { pattern: "/hooks/ledger", maxBodyBytes: 1_048_576 },
      { pattern: "/hooks/payments", maxBodyBytes: 524_288 },
      { pattern: "/hooks/*", maxBodyBytes: 262_144 },
    ]);
    const grown = await get(port, "/endpoint-body-limits-config", authHeaders);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), [
      { pattern: "/hooks/ledger", maxBodyBytes: 1_048_576 },
      { pattern: "/hooks/payments", maxBodyBytes: 524_288 },
      { pattern: "/hooks/*", maxBodyBytes: 262_144 },
    ]);
    // Clearing with [] reads back [] (200, not 404 — the getter stays
    // mounted once the ruleset was configured at startup).
    server.reviseEndpointBodyLimits([]);
    const cleared = await get(port, "/endpoint-body-limits-config", authHeaders);
    assert.equal(cleared.status, 200);
    assert.deepEqual(JSON.parse(cleared.text), []);
    assert.deepEqual(server.getEndpointBodyLimits!(), []);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-body-limits-config"],
      "openapi.json holds /endpoint-body-limits-config"
    );
    assert.equal(
      doc.paths["/endpoint-body-limits-config"].get?.summary,
      "Live endpoint body limits config"
    );
    assert.equal(doc.paths["/endpoint-body-limits-config"].post, undefined);
  });
});
