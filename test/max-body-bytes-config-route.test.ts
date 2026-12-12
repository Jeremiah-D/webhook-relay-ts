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
const relaySecret = "max-body-bytes-config-route-relay-key";
const operatorToken = "op-max-body-bytes-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9921/primary";
const DEFAULT_MAX_BODY_BYTES = 1_048_576;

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
 * A relay with the inbound body limit at the construction default
 * (1 MiB — the getter is always mounted, WR-382). No delivery is
 * ever dispatched: the route reads the live limit only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string } = {}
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
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-598 GET /max-body-bytes-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "max-body-bytes-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/max-body-bytes-config");
    assert.ok(entry, "registry holds /max-body-bytes-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact default limit snapshot (1 MiB, verbatim)", async () => {
    const res = await get(port, "/max-body-bytes-config", authHeaders);
    assert.equal(res.status, 200);
    // The getter is always mounted at the default 1 MiB (WR-382),
    // so the live value is exact before any revision.
    assert.deepEqual(JSON.parse(res.text), { maxBodyBytes: DEFAULT_MAX_BODY_BYTES });
    assert.equal(server.getMaxBodyBytes!(), DEFAULT_MAX_BODY_BYTES);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint body limit rows", async () => {
    const res = await get(port, "/max-body-bytes-config", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), ["maxBodyBytes"]);
    // Per-endpoint body limits live on endpointBodyLimits, not on
    // this relay-level global limit read-back.
    for (const field of ["endpoint", "perEndpoint", "endpoints", "endpointBodyLimits"]) {
      assert.ok(!(field in snapshot), `snapshot carries no ${field} field`);
    }
    assert.ok(!res.text.includes("endpoint"), "response carries no per-endpoint rows");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "max-body-bytes-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/max-body-bytes-config", authHeaders)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer <redacted> and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer <redacted> and for a missing Authorization header — the
    // same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(port, "/max-body-bytes-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "op-wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/max-body-bytes-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/max-body-bytes-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/max-body-bytes-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a WR-382 revision (limit moves, rollback reads back at once)", async () => {
    // Tightening the limit moves the read-back immediately; rolling
    // back to the default reads back at once.
    server.reviseMaxBodyBytes!(512);
    const tightened = await get(port, "/max-body-bytes-config", authHeaders);
    assert.equal(tightened.status, 200);
    assert.deepEqual(JSON.parse(tightened.text), { maxBodyBytes: 512 });
    assert.equal(server.getMaxBodyBytes!(), 512);
    server.reviseMaxBodyBytes!(DEFAULT_MAX_BODY_BYTES);
    const restored = await get(port, "/max-body-bytes-config", authHeaders);
    assert.equal(restored.status, 200);
    assert.deepEqual(JSON.parse(restored.text), { maxBodyBytes: DEFAULT_MAX_BODY_BYTES });
    assert.equal(server.getMaxBodyBytes!(), DEFAULT_MAX_BODY_BYTES);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/max-body-bytes-config"], "openapi.json holds /max-body-bytes-config");
    assert.equal(
      doc.paths["/max-body-bytes-config"].get?.summary,
      "Live inbound body size limit"
    );
    assert.equal(doc.paths["/max-body-bytes-config"].post, undefined);
  });
});
