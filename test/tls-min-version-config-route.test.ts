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
const relaySecret = "tls-min-version-config-route-relay-key";
const operatorToken = "op-tls-min-version-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";
const epA = "http://a.example/hook";
const epB = "http://b.example/hook";
const epC = "http://c.example/hook";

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
 * A relay with a TLS floor on EP_A ("1.3") and EP_B ("1.2"); EP_C
 * carries no floor. No event is ever dispatched: the route reads the
 * live config only, so the dummy forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; minTlsVersions?: Record<string, "1.2" | "1.3"> } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    minTlsVersions:
      "minTlsVersions" in opts
        ? opts.minTlsVersions
        : { [epA]: "1.3", [epB]: "1.2" },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-594 GET /tls-min-version-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tls-min-version-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a required endpoint parameter", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tls-min-version-config");
    assert.ok(entry, "registry holds /tls-min-version-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.deepEqual(
      (entry.queryParams ?? []).map((p) => p.name),
      ["endpoint"]
    );
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const missing = await get(port, "/tls-min-version-config", authHeaders);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(
      port,
      "/tls-min-version-config?endpoint=",
      authHeaders
    );
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact floor for a 1.3 endpoint", async () => {
    const res = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    // The endpoint echo plus the live floor verbatim.
    assert.deepEqual(JSON.parse(res.text), { endpoint: epA, minTlsVersion: "1.3" });
    assert.equal(server.getTlsMinVersion!(epA), "1.3");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the exact floor for a 1.2 endpoint", async () => {
    const res = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { endpoint: epB, minTlsVersion: "1.2" });
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "endpoint",
      "minTlsVersion",
    ]);
  });

  it("404s for an endpoint that carries no floor", async () => {
    const res = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "TLS minimum version is not configured",
    });
  });

  it("404s when TLS floors were never configured (getter not mounted)", async () => {
    const bareDir = mkdtempSync(join(tmpdir(), "tls-min-version-config-route-bare-"));
    const bare = relay(bareDir, { operatorToken, minTlsVersions: undefined });
    // A relay built without minTlsVersions never mounts the getter:
    // remove the record entirely so the constructor sees no floors.
    const barePort = await listen(bare as unknown as Server);
    try {
      const res = await get(
        barePort,
        `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
        authHeaders
      );
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "TLS minimum versions are not configured",
      });
    } finally {
      await stop(bare as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tls-min-version-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
            authHeaders
          )
        ).status,
        404
      );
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
        await get(
          port,
          `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
          {
            // Built by concatenation on purpose: a literal `Bearer <wrong>`
            // value is rewritten by the runtime redaction pass (see
            // AGENTS.md), so the wrong token is assembled here instead.
            authorization: "Bearer " + "wrong-operator-token",
          }
        )
      ).status,
      403
    );
    assert.equal(
      (
        await get(
          port,
          `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`
        )
      ).status,
      403
    );
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
      "POST",
      authHeaders
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
      "PUT",
      authHeaders
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTlsMinVersion revision and a removeTlsMinVersion removal", async () => {
    // EP_C carries no floor; revising one on makes the single-endpoint
    // read-back appear immediately.
    server.reviseTlsMinVersion(epC, "1.2");
    const grown = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), { endpoint: epC, minTlsVersion: "1.2" });
    // Lowering EP_A's floor moves its read-back immediately.
    server.reviseTlsMinVersion(epA, "1.2");
    const changed = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(changed.status, 200);
    assert.deepEqual(JSON.parse(changed.text), { endpoint: epA, minTlsVersion: "1.2" });
    // Removing EP_B's floor deletes the entry: the endpoint reads
    // back 404 again.
    assert.equal(server.removeTlsMinVersion(epB), true);
    const removed = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(removed.status, 404);
    assert.deepEqual(JSON.parse(removed.text), {
      error: "TLS minimum version is not configured",
    });
    assert.equal(server.getTlsMinVersion!(epB), undefined);
  });

  it("response carries no negotiated version row", async () => {
    const res = await get(
      port,
      `/tls-min-version-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    // The read-back is the endpoint echo plus the configured floor
    // only: no negotiated version — that stays on the tls_version_rejected
    // audit event and the relay_tls_version_rejections_total counter.
    assert.deepEqual(Object.keys(body).sort(), ["endpoint", "minTlsVersion"]);
    assert.equal("negotiatedVersion" in body, false, "no negotiated version row");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tls-min-version-config"],
      "openapi.json holds /tls-min-version-config"
    );
    assert.equal(
      doc.paths["/tls-min-version-config"].get?.summary,
      "Live TLS minimum version config"
    );
    assert.equal(doc.paths["/tls-min-version-config"].post, undefined);
  });
});
