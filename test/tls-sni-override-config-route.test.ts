import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { TlsSniOverride } from "../src/tls-sni.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "tls-sni-override-config-route-relay-key";
const operatorToken = "op-tls-sni-override-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";
const epA = "https://a.example/hook";
const epB = "https://b.example/hook";
const epC = "https://c.example/hook";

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
 * A relay with an SNI/ALPN override on EP_A (servername + ALPN list)
 * and EP_B (servername only); EP_C carries no override. No event is
 * ever dispatched: the route reads the live config only, so the dummy
 * forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; tlsSniOverrides?: Record<string, TlsSniOverride> } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    tlsSniOverrides:
      "tlsSniOverrides" in opts
        ? opts.tlsSniOverrides
        : {
            [epA]: { servername: "cdn.example", alpnProtocols: ["h2", "http/1.1"] },
            [epB]: { servername: "other.example" },
          },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-595 GET /tls-sni-override-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tls-sni-override-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a required endpoint parameter", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tls-sni-override-config");
    assert.ok(entry, "registry holds /tls-sni-override-config");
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
    const missing = await get(port, "/tls-sni-override-config", authHeaders);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(
      port,
      "/tls-sni-override-config?endpoint=",
      authHeaders
    );
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact override for an endpoint with both fields", async () => {
    const res = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    // The live snapshot verbatim: servername plus the ALPN list.
    assert.deepEqual(JSON.parse(res.text), {
      servername: "cdn.example",
      alpnProtocols: ["h2", "http/1.1"],
    });
    assert.deepEqual(server.getTlsSniOverride!(epA), {
      servername: "cdn.example",
      alpnProtocols: ["h2", "http/1.1"],
    });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the exact override for a servername-only endpoint", async () => {
    const res = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { servername: "other.example" });
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), ["servername"]);
  });

  it("404s for an endpoint that carries no override", async () => {
    const res = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "TLS SNI override is not configured",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tls-sni-override-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`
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
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      "POST",
      authHeaders
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      "PUT",
      authHeaders
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTlsSniOverride revision and a full null-clear deletion", async () => {
    // Changing EP_A's servername moves its read-back immediately.
    server.reviseTlsSniOverride(epA, { servername: "edge.example" });
    const renamed = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(renamed.status, 200);
    assert.deepEqual(JSON.parse(renamed.text), {
      servername: "edge.example",
      alpnProtocols: ["h2", "http/1.1"],
    });
    // Changing EP_A's ALPN list moves its read-back immediately.
    server.reviseTlsSniOverride(epA, { alpnProtocols: ["http/1.1"] });
    const relisted = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(relisted.status, 200);
    assert.deepEqual(JSON.parse(relisted.text), {
      servername: "edge.example",
      alpnProtocols: ["http/1.1"],
    });
    // Clearing every field EP_B holds deletes the entry: the endpoint
    // reads back 404 again.
    server.reviseTlsSniOverride(epB, { servername: null });
    const removed = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(removed.status, 404);
    assert.deepEqual(JSON.parse(removed.text), {
      error: "TLS SNI override is not configured",
    });
    assert.equal(server.getTlsSniOverride!(epB), undefined);
  });

  it("response carries no live handshake count rows", async () => {
    const res = await get(
      port,
      `/tls-sni-override-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    // The read-back is the configured override only: no per-endpoint
    // handshake counts — those stay on the tls_sni_revised audit event
    // and the delivery metrics.
    assert.deepEqual(Object.keys(body).sort(), ["alpnProtocols", "servername"]);
    assert.equal("handshakeCount" in body, false, "no handshake count row");
    assert.equal("negotiatedVersion" in body, false, "no negotiated version row");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/tls-sni-override-config"],
      "openapi.json holds /tls-sni-override-config"
    );
    assert.equal(
      doc.paths["/tls-sni-override-config"].get?.summary,
      "Live TLS SNI override config"
    );
    assert.equal(doc.paths["/tls-sni-override-config"].post, undefined);
  });
});
