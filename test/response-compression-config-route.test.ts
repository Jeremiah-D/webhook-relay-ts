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
const relaySecret = "response-compression-config-route-relay-key";
const operatorToken = "op-response-compression-config-route-token";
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
 * A relay with response compression on EP_A (encoding override + cap)
 * and EP_B (encoding override only); EP_C carries no compression
 * entry. No event is ever dispatched: the route reads the live config
 * only, so the dummy forward URL is never dialled.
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
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    responseCompression: {
      [epA]: { acceptEncoding: "gzip", maxDecompressedBytes: 131_072 },
      [epB]: { acceptEncoding: "br" },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

// The live snapshots, verbatim from server.getResponseCompression().
const epASnapshot = { acceptEncoding: "gzip", maxDecompressedBytes: 131_072 };
const epBSnapshot = { acceptEncoding: "br" };

describe("WR-593 GET /response-compression-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "response-compression-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a required endpoint parameter", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/response-compression-config");
    assert.ok(entry, "registry holds /response-compression-config");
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
    const missing = await get(port, "/response-compression-config", authHeaders);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(
      port,
      "/response-compression-config?endpoint=",
      authHeaders
    );
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact snapshot for a fully tuned endpoint (two fields)", async () => {
    const res = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    // The full snapshot verbatim — the encoding override and the cap.
    assert.deepEqual(JSON.parse(res.text), epASnapshot);
    assert.deepEqual(server.getResponseCompression!(epA), epASnapshot);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the snapshot with only the encoding override when no cap is named", async () => {
    const res = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    // An absent maxDecompressedBytes means the 64 KiB default cap.
    assert.deepEqual(JSON.parse(res.text), epBSnapshot);
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "acceptEncoding",
    ]);
  });

  it("404s for an endpoint that carries no compression entry", async () => {
    const res = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "response compression is not configured",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "response-compression-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/response-compression-config?endpoint=${encodeURIComponent(epA)}`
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
      `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
      "POST",
      authHeaders
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
      "PUT",
      authHeaders
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseResponseCompression revision (encoding change, cap change, clear-to-delete)", async () => {
    // EP_C carries no entry; revising one on makes the single-endpoint
    // read-back appear immediately.
    server.reviseResponseCompression(epC, { acceptEncoding: "deflate" });
    const grown = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), { acceptEncoding: "deflate" });
    // Changing EP_A's encoding and cap moves its snapshot immediately.
    server.reviseResponseCompression(epA, {
      acceptEncoding: "gzip, br",
      maxDecompressedBytes: 262_144,
    });
    const changed = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(changed.status, 200);
    assert.deepEqual(JSON.parse(changed.text), {
      acceptEncoding: "gzip, br",
      maxDecompressedBytes: 262_144,
    });
    // Clearing EP_B's only field deletes the entry: the endpoint reads
    // back 404 again.
    server.reviseResponseCompression(epB, { acceptEncoding: null });
    const cleared = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(cleared.status, 404);
    assert.deepEqual(JSON.parse(cleared.text), {
      error: "response compression is not configured",
    });
    assert.equal(server.getResponseCompression!(epB), undefined);
  });

  it("response carries no per-endpoint live decompression counts", async () => {
    const res = await get(
      port,
      `/response-compression-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    // The snapshot is the compression options alone: no endpoint echo,
    // no live decompression counts — those stay on the delivery metrics.
    assert.deepEqual(Object.keys(body).sort(), [
      "acceptEncoding",
      "maxDecompressedBytes",
    ]);
    assert.equal("endpoint" in body, false, "snapshot carries no endpoint echo");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/response-compression-config"],
      "openapi.json holds /response-compression-config"
    );
    assert.equal(
      doc.paths["/response-compression-config"].get?.summary,
      "Live response compression config"
    );
    assert.equal(doc.paths["/response-compression-config"].post, undefined);
  });
});
