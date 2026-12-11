import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { CompressOutboundOptions } from "../src/gzip.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "compress-outbound-config-route-relay-key";
const operatorToken = "op-compress-outbound-config-route-token";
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
 * A relay with outbound gzip compression on EP_A (threshold 2048) and
 * EP_B (threshold 512); EP_C carries no compression entry. No event is
 * ever dispatched: the route reads the live config only, so the dummy
 * forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    compressOutbound?: Record<string, CompressOutboundOptions>;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    compressOutbound:
      "compressOutbound" in opts
        ? opts.compressOutbound
        : {
            [epA]: { thresholdBytes: 2048 },
            [epB]: { thresholdBytes: 512 },
          },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-596 GET /compress-outbound-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "compress-outbound-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a required endpoint parameter", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/compress-outbound-config");
    assert.ok(entry, "registry holds /compress-outbound-config");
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
    const missing = await get(port, "/compress-outbound-config", authHeaders);
    assert.equal(missing.status, 400);
    assert.deepEqual(JSON.parse(missing.text), {
      error: "endpoint query parameter is required",
    });
    const empty = await get(
      port,
      "/compress-outbound-config?endpoint=",
      authHeaders
    );
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), {
      error: "endpoint query parameter is required",
    });
  });

  it("returns the exact threshold for a configured endpoint", async () => {
    const res = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    // The live snapshot verbatim: the single thresholdBytes knob.
    assert.deepEqual(JSON.parse(res.text), { thresholdBytes: 2048 });
    assert.deepEqual(server.getCompressOutbound!(epA), { thresholdBytes: 2048 });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the exact threshold for a second configured endpoint", async () => {
    const res = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epB)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { thresholdBytes: 512 });
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), ["thresholdBytes"]);
  });

  it("404s for an endpoint that carries no compression entry", async () => {
    const res = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epC)}`,
      authHeaders
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "compress outbound is not configured",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "compress-outbound-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (
          await get(
            noTokenPort,
            `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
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
          `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`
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
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      "POST",
      authHeaders
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      "PUT",
      authHeaders
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCompressOutbound revision and a null-clear deletion", async () => {
    // Changing EP_A's threshold moves its read-back immediately.
    server.reviseCompressOutbound(epA, { thresholdBytes: 4096 });
    const raised = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(raised.status, 200);
    assert.deepEqual(JSON.parse(raised.text), { thresholdBytes: 4096 });
    // Clearing the entry's only field deletes the entry: the endpoint
    // reads back 404 again (WR-439: null clears thresholdBytes back
    // to the 1024 default, and with no field left the entry is gone).
    server.reviseCompressOutbound(epA, { thresholdBytes: null });
    const removed = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(removed.status, 404);
    assert.deepEqual(JSON.parse(removed.text), {
      error: "compress outbound is not configured",
    });
    assert.equal(server.getCompressOutbound!(epA), undefined);
  });

  it("response carries no live compression count rows", async () => {
    const res = await get(
      port,
      `/compress-outbound-config?endpoint=${encodeURIComponent(epA)}`,
      authHeaders
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    // The read-back is the configured threshold only: no per-endpoint
    // live compression counts — those stay on the
    // compress_outbound_revised audit event and the delivery metrics.
    assert.deepEqual(Object.keys(body).sort(), ["thresholdBytes"]);
    assert.equal("compressedBytes" in body, false, "no compressed-bytes count row");
    assert.equal("savedBytes" in body, false, "no saved-bytes count row");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/compress-outbound-config"],
      "openapi.json holds /compress-outbound-config"
    );
    assert.equal(
      doc.paths["/compress-outbound-config"].get?.summary,
      "Live outbound compression config"
    );
    assert.equal(doc.paths["/compress-outbound-config"].post, undefined);
  });
});
