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
const relaySecret = "delivery-receipts-config-route-relay-key";
const operatorToken = "op-delivery-receipts-config-route-token";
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
 * A relay with delivery receipts configured (ring bound 500, journal
 * under `dir/receipts`, onDelivered set, onFailed cleared), unless
 * `receipts` is `false` and leaves receipts unconfigured, or
 * `receipts` is `"bare"` and configures a journal-less, callback-less
 * store. No delivery is ever dispatched: the route reads the live
 * config snapshot only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; receipts?: boolean | "bare" } = {}
): RelayServer {
  const receipts =
    opts.receipts === false
      ? undefined
      : opts.receipts === "bare"
        ? { maxEntries: 500 }
        : {
            maxEntries: 500,
            journalDir: join(dir, "receipts"),
            onDelivered: () => {},
          };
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
      ...(receipts === undefined ? {} : { deliveryReceipts: receipts }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-586 GET /delivery-receipts-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "delivery-receipts-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-receipts-config");
    assert.ok(entry, "registry holds /delivery-receipts-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact four-field config snapshot for a configured relay (verbatim)", async () => {
    const res = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(res.status, 200);
    // The snapshot is the live config verbatim — the ring bound, the
    // journal directory, and per-callback presence ('set' / 'cleared'),
    // never a function body. Same four fields the WR-471 enable audits
    // as `current`.
    assert.deepEqual(JSON.parse(res.text), {
      maxEntries: 500,
      journalDir: join(dir, "receipts"),
      onDelivered: "set",
      onFailed: "cleared",
    });
    assert.deepEqual(server.getDeliveryReceiptsConfig!(), {
      maxEntries: 500,
      journalDir: join(dir, "receipts"),
      onDelivered: "set",
      onFailed: "cleared",
    });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-receipt rows", async () => {
    const res = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [
      "journalDir",
      "maxEntries",
      "onDelivered",
      "onFailed",
    ]);
    // Per-receipt log rows live on getDeliveryReceipts /
    // exportDeliveryReceipts, not on this config read-back.
    for (const field of ["deliveryId", "endpoint", "outcome", "dropped", "stored"]) {
      assert.ok(!(field in snapshot), `snapshot carries no ${field} field`);
    }
    assert.ok(!res.text.includes("deliveryId"), "response carries no receipt rows");
  });

  it("reads journalDir null and both callbacks cleared for a journal-less store", async () => {
    const bareDir = mkdtempSync(join(tmpdir(), "delivery-receipts-config-route-bare-"));
    const bare = relay(bareDir, { operatorToken, receipts: "bare" });
    const barePort = await listen(bare as unknown as Server);
    try {
      const res = await get(barePort, "/delivery-receipts-config", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        maxEntries: 500,
        journalDir: null,
        onDelivered: "cleared",
        onFailed: "cleared",
      });
    } finally {
      await stop(bare as unknown as Server);
    }
  });

  it("404s when delivery receipts are not configured", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "delivery-receipts-config-route-off-"));
    const off = relay(offDir, { operatorToken, receipts: false });
    const offPort = await listen(off as unknown as Server);
    try {
      const res = await get(offPort, "/delivery-receipts-config", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "delivery receipts are not configured",
      });
      assert.equal(off.getDeliveryReceiptsConfig!(), undefined);
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "delivery-receipts-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/delivery-receipts-config", authHeaders)).status, 404);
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
        await get(port, "/delivery-receipts-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "op-wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/delivery-receipts-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/delivery-receipts-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/delivery-receipts-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows the WR-467/468/469 revisions (bound, journal dir, callback presence)", async () => {
    // Revising the ring bound moves the read-back immediately.
    server.reviseDeliveryReceiptMaxEntries!(750);
    const widened = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(widened.status, 200);
    assert.deepEqual(JSON.parse(widened.text), {
      maxEntries: 750,
      journalDir: join(dir, "receipts"),
      onDelivered: "set",
      onFailed: "cleared",
    });
    // Revising the journal directory moves just that field.
    const movedDir = join(dir, "receipts-moved");
    server.reviseDeliveryReceiptJournalDir!(movedDir);
    const moved = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(moved.status, 200);
    assert.deepEqual(JSON.parse(moved.text), {
      maxEntries: 750,
      journalDir: movedDir,
      onDelivered: "set",
      onFailed: "cleared",
    });
    // Setting the failed hook flips its presence to 'set'; clearing
    // the delivered hook flips it back to 'cleared'.
    server.reviseDeliveryReceiptCallbacks!({ onFailed: () => {} });
    const failedSet = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(failedSet.status, 200);
    assert.deepEqual(JSON.parse(failedSet.text), {
      maxEntries: 750,
      journalDir: movedDir,
      onDelivered: "set",
      onFailed: "set",
    });
    server.reviseDeliveryReceiptCallbacks!({ onDelivered: null });
    const deliveredCleared = await get(port, "/delivery-receipts-config", authHeaders);
    assert.equal(deliveredCleared.status, 200);
    assert.deepEqual(JSON.parse(deliveredCleared.text), {
      maxEntries: 750,
      journalDir: movedDir,
      onDelivered: "cleared",
      onFailed: "set",
    });
  });

  it("follows a live WR-471 enable (unconfigured relay reads back after enabling)", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "delivery-receipts-config-route-enable-"));
    const off = relay(offDir, { operatorToken, receipts: false });
    const offPort = await listen(off as unknown as Server);
    try {
      assert.equal((await get(offPort, "/delivery-receipts-config", authHeaders)).status, 404);
      off.enableDeliveryReceipts!({ maxEntries: 250 });
      const enabled = await get(offPort, "/delivery-receipts-config", authHeaders);
      assert.equal(enabled.status, 200);
      assert.deepEqual(JSON.parse(enabled.text), {
        maxEntries: 250,
        journalDir: null,
        onDelivered: "cleared",
        onFailed: "cleared",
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
    assert.ok(doc.paths["/delivery-receipts-config"], "openapi.json holds /delivery-receipts-config");
    assert.equal(
      doc.paths["/delivery-receipts-config"].get?.summary,
      "Live delivery receipts config"
    );
    assert.equal(doc.paths["/delivery-receipts-config"].post, undefined);
  });
});
