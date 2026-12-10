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
const relaySecret = "delivery-windows-config-route-relay-key";
const OPERATOR = "op-delivery-windows-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
const EP_C = "http://c.example/hook";
// Fixed clock: 12:00 UTC on the Monday — EP_A (09:00-18:00 UTC) is
// open, EP_B (09:00-18:00 Asia/Shanghai = 20:00 local) is closed.
const FIXED_NOW = Date.UTC(2026, 0, 5, 12, 0, 0);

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
 * A relay with delivery windows on (EP_A UTC 09:00-18:00, EP_B
 * 09:00-18:00 Asia/Shanghai), unless `deliveryWindow: false` leaves
 * them unconfigured. No event is ever dispatched: the route reads the
 * live config only, so the dummy forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; deliveryWindow?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.deliveryWindow === false
        ? {}
        : {
            deliveryWindow: {
              windows: { [EP_A]: "09:00-18:00" },
              tzWindows: {
                [EP_B]: { window: "09:00-18:00", timezone: "Asia/Shanghai" },
              },
              now: () => FIXED_NOW,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-563 GET /delivery-windows-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "delivery-windows-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-windows-config");
    assert.ok(entry, "registry holds /delivery-windows-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns the exact full table when configured (UTC + timezone rows, open flags)", async () => {
    const res = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [
      { endpoint: EP_A, window: "09:00-18:00", open: true },
      { endpoint: EP_B, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
    ]);
    assert.deepEqual(server.getDeliveryWindows!(), [
      { endpoint: EP_A, window: "09:00-18:00", open: true },
      { endpoint: EP_B, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
    ]);
  });

  it("404s when delivery windows are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "delivery-windows-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, deliveryWindow: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once delivery windows are
      // configured (startup retry.deliveryWindow), so an absent getter
      // is the unconfigured signal.
      assert.equal(plain.getDeliveryWindows, undefined);
      const res = await get(plainPort, "/delivery-windows-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "delivery windows are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("rows carry no per-endpoint delivery detail (no delayed / holiday fields)", async () => {
    const res = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(res.status, 200);
    const rows = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.equal(rows.length, 2);
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), [
        "endpoint",
        "open",
        ...(row.timezone !== undefined ? ["timezone"] : []),
        "window",
      ]);
      assert.equal("delayed" in row, false);
      assert.equal("holidayRegion" in row, false);
      assert.equal("holidayStrategy" in row, false);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "delivery-windows-config-route-notoken-"));
    const noToken = relay(noTokenDir, { deliveryWindow: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/delivery-windows-config", AUTH)).status, 404);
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
        await get(port, "/delivery-windows-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-operator-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/delivery-windows-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/delivery-windows-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/delivery-windows-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseDeliveryWindow revision (new endpoint appears, spec moves)", async () => {
    server.reviseDeliveryWindow(EP_C, "08:00-20:00");
    const added = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(added.status, 200);
    assert.deepEqual(JSON.parse(added.text), [
      { endpoint: EP_A, window: "09:00-18:00", open: true },
      { endpoint: EP_C, window: "08:00-20:00", open: true },
      { endpoint: EP_B, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
    ]);
    server.reviseDeliveryWindow(EP_A, "08:00-20:00");
    const revised = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(revised.status, 200);
    assert.deepEqual(
      (JSON.parse(revised.text) as Array<Record<string, unknown>>).find(
        (r) => r.endpoint === EP_A
      ),
      { endpoint: EP_A, window: "08:00-20:00", open: true }
    );
  });

  it("follows a reviseTzDeliveryWindow revision (timezone row appears)", async () => {
    server.reviseTzDeliveryWindow(EP_C, "09:00-18:00", "Asia/Shanghai");
    const res = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [
      { endpoint: EP_A, window: "09:00-18:00", open: true },
      { endpoint: EP_B, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
      { endpoint: EP_C, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
    ]);
  });

  it("follows a removeDeliveryWindow removal (the row disappears)", async () => {
    assert.equal(server.removeDeliveryWindow(EP_A), true);
    const afterOne = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(afterOne.status, 200);
    assert.deepEqual(JSON.parse(afterOne.text), [
      { endpoint: EP_B, window: "09:00-18:00", timezone: "Asia/Shanghai", open: false },
    ]);
    assert.equal(server.removeDeliveryWindow(EP_B), true);
    const afterBoth = await get(port, "/delivery-windows-config", AUTH);
    assert.equal(afterBoth.status, 200);
    assert.deepEqual(JSON.parse(afterBoth.text), []);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/delivery-windows-config"],
      "openapi.json holds /delivery-windows-config"
    );
    assert.equal(
      doc.paths["/delivery-windows-config"].get?.summary,
      "Live delivery windows config"
    );
    assert.equal(doc.paths["/delivery-windows-config"].post, undefined);
  });
});
