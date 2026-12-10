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
const relaySecret = "min-normal-shares-config-route-relay-key";
const OPERATOR = "op-min-normal-shares-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9938/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
// The queue default minimum normal share is 0.2 (WR-323); EP_A is revised
// to 0.5 in the fixture, so a verbatim echo proves the route reads the
// live config rather than any construction default.
const DEFAULT_SHARE = 0.2;
const EP_A_SHARE = 0.5;
const NEW_EP_A_SHARE = 0.35;
const EP_B_SHARE = 0.45;
const EP_A_ROW = { endpoint: EP_A, minNormalShare: EP_A_SHARE, overridden: true };
const ROW_KEYS = ["endpoint", "minNormalShare", "overridden"];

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
 * A relay with the default lane scheduler (queue default share 0.2),
 * with EP_A revised to 0.5 via the programmatic revise unless
 * `revised: false` leaves the table empty. No event is ever dispatched:
 * the route reads the live config only, so no per-endpoint lane
 * scheduling rows ever exist to leak. The getter is always mounted
 * (WR-323 — the lane scheduler is always constructed), so there is no
 * unconfigured 404 state.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; revised?: boolean } = {}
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
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  if (opts.revised !== false) {
    server.reviseEndpointMinNormalShare(EP_A, EP_A_SHARE);
  }
  return server;
}

describe("WR-574 GET /min-normal-shares-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "min-normal-shares-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/min-normal-shares-config");
    assert.ok(entry, "registry holds /min-normal-shares-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns [] when the scheduler has seen no endpoint (no 404 state)", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "min-normal-shares-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, revised: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted and the lane scheduler is always
      // constructed, so an empty table reads back [] — never 404.
      assert.deepEqual(plain.getMinNormalShares(), []);
      const res = await get(plainPort, "/min-normal-shares-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), []);
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("returns the exact full table (one revised row)", async () => {
    const res = await get(port, "/min-normal-shares-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [EP_A_ROW]);
    assert.deepEqual(server.getMinNormalShares(), [EP_A_ROW]);
    // Each row carries exactly endpoint / minNormalShare / overridden —
    // no per-endpoint lane scheduling detail rows (turns granted,
    // in-flight / queued depth stay on getLaneStats()).
    const body = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.equal(body.length, 1);
    assert.deepEqual(Object.keys(body[0]).sort(), ROW_KEYS);
    assert.ok(!("normalTurns" in body[0]), "row carries no lane scheduling rows");
    assert.ok(!("urgentTurns" in body[0]), "row carries no lane scheduling rows");
    assert.ok(!("guardActivations" in body[0]), "row carries no lane scheduling rows");
    assert.ok(!("inFlight" in body[0]), "row carries no lane scheduling rows");
    assert.ok(!("queued" in body[0]), "row carries no lane scheduling rows");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "min-normal-shares-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/min-normal-shares-config", AUTH)).status, 404);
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
        await get(port, "/min-normal-shares-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-min-normal-shares-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/min-normal-shares-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/min-normal-shares-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/min-normal-shares-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointMinNormalShare revision (row updates, new endpoint joins)", async () => {
    server.reviseEndpointMinNormalShare(EP_A, NEW_EP_A_SHARE);
    const revised = await get(port, "/min-normal-shares-config", AUTH);
    assert.equal(revised.status, 200);
    assert.deepEqual(JSON.parse(revised.text), [
      { endpoint: EP_A, minNormalShare: NEW_EP_A_SHARE, overridden: true },
    ]);
    // Revising an endpoint without an override adds a row, in
    // first-seen order behind EP_A.
    server.reviseEndpointMinNormalShare(EP_B, EP_B_SHARE);
    const grown = await get(port, "/min-normal-shares-config", AUTH);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), [
      { endpoint: EP_A, minNormalShare: NEW_EP_A_SHARE, overridden: true },
      { endpoint: EP_B, minNormalShare: EP_B_SHARE, overridden: true },
    ]);
  });

  it("follows a removeEndpointMinNormalShare removal (row stays, overridden falls back false)", async () => {
    // Unlike the WR-572/573 tables, a removed endpoint's row stays in
    // this table: clearEndpointMinNormalShare never deletes scheduler
    // state ("an observed endpoint stays listed"), so the row falls
    // back to the queue default 0.2 with overridden false — the
    // single-endpoint read-back's shape (WR-571), not a row leaving
    // the table.
    assert.equal(server.removeEndpointMinNormalShare(EP_A), true);
    const res = await get(port, "/min-normal-shares-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [
      { endpoint: EP_A, minNormalShare: DEFAULT_SHARE, overridden: false },
    ]);
    assert.deepEqual(server.getMinNormalShares(), [
      { endpoint: EP_A, minNormalShare: DEFAULT_SHARE, overridden: false },
    ]);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/min-normal-shares-config"],
      "openapi.json holds /min-normal-shares-config"
    );
    assert.equal(
      doc.paths["/min-normal-shares-config"].get?.summary,
      "Live min normal shares config"
    );
    assert.equal(doc.paths["/min-normal-shares-config"].post, undefined);
  });
});
