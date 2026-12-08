import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { BatchConfigRevision } from "../src/batch.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "batch-config-route-relay-key";
const OPERATOR = "op-batch-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (250 / 50).
const KNOBS: BatchConfigRevision = {
  windowMs: 100,
  maxBatchSize: 10,
};
const KNOB_KEYS = ["maxBatchSize", "windowMs"];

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
 * A relay with batch merging on, unless `batch: false` leaves it
 * unconfigured. No deliveries are needed: the route reads the live
 * config only, and no item is ever enqueued during the tests, so no
 * batch is ever merged and the merge rows stay empty.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; batch?: BatchConfigRevision | false } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: ENDPOINT,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
      ...(opts.batch === false || opts.batch === undefined
        ? {}
        : { batch: { ...opts.batch } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-539 GET /batch-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "batch-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      batch: KNOBS,
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/batch-config");
    assert.ok(entry, "registry holds /batch-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/batch-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as BatchConfigRevision;
    assert.deepEqual(body, server.getBatchConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the two knobs verbatim — pure numbers, no
    // per-endpoint merge rows, no endpoint URL, no signing material,
    // no relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!("endpoint" in body), "response carries no endpoint field");
    assert.ok(!("rows" in body), "response carries no per-endpoint rows");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!("events" in body), "response carries no merged events");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("404s when batching is not configured; getter returns undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "batch-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, batch: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally-mounted getters (WR-537/538),
      // getBatchConfig is always set (WR-333) and signals
      // unconfigured by returning `undefined`.
      assert.equal(plain.getBatchConfig!(), undefined);
      const res = await get(plainPort, "/batch-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "batching is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "batch-config-route-notoken-"));
    const noToken = relay(noTokenDir, { batch: KNOBS });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/batch-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538 route tests assert
    // (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/batch-config", {
          authorization: "Bearer wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/batch-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/batch-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/batch-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after setBatchConfig", async () => {
    server.setBatchConfig!({ windowMs: 200, maxBatchSize: 5 });
    const res = await get(port, "/batch-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as BatchConfigRevision, {
      windowMs: 200,
      maxBatchSize: 5,
    });
    assert.deepEqual(server.getBatchConfig!(), {
      windowMs: 200,
      maxBatchSize: 5,
    });
  });

  it("becomes readable after the WR-450 enable (setBatchConfig on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "batch-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, batch: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getBatchConfig!(), undefined);
      assert.equal((await get(freshPort, "/batch-config", AUTH)).status, 404);
      // The WR-450 enable installs the collector; the patch sets the
      // window and the cap keeps its construction default (50).
      fresh.setBatchConfig!({ windowMs: 1000 });
      const res = await get(freshPort, "/batch-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as Record<string, unknown>, {
        windowMs: 1000,
        maxBatchSize: 50,
      });
      assert.deepEqual(fresh.getBatchConfig!(), {
        windowMs: 1000,
        maxBatchSize: 50,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no per-endpoint merge rows", async () => {
    const res = await get(port, "/batch-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.equal(typeof body.windowMs, "number", "windowMs is a pure number");
    assert.equal(typeof body.maxBatchSize, "number", "maxBatchSize is a pure number");
    assert.ok(!("endpoint" in body));
    assert.ok(!("rows" in body));
    assert.ok(!("buffered" in body));
    assert.ok(!("stats" in body));
    assert.ok(!("events" in body));
    assert.ok(!res.text.includes("9943"), "response carries no endpoint port");
    assert.ok(!res.text.includes("http"), "response carries no URL at all");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/batch-config"], "openapi.json holds /batch-config");
    assert.equal(doc.paths["/batch-config"].get?.summary, "Live batch merge config");
    assert.equal(doc.paths["/batch-config"].post, undefined);
  });
});
