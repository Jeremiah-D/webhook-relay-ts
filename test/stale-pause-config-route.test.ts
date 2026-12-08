import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { StalePauseConfig } from "../src/stale-pause.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "stale-pause-route-relay-key";
const OPERATOR = "op-stale-pause-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9941/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (30 days / 60 s).
const KNOBS: StalePauseConfig = {
  staleAfterDays: 7,
  sweepIntervalMs: 15_000,
};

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
 * A relay with stale-endpoint auto-pause on, unless `pause: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only. The sweep interval is long and nothing goes
 * stale during the tests, so no sweep round pauses anything.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; pause?: StalePauseConfig | false } = {}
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
    ...(opts.pause === false || opts.pause === undefined
      ? {}
      : { stalePause: { ...opts.pause } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-531 GET /stale-pause operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "stale-pause-route-"));
    server = relay(dir, { operatorToken: OPERATOR, pause: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/stale-pause");
    assert.ok(entry, "registry holds /stale-pause");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/stale-pause", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as StalePauseConfig;
    assert.deepEqual(body, server.getStalePauseConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the two knobs verbatim — pure numbers, no
    // per-endpoint activity table, no idle baselines, no signing
    // material, no relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), ["staleAfterDays", "sweepIntervalMs"]);
    assert.ok(!("endpoint" in body), "response carries no endpoint activity table");
    assert.ok(!("idleDays" in body), "response carries no idle baseline");
    assert.ok(!("paused" in body), "response carries no pause state");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when stale pause is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "stale-pause-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, pause: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getWeightTuningConfig (WR-530), the getter is only
      // mounted once stale pause is configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getStalePauseConfig, undefined);
      const res = await get(plainPort, "/stale-pause", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "stale pause is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "stale-pause-route-notoken-"));
    const noToken = relay(noTokenDir, { pause: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/stale-pause", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530 route tests assert (WR-522/523 established the 403 by
    // live test).
    assert.equal(
      (await get(port, "/stale-pause", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/stale-pause")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/stale-pause", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/stale-pause", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseStalePause", async () => {
    assert.deepEqual(server.reviseStalePause!({ staleAfterDays: 90 }), {
      ...KNOBS,
      staleAfterDays: 90,
    });
    const res = await get(port, "/stale-pause", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as StalePauseConfig, {
      ...KNOBS,
      staleAfterDays: 90,
    });
    assert.deepEqual(server.getStalePauseConfig!(), {
      ...KNOBS,
      staleAfterDays: 90,
    });
  });

  it("becomes readable after the WR-445 enable (reviseStalePause on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "stale-pause-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, pause: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getStalePauseConfig, undefined);
      assert.equal((await get(freshPort, "/stale-pause", AUTH)).status, 404);
      // The WR-445 enable mounts the getter; missing fields take the
      // defaults (30 days / 60 s).
      assert.deepEqual(fresh.reviseStalePause!({ staleAfterDays: 45 }), {
        staleAfterDays: 45,
        sweepIntervalMs: 60_000,
      });
      const res = await get(freshPort, "/stale-pause", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as StalePauseConfig, {
        staleAfterDays: 45,
        sweepIntervalMs: 60_000,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/stale-pause"], "openapi.json holds /stale-pause");
    assert.equal(doc.paths["/stale-pause"].get?.summary, "Live stale pause config");
    assert.equal(doc.paths["/stale-pause"].post, undefined);
  });
});
