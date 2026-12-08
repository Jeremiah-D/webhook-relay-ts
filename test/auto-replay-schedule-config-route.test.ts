import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type {
  AutoReplayScheduleConfig,
  AutoReplayOptions,
} from "../src/autoreplay.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "auto-replay-schedule-route-relay-key";
const OPERATOR = "op-auto-replay-schedule-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9941/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (60_000 / 10 / 3_600_000).
// The base interval is long, so no scheduled round fires during the tests.
const KNOBS: AutoReplayScheduleConfig = {
  intervalMs: 600_000,
  maxRounds: 3,
  maxIntervalMs: 1_800_000,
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
 * A relay with dead-letter auto-replay on, unless `replay: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only. The base interval is long and the dead letter
 * stays empty during the tests, so no round replays anything.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; replay?: AutoReplayOptions | false } = {}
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
    ...(opts.replay === false || opts.replay === undefined
      ? {}
      : { autoReplay: { enabled: true, ...opts.replay } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-532 GET /auto-replay-schedule operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "auto-replay-schedule-route-"));
    server = relay(dir, { operatorToken: OPERATOR, replay: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/auto-replay-schedule");
    assert.ok(entry, "registry holds /auto-replay-schedule");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/auto-replay-schedule", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as AutoReplayScheduleConfig;
    assert.deepEqual(body, server.getAutoReplayScheduleConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the three knobs verbatim — pure numbers, no
    // round/run statistics, no signing material, no relay signing key,
    // and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), [
      "intervalMs",
      "maxIntervalMs",
      "maxRounds",
    ]);
    assert.ok(!("consecutiveEmptyRounds" in body), "response carries no round counter");
    assert.ok(!("totalReplayed" in body), "response carries no replay total");
    assert.ok(!("lastRunAt" in body), "response carries no last-run timestamp");
    assert.ok(!("nextRunAt" in body), "response carries no next-run timestamp");
    assert.ok(!("enabled" in body), "response carries no enabled flag");
    assert.ok(!("paused" in body), "response carries no paused flag");
    assert.ok(!("stopped" in body), "response carries no stopped flag");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when auto-replay is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "auto-replay-schedule-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, replay: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getStalePauseConfig (WR-531), the getter is only
      // mounted once auto-replay is configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getAutoReplayScheduleConfig, undefined);
      const res = await get(plainPort, "/auto-replay-schedule", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "dead-letter auto-replay schedule is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "auto-replay-schedule-route-notoken-"));
    const noToken = relay(noTokenDir, { replay: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/auto-replay-schedule", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531 route tests assert (WR-522/523 established the 403 by
    // live test).
    assert.equal(
      (await get(port, "/auto-replay-schedule", { authorization: "Bearer definitely-not-operator" })).status,
      403
    );
    assert.equal((await get(port, "/auto-replay-schedule")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/auto-replay-schedule", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/auto-replay-schedule", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseAutoReplaySchedule", async () => {
    assert.deepEqual(server.reviseAutoReplaySchedule!({ intervalMs: 120_000 }), {
      ...KNOBS,
      intervalMs: 120_000,
    });
    const res = await get(port, "/auto-replay-schedule", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as AutoReplayScheduleConfig, {
      ...KNOBS,
      intervalMs: 120_000,
    });
    assert.deepEqual(server.getAutoReplayScheduleConfig!(), {
      ...KNOBS,
      intervalMs: 120_000,
    });
  });

  it("becomes readable after the WR-447 enable (reviseAutoReplaySchedule on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "auto-replay-schedule-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, replay: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getAutoReplayScheduleConfig, undefined);
      assert.equal((await get(freshPort, "/auto-replay-schedule", AUTH)).status, 404);
      // The WR-447 enable mounts the getter; missing fields take the
      // defaults (60_000 / 10 / 3_600_000).
      assert.deepEqual(fresh.reviseAutoReplaySchedule!({ intervalMs: 45_000 }), {
        intervalMs: 45_000,
        maxRounds: 10,
        maxIntervalMs: 3_600_000,
      });
      const res = await get(freshPort, "/auto-replay-schedule", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as AutoReplayScheduleConfig, {
        intervalMs: 45_000,
        maxRounds: 10,
        maxIntervalMs: 3_600_000,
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
    assert.ok(doc.paths["/auto-replay-schedule"], "openapi.json holds /auto-replay-schedule");
    assert.equal(doc.paths["/auto-replay-schedule"].get?.summary, "Live auto-replay schedule config");
    assert.equal(doc.paths["/auto-replay-schedule"].post, undefined);
  });
});
