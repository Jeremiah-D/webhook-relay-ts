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
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "sender-reputation-config-route-relay-key";
const OPERATOR = "op-sender-reputation-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults.
const REPUTATION = {
  halfLifeMs: 300_000,
  lowThreshold: 30,
  highThreshold: 80,
  verifyFailurePenalty: 15,
  rateLimitPenalty: 3,
  schemaViolationPenalty: 7,
} as const;
const SNAPSHOT_KEYS = [
  "halfLifeMs",
  "highThreshold",
  "lowThreshold",
  "rateLimitPenalty",
  "schemaViolationPenalty",
  "verifyFailurePenalty",
];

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
 * A relay with sender reputation on, unless `reputation: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only, and no sender is ever scored during the tests,
 * so no per-sender score row ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    reputation?:
      | {
          halfLifeMs: number;
          lowThreshold: number;
          highThreshold: number;
          verifyFailurePenalty: number;
          rateLimitPenalty: number;
          schemaViolationPenalty: number;
        }
      | false;
  } = {}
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
    },
    ...(opts.reputation === false || opts.reputation === undefined
      ? {}
      : { senderReputation: opts.reputation }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-544 GET /sender-reputation-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "sender-reputation-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      reputation: {
        halfLifeMs: REPUTATION.halfLifeMs,
        lowThreshold: REPUTATION.lowThreshold,
        highThreshold: REPUTATION.highThreshold,
        verifyFailurePenalty: REPUTATION.verifyFailurePenalty,
        rateLimitPenalty: REPUTATION.rateLimitPenalty,
        schemaViolationPenalty: REPUTATION.schemaViolationPenalty,
      },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/sender-reputation-config");
    assert.ok(entry, "registry holds /sender-reputation-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/sender-reputation-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getSenderReputationConfig!());
    // The six knobs verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.halfLifeMs, 300_000);
    assert.equal(body.lowThreshold, 30);
    assert.equal(body.highThreshold, 80);
    assert.equal(body.verifyFailurePenalty, 15);
    assert.equal(body.rateLimitPenalty, 3);
    assert.equal(body.schemaViolationPenalty, 7);
    // The response carries the six knobs only — no per-sender score
    // rows, no degraded-sender list, no endpoint URLs.
    assert.ok(!("scores" in body), "response carries no per-sender score rows");
    assert.ok(!("senders" in body), "response carries no per-sender rows");
    assert.ok(!("degraded" in body), "response carries no degraded-sender rows");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when sender reputation is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "sender-reputation-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, reputation: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getSenderReputationConfig is
      // only mounted once sender reputation is configured (startup,
      // or the WR-480 `reviseSenderReputation` enable), so an absent
      // getter is the unconfigured signal.
      assert.equal(plain.getSenderReputationConfig, undefined);
      const res = await get(plainPort, "/sender-reputation-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "sender reputation is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "sender-reputation-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      reputation: {
        halfLifeMs: REPUTATION.halfLifeMs,
        lowThreshold: REPUTATION.lowThreshold,
        highThreshold: REPUTATION.highThreshold,
        verifyFailurePenalty: REPUTATION.verifyFailurePenalty,
        rateLimitPenalty: REPUTATION.rateLimitPenalty,
        schemaViolationPenalty: REPUTATION.schemaViolationPenalty,
      },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/sender-reputation-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543 route
    // tests assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/sender-reputation-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/sender-reputation-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/sender-reputation-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/sender-reputation-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseSenderReputation revision: new values", async () => {
    server.reviseSenderReputation!({ halfLifeMs: 120_000, lowThreshold: 25 });
    const res = await get(port, "/sender-reputation-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(body.halfLifeMs, 120_000);
    assert.equal(body.lowThreshold, 25);
    // Untouched knobs keep their live values.
    assert.equal(body.highThreshold, 80);
    assert.equal(body.verifyFailurePenalty, 15);
    assert.deepEqual(body, server.getSenderReputationConfig!());
  });

  it("becomes readable after the WR-480 enable (reviseSenderReputation on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "sender-reputation-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, reputation: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getSenderReputationConfig, undefined);
      assert.equal((await get(freshPort, "/sender-reputation-config", AUTH)).status, 404);
      // The WR-480 enable mounts the getter; the patch is partial, so
      // the untouched knobs read the construction defaults.
      fresh.reviseSenderReputation!({ halfLifeMs: 120_000 });
      assert.ok(fresh.getSenderReputationConfig);
      const res = await get(freshPort, "/sender-reputation-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.halfLifeMs, 120_000);
      assert.equal(body.lowThreshold, 40);
      assert.equal(body.highThreshold, 70);
      assert.equal(body.verifyFailurePenalty, 25);
      assert.equal(body.rateLimitPenalty, 5);
      assert.equal(body.schemaViolationPenalty, 10);
      assert.deepEqual(body, fresh.getSenderReputationConfig!());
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
    assert.ok(doc.paths["/sender-reputation-config"], "openapi.json holds /sender-reputation-config");
    assert.equal(
      doc.paths["/sender-reputation-config"].get?.summary,
      "Live sender reputation config"
    );
    assert.equal(doc.paths["/sender-reputation-config"].post, undefined);
  });
});
