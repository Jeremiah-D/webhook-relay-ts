import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { DeadLetterRetentionOptions } from "../src/deadletter-retention.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "dead-letter-retention-config-route-relay-key";
const OPERATOR = "op-dead-letter-retention-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
const EP_A = "http://a.example/hook";
const EP_B = "http://b.example/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (no TTL / 60_000).
const RETENTION = {
  retentionMs: 3_600_000,
  sweepIntervalMs: 5000,
} as const;
const PER_ENDPOINT = {
  retentionMs: { [EP_A]: 1000, [EP_B]: 2000 },
  sweepIntervalMs: 5000,
} as const;
const SNAPSHOT_KEYS = ["retentionMs", "sweepIntervalMs"];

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
 * A relay with dead-letter retention on, unless `retention: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only, and no item is ever enqueued during the tests,
 * so no dead-letter entry ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    retention?: DeadLetterRetentionOptions | false;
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
    ...(opts.retention === false || opts.retention === undefined
      ? {}
      : { deadLetterRetention: opts.retention }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-542 GET /dead-letter-retention operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "dead-letter-retention-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      retention: { retentionMs: RETENTION.retentionMs, sweepIntervalMs: RETENTION.sweepIntervalMs },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dead-letter-retention");
    assert.ok(entry, "registry holds /dead-letter-retention");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/dead-letter-retention", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getDeadLetterRetention!());
    // The two snapshot fields verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.retentionMs, 3_600_000);
    assert.equal(body.sweepIntervalMs, 5000);
    // The response carries the TTL and interval only — no per-entry
    // dead-letter rows, no entry ids, no payloads.
    assert.ok(!("entries" in body), "response carries no dead-letter rows");
    assert.ok(!("id" in body), "response carries no entry id");
    assert.ok(!/deadLetteredAt/.test(res.text), "response carries no dead-letter timestamps");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("returns the per-endpoint record form verbatim", async () => {
    const recordDir = mkdtempSync(join(tmpdir(), "dead-letter-retention-config-route-record-"));
    const record = relay(recordDir, {
      operatorToken: OPERATOR,
      retention: {
        retentionMs: { ...PER_ENDPOINT.retentionMs },
        sweepIntervalMs: PER_ENDPOINT.sweepIntervalMs,
      },
    });
    const recordPort = await listen(record as unknown as Server);
    try {
      const res = await get(recordPort, "/dead-letter-retention", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(body, {
        retentionMs: { [EP_A]: 1000, [EP_B]: 2000 },
        sweepIntervalMs: 5000,
      });
      assert.deepEqual(body, record.getDeadLetterRetention!());
    } finally {
      await stop(record as unknown as Server);
    }
  });

  it("404s when dead-letter retention is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "dead-letter-retention-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, retention: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getDeadLetterRetention is only
      // mounted once retention is configured (startup, or the WR-449
      // enable), so an absent getter is the unconfigured signal.
      assert.equal(plain.getDeadLetterRetention, undefined);
      const res = await get(plainPort, "/dead-letter-retention", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "dead-letter retention is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "dead-letter-retention-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      retention: { retentionMs: RETENTION.retentionMs, sweepIntervalMs: RETENTION.sweepIntervalMs },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/dead-letter-retention", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541 route tests
    // assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/dead-letter-retention", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/dead-letter-retention")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/dead-letter-retention", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/dead-letter-retention", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a setDeadLetterRetention revision: new values", async () => {
    server.setDeadLetterRetention!({ retentionMs: 7_200_000, sweepIntervalMs: 9000 });
    const res = await get(port, "/dead-letter-retention", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(body.retentionMs, 7_200_000);
    assert.equal(body.sweepIntervalMs, 9000);
    assert.deepEqual(body, server.getDeadLetterRetention!());
  });

  it("becomes readable after the WR-449 enable (setDeadLetterRetention on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "dead-letter-retention-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, retention: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getDeadLetterRetention, undefined);
      assert.equal((await get(freshPort, "/dead-letter-retention", AUTH)).status, 404);
      // The WR-449 enable mounts the getter; retentionMs is mandatory
      // on enable, sweepIntervalMs defaults to 60 s.
      fresh.setDeadLetterRetention!({ retentionMs: 86_400_000 });
      assert.ok(fresh.getDeadLetterRetention);
      const res = await get(freshPort, "/dead-letter-retention", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.retentionMs, 86_400_000);
      assert.equal(body.sweepIntervalMs, 60_000);
      assert.deepEqual(body, fresh.getDeadLetterRetention!());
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
    assert.ok(doc.paths["/dead-letter-retention"], "openapi.json holds /dead-letter-retention");
    assert.equal(
      doc.paths["/dead-letter-retention"].get?.summary,
      "Live dead-letter retention config"
    );
    assert.equal(doc.paths["/dead-letter-retention"].post, undefined);
  });
});
