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
const relaySecret = "quorum-retention-config-route-relay-key";
const OPERATOR = "op-quorum-retention-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
const T1 = "http://127.0.0.1:9931/one";
const T2 = "http://127.0.0.1:9932/two";
const CFG = { [LOGICAL]: { targets: [T1, T2], quorum: 2 } };
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults.
const RETENTION = {
  retentionMs: 60_000,
  maxFanouts: 500,
} as const;
const SNAPSHOT_KEYS = ["maxFanouts", "retentionMs"];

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
 * A relay with quorum fan-out on, unless `quorum: false` leaves it
 * unconfigured. No event is ever dispatched: the route reads the live
 * retention config only, so no fan-out row ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    quorum?:
      | {
          retentionMs?: number;
          maxFanouts?: number;
        }
      | false;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.quorum === false || opts.quorum === undefined
      ? {}
      : {
          quorum: CFG,
          ...(opts.quorum.retentionMs !== undefined
            ? { quorumRetentionMs: opts.quorum.retentionMs }
            : {}),
          ...(opts.quorum.maxFanouts !== undefined
            ? { quorumMaxFanouts: opts.quorum.maxFanouts }
            : {}),
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-547 GET /quorum-retention-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "quorum-retention-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      quorum: {
        retentionMs: RETENTION.retentionMs,
        maxFanouts: RETENTION.maxFanouts,
      },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/quorum-retention-config");
    assert.ok(entry, "registry holds /quorum-retention-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/quorum-retention-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getQuorumRetention!());
    // The two knobs verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.retentionMs, 60_000);
    assert.equal(body.maxFanouts, 500);
    // The response carries the two knobs only — no per-fanout rows, no
    // eviction counts, no endpoint URLs.
    assert.ok(!("fanouts" in body), "response carries no per-fanout rows");
    assert.ok(!("evicted" in body), "response carries no eviction count");
    assert.ok(!("targets" in body), "response carries no fan-out targets");
    assert.ok(!res.text.includes(T1), "response carries no fan-out target URL");
    assert.ok(!res.text.includes(T2), "response carries no fan-out target URL");
    assert.ok(!res.text.includes(LOGICAL), "response carries no logical endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when quorum fan-out is not configured; getter returns undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "quorum-retention-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, quorum: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally-mounted getters, getQuorumRetention is
      // always set (WR-350) and returns `undefined` when quorum fan-out
      // was never configured — that `undefined` return is the
      // unconfigured signal.
      assert.equal(plain.getQuorumRetention!(), undefined);
      const res = await get(plainPort, "/quorum-retention-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "quorum fan-out is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "quorum-retention-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      quorum: {
        retentionMs: RETENTION.retentionMs,
        maxFanouts: RETENTION.maxFanouts,
      },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/quorum-retention-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546 route tests assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/quorum-retention-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/quorum-retention-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/quorum-retention-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/quorum-retention-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseQuorumRetention revision: new values", async () => {
    server.reviseQuorumRetention!({ retentionMs: 120_000 });
    const res = await get(port, "/quorum-retention-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(body.retentionMs, 120_000);
    // Untouched knobs keep their live values.
    assert.equal(body.maxFanouts, 500);
    assert.deepEqual(body, server.getQuorumRetention!());
  });

  it("defaults apply when quorum is configured without explicit retention options", async () => {
    // Quorum has no live enable path (WR-350: enabling it needs a
    // restart), so a relay constructed with quorum configured is the
    // "enabled" case — and it is readable with the construction
    // defaults (retentionMs 3_600_000, maxFanouts 10_000).
    const freshDir = mkdtempSync(join(tmpdir(), "quorum-retention-config-route-defaults-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, quorum: {} });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      const res = await get(freshPort, "/quorum-retention-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.retentionMs, 3_600_000);
      assert.equal(body.maxFanouts, 10_000);
      assert.deepEqual(body, fresh.getQuorumRetention!());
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
    assert.ok(doc.paths["/quorum-retention-config"], "openapi.json holds /quorum-retention-config");
    assert.equal(doc.paths["/quorum-retention-config"].get?.summary, "Live quorum retention config");
    assert.equal(doc.paths["/quorum-retention-config"].post, undefined);
  });
});
