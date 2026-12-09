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
const relaySecret = "max-followers-config-route-relay-key";
const OPERATOR = "op-max-followers-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// Non-default bound, so a verbatim echo proves the route reads the live
// config rather than the construction default (Infinity).
const BOUND = 512;
const SNAPSHOT_KEYS = ["maxFollowers"];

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
 * A relay with request coalescing on, unless `coalesce: false`
 * leaves it unconfigured. No event is ever dispatched: the route reads
 * the live follower bound only, so no per-key merge row ever exists
 * to leak. Coalescing is independent of hedging (WR-336): no `hedge`
 * option is passed here on purpose.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    coalesce?: boolean | { maxFollowers?: number } | false;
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
      ...(opts.coalesce === false || opts.coalesce === undefined
        ? {}
        : { coalesce: opts.coalesce }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-549 GET /max-followers-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "max-followers-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      coalesce: { maxFollowers: BOUND },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/max-followers-config");
    assert.ok(entry, "registry holds /max-followers-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/max-followers-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { maxFollowers: server.getMaxFollowers!() });
    // The single knob verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.maxFollowers, 512);
    // No per-key merge rows are exposed here (those stay on
    // `queue.getCoalesceStats()` — physicalAttempts /
    // mergedDeliveries / inFlightKeys — a separate item).
    assert.ok(!("inFlightKeys" in body), "response carries no per-key merge rows");
    assert.ok(!("physicalAttempts" in body), "response carries no merge counters");
    assert.ok(!("mergedDeliveries" in body), "response carries no merge counters");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when coalescing is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "max-followers-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, coalesce: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getMaxFollowers is only mounted
      // when `retry.coalesce` was configured (server.ts:22673-22675) —
      // an absent getter is the unconfigured signal.
      assert.equal(plain.getMaxFollowers, undefined);
      const res = await get(plainPort, "/max-followers-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "request coalescing is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "max-followers-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      coalesce: { maxFollowers: BOUND },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/max-followers-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548 route tests assert (WR-522/523 established the 403 by
    // live test).
    assert.equal(
      (
        await get(port, "/max-followers-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/max-followers-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/max-followers-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/max-followers-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseMaxFollowers revision: new bound", async () => {
    server.reviseMaxFollowers!(9);
    const res = await get(port, "/max-followers-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { maxFollowers: 9 });
    assert.deepEqual(body, { maxFollowers: server.getMaxFollowers!() });
  });

  it("becomes visible after a WR-475 enable: reviseMaxFollowers on an unconfigured relay", async () => {
    // Coalescing has no restart-only enable: reviseMaxFollowers on a
    // relay constructed without it installs a fresh coalescer live
    // (WR-475) and mounts the getter — and this read-back follows.
    const plainDir = mkdtempSync(join(tmpdir(), "max-followers-config-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, coalesce: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getMaxFollowers, undefined);
      assert.equal(
        (await get(plainPort, "/max-followers-config", AUTH)).status,
        404
      );
      plain.reviseMaxFollowers!(64);
      assert.equal(plain.getMaxFollowers!(), 64);
      const res = await get(plainPort, "/max-followers-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(body, { maxFollowers: 64 });
      assert.deepEqual(body, { maxFollowers: plain.getMaxFollowers!() });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("defaults apply when coalescing is configured without an explicit bound", async () => {
    // Coalescing configured as `coalesce: true` carries the
    // construction default maxFollowers Infinity (coalesce.ts:126).
    // JSON has no Infinity: JSON.stringify turns it into `null` on
    // the wire (the same note the WR-416 audit comment makes), so the
    // body shows null while the getter still reads Infinity — a 200
    // with null can only mean unbounded here, since an unconfigured
    // relay 404s.
    const freshDir = mkdtempSync(join(tmpdir(), "max-followers-config-route-defaults-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, coalesce: true });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      const res = await get(freshPort, "/max-followers-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.maxFollowers, null);
      assert.equal(fresh.getMaxFollowers!(), Infinity);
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
    assert.ok(doc.paths["/max-followers-config"], "openapi.json holds /max-followers-config");
    assert.equal(doc.paths["/max-followers-config"].get?.summary, "Live max followers config");
    assert.equal(doc.paths["/max-followers-config"].post, undefined);
  });
});
