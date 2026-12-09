import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import type { Sender } from "../src/retry.ts";
import type { OrderedEndpointStats, OrderedRevision } from "../src/ordered.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "ordered-route-relay-key";
const OPERATOR = "op-ordered-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
const BODY = Buffer.from(JSON.stringify({ payment: "pi_123", amount: 5000 }));
const BODY2 = Buffer.from(JSON.stringify({ payment: "pi_124", amount: 6000 }));
const HOLD_MS = 30_000;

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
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

function postWebhook(port: number, path: string, body: Buffer, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "POST", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end(body);
  });
}

async function waitFor(cond: () => boolean, what: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(cond(), `timed out waiting for ${what}`);
}

/**
 * A relay with ordered delivery on the forward endpoint. The sender
 * either blocks the head forever (until `releaseHead` is called) or
 * fails the head while letting followers through — both leave a
 * follower held behind the head.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; ordered?: boolean; mode?: "block" | "fail-head" } = {}
): { server: RelayServer; releaseHead: () => void } {
  let releaseHead: () => void = () => {};
  let headId: string | undefined;
  const sender: Sender = (wire) => {
    if (headId === undefined) headId = wire.id;
    if (opts.mode === "fail-head" && wire.id === headId) {
      return Promise.reject(new Error("downstream is down"));
    }
    if (opts.mode === "fail-head") return Promise.resolve();
    return new Promise<void>((res) => {
      releaseHead = res;
    });
  };
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender,
    retry: { baseDelayMs: 10, maxDelayMs: 50, maxAttempts: 10, jitterMs: 0 },
    outboundKeepAlive: false,
    ...(opts.ordered === false
      ? {}
      : { ordered: { [FORWARD]: { enabled: true, maxHeadOfLineHoldMs: HOLD_MS } } }),
  } as Parameters<typeof createRelayServer>[0]);
  return { server, releaseHead: () => releaseHead() };
}

/** Post two webhooks to the same endpoint: head + held follower. */
async function enqueuePair(port: number): Promise<void> {
  const sig = { "x-signature": signSha256(BODY, relaySecret) };
  const sig2 = { "x-signature": signSha256(BODY2, relaySecret) };
  assert.equal((await postWebhook(port, "/", BODY, sig)).status, 202);
  assert.equal((await postWebhook(port, "/", BODY2, sig2)).status, 202);
}

describe("WR-521 GET /ordered operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;
  let releaseHead: () => void;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "ordered-route-"));
    ({ server, releaseHead } = relay(dir, { operatorToken: OPERATOR, mode: "block" }));
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    releaseHead();
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/ordered");
    assert.ok(entry, "registry holds /ordered");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config and stats, same source as the getters", async () => {
    await enqueuePair(port);
    await waitFor(() => {
      const rows = server.getOrderedStats!();
      return rows.length === 1 && rows[0].queued >= 1 && typeof rows[0].headId === "string";
    }, "head + follower on the ordered line");
    const res = await get(port, "/ordered", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as {
      config: OrderedRevision;
      stats: OrderedEndpointStats[];
    };
    assert.deepEqual(body.config, server.getOrderedConfig!());
    assert.deepEqual(body.config, {
      endpoints: { [FORWARD]: { maxHeadOfLineHoldMs: HOLD_MS } },
    });
    assert.equal(body.stats.length, 1);
    const row = body.stats[0];
    assert.equal(row.endpoint, FORWARD);
    assert.ok(row.queued >= 1);
    assert.ok(typeof row.headId === "string" && row.headId.length > 0);
    // headBlockedCount is a live cumulative total: every held-follower
    // dispatch bumps it, so a later getter read may legitimately be
    // higher than the route's snapshot (CI run 48353321680 rerun read
    // 0 in the response and 1 a moment later). The route and the getter
    // must agree exactly on every stable field, and the counter must be
    // monotone — never exact-equal across two reads.
    const fresh = server.getOrderedStats!();
    assert.equal(fresh.length, 1);
    const { headBlockedCount, ...routeRow } = row;
    const { headBlockedCount: freshBlocked, ...freshRow } = fresh[0];
    assert.deepEqual(routeRow, freshRow);
    assert.ok(
      freshBlocked >= headBlockedCount,
      `headBlockedCount went backwards: fresh ${freshBlocked} < route ${headBlockedCount}`
    );
    // The config snapshot carries bounds only — no signing material,
    // no relay signing key, no secret wording anywhere in the body.
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when ordered delivery is not configured; getters are undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "ordered-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, ordered: false, mode: "block" });
    const plainPort = await listen(plain.server as unknown as Server);
    try {
      // Like getEscalationStats (WR-520), the getters are only
      // mounted once ordered delivery is configured, so the
      // unconfigured read is an optional call.
      assert.equal(plain.server.getOrderedConfig, undefined);
      assert.equal(plain.server.getOrderedStats, undefined);
      const res = await get(plainPort, "/ordered", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "ordered delivery is not configured" });
    } finally {
      plain.releaseHead();
      await stop(plain.server as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "ordered-route-notoken-"));
    const noToken = relay(noTokenDir, { mode: "block" });
    const noTokenPort = await listen(noToken.server as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/ordered", AUTH)).status, 404);
    } finally {
      noToken.releaseHead();
      await stop(noToken.server as unknown as Server);
    }
    assert.equal(
      (await get(port, "/ordered", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/ordered")).status, 403);
  });

  it("returns an empty stats array when ordered is configured but the queue is empty", async () => {
    const res = await get(port, "/ordered", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      config: { endpoints: { [FORWARD]: { maxHeadOfLineHoldMs: HOLD_MS } } },
      stats: [],
    });
    assert.deepEqual(server.getOrderedStats!(), []);
  });

  it("shows queued and headId after enqueue", async () => {
    assert.deepEqual(server.getOrderedStats!(), []);
    await enqueuePair(port);
    await waitFor(() => {
      const rows = server.getOrderedStats!();
      return rows.length === 1 && rows[0].queued >= 1 && typeof rows[0].headId === "string";
    }, "head + follower on the ordered line");
    const res = await get(port, "/ordered", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as {
      config: OrderedRevision;
      stats: OrderedEndpointStats[];
    };
    assert.equal(body.stats.length, 1);
    const row = body.stats[0];
    assert.equal(row.endpoint, FORWARD);
    assert.ok(row.queued >= 1, `queued is ${row.queued}`);
    assert.ok(typeof row.headId === "string" && row.headId.length > 0, "headId is visible");
    assert.equal(row.headId, server.getOrderedStats!()[0].headId);
  });

  it("headBlockedCount accumulates after head-of-line blocking", async () => {
    const failDir = mkdtempSync(join(tmpdir(), "ordered-route-failhead-"));
    const failing = relay(failDir, { operatorToken: OPERATOR, mode: "fail-head" });
    const failPort = await listen(failing.server as unknown as Server);
    try {
      await enqueuePair(failPort);
      // The retrying head holds the follower behind it; each held
      // follower dispatch bumps the counter (WR-113).
      await waitFor(
        () => (failing.server.getOrderedStats!()[0]?.headBlockedCount ?? 0) > 0,
        "headBlockedCount to accumulate"
      );
      const res = await get(failPort, "/ordered", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as {
        config: OrderedRevision;
        stats: OrderedEndpointStats[];
      };
      assert.equal(body.stats.length, 1);
      assert.ok(body.stats[0].headBlockedCount > 0);
      // Same live-counter rule as the round-trip test above: a fresh
      // read may be higher than the route's snapshot, never lower.
      assert.ok(
        failing.server.getOrderedStats!()[0].headBlockedCount >=
          body.stats[0].headBlockedCount,
        "headBlockedCount went backwards across two reads"
      );
    } finally {
      failing.releaseHead();
      await stop(failing.server as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/ordered"], "openapi.json holds /ordered");
    assert.equal(
      doc.paths["/ordered"].get?.summary,
      "Live ordered-delivery config and per-endpoint line state"
    );
    assert.equal(doc.paths["/ordered"].post, undefined);
  });
});
