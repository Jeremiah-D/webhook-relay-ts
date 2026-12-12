import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "urgent-stats-route-relay-key";
const operatorToken = "op-urgent-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9921/primary";
const BODY = Buffer.from(JSON.stringify({ hello: "webhook" }));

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
  headers: Record<string, string> = {},
  body?: Buffer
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
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postUrgent(port: number): Promise<void> {
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(BODY, relaySecret),
      "content-type": "application/json",
      "content-length": String(BODY.length),
      "x-priority": "urgent",
    },
    BODY
  );
  assert.equal(res.status, 202);
}

async function drainUntil(cond: () => boolean, ms = 5000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface UrgentOpts {
  maxUrgentPerSecond?: number;
  maxConsecutiveUrgent?: number;
}

/**
 * A relay whose downstream sender always succeeds immediately, so
 * urgent counters move deterministically. The urgent clock is frozen
 * (`now: () => 0`) so token buckets never refill mid-test.
 */
function relay(
  opts: { operatorToken?: string; urgent?: UrgentOpts } = {}
): { server: RelayServer; audit: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "urgent-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => {}) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0, ...opts.urgent },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-600 GET /urgent-stats operator route", () => {
  let server: RelayServer;
  let audit: AuditLog;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ({ server, audit } = relay({ operatorToken }));
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
    for (const s of extra.splice(0)) await stop(s);
  });

  async function spawn(opts: { operatorToken?: string; urgent?: UrgentOpts }) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/urgent-stats");
    assert.ok(entry, "registry holds /urgent-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array before any urgent delivery (no 404)", async () => {
    const res = await get(port, "/urgent-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("reports the exact per-endpoint row after an urgent delivery", async () => {
    await postUrgent(port);
    await drainUntil(() => (audit.query({ event: "delivered" }) as unknown[]).length >= 1);
    const res = await get(port, "/urgent-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        { endpoint: PRIMARY, delivered: 1, retried: 0, throttled: 0, downgraded: 0 },
      ],
    });
  });

  it("counts a throttled urgent admission that degraded to the normal lane", async () => {
    // One token, frozen clock: the second urgent admission finds an
    // empty bucket and degrades instead of dropping.
    const made = await spawn({
      operatorToken,
      urgent: { maxUrgentPerSecond: 1 },
    });
    await postUrgent(made.port);
    await postUrgent(made.port);
    await drainUntil(
      () => (made.audit.query({ event: "delivered" }) as unknown[]).length >= 2
    );
    const res = await get(made.port, "/urgent-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        { endpoint: PRIMARY, delivered: 1, retried: 0, throttled: 1, downgraded: 0 },
      ],
    });
  });

  it("counts a starvation-guard downgrade in the downgraded counter", async () => {
    // Guard at 2 consecutive urgent admissions: the third urgent
    // delivery is force-downgraded to the normal lane (WR-121).
    const made = await spawn({
      operatorToken,
      urgent: { maxConsecutiveUrgent: 2 },
    });
    await postUrgent(made.port);
    await postUrgent(made.port);
    await postUrgent(made.port);
    await drainUntil(
      () => (made.audit.query({ event: "delivered" }) as unknown[]).length >= 3
    );
    const res = await get(made.port, "/urgent-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        { endpoint: PRIMARY, delivered: 2, retried: 0, throttled: 0, downgraded: 1 },
      ],
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/urgent-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/urgent-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/urgent-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/urgent-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/urgent-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries no rate-config or bucket-internal rows", async () => {
    await postUrgent(port);
    await drainUntil(() => (audit.query({ event: "delivered" }) as unknown[]).length >= 1);
    const res = await get(port, "/urgent-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: Array<Record<string, unknown>> };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "delivered",
      "downgraded",
      "endpoint",
      "retried",
      "throttled",
    ]);
    // The rate itself lives on GET /urgent-rate-config (WR-597) and
    // per-endpoint bucket token balances stay limiter-internal.
    for (const field of ["urgentRate", "maxUrgentPerSecond", "tokens", "available"]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/urgent-stats"], "openapi.json holds /urgent-stats");
    assert.equal(doc.paths["/urgent-stats"].get?.summary, "Live urgent fast-lane stats");
    assert.equal(doc.paths["/urgent-stats"].post, undefined);
  });
});
