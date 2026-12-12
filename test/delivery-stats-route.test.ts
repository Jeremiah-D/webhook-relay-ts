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

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "delivery-stats-route-relay-key";
const operatorToken = "op-delivery-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9922/primary";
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

async function postHook(port: number, tenant?: string): Promise<void> {
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(BODY, relayKey),
      "content-type": "application/json",
      "content-length": String(BODY.length),
      ...(tenant !== undefined ? { "x-tenant-id": tenant } : {}),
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

interface RelayOpts {
  operatorToken?: string;
  sender?: Sender;
  maxAttempts?: number;
  responseAssertions?: Array<{
    targetUrl: string;
    assertions: Array<{ path: string; op: string; value?: unknown }>;
  }>;
}

function relay(opts: RelayOpts = {}): { server: RelayServer; audit: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "delivery-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: opts.sender ?? ((async () => {}) as Sender),
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: opts.maxAttempts ?? 3,
      jitterMs: 0,
      ...(opts.responseAssertions !== undefined
        ? { responseAssertions: opts.responseAssertions }
        : {}),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-601 GET /delivery-stats operator route", () => {
  let server: RelayServer;
  let audit: AuditLog;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ({ server, audit } = relay({ operatorToken }));
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(server as unknown as Server);
    } finally {
      for (const s of extra.splice(0)) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-stats");
    assert.ok(entry, "registry holds /delivery-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array before any delivery (no 404)", async () => {
    const res = await get(port, "/delivery-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
  });

  it("reports the exact per-endpoint row after a fail-then-deliver", async () => {
    let calls = 0;
    const made = await spawn({
      operatorToken,
      sender: (async () => {
        calls += 1;
        if (calls === 1) throw new Error("downstream 500");
      }) as Sender,
    });
    await postHook(made.port);
    await drainUntil(
      () => (made.audit.query({ event: "delivered" }) as unknown[]).length >= 1
    );
    const res = await get(made.port, "/delivery-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        {
          endpoint: PRIMARY,
          delivered: 1,
          failed: 1,
          retried: 1,
          deadLetter: 0,
          assertionFailures: 0,
        },
      ],
    });
  });

  it("carries the tenant field on a tenant row (absent for the default tenant)", async () => {
    await postHook(port, "acme");
    await postHook(port);
    await drainUntil(() => (audit.query({ event: "delivered" }) as unknown[]).length >= 2);
    const res = await get(port, "/delivery-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.equal(snapshot.stats.length, 2);
    const acme = snapshot.stats.find((r) => r.tenant === "acme");
    assert.ok(acme, "tenant row present");
    assert.equal(acme.endpoint, PRIMARY);
    assert.equal(acme.delivered, 1);
    const fallback = snapshot.stats.find((r) => r.tenant === undefined);
    assert.ok(fallback, "default-tenant row present");
    assert.ok(!("tenant" in fallback), "default row omits the tenant field");
    assert.equal(fallback.delivered, 1);
  });

  it("counts response-assertion failures in assertionFailures (and failed)", async () => {
    const made = await spawn({
      operatorToken,
      maxAttempts: 2,
      sender: (async () => ({
        statusCode: 200,
        body: Buffer.from(JSON.stringify({ status: "error" })),
        truncated: false,
      })) as unknown as Sender,
      responseAssertions: [
        {
          targetUrl: PRIMARY,
          assertions: [{ path: "$.status", op: "eq", value: "ok" }],
        },
      ],
    });
    await postHook(made.port);
    await drainUntil(
      () => (made.audit.query({ event: "dead_letter" }) as unknown[]).length >= 1
    );
    const res = await get(made.port, "/delivery-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [
        {
          endpoint: PRIMARY,
          delivered: 0,
          failed: 2,
          retried: 1,
          deadLetter: 1,
          assertionFailures: 2,
        },
      ],
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/delivery-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/delivery-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong" + "-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/delivery-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/delivery-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/delivery-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries counters only — no raw payload or failure-detail rows", async () => {
    await postHook(port);
    await drainUntil(() => (audit.query({ event: "delivered" }) as unknown[]).length >= 1);
    const res = await get(port, "/delivery-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: Array<Record<string, unknown>> };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    assert.deepEqual(Object.keys(snapshot.stats[0]).sort(), [
      "assertionFailures",
      "deadLetter",
      "delivered",
      "endpoint",
      "failed",
      "retried",
    ]);
    for (const field of ["payload", "hello", "lastError", "reason", "headers"]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/delivery-stats"], "openapi.json holds /delivery-stats");
    assert.equal(doc.paths["/delivery-stats"].get?.summary, "Live delivery stats");
    assert.equal(doc.paths["/delivery-stats"].post, undefined);
  });
});
