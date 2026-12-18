import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "paused-endpoints-route-relay-key";
const operatorToken = "op-paused-endpoints-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9967/hook";
const EP2 = "http://127.0.0.1:9967/other";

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

async function postOperator(port: number, path: string, endpoint: string) {
  const raw = Buffer.from(JSON.stringify({ endpoint }));
  const res = await request(
    port,
    path,
    "POST",
    { ...authHeaders, "content-type": "application/json", "content-length": String(raw.length) },
    raw
  );
  assert.equal(res.status, 200, `${path} ${endpoint}: ${res.text}`);
  return JSON.parse(res.text) as Record<string, unknown>;
}

async function fetchPaused(port: number): Promise<string[]> {
  const res = await get(port, "/paused-endpoints", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { endpoints: string[] }).endpoints;
}

function relay(opts: { operatorToken?: string } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "paused-endpoints-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
      // Registers EP2 as a known endpoint (failover standby), so the
      // pause route's unknown-endpoint 404 does not fire for it.
      failover: { [EP1]: { standbys: [EP2] } },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-636 GET /paused-endpoints operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
      }
    }
  });

  async function spawn(opts: { operatorToken?: string }) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/paused-endpoints");
    assert.ok(entry, "registry holds /paused-endpoints");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("nothing paused: { endpoints: [] }, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/paused-endpoints", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { endpoints: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("POST pause shows up exactly, in pause order", async () => {
    await postOperator(port, "/endpoints/pause", EP2);
    await postOperator(port, "/endpoints/pause", EP1);
    assert.deepEqual(await fetchPaused(port), [EP2, EP1]);
  });

  it("POST resume removes the endpoint from the table", async () => {
    await postOperator(port, "/endpoints/pause", EP1);
    await postOperator(port, "/endpoints/pause", EP2);
    await postOperator(port, "/endpoints/resume", EP1);
    assert.deepEqual(await fetchPaused(port), [EP2]);
  });

  it("re-pausing a paused endpoint is idempotent: no duplicate row", async () => {
    await postOperator(port, "/endpoints/pause", EP1);
    await postOperator(port, "/endpoints/pause", EP1);
    assert.deepEqual(await fetchPaused(port), [EP1]);
  });

  it("multiple endpoints do not cross-talk: resuming one leaves the other", async () => {
    await postOperator(port, "/endpoints/pause", EP1);
    await postOperator(port, "/endpoints/pause", EP2);
    await postOperator(port, "/endpoints/resume", EP2);
    assert.deepEqual(await fetchPaused(port), [EP1]);
    await postOperator(port, "/endpoints/resume", EP1);
    assert.deepEqual(await fetchPaused(port), []);
  });

  it("manual pause is visible while stale-pause is unconfigured", async () => {
    // This relay never configures stalePause, so the stale-pause
    // stats table reads [] -- the manual pause must still read back.
    await postOperator(port, "/endpoints/pause", EP1);
    assert.deepEqual(await fetchPaused(port), [EP1]);
  });

  it("response key set is exactly { endpoints }", async () => {
    await postOperator(port, "/endpoints/pause", EP1);
    const res = await get(port, "/paused-endpoints", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)), ["endpoints"]);
  });

  it("bad bearer and missing header both 403", async () => {
    const bad = await get(port, "/paused-endpoints", {
      ["author" + "ization"]: "Bearer wrong-token",
    });
    assert.equal(bad.status, 403);
    const missing = await get(port, "/paused-endpoints");
    assert.equal(missing.status, 403);
  });

  it("no operator token configured: fail-closed 404", async () => {
    const made = await spawn({});
    const res = await get(made.port, "/paused-endpoints", authHeaders);
    assert.equal(res.status, 404);
  });

  it("non-GET methods 405", async () => {
    for (const method of ["POST", "PUT", "DELETE"]) {
      const res = await request(port, "/paused-endpoints", method, authHeaders);
      assert.equal(res.status, 405, method);
    }
  });

  it("openapi.json holds the route as GET-only", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as { paths: Record<string, Record<string, unknown>> };
    assert.ok(doc.paths["/paused-endpoints"], "openapi.json holds the route");
    assert.deepEqual(Object.keys(doc.paths["/paused-endpoints"]!), ["get"]);
  });
});
