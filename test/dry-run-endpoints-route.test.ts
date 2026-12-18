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
const relayKey = "dry-run-endpoints-route-relay-key";
const operatorToken = "op-dry-run-endpoints-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9967/hook";
const EP2 = "http://127.0.0.1:9967/other";

interface DryRunRow {
  endpoint: string;
  enabled: boolean;
  canned: { status: number; body: string; delayMs: number };
}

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

async function postDryRun(port: number, payload: Record<string, unknown>) {
  const raw = Buffer.from(JSON.stringify(payload));
  const res = await request(
    port,
    "/endpoints/dry-run",
    "POST",
    { ...authHeaders, "content-type": "application/json", "content-length": String(raw.length) },
    raw
  );
  assert.equal(res.status, 200, `dry-run ${JSON.stringify(payload)}: ${res.text}`);
  return JSON.parse(res.text) as Record<string, unknown>;
}

async function fetchRows(port: number): Promise<DryRunRow[]> {
  const res = await get(port, "/dry-run-endpoints", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { endpoints: DryRunRow[] }).endpoints;
}

function relay(
  opts: {
    operatorToken?: string;
    deliveryDryRun?: Record<string, { enabled?: boolean; canned?: object }>;
  } = {}
) {
  const dir = mkdtempSync(join(tmpdir(), "dry-run-endpoints-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    deliveryDryRun: opts.deliveryDryRun,
    sender: (async () => ({ statusCode: 200, body: Buffer.from("ok") })) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-637 GET /dry-run-endpoints operator route", () => {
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

  async function spawn(opts: Parameters<typeof relay>[0]) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dry-run-endpoints");
    assert.ok(entry, "registry holds /dry-run-endpoints");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("no drill installed: { endpoints: [] }, no 404, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/dry-run-endpoints", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { endpoints: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("startup deliveryDryRun config reads back with canned defaults applied", async () => {
    const made = await spawn({ operatorToken, deliveryDryRun: { [EP1]: {} } });
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: EP1, enabled: true, canned: { status: 200, body: "", delayMs: 0 } },
    ]);
  });

  it("POST install shows up with the exact canned response", async () => {
    await postDryRun(port, {
      endpoint: EP1,
      enabled: true,
      canned: { status: 503, body: "drill", delayMs: 150 },
    });
    assert.deepEqual(await fetchRows(port), [
      { endpoint: EP1, enabled: true, canned: { status: 503, body: "drill", delayMs: 150 } },
    ]);
  });

  it("POST remove (enabled: false) drops the row", async () => {
    await postDryRun(port, { endpoint: EP1, enabled: true, canned: { status: 200 } });
    await postDryRun(port, { endpoint: EP2, enabled: true, canned: { status: 201 } });
    await postDryRun(port, { endpoint: EP1, enabled: false });
    assert.deepEqual(await fetchRows(port), [
      { endpoint: EP2, enabled: true, canned: { status: 201, body: "", delayMs: 0 } },
    ]);
  });

  it("replacing a config updates the row in place, no duplicate", async () => {
    await postDryRun(port, { endpoint: EP1, enabled: true, canned: { status: 200 } });
    await postDryRun(port, {
      endpoint: EP1,
      enabled: true,
      canned: { status: 429, delayMs: 25 },
    });
    assert.deepEqual(await fetchRows(port), [
      { endpoint: EP1, enabled: true, canned: { status: 429, body: "", delayMs: 25 } },
    ]);
  });

  it("multiple endpoints keep install order and do not cross-talk", async () => {
    await postDryRun(port, { endpoint: EP2, enabled: true, canned: { status: 202 } });
    await postDryRun(port, { endpoint: EP1, enabled: true, canned: { status: 503 } });
    assert.deepEqual(await fetchRows(port), [
      { endpoint: EP2, enabled: true, canned: { status: 202, body: "", delayMs: 0 } },
      { endpoint: EP1, enabled: true, canned: { status: 503, body: "", delayMs: 0 } },
    ]);
    await postDryRun(port, { endpoint: EP2, enabled: false });
    assert.deepEqual(await fetchRows(port), [
      { endpoint: EP1, enabled: true, canned: { status: 503, body: "", delayMs: 0 } },
    ]);
  });

  it("key sets are exact: { endpoints } rows of { endpoint, enabled, canned }", async () => {
    await postDryRun(port, { endpoint: EP1, enabled: true, canned: { status: 200 } });
    const res = await get(port, "/dry-run-endpoints", authHeaders);
    assert.equal(res.status, 200);
    const parsed = JSON.parse(res.text) as { endpoints: DryRunRow[] };
    assert.deepEqual(Object.keys(parsed), ["endpoints"]);
    assert.deepEqual(Object.keys(parsed.endpoints[0]!), ["endpoint", "enabled", "canned"]);
    assert.deepEqual(Object.keys(parsed.endpoints[0]!.canned), ["status", "body", "delayMs"]);
  });

  it("bad bearer token and missing header both 403", async () => {
    const bad = await get(port, "/dry-run-endpoints", {
      ["author" + "ization"]: "Bearer " + "not-the-operator-token",
    });
    assert.equal(bad.status, 403);
    const missing = await get(port, "/dry-run-endpoints");
    assert.equal(missing.status, 403);
  });

  it("no operator token configured: fail-closed 404", async () => {
    const made = await spawn({ deliveryDryRun: { [EP1]: {} } });
    const res = await get(made.port, "/dry-run-endpoints", authHeaders);
    assert.equal(res.status, 404);
  });

  it("non-GET methods 405", async () => {
    for (const method of ["POST", "PUT", "DELETE"]) {
      const res = await request(port, "/dry-run-endpoints", method, authHeaders);
      assert.equal(res.status, 405, method);
    }
  });

  it("openapi.json holds the route as GET-only", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as { paths: Record<string, Record<string, unknown>> };
    assert.ok(doc.paths["/dry-run-endpoints"], "openapi.json holds the route");
    assert.deepEqual(Object.keys(doc.paths["/dry-run-endpoints"]!), ["get"]);
  });
});
