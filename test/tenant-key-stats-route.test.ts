import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { TenantKeyStore } from "../src/tenant-keys.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "tenant-key-stats-route-relay-key";
const operatorToken = "op-tenant-key-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9967/hook";
const ACME_KEY_V1 = "acme-signing-material-v1-do-not-leak";
const ACME_KEY_V2 = "acme-signing-material-v2-do-not-leak";
const GLOBEX_KEY = "globex-signing-material-do-not-leak";

interface TenantKeyRow {
  tenant: string;
  currentKeyId: string;
  keyIds: string[];
  previousInGrace: boolean;
  rotationComplete: boolean;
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

async function fetchRows(port: number): Promise<TenantKeyRow[]> {
  const res = await get(port, "/tenant-key-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: TenantKeyRow[] }).stats;
}

function relay(
  opts: { operatorToken?: string; tenantKeys?: TenantKeyStore } = {}
) {
  const dir = mkdtempSync(join(tmpdir(), "tenant-key-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    tenantKeys: opts.tenantKeys,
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

describe("WR-638 GET /tenant-key-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let store: TenantKeyStore;
  let now: number;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    now = 1_000_000;
    store = new TenantKeyStore({ nowMs: () => now });
    ctx = relay({ operatorToken, tenantKeys: store });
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tenant-key-stats");
    assert.ok(entry, "registry holds /tenant-key-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("no tenantKeys store configured: 404 with the exact phrase", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/tenant-key-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "tenant keys are not configured",
    });
  });

  it("configured store with no tenant key: { stats: [] }, no audit event", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/tenant-key-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("single tenant reads back its exact row", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    assert.deepEqual(await fetchRows(port), [
      {
        tenant: "acme",
        currentKeyId: "acme:1",
        keyIds: ["acme:1"],
        previousInGrace: false,
        rotationComplete: false,
      },
    ]);
  });

  it("rotation inside grace: both key ids, previousInGrace true", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    store.rotateTenantSecret("acme", ACME_KEY_V2, 60_000);
    now += 30_000;
    assert.deepEqual(await fetchRows(port), [
      {
        tenant: "acme",
        currentKeyId: "acme:2",
        keyIds: ["acme:1", "acme:2"],
        previousInGrace: true,
        rotationComplete: false,
      },
    ]);
  });

  it("grace elapsed: rotationComplete true, previousInGrace false", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    store.rotateTenantSecret("acme", ACME_KEY_V2, 60_000);
    now += 60_001;
    assert.deepEqual(await fetchRows(port), [
      {
        tenant: "acme",
        currentKeyId: "acme:2",
        keyIds: ["acme:1", "acme:2"],
        previousInGrace: false,
        rotationComplete: true,
      },
    ]);
  });

  it("removeTenantSecret drops the row", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    store.setTenantSecret("globex", GLOBEX_KEY);
    assert.equal(store.removeTenantSecret("acme"), true);
    assert.deepEqual(await fetchRows(port), [
      {
        tenant: "globex",
        currentKeyId: "globex:1",
        keyIds: ["globex:1"],
        previousInGrace: false,
        rotationComplete: false,
      },
    ]);
  });

  it("multiple tenants keep insertion order and do not cross-talk", async () => {
    store.setTenantSecret("globex", GLOBEX_KEY);
    store.setTenantSecret("acme", ACME_KEY_V1);
    store.rotateTenantSecret("acme", ACME_KEY_V2, 60_000);
    assert.deepEqual(await fetchRows(port), [
      {
        tenant: "globex",
        currentKeyId: "globex:1",
        keyIds: ["globex:1"],
        previousInGrace: false,
        rotationComplete: false,
      },
      {
        tenant: "acme",
        currentKeyId: "acme:2",
        keyIds: ["acme:1", "acme:2"],
        previousInGrace: true,
        rotationComplete: false,
      },
    ]);
  });

  it("response never contains secret material", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    store.rotateTenantSecret("acme", ACME_KEY_V2, 60_000);
    store.setTenantSecret("globex", GLOBEX_KEY);
    const res = await get(port, "/tenant-key-stats", authHeaders);
    assert.equal(res.status, 200);
    for (const material of [ACME_KEY_V1, ACME_KEY_V2, GLOBEX_KEY, relayKey]) {
      assert.ok(!res.text.includes(material), "no secret material in response");
    }
  });

  it("key sets are exact: { stats } rows of the five fields", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    const res = await get(port, "/tenant-key-stats", authHeaders);
    assert.equal(res.status, 200);
    const parsed = JSON.parse(res.text) as { stats: TenantKeyRow[] };
    assert.deepEqual(Object.keys(parsed), ["stats"]);
    assert.deepEqual(Object.keys(parsed.stats[0]!), [
      "tenant",
      "currentKeyId",
      "keyIds",
      "previousInGrace",
      "rotationComplete",
    ]);
  });

  it("bad bearer token and missing header both 403", async () => {
    store.setTenantSecret("acme", ACME_KEY_V1);
    const bad = await get(port, "/tenant-key-stats", {
      ["author" + "ization"]: "Bearer " + "not-the-operator-token",
    });
    assert.equal(bad.status, 403);
    const missing = await get(port, "/tenant-key-stats");
    assert.equal(missing.status, 403);
  });

  it("no operator token configured: fail-closed 404 even with a store", async () => {
    const bare = new TenantKeyStore();
    bare.setTenantSecret("acme", ACME_KEY_V1);
    const made = await spawn({ tenantKeys: bare });
    const res = await get(made.port, "/tenant-key-stats", authHeaders);
    assert.equal(res.status, 404);
  });

  it("non-GET methods 405", async () => {
    for (const method of ["POST", "PUT", "DELETE"]) {
      const res = await request(port, "/tenant-key-stats", method, authHeaders);
      assert.equal(res.status, 405, method);
    }
  });

  it("openapi.json holds the route as GET-only", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as { paths: Record<string, Record<string, unknown>> };
    assert.ok(doc.paths["/tenant-key-stats"], "openapi.json holds the route");
    assert.deepEqual(Object.keys(doc.paths["/tenant-key-stats"]!), ["get"]);
  });
});
