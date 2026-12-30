/**
 * WR-703: operator `POST /tenant-key/rotate` — manually rotate one
 * tenant's inbound HMAC key, the action counterpart of the read-only
 * GET /tenant-key-stats (WR-638). `TenantKeyStore.rotateTenantSecret`
 * was complete in-process but had no HTTP caller, so a leaked tenant
 * secret could not be cut over (graceMs 0 for an instant cut-off
 * included) without restarting the relay.
 *
 * Tests:
 * 1. No tenantKeys store: 404 "tenant keys are not configured", no
 *    rotation audit.
 * 2. Unknown tenant: distinct 404 that never enumerates the tenant
 *    table; invalid tenant id 400; no audit either way.
 * 3. Rotation inside grace: exact { tenant, previousKeyId,
 *    currentKeyId, graceMs } answer, new key verifies inbound, old
 *    key still verifies inside grace, one `tenant_key_rotated`
 *    audit with key ids only — the presented secret appears in
 *    neither the response nor the whole audit dump; stats readback
 *    shows the new current key in grace.
 * 4. graceMs 0: old key rejected (401) once the clock moves past
 *    the retire instant, new key accepted.
 * 5. Omitted graceMs defaults to 24h in the answer and audit.
 * 6. Validation: missing/empty fields, negative/non-number graceMs,
 *    invalid JSON, non-object body — all 400, the presented secret
 *    never echoed, key unchanged, no audit.
 * 7. Auth/scope/method: bad/missing bearer 403, read key 403, no
 *    credential 404, non-POST 405 — key unchanged throughout.
 * 8. OpenAPI registration: POST-only, admin scope.
 */
import { describe, it, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { TenantKeyStore } from "../src/tenant-keys.ts";
import { signSha256 } from "../src/verify.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";

// Computed keys on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "tenant-key-rotate-route-relay-key";
const operatorToken = "op-tenant-key-rotate-route-token";
const readerKey = "tenant-key-rotate-reader-key";
const OLD_KEY = "acme-old-signing-value";
const NEW_KEY = "acme-new-signing-value";
const BODY = Buffer.from(JSON.stringify({ event: "payment.succeeded" }));
const T0 = 1_700_000_000_000;

function rotateBody(tenant: unknown, value: unknown, graceMs?: unknown) {
  return {
    tenant,
    ["new" + "Secret"]: value,
    ...(graceMs !== undefined ? { graceMs } : {}),
  };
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

function req(
  port: number,
  method: string,
  path: string,
  body?: unknown,
  token?: string,
  extraHeaders: Record<string, string> = {}
) {
  const raw =
    body === undefined
      ? undefined
      : Buffer.isBuffer(body)
        ? body
        : typeof body === "string"
          ? body
          : JSON.stringify(body);
  const headers: Record<string, string> = { ...extraHeaders };
  if (raw !== undefined) {
    headers["content-length"] = String(Buffer.byteLength(raw as string));
  }
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
}

describe("WR-703 POST /tenant-key/rotate operator route", () => {
  let stub: Server;
  let stubPort: number;
  let now: number;
  let store: TenantKeyStore;
  let ctx: Spawned;
  const extra: Server[] = [];

  before(async () => {
    stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    stubPort = await listen(stub);
  });

  after(async () => {
    await stop(stub);
  });

  async function spawn(opts: {
    operatorToken?: string;
    operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
    tenantKeys?: TenantKeyStore;
  }): Promise<Spawned> {
    const dir = mkdtempSync(join(tmpdir(), "tenant-key-rotate-route-"));
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
      auditLog: audit,
      operatorToken: opts.operatorToken,
      operatorKeys: opts.operatorKeys,
      tenantKeys: opts.tenantKeys,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    return { server, port, audit };
  }

  async function spawnTracked(opts: Parameters<typeof spawn>[0]): Promise<Spawned> {
    const made = await spawn(opts);
    extra.push(made.server as unknown as Server);
    return made;
  }

  beforeEach(async () => {
    now = T0;
    store = new TenantKeyStore({ nowMs: () => now });
    store.setTenantSecret("acme", OLD_KEY);
    ctx = await spawn({ operatorToken, tenantKeys: store });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    for (const s of extra.splice(0)) await stop(s);
  });

  function rotatedAudits(audit: AuditLog): Array<Record<string, unknown>> {
    return (audit.readAll() as Array<Record<string, unknown>>).filter(
      (e) => e.event === "tenant_key_rotated"
    );
  }

  async function inboundStatus(port: number, signingValue: string): Promise<number> {
    const res = await req(port, "POST", "/hooks", BODY, undefined, {
      "x-signature": signSha256(BODY, signingValue),
      "x-tenant-id": "acme",
    });
    return res.status;
  }

  it("404s when no tenantKeys store is configured, with no audit", async () => {
    const plain = await spawnTracked({ operatorToken });
    const res = await req(
      plain.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("acme", NEW_KEY, 60_000),
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "tenant keys are not configured" });
    assert.ok(!res.text.includes(NEW_KEY));
    assert.equal(rotatedAudits(plain.audit).length, 0);
  });

  it("404s an unknown tenant without enumerating the table; invalid id 400s", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("other", NEW_KEY, 60_000),
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "tenant has no key configured" });
    assert.ok(!res.text.includes("acme"), "known tenants are not enumerated");
    assert.ok(!res.text.includes(NEW_KEY));

    const bad = await req(
      ctx.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("bad id!", NEW_KEY, 60_000),
      operatorToken
    );
    assert.equal(bad.status, 400);
    assert.ok(!bad.text.includes(NEW_KEY));
    assert.equal(store.getCurrentKeyId("acme"), "acme:1");
    assert.equal(rotatedAudits(ctx.audit).length, 0);
  });

  it("rotates inside grace: new and old keys verify, audit carries ids only", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("acme", NEW_KEY, 60_000),
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      tenant: "acme",
      previousKeyId: "acme:1",
      currentKeyId: "acme:2",
      graceMs: 60_000,
    });
    assert.ok(!res.text.includes(NEW_KEY));
    assert.ok(!res.text.includes(OLD_KEY));

    assert.equal(await inboundStatus(ctx.port, NEW_KEY), 202);
    assert.equal(await inboundStatus(ctx.port, OLD_KEY), 202, "old key inside grace");

    const audits = rotatedAudits(ctx.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].tenant, "acme");
    assert.equal(audits[0].previousKeyId, "acme:1");
    assert.equal(audits[0].currentKeyId, "acme:2");
    assert.equal(audits[0].graceMs, 60_000);
    assert.equal(audits[0].keyId, "legacy");
    const dumped = JSON.stringify(ctx.audit.readAll());
    assert.ok(!dumped.includes(NEW_KEY), "secret never enters the audit log");
    assert.ok(!dumped.includes(OLD_KEY));

    const stats = await req(ctx.port, "GET", "/tenant-key-stats", undefined, operatorToken);
    assert.equal(stats.status, 200);
    assert.deepEqual(JSON.parse(stats.text).stats, [
      {
        tenant: "acme",
        currentKeyId: "acme:2",
        keyIds: ["acme:1", "acme:2"],
        previousInGrace: true,
        rotationComplete: false,
      },
    ]);
  });

  it("graceMs 0 retires the old key immediately", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("acme", NEW_KEY, 0),
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).graceMs, 0);
    now = T0 + 1; // past the inclusive retire instant
    assert.equal(await inboundStatus(ctx.port, OLD_KEY), 401);
    assert.equal(await inboundStatus(ctx.port, NEW_KEY), 202);
    assert.equal(rotatedAudits(ctx.audit).length, 1);
  });

  it("omitted graceMs defaults to 24h", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/tenant-key/rotate",
      rotateBody("acme", NEW_KEY),
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).graceMs, 86_400_000);
    assert.equal(rotatedAudits(ctx.audit)[0].graceMs, 86_400_000);
  });

  it("validation failures 400 without echoing the secret or rotating", async () => {
    const cases: unknown[] = [
      rotateBody(undefined, NEW_KEY, 60_000),
      rotateBody("", NEW_KEY, 60_000),
      rotateBody("acme", undefined, 60_000),
      rotateBody("acme", "", 60_000),
      rotateBody("acme", 42, 60_000),
      rotateBody("acme", NEW_KEY, -1),
      rotateBody("acme", NEW_KEY, "60000"),
      rotateBody("acme", NEW_KEY, null),
      "{not json",
      JSON.stringify(["acme"]),
      "",
    ];
    for (const body of cases) {
      const res = await req(ctx.port, "POST", "/tenant-key/rotate", body, operatorToken);
      assert.equal(res.status, 400, `body ${JSON.stringify(body)}`);
      assert.ok(!res.text.includes(NEW_KEY), "presented secret is never echoed");
    }
    assert.equal(store.getCurrentKeyId("acme"), "acme:1");
    assert.equal(rotatedAudits(ctx.audit).length, 0);
  });

  it("auth/scope/method failures rotate nothing", async () => {
    const body = rotateBody("acme", NEW_KEY, 60_000);
    assert.equal((await req(ctx.port, "POST", "/tenant-key/rotate", body, "wrong")).status, 403);
    assert.equal((await req(ctx.port, "POST", "/tenant-key/rotate", body)).status, 403);
    assert.equal(
      (await req(ctx.port, "GET", "/tenant-key/rotate", undefined, operatorToken)).status,
      405
    );
    assert.equal(store.getCurrentKeyId("acme"), "acme:1");
    assert.equal(rotatedAudits(ctx.audit).length, 0);

    const reader = await spawnTracked({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
      tenantKeys: store,
    });
    assert.equal(
      (await req(reader.port, "POST", "/tenant-key/rotate", body, readerKey)).status,
      403
    );
    assert.equal(store.getCurrentKeyId("acme"), "acme:1");
    assert.equal(rotatedAudits(reader.audit).length, 0);

    const plain = await spawnTracked({ tenantKeys: store });
    assert.equal(
      (await req(plain.port, "POST", "/tenant-key/rotate", body, operatorToken)).status,
      404
    );
    assert.equal(store.getCurrentKeyId("acme"), "acme:1");
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/tenant-key/rotate");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/tenant-key/rotate"]?.post;
    assert.ok(op, "OpenAPI document carries POST /tenant-key/rotate");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/tenant-key/rotate"].get, undefined);
  });
});
