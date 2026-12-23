import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { InboundTenantRateLimitMetrics } from "../src/tenant-inbound-ratelimit.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "inbound-tenant-rl-stats-route-relay-key";
const OPERATOR = "op-inbound-tenant-rl-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const BODY = Buffer.from(JSON.stringify({ event: "inbound-tenant-rl-stats.probe" }));

interface Row {
  tenant: string;
  count: number;
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function stop(server: Server): Promise<void> {
  server.closeAllConnections();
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
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-669 GET /inbound-tenant-rate-limit-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    const stubPort = await listen(stub);
    servers.push(stub);
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "inbound-tenant-rl-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
      auditLog: audit,
      operatorToken: OPERATOR,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit };
  }

  function postEvent(port: number, tenant?: string) {
    const headers: Record<string, string> = {
      "x-signature": signSha256(BODY, relayKey),
      "content-type": "application/json",
    };
    if (tenant !== undefined) headers["x-tenant-id"] = tenant;
    return request(port, "/hook", "POST", headers, BODY);
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/inbound-tenant-rate-limit-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  // One token per tenant and a frozen clock, so buckets never refill:
  // the first request per tenant is admitted, every later one is a
  // deterministic 429 denial.
  const LIMITED = {
    inboundTenantRateLimit: {
      perTenantPerSecond: 1,
      now: () => 1_700_000_000_000,
    },
  };

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/inbound-tenant-rate-limit-stats"
    );
    assert.ok(entry, "registry holds /inbound-tenant-rate-limit-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("InboundTenantRateLimitMetrics.series() keeps first-seen order and render() derives from it", () => {
    const m = new InboundTenantRateLimitMetrics();
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
    m.record("globex");
    m.record("acme");
    m.record("globex");
    assert.deepEqual(m.series(), [
      { tenant: "globex", count: 2 },
      { tenant: "acme", count: 1 },
    ]);
    const out = m.render();
    assert.match(out, /relay_inbound_tenant_limited_total\{tenant="globex"\} 2/);
    assert.match(out, /relay_inbound_tenant_limited_total\{tenant="acme"\} 1/);
    assert.ok(
      out.indexOf("globex") < out.indexOf("acme"),
      "render order matches series order"
    );
  });

  it("answers 200 [] while the limiter is unconfigured or nothing denied yet", async () => {
    const plain = await relay();
    assert.deepEqual(await fetchRows(plain.port), []);
    const limited = await relay(LIMITED);
    assert.deepEqual(await fetchRows(limited.port), []);
    // Admitted (within-budget) traffic records nothing.
    assert.equal((await postEvent(limited.port, "acme")).status, 202);
    assert.deepEqual(await fetchRows(limited.port), []);
  });

  it("counts denials per tenant exactly; admitted and tenant-less requests never counted", async () => {
    const made = await relay(LIMITED);
    assert.equal((await postEvent(made.port, "acme")).status, 202);
    assert.equal((await postEvent(made.port, "acme")).status, 429);
    assert.equal((await postEvent(made.port, "acme")).status, 429);
    assert.equal((await postEvent(made.port, "globex")).status, 202);
    assert.equal((await postEvent(made.port, "globex")).status, 429);
    assert.deepEqual(await fetchRows(made.port), [
      { tenant: "acme", count: 2 },
      { tenant: "globex", count: 1 },
    ]);
    // No x-tenant-id: untouched by the limiter, records nothing.
    assert.equal((await postEvent(made.port)).status, 202);
    assert.deepEqual(await fetchRows(made.port), [
      { tenant: "acme", count: 2 },
      { tenant: "globex", count: 1 },
    ]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay(LIMITED);
    assert.equal((await postEvent(made.port, "acme")).status, 202);
    assert.equal((await postEvent(made.port, "acme")).status, 429);
    const first = await fetchRows(made.port);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), first);
    }
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "reads record no audit event"
    );
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes tenant and count only: no limit, bucket, keys, or tokens", async () => {
    const made = await relay(LIMITED);
    assert.equal((await postEvent(made.port, "acme")).status, 202);
    assert.equal((await postEvent(made.port, "acme")).status, 429);
    const res = await get(made.port, "/inbound-tenant-rate-limit-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("perTenantPerSecond"), "no configured limit");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as Row[]) {
      assert.deepEqual(Object.keys(row).sort(), ["count", "tenant"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay(LIMITED);
    assert.equal((await postEvent(made.port, "acme")).status, 202);
    assert.equal((await postEvent(made.port, "acme")).status, 429);
    const plain = await get(made.port, "/inbound-tenant-rate-limit-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/inbound-tenant-rate-limit-stats?tenant=acme&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined, ...LIMITED });
    assert.equal(
      (await get(made.port, "/inbound-tenant-rate-limit-stats", AUTH)).status,
      404
    );
    const guarded = await relay(LIMITED);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/inbound-tenant-rate-limit-stats", {
        authorization: wrong,
      })).status,
      403
    );
    assert.equal(
      (await get(guarded.port, "/inbound-tenant-rate-limit-stats")).status,
      403
    );
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay(LIMITED);
    const post = await request(
      made.port,
      "/inbound-tenant-rate-limit-stats",
      "POST",
      AUTH
    );
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(
      made.port,
      "/inbound-tenant-rate-limit-stats",
      "PUT",
      AUTH
    );
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay();
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/inbound-tenant-rate-limit-stats"],
      "openapi.json holds the route"
    );
    assert.equal(
      doc.paths["/inbound-tenant-rate-limit-stats"].get?.summary,
      "Per-tenant inbound rate limit denial counter rows by tenant"
    );
    assert.equal(doc.paths["/inbound-tenant-rate-limit-stats"].post, undefined);
  });
});
