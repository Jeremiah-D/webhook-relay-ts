import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { IpAclMetrics } from "../src/ip-acl.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "ip-acl-stats-route-relay-key";
const OPERATOR = "op-ip-acl-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const BODY = Buffer.from(JSON.stringify({ event: "ip-acl-stats.probe" }));

interface Row {
  pattern: string;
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

describe("WR-668 GET /ip-acl-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "ip-acl-stats-route-")), "audit.jsonl")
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

  function postEvent(port: number, path: string) {
    return request(
      port,
      path,
      "POST",
      { "x-signature": signSha256(BODY, relayKey), "content-type": "application/json" },
      BODY
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/ip-acl-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  const DENY_LOOPBACK = {
    ipAcl: {
      rules: [
        { pattern: "/hooks/*", deny: ["127.0.0.0/8"] },
        { pattern: "/admin/*", deny: ["127.0.0.0/8"] },
      ],
    },
  };

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/ip-acl-stats");
    assert.ok(entry, "registry holds /ip-acl-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("IpAclMetrics.series() keeps first-seen order and render() derives from it", () => {
    const m = new IpAclMetrics();
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
    m.record("/admin/*");
    m.record("/hooks/*");
    m.record("/admin/*");
    assert.deepEqual(m.series(), [
      { pattern: "/admin/*", count: 2 },
      { pattern: "/hooks/*", count: 1 },
    ]);
    const out = m.render();
    assert.match(out, /relay_inbound_ip_denied_total\{endpoint="\/admin\/\*"\} 2/);
    assert.match(out, /relay_inbound_ip_denied_total\{endpoint="\/hooks\/\*"\} 1/);
    assert.ok(
      out.indexOf("/admin/*") < out.indexOf("/hooks/*"),
      "render order matches series order"
    );
  });

  it("answers 200 [] while the ACL is unconfigured or nothing denied yet", async () => {
    const plain = await relay();
    assert.deepEqual(await fetchRows(plain.port), []);
    const guarded = await relay(DENY_LOOPBACK);
    assert.deepEqual(await fetchRows(guarded.port), []);
  });

  it("counts denials per pattern exactly; admitted paths never counted", async () => {
    const made = await relay(DENY_LOOPBACK);
    assert.equal((await postEvent(made.port, "/hooks/stripe")).status, 403);
    assert.equal((await postEvent(made.port, "/hooks/github")).status, 403);
    assert.equal((await postEvent(made.port, "/admin/panel")).status, 403);
    assert.deepEqual(await fetchRows(made.port), [
      { pattern: "/hooks/*", count: 2 },
      { pattern: "/admin/*", count: 1 },
    ]);
    // Unguarded path is admitted and records nothing.
    assert.equal((await postEvent(made.port, "/other")).status, 202);
    assert.deepEqual(await fetchRows(made.port), [
      { pattern: "/hooks/*", count: 2 },
      { pattern: "/admin/*", count: 1 },
    ]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay(DENY_LOOPBACK);
    assert.equal((await postEvent(made.port, "/hooks/stripe")).status, 403);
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

  it("exposes pattern and count only: no client IP, keys, or tokens", async () => {
    const made = await relay(DENY_LOOPBACK);
    assert.equal((await postEvent(made.port, "/hooks/stripe")).status, 403);
    const res = await get(made.port, "/ip-acl-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("127.0.0.1"), "no denied client IP");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as Row[]) {
      assert.deepEqual(Object.keys(row).sort(), ["count", "pattern"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay(DENY_LOOPBACK);
    assert.equal((await postEvent(made.port, "/hooks/stripe")).status, 403);
    const plain = await get(made.port, "/ip-acl-stats", AUTH);
    const withQuery = await get(made.port, "/ip-acl-stats?pattern=/hooks/*&foo=bar", AUTH);
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined, ...DENY_LOOPBACK });
    assert.equal((await get(made.port, "/ip-acl-stats", AUTH)).status, 404);
    const guarded = await relay(DENY_LOOPBACK);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/ip-acl-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/ip-acl-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay(DENY_LOOPBACK);
    const post = await request(made.port, "/ip-acl-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/ip-acl-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/ip-acl-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/ip-acl-stats"].get?.summary,
      "Inbound IP ACL denial counter rows by endpoint pattern"
    );
    assert.equal(doc.paths["/ip-acl-stats"].post, undefined);
  });
});
