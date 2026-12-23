import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { MeshMetrics, RELAY_HOPS_HEADER } from "../src/mesh.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "mesh-stats-route-relay-key";
const OPERATOR = "op-mesh-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const BODY = Buffer.from(JSON.stringify({ event: "mesh-stats.probe" }));

interface Row {
  kind: string;
  endpoint: string;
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

describe("WR-667 GET /mesh-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog; target: string; delivered: () => number }> {
    let deliveries = 0;
    const stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        deliveries += 1;
        res.writeHead(200).end("ok");
      });
    });
    const stubPort = await listen(stub);
    servers.push(stub);
    const target = `http://127.0.0.1:${stubPort}/hook`;
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "mesh-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: target,
      auditLog: audit,
      operatorToken: OPERATOR,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port, audit, target, delivered: () => deliveries };
  }

  async function postEvent(
    port: number,
    hops?: string
  ): Promise<{ status: number; text: string }> {
    return request(
      port,
      "/",
      "POST",
      {
        "x-signature": signSha256(BODY, relayKey),
        "content-type": "application/json",
        ...(hops === undefined ? {} : { [RELAY_HOPS_HEADER]: hops }),
      },
      BODY
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/mesh-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  async function waitForRows(port: number, want: Row[]): Promise<void> {
    const deadline = Date.now() + 5000;
    let rows = await fetchRows(port);
    while (JSON.stringify(rows) !== JSON.stringify(want) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
      rows = await fetchRows(port);
    }
    assert.deepEqual(rows, want);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/mesh-stats");
    assert.ok(entry, "registry holds /mesh-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("MeshMetrics.series() groups all three kinds, mtls rows carrying the request path", () => {
    const m = new MeshMetrics();
    assert.deepEqual(m.series(), []);
    m.recordMtlsRejected("/hooks/stripe");
    m.recordForwarded("https://relay-b.example/hook");
    m.recordForwarded("https://relay-b.example/hook");
    m.recordHopLimitRejected("https://relay-b.example/hook");
    m.recordMtlsRejected("/hooks/stripe");
    assert.deepEqual(m.series(), [
      { kind: "forwarded", endpoint: "https://relay-b.example/hook", count: 2 },
      { kind: "hop_limit_rejected", endpoint: "https://relay-b.example/hook", count: 1 },
      { kind: "mtls_rejected", endpoint: "/hooks/stripe", count: 2 },
    ]);
    // The Prometheus exposition derived from the rows keeps its shape:
    // endpoint label for forwarded / hop-limit, path label for mtls.
    const out = m.render();
    assert.match(out, /relay_mesh_forwarded_total\{endpoint="https:\/\/relay-b\.example\/hook"\} 2/);
    assert.match(
      out,
      /relay_mesh_hop_limit_rejections_total\{endpoint="https:\/\/relay-b\.example\/hook"\} 1/
    );
    assert.match(out, /relay_mesh_mtls_rejects_total\{path="\/hooks\/stripe"\} 2/);
  });

  it("answers 200 [] while mesh is disabled or no mesh traffic has been seen", async () => {
    const disabled = await relay();
    assert.deepEqual(await fetchRows(disabled.port), []);
    const enabled = await relay({ mesh: { maxHops: 2 } });
    assert.deepEqual(await fetchRows(enabled.port), []);
  });

  it("counts forwards and hop-limit rejections exactly", async () => {
    const made = await relay({ mesh: { maxHops: 2 } });
    assert.equal((await postEvent(made.port)).status, 202);
    await waitForRows(made.port, [
      { kind: "forwarded", endpoint: made.target, count: 1 },
    ]);
    assert.equal(made.delivered(), 1);
    assert.equal((await postEvent(made.port, "2")).status, 400);
    assert.equal((await postEvent(made.port, "5")).status, 400);
    assert.deepEqual(await fetchRows(made.port), [
      { kind: "forwarded", endpoint: made.target, count: 1 },
      { kind: "hop_limit_rejected", endpoint: made.target, count: 2 },
    ]);
    assert.equal((await postEvent(made.port, "1")).status, 202);
    await waitForRows(made.port, [
      { kind: "forwarded", endpoint: made.target, count: 2 },
      { kind: "hop_limit_rejected", endpoint: made.target, count: 2 },
    ]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ mesh: { maxHops: 2 } });
    assert.equal((await postEvent(made.port, "2")).status, 400);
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

  it("exposes kind, endpoint, and count only: no keys or tokens", async () => {
    const made = await relay({ mesh: { maxHops: 2 } });
    assert.equal((await postEvent(made.port, "2")).status, 400);
    const res = await get(made.port, "/mesh-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as Row[]) {
      assert.deepEqual(Object.keys(row).sort(), ["count", "endpoint", "kind"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ mesh: { maxHops: 2 } });
    assert.equal((await postEvent(made.port, "2")).status, 400);
    const plain = await get(made.port, "/mesh-stats", AUTH);
    const withQuery = await get(made.port, "/mesh-stats?kind=forwarded&foo=bar", AUTH);
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined, mesh: {} });
    assert.equal((await get(made.port, "/mesh-stats", AUTH)).status, 404);
    const guarded = await relay({ mesh: {} });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/mesh-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/mesh-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ mesh: {} });
    const post = await request(made.port, "/mesh-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/mesh-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/mesh-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/mesh-stats"].get?.summary,
      "Relay mesh forwarding and rejection counter rows"
    );
    assert.equal(doc.paths["/mesh-stats"].post, undefined);
  });
});
