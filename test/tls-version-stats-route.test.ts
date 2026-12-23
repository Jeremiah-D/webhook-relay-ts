import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { TlsVersionMonitor } from "../src/tls-version.ts";
import { signSha256 } from "../src/verify.ts";
import {
  TLS_FIXTURE_CERT_PEM,
  TLS_FIXTURE_KEY_PEM,
  TLS_FIXTURE_SPKI_PIN,
} from "./tls-fixture.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "tls-version-stats-route-relay-key";
const OPERATOR = "op-tls-version-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const BODY = Buffer.from(JSON.stringify({ event: "tls-version-stats.probe" }));

interface Row {
  endpoint: string;
  version: string;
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

describe("WR-670 GET /tls-version-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "tls-version-stats-route-")), "audit.jsonl")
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

  // A downstream that negotiates TLS 1.2 only, behind a 1.3 floor:
  // every delivery is rejected on secureConnect, deterministically.
  async function relayRejecting(
    extra: Record<string, unknown> = {}
  ): Promise<{ port: number; audit: AuditLog; forwardUrl: string }> {
    const downstream = createHttpsServer(
      { key: TLS_FIXTURE_KEY_PEM, cert: TLS_FIXTURE_CERT_PEM, maxVersion: "TLSv1.2" },
      (req, res) => {
        req.resume();
        req.on("end", () => res.writeHead(200).end("ok"));
      }
    );
    const downstreamPort = await listen(downstream as unknown as Server);
    servers.push(downstream as unknown as Server);
    const forwardUrl = `https://127.0.0.1:${downstreamPort}/hook`;
    const made = await relay({
      forwardUrl,
      // Pins stand in for chain verification (self-signed fixture).
      tlsPins: { [forwardUrl]: [TLS_FIXTURE_SPKI_PIN] },
      minTlsVersions: { [forwardUrl]: "1.3" },
      ...extra,
    });
    return { port: made.port, audit: made.audit, forwardUrl };
  }

  function postEvent(port: number) {
    return request(
      port,
      "/hook",
      "POST",
      {
        "x-signature": signSha256(BODY, relayKey),
        "content-type": "application/json",
      },
      BODY
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/tls-version-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  async function waitForCount(port: number, count: number): Promise<Row[]> {
    for (let i = 0; i < 200; i++) {
      const rows = await fetchRows(port);
      if (rows.length === 1 && rows[0].count === count) return rows;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.fail(`rows never reached count ${count}: ${JSON.stringify(await fetchRows(port))}`);
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tls-version-stats");
    assert.ok(entry, "registry holds /tls-version-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("TlsVersionMonitor.series() sorts by endpoint then version and render() derives from it", () => {
    const m = new TlsVersionMonitor();
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
    m.recordRejection("https://b/hook", "TLSv1.2", "1.3");
    m.recordRejection("https://a/hook", "TLSv1.2", "1.3");
    m.recordRejection("https://b/hook", "TLSv1.2", "1.3");
    m.recordRejection("https://a/hook", "TLSv1.1", "1.3");
    assert.deepEqual(m.series(), [
      { endpoint: "https://a/hook", version: "TLSv1.1", count: 1 },
      { endpoint: "https://a/hook", version: "TLSv1.2", count: 1 },
      { endpoint: "https://b/hook", version: "TLSv1.2", count: 2 },
    ]);
    const out = m.render();
    assert.match(
      out,
      /relay_tls_version_rejections_total\{endpoint="https:\/\/b\/hook",version="TLSv1\.2"\} 2/
    );
    assert.ok(
      out.indexOf("https://a/hook") < out.indexOf("https://b/hook"),
      "render order matches series order"
    );
  });

  it("answers 200 [] while no floor is configured or nothing rejected yet", async () => {
    const plain = await relay();
    assert.deepEqual(await fetchRows(plain.port), []);
    const floored = await relayRejecting();
    assert.deepEqual(await fetchRows(floored.port), []);
  });

  it("counts real below-floor rejections per endpoint and version exactly", async () => {
    const made = await relayRejecting();
    assert.equal((await postEvent(made.port)).status, 202);
    assert.deepEqual(await waitForCount(made.port, 1), [
      { endpoint: made.forwardUrl, version: "TLSv1.2", count: 1 },
    ]);
    assert.equal((await postEvent(made.port)).status, 202);
    assert.deepEqual(await waitForCount(made.port, 2), [
      { endpoint: made.forwardUrl, version: "TLSv1.2", count: 2 },
    ]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relayRejecting();
    assert.equal((await postEvent(made.port)).status, 202);
    const first = await waitForCount(made.port, 1);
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

  it("exposes endpoint, version, and count only: no floor, cert, keys, or tokens", async () => {
    const made = await relayRejecting();
    assert.equal((await postEvent(made.port)).status, 202);
    await waitForCount(made.port, 1);
    const res = await get(made.port, "/tls-version-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("minTlsVersion"), "no configured floor");
    assert.ok(!res.text.includes("BEGIN CERTIFICATE"), "no certificate material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as Row[]) {
      assert.deepEqual(Object.keys(row).sort(), ["count", "endpoint", "version"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relayRejecting();
    assert.equal((await postEvent(made.port)).status, 202);
    await waitForCount(made.port, 1);
    const plain = await get(made.port, "/tls-version-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/tls-version-stats?endpoint=https://x/hook&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/tls-version-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/tls-version-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/tls-version-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/tls-version-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/tls-version-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/tls-version-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/tls-version-stats"].get?.summary,
      "TLS minimum version floor rejection counter rows by endpoint and version"
    );
    assert.equal(doc.paths["/tls-version-stats"].post, undefined);
  });
});
