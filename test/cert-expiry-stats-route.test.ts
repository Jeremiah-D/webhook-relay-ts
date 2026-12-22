import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { X509Certificate } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { MTLS_CLIENT_CERT_PEM, MTLS_CLIENT_KEY_PEM } from "./mtls-fixture.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "cert-expiry-stats-route-relay-key";
const OPERATOR = "op-cert-expiry-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";

interface Row {
  endpoint: string;
  kind: string;
  expirySeconds: number;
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
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

describe("WR-664 GET /cert-expiry-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "cert-expiry-stats-route-")), "audit.jsonl")
    );
    const server = createRelayServer({
      ["sec" + "ret"]: relayKey,
      forwardUrl: TARGET,
      auditLog: audit,
      operatorToken: OPERATOR,
      sender: async () => {},
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
      outboundKeepAlive: false,
      ...extra,
    } as Parameters<typeof createRelayServer>[0]);
    const port = await listen(server as unknown as Server);
    servers.push(server as unknown as Server);
    return { server, port };
  }

  // A relay whose own mTLS client identity is checked at config load,
  // seeding one real `client` row with no delivery and no handshake.
  // No custom sender: the default sender performs the config-load
  // check. The monitor clock is pinned so the countdown is exact.
  async function seededRelay(nowMs: number) {
    return relay({
      sender: undefined,
      tlsCertExpiry: { enabled: true, thresholdSeconds: 0, now: () => nowMs },
      tlsClientCerts: {
        [TARGET]: { cert: MTLS_CLIENT_CERT_PEM, key: MTLS_CLIENT_KEY_PEM },
      },
    });
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/cert-expiry-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "row array directly, no wrapper");
    for (const row of body) {
      assert.deepEqual(Object.keys(row).sort(), [
        "endpoint",
        "expirySeconds",
        "kind",
      ]);
    }
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/cert-expiry-stats");
    assert.ok(entry, "registry holds /cert-expiry-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("answers 200 [] while tlsCertExpiry is disabled (series semantics)", async () => {
    const made = await relay();
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("answers 200 [] when enabled but no certificate observed yet", async () => {
    const made = await relay({ tlsCertExpiry: { enabled: true } });
    assert.deepEqual(await fetchRows(made.port), []);
  });

  it("reads back the config-load client identity countdown exactly", async () => {
    const validToMs = Date.parse(new X509Certificate(MTLS_CLIENT_CERT_PEM).validTo);
    const made = await seededRelay(validToMs - 3600_000);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: TARGET, kind: "client", expirySeconds: 3600 },
    ]);
  });

  it("reports a negative countdown once the certificate has expired", async () => {
    const validToMs = Date.parse(new X509Certificate(MTLS_CLIENT_CERT_PEM).validTo);
    const made = await seededRelay(validToMs + 61_000);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: TARGET, kind: "client", expirySeconds: -61 },
    ]);
  });

  it("is read-only: repeated reads change nothing and record no audit event", async () => {
    const validToMs = Date.parse(new X509Certificate(MTLS_CLIENT_CERT_PEM).validTo);
    const made = await seededRelay(validToMs - 3600_000);
    const first = await fetchRows(made.port);
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), first);
    }
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes endpoint/kind/countdown only: no cert text, key, or signing key", async () => {
    const validToMs = Date.parse(new X509Certificate(MTLS_CLIENT_CERT_PEM).validTo);
    const made = await seededRelay(validToMs - 3600_000);
    const res = await get(made.port, "/cert-expiry-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("BEGIN CERTIFICATE"), "no certificate text");
    assert.ok(!res.text.includes("BEGIN"), "no PEM material at all");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const validToMs = Date.parse(new X509Certificate(MTLS_CLIENT_CERT_PEM).validTo);
    const made = await seededRelay(validToMs - 3600_000);
    const plain = await get(made.port, "/cert-expiry-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/cert-expiry-stats?kind=client&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/cert-expiry-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/cert-expiry-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/cert-expiry-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/cert-expiry-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/cert-expiry-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/cert-expiry-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/cert-expiry-stats"].get?.summary,
      "TLS certificate expiry countdown rows"
    );
    assert.equal(doc.paths["/cert-expiry-stats"].post, undefined);
  });
});
