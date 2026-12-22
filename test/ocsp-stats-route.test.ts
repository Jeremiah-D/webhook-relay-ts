import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { X509Certificate } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import {
  certIdForLeaf,
  derBitString,
  derEnumerated,
  derExplicit,
  derGeneralizedTime,
  derImplicit,
  derImplicitConstructed,
  derIntegerBytes,
  derNull,
  derOctetString,
  derOid,
  derSequence,
  issuerNameDer,
  type OcspCertId,
} from "../src/ocsp.ts";
import {
  TLS_FIXTURE_CERT_PEM,
  TLS_FIXTURE_KEY_PEM,
  TLS_FIXTURE_SPKI_PIN,
} from "./tls-fixture.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "ocsp-stats-route-relay-key";
const OPERATOR = "op-ocsp-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "https://downstream.example/hook";
const RESPONDER_URL = "http://127.0.0.1:9/ocsp";
const BODY = Buffer.from(JSON.stringify({ event: "ocsp-stats.probe" }));

interface Row {
  endpoint: string;
  status: string;
  count: number;
}

function pemDer(pem: string): Buffer {
  return Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
}

const LEAF_DER = pemDer(TLS_FIXTURE_CERT_PEM);
const CERT_ID = certIdForLeaf(LEAF_DER);

/** Build a minimal RFC 6960 OCSPResponse for `certId` with the given SingleResponse status. */
function buildOcspResponse(certId: OcspCertId, status: "good" | "revoked" | "unknown"): Buffer {
  const certIdDer = derSequence(
    derSequence(derOid("1.3.14.3.2.26"), derNull()),
    derOctetString(certId.issuerNameHash),
    derOctetString(certId.issuerKeyHash),
    derIntegerBytes(certId.serialNumber)
  );
  const certStatus =
    status === "good"
      ? derImplicit(0, Buffer.alloc(0))
      : status === "unknown"
        ? derImplicit(2, Buffer.alloc(0))
        : derImplicitConstructed(1, derGeneralizedTime("20261013000000Z"));
  const single = derSequence(certIdDer, certStatus, derGeneralizedTime("20261014000000Z"));
  const tbs = derSequence(
    derExplicit(1, issuerNameDer(LEAF_DER)),
    derGeneralizedTime("20261014000000Z"),
    derSequence(single)
  );
  const basic = derSequence(
    tbs,
    derSequence(derOid("1.2.840.113549.1.1.11"), derNull()),
    derBitString(Buffer.from([0, 0xde, 0xad]))
  );
  return derSequence(
    derEnumerated(0),
    derExplicit(
      0,
      derSequence(derOid("1.3.6.1.5.5.7.48.1.1"), derOctetString(basic))
    )
  );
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

describe("WR-665 GET /ocsp-stats operator route", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await stop(servers.pop()!);
    }
  });

  async function relay(
    extra: Record<string, unknown> = {}
  ): Promise<{ server: RelayServer; port: number; audit: AuditLog }> {
    const audit = new AuditLog(
      join(mkdtempSync(join(tmpdir(), "ocsp-stats-route-")), "audit.jsonl")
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
    return { server, port, audit };
  }

  // A relay delivering for real to a local HTTPS downstream whose
  // certificate is pinned and OCSP-checked through the documented
  // responderFetcher injection point (never a real responder). No
  // custom sender: the default sender performs the handshake check.
  // outboundKeepAlive stays off, so every delivery re-handshakes and
  // re-checks instead of reusing a verified pooled socket.
  async function ocspRelay(
    fetcher: () => Promise<Buffer>,
    mode: "fail-open" | "fail-closed" = "fail-open"
  ) {
    let hits = 0;
    let fetches = 0;
    const downstream = createHttpsServer(
      { key: TLS_FIXTURE_KEY_PEM, cert: TLS_FIXTURE_CERT_PEM },
      (_req, res) => {
        hits += 1;
        res.writeHead(200).end("ok");
      }
    );
    const downstreamPort = await listen(downstream as unknown as Server);
    servers.push(downstream as unknown as Server);
    const forwardUrl = `https://127.0.0.1:${downstreamPort}/hook`;
    const made = await relay({
      sender: undefined,
      forwardUrl,
      tlsPins: { [forwardUrl]: [TLS_FIXTURE_SPKI_PIN] },
      tlsOcsp: {
        [forwardUrl]: {
          mode,
          responderUrl: RESPONDER_URL,
          responderFetcher: async () => {
            fetches += 1;
            return fetcher();
          },
        },
      },
    });
    async function postEvent(): Promise<number> {
      const res = await request(
        made.port,
        "/",
        "POST",
        {
          "x-signature": signSha256(BODY, relayKey),
          "content-type": "application/json",
        },
        BODY
      );
      return res.status;
    }
    // The OCSP verdict is counted before any payload byte is written,
    // so a downstream hit implies the row is already recorded.
    async function waitForHits(n: number): Promise<void> {
      const deadline = Date.now() + 8000;
      while (hits < n) {
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${n} downstream hits`);
        await new Promise((r) => setTimeout(r, 25));
      }
    }
    async function waitForAudit(event: string): Promise<void> {
      const deadline = Date.now() + 8000;
      for (;;) {
        const events = made.audit.readAll() as Array<Record<string, unknown>>;
        if (events.some((e) => e.event === event)) return;
        if (Date.now() > deadline) throw new Error(`timed out waiting for audit event ${event}`);
        await new Promise((r) => setTimeout(r, 25));
      }
    }
    return {
      ...made,
      forwardUrl,
      postEvent,
      waitForHits,
      waitForAudit,
      hits: () => hits,
      fetches: () => fetches,
    };
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/ocsp-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "row array directly, no wrapper");
    for (const row of body) {
      assert.deepEqual(Object.keys(row).sort(), ["count", "endpoint", "status"]);
    }
    return body;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/ocsp-stats");
    assert.ok(entry, "registry holds /ocsp-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("answers 404 while no tlsOcsp is configured", async () => {
    const made = await relay();
    const res = await get(made.port, "/ocsp-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "OCSP revocation checking is not configured",
    });
  });

  it("answers 200 [] when configured but no check has run yet", async () => {
    const made = await ocspRelay(async () => buildOcspResponse(CERT_ID, "good"));
    assert.deepEqual(await fetchRows(made.port), []);
    assert.equal(made.fetches(), 0, "reading alone triggers no OCSP query");
  });

  it("reads back a good verdict row exactly, counting each re-check", async () => {
    const made = await ocspRelay(async () => buildOcspResponse(CERT_ID, "good"));
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(1);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: made.forwardUrl, status: "good", count: 1 },
    ]);
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(2);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: made.forwardUrl, status: "good", count: 2 },
    ]);
  });

  it("counts a fail-open responder failure as an error row and still delivers", async () => {
    const made = await ocspRelay(async () => {
      throw new Error("responder down");
    });
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(1);
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: made.forwardUrl, status: "error", count: 1 },
    ]);
  });

  it("counts a revoked verdict row and rejects the delivery", async () => {
    const made = await ocspRelay(
      async () => buildOcspResponse(CERT_ID, "revoked"),
      "fail-closed"
    );
    assert.equal(await made.postEvent(), 202);
    await made.waitForAudit("ocsp_revoked");
    assert.deepEqual(await fetchRows(made.port), [
      { endpoint: made.forwardUrl, status: "revoked", count: 1 },
    ]);
    assert.equal(made.hits(), 0, "revoked peer never observes the payload");
  });

  it("is read-only: repeated reads change nothing, query nothing, audit nothing", async () => {
    const made = await ocspRelay(async () => buildOcspResponse(CERT_ID, "good"));
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(1);
    const first = await fetchRows(made.port);
    const fetchesBefore = made.fetches();
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), first);
    }
    assert.equal(made.fetches(), fetchesBefore, "reads trigger no OCSP query");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "reads record no audit event"
    );
    const res = await get(made.port, "/operator-audit", AUTH);
    assert.equal(res.status, 200);
    assert.equal((JSON.parse(res.text) as { entries: unknown[] }).entries.length, 0);
  });

  it("exposes endpoint/status/count only: no serial, cert text, or keys", async () => {
    const made = await ocspRelay(async () => buildOcspResponse(CERT_ID, "good"));
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(1);
    const res = await get(made.port, "/ocsp-stats", AUTH);
    assert.equal(res.status, 200);
    const serial = new X509Certificate(TLS_FIXTURE_CERT_PEM).serialNumber;
    assert.ok(!res.text.toLowerCase().includes(serial.toLowerCase()), "no cert serial");
    assert.ok(!res.text.includes("BEGIN"), "no PEM material at all");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await ocspRelay(async () => buildOcspResponse(CERT_ID, "good"));
    assert.equal(await made.postEvent(), 202);
    await made.waitForHits(1);
    const plain = await get(made.port, "/ocsp-stats", AUTH);
    const withQuery = await get(made.port, "/ocsp-stats?status=good&foo=bar", AUTH);
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/ocsp-stats", AUTH)).status, 404);
    const guarded = await relay();
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/ocsp-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(guarded.port, "/ocsp-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay();
    const post = await request(made.port, "/ocsp-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/ocsp-stats", "PUT", AUTH);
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
    assert.ok(doc.paths["/ocsp-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/ocsp-stats"].get?.summary,
      "Outbound OCSP revocation outcome rows"
    );
    assert.equal(doc.paths["/ocsp-stats"].post, undefined);
  });
});
