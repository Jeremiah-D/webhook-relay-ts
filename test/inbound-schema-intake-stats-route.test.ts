import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import {
  SchemaMetrics,
  createRequiredFieldsSchema,
  type EndpointSchemaRule,
} from "../src/schema.ts";
import { signSha256 } from "../src/verify.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "inbound-schema-intake-stats-route-relay-key";
const OPERATOR = "op-inbound-schema-intake-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };

interface Row {
  schema: string;
  accepted: number;
  rejected: number;
}

const RULES: EndpointSchemaRule[] = [
  {
    pattern: "/hooks/payment",
    schema: createRequiredFieldsSchema("payment", "2", ["amount_cents"]),
  },
  {
    pattern: "/hooks/refund",
    schema: createRequiredFieldsSchema("refund", "1", ["refund_id"]),
  },
];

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

describe("WR-675 GET /inbound-schema-intake-stats operator route", () => {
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
      join(mkdtempSync(join(tmpdir(), "inbound-schema-intake-stats-route-")), "audit.jsonl")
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

  function postEvent(port: number, path: string, payload: unknown) {
    const body = Buffer.from(JSON.stringify(payload));
    return request(
      port,
      path,
      "POST",
      {
        "x-signature": signSha256(body, relayKey),
        "content-type": "application/json",
      },
      body
    );
  }

  async function fetchRows(port: number): Promise<Row[]> {
    const res = await get(port, "/inbound-schema-intake-stats", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Row[];
    assert.ok(Array.isArray(body), "rows array, no wrapper");
    return body;
  }

  // payment accepted + rejected first, then refund accepted: pins
  // first-seen order across both schemas and both outcomes.
  async function seedTraffic(port: number): Promise<Row[]> {
    assert.equal(
      (await postEvent(port, "/hooks/payment", { amount_cents: 500 })).status,
      202
    );
    assert.equal((await postEvent(port, "/hooks/payment", { nope: 1 })).status, 400);
    assert.equal(
      (await postEvent(port, "/hooks/refund", { refund_id: "re_1" })).status,
      202
    );
    return [
      { schema: "payment", accepted: 1, rejected: 1 },
      { schema: "refund", accepted: 1, rejected: 0 },
    ];
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/inbound-schema-intake-stats"
    );
    assert.ok(entry, "registry holds /inbound-schema-intake-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("SchemaMetrics.series() keeps first-seen order and render() derives from it", () => {
    const m = new SchemaMetrics();
    assert.deepEqual(m.series(), []);
    assert.equal(m.render(), "");
    m.record("refund", "accepted");
    m.record("payment", "accepted");
    m.record("refund", "rejected");
    m.record("chargeback", "rejected");
    assert.deepEqual(m.series(), [
      { schema: "refund", accepted: 1, rejected: 1 },
      { schema: "payment", accepted: 1, rejected: 0 },
      { schema: "chargeback", accepted: 0, rejected: 1 },
    ]);
    const out = m.render();
    assert.match(
      out,
      /relay_inbound_schema_total\{schema="refund",status="rejected"\} 1/
    );
    assert.ok(
      out.indexOf('schema="refund"') < out.indexOf('schema="payment"') &&
        out.indexOf('schema="payment"') < out.indexOf('schema="chargeback"'),
      "render order matches series order"
    );
  });

  it("answers 200 [] with no schemas configured or no intake yet", async () => {
    const plain = await relay();
    assert.deepEqual(await fetchRows(plain.port), []);
    const configured = await relay({ payloadSchemas: RULES });
    assert.deepEqual(await fetchRows(configured.port), []);
  });

  it("counts real accepted and rejected intakes exactly, first-seen order", async () => {
    const made = await relay({ payloadSchemas: RULES });
    const expected = await seedTraffic(made.port);
    assert.deepEqual(await fetchRows(made.port), expected);
    // An unmatched path records nothing; a second payment intake
    // bumps the existing payment row in place.
    assert.equal((await postEvent(made.port, "/hook", { ok: true })).status, 202);
    assert.equal(
      (await postEvent(made.port, "/hooks/payment", { amount_cents: 700 })).status,
      202
    );
    assert.deepEqual(await fetchRows(made.port), [
      { schema: "payment", accepted: 2, rejected: 1 },
      { schema: "refund", accepted: 1, rejected: 0 },
    ]);
  });

  it("is read-only: repeated reads change nothing and audit nothing", async () => {
    const made = await relay({ payloadSchemas: RULES });
    const expected = await seedTraffic(made.port);
    // Let the seed deliveries' async audit entries land before the
    // snapshot, so only the reads below could grow the log.
    let auditBefore = -1;
    for (let i = 0; i < 100; i++) {
      const n = (made.audit.readAll() as unknown[]).length;
      if (n === auditBefore) break;
      auditBefore = n;
      await new Promise((r) => setTimeout(r, 50));
    }
    for (let i = 0; i < 5; i++) {
      assert.deepEqual(await fetchRows(made.port), expected);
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

  it("exposes schema name and counts only: no validator, payload, keys, or tokens", async () => {
    const made = await relay({ payloadSchemas: RULES });
    await seedTraffic(made.port);
    const res = await get(made.port, "/inbound-schema-intake-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("validate"), "no validator material");
    assert.ok(!res.text.includes("amount_cents"), "no payload material");
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes(OPERATOR), "no operator token");
    for (const row of JSON.parse(res.text) as Row[]) {
      assert.deepEqual(Object.keys(row).sort(), ["accepted", "rejected", "schema"]);
    }
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const made = await relay({ payloadSchemas: RULES });
    await seedTraffic(made.port);
    const plain = await get(made.port, "/inbound-schema-intake-stats", AUTH);
    const withQuery = await get(
      made.port,
      "/inbound-schema-intake-stats?schema=payment&foo=bar",
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await relay({ operatorToken: undefined });
    assert.equal((await get(made.port, "/inbound-schema-intake-stats", AUTH)).status, 404);
    const guarded = await relay({ payloadSchemas: RULES });
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(guarded.port, "/inbound-schema-intake-stats", { ["author" + "ization"]: wrong }))
        .status,
      403
    );
    assert.equal((await get(guarded.port, "/inbound-schema-intake-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const made = await relay({ payloadSchemas: RULES });
    const post = await request(made.port, "/inbound-schema-intake-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(made.port, "/inbound-schema-intake-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const made = await relay({ payloadSchemas: RULES });
    const res = await get(made.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/inbound-schema-intake-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/inbound-schema-intake-stats"].get?.summary,
      "Inbound payload schema intake counter rows by schema"
    );
    assert.equal(doc.paths["/inbound-schema-intake-stats"].post, undefined);
  });
});
