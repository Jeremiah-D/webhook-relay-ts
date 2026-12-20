import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import {
  createRequiredFieldsSchema,
  type EndpointSchemaRule,
} from "../src/schema.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "inbound-schema-stats-route-relay-key";
const operatorToken = "op-inbound-schema-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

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

interface StatRow {
  pattern: string;
  schemaName: string;
  schemaVersion: string;
  compatGate: string;
  compatCorpusSize: number;
  corpusSize: number;
  superseded: boolean;
}
type StatsBody = { stats: StatRow[] };

interface RelayOpts {
  operatorToken?: string;
  // undefined leaves payload schemas unconfigured; an array (possibly
  // empty) installs those rules.
  rules?: EndpointSchemaRule[];
}

async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub);
  const dir = mkdtempSync(join(tmpdir(), "inbound-schema-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.rules === undefined ? {} : { payloadSchemas: opts.rules }),
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, stub, audit, hits, port };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(
  port: number,
  payload: Record<string, unknown>,
  expectStatus = 202
) {
  const raw = Buffer.from(JSON.stringify(payload));
  const res = await request(
    port,
    "/hooks/stripe",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, expectStatus);
  return res;
}

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/inbound-schema-stats", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as StatsBody;
}

async function waitForStats(
  port: number,
  pred: (body: StatsBody) => boolean
): Promise<StatsBody> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const body = await fetchStats(port);
    if (pred(body)) return body;
    if (Date.now() > deadline) {
      throw new Error(
        `timed out waiting for inbound schema stats, last seen ${JSON.stringify(body)}`
      );
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

// Default fixture: one gated registration whose manual corpus carries
// a distinctive marker that must never appear in the read-back.
const gatedRule = (): EndpointSchemaRule => ({
  pattern: "/hooks/*",
  schema: createRequiredFieldsSchema("payment", "2", ["amount_cents"]),
  compatibilityCorpus: [
    { amount_cents: 111111, marker: "corpus-sample-marker-xyz" },
    { amount_cents: 222222 },
  ],
});

describe("WR-651 GET /inbound-schema-stats operator route", () => {
  let ctx: Spawned;
  const extra: Spawned[] = [];

  beforeEach(async () => {
    ctx = await spawnRelay({ operatorToken, rules: [gatedRule()] });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      await stop(ctx.stub);
    } finally {
      for (const made of extra.splice(0)) {
        await stop(made.server as unknown as Server);
        await stop(made.stub);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = await spawnRelay(opts);
    extra.push(made);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/inbound-schema-stats");
    assert.ok(entry, "registry holds /inbound-schema-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when payload schemas were never configured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/inbound-schema-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "payload schemas are not configured",
    });
  });

  it("reads { stats: [] } for an empty payloadSchemas table (registry still built)", async () => {
    const made = await spawn({ operatorToken, rules: [] });
    const body = await fetchStats(made.port);
    assert.deepEqual(body, { stats: [] });
    assert.deepEqual(Object.keys(body), ["stats"]);
  });

  it("reads a passed gate row exactly, key set pinned, no corpus sample text", async () => {
    const body = await fetchStats(ctx.port);
    assert.deepEqual(body, {
      stats: [
        {
          pattern: "/hooks/*",
          schemaName: "payment",
          schemaVersion: "2",
          compatGate: "passed",
          compatCorpusSize: 2,
          corpusSize: 2,
          superseded: false,
        },
      ],
    });
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.deepEqual(Object.keys(body.stats[0]), [
      "pattern",
      "schemaName",
      "schemaVersion",
      "compatGate",
      "compatCorpusSize",
      "corpusSize",
      "superseded",
    ]);
    const raw = await get(ctx.port, "/inbound-schema-stats", authHeaders);
    assert.ok(
      !raw.text.includes("corpus-sample-marker-xyz"),
      "no corpus sample payload in the read-back"
    );
    assert.ok(!raw.text.includes("111111"), "no corpus sample value in the read-back");
    assert.ok(!raw.text.includes("amount_cents"), "no validator logic in the read-back");
  });

  it("reads a corpus-less registration as not-tested with zero sizes", async () => {
    const made = await spawn({
      operatorToken,
      rules: [
        {
          pattern: "/hooks/*",
          schema: createRequiredFieldsSchema("payment", "1", ["amount_cents"]),
        },
      ],
    });
    assert.deepEqual(await fetchStats(made.port), {
      stats: [
        {
          pattern: "/hooks/*",
          schemaName: "payment",
          schemaVersion: "1",
          compatGate: "not-tested",
          compatCorpusSize: 0,
          corpusSize: 0,
          superseded: false,
        },
      ],
    });
  });

  it("corpusSize grows with accumulated accepted payloads, never on rejects", async () => {
    const made = await spawn({
      operatorToken,
      rules: [
        {
          pattern: "/hooks/*",
          schema: createRequiredFieldsSchema("payment", "1", ["amount_cents"]),
          compatibilityCorpus: { accumulate: true, maxSamples: 5 },
        },
      ],
    });
    assert.equal((await fetchStats(made.port)).stats[0].corpusSize, 0);
    await postHook(made.port, { amount_cents: 777001 });
    await waitForStats(made.port, (b) => b.stats[0]?.corpusSize === 1);
    await postHook(made.port, { currency: "usd" }, 400);
    assert.equal((await fetchStats(made.port)).stats[0].corpusSize, 1);
    await postHook(made.port, { amount_cents: 777002 });
    const body = await waitForStats(
      made.port,
      (b) => b.stats[0]?.corpusSize === 2
    );
    // The gate ran at registration against an empty corpus, so the
    // row stays not-tested even as the corpus grows afterwards.
    assert.equal(body.stats[0].compatGate, "not-tested");
    assert.equal(body.stats[0].compatCorpusSize, 0);
    const raw = await get(made.port, "/inbound-schema-stats", authHeaders);
    assert.ok(!raw.text.includes("777001"), "no accumulated sample in the read-back");
  });

  it("keeps the superseded older version row alongside the active one", async () => {
    const made = await spawn({
      operatorToken,
      rules: [
        {
          pattern: "/hooks/*",
          schema: createRequiredFieldsSchema("payment", "1", ["amount_cents"]),
        },
        gatedRule(),
      ],
    });
    assert.deepEqual(await fetchStats(made.port), {
      stats: [
        {
          pattern: "/hooks/*",
          schemaName: "payment",
          schemaVersion: "1",
          compatGate: "not-tested",
          compatCorpusSize: 0,
          corpusSize: 0,
          superseded: true,
        },
        {
          pattern: "/hooks/*",
          schemaName: "payment",
          schemaVersion: "2",
          compatGate: "passed",
          compatCorpusSize: 2,
          corpusSize: 2,
          superseded: false,
        },
      ],
    });
  });

  it("is read-only: repeated reads move neither rows nor the audit log", async () => {
    await postHook(ctx.port, { amount_cents: 4200 });
    // Wait for the terminal delivered audit event before taking the
    // audit baseline, or under load it appends between the baseline
    // and the re-read and the length comparison races the delivery,
    // not the route (the WR-642 lesson).
    const deadline = Date.now() + 5000;
    for (;;) {
      const events = ctx.audit.readAll() as Array<{ event?: string }>;
      if (events.some((e) => e.event === "delivered")) break;
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the delivered audit event");
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(ctx.port);
    const second = await fetchStats(ctx.port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ rules: [gatedRule()] });
    assert.equal(
      (await get(made.port, "/inbound-schema-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(ctx.port, "/inbound-schema-stats", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-inbound-schema-stats-token",
        })
      ).status,
      403
    );
    assert.equal((await get(ctx.port, "/inbound-schema-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/inbound-schema-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/inbound-schema-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/inbound-schema-stats"],
      "openapi.json holds /inbound-schema-stats"
    );
    assert.equal(
      doc.paths["/inbound-schema-stats"].get?.summary,
      "Inbound payload schema registry stats"
    );
    assert.equal(doc.paths["/inbound-schema-stats"].post, undefined);
  });
});
