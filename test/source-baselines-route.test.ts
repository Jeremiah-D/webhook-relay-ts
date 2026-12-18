import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { appendFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import { SOURCE_BASELINE_FILE } from "../src/source-baseline.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "source-baselines-route-relay-key";
const operatorToken = "op-source-baselines-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };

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
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postHook(
  port: number,
  path: string,
  headers: Record<string, string> = {},
  marker?: string
) {
  const raw = Buffer.from(
    JSON.stringify({
      hello: "webhook",
      ...(marker === undefined ? {} : { marker }),
    })
  );
  const res = await request(
    port,
    path,
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...headers,
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

type BaselineRow = {
  endpoint: string;
  sourceIp: string;
  fingerprint: string;
  at: string;
};

type BaselineBody = { baselines: BaselineRow[]; writeErrors: number };

async function fetchBaselines(port: number): Promise<BaselineBody> {
  const res = await get(port, "/source-baselines", authHeaders);
  assert.equal(res.status, 200);
  return JSON.parse(res.text) as BaselineBody;
}

interface RelayOpts {
  operatorToken?: string;
  // false builds the relay with no sourceBaseline at all (unconfigured);
  // an object overrides the default guarded pattern.
  sourceBaseline?: false | { endpoints: string[]; dir?: string };
  // true trusts loopback as a proxy, so x-forwarded-for resolves the
  // client IP the baseline learns (a second source on demand).
  trustedProxy?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "source-baselines-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const sourceBaseline =
    opts.sourceBaseline === false
      ? undefined
      : (opts.sourceBaseline ?? { endpoints: ["/hooks/*"] });
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async () => ({
      statusCode: 200,
      body: Buffer.from("ok"),
    })) as Sender,
    ...(sourceBaseline === undefined ? {} : { sourceBaseline }),
    ...(opts.trustedProxy
      ? { ipAcl: { trustedProxies: ["127.0.0.0/8"] } }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

describe("WR-640 GET /source-baselines operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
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

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/source-baselines");
    assert.ok(entry, "registry holds /source-baselines");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when the source baseline was never configured", async () => {
    const made = await spawn({ operatorToken, sourceBaseline: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/source-baselines", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "source baseline is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing learned yet: empty baselines, no 404 (endpoints: [] too)", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/source-baselines", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { baselines: [], writeErrors: 0 });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
    // An empty pattern list still constructs a detector, so it reads
    // as configured-but-empty rather than 404ing.
    const made = await spawn({
      operatorToken,
      sourceBaseline: { endpoints: [] },
    });
    const empty = await get(made.port, "/source-baselines", authHeaders);
    assert.equal(empty.status, 200);
    assert.deepEqual(JSON.parse(empty.text), { baselines: [], writeErrors: 0 });
  });

  it("first sighting on a guarded path learns one exact row", async () => {
    await postHook(port, "/hooks/stripe");
    const body = await fetchBaselines(port);
    assert.equal(body.writeErrors, 0);
    assert.equal(body.baselines.length, 1);
    const row = body.baselines[0]!;
    assert.equal(row.endpoint, "/hooks/*");
    assert.equal(row.sourceIp, "127.0.0.1");
    assert.equal(row.fingerprint, "plain");
    assert.ok(!Number.isNaN(Date.parse(row.at)), "at is an ISO-8601 timestamp");
    assert.equal(new Date(row.at).toISOString(), row.at);
  });

  it("a repeat sighting from the same source adds no second row", async () => {
    await postHook(port, "/hooks/stripe");
    await postHook(port, "/hooks/other");
    const body = await fetchBaselines(port);
    assert.equal(body.baselines.length, 1);
    assert.equal(body.baselines[0]!.sourceIp, "127.0.0.1");
    assert.equal(body.writeErrors, 0);
  });

  it("a second source is absorbed: two rows in learning order", async () => {
    const made = await spawn({ operatorToken, trustedProxy: true });
    await postHook(made.port, "/hooks/stripe", {
      "x-forwarded-for": "198.51.100.9",
    });
    // A new (source IP, fingerprint) triple on the guarded endpoint:
    // audited as an anomaly by intake and absorbed into the baseline.
    await postHook(made.port, "/hooks/stripe", {
      "x-forwarded-for": "203.0.113.7",
    });
    const body = await fetchBaselines(made.port);
    assert.equal(body.writeErrors, 0);
    assert.deepEqual(
      body.baselines.map((r) => [r.endpoint, r.sourceIp, r.fingerprint]),
      [
        ["/hooks/*", "198.51.100.9", "plain"],
        ["/hooks/*", "203.0.113.7", "plain"],
      ]
    );
    assert.ok(
      body.baselines[0]!.at <= body.baselines[1]!.at,
      "learning order, oldest first"
    );
  });

  it("unguarded paths never learn", async () => {
    await postHook(port, "/other");
    await postHook(port, "/");
    const body = await fetchBaselines(port);
    assert.deepEqual(body, { baselines: [], writeErrors: 0 });
  });

  it("a pre-seeded persistence journal is recovered and read back, writeErrors 0", async () => {
    const baselineDir = mkdtempSync(join(tmpdir(), "source-baselines-seed-"));
    appendFileSync(
      join(baselineDir, SOURCE_BASELINE_FILE),
      JSON.stringify({
        endpoint: "/hooks/*",
        sourceIp: "203.0.113.9",
        fingerprint: "plain",
        at: "2026-01-01T00:00:00.000Z",
      }) + "\n",
      "utf8"
    );
    const made = await spawn({
      operatorToken,
      sourceBaseline: { endpoints: ["/hooks/*"], dir: baselineDir },
    });
    const res = await get(made.port, "/source-baselines", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      baselines: [
        {
          endpoint: "/hooks/*",
          sourceIp: "203.0.113.9",
          fingerprint: "plain",
          at: "2026-01-01T00:00:00.000Z",
        },
      ],
      writeErrors: 0,
    });
    assert.ok(!res.text.includes(baselineDir), "persistence dir is not read back");
  });

  it("carries baseline rows only — exact envelope and row key sets, no payload", async () => {
    await postHook(port, "/hooks/stripe", {}, "source-baselines-marker");
    const res = await get(port, "/source-baselines", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as BaselineBody;
    assert.deepEqual(Object.keys(body), ["baselines", "writeErrors"]);
    assert.deepEqual(Object.keys(body.baselines[0]!).sort(), [
      "at",
      "endpoint",
      "fingerprint",
      "sourceIp",
    ]);
    assert.ok(!res.text.includes("source-baselines-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 403 on bad or missing credential, 404 unconfigured, 405 on POST", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/source-baselines", wrong)).status, 403);
    assert.equal((await get(port, "/source-baselines")).status, 403);
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/source-baselines", authHeaders)).status,
      404
    );
    const post = await request(port, "/source-baselines", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/source-baselines"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/source-baselines"].get?.summary,
      "Learned inbound source baselines"
    );
    assert.equal(doc.paths["/source-baselines"].post, undefined);
  });
});
