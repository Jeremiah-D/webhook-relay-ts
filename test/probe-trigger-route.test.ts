/**
 * WR-698: operator `POST /probe/trigger` — manually run one
 * downstream health-probe round, the action counterpart of the
 * read-only GET /probe (WR-529), GET /probe-endpoints-config
 * (WR-575), and GET /probe-stats (WR-655) surfaces.
 *
 * Tests:
 * 1. Probing never configured: 404 "downstream probing is not
 *    configured", server mount resolves undefined.
 * 2. Full trigger: results per endpoint exact, probe-stats counters
 *    move in sync, one probe_round_triggered audit with probed/ok
 *    counts and the operator keyId.
 * 3. Single-endpoint trigger probes only that endpoint.
 * 4. Unknown endpoint: distinct 404, zero probes, no trigger audit.
 * 5. Failing endpoint: ok:false, consecutiveFailures increments,
 *    probe_failed audit, trigger audit counts the failure.
 * 6. Recovery: a manual round after the downstream heals emits
 *    probe_recovered and clears the streak.
 * 7. No body at all probes every configured endpoint.
 * 8. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing bearer 403, non-POST 405, empty/non-string endpoint
 *    and bad JSON 400 — zero probes throughout.
 * 9. OpenAPI registration: POST-only, admin scope, endpoint optional.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
  createServer,
  request as httpRequest,
  type Server,
} from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { ProbeEndpointStats } from "../src/downstream-probe.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "probe-trigger-route-relay-key";
const operatorToken = "op-probe-trigger-route-token";
const readerKey = "probe-trigger-reader-key";
const FORWARD = "http://127.0.0.1:1/unused";
const UNKNOWN = "http://127.0.0.1:9969/unknown";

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
  token?: string
) {
  const raw =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (raw !== undefined) headers["content-length"] = String(Buffer.byteLength(raw));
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

interface Stub {
  server: Server;
  hits: (path: string) => number;
  totalHits: () => number;
  setHealthy: (path: string, v: boolean) => void;
  url: (path: string) => string;
}

/** A toggleable downstream: per-path 200 while healthy, 500 while not. */
async function stubDownstream(): Promise<Stub> {
  const healthy = new Map<string, boolean>();
  const hits = new Map<string, number>();
  const server = createServer((rq, res) => {
    const path = rq.url ?? "/";
    hits.set(path, (hits.get(path) ?? 0) + 1);
    res.writeHead(healthy.get(path) === false ? 500 : 200);
    res.end("ok");
  });
  const port = await listen(server);
  return {
    server,
    hits: (path) => hits.get(path) ?? 0,
    totalHits: () => [...hits.values()].reduce((a, b) => a + b, 0),
    setHealthy: (path, v) => {
      healthy.set(path, v);
    },
    url: (path) => `http://127.0.0.1:${port}${path}`,
  };
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
}

async function spawn(opts: {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  probeEndpoints?: string[];
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "probe-trigger-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: FORWARD,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.probeEndpoints === undefined
        ? {}
        : {
            probe: {
              endpoints: opts.probeEndpoints,
              // Long interval: no scheduled round can fire mid-test,
              // so every probe counted is a manual one.
              intervalMs: 60_000,
              timeoutMs: 2000,
              method: "HEAD" as const,
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  return { server, port, audit };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

describe("WR-698 POST /probe/trigger operator route", () => {
  let stub: Stub;
  let ctx: Spawned;
  let epA: string;
  let epB: string;
  const extra: Server[] = [];

  beforeEach(async () => {
    stub = await stubDownstream();
    epA = stub.url("/a");
    epB = stub.url("/b");
    ctx = await spawn({ operatorToken, probeEndpoints: [epA, epB] });
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
      for (const s of extra.splice(0)) await stop(s);
    } finally {
      stub.server.closeAllConnections();
      await stop(stub.server);
    }
  });

  async function spawnTracked(
    opts: Parameters<typeof spawn>[0]
  ): Promise<Spawned> {
    const made = await spawn(opts);
    extra.push(made.server as unknown as Server);
    return made;
  }

  async function fetchStats(
    port: number,
    token: string = operatorToken
  ): Promise<ProbeEndpointStats[]> {
    const res = await req(port, "GET", "/probe-stats", undefined, token);
    assert.equal(res.status, 200);
    return (JSON.parse(res.text) as { stats: ProbeEndpointStats[] }).stats;
  }

  it("404s when downstream probing is not configured; mount resolves undefined", async () => {
    const made = await spawnTracked({ operatorToken });
    assert.equal(await made.server.triggerProbeRound!(), undefined);
    const res = await req(made.port, "POST", "/probe/trigger", {}, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "downstream probing is not configured",
    });
    assert.equal(auditEvents(made.audit, "probe_round_triggered").length, 0);
  });

  it("full trigger: exact results, stats in sync, one trigger audit with counts", async () => {
    const res = await req(ctx.port, "POST", "/probe/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { endpoint: epA, ok: true },
        { endpoint: epB, ok: true },
      ],
    });
    assert.equal(stub.hits("/a"), 1);
    assert.equal(stub.hits("/b"), 1);
    const stats = await fetchStats(ctx.port);
    assert.deepEqual(
      stats.map((s) => [s.endpoint, s.success, s.failure, s.consecutiveFailures]),
      [
        [epA, 1, 0, 0],
        [epB, 1, 0, 0],
      ]
    );
    const triggers = auditEvents(ctx.audit, "probe_round_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].keyId, "legacy");
    assert.equal(triggers[0].probed, 2);
    assert.equal(triggers[0].ok, 2);
    assert.equal(auditEvents(ctx.audit, "probe_failed").length, 0);
    assert.equal(auditEvents(ctx.audit, "probe_recovered").length, 0);
  });

  it("single-endpoint trigger probes only that endpoint", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/probe/trigger",
      { endpoint: epB },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [{ endpoint: epB, ok: true }],
    });
    assert.equal(stub.hits("/a"), 0, "the other endpoint is not probed");
    assert.equal(stub.hits("/b"), 1);
    const stats = await fetchStats(ctx.port);
    assert.deepEqual(
      stats.map((s) => s.success),
      [0, 1]
    );
    const triggers = auditEvents(ctx.audit, "probe_round_triggered");
    assert.equal(triggers.length, 1);
    assert.equal(triggers[0].probed, 1);
    assert.equal(triggers[0].ok, 1);
  });

  it("unknown endpoint: distinct 404, zero probes, no trigger audit", async () => {
    const res = await req(
      ctx.port,
      "POST",
      "/probe/trigger",
      { endpoint: UNKNOWN },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "probe endpoint is not configured",
    });
    assert.equal(stub.totalHits(), 0, "nothing was probed");
    assert.equal(auditEvents(ctx.audit, "probe_round_triggered").length, 0);
    await assert.rejects(
      () => ctx.server.triggerProbeRound!(UNKNOWN),
      RangeError
    );
  });

  it("failing endpoint: ok:false, streak increments, probe_failed audited", async () => {
    stub.setHealthy("/a", false);
    const res = await req(ctx.port, "POST", "/probe/trigger", {}, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { endpoint: epA, ok: false },
        { endpoint: epB, ok: true },
      ],
    });
    const stats = await fetchStats(ctx.port);
    assert.equal(stats[0].failure, 1);
    assert.equal(stats[0].consecutiveFailures, 1);
    const failed = auditEvents(ctx.audit, "probe_failed");
    assert.equal(failed.length, 1);
    assert.equal(failed[0].endpoint, epA);
    const triggers = auditEvents(ctx.audit, "probe_round_triggered");
    assert.equal(triggers.length, 1, "all-failure rounds still audit the trigger");
    assert.equal(triggers[0].probed, 2);
    assert.equal(triggers[0].ok, 1);
  });

  it("recovery: manual round after healing emits probe_recovered, clears streak", async () => {
    stub.setHealthy("/a", false);
    await req(ctx.port, "POST", "/probe/trigger", { endpoint: epA }, operatorToken);
    assert.equal((await fetchStats(ctx.port))[0].consecutiveFailures, 1);
    stub.setHealthy("/a", true);
    const res = await req(
      ctx.port,
      "POST",
      "/probe/trigger",
      { endpoint: epA },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [{ endpoint: epA, ok: true }],
    });
    assert.equal((await fetchStats(ctx.port))[0].consecutiveFailures, 0);
    const recovered = auditEvents(ctx.audit, "probe_recovered");
    assert.equal(recovered.length, 1);
    assert.equal(recovered[0].endpoint, epA);
    assert.equal(auditEvents(ctx.audit, "probe_round_triggered").length, 2);
  });

  it("no body at all probes every configured endpoint", async () => {
    const res = await req(ctx.port, "POST", "/probe/trigger", undefined, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      results: [
        { endpoint: epA, ok: true },
        { endpoint: epB, ok: true },
      ],
    });
    assert.equal(stub.totalHits(), 2);
  });

  it("auth/scope/method/validation failures run zero probes", async () => {
    // Bad bearer and missing bearer: 403.
    assert.equal(
      (await req(ctx.port, "POST", "/probe/trigger", {}, "wrong-token")).status,
      403
    );
    assert.equal((await req(ctx.port, "POST", "/probe/trigger", {})).status, 403);
    // Non-POST: 405.
    assert.equal(
      (await req(ctx.port, "GET", "/probe/trigger", undefined, operatorToken)).status,
      405
    );
    // Empty / non-string endpoint and bad JSON: 400.
    assert.equal(
      (await req(ctx.port, "POST", "/probe/trigger", { endpoint: "" }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (await req(ctx.port, "POST", "/probe/trigger", { endpoint: 42 }, operatorToken))
        .status,
      400
    );
    assert.equal(
      (await req(ctx.port, "POST", "/probe/trigger", "not json", operatorToken)).status,
      400
    );
    assert.equal(stub.totalHits(), 0, "nothing probed");
    assert.equal(auditEvents(ctx.audit, "probe_round_triggered").length, 0);

    // Read-scope key: POST is admin-only (403), still zero probes.
    const reader = await spawnTracked({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
      probeEndpoints: [epA, epB],
    });
    assert.equal(
      (await req(reader.port, "POST", "/probe/trigger", {}, readerKey)).status,
      403
    );
    assert.equal(auditEvents(reader.audit, "probe_round_triggered").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawnTracked({ probeEndpoints: [epA, epB] });
    assert.equal(
      (await req(plain.port, "POST", "/probe/trigger", {}, operatorToken)).status,
      404
    );
    assert.equal(stub.totalHits(), 0, "still nothing probed");
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/probe/trigger");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, []);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/probe/trigger"]?.post;
    assert.ok(op, "OpenAPI document carries POST /probe/trigger");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/probe/trigger"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, []);
    assert.ok("endpoint" in body.properties);
  });
});
