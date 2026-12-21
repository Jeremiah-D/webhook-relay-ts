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
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { ProbeEndpointStats } from "../src/downstream-probe.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relayKey = "probe-stats-route-relay-key";
const OPERATOR = "op-probe-stats-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";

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

interface Stub {
  server: Server;
  port: number;
  hits: () => number;
  setHealthy: (v: boolean) => void;
  url: (path: string) => string;
}

/** A toggleable downstream: 200 while healthy, 500 while not. */
async function stubDownstream(): Promise<Stub> {
  let healthy = true;
  let hits = 0;
  const server = createServer((_req, res) => {
    hits += 1;
    res.writeHead(healthy ? 200 : 500);
    res.end("ok");
  });
  const port = await listen(server);
  return {
    server,
    port,
    hits: () => hits,
    setHealthy: (v: boolean) => {
      healthy = v;
    },
    url: (path: string) => `http://127.0.0.1:${port}${path}`,
  };
}

interface Spawned {
  server: RelayServer;
  port: number;
  audit: AuditLog;
}

async function spawn(opts: {
  operatorToken?: string;
  probe?: { endpoints: string[]; intervalMs: number };
}): Promise<Spawned> {
  const dir = mkdtempSync(join(tmpdir(), "probe-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: FORWARD,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.probe === undefined
        ? {}
        : {
            probe: {
              endpoints: opts.probe.endpoints,
              intervalMs: opts.probe.intervalMs,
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

async function fetchStats(port: number): Promise<ProbeEndpointStats[]> {
  const res = await get(port, "/probe-stats", AUTH);
  assert.equal(res.status, 200);
  const body = JSON.parse(res.text) as { stats: ProbeEndpointStats[] };
  assert.deepEqual(Object.keys(body), ["stats"]);
  return body.stats;
}

/** Poll the route itself until the rows satisfy `cond`. */
async function waitForStats(
  port: number,
  cond: (rows: ProbeEndpointStats[]) => boolean,
  what: string
): Promise<ProbeEndpointStats[]> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await fetchStats(port);
    if (cond(rows)) return rows;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; last rows ${JSON.stringify(rows)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-655 GET /probe-stats operator route", () => {
  let ctx: Spawned;
  let stub: Stub;
  const extraServers: Server[] = [];

  beforeEach(async () => {
    stub = await stubDownstream();
    ctx = await spawn({ operatorToken: OPERATOR });
  });

  afterEach(async () => {
    await stop(ctx.server as unknown as Server);
    while (extraServers.length > 0) {
      await stop(extraServers.pop()!);
    }
    stub.server.closeAllConnections();
    await stop(stub.server);
  });

  async function spawnTracked(
    opts: Parameters<typeof spawn>[0]
  ): Promise<Spawned> {
    const made = await spawn(opts);
    extraServers.push(made.server as unknown as Server);
    return made;
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/probe-stats");
    assert.ok(entry, "registry holds /probe-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.equal(entry.queryParams, undefined);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when downstream probing is not configured", async () => {
    assert.equal(ctx.server.getProbeConfig, undefined);
    const res = await get(ctx.port, "/probe-stats", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "downstream probing is not configured",
    });
  });

  it("reads zero rows in configured order before the first round", async () => {
    // Configured order is deliberately not alphabetical; the long
    // interval means no round has run yet, so lastProbeAtMs is absent.
    const second = stub.url("/b-health");
    const first = stub.url("/a-health");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [second, first], intervalMs: 60_000 },
    });
    assert.deepEqual(await fetchStats(made.port), [
      { endpoint: second, success: 0, failure: 0, consecutiveFailures: 0 },
      { endpoint: first, success: 0, failure: 0, consecutiveFailures: 0 },
    ]);
    assert.equal(stub.hits(), 0, "no probe round has run yet");
  });

  it("counts success, failure, and the streak across real probe rounds", async () => {
    stub.setHealthy(false);
    const ep = stub.url("/health");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [ep], intervalMs: 25 },
    });
    const failing = await waitForStats(
      made.port,
      (rows) => rows[0].failure >= 2 && rows[0].consecutiveFailures >= 2,
      "two consecutive failed probe rounds"
    );
    assert.equal(failing[0].endpoint, ep);
    assert.equal(failing[0].success, 0);
    assert.equal(typeof failing[0].lastProbeAtMs, "number");
    assert.ok(failing[0].lastProbeAtMs! > 0);
    assert.ok(stub.hits() >= 2, "the stub downstream took the probe hits");

    stub.setHealthy(true);
    const recovered = await waitForStats(
      made.port,
      (rows) => rows[0].success >= 1 && rows[0].consecutiveFailures === 0,
      "a successful probe round resetting the streak"
    );
    assert.ok(recovered[0].failure >= 2, "earlier failures stay counted");
    assert.deepEqual(Object.keys(recovered[0]).sort(), [
      "consecutiveFailures",
      "endpoint",
      "failure",
      "lastProbeAtMs",
      "success",
    ]);
  });

  it("flips 404 -> 200 on a live reviseProbeEndpoints enable", async () => {
    assert.equal((await get(ctx.port, "/probe-stats", AUTH)).status, 404);
    const ep = stub.url("/health");
    assert.deepEqual(ctx.server.reviseProbeEndpoints!({ add: [ep] }), [ep]);
    // The enabled prober takes the construction cadence (30s), so the
    // first reading is the zero row and nothing has been probed yet.
    assert.deepEqual(await fetchStats(ctx.port), [
      { endpoint: ep, success: 0, failure: 0, consecutiveFailures: 0 },
    ]);
    assert.equal(stub.hits(), 0);
  });

  it("appends a fresh zero row when an endpoint is added live", async () => {
    const ep = stub.url("/health");
    const added = stub.url("/other");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [ep], intervalMs: 60_000 },
    });
    assert.deepEqual(made.server.reviseProbeEndpoints!({ add: [added] }), [
      ep,
      added,
    ]);
    assert.deepEqual(await fetchStats(made.port), [
      { endpoint: ep, success: 0, failure: 0, consecutiveFailures: 0 },
      { endpoint: added, success: 0, failure: 0, consecutiveFailures: 0 },
    ]);
  });

  it("is read-only: reading triggers no probe and resets nothing", async () => {
    const ep = stub.url("/health");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [ep], intervalMs: 60_000 },
    });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const first = await fetchStats(made.port);
    const second = await fetchStats(made.port);
    assert.deepEqual(second, first);
    assert.equal(stub.hits(), 0, "reads never probe the downstream");
    assert.equal((made.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("exposes counters only: no cadence knobs, no signing key", async () => {
    const ep = stub.url("/health");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [ep], intervalMs: 60_000 },
    });
    const res = await get(made.port, "/probe-stats", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relayKey), "no relay signing key");
    assert.ok(!res.text.includes("intervalMs"), "no cadence knobs");
    assert.ok(!res.text.includes("timeoutMs"), "no cadence knobs");
    assert.ok(!res.text.includes("method"), "no cadence knobs");
  });

  it("ignores query parameters, like the sibling stats routes", async () => {
    const ep = stub.url("/health");
    const made = await spawnTracked({
      operatorToken: OPERATOR,
      probe: { endpoints: [ep], intervalMs: 60_000 },
    });
    const plain = await get(made.port, "/probe-stats", AUTH);
    const withQuery = await get(
      made.port,
      `/probe-stats?endpoint=${encodeURIComponent(ep)}&foo=bar`,
      AUTH
    );
    assert.equal(withQuery.status, 200);
    assert.equal(withQuery.text, plain.text);
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const made = await spawnTracked({
      probe: { endpoints: [stub.url("/health")], intervalMs: 60_000 },
    });
    assert.equal((await get(made.port, "/probe-stats", AUTH)).status, 404);
    // Built by concatenation on purpose: a literal wrong-token value is
    // rewritten by the runtime redaction pass (see AGENTS.md).
    const wrong = "Bearer " + "wrong" + "-token";
    assert.equal(
      (await get(ctx.port, "/probe-stats", { authorization: wrong })).status,
      403
    );
    assert.equal((await get(ctx.port, "/probe-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(ctx.port, "/probe-stats", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(ctx.port, "/probe-stats", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(ctx.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/probe-stats"], "openapi.json holds /probe-stats");
    assert.equal(doc.paths["/probe-stats"].get?.summary, "Live downstream probe stats");
    assert.equal(doc.paths["/probe-stats"].post, undefined);
  });
});
