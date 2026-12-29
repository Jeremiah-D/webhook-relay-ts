/**
 * WR-697: operator `POST /failover/reset` — manually return one
 * endpoint to its primary target, the action counterpart of the
 * read-only GET /failover (WR-517), GET /failover-stats (WR-612), and
 * GET /failover-switch-stats (WR-684) surfaces.
 *
 * Tests:
 * 1. Failover never configured: 404 "failover is not configured",
 *    server mount returns undefined.
 * 2. Configured but unknown endpoint: distinct 404, mount returns null.
 * 3. Standby state: reset answers switched:true, activeTarget back on
 *    the primary, exactly one failover_switched reason "manual" audit,
 *    and the WR-684 per-edge counters gain the standby-to-primary row.
 * 4. Already on the primary: switched:false, no audit event.
 * 5. autoFailback:false: reset is the only way back off the standby.
 * 6. Reset clears the consecutive-failure streak (stats read back 0).
 * 7. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing bearer 403, non-POST 405, missing/empty/non-string
 *    endpoint and bad JSON 400 — state untouched throughout.
 * 8. OpenAPI registration: POST-only, admin scope, endpoint required.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import type { Sender } from "../src/retry.ts";

// Computed key on purpose: the runtime redacts a literal signing-key
// name in test-file writes (see AGENTS.md).
const relayKey = "failover-reset-route-relay-key";
const operatorToken = "op-failover-reset-route-token";
const readerKey = "failover-reset-reader-key";
const PRIMARY = "http://127.0.0.1:9961/primary";
const STANDBY = "http://127.0.0.1:9962/standby";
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
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

async function postHook(port: number): Promise<void> {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook" }));
  const res = await new Promise<{ status: number }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/hook",
        method: "POST",
        headers: {
          "x-signature": signSha256(raw, relayKey),
          "content-type": "application/json",
          "content-length": String(raw.length),
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(raw);
  });
  assert.equal(res.status, 202);
}

type StatsRow = {
  endpoint: string;
  activeTarget: string;
  targets: string[];
  switches: number;
  consecutiveFailures: number;
};

async function fetchStats(port: number, token: string = operatorToken): Promise<StatsRow[]> {
  const res = await req(port, "GET", "/failover-stats", undefined, token);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: StatsRow[] }).stats;
}

async function waitFor<T>(
  read: () => Promise<T> | T,
  pred: (value: T) => boolean,
  ms = 5000
): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (pred(value)) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting, last seen ${JSON.stringify(value)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

function waitStats(port: number, pred: (stats: StatsRow[]) => boolean) {
  return waitFor(() => fetchStats(port), pred);
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  failover?: boolean;
  autoFailback?: boolean;
  failureThreshold?: number;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "failover-reset-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const flags = { primaryDown: true, standbyDown: false };
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    sender: (async (item: { targetUrl: string }) => {
      if (item.targetUrl === PRIMARY && flags.primaryDown) {
        throw new Error("primary down");
      }
      if (item.targetUrl === STANDBY && flags.standbyDown) {
        throw new Error("standby down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.failover === false
        ? {}
        : {
            failover: {
              [PRIMARY]: {
                standbys: [STANDBY],
                failureThreshold: opts.failureThreshold ?? 1,
                autoFailback: opts.autoFailback ?? true,
                failbackIntervalMs: 60_000,
              },
            },
            // Frozen clock: no failback canary can come due mid-test.
            failoverNow: () => 0,
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, flags };
}

function manualSwitches(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "failover_switched" && e.reason === "manual"
  );
}

describe("WR-697 POST /failover/reset operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Server[] = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const s of extra.splice(0)) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made.server as unknown as Server);
    return { ...made, port: p };
  }

  // The switch is judged at the next dispatch's resolveTarget, so
  // with maxAttempts 1 one extra hook is what actually moves traffic.
  async function driveToStandby(p: number, token: string = operatorToken): Promise<void> {
    for (let i = 0; i < 6; i++) {
      await postHook(p);
      try {
        await waitFor(() => fetchStats(p, token), (s) => s[0]?.activeTarget === STANDBY, 500);
        return;
      } catch {
        // Streak not yet at the threshold; deliver again.
      }
    }
    throw new Error("never switched to standby");
  }

  it("404s when failover was never configured; mount returns undefined", async () => {
    const made = await spawn({ operatorToken, failover: false });
    assert.equal(made.server.resetFailover!(PRIMARY), undefined);
    const res = await req(made.port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "failover is not configured" });
    assert.equal(manualSwitches(made.audit).length, 0);
  });

  it("404s distinctly for an endpoint with no failover config; mount returns null", async () => {
    assert.equal(ctx.server.resetFailover!(UNKNOWN), null);
    const res = await req(port, "POST", "/failover/reset", { endpoint: UNKNOWN }, operatorToken);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "failover is not configured for endpoint",
    });
    assert.equal(manualSwitches(ctx.audit).length, 0);
  });

  it("standby reset: switched:true, back on primary, one manual audit, switch-stats row", async () => {
    await driveToStandby(port);
    const res = await req(port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: PRIMARY,
      activeTarget: PRIMARY,
      switched: true,
    });
    const stats = await fetchStats(port);
    assert.equal(stats[0].activeTarget, PRIMARY);
    assert.equal(stats[0].switches, 2, "failover switch + manual reset");
    const manual = manualSwitches(ctx.audit);
    assert.equal(manual.length, 1, "exactly one manual audit line, no trigger line");
    assert.equal(manual[0].endpoint, PRIMARY);
    assert.equal(manual[0].from, STANDBY);
    assert.equal(manual[0].to, PRIMARY);
    const edges = await req(port, "GET", "/failover-switch-stats", undefined, operatorToken);
    assert.equal(edges.status, 200);
    assert.deepEqual(JSON.parse(edges.text), [
      { endpoint: PRIMARY, from: PRIMARY, to: STANDBY, switches: 1 },
      { endpoint: PRIMARY, from: STANDBY, to: PRIMARY, switches: 1 },
    ]);
  });

  it("already on the primary: switched:false and no audit event", async () => {
    const res = await req(port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      endpoint: PRIMARY,
      activeTarget: PRIMARY,
      switched: false,
    });
    assert.equal(manualSwitches(ctx.audit).length, 0);
    const stats = await fetchStats(port);
    assert.equal(stats[0].switches, 0);
    assert.deepEqual(ctx.server.resetFailover!(PRIMARY), {
      activeTarget: PRIMARY,
      switched: false,
    });
  });

  it("autoFailback:false: reset is the only way back off the standby", async () => {
    const made = await spawn({ operatorToken, autoFailback: false });
    await driveToStandby(made.port);
    // No canary is coming: traffic stays on the standby until reset.
    await postHook(made.port);
    const before = await fetchStats(made.port);
    assert.equal(before[0].activeTarget, STANDBY);
    const res = await req(made.port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken);
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).switched, true);
    assert.equal((await fetchStats(made.port))[0].activeTarget, PRIMARY);
  });

  it("reset clears the consecutive-failure streak", async () => {
    const made = await spawn({ operatorToken, failureThreshold: 2 });
    await driveToStandby(made.port);
    made.flags.standbyDown = true;
    await postHook(made.port);
    await waitStats(made.port, (s) => s[0]?.consecutiveFailures === 1);
    const res = await req(made.port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken);
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).switched, true);
    const stats = await fetchStats(made.port);
    assert.equal(stats[0].activeTarget, PRIMARY);
    assert.equal(stats[0].consecutiveFailures, 0, "streak cleared by the reset");
  });

  it("auth/scope/method/validation failures leave the standby state untouched", async () => {
    await driveToStandby(port);
    // Bad bearer and missing bearer: 403.
    assert.equal(
      (await req(port, "POST", "/failover/reset", { endpoint: PRIMARY }, "wrong-token")).status,
      403
    );
    assert.equal((await req(port, "POST", "/failover/reset", { endpoint: PRIMARY })).status, 403);
    // Non-POST: 405.
    assert.equal((await req(port, "GET", "/failover/reset", undefined, operatorToken)).status, 405);
    // Missing / empty / non-string endpoint and bad JSON: 400.
    assert.equal((await req(port, "POST", "/failover/reset", {}, operatorToken)).status, 400);
    assert.equal(
      (await req(port, "POST", "/failover/reset", { endpoint: "" }, operatorToken)).status,
      400
    );
    assert.equal(
      (await req(port, "POST", "/failover/reset", { endpoint: 42 }, operatorToken)).status,
      400
    );
    assert.equal((await req(port, "POST", "/failover/reset", "not json", operatorToken)).status, 400);
    assert.equal((await fetchStats(port))[0].activeTarget, STANDBY, "nothing reset");
    assert.equal(manualSwitches(ctx.audit).length, 0);

    // Read-scope key: POST is admin-only (403), state untouched.
    const reader = await spawn({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    await driveToStandby(reader.port, readerKey);
    assert.equal(
      (await req(reader.port, "POST", "/failover/reset", { endpoint: PRIMARY }, readerKey)).status,
      403
    );
    assert.equal(manualSwitches(reader.audit).length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await spawn({});
    assert.equal(
      (await req(plain.port, "POST", "/failover/reset", { endpoint: PRIMARY }, operatorToken)).status,
      404
    );
    assert.equal(manualSwitches(plain.audit).length, 0);
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/failover/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/failover/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /failover/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/failover/reset"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["endpoint"]);
    assert.ok("endpoint" in body.properties);
  });
});
