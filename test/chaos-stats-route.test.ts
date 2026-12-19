import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { ChaosFaultRule } from "../src/chaos.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "chaos-stats-route-relay-key";
const operatorToken = "op-chaos-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9933/hook";
const EP2 = "http://127.0.0.1:9934/hook";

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

async function postHook(port: number, payload: Record<string, unknown> = {}) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

type StatsBody = { stats: Record<string, Record<string, number>> };

async function fetchStats(port: number): Promise<StatsBody> {
  const res = await get(port, "/chaos-stats", authHeaders);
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
      throw new Error(`timed out waiting for chaos stats, last seen ${JSON.stringify(body)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  // undefined leaves chaos unconfigured; a table installs those rules.
  chaosRules?: Record<string, ChaosFaultRule>;
  // true injects a custom sender (chaos never wraps it, WR-641 pin).
  customSender?: boolean;
}

/**
 * A relay with a live chaos drill on the default sender: EP1 (the
 * forward URL) holds each attempt 5ms then answers a synthetic 500,
 * EP2 (reached via content routing on { route: "b" }) fails each
 * attempt with a simulated ECONNRESET. Both terminal faults throw
 * before any network byte is written, so the logical endpoints are
 * never dialled. maxAttempts 1 keeps one post = one attempt = one
 * injection per configured fault, so counts are exact.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "chaos-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    ...(opts.chaosRules === undefined
      ? {}
      : { chaos: { rules: opts.chaosRules } }),
    contentRoutes: [
      {
        id: "to-b",
        matchers: [{ field: "route", op: "equals", value: "b" }],
        targetUrl: EP2,
      },
    ],
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 1,
      jitterMs: 0,
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

const drillRules: Record<string, ChaosFaultRule> = {
  [EP1]: { latencyMs: 5, statusCode: 500 },
  [EP2]: { resetConnection: true },
};

describe("WR-641 GET /chaos-stats operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken, chaosRules: drillRules });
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/chaos-stats");
    assert.ok(entry, "registry holds /chaos-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact wording when chaos was never configured", async () => {
    const made = await spawn({ operatorToken });
    const res = await get(made.port, "/chaos-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "chaos is not configured" });
  });

  it("404s for a custom sender, which never carries chaos", async () => {
    // Chaos wraps only the default sender; with a custom sender
    // injected there is no metrics object, so the route 404s even
    // though a chaos table was passed in the options.
    const made = await spawn({ operatorToken, chaosRules: drillRules, customSender: true });
    const res = await get(made.port, "/chaos-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "chaos is not configured" });
  });

  it("reads { stats: {} } when configured but nothing injected yet", async () => {
    const body = await fetchStats(port);
    assert.deepEqual(body, { stats: {} });
    assert.deepEqual(Object.keys(body), ["stats"]);
  });

  it("counts latency and status injections per attempt, exactly", async () => {
    await postHook(port);
    await postHook(port);
    const body = await waitForStats(
      port,
      (b) => b.stats[EP1]?.status === 2 && b.stats[EP1]?.latency === 2
    );
    assert.deepEqual(body, { stats: { [EP1]: { latency: 2, status: 2 } } });
    assert.deepEqual(Object.keys(body), ["stats"]);
  });

  it("counts reset injections and reads the multi-endpoint table verbatim", async () => {
    await postHook(port);
    await postHook(port, { route: "b" });
    await postHook(port, { route: "b" });
    await postHook(port, { route: "b" });
    const body = await waitForStats(
      port,
      (b) => b.stats[EP1]?.status === 1 && b.stats[EP2]?.reset === 3
    );
    assert.deepEqual(body, {
      stats: {
        [EP1]: { latency: 1, status: 1 },
        [EP2]: { reset: 3 },
      },
    });
    // Only kinds actually injected appear — no zero-filled kinds.
    assert.ok(!("reset" in body.stats[EP1]));
    assert.ok(!("latency" in body.stats[EP2]));
    assert.ok(!("status" in body.stats[EP2]));
  });

  it("keeps the tally after reviseChaosRules clears every rule", async () => {
    await postHook(port);
    await waitForStats(port, (b) => b.stats[EP1]?.status === 1);
    ctx.server.reviseChaosRules!({ [EP1]: null, [EP2]: null });
    // The rule table is empty (WR-581 read-back) ...
    const rules = await get(port, "/chaos-rules-config", authHeaders);
    assert.equal(rules.status, 200);
    assert.deepEqual(JSON.parse(rules.text), {});
    // ... but what the drill did stays on the tally.
    assert.deepEqual(await fetchStats(port), {
      stats: { [EP1]: { latency: 1, status: 1 } },
    });
  });

  it("is read-only: repeated reads move neither counts nor the audit log", async () => {
    await postHook(port);
    await waitForStats(port, (b) => b.stats[EP1]?.status === 1);
    // The injection counter moves when the fault fires, before the
    // attempt settles; the terminal `dead_letter` audit event (the
    // synthetic 500 with maxAttempts 1) lands after it. Wait for that
    // event before taking the audit baseline, or under load it
    // appends between the baseline and the re-read and the length
    // comparison races the delivery, not the route (the same race
    // that reddened CI on the WR-642 sibling test, 2026-12-19).
    const deadline = Date.now() + 5000;
    for (;;) {
      const events = ctx.audit.readAll() as Array<{ event?: string }>;
      if (events.some((e) => e.event === "dead_letter")) break;
      if (Date.now() > deadline) {
        throw new Error("timed out waiting for the dead_letter audit event");
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const first = await fetchStats(port);
    const second = await fetchStats(port);
    assert.deepEqual(second, first);
    assert.equal((ctx.audit.readAll() as unknown[]).length, auditBefore);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ chaosRules: drillRules });
    assert.equal((await get(made.port, "/chaos-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/chaos-stats", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-chaos-stats-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/chaos-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/chaos-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/chaos-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/chaos-stats"], "openapi.json holds /chaos-stats");
    assert.equal(doc.paths["/chaos-stats"].get?.summary, "Chaos drill injection counts");
    assert.equal(doc.paths["/chaos-stats"].post, undefined);
  });
});
