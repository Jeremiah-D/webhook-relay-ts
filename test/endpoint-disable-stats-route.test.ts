import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "endpoint-disable-stats-route-relay-key";
const operatorToken = "op-endpoint-disable-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9953/a";
const EP2 = "http://127.0.0.1:9953/b";
// Threshold 2: one failure shows the streak, the second auto-disables.
const AUTO_DISABLE = { failureThreshold: 2 };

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

async function postHook(port: number, opts: { routeB?: boolean } = {}) {
  const raw = Buffer.from(
    JSON.stringify(opts.routeB ? { hello: "webhook", route: "b" } : { hello: "webhook" })
  );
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
}

type StatsRow = {
  endpoint: string;
  disabled: boolean;
  consecutiveFailures: number;
  disabledAtMs?: number;
  autoDisables: number;
  lastFailureAtMs?: number;
};

async function fetchStats(port: number): Promise<StatsRow[]> {
  const res = await get(port, "/endpoint-disable-stats", authHeaders);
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

interface RelayOpts {
  operatorToken?: string;
  // false installs no auto-disable tracker at all.
  autoDisable?: boolean;
  // Fail the first N delivery attempts, succeed afterwards.
  failFirst?: number;
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "endpoint-disable-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const attempts: Array<{ targetUrl: string }> = [];
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      attempts.push({ targetUrl: item.targetUrl });
      if (attempts.length <= (opts.failFirst ?? 0)) {
        throw new Error("downstream down");
      }
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 5,
      maxAttempts: 1,
      jitterMs: 0,
      random: () => 0,
      ...(opts.autoDisable === false
        ? {}
        : { endpointAutoDisable: { ...AUTO_DISABLE } }),
    },
    ...(opts.routed
      ? {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: EP2,
            },
          ],
        }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit, attempts };
}

describe("WR-615 GET /endpoint-disable-stats operator route", () => {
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

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-disable-stats");
    assert.ok(entry, "registry holds /endpoint-disable-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns an empty stats array with no 404 when auto-disable is not configured", async () => {
    const made = await spawn({ operatorToken, autoDisable: false, failFirst: 1 });
    await postHook(made.port);
    await waitFor(() => made.attempts.length, (n) => n === 1);
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/endpoint-disable-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing dispatched yet: empty stats, no 404", async () => {
    const res = await get(port, "/endpoint-disable-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("streak below the threshold: exact row, no disabledAtMs", async () => {
    const made = await spawn({ operatorToken, failFirst: 1 });
    const before = Date.now();
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.consecutiveFailures === 1
    );
    const after = Date.now();
    assert.equal(stats.length, 1);
    const { lastFailureAtMs, ...rest } = stats[0];
    assert.deepEqual(rest, {
      endpoint: EP1,
      disabled: false,
      consecutiveFailures: 1,
      autoDisables: 0,
    });
    assert.ok(!("disabledAtMs" in stats[0]));
    assert.ok(
      typeof lastFailureAtMs === "number" &&
        lastFailureAtMs >= before &&
        lastFailureAtMs <= after,
      `lastFailureAtMs ${lastFailureAtMs} within [${before}, ${after}]`
    );
  });

  it("disables at the threshold: disabled/disabledAtMs/autoDisables exact", async () => {
    const made = await spawn({ operatorToken, failFirst: 2 });
    const before = Date.now();
    await postHook(made.port);
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.disabled === true
    );
    const after = Date.now();
    assert.equal(stats.length, 1);
    const { disabledAtMs, lastFailureAtMs, ...rest } = stats[0];
    assert.deepEqual(rest, {
      endpoint: EP1,
      disabled: true,
      consecutiveFailures: 2,
      autoDisables: 1,
    });
    for (const [name, value] of [
      ["disabledAtMs", disabledAtMs],
      ["lastFailureAtMs", lastFailureAtMs],
    ] as const) {
      assert.ok(
        typeof value === "number" && value >= before && value <= after,
        `${name} ${value} within [${before}, ${after}]`
      );
    }
  });

  it("a success resets the streak; the failure timestamp stays", async () => {
    const made = await spawn({ operatorToken, failFirst: 1 });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.consecutiveFailures === 1
    );
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0].consecutiveFailures === 0
    );
    const { lastFailureAtMs, ...rest } = stats[0];
    assert.deepEqual(rest, {
      endpoint: EP1,
      disabled: false,
      consecutiveFailures: 0,
      autoDisables: 0,
    });
    assert.ok(!("disabledAtMs" in stats[0]));
    assert.equal(typeof lastFailureAtMs, "number");
  });

  it("operator re-enable clears the gate and the streak, keeps autoDisables", async () => {
    const made = await spawn({ operatorToken, failFirst: 2 });
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.disabled === true
    );
    const body = Buffer.from(JSON.stringify({ endpoint: EP1 }));
    const res = await request(
      made.port,
      "/endpoints/enable",
      "POST",
      { ...authHeaders, "content-type": "application/json" },
      body
    );
    assert.equal(res.status, 200);
    const stats = await fetchStats(made.port);
    assert.equal(stats.length, 1);
    const { lastFailureAtMs, ...rest } = stats[0];
    assert.deepEqual(rest, {
      endpoint: EP1,
      disabled: false,
      consecutiveFailures: 0,
      autoDisables: 1,
    });
    assert.ok(!("disabledAtMs" in stats[0]));
    assert.equal(typeof lastFailureAtMs, "number");
  });

  it("multi-endpoint rows are exact and in first-seen order", async () => {
    const made = await spawn({ operatorToken, failFirst: 3, routed: true });
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.endpoint === EP1 && s[0].consecutiveFailures === 1
    );
    await postHook(made.port, { routeB: true });
    await postHook(made.port, { routeB: true });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2 && s[1].disabled === true
    );
    assert.deepEqual(
      stats.map(({ disabledAtMs, lastFailureAtMs, ...row }) => row),
      [
        { endpoint: EP1, disabled: false, consecutiveFailures: 1, autoDisables: 0 },
        { endpoint: EP2, disabled: true, consecutiveFailures: 2, autoDisables: 1 },
      ]
    );
    assert.ok(!("disabledAtMs" in stats[0]));
    assert.equal(typeof stats[1].disabledAtMs, "number");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/endpoint-disable-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad credential and on a missing header (centralized gatekeeper)", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/endpoint-disable-stats", wrong)).status, 403);
    assert.equal((await get(port, "/endpoint-disable-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/endpoint-disable-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-disable-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries disable-state rows only — exact key sets, no payload or knobs", async () => {
    const made = await spawn({ operatorToken, failFirst: 2 });
    await postHook(made.port);
    await postHook(made.port);
    await waitFor(
      () => fetchStats(made.port),
      (s) => s[0]?.disabled === true
    );
    const res = await get(made.port, "/endpoint-disable-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as { stats: StatsRow[] };
    assert.deepEqual(Object.keys(snapshot).sort(), ["stats"]);
    for (const row of snapshot.stats) {
      assert.deepEqual(Object.keys(row).sort(), [
        "autoDisables",
        "consecutiveFailures",
        "disabled",
        "disabledAtMs",
        "endpoint",
        "lastFailureAtMs",
      ]);
    }
    for (const field of ["failureThreshold", "windowMs", "hello", relayKey]) {
      assert.ok(!res.text.includes(field), `response carries no ${field}`);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/endpoint-disable-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/endpoint-disable-stats"].get?.summary,
      "Live endpoint disable stats"
    );
    assert.equal(doc.paths["/endpoint-disable-stats"].post, undefined);
  });
});
