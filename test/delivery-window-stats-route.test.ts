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
import { TENANT_ID_HEADER } from "../src/tenant.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "delivery-window-stats-route-relay-key";
const operatorToken = "op-delivery-window-stats-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9966/hook";
const EP2 = "http://127.0.0.1:9966/other";
// 2026-01-05 is a Monday. 02:00 UTC is outside the 09:00-18:00 UTC
// window (parked); 12:00 UTC is inside it (open). For the
// Asia/Shanghai window, 12:00 UTC is 20:00 local (closed).
const CLOSED_NOW = Date.UTC(2026, 0, 5, 2, 0, 0);
const OPEN_NOW = Date.UTC(2026, 0, 5, 12, 0, 0);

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
  headers: Record<string, string> = {},
  payload: Record<string, unknown> = {}
) {
  const raw = Buffer.from(JSON.stringify({ hello: "webhook", ...payload }));
  const res = await request(
    port,
    "/",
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
  return JSON.parse(res.text) as Record<string, unknown>;
}

type WindowRow = {
  endpoint: string;
  tenant?: string;
  window: string;
  timezone?: string;
  holidayRegion?: string;
  holidayStrategy?: string;
  delayed: number;
  open: boolean;
};

async function fetchStats(port: number): Promise<WindowRow[]> {
  const res = await get(port, "/delivery-window-stats", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { stats: WindowRow[] }).stats;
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
  // "none" leaves delivery windows unconfigured; "utc" puts EP1 on a
  // 09:00-18:00 UTC window; "tz" on 09:00-18:00 Asia/Shanghai;
  // "holiday" adds a skip calendar covering 2026-01-05; "multi" also
  // windows EP2 and content-routes { route: "b" } payloads there.
  windows?: "none" | "utc" | "tz" | "holiday" | "multi";
  now?: number;
}

/**
 * A relay whose downstream accepts immediately, with a mutable
 * injected delivery-window clock so park/open states are
 * deterministic. Parked deliveries re-arm on a real timer hours out,
 * so they never flush mid-test.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "delivery-window-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const hits: string[] = [];
  let now = opts.now ?? CLOSED_NOW;
  const kind = opts.windows ?? "utc";
  const deliveryWindow =
    kind === "none"
      ? undefined
      : {
          ...(kind === "tz"
            ? { tzWindows: { [EP1]: { window: "09:00-18:00", timezone: "Asia/Shanghai" } } }
            : {
                windows:
                  kind === "multi"
                    ? { [EP1]: "09:00-18:00", [EP2]: "09:00-18:00" }
                    : { [EP1]: "09:00-18:00" },
              }),
          ...(kind === "holiday"
            ? {
                holidays: {
                  [EP1]: { dates: ["2026-01-05"], region: "CN", strategy: "skip" as const },
                },
              }
            : {}),
          now: () => now,
        };
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      hits.push(item.targetUrl);
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 50,
      maxDelayMs: 1000,
      maxAttempts: 3,
      jitterMs: 0,
      random: () => 0,
      urgent: { maxUrgentPerSecond: 10000, now: () => 0 },
      ...(deliveryWindow === undefined ? {} : { deliveryWindow }),
    },
    ...(kind === "multi"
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
  return {
    server,
    audit,
    hits,
    setNow: (value: number) => {
      now = value;
    },
  };
}

describe("WR-631 GET /delivery-window-stats operator route", () => {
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
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-window-stats");
    assert.ok(entry, "registry holds /delivery-window-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("unconfigured: { stats: [] }, no 404, no audit event", async () => {
    const made = await spawn({ operatorToken, windows: "none" });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/delivery-window-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but never parked: { stats: [] }, no 404", async () => {
    const res = await get(port, "/delivery-window-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { stats: [] });
  });

  it("outside-window delivery parks: exact row, nothing dispatched", async () => {
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.delayed === 1
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, window: "09:00-18:00", delayed: 1, open: false },
    ]);
    assert.equal(ctx.hits.length, 0, "parked delivery never dispatched");
  });

  it("repeated parks increment delayed exactly", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.delayed === 3
    );
    assert.deepEqual(stats, [
      { endpoint: EP1, window: "09:00-18:00", delayed: 3, open: false },
    ]);
  });

  it("clock entering the window flips open, delayed is retained", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.delayed === 1 && s[0]!.open === false
    );
    ctx.setNow(OPEN_NOW);
    assert.deepEqual(await fetchStats(port), [
      { endpoint: EP1, window: "09:00-18:00", delayed: 1, open: true },
    ]);
  });

  it("timezone window row carries timezone", async () => {
    // 12:00 UTC is 20:00 in Asia/Shanghai: outside 09:00-18:00 local.
    const made = await spawn({ operatorToken, windows: "tz", now: OPEN_NOW });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.delayed === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        window: "09:00-18:00",
        timezone: "Asia/Shanghai",
        delayed: 1,
        open: false,
      },
    ]);
  });

  it("holiday calendar row carries holidayRegion and holidayStrategy", async () => {
    // 12:00 UTC is inside the window, but 2026-01-05 is a skip
    // holiday, so the delivery parks for the day.
    const made = await spawn({ operatorToken, windows: "holiday", now: OPEN_NOW });
    await postHook(made.port);
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 1 && s[0]!.delayed === 1
    );
    assert.deepEqual(stats, [
      {
        endpoint: EP1,
        window: "09:00-18:00",
        holidayRegion: "CN",
        holidayStrategy: "skip",
        delayed: 1,
        open: false,
      },
    ]);
    assert.equal(made.hits.length, 0, "holiday-parked delivery never dispatched");
  });

  it("tenant row carries tenant, default row omits it", async () => {
    await postHook(port, { [TENANT_ID_HEADER]: "acme" });
    await postHook(port);
    const stats = await waitFor(
      () => fetchStats(port),
      (s) => s.length === 2
    );
    const tenantRow = stats.find((r) => r.tenant === "acme");
    const defaultRow = stats.find((r) => r.tenant === undefined);
    assert.deepEqual(tenantRow, {
      endpoint: EP1,
      tenant: "acme",
      window: "09:00-18:00",
      delayed: 1,
      open: false,
    });
    assert.deepEqual(defaultRow, {
      endpoint: EP1,
      window: "09:00-18:00",
      delayed: 1,
      open: false,
    });
    assert.ok(
      !Object.prototype.hasOwnProperty.call(defaultRow, "tenant"),
      "default row omits the tenant key entirely"
    );
  });

  it("reviseDeliveryWindow moves the row's window, delayed is retained", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.delayed === 1
    );
    ctx.server.reviseDeliveryWindow(EP1, "20:00-23:00");
    assert.deepEqual(await fetchStats(port), [
      { endpoint: EP1, window: "20:00-23:00", delayed: 1, open: false },
    ]);
  });

  it("multiple endpoints produce the exact row set", async () => {
    const made = await spawn({ operatorToken, windows: "multi" });
    await postHook(made.port);
    await postHook(made.port, {}, { route: "b" });
    const stats = await waitFor(
      () => fetchStats(made.port),
      (s) => s.length === 2
    );
    const byEndpoint = new Map(stats.map((r) => [r.endpoint, r]));
    assert.deepEqual(byEndpoint.get(EP1), {
      endpoint: EP1,
      window: "09:00-18:00",
      delayed: 1,
      open: false,
    });
    assert.deepEqual(byEndpoint.get(EP2), {
      endpoint: EP2,
      window: "09:00-18:00",
      delayed: 1,
      open: false,
    });
  });

  it("query parameters do not filter the table", async () => {
    await postHook(port);
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1
    );
    const res = await get(
      port,
      `/delivery-window-stats?endpoint=${encodeURIComponent(EP2)}&tenant=acme`,
      authHeaders
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      stats: [{ endpoint: EP1, window: "09:00-18:00", delayed: 1, open: false }],
    });
  });

  it("carries counters and specs only — exact key set, no payload leakage", async () => {
    await postHook(port, {}, { marker: "delivery-window-stats-marker" });
    await waitFor(
      () => fetchStats(port),
      (s) => s.length === 1 && s[0]!.delayed === 1
    );
    const res = await get(port, "/delivery-window-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as {
      stats: Array<Record<string, unknown>>;
    };
    assert.deepEqual(Object.keys(body), ["stats"]);
    assert.equal(body.stats.length, 1);
    assert.deepEqual(Object.keys(body.stats[0]!).sort(), [
      "delayed",
      "endpoint",
      "open",
      "window",
    ]);
    assert.ok(!res.text.includes("delivery-window-stats-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 404 without a token, 403 on bad/missing bearer, 405 non-GET", async () => {
    const made = await spawn({});
    assert.equal((await get(made.port, "/delivery-window-stats", authHeaders)).status, 404);
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/delivery-window-stats", wrong)).status, 403);
    assert.equal((await get(port, "/delivery-window-stats")).status, 403);
    const post = await request(port, "/delivery-window-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/delivery-window-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/delivery-window-stats"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/delivery-window-stats"].get?.summary,
      "Live delivery window stats"
    );
    assert.equal(doc.paths["/delivery-window-stats"].post, undefined);
  });
});
