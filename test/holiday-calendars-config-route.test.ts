import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "holiday-calendars-config-route-relay-key";
const operatorToken = "op-holiday-calendars-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";
const epA = "http://a.example/hook";
const epB = "http://b.example/hook";
const epC = "http://c.example/hook";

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
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * A relay with delivery windows on (EP_A UTC 09:00-18:00 with a
 * shrink calendar, EP_B 09:00-18:00 Asia/Shanghai with a defer
 * calendar, EP_C UTC 09:00-18:00 with no calendar yet), unless
 * `deliveryWindow: false` leaves them unconfigured. No event is ever
 * dispatched: the route reads the live config only, so the dummy
 * forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; deliveryWindow?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: logicalUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
      ...(opts.deliveryWindow === false
        ? {}
        : {
            deliveryWindow: {
              windows: { [epA]: "09:00-18:00", [epC]: "09:00-18:00" },
              tzWindows: {
                [epB]: { window: "09:00-18:00", timezone: "Asia/Shanghai" },
              },
              holidays: {
                [epA]: {
                  dates: ["2026-01-05"],
                  region: "CN",
                  strategy: "shrink",
                  holidayWindow: "10:00-12:00",
                },
                [epB]: { dates: ["2026-01-06"], region: "CN", strategy: "defer" },
              },
            },
          }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

const epARow = {
  endpoint: epA,
  region: "CN",
  strategy: "shrink",
  dates: ["2026-01-05"],
  holidayWindow: "10:00-12:00",
};
const epBRow = {
  endpoint: epB,
  region: "CN",
  strategy: "defer",
  dates: ["2026-01-06"],
};

describe("WR-577 GET /holiday-calendars-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "holiday-calendars-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/holiday-calendars-config");
    assert.ok(entry, "registry holds /holiday-calendars-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact full table (two rows, endpoint order, all fields)", async () => {
    const res = await get(port, "/holiday-calendars-config", authHeaders);
    assert.equal(res.status, 200);
    // Rows list every calendar-configured endpoint in first-configured
    // order (plain windows before timezone windows), each with the
    // full snapshot — region, strategy, sorted dates, and the explicit
    // holidayWindow when one was configured.
    assert.deepEqual(JSON.parse(res.text), [epARow, epBRow]);
    assert.deepEqual(server.getHolidayCalendars!(), [epARow, epBRow]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("rows carry no per-endpoint live window-parking state", async () => {
    const res = await get(port, "/holiday-calendars-config", authHeaders);
    assert.equal(res.status, 200);
    const rows = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.equal(rows.length, 2);
    // EP_A carries the explicit holidayWindow; EP_B does not — the
    // absent field means the default first-half shrink.
    assert.deepEqual(Object.keys(rows[0]).sort(), [
      "dates",
      "endpoint",
      "holidayWindow",
      "region",
      "strategy",
    ]);
    assert.deepEqual(Object.keys(rows[1]).sort(), [
      "dates",
      "endpoint",
      "region",
      "strategy",
    ]);
    for (const row of rows) {
      assert.equal("open" in row, false, "row carries no live open flag");
      assert.equal("window" in row, false, "row carries no window spec");
      assert.equal("delayed" in row, false, "row carries no parked-delivery count");
      assert.equal("parked" in row, false, "row carries no parked flag");
    }
  });

  it("404s when delivery windows are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "holiday-calendars-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken, deliveryWindow: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is only mounted once delivery windows are
      // configured (startup retry.deliveryWindow), so an absent getter
      // is the unconfigured signal.
      assert.equal(plain.getHolidayCalendars, undefined);
      const res = await get(plainPort, "/holiday-calendars-config", authHeaders);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "delivery windows are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "holiday-calendars-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/holiday-calendars-config", authHeaders)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(port, "/holiday-calendars-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-holiday-calendars-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/holiday-calendars-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/holiday-calendars-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/holiday-calendars-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointHolidays revision (new endpoint joins, strategy flips)", async () => {
    // EP_C has a window but no calendar; revising one on joins the
    // table behind EP_A (plain windows before timezone windows).
    server.reviseEndpointHolidays(epC, {
      dates: ["2026-01-07"],
      region: "CN",
      strategy: "skip",
    });
    const grown = await get(port, "/holiday-calendars-config", authHeaders);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), [
      epARow,
      { endpoint: epC, region: "CN", strategy: "skip", dates: ["2026-01-07"] },
      epBRow,
    ]);
    // Flipping EP_A's strategy (and dates) moves its row immediately.
    server.reviseEndpointHolidays(epA, {
      dates: ["2026-01-08"],
      region: "CN",
      strategy: "defer",
    });
    const flipped = await get(port, "/holiday-calendars-config", authHeaders);
    assert.equal(flipped.status, 200);
    assert.deepEqual(JSON.parse(flipped.text), [
      { endpoint: epA, region: "CN", strategy: "defer", dates: ["2026-01-08"] },
      { endpoint: epC, region: "CN", strategy: "skip", dates: ["2026-01-07"] },
      epBRow,
    ]);
  });

  it("follows a removeEndpointHolidays removal (endpoint leaves the table)", async () => {
    assert.equal(server.removeEndpointHolidays(epA), true);
    const res = await get(port, "/holiday-calendars-config", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), [epBRow]);
    assert.deepEqual(server.getHolidayCalendars!(), [epBRow]);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/holiday-calendars-config"],
      "openapi.json holds /holiday-calendars-config"
    );
    assert.equal(
      doc.paths["/holiday-calendars-config"].get?.summary,
      "Live holiday calendars config"
    );
    assert.equal(doc.paths["/holiday-calendars-config"].post, undefined);
  });
});
