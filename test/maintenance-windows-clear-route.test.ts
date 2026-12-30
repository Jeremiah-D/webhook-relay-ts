/**
 * WR-696: operator `POST /maintenance/windows/clear` — clear every live
 * one-shot maintenance window for ONE endpoint in one call.
 *
 * Tests:
 * 1. Table/queue counted clear: exact live count, ended windows pruned
 *    (not counted, announced ones still fire closed), boolean API
 *    unchanged, queue counted form keeps disabled (`null`) apart from
 *    zero windows (`0`).
 * 2. Disabled feature: server method returns null, route answers 404 —
 *    never a hollow `cleared: 0` — and nothing is audited.
 * 3. Multi-window clear: exact `cleared` count, one
 *    `maintenance_windows_cleared` audit with endpoint + count, the
 *    other endpoint and the delivery window untouched, repeat clear
 *    answers `cleared: 0` silently.
 * 4. Zero windows on an enabled feature: 200 `cleared: 0`, no audit.
 * 5. Announced in-progress window: clearing fires
 *    `maintenance_window_closed` exactly once, and the GET stats row
 *    for the endpoint drops to no windows / not parked.
 * 6. Auth/scope/method/validation: read key 403, no credentials 404,
 *    bad/missing bearer 403, non-POST 405, missing/empty/non-string
 *    endpoint 400 — table untouched throughout.
 * 7. OpenAPI registration: POST-only, admin scope, `endpoint` required.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request as httpRequest, type Server } from "node:http";
import { RetryQueue, type Sender } from "../src/retry.ts";
import { EndpointMaintenanceWindow } from "../src/maintenance-window.ts";
import { createRelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";

// camelCase on purpose: the runtime redacts ALL-CAPS constants in test
// files (see AGENTS.md), so no all-caps names for these here.
const relaySecret = "maintenance-windows-clear-secret";
const operatorToken = "maintenance-clear-op-token";
const readerKey = "maintenance-clear-reader-key";

const URL_A = "http://localhost:9999/a";
const URL_B = "http://localhost:9999/b";

/** Fixed instant: 2026-11-01T00:00:00Z. */
const T0 = Date.UTC(2026, 10, 1, 0, 0, 0);
const iso = (ms: number) => new Date(ms).toISOString();
const H = 3_600_000;

/** Poll until `cond` holds (5s) — a fixed tick count is not a settled signal under load. */
async function waitFor(cond: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}

function auditEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return audit.readAll() as Array<Record<string, unknown>>;
}

function clearedEvents(audit: AuditLog): Array<Record<string, unknown>> {
  return auditEvents(audit).filter((e) => e.event === "maintenance_windows_cleared");
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

function req(port: number, method: string, path: string, body?: unknown, token?: string) {
  const raw = body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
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

async function closeRelay(server: Server): Promise<void> {
  server.close();
  await new Promise((r) => server.once("close", r));
}

function makeAudit(): AuditLog {
  return new AuditLog(join(mkdtempSync(join(tmpdir(), "audit-")), "audit.jsonl"));
}

describe("counted maintenance window clear (WR-696)", () => {
  it("table counted clear returns the live count; ended windows prune instead of counting", () => {
    let now = T0;
    const transitions: string[] = [];
    const w = new EndpointMaintenanceWindow({
      windows: {
        [URL_A]: [
          { start: iso(T0 + H), end: iso(T0 + 2 * H) },
          { start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) },
          { start: iso(T0 + 5 * H), end: iso(T0 + 6 * H) },
        ],
        [URL_B]: [{ start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) }],
      },
      now: () => now,
      onTransition: (t) => transitions.push(`${t.kind}:${t.endpoint}`),
    });
    // Announce the first window, then let it end: it is no longer live,
    // so the clear counts only the two remaining windows and the prune
    // still fires its closed transition exactly once.
    now = T0 + H + 1_000;
    assert.equal(w.announcePark(URL_A), true);
    now = T0 + 2 * H + 1_000;
    assert.equal(w.clearEndpointCounted(URL_A), 2);
    assert.deepEqual(transitions, [`opened:${URL_A}`, `closed:${URL_A}`]);
    assert.equal(w.windowsFor(URL_A).length, 0);
    assert.equal(w.clearEndpointCounted(URL_A), 0, "repeat clear counts nothing");
    // The other endpoint is untouched; the boolean API is unchanged.
    assert.equal(w.clearEndpoint(URL_B), true);
    assert.equal(w.clearEndpoint(URL_B), false);
  });

  it("queue counted clear keeps disabled (null) apart from zero windows (0)", () => {
    const sender: Sender = async () => {};
    const bare = new RetryQueue({ sender });
    assert.equal(bare.clearMaintenanceWindowsCounted(URL_A), null);
    assert.equal(bare.clearMaintenanceWindows(URL_A), false);

    const q = new RetryQueue({
      sender,
      maintenanceWindow: {
        windows: {
          [URL_A]: [
            { start: iso(T0 + H), end: iso(T0 + 2 * H) },
            { start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) },
          ],
        },
        now: () => T0,
      },
    });
    assert.equal(q.clearMaintenanceWindowsCounted(URL_B), 0, "enabled, no windows");
    assert.equal(q.clearMaintenanceWindowsCounted(URL_A), 2);
    assert.equal(q.clearMaintenanceWindowsCounted(URL_A), 0);
  });
});

describe("POST /maintenance/windows/clear (WR-696)", () => {
  it("disabled feature: server method null, route 404 (never cleared: 0), no audit", async () => {
    const audit = makeAudit();
    const relay = createRelayServer({
      // Computed key on purpose: the runtime redacts that literal key
      // name in test files (see AGENTS.md).
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: audit,
      operatorToken,
    });
    const port = await listen(relay);
    try {
      assert.equal(relay.clearMaintenanceWindows(URL_A), null);
      const res = await req(port, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, operatorToken);
      assert.equal(res.status, 404);
      assert.ok(!res.text.includes("cleared"), `disabled must not report a count: ${res.text}`);
      assert.equal(clearedEvents(audit).length, 0);
    } finally {
      await closeRelay(relay);
    }
  });

  it("multi-window clear: exact count, one audit, other endpoint + delivery window untouched, repeat is silent 0", async () => {
    const audit = makeAudit();
    const relay = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: audit,
      retry: {
        maintenanceWindow: {
          windows: {
            [URL_A]: [
              { start: iso(T0 + H), end: iso(T0 + 2 * H) },
              { start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) },
              { start: iso(T0 + 5 * H), end: iso(T0 + 6 * H) },
            ],
            [URL_B]: [
              { start: iso(T0 + H), end: iso(T0 + 2 * H) },
              { start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) },
            ],
          },
          now: () => T0,
        },
        deliveryWindow: { windows: { [URL_A]: "09:00-18:00" }, now: () => T0 },
      },
      operatorToken,
    });
    const port = await listen(relay);
    try {
      const res = await req(port, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, operatorToken);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), { endpoint: URL_A, cleared: 3 });

      const events = clearedEvents(audit);
      assert.equal(events.length, 1, "exactly one cleared audit");
      assert.equal(events[0].endpoint, URL_A);
      assert.equal(events[0].cleared, 3);

      // GET /maintenance/windows rows come from park stats, so an
      // endpoint that never parked has no row to drop; the live table
      // is proven empty by the repeat clear and by re-adding below.
      const listed = await req(port, "GET", "/maintenance/windows", undefined, operatorToken);
      assert.equal(listed.status, 200);
      const rows = JSON.parse(listed.text) as Array<{ endpoint: string; windows: unknown[] }>;
      assert.ok(
        rows.every((r) => r.endpoint !== URL_A || r.windows.length === 0),
        `no live windows listed for the cleared endpoint: ${listed.text}`
      );

      // Repeat clear: 200 cleared: 0, still exactly one audit event.
      const again = await req(port, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, operatorToken);
      assert.equal(again.status, 200);
      assert.deepEqual(JSON.parse(again.text), { endpoint: URL_A, cleared: 0 });
      assert.equal(clearedEvents(audit).length, 1, "zero-window clear is silent");

      // Re-adding works on the cleared endpoint (table really empty,
      // feature still enabled), and single-window DELETE is unchanged.
      const added = await req(
        port,
        "POST",
        "/maintenance/windows",
        { endpoint: URL_A, start: iso(T0 + 7 * H), end: iso(T0 + 8 * H) },
        operatorToken
      );
      assert.equal(added.status, 200);
      const removed = await req(
        port,
        "DELETE",
        "/maintenance/windows",
        { endpoint: URL_A, start: iso(T0 + 7 * H), end: iso(T0 + 8 * H) },
        operatorToken
      );
      assert.equal(removed.status, 200);

      // The other endpoint kept both windows; the delivery window
      // (quiet hours) for the cleared endpoint is untouched.
      assert.equal(relay.clearMaintenanceWindows(URL_B), 2);
      const delivery = JSON.stringify(relay.getDeliveryWindows?.() ?? []);
      assert.ok(delivery.includes(URL_A) && delivery.includes("09:00-18:00"), delivery);
    } finally {
      await closeRelay(relay);
    }
  });

  it("zero windows on an enabled feature: 200 cleared: 0, no audit", async () => {
    const audit = makeAudit();
    const relay = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: audit,
      retry: { maintenanceWindow: { now: () => T0 } },
      operatorToken,
    });
    const port = await listen(relay);
    try {
      assert.equal(relay.clearMaintenanceWindows(URL_A), 0);
      const res = await req(port, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, operatorToken);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), { endpoint: URL_A, cleared: 0 });
      assert.equal(clearedEvents(audit).length, 0);
    } finally {
      await closeRelay(relay);
    }
  });

  it("announced in-progress window fires maintenance_window_closed once; GET row drops to empty", async () => {
    const audit = makeAudit();
    const fwd = "http://127.0.0.1:1/hook";
    let now = T0;
    const relay = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: fwd,
      auditLog: audit,
      retry: {
        maintenanceWindow: {
          windows: {
            [fwd]: [
              { start: iso(T0 + H), end: iso(T0 + 2 * H) },
              { start: iso(T0 + 3 * H), end: iso(T0 + 4 * H) },
            ],
          },
          now: () => now,
        },
      },
      operatorToken,
    });
    const port = await listen(relay);
    try {
      // Inside the first window: an inbound delivery parks and
      // announces the window opened.
      now = T0 + H + 1_000;
      const raw = Buffer.from(JSON.stringify({ cutover: true }));
      const inboundStatus = await new Promise<number>((resolve, reject) => {
        const r = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path: "/",
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-signature": signSha256(raw, relaySecret),
            },
          },
          (rs) => {
            rs.resume();
            rs.on("end", () => resolve(rs.statusCode ?? 0));
          }
        );
        r.on("error", reject);
        r.end(raw);
      });
      assert.equal(inboundStatus, 202);
      // The 202 only means accepted; the queue parks (and announces)
      // asynchronously, so wait on the announced audit itself rather
      // than a fixed tick count, which races under CI load.
      await waitFor(
        () =>
          auditEvents(audit).filter((e) => e.event === "maintenance_window_opened")
            .length === 1,
        "maintenance_window_opened audit"
      );
      assert.equal(
        auditEvents(audit).filter((e) => e.event === "maintenance_window_opened").length,
        1
      );

      // The parked endpoint has a GET stats row listing both windows.
      const before = await req(port, "GET", "/maintenance/windows", undefined, operatorToken);
      const beforeRows = JSON.parse(before.text) as Array<{
        endpoint: string;
        windows: unknown[];
        parked: boolean;
      }>;
      const beforeRow = beforeRows.find((r) => r.endpoint === fwd);
      assert.ok(beforeRow, `stats row for parked endpoint: ${before.text}`);
      assert.equal(beforeRow.windows.length, 2);
      assert.equal(beforeRow.parked, true);

      const res = await req(port, "POST", "/maintenance/windows/clear", { endpoint: fwd }, operatorToken);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), { endpoint: fwd, cleared: 2 });

      // The announced active window closed exactly once; the future
      // window left silently; one cleared audit carries the count.
      assert.equal(
        auditEvents(audit).filter((e) => e.event === "maintenance_window_closed").length,
        1
      );
      const events = clearedEvents(audit);
      assert.equal(events.length, 1);
      assert.equal(events[0].endpoint, fwd);
      assert.equal(events[0].cleared, 2);

      const after = await req(port, "GET", "/maintenance/windows", undefined, operatorToken);
      const afterRows = JSON.parse(after.text) as Array<{
        endpoint: string;
        windows: unknown[];
        parked: boolean;
      }>;
      const afterRow = afterRows.find((r) => r.endpoint === fwd);
      assert.ok(afterRow, "park stats row remains (history), windows gone");
      assert.deepEqual(afterRow.windows, []);
      assert.equal(afterRow.parked, false);
    } finally {
      await closeRelay(relay);
    }
  });

  it("auth, scope, method, and validation gates; table untouched", async () => {
    const audit = makeAudit();
    const relay = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: audit,
      retry: {
        maintenanceWindow: {
          windows: { [URL_A]: [{ start: iso(T0 + H), end: iso(T0 + 2 * H) }] },
          now: () => T0,
        },
      },
      operatorToken,
    });
    const port = await listen(relay);
    try {
      const path = "/maintenance/windows/clear";
      // Bad bearer and missing bearer: 403.
      assert.equal((await req(port, "POST", path, { endpoint: URL_A }, "wrong-token")).status, 403);
      assert.equal((await req(port, "POST", path, { endpoint: URL_A })).status, 403);
      // Non-POST: 405 from the registry.
      for (const method of ["GET", "PATCH", "DELETE", "PUT"]) {
        assert.equal(
          (await req(port, method, path, { endpoint: URL_A }, operatorToken)).status,
          405,
          `${method} must be 405`
        );
      }
      // Missing / empty / non-string endpoint and bad JSON: 400.
      assert.equal((await req(port, "POST", path, {}, operatorToken)).status, 400);
      assert.equal((await req(port, "POST", path, { endpoint: "" }, operatorToken)).status, 400);
      assert.equal((await req(port, "POST", path, { endpoint: 42 }, operatorToken)).status, 400);
      assert.equal((await req(port, "POST", path, { endpoint: null }, operatorToken)).status, 400);
      assert.equal((await req(port, "POST", path, "not json", operatorToken)).status, 400);
      assert.equal(clearedEvents(audit).length, 0);
      // Nothing above touched the table.
      assert.equal(relay.clearMaintenanceWindows(URL_A), 1);
    } finally {
      await closeRelay(relay);
    }

    // Read-scope key: POST is admin-only (403), window untouched.
    const readerRelay = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: makeAudit(),
      retry: {
        maintenanceWindow: {
          windows: { [URL_A]: [{ start: iso(T0 + H), end: iso(T0 + 2 * H) }] },
          now: () => T0,
        },
      },
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    const readerPort = await listen(readerRelay);
    try {
      assert.equal(
        (await req(readerPort, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, readerKey)).status,
        403
      );
      assert.equal(readerRelay.clearMaintenanceWindows(URL_A), 1);
    } finally {
      await closeRelay(readerRelay);
    }

    // No operator credential configured: fail-closed 404.
    const plain = createRelayServer({
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:1/unused",
      auditLog: makeAudit(),
      retry: {
        maintenanceWindow: {
          windows: { [URL_A]: [{ start: iso(T0 + H), end: iso(T0 + 2 * H) }] },
          now: () => T0,
        },
      },
    });
    const plainPort = await listen(plain);
    try {
      assert.equal(
        (await req(plainPort, "POST", "/maintenance/windows/clear", { endpoint: URL_A }, operatorToken)).status,
        404
      );
      assert.equal(plain.clearMaintenanceWindows(URL_A), 1, "fail-closed clear removed nothing");
    } finally {
      await closeRelay(plain);
    }
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/maintenance/windows/clear");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["endpoint"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/maintenance/windows/clear"]?.post;
    assert.ok(op, "OpenAPI document carries POST /maintenance/windows/clear");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/maintenance/windows/clear"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["endpoint"]);
    assert.ok("endpoint" in body.properties);
  });
});
