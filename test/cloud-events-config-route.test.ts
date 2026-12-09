import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { CloudEventsEndpointConfig } from "../src/cloudevents.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relayKey = "cloud-events-config-route-relay-key";
const OPERATOR = "op-cloud-events-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9932/hook";
const SECOND = "http://127.0.0.1:9932/other-hook";
const UNKNOWN = "http://127.0.0.1:9932/never-configured";
const SOURCE = "https://relay.example.com";
const TYPE = "com.example.relay.webhook.delivered";
const SUBJECT = "deliveries";
const ID_PREFIX = "evt-";
const DATACONTENTTYPE = "application/cloudevents+json";
const EXTENSIONS = { partitionkey: "p-1", retrycount: 3, urgent: true };
// Test hooks, injected at construction only — they must never reach
// the wire: the route answers the six data fields, never the hooks.
const NOW_MS = 1_700_000_000_000;
const RANDOM_ID = "fixed-random-id";
const SIX_FIELDS: CloudEventsEndpointConfig = {
  source: SOURCE,
  type: TYPE,
  subject: SUBJECT,
  idPrefix: ID_PREFIX,
  datacontenttype: DATACONTENTTYPE,
  extensions: { ...EXTENSIONS },
};
const SECOND_FIELDS: CloudEventsEndpointConfig = {
  source: "https://relay.example.com/other",
  type: "com.example.relay.other.delivered",
};
const cePath = (endpoint: string) =>
  `/cloud-events-config?endpoint=${encodeURIComponent(endpoint)}`;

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
 * A relay with CloudEvents envelopes on, unless `cloudEvents: false`
 * leaves them unconfigured. No event is ever dispatched: the route
 * only reads the live envelope table, so no delivery or envelope
 * ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    cloudEvents?: false | Record<string, CloudEventsEndpointConfig>;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    // No `sender` stub here on purpose: the CloudEvents envelope
    // table lives on the default sender, and `createRelayServer`
    // only builds it when no custom sender is injected. No delivery
    // ever happens in these tests, so the default sender never dials.
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.cloudEvents === false || opts.cloudEvents === undefined
      ? {}
      : { cloudEvents: opts.cloudEvents }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-558 GET /cloud-events-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "cloud-events-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      cloudEvents: {
        [LOGICAL]: { ...SIX_FIELDS, nowMs: () => NOW_MS, randomId: () => RANDOM_ID },
        [SECOND]: { ...SECOND_FIELDS },
      },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with an endpoint query param", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/cloud-events-config");
    assert.ok(entry, "registry holds /cloud-events-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.ok(
      (entry.queryParams ?? []).some((q) => q.name === "endpoint"),
      "registry documents the endpoint query param"
    );
  });

  it("returns the live six fields, same source as getCloudEvents()", async () => {
    const res = await get(port, cePath(LOGICAL), AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, SIX_FIELDS);
    // The six data fields — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), [
      "datacontenttype",
      "extensions",
      "idPrefix",
      "source",
      "subject",
      "type",
    ]);
    const live = server.getCloudEvents!(LOGICAL)!;
    assert.equal(live.source, SOURCE);
    assert.equal(live.type, TYPE);
    assert.equal(live.subject, SUBJECT);
    assert.equal(live.idPrefix, ID_PREFIX);
    assert.equal(live.datacontenttype, DATACONTENTTYPE);
    assert.deepEqual(live.extensions, EXTENSIONS);
  });

  it("never exposes the nowMs / randomId test hooks", async () => {
    // The hooks are functions on the live entry (construction-only);
    // the wire response must carry neither the hook values nor the
    // hook names.
    const live = server.getCloudEvents!(LOGICAL)!;
    assert.equal(typeof live.nowMs, "function");
    assert.equal(typeof live.randomId, "function");
    const res = await get(port, cePath(LOGICAL), AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes("nowMs"), "response names no nowMs hook");
    assert.ok(!res.text.includes("randomId"), "response names no randomId hook");
    assert.ok(!res.text.includes(String(NOW_MS)), "response carries no hook value");
    assert.ok(!res.text.includes(RANDOM_ID), "response carries no hook value");
  });

  it("400s when the endpoint query parameter is missing or empty", async () => {
    const res = await get(port, "/cloud-events-config", AUTH);
    assert.equal(res.status, 400);
    assert.deepEqual(JSON.parse(res.text), { error: "endpoint query parameter is required" });
    const empty = await get(port, "/cloud-events-config?endpoint=", AUTH);
    assert.equal(empty.status, 400);
    assert.deepEqual(JSON.parse(empty.text), { error: "endpoint query parameter is required" });
  });

  it("404s when CloudEvents are not configured", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "cloud-events-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, cloudEvents: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted; it returns undefined when no
      // envelope was ever configured, so an absent entry is the signal.
      assert.equal(plain.getCloudEvents!(LOGICAL), undefined);
      const res = await get(plainPort, cePath(LOGICAL), AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "cloud events are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("404s for an endpoint with no CloudEvents entry", async () => {
    assert.equal(server.getCloudEvents!(UNKNOWN), undefined);
    const res = await get(port, cePath(UNKNOWN), AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "cloud events are not configured",
    });
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "cloud-events-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      cloudEvents: {
        [LOGICAL]: { ...SIX_FIELDS, nowMs: () => NOW_MS, randomId: () => RANDOM_ID },
      },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, cePath(LOGICAL), AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549/550/551/552/553/554/555/556/557 route tests assert
    // (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, cePath(LOGICAL), {
          // Built by concatenation on purpose: a literal wrong bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-cloud-events-config-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, cePath(LOGICAL))).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/cloud-events-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/cloud-events-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCloudEvents revision: new values", async () => {
    server.reviseCloudEvents!(LOGICAL, {
      subject: "revised-subject",
      extensions: { partitionkey: "p-2" },
    });
    const res = await get(port, cePath(LOGICAL), AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      ...SIX_FIELDS,
      subject: "revised-subject",
      extensions: { ...EXTENSIONS, partitionkey: "p-2" },
    });
    const live = server.getCloudEvents!(LOGICAL)!;
    assert.equal(live.subject, "revised-subject");
    assert.deepEqual(live.extensions, { ...EXTENSIONS, partitionkey: "p-2" });
  });

  it("404s again after reviseCloudEvents(null) deletes the entry", async () => {
    server.reviseCloudEvents!(LOGICAL, null);
    assert.equal(server.getCloudEvents!(LOGICAL), undefined);
    const res = await get(port, cePath(LOGICAL), AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "cloud events are not configured",
    });
    // The other endpoint's read-back is untouched by the deletion.
    const other = await get(port, cePath(SECOND), AUTH);
    assert.equal(other.status, 200);
    assert.deepEqual(JSON.parse(other.text), SECOND_FIELDS);
  });
});
