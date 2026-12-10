import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { ResponseAssertionRule } from "../src/retry.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "response-assertions-config-route-relay-key";
const operatorToken = "op-response-assertions-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const logicalUrl = "http://127.0.0.1:9933/hook";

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

const hookRule: ResponseAssertionRule = {
  targetUrl: "https://downstream.example/hook",
  expectedStatuses: [200, 201],
  assertions: [{ path: "$.status", op: "eq", value: "ok" }],
};
const otherRule: ResponseAssertionRule = {
  targetUrl: "https://downstream.example/other",
  assertions: [{ path: "$.code", op: "matches", value: "^PAY-[0-9]+$" }],
};
const configuredRules: Record<string, ResponseAssertionRule> = {
  [hookRule.targetUrl]: hookRule,
  [otherRule.targetUrl]: otherRule,
};

/**
 * A relay with per-endpoint response assertion rules on (one rule
 * pinning the settlement webhook's status whitelist plus a body
 * assertion, one rule pinning a code pattern on a second endpoint),
 * unless `responseAssertions` is omitted and leaves the rule table
 * empty. No event is ever dispatched: the route reads the live config
 * only, so the dummy forward URL is never dialled.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; responseAssertions?: ResponseAssertionRule[] } = {}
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
      ...(opts.responseAssertions === undefined
        ? {}
        : { responseAssertions: opts.responseAssertions }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-579 GET /response-assertions-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "response-assertions-config-route-"));
    server = relay(dir, { operatorToken, responseAssertions: [hookRule, otherRule] });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/response-assertions-config");
    assert.ok(entry, "registry holds /response-assertions-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact full rule table (endpoint → rule verbatim)", async () => {
    const res = await get(port, "/response-assertions-config", authHeaders);
    assert.equal(res.status, 200);
    // The table is the live rules verbatim — one rule per endpoint,
    // keyed by endpoint, each with its targetUrl, status whitelist
    // when set, and assertion list.
    assert.deepEqual(JSON.parse(res.text), configuredRules);
    assert.deepEqual(server.getResponseAssertions!(), configuredRules);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("rule rows carry no per-endpoint assertion-failure count fields", async () => {
    const res = await get(port, "/response-assertions-config", authHeaders);
    assert.equal(res.status, 200);
    const table = JSON.parse(res.text) as Record<string, Record<string, unknown>>;
    assert.equal(Object.keys(table).length, 2);
    for (const rule of Object.values(table)) {
      // The rule table has no delivery-count dimension — per-endpoint
      // assertion failure counts live on getDeliveryStats() and the
      // relay_assertion_failures_total counter instead.
      assert.ok(!("assertionFailures" in rule), "rule carries no assertionFailures field");
      assert.ok(!("failures" in rule), "rule carries no failures field");
      for (const key of Object.keys(rule)) {
        assert.ok(
          ["targetUrl", "expectedStatuses", "assertions"].includes(key),
          `unexpected rule field ${key}`
        );
      }
    }
    assert.ok(!res.text.includes("assertionFailures"), "response carries no failure counts");
  });

  it("reads back {} with 200 when no rules are live; getter is always mounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "response-assertions-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted (unlike the conditional WR-578
      // getter), so an empty table reads back {} — there is no
      // unconfigured 404 state (WR-574 precedent).
      assert.ok(typeof plain.getResponseAssertions === "function");
      assert.deepEqual(plain.getResponseAssertions!(), {});
      const res = await get(plainPort, "/response-assertions-config", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "response-assertions-config-route-notoken-"));
    const noToken = relay(noTokenDir, { responseAssertions: [hookRule, otherRule] });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/response-assertions-config", authHeaders)).status, 404);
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
        await get(port, "/response-assertions-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-response-assertions-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/response-assertions-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/response-assertions-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/response-assertions-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseResponseAssertions revision (new rule joins, null clears one out)", async () => {
    const billingRule: ResponseAssertionRule = {
      targetUrl: "https://downstream.example/billing",
      expectedStatuses: [200],
      assertions: [{ path: "$.ok", op: "eq", value: true }],
    };
    // A new endpoint's rule joins the table immediately.
    server.reviseResponseAssertions!({ [billingRule.targetUrl]: billingRule });
    const grown = await get(port, "/response-assertions-config", authHeaders);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), {
      ...configuredRules,
      [billingRule.targetUrl]: billingRule,
    });
    // Clearing one endpoint's rule with null takes it out of the
    // table; the other rules stay live.
    server.reviseResponseAssertions!({ [otherRule.targetUrl]: null });
    const cleared = await get(port, "/response-assertions-config", authHeaders);
    assert.equal(cleared.status, 200);
    assert.deepEqual(JSON.parse(cleared.text), {
      [hookRule.targetUrl]: hookRule,
      [billingRule.targetUrl]: billingRule,
    });
    assert.deepEqual(server.getResponseAssertions!(), {
      [hookRule.targetUrl]: hookRule,
      [billingRule.targetUrl]: billingRule,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/response-assertions-config"],
      "openapi.json holds /response-assertions-config"
    );
    assert.equal(
      doc.paths["/response-assertions-config"].get?.summary,
      "Live response assertions config"
    );
    assert.equal(doc.paths["/response-assertions-config"].post, undefined);
  });
});
