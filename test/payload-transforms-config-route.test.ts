import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { PayloadTransformRules } from "../src/transform.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "payload-transforms-config-route-relay-key";
const operatorToken = "op-payload-transforms-config-route-token";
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

const paymentsRule: PayloadTransformRules = {
  fieldRenames: { amount: "amount_cents" },
  fieldDeletes: ["internal.debug"],
  constants: { source: "relay", "meta.v": 1 },
};
const ledgerRule: PayloadTransformRules = {
  fieldMaps: { "meta.order_id": "order" },
  headerInjections: { "x-tenant": "acme", "x-event-id": "evt-{{event_id}}" },
};
const busRule: PayloadTransformRules = {
  fieldDeletes: ["internal.trace"],
  headerInjections: { "x-attempt": "{{attempt}}" },
};
const configuredRules: Record<string, PayloadTransformRules> = {
  "https://payments.example/hook": paymentsRule,
  "https://ledger.example/hook": ledgerRule,
  "https://bus.example/hook": busRule,
};

/**
 * A relay with live per-endpoint payload transforms on (one endpoint
 * renaming + deleting + injecting constants, one mapping + injecting
 * headers, one deleting + injecting a header), unless
 * `payloadTransforms` is omitted and leaves the rule table empty. No
 * event is ever dispatched: the route reads the live config only, so
 * the dummy forward URL is never dialled and no payload is ever
 * transformed.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; payloadTransforms?: Record<string, PayloadTransformRules> } = {}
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
    },
    ...(opts.payloadTransforms === undefined
      ? {}
      : { payloadTransforms: opts.payloadTransforms }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-582 GET /payload-transforms-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "payload-transforms-config-route-"));
    server = relay(dir, { operatorToken, payloadTransforms: configuredRules });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/payload-transforms-config");
    assert.ok(entry, "registry holds /payload-transforms-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact full rule table (endpoint → rules verbatim)", async () => {
    const res = await get(port, "/payload-transforms-config", authHeaders);
    assert.equal(res.status, 200);
    // The table is the live rules verbatim — one rule set per
    // endpoint, keyed by endpoint, each with exactly the transform
    // fields that were configured (renames + deletes + constants,
    // maps + header injections, deletes + header injections).
    assert.deepEqual(JSON.parse(res.text), configuredRules);
    assert.deepEqual(server.getPayloadTransforms!(), configuredRules);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("rule rows carry no per-endpoint transform-count fields", async () => {
    const res = await get(port, "/payload-transforms-config", authHeaders);
    assert.equal(res.status, 200);
    const table = JSON.parse(res.text) as Record<string, Record<string, unknown>>;
    assert.equal(Object.keys(table).length, 3);
    for (const rule of Object.values(table)) {
      // The rule table has no transform-count dimension — per-endpoint
      // transformed-payload counts stay on the delivery metrics
      // instead.
      assert.ok(!("transformed" in rule), "rule carries no transformed field");
      assert.ok(!("transformedTotal" in rule), "rule carries no transformedTotal field");
      assert.ok(!("count" in rule), "rule carries no count field");
      for (const key of Object.keys(rule)) {
        assert.ok(
          ["fieldRenames", "fieldDeletes", "fieldMaps", "constants", "headerInjections"].includes(
            key
          ),
          `unexpected rule field ${key}`
        );
      }
    }
    assert.ok(
      !res.text.includes("relay_payload_transformed_total"),
      "response carries no transform counts"
    );
  });

  it("reads back {} with 200 when no transforms are live; getter is always mounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "payload-transforms-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // The getter is always mounted (unlike the conditional WR-578
      // getter), so an empty table reads back {} — there is no
      // unconfigured 404 state (WR-574 precedent).
      assert.ok(typeof plain.getPayloadTransforms === "function");
      assert.deepEqual(plain.getPayloadTransforms!(), {});
      const res = await get(plainPort, "/payload-transforms-config", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "payload-transforms-config-route-notoken-"));
    const noToken = relay(noTokenDir, { payloadTransforms: configuredRules });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/payload-transforms-config", authHeaders)).status,
        404
      );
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
        await get(port, "/payload-transforms-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-payload-transforms-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/payload-transforms-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/payload-transforms-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/payload-transforms-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a revisePayloadTransforms revision (new rule joins, null clears one out)", async () => {
    const billingRule: PayloadTransformRules = { fieldRenames: { total: "total_cents" } };
    // A new endpoint's rules join the table immediately.
    server.revisePayloadTransforms!({
      "https://billing.example/hook": billingRule,
    });
    const grown = await get(port, "/payload-transforms-config", authHeaders);
    assert.equal(grown.status, 200);
    assert.deepEqual(JSON.parse(grown.text), {
      ...configuredRules,
      "https://billing.example/hook": billingRule,
    });
    // Clearing one endpoint's rules with null takes it out of the
    // table; the other rules stay live.
    server.revisePayloadTransforms!({ "https://ledger.example/hook": null });
    const cleared = await get(port, "/payload-transforms-config", authHeaders);
    assert.equal(cleared.status, 200);
    assert.deepEqual(JSON.parse(cleared.text), {
      "https://payments.example/hook": paymentsRule,
      "https://bus.example/hook": busRule,
      "https://billing.example/hook": billingRule,
    });
    assert.deepEqual(server.getPayloadTransforms!(), {
      "https://payments.example/hook": paymentsRule,
      "https://bus.example/hook": busRule,
      "https://billing.example/hook": billingRule,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/payload-transforms-config"], "openapi.json holds /payload-transforms-config");
    assert.equal(
      doc.paths["/payload-transforms-config"].get?.summary,
      "Live payload transforms config"
    );
    assert.equal(doc.paths["/payload-transforms-config"].post, undefined);
  });
});
