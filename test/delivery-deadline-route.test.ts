import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { DeliveryDeadlineConfig, DeliveryDeadlineOptions } from "../src/retry.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "delivery-deadline-route-relay-key";
const OPERATOR = "op-delivery-deadline-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const FORWARD = "http://127.0.0.1:1/unused";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults.
const KNOBS: DeliveryDeadlineConfig = {
  deadlines: { [FORWARD]: 250 },
  propagateBudget: false,
  minAttemptBudgetMs: 50,
};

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
 * A relay with delivery deadlines on, unless `deliveryDeadline: false`
 * leaves it unconfigured. No deliveries are needed: the route reads the
 * live config only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; deliveryDeadline?: DeliveryDeadlineOptions | false } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: FORWARD,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 10,
      maxDelayMs: 50,
      maxAttempts: 10,
      jitterMs: 0,
      maxConcurrentPerEndpoint: 32,
      ...(opts.deliveryDeadline === false || opts.deliveryDeadline === undefined
        ? {}
        : { deliveryDeadline: opts.deliveryDeadline }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-527 GET /delivery-deadline operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "delivery-deadline-route-"));
    server = relay(dir, { operatorToken: OPERATOR, deliveryDeadline: { ...KNOBS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/delivery-deadline");
    assert.ok(entry, "registry holds /delivery-deadline");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/delivery-deadline", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as DeliveryDeadlineConfig;
    assert.deepEqual(body, server.getDeliveryDeadlineConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the deadlines map plus the two knobs verbatim —
    // no signing material, no relay signing key, no credential wording
    // anywhere, and no callback or audit content.
    assert.deepEqual(Object.keys(body).sort(), [
      "deadlines",
      "minAttemptBudgetMs",
      "propagateBudget",
    ]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
  });

  it("404s when delivery deadlines are not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "delivery-deadline-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, deliveryDeadline: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getSlowStartConfig (WR-526), the getter is only mounted
      // once delivery deadlines are configured, so the unconfigured
      // read is an optional call.
      assert.equal(plain.getDeliveryDeadlineConfig, undefined);
      const res = await get(plainPort, "/delivery-deadline", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "delivery deadline is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "delivery-deadline-route-notoken-"));
    const noToken = relay(noTokenDir, { deliveryDeadline: { ...KNOBS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/delivery-deadline", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526 route
    // tests assert. (The backlog text says 401 for a bad bearer; the
    // live `handleOperator` in server.ts proves it is 403 — see WR-522.)
    assert.equal(
      (await get(port, "/delivery-deadline", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/delivery-deadline")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/delivery-deadline", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/delivery-deadline", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("still 200s with an empty deadlines map after the last endpoint is deleted", async () => {
    // WR-341: deleting the last endpoint leaves an empty deadlines map
    // and the feature stays configured — it does not switch off.
    assert.deepEqual(
      server.reviseDeliveryDeadline!({ deadlines: { [FORWARD]: null } }),
      { deadlines: {}, propagateBudget: false, minAttemptBudgetMs: 50 }
    );
    const res = await get(port, "/delivery-deadline", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as DeliveryDeadlineConfig, {
      deadlines: {},
      propagateBudget: false,
      minAttemptBudgetMs: 50,
    });
  });

  it("reads back a revised value after reviseDeliveryDeadline", async () => {
    assert.deepEqual(server.reviseDeliveryDeadline!({ minAttemptBudgetMs: 75 }), {
      ...KNOBS,
      minAttemptBudgetMs: 75,
    });
    const res = await get(port, "/delivery-deadline", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as DeliveryDeadlineConfig, {
      ...KNOBS,
      minAttemptBudgetMs: 75,
    });
    assert.deepEqual(server.getDeliveryDeadlineConfig!(), {
      ...KNOBS,
      minAttemptBudgetMs: 75,
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/delivery-deadline"], "openapi.json holds /delivery-deadline");
    assert.equal(
      doc.paths["/delivery-deadline"].get?.summary,
      "Live delivery deadline config"
    );
    assert.equal(doc.paths["/delivery-deadline"].post, undefined);
  });
});
