import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { HmacSha256Verifier, StripeSignatureVerifier } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// WR-695: operator read-back of one pinned Stripe rule's live secret-set
// metadata. After a [old, new] -> [new] rotation the operator must be
// able to confirm out-of-process that the overlap window has closed
// (count back to 1) and what toleranceSec is live — without calling
// into the process or probing with signed requests. Metadata only:
// secret material never leaves the process.
const oldKey = "whsec_old_config_route_key";
const newKey = "whsec_new_config_route_key";
const globalKey = "stripe-secrets-config-route-global-key";
const hmacKey = "stripe-secrets-config-route-hmac-key";
const operator = "op-stripe-secrets-config-route-token";
const readKey = "read-scoped-stripe-config-key";
const auth = { authorization: `Bearer ${operator}` };
const stripePattern = "/hooks/stripe";
const route = (pattern: string) =>
  `/stripe-secrets-config?pattern=${encodeURIComponent(pattern)}`;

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

function relay(
  dir: string,
  opts: { operatorToken?: string; operatorKeys?: unknown } = {}
): RelayServer {
  return createRelayServer({
    verifier: new HmacSha256Verifier(globalKey),
    forwardUrl: "http://127.0.0.1:9933/hook",
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    endpointVerifiers: [
      {
        pattern: stripePattern,
        verifier: new StripeSignatureVerifier({ secrets: oldKey, toleranceSec: 120 }),
      },
      { pattern: "/hooks/hmac", verifier: new HmacSha256Verifier(hmacKey) },
    ],
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
}

describe("WR-695 GET /stripe-secrets-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "stripe-secrets-config-route-"));
    server = relay(dir, { operatorToken: operator });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with a pattern queryParam", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/stripe-secrets-config");
    assert.ok(entry, "registry holds /stripe-secrets-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.deepEqual(
      entry.queryParams?.map((q) => q.name),
      ["pattern"]
    );
  });

  it("reads back a single-secret set exactly: pattern, count 1, toleranceSec", async () => {
    const res = await get(port, route(stripePattern), auth);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      pattern: stripePattern,
      count: 1,
      toleranceSec: 120,
    });
  });

  it("tracks the rotation overlap window: count 2 open, count 1 closed", async () => {
    server.rotateStripeSecrets!(stripePattern, { secrets: [oldKey, newKey] });
    const open = await get(port, route(stripePattern), auth);
    assert.equal(open.status, 200);
    assert.deepEqual(JSON.parse(open.text), {
      pattern: stripePattern,
      count: 2,
      toleranceSec: 120,
    });

    server.rotateStripeSecrets!(stripePattern, { secrets: [newKey], toleranceSec: 60 });
    const closed = await get(port, route(stripePattern), auth);
    assert.equal(closed.status, 200);
    assert.deepEqual(JSON.parse(closed.text), {
      pattern: stripePattern,
      count: 1,
      toleranceSec: 60,
    });
  });

  it("unknown pattern and non-Stripe rule both 404 indistinguishably", async () => {
    const unknown = await get(port, route("/hooks/nope"), auth);
    const hmac = await get(port, route("/hooks/hmac"), auth);
    assert.equal(unknown.status, 404);
    assert.equal(hmac.status, 404);
    assert.equal(unknown.text, hmac.text);
  });

  it("missing or empty pattern 400s fail-closed", async () => {
    assert.equal((await get(port, "/stripe-secrets-config", auth)).status, 400);
    assert.equal((await get(port, "/stripe-secrets-config?pattern=", auth)).status, 400);
  });

  it("no operator credential configured 404s fail-closed", async () => {
    const bareDir = mkdtempSync(join(tmpdir(), "stripe-secrets-config-route-bare-"));
    const bare = relay(bareDir);
    const barePort = await listen(bare as unknown as Server);
    try {
      assert.equal((await get(barePort, route(stripePattern), auth)).status, 404);
    } finally {
      await stop(bare as unknown as Server);
    }
  });

  it("bad bearer and missing header 403; read-scoped key may read", async () => {
    const bad = await get(port, route(stripePattern), {
      authorization: "Bearer wrong-token",
    });
    assert.equal(bad.status, 403);
    assert.equal((await get(port, route(stripePattern))).status, 403);

    const scopedDir = mkdtempSync(join(tmpdir(), "stripe-secrets-config-route-scoped-"));
    const scoped = relay(scopedDir, {
      operatorKeys: [{ id: "monitor", key: readKey, scopes: ["read"] }],
    });
    const scopedPort = await listen(scoped as unknown as Server);
    try {
      const res = await get(scopedPort, route(stripePattern), {
        authorization: `Bearer ${readKey}`,
      });
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {
        pattern: stripePattern,
        count: 1,
        toleranceSec: 120,
      });
    } finally {
      await stop(scoped as unknown as Server);
    }
  });

  it("non-GET methods 405", async () => {
    assert.equal((await request(port, route(stripePattern), "POST", auth)).status, 405);
    assert.equal((await request(port, route(stripePattern), "DELETE", auth)).status, 405);
  });

  it("response carries no secret material and openapi.json registers the route", async () => {
    server.rotateStripeSecrets!(stripePattern, { secrets: [oldKey, newKey] });
    const res = await get(port, route(stripePattern), auth);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(oldKey));
    assert.ok(!res.text.includes(newKey));
    assert.ok(!res.text.includes("whsec_"));
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "count",
      "pattern",
      "toleranceSec",
    ]);

    const docRes = await get(port, "/openapi.json", auth);
    assert.equal(docRes.status, 200);
    const doc = JSON.parse(docRes.text);
    assert.ok(doc.paths["/stripe-secrets-config"], "openapi.json holds the route");
    assert.equal(typeof doc.paths["/stripe-secrets-config"].get?.summary, "string");
    assert.equal(doc.paths["/stripe-secrets-config"].post, undefined);
  });
});
