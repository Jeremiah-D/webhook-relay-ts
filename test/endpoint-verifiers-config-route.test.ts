import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import {
  Ed25519Verifier,
  HmacSha256Verifier,
  type EndpointVerifierRule,
} from "../src/verify.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "endpoint-verifiers-config-route-relay-key";
const OPERATOR = "op-endpoint-verifiers-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
// Non-round values, so a verbatim echo proves the route reads the live
// rule table rather than any construction default.
const GLOBAL_KEY = "endpoint-verifiers-config-route-global-key";
const STRIPE_KEY = "endpoint-verifiers-config-route-stripe-key";
const ED_KEYS = generateKeyPairSync("ed25519");
const ED_PUBLIC_PEM = ED_KEYS.publicKey
  .export({ type: "spki", format: "pem" })
  .toString();
const hmacGlobal = new HmacSha256Verifier(GLOBAL_KEY);
const hmacStripe = new HmacSha256Verifier(STRIPE_KEY);
const edVerifier = new Ed25519Verifier(ED_PUBLIC_PEM);
const RULES: EndpointVerifierRule[] = [
  { pattern: "/hooks/stripe", verifier: hmacStripe },
  { pattern: "/hooks/ed", verifier: edVerifier },
];
const EXPECTED = [
  { pattern: "/hooks/stripe", verifier: "hmac-sha256" },
  { pattern: "/hooks/ed", verifier: "ed25519" },
];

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
 * A relay with per-endpoint verifier rules on, unless
 * `endpointVerifiers: false` leaves them unconfigured. No event is ever
 * dispatched: the route reads the live rule table only, so no key
 * material ever exists to leak.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    endpointVerifiers?: boolean | EndpointVerifierRule[];
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    verifier: hmacGlobal,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.endpointVerifiers === false || opts.endpointVerifiers === undefined
      ? {}
      : {
          endpointVerifiers: [...opts.endpointVerifiers],
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-553 GET /endpoint-verifiers-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-verifiers-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      endpointVerifiers: [...RULES],
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find(
      (r) => r.path === "/endpoint-verifiers-config"
    );
    assert.ok(entry, "registry holds /endpoint-verifiers-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live rule table, same source as the getter", async () => {
    const res = await get(port, "/endpoint-verifiers-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.deepEqual(body, server.getEndpointVerifiers!());
    // The full table verbatim — pattern + verifier-name pairs in
    // first-match-wins order, nothing more, nothing less.
    assert.deepEqual(body, EXPECTED);
    assert.deepEqual(
      body.map((row) => row.pattern),
      ["/hooks/stripe", "/hooks/ed"]
    );
    assert.deepEqual(
      body.map((row) => row.verifier),
      ["hmac-sha256", "ed25519"]
    );
    // Only name pairs are exposed: no verifier object, no HMAC key,
    // no Ed25519 public key, no signing material of any kind.
    assert.ok(!res.text.includes(GLOBAL_KEY), "response carries no global key");
    assert.ok(!res.text.includes(STRIPE_KEY), "response carries no path key");
    assert.ok(!res.text.includes(ED_PUBLIC_PEM), "response carries no public key");
    assert.ok(!res.text.includes("BEGIN PUBLIC KEY"), "response carries no PEM block");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(
      body.every((row) => Object.keys(row).sort().join(",") === "pattern,verifier"),
      "each row holds exactly pattern + verifier"
    );
  });

  it("404s when endpoint verifiers are not configured; getter returns undefined", async () => {
    const plainDir = mkdtempSync(
      join(tmpdir(), "endpoint-verifiers-config-route-plain-")
    );
    const plain = relay(plainDir, { operatorToken: OPERATOR, endpointVerifiers: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally-mounted getters, getEndpointVerifiers
      // is always set (WR-442); the unconfigured signal is the getter
      // itself returning `undefined` when no rules are live.
      assert.equal(typeof plain.getEndpointVerifiers, "function");
      assert.equal(plain.getEndpointVerifiers!(), undefined);
      const res = await get(plainPort, "/endpoint-verifiers-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "endpoint verifiers are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(
      join(tmpdir(), "endpoint-verifiers-config-route-notoken-")
    );
    const noToken = relay(noTokenDir, {
      endpointVerifiers: [...RULES],
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/endpoint-verifiers-config", AUTH)).status,
        404
      );
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549/550/551/552 route tests assert (WR-522/523 established
    // the 403 by live test).
    assert.equal(
      (
        await get(port, "/endpoint-verifiers-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/endpoint-verifiers-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/endpoint-verifiers-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-verifiers-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseEndpointVerifiers revision: new table", async () => {
    server.reviseEndpointVerifiers!([
      { pattern: "/hooks/ed", verifier: edVerifier },
    ]);
    const res = await get(port, "/endpoint-verifiers-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Array<Record<string, unknown>>;
    assert.deepEqual(body, [{ pattern: "/hooks/ed", verifier: "ed25519" }]);
    assert.deepEqual(body, server.getEndpointVerifiers!());
  });

  it("follows a reviseEndpointVerifiers(null) clear: back to 404", async () => {
    // Clearing the table (WR-442: `null` falls back to the global
    // verifier) makes the read-back 404 again.
    assert.deepEqual(server.getEndpointVerifiers!(), EXPECTED);
    server.reviseEndpointVerifiers!(null);
    assert.equal(server.getEndpointVerifiers!(), undefined);
    const res = await get(port, "/endpoint-verifiers-config", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "endpoint verifiers are not configured",
    });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/endpoint-verifiers-config"],
      "openapi.json holds /endpoint-verifiers-config"
    );
    assert.equal(
      doc.paths["/endpoint-verifiers-config"].get?.summary,
      "Live endpoint verifiers config"
    );
    assert.equal(doc.paths["/endpoint-verifiers-config"].post, undefined);
  });
});
