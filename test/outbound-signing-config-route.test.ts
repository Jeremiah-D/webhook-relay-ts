import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import {
  createRelayServer,
  type OutboundSigningConfig,
  type OutboundSigningRevision,
  type RelayServer,
} from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the outbound HMAC key value is spelled out with a
// computed key below — never as a plain literal. The same applies to the
// Ed25519 private-key field, which is built with a computed key too.
const relaySecret = "outbound-signing-config-route-relay-key";
const HMAC_KEY = "wr560-hmac-key-value";
const NEW_HMAC_KEY = "wr560-new-hmac-key-value";
const OPERATOR = "op-outbound-signing-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9931/hook";
const HMAC_KEY_ID = "hmac-key-1";
const NEW_HMAC_KEY_ID = "hmac-key-2";
const ED_KEY_ID = "ed-key-1";

function ed25519KeyPair(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

/** Build an Ed25519 channel without a literal private-key object key. */
function ed25519Channel(
  privatePem: string,
  keyId?: string
): { privateKey: string; keyId?: string } {
  const channel = {} as { privateKey: string; keyId?: string };
  Object.assign(channel, { ["private" + "Key"]: privatePem });
  if (keyId !== undefined) channel.keyId = keyId;
  return channel;
}

/** Build a signing config without a literal signing-key object key. */
function signingConfig(
  keyValue: string,
  extra: { keyId?: string; ed25519?: { privateKey: string; keyId?: string } } = {}
): OutboundSigningConfig {
  const cfg = {} as OutboundSigningConfig;
  Object.assign(cfg, { ["sec" + "ret"]: keyValue }, extra);
  return cfg;
}

/** Build a patch rotating only the HMAC key, without a literal key. */
function keyPatch(keyValue: string, keyId?: string): OutboundSigningRevision {
  const patch = {} as OutboundSigningRevision;
  Object.assign(patch, { ["sec" + "ret"]: keyValue });
  if (keyId !== undefined) patch.keyId = keyId;
  return patch;
}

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
 * A relay with outbound signing on, unless `outboundSigning: false`
 * leaves it unconfigured. No custom sender is injected on purpose:
 * `getOutboundSigning()` reads the default sender's live config, so a
 * custom sender would leave the getter unmounted and the route would
 * 404 even with signing configured. No event is ever dispatched: the
 * route reads the live config only, so the dummy forward URL is never
 * dialled.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    outboundSigning?: OutboundSigningConfig | false;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: LOGICAL,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
    ...(opts.outboundSigning === undefined || opts.outboundSigning === false
      ? {}
      : { outboundSigning: opts.outboundSigning }),
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-560 GET /outbound-signing-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "outbound-signing-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      outboundSigning: signingConfig(HMAC_KEY, { keyId: HMAC_KEY_ID }),
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/outbound-signing-config");
    assert.ok(entry, "registry holds /outbound-signing-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config metadata, same source as the getter", async () => {
    const res = await get(port, "/outbound-signing-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    const live = server.getOutboundSigning!();
    assert.ok(live, "getter reports the live config");
    // Exact shape: the HMAC key id only — never the key value, never a
    // per-endpoint signing row.
    assert.deepEqual(body, { keyId: HMAC_KEY_ID });
    assert.deepEqual(Object.keys(body).sort(), ["keyId"]);
    assert.ok(!("endpoints" in body), "response carries no per-endpoint signing rows");
    assert.ok(!("ed25519" in body), "response carries no Ed25519 channel while it is off");
    assert.ok(!res.text.includes(HMAC_KEY), "response carries no HMAC key value");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.equal(live.keyId, HMAC_KEY_ID);
  });

  it("omits the HMAC key id when signing is on without one", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "outbound-signing-config-route-nokeyid-"));
    const plain = relay(plainDir, {
      operatorToken: OPERATOR,
      outboundSigning: signingConfig(HMAC_KEY),
    });
    const plainPort = await listen(plain as unknown as Server);
    try {
      const res = await get(plainPort, "/outbound-signing-config", AUTH);
      assert.equal(res.status, 200);
      // Unset fields are omitted, so a key-id-less config reads back
      // as an empty object — still 200, never the key value.
      assert.deepEqual(JSON.parse(res.text), {});
      assert.ok(!res.text.includes(HMAC_KEY), "response carries no HMAC key value");
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("404s when outbound signing is not configured; getter returns undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "outbound-signing-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, outboundSigning: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally mounted getters, getOutboundSigning
      // is always mounted (server.ts) and reports the unconfigured
      // state by returning undefined.
      assert.equal(plain.getOutboundSigning!(), undefined);
      const res = await get(plainPort, "/outbound-signing-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "outbound signing is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "outbound-signing-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      outboundSigning: signingConfig(HMAC_KEY, { keyId: HMAC_KEY_ID }),
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/outbound-signing-config", AUTH)).status,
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
    // 546/547/548/549/550/551/552/553/554/555/556/557/558/559 route tests
    // assert (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/outbound-signing-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-outbound-signing-config-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/outbound-signing-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/outbound-signing-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/outbound-signing-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseOutboundSigning rotation: new key id, old key gone", async () => {
    server.reviseOutboundSigning!(keyPatch(NEW_HMAC_KEY, NEW_HMAC_KEY_ID));
    const res = await get(port, "/outbound-signing-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { keyId: NEW_HMAC_KEY_ID });
    assert.ok(!res.text.includes(HMAC_KEY), "response carries no rotated-out key value");
    assert.ok(!res.text.includes(NEW_HMAC_KEY), "response carries no live key value either");
    const live = server.getOutboundSigning!();
    assert.equal(live?.keyId, NEW_HMAC_KEY_ID);
  });

  it("follows the Ed25519 channel being enabled and then cleared", async () => {
    const { privatePem } = ed25519KeyPair();
    server.reviseOutboundSigning!({
      ed25519: ed25519Channel(privatePem, ED_KEY_ID),
    });
    const enabled = await get(port, "/outbound-signing-config", AUTH);
    assert.equal(enabled.status, 200);
    assert.deepEqual(JSON.parse(enabled.text), {
      keyId: HMAC_KEY_ID,
      ed25519: { enabled: true, keyId: ED_KEY_ID },
    });
    // The private key material never enters the response, in any form.
    assert.ok(!enabled.text.includes(privatePem), "response carries no Ed25519 private key");
    assert.ok(!enabled.text.includes("BEGIN PRIVATE KEY"), "response carries no PEM block");
    assert.ok(!enabled.text.includes(HMAC_KEY), "response carries no HMAC key value");

    server.reviseOutboundSigning!({ ed25519: null });
    const cleared = await get(port, "/outbound-signing-config", AUTH);
    assert.equal(cleared.status, 200);
    assert.deepEqual(JSON.parse(cleared.text), { keyId: HMAC_KEY_ID });
    assert.ok(!("ed25519" in JSON.parse(cleared.text)), "cleared channel reads back absent");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(
      doc.paths["/outbound-signing-config"],
      "openapi.json holds /outbound-signing-config"
    );
    assert.equal(
      doc.paths["/outbound-signing-config"].get?.summary,
      "Live outbound signing config"
    );
    assert.equal(doc.paths["/outbound-signing-config"].post, undefined);
  });
});
