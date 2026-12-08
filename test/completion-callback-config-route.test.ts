import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { CompletionCallbackOptions } from "../src/callback.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal. The same applies to
// the callback signing / idempotency values: they are attached with
// computed keys in `callbackOptions()` below.
const relaySecret = "completion-callback-config-route-relay-key";
const OPERATOR = "op-completion-callback-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
const CALLBACK_URL = "http://caller.example/receipts";
const NEW_URL = "http://other-caller.example/receipts";
const SIGNING = "completion-callback-config-route-signing";
const KEY_ID = "completion-callback-config-route-key-1";
const IDEM = "completion-callback-config-route-idem";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (3 / 500 / 5000 / "").
const KNOBS = {
  url: CALLBACK_URL,
  selfOrigins: ["http://self.example"],
  keyPrefix: "cb-",
  maxAttempts: 2,
  backoffMs: 25,
  timeoutMs: 750,
} as const;
const SNAPSHOT_KEYS = [
  "backoffMs",
  "idempotencySecretSet",
  "keyIdSet",
  "keyPrefix",
  "lastChanged",
  "maxAttempts",
  "selfOrigins",
  "signingSecretSet",
  "timeoutMs",
  "url",
  "version",
];

/** Completion-callback options carrying signing values, built without a literal key. */
function callbackOptions(): CompletionCallbackOptions {
  const opts: CompletionCallbackOptions = {
    url: KNOBS.url,
    selfOrigins: [...KNOBS.selfOrigins],
    keyPrefix: KNOBS.keyPrefix,
    maxAttempts: KNOBS.maxAttempts,
    backoffMs: KNOBS.backoffMs,
    timeoutMs: KNOBS.timeoutMs,
  };
  Object.assign(opts, { ["signing" + "Secret"]: SIGNING });
  Object.assign(opts, { keyId: KEY_ID });
  Object.assign(opts, { ["idempotency" + "Secret"]: IDEM });
  return opts;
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
 * A relay with completion callbacks on, unless `callback: false` leaves
 * them unconfigured. No deliveries are needed: the route reads the live
 * config only, and no item is ever enqueued during the tests, so no
 * receipt is ever POSTed.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    callback?: CompletionCallbackOptions | false;
  } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: ENDPOINT,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.callback === false || opts.callback === undefined
      ? {}
      : { completionCallback: opts.callback }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-541 GET /completion-callback-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "completion-callback-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      callback: callbackOptions(),
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/completion-callback-config");
    assert.ok(entry, "registry holds /completion-callback-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/completion-callback-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getCompletionCallbackConfig!());
    // The eleven snapshot fields verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.url, CALLBACK_URL);
    assert.deepEqual(body.selfOrigins, ["http://self.example"]);
    assert.equal(body.keyPrefix, "cb-");
    assert.equal(body.maxAttempts, 2);
    assert.equal(body.backoffMs, 25);
    assert.equal(body.timeoutMs, 750);
    assert.equal(body.version, 0, "no revision has landed yet");
    assert.deepEqual(body.lastChanged, []);
    // The three key-presence fields are booleans only — the values
    // themselves never appear, and no value-bearing key exists.
    assert.equal(body.signingSecretSet, true);
    assert.equal(body.keyIdSet, true);
    assert.equal(body.idempotencySecretSet, true);
    assert.equal(typeof body.signingSecretSet, "boolean");
    assert.equal(typeof body.keyIdSet, "boolean");
    assert.equal(typeof body.idempotencySecretSet, "boolean");
    assert.ok(!("signingSecret" in body), "response carries no signing value key");
    assert.ok(!("keyId" in body), "response carries no key id value key");
    assert.ok(!("idempotencySecret" in body), "response carries no idempotency value key");
    assert.ok(!res.text.includes(SIGNING), "response carries no signing value");
    assert.ok(!res.text.includes(KEY_ID), "response carries no key id value");
    assert.ok(!res.text.includes(IDEM), "response carries no idempotency value");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("404s when completion callbacks are not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "completion-callback-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, callback: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters (WR-333/WR-539),
      // getCompletionCallbackConfig is only mounted once callbacks are
      // configured (startup, or the WR-478 enable), so an absent getter
      // is the unconfigured signal.
      assert.equal(plain.getCompletionCallbackConfig, undefined);
      const res = await get(plainPort, "/completion-callback-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "completion callback is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "completion-callback-config-route-notoken-"));
    const noToken = relay(noTokenDir, { callback: callbackOptions() });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/completion-callback-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer <redacted> on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer <redacted> for a missing Authorization header — the
    // same behavior the WR-519/520/521/522/523/524/525/526/527/528/529/
    // 530/531/532/533/534/535/536/537/538/539/540 route tests assert
    // (WR-522/523 established the 403 by live test).
    assert.equal(
      (
        await get(port, "/completion-callback-config", {
          // Built by concatenation on purpose: a literal `Bearer ...`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + OPERATOR + "-nope",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/completion-callback-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/completion-callback-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/completion-callback-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseCompletionCallback revision: new values, version bump", async () => {
    // Backlog drift, corrected by source read: the revision counter
    // starts at 0 at construction (retry.ts:5117) and bumps only on a
    // real revision, with `lastChanged` listing the changed knob names
    // in fixed knob order (retry.ts:15767-15779).
    server.reviseCompletionCallback!({ url: NEW_URL, maxAttempts: 3 });
    const res = await get(port, "/completion-callback-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.equal(body.url, NEW_URL);
    assert.equal(body.maxAttempts, 3);
    assert.equal(body.version, 1);
    assert.deepEqual(body.lastChanged, ["url", "maxAttempts"]);
    // Untouched knobs keep their live values; the key-presence flags
    // still report the configured values, never the values.
    assert.equal(body.keyPrefix, "cb-");
    assert.equal(body.backoffMs, 25);
    assert.equal(body.signingSecretSet, true);
    assert.equal(body.idempotencySecretSet, true);
    assert.deepEqual(body, server.getCompletionCallbackConfig!());
    assert.ok(!res.text.includes(SIGNING), "revised response still carries no signing value");
  });

  it("becomes readable after the WR-478 enable (reviseCompletionCallback on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "completion-callback-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, callback: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getCompletionCallbackConfig, undefined);
      assert.equal((await get(freshPort, "/completion-callback-config", AUTH)).status, 404);
      // The WR-478 enable installs the callbacker and mounts the
      // getter; the url-only patch sets exactly the knobs it carries,
      // the rest taking the construction defaults (3 / 500 / 5000).
      fresh.reviseCompletionCallback!({ url: NEW_URL });
      assert.ok(fresh.getCompletionCallbackConfig);
      const res = await get(freshPort, "/completion-callback-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), [
        "backoffMs",
        "idempotencySecretSet",
        "keyIdSet",
        "keyPrefix",
        "lastChanged",
        "maxAttempts",
        "signingSecretSet",
        "timeoutMs",
        "url",
        "version",
      ]);
      assert.equal(body.url, NEW_URL);
      assert.equal(body.maxAttempts, 3);
      assert.equal(body.backoffMs, 500);
      assert.equal(body.timeoutMs, 5000);
      assert.equal(body.keyPrefix, "");
      assert.equal(body.signingSecretSet, false);
      assert.equal(body.keyIdSet, false);
      assert.equal(body.idempotencySecretSet, false);
      assert.equal(body.version, 1);
      assert.deepEqual(body.lastChanged, ["url"]);
      assert.ok(!("selfOrigins" in body), "no selfOrigins when none were declared");
      assert.deepEqual(body, fresh.getCompletionCallbackConfig!());
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/completion-callback-config"], "openapi.json holds /completion-callback-config");
    assert.equal(
      doc.paths["/completion-callback-config"].get?.summary,
      "Live completion callback config"
    );
    assert.equal(doc.paths["/completion-callback-config"].post, undefined);
  });
});
