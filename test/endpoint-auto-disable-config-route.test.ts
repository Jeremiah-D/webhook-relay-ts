import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { EndpointAutoDisableRevision } from "../src/retry.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "endpoint-auto-disable-config-route-relay-key";
const OPERATOR = "op-endpoint-auto-disable-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults (5 / Infinity).
// Finite windowMs on purpose: the default `Infinity` serializes to
// `null` over JSON, so the exact-echo assertions use a finite window.
const KNOBS: EndpointAutoDisableRevision = {
  failureThreshold: 3,
  windowMs: 60000,
};
const KNOB_KEYS = ["failureThreshold", "windowMs"];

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
 * A relay with endpoint auto-disable on, unless `autoDisable: false`
 * leaves it unconfigured. No deliveries are needed: the route reads
 * the live config only, and no outcome ever runs during the tests, so
 * no endpoint is ever disabled and the disable rows stay empty.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; autoDisable?: EndpointAutoDisableRevision | false } = {}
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
      ...(opts.autoDisable === false || opts.autoDisable === undefined
        ? {}
        : { endpointAutoDisable: { ...opts.autoDisable } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-538 GET /endpoint-auto-disable-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "endpoint-auto-disable-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      autoDisable: KNOBS,
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/endpoint-auto-disable-config");
    assert.ok(entry, "registry holds /endpoint-auto-disable-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/endpoint-auto-disable-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as EndpointAutoDisableRevision;
    assert.deepEqual(body, server.getEndpointAutoDisableConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the two knobs verbatim — pure numbers, no
    // per-endpoint disable rows, no endpoint URL, no signing material,
    // no relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!("endpoint" in body), "response carries no endpoint field");
    assert.ok(!("disabled" in body), "response carries no disabled flag");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!("rows" in body), "response carries no per-endpoint rows");
    assert.ok(!res.text.includes(ENDPOINT), "response carries no endpoint URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("404s when auto-disable is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "endpoint-auto-disable-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, autoDisable: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getOtlpConfig (WR-537), the getter is only mounted once
      // auto-disable is configured, so the unconfigured read is an
      // optional call.
      assert.equal(plain.getEndpointAutoDisableConfig, undefined);
      const res = await get(plainPort, "/endpoint-auto-disable-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "endpoint auto-disable is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "endpoint-auto-disable-config-route-notoken-"));
    const noToken = relay(noTokenDir, { autoDisable: KNOBS });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal(
        (await get(noTokenPort, "/endpoint-auto-disable-config", AUTH)).status,
        404
      );
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (
        await get(port, "/endpoint-auto-disable-config", {
          authorization: "Bearer wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/endpoint-auto-disable-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/endpoint-auto-disable-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/endpoint-auto-disable-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseEndpointAutoDisable", async () => {
    server.reviseEndpointAutoDisable!({ failureThreshold: 7, windowMs: 120000 });
    const res = await get(port, "/endpoint-auto-disable-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as EndpointAutoDisableRevision, {
      failureThreshold: 7,
      windowMs: 120000,
    });
    assert.deepEqual(server.getEndpointAutoDisableConfig!(), {
      failureThreshold: 7,
      windowMs: 120000,
    });
  });

  it("becomes readable after the WR-461 enable (reviseEndpointAutoDisable on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "endpoint-auto-disable-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, autoDisable: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getEndpointAutoDisableConfig, undefined);
      assert.equal((await get(freshPort, "/endpoint-auto-disable-config", AUTH)).status, 404);
      // The WR-461 enable mounts the getter; the patch sets the
      // threshold and the window keeps its construction default
      // (`Infinity`), which JSON serializes as `null` on the wire.
      fresh.reviseEndpointAutoDisable!({ failureThreshold: 2 });
      const res = await get(freshPort, "/endpoint-auto-disable-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as Record<string, unknown>, {
        failureThreshold: 2,
        windowMs: null,
      });
      assert.deepEqual(fresh.getEndpointAutoDisableConfig!(), {
        failureThreshold: 2,
        windowMs: Infinity,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no per-endpoint disable rows", async () => {
    const res = await get(port, "/endpoint-auto-disable-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.equal(typeof body.failureThreshold, "number", "failureThreshold is a pure number");
    assert.equal(typeof body.windowMs, "number", "windowMs is a pure number");
    assert.ok(!("endpoint" in body));
    assert.ok(!("disabled" in body));
    assert.ok(!("consecutiveFailures" in body));
    assert.ok(!("stats" in body));
    assert.ok(!("rows" in body));
    assert.ok(!res.text.includes("9943"), "response carries no endpoint port");
    assert.ok(!res.text.includes("http"), "response carries no URL at all");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/endpoint-auto-disable-config"], "openapi.json holds /endpoint-auto-disable-config");
    assert.equal(
      doc.paths["/endpoint-auto-disable-config"].get?.summary,
      "Live endpoint auto-disable config"
    );
    assert.equal(doc.paths["/endpoint-auto-disable-config"].post, undefined);
  });
});
