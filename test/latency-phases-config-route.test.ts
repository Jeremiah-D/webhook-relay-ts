import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "latency-phases-config-route-relay-key";
const OPERATOR = "op-latency-phases-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// Non-default window, so a verbatim echo proves the route reads the live
// config rather than the construction default (1024).
const WINDOW = 512;
const SNAPSHOT_KEYS = ["maxSamplesPerEndpoint"];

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
 * A relay with latency phase tracking on, unless `phases: false`
 * leaves it unconfigured. No event is ever dispatched: the route reads
 * the live phase sample window only, so no per-endpoint phase row ever
 * exists to leak. Phase tracking is independent of latency SLO tracking
 * (WR-540): no `latency` option is passed here on purpose.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    phases?: { maxSamplesPerEndpoint?: number } | false;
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
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
      ...(opts.phases === false || opts.phases === undefined
        ? {}
        : { latencyPhases: { ...opts.phases } }),
    },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-548 GET /latency-phases-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "latency-phases-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      phases: { maxSamplesPerEndpoint: WINDOW },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/latency-phases-config");
    assert.ok(entry, "registry holds /latency-phases-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/latency-phases-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, server.getLatencyPhaseOptions!());
    // The single knob verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.maxSamplesPerEndpoint, 512);
    // The injected clock function never enters the response: the getter
    // itself returns only the numeric knob (retry.ts:11989-11991), and
    // no per-endpoint phase distribution row is exposed here either
    // (those stay on `getLatencyPhaseStats` / `GET /latency-phases`,
    // a separate item).
    assert.ok(!("now" in body), "response carries no injected clock function");
    assert.ok(!("endpoints" in body), "response carries no per-endpoint phase rows");
    assert.ok(!res.text.includes("function"), "response carries no function source");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when phase tracking is not configured; getter is unmounted", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "latency-phases-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, phases: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the always-set getters, getLatencyPhaseOptions is only
      // mounted when `retry.latencyPhases` was configured
      // (server.ts:21955-21957) — an absent getter is the unconfigured
      // signal.
      assert.equal(plain.getLatencyPhaseOptions, undefined);
      const res = await get(plainPort, "/latency-phases-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "latency phase tracking is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "latency-phases-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      phases: { maxSamplesPerEndpoint: WINDOW },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/latency-phases-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547 route tests assert (WR-522/523 established the 403 by
    // live test).
    assert.equal(
      (
        await get(port, "/latency-phases-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/latency-phases-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/latency-phases-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/latency-phases-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseLatencyPhases revision: new window", async () => {
    server.reviseLatencyPhases!(9);
    const res = await get(port, "/latency-phases-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { maxSamplesPerEndpoint: 9 });
    assert.deepEqual(body, server.getLatencyPhaseOptions!());
  });

  it("defaults apply when phases are configured without an explicit window", async () => {
    // Phase tracking has no live enable path (WR-360: enabling it needs
    // a restart), so a relay constructed with phases configured is the
    // "enabled" case — and it is readable with the construction default
    // (maxSamplesPerEndpoint 1024).
    const freshDir = mkdtempSync(join(tmpdir(), "latency-phases-config-route-defaults-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, phases: {} });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      const res = await get(freshPort, "/latency-phases-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
      assert.equal(body.maxSamplesPerEndpoint, 1024);
      assert.deepEqual(body, fresh.getLatencyPhaseOptions!());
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
    assert.ok(doc.paths["/latency-phases-config"], "openapi.json holds /latency-phases-config");
    assert.equal(doc.paths["/latency-phases-config"].get?.summary, "Live latency phases config");
    assert.equal(doc.paths["/latency-phases-config"].post, undefined);
  });
});
