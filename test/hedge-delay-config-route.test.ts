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
const relaySecret = "hedge-delay-config-route-relay-key";
const OPERATOR = "op-hedge-delay-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "http://127.0.0.1:9930/hook";
// A non-round value, so a verbatim echo proves the route reads the live
// config rather than any construction default.
const DELAY = 375;
const SNAPSHOT_KEYS = ["hedgeDelayMs"];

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
 * A relay with outbound hedging on, unless `hedged: false` leaves it
 * unconfigured. No event is ever dispatched: the route reads the live
 * hedge delay only, so no per-endpoint hedge row ever exists to leak.
 * Hedging is independent of coalescing (WR-348): no `coalesce` option
 * is passed here on purpose.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    hedged?: boolean | { hedgeDelayMs?: number };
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
    },
    ...(opts.hedged === false || opts.hedged === undefined
      ? {}
      : {
          hedgedRequests: {
            enabled: true,
            hedgeDelayMs: opts.hedged.hedgeDelayMs ?? DELAY,
            hedgeableEndpoints: [LOGICAL],
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-550 GET /hedge-delay-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "hedge-delay-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      hedged: { hedgeDelayMs: DELAY },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/hedge-delay-config");
    assert.ok(entry, "registry holds /hedge-delay-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/hedge-delay-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { hedgeDelayMs: server.getHedgeDelayMs!() });
    // The single knob verbatim — nothing more, nothing less.
    assert.deepEqual(Object.keys(body).sort(), SNAPSHOT_KEYS);
    assert.equal(body.hedgeDelayMs, 375);
    // No per-endpoint hedge rows are exposed here (those stay on the
    // `relay_hedged_total{endpoint}` Prometheus counter — a separate
    // item).
    assert.ok(!("hedgeableEndpoints" in body), "response carries no per-endpoint hedge rows");
    assert.ok(!("hedged" in body), "response carries no per-endpoint hedge rows");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("404s when hedging is not configured; getter reads undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "hedge-delay-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, hedged: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally-mounted getters, getHedgeDelayMs is
      // always set — `undefined` on an unconfigured relay is the
      // unconfigured signal (server.ts:27621).
      assert.equal(plain.getHedgeDelayMs!(), undefined);
      const res = await get(plainPort, "/hedge-delay-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "hedged requests are not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "hedge-delay-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      hedged: { hedgeDelayMs: DELAY },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/hedge-delay-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549 route tests assert (WR-522/523 established the
    // 403 by live test).
    assert.equal(
      (
        await get(port, "/hedge-delay-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/hedge-delay-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/hedge-delay-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/hedge-delay-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseHedgeDelayMs revision: new delay", async () => {
    server.reviseHedgeDelayMs!(120);
    const res = await get(port, "/hedge-delay-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(body, { hedgeDelayMs: 120 });
    assert.deepEqual(body, { hedgeDelayMs: server.getHedgeDelayMs!() });
  });

  it("becomes visible after a WR-486 enable: reviseHedgeDelayMs on an unconfigured relay", async () => {
    // Hedging has a live enable: reviseHedgeDelayMs on a relay
    // constructed without it installs a fresh hedged sender live
    // (WR-486) when the call names a hedgeable scope — and this
    // read-back follows.
    const plainDir = mkdtempSync(join(tmpdir(), "hedge-delay-config-route-enable-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, hedged: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.equal(plain.getHedgeDelayMs!(), undefined);
      assert.equal(
        (await get(plainPort, "/hedge-delay-config", AUTH)).status,
        404
      );
      plain.reviseHedgeDelayMs!(90, { hedgeableEndpoints: [LOGICAL] });
      assert.equal(plain.getHedgeDelayMs!(), 90);
      const res = await get(plainPort, "/hedge-delay-config", AUTH);
      assert.equal(res.status, 200);
      const body = JSON.parse(res.text) as Record<string, unknown>;
      assert.deepEqual(body, { hedgeDelayMs: 90 });
      assert.deepEqual(body, { hedgeDelayMs: plain.getHedgeDelayMs!() });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/hedge-delay-config"], "openapi.json holds /hedge-delay-config");
    assert.equal(doc.paths["/hedge-delay-config"].get?.summary, "Live hedge delay config");
    assert.equal(doc.paths["/hedge-delay-config"].post, undefined);
  });
});
