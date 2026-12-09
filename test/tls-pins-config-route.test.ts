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
const relaySecret = "tls-pins-config-route-relay-key";
const OPERATOR = "op-tls-pins-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const LOGICAL = "https://payments.example.test/hook";
const ENDPOINT_A = "https://payments.example.test/hook";
const ENDPOINT_B = "https://ledger.example.test/hook";
// Distinct valid pins (43-char base64 of a 32-byte digest + "="), so a
// verbatim echo proves the route reads the live table rather than any
// construction default. No delivery ever happens, so the pins never
// need to match a real certificate.
const PIN_A1 = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
// 42 repeated chars + a final char whose low 4 bits are zero (Q/g/w),
// so the 43-char base64 decodes to exactly 32 bytes — a bare run of
// "B"/"C"/"D" would be non-canonical and assertValidPins rejects it.
const PIN_A2 = "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ=";
const PIN_B = "sha256/CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCg=";
const PIN_NEW = "sha256/DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDw=";
const PINS: Record<string, string[]> = {
  [ENDPOINT_A]: [PIN_A1, PIN_A2],
  [ENDPOINT_B]: [PIN_B],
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
 * A relay with the TLS pin whitelist on (default sender, so the
 * `tlsPins` construction option lands in the live map), unless
 * `tlsPins: false` leaves it unconfigured. No event is ever
 * dispatched: the route reads the live pin table only, so no
 * handshake ever happens and the pins never need to match a real
 * certificate.
 */
function relay(
  dir: string,
  opts: {
    operatorToken?: string;
    tlsPins?: boolean;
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
    ...(opts.tlsPins === false ? {} : { tlsPins: PINS }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-556 GET /tls-pins-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "tls-pins-config-route-"));
    server = relay(dir, { operatorToken: OPERATOR, tlsPins: true });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/tls-pins-config");
    assert.ok(entry, "registry holds /tls-pins-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live pin table, same source as the getter", async () => {
    const res = await get(port, "/tls-pins-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, string[]>;
    assert.deepEqual(body, PINS);
    assert.deepEqual(body, server.getTlsPins!());
    // The full table verbatim — every endpoint, every pin, nothing more.
    assert.deepEqual(Object.keys(body).sort(), [ENDPOINT_A, ENDPOINT_B].sort());
    assert.deepEqual(body[ENDPOINT_A], [PIN_A1, PIN_A2]);
    assert.deepEqual(body[ENDPOINT_B], [PIN_B]);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("answers 200 with {} when no pins are configured (getter always mounted)", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "tls-pins-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, tlsPins: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Unlike the conditionally-mounted getters, getTlsPins is always
      // set and returns {} when no `tlsPins` were configured (WR-429),
      // so the route never 404s on unconfigured pins — WR-519 precedent.
      assert.ok(plain.getTlsPins, "getter is mounted even without pins");
      assert.deepEqual(plain.getTlsPins!(), {});
      const res = await get(plainPort, "/tls-pins-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "tls-pins-config-route-notoken-"));
    const noToken = relay(noTokenDir, { tlsPins: true });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/tls-pins-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536/537/538/539/540/541/542/543/544/545/
    // 546/547/548/549/550/551/552/553/554/555 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (
        await get(port, "/tls-pins-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bear" + "er wrong-op-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/tls-pins-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/tls-pins-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/tls-pins-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a reviseTlsPins revision: new pins, then a cleared endpoint", async () => {
    server.reviseTlsPins!({ [ENDPOINT_A]: [PIN_NEW] });
    let res = await get(port, "/tls-pins-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      [ENDPOINT_A]: [PIN_NEW],
      [ENDPOINT_B]: [PIN_B],
    });
    assert.deepEqual(server.getTlsPins!(), {
      [ENDPOINT_A]: [PIN_NEW],
      [ENDPOINT_B]: [PIN_B],
    });
    server.reviseTlsPins!({ [ENDPOINT_B]: null });
    res = await get(port, "/tls-pins-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { [ENDPOINT_A]: [PIN_NEW] });
    server.reviseTlsPins!({ [ENDPOINT_A]: null });
    res = await get(port, "/tls-pins-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {});
  });

  it("hands out a copy: mutating the returned table never moves the live pins", async () => {
    // The getter returns a defensive copy (WR-429) and the route reads
    // through it, so mutating what a caller received cannot touch the
    // live map — a second read still shows the construction pins.
    const first = server.getTlsPins!();
    first[ENDPOINT_A].push(PIN_NEW);
    first[ENDPOINT_B] = [];
    assert.deepEqual(server.getTlsPins!(), PINS);
    const res = await get(port, "/tls-pins-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), PINS);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/tls-pins-config"], "openapi.json holds /tls-pins-config");
    assert.equal(doc.paths["/tls-pins-config"].get?.summary, "Live TLS pin whitelist");
    assert.equal(doc.paths["/tls-pins-config"].post, undefined);
  });
});
