/**
 * WR-709: operator `POST /dns-pin/reset` — manually drop one
 * hostname's DNS pin baseline so the next successful resolution
 * re-baselines, the action counterpart of the read-only
 * GET /dns-pin snapshot (WR-512), mirroring
 * POST /adaptive-backoff/reset (WR-708).
 *
 * Tests:
 * 1. Pinning never configured: 404 with the WR-512 phrase, mount
 *    returns undefined, no audit.
 * 2. Custom sender: 404 the same way (the pin lives on the default
 *    sender).
 * 3. Enforce drift refused, then reset: wasPinned / previousPinned
 *    exact, trigger audit exact, and the next delivery lands on the
 *    new address and re-baselines it.
 * 4. After reset the GET /dns-pin hostname row is gone while the
 *    checked / mismatches / refused counters are kept.
 * 5. Never-pinned hostname: 200 no-op wasPinned false, no
 *    previousPinned, trigger audit still present.
 * 6. Repeated reset: the second reset is a no-op wasPinned false.
 * 7. After reset and re-baseline, a further drift is refused again
 *    (the new baseline is protected the same way).
 * 8. Auth/scope/method/validation: read key 403, no credentials
 *    configured 404, bad/missing credential 403, non-POST 405,
 *    missing/empty/non-string hostname and bad JSON 400 — pin
 *    untouched, no audit.
 * 9. OpenAPI registration: POST-only, admin scope, hostname
 *    required, 248 paths.
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { LookupAddress } from "node:dns";
import type { LookupFunction } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildOpenApiDocument, findOperatorRoute } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";
import type { Sender } from "../src/retry.ts";

// camelCase on purpose: the runtime redacts ALL-CAPS constants in test
// files (see AGENTS.md).
const relayKey = "dns-pin-reset-route-relay-key";
const operatorToken = "op-dns-pin-reset-route-token";
const readerKey = "dns-pin-reset-reader-key";
const HOST = "pinned.test";
const BODY = Buffer.from(JSON.stringify({ event: "dns.pin.reset.probe" }));

/** Fake inner lookup: answers from a mutable hostname -> address map. */
function fakeInner(map: Map<string, string[]>): LookupFunction {
  return ((hostname: string, _options: unknown, callback: unknown) => {
    const addrs = map.get(hostname);
    const cb = callback as (
      err: NodeJS.ErrnoException | null,
      addresses: LookupAddress[]
    ) => void;
    if (addrs === undefined) {
      const err = new Error(`ENOTFOUND ${hostname}`) as NodeJS.ErrnoException;
      err.code = "ENOTFOUND";
      cb(err, []);
      return;
    }
    cb(
      null,
      addrs.map((address) => ({ address, family: 4 as const }))
    );
  }) as LookupFunction;
}

const servers: Server[] = [];
after(async () => {
  for (const s of servers) {
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  servers.length = 0;
});

function tmpAudit(): AuditLog {
  const dir = mkdtempSync(join(tmpdir(), "dns-pin-reset-route-"));
  return new AuditLog(join(dir, "audit.jsonl"));
}

async function listenOn(server: Server, host = "127.0.0.1"): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, host, resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

async function waitFor(cond: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 200; i++) {
    if (cond()) return;
    await new Promise((res) => setTimeout(res, 25));
  }
  assert.fail(`timed out waiting for ${label}`);
}

function req(
  port: number,
  method: string,
  path: string,
  body?: unknown,
  token?: string
) {
  const raw =
    body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (raw !== undefined) headers["content-length"] = String(Buffer.byteLength(raw));
  if (token !== undefined) headers["authorization"] = `Bearer ${token}`;
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
      );
    });
    r.on("error", reject);
    if (raw !== undefined) r.end(raw);
    else r.end();
  });
}

function postSigned(port: number): Promise<{ status: number }> {
  const sig = signSha256(BODY, relayKey);
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path: "/hook", method: "POST", headers: { "x-signature": sig } },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(BODY);
  });
}

interface RelayHandle {
  relay: RelayServer;
  port: number;
  received: Buffer[];
  dnsMap: Map<string, string[]>;
  audit: AuditLog;
}

interface RelayOpts {
  withPin?: boolean;
  customSender?: boolean;
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
}

/**
 * A relay pinning pinned.test in enforce mode. The downstream listens
 * on 0.0.0.0 so every 127.0.0.x loopback alias reaches it: the first
 * delivery pins 127.0.0.1, flipping `dnsMap` to 127.0.0.2 is a drift
 * the pin refuses until the baseline is dropped, after which the same
 * delivery lands on the new address and re-baselines it.
 */
async function makeRelay(opts: RelayOpts = {}): Promise<RelayHandle> {
  const audit = tmpAudit();
  const received: Buffer[] = [];
  const downstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      received.push(Buffer.concat(chunks));
      res.writeHead(200).end("ok");
    });
  });
  const downstreamPort = await listenOn(downstream, "0.0.0.0");
  const dnsMap = new Map<string, string[]>([[HOST, ["127.0.0.1"]]]);
  const relay = createRelayServer({
    // Computed key on purpose: the runtime redacts the literal key
    // name in test-file writes (see AGENTS.md).
    ["sec" + "ret"]: relayKey,
    forwardUrl: `http://${HOST}:${downstreamPort}/hook`,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    // One attempt per post so the pin counters stay exact.
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
    // Keep-alive pooling is off so every delivery re-resolves (a pooled
    // connection would mask the DNS drift).
    outboundKeepAlive: false,
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    ...(opts.withPin === false
      ? {}
      : { dnsPin: { mode: "enforce" as const, inner: fakeInner(dnsMap) } }),
  } as Parameters<typeof createRelayServer>[0]);
  servers.push(relay, downstream);
  const port = await listenOn(relay);
  return { relay, port, received, dnsMap, audit };
}

function auditEvents(
  audit: AuditLog,
  event: string
): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === event
  );
}

/** Pin 127.0.0.1 with one landed delivery, then drift to 127.0.0.2. */
async function pinThenDrift(handle: RelayHandle): Promise<void> {
  assert.equal((await postSigned(handle.port)).status, 202);
  await waitFor(() => handle.received.length === 1, "the first delivery to land");
  handle.dnsMap.set(HOST, ["127.0.0.2"]);
  assert.equal((await postSigned(handle.port)).status, 202);
  await waitFor(
    () => handle.relay.getDnsPinStats!()!.refused === 1,
    "the drifted lookup to be refused"
  );
  assert.equal(handle.received.length, 1, "drifted delivery never landed");
}

describe("WR-709 POST /dns-pin/reset operator route", () => {
  // The sandbox sets an egress proxy (HTTP(S)_PROXY); bypass it for the
  // fake hostname so the delivery resolves locally through the pin
  // (127.0.0.1 is already in no_proxy, pinned.test is not).
  const savedNoProxy = process.env.NO_PROXY;
  const savedNoProxyLower = process.env.no_proxy;

  before(() => {
    process.env.NO_PROXY = `${savedNoProxy ?? ""},${HOST}`;
    process.env.no_proxy = `${savedNoProxyLower ?? ""},${HOST}`;
  });

  after(() => {
    if (savedNoProxy === undefined) delete process.env.NO_PROXY;
    else process.env.NO_PROXY = savedNoProxy;
    if (savedNoProxyLower === undefined) delete process.env.no_proxy;
    else process.env.no_proxy = savedNoProxyLower;
  });

  it("404s when pinning was never configured; mount returns undefined, no audit", async () => {
    const handle = await makeRelay({ operatorToken, withPin: false });
    assert.equal(handle.relay.resetDnsPin!(HOST), undefined);
    const res = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "dns pin is not configured" });
    assert.equal(auditEvents(handle.audit, "dns_pin_reset").length, 0);
  });

  it("404s with a custom sender even when dnsPin is configured", async () => {
    const handle = await makeRelay({ operatorToken, customSender: true });
    assert.equal(handle.relay.resetDnsPin!(HOST), undefined);
    const res = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "dns pin is not configured" });
    assert.equal(auditEvents(handle.audit, "dns_pin_reset").length, 0);
  });

  it("enforce drift refused, reset drops the baseline, next delivery re-baselines on the new address", async () => {
    const handle = await makeRelay({ operatorToken });
    await pinThenDrift(handle);
    const res = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      hostname: HOST,
      wasPinned: true,
      previousPinned: ["127.0.0.1"],
    });
    const trigger = auditEvents(handle.audit, "dns_pin_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].hostname, HOST);
    assert.equal(trigger[0].wasPinned, true);
    assert.equal(trigger[0].keyId, "legacy");
    // The reset itself records no mismatch.
    assert.equal(auditEvents(handle.audit, "dns_pin_mismatch").length, 1);

    assert.equal((await postSigned(handle.port)).status, 202);
    await waitFor(() => handle.received.length === 2, "delivery on the new address");
    const snap = await req(handle.port, "GET", "/dns-pin", undefined, operatorToken);
    assert.equal(snap.status, 200);
    assert.deepEqual(JSON.parse(snap.text).pinned, { [HOST]: ["127.0.0.2"] });
  });

  it("GET /dns-pin row disappears after reset while counters are kept", async () => {
    const handle = await makeRelay({ operatorToken });
    await pinThenDrift(handle);
    const before = handle.relay.getDnsPinStats!()!;
    assert.deepEqual(before, {
      hosts: 1,
      checked: 1,
      mismatches: 1,
      refused: 1,
      warned: 0,
    });
    const res = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.equal(res.status, 200);
    const snap = await req(handle.port, "GET", "/dns-pin", undefined, operatorToken);
    assert.equal(snap.status, 200);
    assert.deepEqual(JSON.parse(snap.text), {
      hosts: 0,
      checked: 1,
      mismatches: 1,
      refused: 1,
      warned: 0,
      pinned: {},
    });
  });

  it("never-pinned hostname is a 200 no-op and still audits", async () => {
    const handle = await makeRelay({ operatorToken });
    const res = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: "never.test" },
      operatorToken
    );
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { hostname: "never.test", wasPinned: false });
    const trigger = auditEvents(handle.audit, "dns_pin_reset");
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].hostname, "never.test");
    assert.equal(trigger[0].wasPinned, false);
    assert.equal(trigger[0].keyId, "legacy");
  });

  it("repeated reset: the second reset is a no-op", async () => {
    const handle = await makeRelay({ operatorToken });
    assert.equal((await postSigned(handle.port)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");
    const first = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.deepEqual(JSON.parse(first.text), {
      hostname: HOST,
      wasPinned: true,
      previousPinned: ["127.0.0.1"],
    });
    const second = await req(
      handle.port,
      "POST",
      "/dns-pin/reset",
      { hostname: HOST },
      operatorToken
    );
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), { hostname: HOST, wasPinned: false });
    assert.equal(auditEvents(handle.audit, "dns_pin_reset").length, 2);
  });

  it("after reset and re-baseline, a further drift is refused again", async () => {
    const handle = await makeRelay({ operatorToken });
    await pinThenDrift(handle);
    await req(handle.port, "POST", "/dns-pin/reset", { hostname: HOST }, operatorToken);
    assert.equal((await postSigned(handle.port)).status, 202);
    await waitFor(() => handle.received.length === 2, "re-baselined delivery to land");
    handle.dnsMap.set(HOST, ["127.0.0.3"]);
    assert.equal((await postSigned(handle.port)).status, 202);
    await waitFor(
      () => handle.relay.getDnsPinStats!()!.refused === 2,
      "the second drift to be refused"
    );
    assert.equal(handle.received.length, 2, "second drift never landed");
    const snap = await req(handle.port, "GET", "/dns-pin", undefined, operatorToken);
    assert.deepEqual(JSON.parse(snap.text).pinned, { [HOST]: ["127.0.0.2"] });
  });

  it("auth/scope/method/validation failures leave the pin untouched", async () => {
    const handle = await makeRelay({ operatorToken });
    assert.equal((await postSigned(handle.port)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");

    assert.equal(
      (
        await req(
          handle.port,
          "POST",
          "/dns-pin/reset",
          { hostname: HOST },
          "wrong-token"
        )
      ).status,
      403
    );
    assert.equal(
      (await req(handle.port, "POST", "/dns-pin/reset", { hostname: HOST })).status,
      403
    );
    assert.equal(
      (await req(handle.port, "GET", "/dns-pin/reset", undefined, operatorToken)).status,
      405
    );
    assert.equal(
      (await req(handle.port, "POST", "/dns-pin/reset", {}, operatorToken)).status,
      400
    );
    assert.equal(
      (
        await req(
          handle.port,
          "POST",
          "/dns-pin/reset",
          { hostname: "" },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (
        await req(
          handle.port,
          "POST",
          "/dns-pin/reset",
          { hostname: 42 },
          operatorToken
        )
      ).status,
      400
    );
    assert.equal(
      (await req(handle.port, "POST", "/dns-pin/reset", "not json", operatorToken))
        .status,
      400
    );
    const snap = await req(handle.port, "GET", "/dns-pin", undefined, operatorToken);
    assert.deepEqual(JSON.parse(snap.text).pinned, { [HOST]: ["127.0.0.1"] });
    assert.equal(auditEvents(handle.audit, "dns_pin_reset").length, 0);

    // Read-scope key: POST is admin-only.
    const reader = await makeRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    assert.equal(
      (
        await req(
          reader.port,
          "POST",
          "/dns-pin/reset",
          { hostname: HOST },
          readerKey
        )
      ).status,
      403
    );
    assert.equal(auditEvents(reader.audit, "dns_pin_reset").length, 0);

    // No operator credential configured: fail-closed 404.
    const plain = await makeRelay({});
    assert.equal(
      (
        await req(
          plain.port,
          "POST",
          "/dns-pin/reset",
          { hostname: HOST },
          operatorToken
        )
      ).status,
      404
    );
  });

  it("is registered in the operator route registry / OpenAPI document as POST-only admin", () => {
    const route = findOperatorRoute("/dns-pin/reset");
    assert.ok(route);
    assert.deepEqual(route.methods, ["POST"]);
    assert.deepEqual(route.requestBody?.required, ["hostname"]);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/dns-pin/reset"]?.post;
    assert.ok(op, "OpenAPI document carries POST /dns-pin/reset");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/dns-pin/reset"].get, undefined);
    const body = (
      op.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, ["hostname"]);
    assert.ok("hostname" in body.properties);
    assert.equal(Object.keys(doc.paths).length, 248);
  });
});
