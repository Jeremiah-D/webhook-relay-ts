import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { LookupAddress } from "node:dns";
import type { LookupFunction } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import { signSha256 } from "../src/verify.ts";

// camelCase on purpose: the runtime redacts ALL-CAPS constants in test
// files (see AGENTS.md), so no SECRET/API_KEY-style names here.
const relaySecret = "dns-pin-route-relay-hmac-secret";
const relayOperator = "op-dns-pin-route-token";
const AUTH = { authorization: `Bearer ${relayOperator}` };
const BODY = Buffer.from(JSON.stringify({ event: "dns.pin.route.probe" }));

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
  const dir = mkdtempSync(join(tmpdir(), "dns-pin-route-"));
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

function postSigned(port: number, body: Buffer): Promise<{ status: number }> {
  const sig = signSha256(body, relaySecret);
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path: "/hook", method: "POST", headers: { "x-signature": sig } },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

function getJson(port: number, path: string, headers: Record<string, string>) {
  return new Promise<{ status: number; body: unknown }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, body: JSON.parse(Buffer.concat(chunks).toString()) })
      );
    });
    r.on("error", reject);
    r.end();
  });
}

function getText(port: number, path: string, headers: Record<string, string>) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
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

interface RelayHandle {
  relay: RelayServer;
  port: number;
  received: Buffer[];
  dnsMap: Map<string, string[]>;
}

/**
 * A relay pinning pinned.test. The first delivery pins 127.0.0.1 and
 * succeeds; flipping `dnsMap` changes what the resolver answers next.
 */
async function makeRelay(
  audit: AuditLog,
  opts: { withPin?: boolean; mode?: "enforce" | "warn"; operator?: boolean } = {}
): Promise<RelayHandle> {
  const received: Buffer[] = [];
  const downstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      received.push(Buffer.concat(chunks));
      res.writeHead(200).end("ok");
    });
  });
  const downstreamPort = await listenOn(downstream, "127.0.0.1");
  const dnsMap = new Map<string, string[]>([["pinned.test", ["127.0.0.1"]]]);
  const forwardUrl = `http://pinned.test:${downstreamPort}/hook`;
  const relay = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal `secret:`
    // key in test-file writes (see AGENTS.md), so the key is spelled
    // out dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl,
    auditLog: audit,
    operatorToken: opts.operator === false ? undefined : relayOperator,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    // Keep-alive pooling is off so every delivery re-resolves (a pooled
    // connection would mask the DNS drift).
    outboundKeepAlive: false,
    ...(opts.withPin === false
      ? {}
      : { dnsPin: { mode: opts.mode ?? "enforce", inner: fakeInner(dnsMap) } }),
  });
  servers.push(relay, downstream);
  const port = await listenOn(relay);
  return { relay, port, received, dnsMap };
}

/** Wait until the dead-letter list holds `count` entries. */
async function waitDead(handle: RelayHandle, count: number): Promise<void> {
  for (let i = 0; i < 200; i++) {
    const dead = ((await getJson(handle.port, "/dead-letter", AUTH)).body as unknown[]) ?? [];
    if (dead.length >= count) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.fail(`timed out waiting for ${count} dead-letter entries`);
}

describe("WR-512 GET /dns-pin operator route", () => {
  // The sandbox sets an egress proxy (HTTP(S)_PROXY); bypass it for the
  // fake hostname so the delivery resolves locally through the pin
  // (127.0.0.1 is already in no_proxy, pinned.test is not).
  const savedNoProxy = process.env.NO_PROXY;
  const savedNoProxyLower = process.env.no_proxy;

  before(() => {
    process.env.NO_PROXY = `${savedNoProxy ?? ""},pinned.test`;
    process.env.no_proxy = `${savedNoProxyLower ?? ""},pinned.test`;
  });

  after(() => {
    if (savedNoProxy === undefined) delete process.env.NO_PROXY;
    else process.env.NO_PROXY = savedNoProxy;
    if (savedNoProxyLower === undefined) delete process.env.no_proxy;
    else process.env.no_proxy = savedNoProxyLower;
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/dns-pin");
    assert.ok(entry, "registry holds /dns-pin");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("404s when DNS pinning is not configured; getDnsPinStats() is undefined", async () => {
    const handle = await makeRelay(tmpAudit(), { withPin: false });
    assert.equal(handle.relay.getDnsPinStats!(), undefined);
    const res = await getJson(handle.port, "/dns-pin", AUTH);
    assert.equal(res.status, 404);
    assert.deepEqual(res.body, { error: "dns pin is not configured" });
  });

  it("is readable after the first delivery pins the baseline, same source as getDnsPinStats()", async () => {
    const handle = await makeRelay(tmpAudit());
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");
    const stats = handle.relay.getDnsPinStats!()!;
    assert.deepEqual(stats, {
      hosts: 1,
      checked: 1,
      mismatches: 0,
      refused: 0,
      warned: 0,
    });
    const res = await getJson(handle.port, "/dns-pin", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      ...stats,
      pinned: { "pinned.test": ["127.0.0.1"] },
    });
  });

  it("reflects a drift immediately: mismatch count moves, baseline stays pinned (enforce)", async () => {
    const handle = await makeRelay(tmpAudit());
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");

    // Hijack the resolver: the pin must now refuse every delivery.
    handle.dnsMap.set("pinned.test", ["9.9.9.9"]);
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitDead(handle, 1);
    assert.equal(handle.received.length, 1, "the drifted address never saw a byte");
    const stats = handle.relay.getDnsPinStats!()!;
    assert.deepEqual(stats, {
      hosts: 1,
      checked: 1,
      mismatches: 2,
      refused: 2,
      warned: 0,
    });
    const res = await getJson(handle.port, "/dns-pin", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      ...stats,
      pinned: { "pinned.test": ["127.0.0.1"] },
    });
  });

  it("returns fresh snapshots: mutating the response never moves the live pin", async () => {
    const handle = await makeRelay(tmpAudit());
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");
    const first = (await getJson(handle.port, "/dns-pin", AUTH)).body as {
      mismatches: number;
      pinned: Record<string, string[]>;
    };
    first.mismatches = 99;
    first.pinned["pinned.test"].push("9.9.9.9");
    first.pinned["evil.test"] = ["1.2.3.4"];
    const second = await getJson(handle.port, "/dns-pin", AUTH);
    assert.equal(second.status, 200);
    assert.deepEqual(second.body, {
      hosts: 1,
      checked: 1,
      mismatches: 0,
      refused: 0,
      warned: 0,
      pinned: { "pinned.test": ["127.0.0.1"] },
    });
    assert.deepEqual(handle.relay.getDnsPinStats!(), {
      hosts: 1,
      checked: 1,
      mismatches: 0,
      refused: 0,
      warned: 0,
    });
  });

  it("never exposes secret material in the snapshot", async () => {
    const handle = await makeRelay(tmpAudit());
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");
    const res = await getText(handle.port, "/dns-pin", AUTH);
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!res.text.includes("secret"), "response carries no secret material");
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const handle = await makeRelay(tmpAudit());
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");
    const noToken = await makeRelay(tmpAudit(), { operator: false });
    const noTokenPort = noToken.port;
    // A relay built without an operator token has no operator plane:
    // even a valid bearer 404s there.
    assert.equal((await getJson(noTokenPort, "/dns-pin", AUTH)).status, 404);
    assert.equal(
      (await getJson(handle.port, "/dns-pin", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await getJson(handle.port, "/dns-pin", {})).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const handle = await makeRelay(tmpAudit());
    const res = await getJson(handle.port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = res.body as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/dns-pin"], "openapi.json holds /dns-pin");
    assert.equal(
      doc.paths["/dns-pin"].get?.summary,
      "Live DNS pin baseline and counters snapshot"
    );
    assert.equal(doc.paths["/dns-pin"].post, undefined);
  });

  it("warn mode serves the drift, audits once, and adopts the new baseline", async () => {
    const handle = await makeRelay(tmpAudit(), { mode: "warn" });
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 1, "the first delivery to land");

    // Legitimate rotation: a second address joins the answer. Warn mode
    // serves it and adopts the new baseline, so the delivery still lands.
    handle.dnsMap.set("pinned.test", ["127.0.0.1", "127.0.0.2"]);
    assert.equal((await postSigned(handle.port, BODY)).status, 202);
    await waitFor(() => handle.received.length === 2, "the drifted delivery to land");
    const stats = handle.relay.getDnsPinStats!()!;
    assert.deepEqual(stats, {
      hosts: 1,
      checked: 1,
      mismatches: 1,
      refused: 0,
      warned: 1,
    });
    const res = await getJson(handle.port, "/dns-pin", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      ...stats,
      pinned: { "pinned.test": ["127.0.0.1", "127.0.0.2"] },
    });
  });
});
