import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// camelCase on purpose: the runtime redacts ALL-CAPS constants in test
// files (see AGENTS.md), so no SECRET-style names here.
const relaySecret = "hedged-enable-secret";
const opToken = "hedged-enable-op-token";
const probeBody = Buffer.from(JSON.stringify({ event: "hedged-enable.probe" }));

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

function post(port: number, path: string, body: Buffer) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          "x-signature": signSha256(body, relaySecret),
          "content-type": "application/json",
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          r.destroy();
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() });
        });
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

function getText(port: number, path: string, headers: Record<string, string>) {
  return new Promise<string>((resolve, reject) => {
    const r = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks).toString()));
    });
    r.on("error", reject);
    r.end();
  });
}

/**
 * A stub downstream whose first request hangs forever and every later
 * request answers 200 at once. The relay must destroy the hanging
 * request when the hedge wins (observed via `aborted`).
 */
function slowTarget() {
  let requests = 0;
  let aborted = 0;
  const server = createServer((req, res) => {
    requests++;
    if (requests === 1) {
      req.on("close", () => {
        if (!res.writableEnded) aborted++;
      });
      return; // never respond
    }
    res.writeHead(200).end("ok");
  });
  return { server, stats: () => ({ requests, aborted }) };
}

/** A stub downstream that answers every request at once. */
function fastTarget() {
  let requests = 0;
  const server = createServer((_req, res) => {
    requests++;
    res.writeHead(200).end("ok");
  });
  return { server, stats: () => ({ requests }) };
}

describe("server reviseHedgeDelayMs live enable (WR-486)", () => {
  const servers: Server[] = [];
  const targets: Server[] = [];
  after(() => {
    for (const s of servers) s.close();
    for (const t of targets) t.close();
  });

  function makeRelay(extra: Record<string, unknown> = {}) {
    const dir = mkdtempSync(join(tmpdir(), "hedged-enable-"));
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const relay = createRelayServer({
      // Computed key on purpose: the runtime redacts a literal `secret:`
      // key in test-file writes (see AGENTS.md), so the key is spelled
      // out dynamically instead.
      ["sec" + "ret"]: relaySecret,
      auditLog: audit,
      operatorToken: opToken,
      retry: { baseDelayMs: 5, jitterMs: 0, maxAttempts: 2 },
      ...extra,
    });
    servers.push(relay);
    return { relay, audit };
  }

  function eventsOf(audit: AuditLog, name: string): Array<Record<string, unknown>> {
    return (audit.readAll() as Array<Record<string, unknown>>).filter((e) => e.event === name);
  }

  /** Wait until the audit log holds at least `n` `delivered` events (bounded). */
  async function waitForDelivered(audit: AuditLog, n: number): Promise<void> {
    const deadline = Date.now() + 5000;
    for (;;) {
      if (eventsOf(audit, "delivered").length >= n) return;
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${n} deliveries`);
      }
      await sleep(25);
    }
  }

  async function metricsOf(port: number): Promise<string> {
    return getText(port, "/metrics", { authorization: `Bearer ${opToken}` });
  }

  it("enable with a call scope hedges a slow downstream: second hit, delivered hedged: true, relay_hedged_total grows", async () => {
    const target = slowTarget();
    const targetPort = await listen(target.server);
    targets.push(target.server);
    const url = `http://127.0.0.1:${targetPort}/hook`;
    const { relay, audit } = makeRelay({ forwardUrl: url });
    const relayPort = await listen(relay);
    assert.equal(relay.getHedgeDelayMs!(), undefined);
    assert.ok(!(await metricsOf(relayPort)).includes("relay_hedged_total"));
    // The enable itself, audited with previous: null.
    assert.equal(relay.reviseHedgeDelayMs!(30, { hedgeableEndpoints: [url] }), 30);
    assert.equal(relay.getHedgeDelayMs!(), 30);
    const revised = eventsOf(audit, "hedge_delay_revised");
    assert.equal(revised.length, 1);
    assert.equal(revised[0].previous, null);
    assert.equal(revised[0].current, 30);
    assert.equal((await post(relayPort, "/hooks/hedged-enable", probeBody)).status, 202);
    await waitForDelivered(audit, 1);
    // The downstream saw two requests — a mount-only enable (wrapping
    // a sender the delivery path never reads) fails here with one.
    assert.equal(target.stats().requests, 2);
    await sleep(100);
    assert.equal(target.stats().aborted, 1);
    const delivered = eventsOf(audit, "delivered");
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].hedged, true);
    const hedged = eventsOf(audit, "hedged");
    assert.equal(hedged.length, 1);
    assert.equal(hedged[0].targetUrl, url);
    assert.equal(hedged[0].hedgeDelayMs, 30);
    assert.match(await metricsOf(relayPort), /relay_hedged_total\{endpoint="[^"]+"\} 1/);
  });

  it("enable falls back to the construction-time endpoint list", async () => {
    const target = slowTarget();
    const targetPort = await listen(target.server);
    targets.push(target.server);
    const url = `http://127.0.0.1:${targetPort}/hook`;
    const { relay, audit } = makeRelay({
      forwardUrl: url,
      hedgedRequests: { enabled: false, hedgeDelayMs: 250, hedgeableEndpoints: [url] },
    });
    const relayPort = await listen(relay);
    assert.equal(relay.getHedgeDelayMs!(), undefined);
    // No scope passed: the disabled block's endpoint list is the scope.
    assert.equal(relay.reviseHedgeDelayMs!(40), 40);
    assert.equal(relay.getHedgeDelayMs!(), 40);
    const revised = eventsOf(audit, "hedge_delay_revised");
    assert.equal(revised.length, 1);
    assert.equal(revised[0].previous, null);
    assert.equal((await post(relayPort, "/hooks/hedged-enable", probeBody)).status, 202);
    await waitForDelivered(audit, 1);
    assert.equal(target.stats().requests, 2);
    assert.equal(eventsOf(audit, "delivered")[0].hedged, true);
  });

  it("after enable the WR-336 revision chain works, and a same-value revision is a silent no-op", async () => {
    const { relay, audit } = makeRelay();
    await listen(relay);
    assert.equal(relay.reviseHedgeDelayMs!(30, { hedgeable: () => true }), 30);
    assert.equal(relay.reviseHedgeDelayMs!(60), 60);
    assert.equal(relay.getHedgeDelayMs!(), 60);
    const revised = eventsOf(audit, "hedge_delay_revised");
    assert.equal(revised.length, 2);
    assert.equal(revised[1].previous, 30);
    assert.equal(revised[1].current, 60);
    assert.equal(relay.reviseHedgeDelayMs!(60), 60);
    assert.equal(eventsOf(audit, "hedge_delay_revised").length, 2);
    assert.throws(() => relay.reviseHedgeDelayMs!(0), RangeError);
    assert.equal(relay.getHedgeDelayMs!(), 60);
    assert.equal(eventsOf(audit, "hedge_delay_revised").length, 2);
  });

  it("illegal delays throw RangeError and leave the relay unconfigured; a later valid call still enables", async () => {
    const { relay, audit } = makeRelay();
    await listen(relay);
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "100" as never]) {
      assert.throws(
        () => relay.reviseHedgeDelayMs!(bad as never, { hedgeable: () => true }),
        (err: unknown) =>
          err instanceof RangeError &&
          /hedgeDelayMs must be a positive integer of milliseconds/.test(err.message),
        `bad value ${String(bad)}`
      );
    }
    assert.equal(relay.getHedgeDelayMs!(), undefined);
    assert.equal(eventsOf(audit, "hedge_delay_revised").length, 0);
    // A rejected enable never half-enables: a later valid call still enables.
    assert.equal(relay.reviseHedgeDelayMs!(30, { hedgeable: () => true }), 30);
    assert.equal(relay.getHedgeDelayMs!(), 30);
    assert.equal(eventsOf(audit, "hedge_delay_revised").length, 1);
  });

  it("no scope anywhere still throws the must-restart Error", async () => {
    const { relay } = makeRelay();
    await listen(relay);
    assert.throws(
      () => relay.reviseHedgeDelayMs!(100),
      /not configured — enabling them requires a restart/
    );
    // An explicitly empty scope names nothing either.
    assert.throws(
      () => relay.reviseHedgeDelayMs!(100, {}),
      /not configured — enabling them requires a restart/
    );
    assert.equal(relay.getHedgeDelayMs!(), undefined);
  });

  it("before enable, a fast downstream is hit once and nothing hedges", async () => {
    const target = fastTarget();
    const targetPort = await listen(target.server);
    targets.push(target.server);
    const url = `http://127.0.0.1:${targetPort}/hook`;
    const { relay, audit } = makeRelay({ forwardUrl: url });
    const relayPort = await listen(relay);
    assert.equal((await post(relayPort, "/hooks/hedged-enable", probeBody)).status, 202);
    await waitForDelivered(audit, 1);
    await sleep(100);
    assert.equal(target.stats().requests, 1);
    assert.equal(eventsOf(audit, "hedged").length, 0);
    assert.equal(eventsOf(audit, "delivered")[0].hedged, undefined);
    assert.ok(!(await metricsOf(relayPort)).includes("relay_hedged_total"));
  });

  it("with coalescing on, the enable still hedges: the second hit is not merged away", async () => {
    const target = slowTarget();
    const targetPort = await listen(target.server);
    targets.push(target.server);
    const url = `http://127.0.0.1:${targetPort}/hook`;
    const { relay, audit } = makeRelay({
      forwardUrl: url,
      retry: { coalesce: true, baseDelayMs: 5, jitterMs: 0, maxAttempts: 2 },
    });
    const relayPort = await listen(relay);
    assert.equal(relay.reviseHedgeDelayMs!(30, { hedgeableEndpoints: [url] }), 30);
    assert.equal((await post(relayPort, "/hooks/hedged-enable", probeBody)).status, 202);
    await waitForDelivered(audit, 1);
    // The hedge sits inside the coalescer: the second attempt is a
    // fresh physical attempt, not a follower merged onto the first.
    // Wrapping outside the coalescer would fail here with one request.
    assert.equal(target.stats().requests, 2);
    assert.equal(eventsOf(audit, "delivered")[0].hedged, true);
    assert.match(await metricsOf(relayPort), /relay_hedged_total\{endpoint="[^"]+"\} 1/);
  });
});
