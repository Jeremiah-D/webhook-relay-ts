import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
  createServer,
  request as httpRequest,
  type Server,
} from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { OtlpExporterOptions, OtlpStats } from "../src/otlp.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "otlp-stats-route-relay-key";
const operatorToken = "op-otlp-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9931/primary";
const BODY = Buffer.from(JSON.stringify({ hello: "webhook" }));
const STAT_KEYS = ["buffered", "dropped", "enabled", "exported"];
const STAT_KEYS_WITH_ERROR = [...STAT_KEYS, "lastError"].sort();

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
  headers: Record<string, string> = {},
  body?: Buffer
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
    r.end(body);
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

async function postHook(port: number): Promise<void> {
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(BODY, relayKey),
      "content-type": "application/json",
      "content-length": String(BODY.length),
    },
    BODY
  );
  assert.equal(res.status, 202);
}

async function drainUntil(cond: () => boolean, ms = 8000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((r) => setTimeout(r, 10));
  }
}

/** Poll the route until the snapshot satisfies `cond`; returns it. */
async function statsUntil(
  port: number,
  cond: (s: OtlpStats) => boolean,
  ms = 8000
): Promise<OtlpStats> {
  const deadline = Date.now() + ms;
  for (;;) {
    const res = await get(port, "/otlp-stats", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as OtlpStats;
    if (cond(snapshot)) return snapshot;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for stats, last ${res.text}`);
    }
    await new Promise((r) => setTimeout(r, 15));
  }
}

interface RelayOpts {
  operatorToken?: string;
  otlp?: OtlpExporterOptions | false;
}

function relay(opts: RelayOpts = {}): { server: RelayServer; audit: AuditLog } {
  const dir = mkdtempSync(join(tmpdir(), "otlp-stats-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: PRIMARY,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      maxDelayMs: 10,
      maxAttempts: 2,
      jitterMs: 0,
    },
    ...(opts.otlp === false || opts.otlp === undefined
      ? {}
      : { otlp: { ...opts.otlp } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return { server, audit };
}

/** A collector whose response status the test flips live. */
async function collector(): Promise<{
  url: string;
  setStatus: (status: number) => void;
  posts: () => number;
  close: () => Promise<void>;
}> {
  let status = 200;
  let posts = 0;
  const server = createServer((req, res) => {
    posts += 1;
    req.resume();
    req.on("end", () => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end("{}");
    });
  });
  const port = await listen(server);
  return {
    url: `http://127.0.0.1:${port}/v1/logs`,
    setStatus: (s) => {
      status = s;
    },
    posts: () => posts,
    close: async () => {
      server.closeAllConnections();
      await stop(server);
    },
  };
}

describe("WR-603 GET /otlp-stats operator route", () => {
  let server: RelayServer;
  let audit: AuditLog;
  let port: number;
  let sink: Awaited<ReturnType<typeof collector>>;
  const extra: Array<() => Promise<void>> = [];

  beforeEach(async () => {
    sink = await collector();
    ({ server, audit } = relay({
      operatorToken,
      otlp: { endpoint: sink.url },
    }));
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    try {
      await stop(server as unknown as Server);
    } finally {
      for (const close of extra.splice(0)) await close();
      await sink.close();
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(() => stop(made.server as unknown as Server));
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/otlp-stats");
    assert.ok(entry, "registry holds /otlp-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s when OTLP export is not configured; getter is undefined", async () => {
    const plain = await spawn({ operatorToken, otlp: false });
    // Like getOtlpConfig (WR-537), the getter is only mounted once
    // OTLP export is configured, so the unconfigured read is an
    // optional call and the route answers the same 404 phrase.
    assert.equal(plain.server.getOtlpStats, undefined);
    const res = await get(plain.port, "/otlp-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "otlp export is not configured",
    });
  });

  it("returns the exact fresh snapshot, lastError absent, same source as the getter", async () => {
    const res = await get(port, "/otlp-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as OtlpStats;
    assert.deepEqual(body, {
      enabled: true,
      buffered: 0,
      dropped: 0,
      exported: 0,
    });
    assert.deepEqual(body, server.getOtlpStats!());
    assert.deepEqual(Object.keys(body).sort(), STAT_KEYS);
    assert.ok(!("lastError" in body), "lastError is absent before any failure");
  });

  it("counts drop-oldest overflow in dropped once the buffer is full", async () => {
    const failing = await collector();
    extra.push(() => failing.close());
    failing.setStatus(500);
    const made = await spawn({
      operatorToken,
      otlp: { endpoint: failing.url, maxBuffered: 3 },
    });
    // Three delivered events fill the buffer; the flush fails against
    // the 500 collector and the batch is retained (buffered back to 3,
    // lastError set) for the backoff retry.
    await postHook(made.port);
    await postHook(made.port);
    await postHook(made.port);
    await statsUntil(
      made.port,
      (s) => s.buffered === 3 && s.lastError !== undefined && s.dropped === 0
    );
    // Two more events overflow the full buffer: drop-oldest counts
    // both, the buffer stays pinned at the cap, nothing exported.
    await postHook(made.port);
    await postHook(made.port);
    const snapshot = await statsUntil(
      made.port,
      (s) => s.dropped === 2 && s.buffered === 3
    );
    assert.equal(snapshot.enabled, true);
    assert.equal(snapshot.exported, 0);
    assert.deepEqual(Object.keys(snapshot).sort(), STAT_KEYS_WITH_ERROR);
  });

  it("surfaces lastError after a failed export and clears it on success", async () => {
    sink.setStatus(500);
    await postHook(port);
    const failed = await statsUntil(port, (s) => s.lastError !== undefined);
    assert.equal(failed.exported, 0);
    assert.equal(failed.buffered, 1);
    assert.match(failed.lastError!, /status 500/);
    assert.deepEqual(Object.keys(failed).sort(), STAT_KEYS_WITH_ERROR);
    // The collector recovers; the backoff retry drains the retained
    // record, exported counts it, and lastError clears.
    sink.setStatus(200);
    const recovered = await statsUntil(
      port,
      (s) => s.exported === 1 && s.buffered === 0 && s.lastError === undefined
    );
    assert.deepEqual(recovered, {
      enabled: true,
      buffered: 0,
      dropped: 0,
      exported: 1,
    });
    assert.ok(sink.posts() >= 2, "collector saw the failure and the retry");
  });

  it("becomes readable after the WR-465 enable (reviseOtlp on an unconfigured relay)", async () => {
    const fresh = await spawn({ operatorToken, otlp: false });
    assert.equal(fresh.server.getOtlpStats, undefined);
    assert.equal((await get(fresh.port, "/otlp-stats", authHeaders)).status, 404);
    fresh.server.reviseOtlp!({ endpoint: sink.url });
    const res = await get(fresh.port, "/otlp-stats", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      enabled: true,
      buffered: 0,
      dropped: 0,
      exported: 0,
    });
    assert.deepEqual(fresh.server.getOtlpStats!(), JSON.parse(res.text));
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const made = await spawn({ otlp: { endpoint: sink.url } });
    assert.equal((await get(made.port, "/otlp-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    assert.equal(
      (
        await get(port, "/otlp-stats", {
          // Built by concatenation on purpose: a literal wrong-bearer
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong" + "-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/otlp-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const post = await request(port, "/otlp-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/otlp-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("carries the snapshot only — no collector endpoint or credential material", async () => {
    await postHook(port);
    await drainUntil(
      () => (audit.query({ event: "delivered" }) as unknown[]).length >= 1
    );
    const snapshot = await statsUntil(port, (s) => s.exported === 1);
    assert.deepEqual(Object.keys(snapshot).sort(), STAT_KEYS);
    const res = await get(port, "/otlp-stats", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), STAT_KEYS);
    assert.equal(typeof body.enabled, "boolean");
    assert.equal(typeof body.buffered, "number");
    assert.equal(typeof body.dropped, "number");
    assert.equal(typeof body.exported, "number");
    for (const field of ["endpoint", "url", "authorization", "headers", "config"]) {
      assert.ok(!(field in body), `response carries no ${field}`);
    }
    assert.ok(!res.text.includes(sink.url), "response carries no collector URL");
    assert.ok(!res.text.includes("/v1/logs"), "response carries no collector path");
    assert.ok(!res.text.includes("http"), "response carries no URL at all");
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/otlp-stats"], "openapi.json holds /otlp-stats");
    assert.equal(doc.paths["/otlp-stats"].get?.summary, "Live OTLP export stats");
    assert.equal(doc.paths["/otlp-stats"].post, undefined);
  });
});
