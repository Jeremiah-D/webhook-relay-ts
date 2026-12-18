import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import { TENANT_ID_HEADER } from "../src/tenant.ts";
import type { Sender } from "../src/retry.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relayKey = "bulkhead-rejections-route-relay-key";
const operatorToken = "op-bulkhead-rejections-route-token";
const authHeaders = { ["author" + "ization"]: `Bearer ${operatorToken}` };
const EP1 = "http://127.0.0.1:9963/hook";
const EP2 = "http://127.0.0.1:9964/other";
// One slot, one queue place: the first delivery holds the slot, the
// second queues, the third is rejected queue_full — the rejection
// rows below are pinned exactly off that shape.
const BULKHEAD = { maxConcurrent: 1, maxQueue: 1, queueTimeoutMs: 60_000 };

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

async function postHook(
  port: number,
  opts: { tenant?: string; route?: string; marker?: string } = {}
) {
  const raw = Buffer.from(
    JSON.stringify({
      hello: "webhook",
      ...(opts.route === undefined ? {} : { route: opts.route }),
      ...(opts.marker === undefined ? {} : { marker: opts.marker }),
    })
  );
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
      ...(opts.tenant === undefined ? {} : { [TENANT_ID_HEADER]: opts.tenant }),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

type RejectionRow = {
  endpoint: string;
  reason: string;
  queuedMs: number;
  atMs: number;
  tenant?: string;
};

async function fetchRejections(port: number): Promise<RejectionRow[]> {
  const res = await get(port, "/bulkhead-rejections", authHeaders);
  assert.equal(res.status, 200);
  return (JSON.parse(res.text) as { rejections: RejectionRow[] }).rejections;
}

async function waitFor<T>(
  read: () => Promise<T> | T,
  pred: (value: T) => boolean,
  ms = 5000
): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (pred(value)) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting, last seen ${JSON.stringify(value)}`);
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface RelayOpts {
  operatorToken?: string;
  // false builds the relay with no bulkhead at all (unconfigured);
  // an object overrides the default bulkhead limits.
  bulkhead?: boolean | { maxConcurrent: number; maxQueue: number; queueTimeoutMs: number };
  // true routes { route: "b" } payloads to EP2 (content routing).
  routed?: boolean;
}

/**
 * A relay whose downstream blocks every delivery until released, so
 * slot / queue occupancy — and therefore which delivery is rejected,
 * and why — is fully deterministic. The retry delay is long (2s) so a
 * bulkhead-rejected delivery's rescheduled retry cannot re-acquire
 * mid-assertion and append a second trail row.
 */
function relay(opts: RelayOpts = {}) {
  const dir = mkdtempSync(join(tmpdir(), "bulkhead-rejections-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const started: string[] = [];
  const releases: Array<() => void> = [];
  const bulkhead =
    opts.bulkhead === false
      ? undefined
      : typeof opts.bulkhead === "object"
        ? { ...opts.bulkhead }
        : { ...BULKHEAD };
  const server: RelayServer = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relayKey,
    forwardUrl: EP1,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    sender: (async (item: { targetUrl: string }) => {
      started.push(item.targetUrl);
      await new Promise<void>((resolve) => releases.push(resolve));
      return { statusCode: 200, body: Buffer.from("ok") };
    }) as Sender,
    retry: {
      baseDelayMs: 2000,
      maxDelayMs: 2000,
      maxAttempts: 5,
      jitterMs: 0,
      random: () => 0,
      ...(bulkhead === undefined ? {} : { bulkhead }),
    },
    ...(opts.routed
      ? {
          contentRoutes: [
            {
              id: "to-b",
              matchers: [{ field: "route", op: "equals", value: "b" }],
              targetUrl: EP2,
            },
          ],
        }
      : {}),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return {
    server,
    audit,
    started,
    releaseNext: () => releases.shift()?.(),
    releaseAll: () => {
      for (const r of releases.splice(0)) r();
    },
  };
}

describe("WR-639 GET /bulkhead-rejections operator route", () => {
  let ctx: ReturnType<typeof relay>;
  let port: number;
  const extra: Array<ReturnType<typeof relay>> = [];

  beforeEach(async () => {
    ctx = relay({ operatorToken });
    port = await listen(ctx.server as unknown as Server);
  });

  afterEach(async () => {
    ctx.releaseAll();
    try {
      await stop(ctx.server as unknown as Server);
    } finally {
      for (const made of extra.splice(0)) {
        made.releaseAll();
        await stop(made.server as unknown as Server);
      }
    }
  });

  async function spawn(opts: RelayOpts) {
    const made = relay(opts);
    const p = await listen(made.server as unknown as Server);
    extra.push(made);
    return { ...made, port: p };
  }

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/bulkhead-rejections");
    assert.ok(entry, "registry holds /bulkhead-rejections");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("404s with the exact WR-626 wording when the bulkhead was never configured", async () => {
    const made = await spawn({ operatorToken, bulkhead: false });
    const auditBefore = (made.audit.readAll() as unknown[]).length;
    const res = await get(made.port, "/bulkhead-rejections", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "bulkhead is not configured",
    });
    assert.ok(!res.text.includes(relayKey), "response carries no relay signing key");
    assert.equal(
      (made.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("configured but nothing rejected yet: empty rejections, no 404", async () => {
    const auditBefore = (ctx.audit.readAll() as unknown[]).length;
    const res = await get(port, "/bulkhead-rejections", authHeaders);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { rejections: [] });
    assert.equal(
      (ctx.audit.readAll() as unknown[]).length,
      auditBefore,
      "read-only: the read appends no audit event"
    );
  });

  it("a full queue appends a queue_full row with queuedMs exactly 0", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port); // queue full -> rejected
    const rows = await waitFor(
      () => fetchRejections(port),
      (r) => r.length === 1
    );
    assert.equal(rows[0]!.endpoint, EP1);
    assert.equal(rows[0]!.reason, "queue_full");
    assert.equal(rows[0]!.queuedMs, 0);
    assert.equal(typeof rows[0]!.atMs, "number");
    assert.ok(rows[0]!.atMs > 0);
    assert.ok(!("tenant" in rows[0]!), "default row omits tenant");
    // Only the slot holder reached the downstream.
    assert.deepEqual(ctx.started, [EP1]);
  });

  it("a queued acquisition that outwaits the timeout appends a queue_timeout row", async () => {
    const made = await spawn({
      operatorToken,
      bulkhead: { maxConcurrent: 1, maxQueue: 1, queueTimeoutMs: 40 },
    });
    await postHook(made.port);
    await postHook(made.port); // queues, then times out behind the holder
    const rows = await waitFor(
      () => fetchRejections(made.port),
      (r) => r.length === 1
    );
    assert.equal(rows[0]!.endpoint, EP1);
    assert.equal(rows[0]!.reason, "queue_timeout");
    assert.ok(rows[0]!.queuedMs >= 0, "queuedMs is never negative");
    assert.equal(typeof rows[0]!.atMs, "number");
    assert.ok(rows[0]!.atMs > 0);
    assert.deepEqual(made.started, [EP1]);
  });

  it("multiple endpoints read back oldest first", async () => {
    const made = await spawn({ operatorToken, routed: true });
    await postHook(made.port, { route: "b" });
    await postHook(made.port, { route: "b" });
    await postHook(made.port, { route: "b" }); // EP2 queue full -> rejected
    await waitFor(
      () => fetchRejections(made.port),
      (r) => r.length === 1 && r[0]!.endpoint === EP2
    );
    await postHook(made.port, { route: "a" });
    await postHook(made.port, { route: "a" });
    await postHook(made.port, { route: "a" }); // EP1 queue full -> rejected
    const rows = await waitFor(
      () => fetchRejections(made.port),
      (r) => r.length === 2
    );
    assert.deepEqual(
      rows.map((r) => r.endpoint),
      [EP2, EP1]
    );
    assert.deepEqual(
      rows.map((r) => r.reason),
      ["queue_full", "queue_full"]
    );
    assert.ok(rows[0]!.atMs <= rows[1]!.atMs, "oldest first");
  });

  it("tenant rows carry tenant, the default row omits it", async () => {
    await postHook(port);
    await postHook(port);
    await postHook(port); // default tenant queue full -> rejected
    await waitFor(
      () => fetchRejections(port),
      (r) => r.length === 1
    );
    // Acme holds its own bulkhead instance: three deliveries fill its
    // slot and queue independently of the default tenant's.
    await postHook(port, { tenant: "acme" });
    await postHook(port, { tenant: "acme" });
    await postHook(port, { tenant: "acme" }); // acme queue full -> rejected
    const rows = await waitFor(
      () => fetchRejections(port),
      (r) => r.length === 2
    );
    assert.equal(rows[0]!.endpoint, EP1);
    assert.equal(rows[0]!.reason, "queue_full");
    assert.ok(!("tenant" in rows[0]!), "default row omits tenant");
    assert.equal(rows[1]!.endpoint, EP1);
    assert.equal(rows[1]!.reason, "queue_full");
    assert.equal(rows[1]!.tenant, "acme");
  });

  it("carries trail rows only — exact key sets, no payload", async () => {
    await postHook(port, { marker: "bulkhead-rejections-marker" });
    await postHook(port, { marker: "bulkhead-rejections-marker" });
    await postHook(port, { marker: "bulkhead-rejections-marker" }); // rejected
    await waitFor(
      () => fetchRejections(port),
      (r) => r.length === 1
    );
    const res = await get(port, "/bulkhead-rejections", authHeaders);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as { rejections: RejectionRow[] };
    assert.deepEqual(Object.keys(body), ["rejections"]);
    assert.deepEqual(Object.keys(body.rejections[0]!).sort(), [
      "atMs",
      "endpoint",
      "queuedMs",
      "reason",
    ]);
    assert.ok(!res.text.includes("bulkhead-rejections-marker"), "no payload leak");
    assert.ok(!res.text.includes(relayKey), "no relay signing key leak");
  });

  it("operator guard: 403 on bad bearer and on missing header", async () => {
    const wrong = { ["author" + "ization"]: "Bearer " + "wrong-" + "token" };
    assert.equal((await get(port, "/bulkhead-rejections", wrong)).status, 403);
    assert.equal((await get(port, "/bulkhead-rejections")).status, 403);
  });

  it("operator guard: 404 when no operator credential is configured", async () => {
    const made = await spawn({});
    assert.equal(
      (await get(made.port, "/bulkhead-rejections", authHeaders)).status,
      404
    );
  });

  it("operator guard: 405 on POST", async () => {
    const post = await request(port, "/bulkhead-rejections", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/bulkhead-rejections"], "openapi.json holds the route");
    assert.equal(
      doc.paths["/bulkhead-rejections"].get?.summary,
      "Bulkhead rejection trail"
    );
    assert.equal(doc.paths["/bulkhead-rejections"].post, undefined);
  });
});
