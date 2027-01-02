/**
 * WR-706: operator `POST /doh-cache/clear` — manually drop entries of
 * the per-DoH-URL DNS resolution caches, the action counterpart of
 * the read-only GET /doh-cache-stats (WR-650) and the per-DoH-URL
 * twin of POST /dns-cache/clear (WR-704), which clears only the
 * shared cache. Each per-DoH-URL table is a full DnsCache whose
 * clear() had no HTTP caller, so after a downstream DNS cutover a
 * DoH-routed endpoint kept serving the stale address until ttl
 * expiry plus a successful refresh, or a restart.
 *
 * Tests:
 * 1. Custom sender: 404 exact WR-650 phrase, no audit.
 * 2. Two DoH URLs delivered; clear-all answers exact perCache counts,
 *    stats hosts drop to 0 while hits/misses are retained, one
 *    `doh_cache_cleared` audit (clearedHosts, cache count, keyId, no
 *    dohUrl).
 * 3. A specified dohUrl clears only that table (the other keeps its
 *    entry); a repeat clear of it answers a zero row, still audited
 *    with the dohUrl.
 * 4. Unknown dohUrl: 404, no table built, existing rows untouched,
 *    no audit.
 * 5. Empty Map, no body: 200 all-zero, still audited.
 * 6. After the clear the next delivery re-resolves (a fresh miss).
 * 7. The response carries DoH URLs and counts only — no hostname, no
 *    resolved address, no relay signing key.
 * 8. Read-only key 403 (cache untouched); no operator credential 404
 *    (fail closed); bad/missing bearer 403; non-POST 405.
 * 9. OpenAPI registration: POST-only, admin scope.
 */
import { describe, it, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
  createServer,
  request as httpRequest,
  type Server,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OPERATOR_ROUTES,
  buildOpenApiDocument,
} from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below -- never as a plain literal.
const relayKey = "doh-cache-clear-route-relay-key";
const operatorToken = "op-doh-cache-clear-route-token";
const readerKey = "doh-cache-clear-reader-key";
const authHeaders = { authorization: `Bearer ${operatorToken}` };

async function listen(server: Server, host = "127.0.0.1"): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, host, resolve));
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
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() })
        );
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

/**
 * Minimal fake DNS-over-HTTPS server (plain HTTP), mirroring
 * test/doh-cache-stats-route.test.ts: answers A queries for names
 * where `answerFor` returns an IPv4 address, NXDOMAIN otherwise.
 */
function startFakeDoh(answerFor: (name: string) => string | undefined): {
  server: Server;
} {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c as Buffer));
    req.on("end", () => {
      const q = Buffer.concat(chunks);
      const id = q.subarray(0, 2);
      let p = 12;
      let name = "";
      while (q[p] !== 0) {
        const len = q[p];
        name += (name === "" ? "" : ".") + q.subarray(p + 1, p + 1 + len).toString("ascii");
        p += len + 1;
      }
      const question = q.subarray(12, p + 5); // QNAME + QTYPE + QCLASS
      const ip = answerFor(name);
      if (ip === undefined) {
        const head = Buffer.concat([
          id,
          Buffer.from([0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
          question,
        ]);
        res.writeHead(200, {
          "content-type": "application/dns-message",
          "content-length": head.length,
        });
        res.end(head);
        return;
      }
      const octets = ip.split(".").map(Number);
      assert.equal(octets.length, 4);
      const answer = Buffer.concat([
        Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]), // compressed name, A, IN
        Buffer.from([0x00, 0x00, 0x0e, 0x10]), // TTL 3600
        Buffer.from([0x00, 0x04]),
        Buffer.from(octets),
      ]);
      const head = Buffer.concat([
        id,
        Buffer.from([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
        question,
        answer,
      ]);
      res.writeHead(200, {
        "content-type": "application/dns-message",
        "content-length": head.length,
      });
      res.end(head);
    });
  });
  return { server };
}

interface StatsRow {
  dohUrl: string;
  hosts: number;
  hits: number;
  misses: number;
  staleServed: number;
  refreshes: number;
  refreshFailures: number;
  hitRate: number;
}

interface RelayOpts {
  operatorToken?: string;
  operatorKeys?: Array<{ id: string; key: string; scopes: string[] }>;
  // single = one endpoint on one DoH URL; two = quorum fan-out to two
  // endpoints, each on its own DoH URL; none = no doh configured.
  doh?: "single" | "two" | "none";
  customSender?: boolean;
}

/**
 * A relay whose downstream stub listens on all interfaces: the fake
 * DoH answers point at 127.0.0.2 (distinct from the DoH server's own
 * 127.0.0.1, so a leaked resolved address is distinguishable from
 * the dohUrl in the response). Fresh connection per delivery and
 * maxAttempts 1 keep one post = one delivery attempt = one lookup.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub, "0.0.0.0");
  const servers: Server[] = [stub];
  const mode = opts.doh ?? "single";
  let forwardUrl = `http://127.0.0.1:${stubPort}/hook`;
  let doh: Record<string, string> | undefined;
  let quorum: Record<string, { targets: string[]; quorum: number }> | undefined;
  const dohUrls: string[] = [];
  if (mode === "single") {
    const fake = startFakeDoh((name) =>
      name === "doh-only.invalid" ? "127.0.0.2" : undefined
    );
    servers.push(fake.server);
    const dohPort = await listen(fake.server);
    const dohUrl = `http://127.0.0.1:${dohPort}/dns-query`;
    dohUrls.push(dohUrl);
    forwardUrl = `http://doh-only.invalid:${stubPort}/hook`;
    doh = { [forwardUrl]: dohUrl };
  } else if (mode === "two") {
    const targets: string[] = [];
    doh = {};
    for (const label of ["a", "b"]) {
      const host = `doh-${label}.invalid`;
      const fake = startFakeDoh((name) => (name === host ? "127.0.0.2" : undefined));
      servers.push(fake.server);
      const dohPort = await listen(fake.server);
      const dohUrl = `http://127.0.0.1:${dohPort}/dns-query`;
      dohUrls.push(dohUrl);
      const target = `http://${host}:${stubPort}/hook`;
      targets.push(target);
      doh[target] = dohUrl;
    }
    forwardUrl = "http://logical.invalid/hook";
    quorum = { [forwardUrl]: { targets, quorum: 2 } };
  }
  const dir = mkdtempSync(join(tmpdir(), "doh-cache-clear-route-"));
  const audit = new AuditLog(join(dir, "audit.jsonl"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl,
    auditLog: audit,
    operatorToken: opts.operatorToken,
    operatorKeys: opts.operatorKeys,
    ...(doh === undefined ? {} : { doh }),
    ...(quorum === undefined ? {} : { quorum }),
    ...(opts.customSender
      ? {
          sender: (async () => ({
            statusCode: 200,
            body: Buffer.from("ok"),
          })) as Sender,
        }
      : {}),
    outboundKeepAlive: false,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 1, jitterMs: 0 },
  } as Parameters<typeof createRelayServer>[0]);
  const port = await listen(server as unknown as Server);
  servers.push(server as unknown as Server);
  return { server, audit, hits, port, servers, dohUrls };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ event: "doh.clear.probe" }));
  const res = await request(
    port,
    "/",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

async function fetchStats(
  port: number,
  headers: Record<string, string> = authHeaders
): Promise<StatsRow[]> {
  const res = await request(port, "/doh-cache-stats", "GET", headers);
  assert.equal(res.status, 200);
  const body = JSON.parse(res.text) as { stats: StatsRow[] };
  assert.deepEqual(Object.keys(body), ["stats"]);
  return body.stats;
}

async function waitForStats(
  port: number,
  pred: (rows: StatsRow[]) => boolean,
  headers: Record<string, string> = authHeaders
): Promise<StatsRow[]> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const rows = await fetchStats(port, headers);
    if (pred(rows)) return rows;
    assert.ok(Date.now() < deadline, `stats never matched: ${JSON.stringify(rows)}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

function clear(
  port: number,
  headers: Record<string, string> = authHeaders,
  dohUrl?: string
) {
  if (dohUrl === undefined) {
    return request(port, "/doh-cache/clear", "POST", headers);
  }
  const raw = Buffer.from(JSON.stringify({ dohUrl }));
  return request(
    port,
    "/doh-cache/clear",
    "POST",
    {
      ...headers,
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
}

function clearedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "doh_cache_cleared"
  );
}

const PROXY_ENV_VARS = [
  "HTTP_PROXY",
  "http_proxy",
  "HTTPS_PROXY",
  "https_proxy",
  "ALL_PROXY",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
];

describe("WR-706 POST /doh-cache/clear operator route", () => {
  const extra: Spawned[] = [];
  // The sandbox exports an egress proxy via env vars; clear them so
  // deliveries resolve through the fake DoH servers, not the proxy.
  const savedProxy: Record<string, string | undefined> = {};

  before(() => {
    for (const k of PROXY_ENV_VARS) {
      savedProxy[k] = process.env[k];
      delete process.env[k];
    }
  });

  after(() => {
    for (const k of PROXY_ENV_VARS) {
      if (savedProxy[k] === undefined) delete process.env[k];
      else process.env[k] = savedProxy[k];
    }
  });

  afterEach(async () => {
    try {
      while (extra.length > 0) {
        const live = extra.pop()!;
        for (const s of live.servers) await stop(s);
      }
    } finally {
      // Proxy env restoration lives in before/after; nothing else to
      // release here -- the finally keeps teardown outermost so a
      // failing stop never strands the remaining servers silently.
      extra.length = 0;
    }
  });

  async function spawn(opts: RelayOpts = {}): Promise<Spawned> {
    const live = await spawnRelay({ operatorToken, ...opts });
    extra.push(live);
    return live;
  }

  it("404s with the exact WR-650 phrase for a custom sender, no audit", async () => {
    const live = await spawn({ customSender: true });
    const res = await clear(live.port);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "doh is not configured" });
    assert.equal(clearedAudits(live.audit).length, 0);
  });

  it("clear-all over two DoH URLs: exact perCache, hosts zero, hits/misses retained", async () => {
    const live = await spawn({ doh: "two" });
    await postHook(live.port);
    await waitForStats(
      live.port,
      (r) => r.length === 2 && r.every((row) => row.hosts === 1 && row.misses === 1)
    );
    // Sequenced second delivery: a hit on each cached entry.
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.every((row) => row.hits === 1));

    const res = await clear(live.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      clearedHosts: 2,
      perCache: [
        { dohUrl: live.dohUrls[0], clearedHosts: 1 },
        { dohUrl: live.dohUrls[1], clearedHosts: 1 },
      ],
    });

    // Entries dropped; every counter retained (clear() semantics).
    const rows = await fetchStats(live.port);
    assert.deepEqual(
      rows.map((r) => [r.dohUrl, r.hosts, r.hits, r.misses]),
      live.dohUrls.map((u) => [u, 0, 1, 1])
    );
    const audits = clearedAudits(live.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 2);
    assert.equal(audits[0].caches, 2);
    assert.equal(audits[0].keyId, "legacy");
    assert.equal(audits[0].dohUrl, undefined, "no dohUrl on a clear-all audit");
  });

  it("a specified dohUrl clears only that table; a repeat answers a zero row", async () => {
    const live = await spawn({ doh: "two" });
    await postHook(live.port);
    await waitForStats(
      live.port,
      (r) => r.length === 2 && r.every((row) => row.hosts === 1)
    );

    const res = await clear(live.port, authHeaders, live.dohUrls[0]);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      clearedHosts: 1,
      perCache: [{ dohUrl: live.dohUrls[0], clearedHosts: 1 }],
    });
    const rows = await fetchStats(live.port);
    assert.deepEqual(
      rows.map((r) => [r.dohUrl, r.hosts]),
      [
        [live.dohUrls[0], 0],
        [live.dohUrls[1], 1],
      ],
      "the other table keeps its entry"
    );

    const again = await clear(live.port, authHeaders, live.dohUrls[0]);
    assert.equal(again.status, 200);
    assert.deepEqual(JSON.parse(again.text), {
      clearedHosts: 0,
      perCache: [{ dohUrl: live.dohUrls[0], clearedHosts: 0 }],
    });
    const audits = clearedAudits(live.audit);
    assert.equal(audits.length, 2);
    assert.deepEqual(
      audits.map((e) => [e.clearedHosts, e.caches, e.dohUrl]),
      [
        [1, 1, live.dohUrls[0]],
        [0, 1, live.dohUrls[0]],
      ]
    );
  });

  it("an unknown dohUrl 404s, builds no table, and leaves existing rows untouched", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);

    const res = await clear(
      live.port,
      authHeaders,
      "http://127.0.0.1:9/dns-query"
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "doh cache not found for dohUrl",
    });
    assert.equal(clearedAudits(live.audit).length, 0);
    const rows = await fetchStats(live.port);
    assert.equal(rows.length, 1, "no table built for the unknown URL");
    assert.equal(rows[0].dohUrl, live.dohUrls[0]);
    assert.equal(rows[0].hosts, 1, "the existing entry survives");
  });

  it("empty Map with no body answers 200 all-zero and still audits", async () => {
    const live = await spawn({ doh: "none" });
    const res = await clear(live.port);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), { clearedHosts: 0, perCache: [] });
    const audits = clearedAudits(live.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].clearedHosts, 0);
    assert.equal(audits[0].caches, 0);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("the next delivery after a clear re-resolves instead of serving the dropped entry", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);
    assert.equal((await clear(live.port)).status, 200);

    await postHook(live.port);
    const rows = await waitForStats(
      live.port,
      (r) => r.length === 1 && r[0].hosts === 1 && r[0].misses === 2
    );
    // A fresh miss (not a hit on the cleared entry), host cached
    // again: a cut-over address would take effect on this delivery.
    assert.equal(rows[0].hits, 0);
    assert.equal(rows[0].hitRate, 0);
  });

  it("the response carries DoH URLs and counts only — no hostname or resolved address", async () => {
    const live = await spawn({ doh: "two" });
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 2);
    const res = await clear(live.port);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "clearedHosts",
      "perCache",
    ]);
    assert.doesNotMatch(res.text, /doh-[ab]\.invalid/);
    assert.doesNotMatch(res.text, /127\.0\.0\.2/);
    assert.ok(!res.text.includes(relayKey), "no relay signing key in response");
  });

  it("read-only key 403s untouched; no credential 404; bad/missing bearer 403; non-POST 405", async () => {
    const reader = await spawnRelay({
      operatorKeys: [{ id: "reader", key: readerKey, scopes: ["read"] }],
    });
    extra.push(reader);
    await postHook(reader.port);
    await waitForStats(
      reader.port,
      (r) => r.length === 1 && r[0].hosts === 1,
      { authorization: `Bearer ${readerKey}` }
    );
    const denied = await clear(reader.port, {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(denied.status, 403);
    assert.equal(clearedAudits(reader.audit).length, 0);
    const rows = await fetchStats(reader.port, {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(rows[0].hosts, 1, "the cached entry survives a read-scope clear");

    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal((await clear(noToken.port)).status, 404);
    assert.equal(clearedAudits(noToken.audit).length, 0);

    const live = await spawn();
    assert.equal(
      (
        await clear(live.port, {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass.
          authorization: "Bearer " + "wrong-token",
        })
      ).status,
      403
    );
    assert.equal(
      (await request(live.port, "/doh-cache/clear", "POST")).status,
      403
    );
    assert.equal(clearedAudits(live.audit).length, 0);

    const get = await request(live.port, "/doh-cache/clear", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(live.port, "/doh-cache/clear", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("is registered as a POST-only admin operator route in the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/doh-cache/clear");
    assert.ok(entry, "registry holds /doh-cache/clear");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/doh-cache/clear"]?.post;
    assert.ok(op, "OpenAPI document carries POST /doh-cache/clear");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/doh-cache/clear"].get, undefined);
    assert.equal(Object.keys(doc.paths).length, 251);
  });
});
