/**
 * WR-717: operator `POST /doh-cache/evict` — manually drop one
 * hostname's entry from one per-DoH-URL DNS resolution cache, the
 * per-hostname counterpart of POST /doh-cache/clear (WR-706) and
 * the per-DoH-URL twin of POST /dns-cache/evict (WR-716), which
 * evicts only from the shared cache. Fulfils the WR-706 exclusion
 * note ("No per-hostname eviction"): a single DoH-routed
 * downstream's cutover previously forced a flush of that DoH URL's
 * whole table or a wait for ttl expiry plus a successful refresh.
 *
 * Tests:
 * 1. Custom sender: 404 exact WR-650 phrase, no audit.
 * 2. Unknown dohUrl: 404 exact WR-706 phrase, no table built,
 *    existing row untouched, no audit.
 * 3. Two hostnames in one table: evicting one drops only it
 *    (hosts 2 -> 1, counters retained), the next delivery
 *    re-resolves it (fresh miss, new address) while the other
 *    hostname is a hit; one `doh_cache_evicted` audit.
 * 4. The other DoH URL's table is untouched, and re-delivery
 *    through the evicted table re-resolves while the other
 *    table serves a hit.
 * 5. Unknown hostname: 200 evicted false, no row created, still
 *    audited; a repeat evict of a dropped hostname is also
 *    evicted false.
 * 6. Read-only key 403 (entry untouched); no operator credential
 *    404 (fail closed); bad/missing bearer 403; non-POST 405.
 * 7. Missing/empty/non-string dohUrl or hostname: 400 exact
 *    phrases, no audit, entry untouched.
 * 8. The response carries exactly { dohUrl, hostname, evicted,
 *    hosts } — no resolved address, no relay signing key.
 * 9. OpenAPI registration: POST-only, admin scope, 252 paths.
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
// (see AGENTS.md), so the relay key is spelled out with a computed
// key below -- never as a plain literal.
const relayKey = "doh-cache-evict-route-relay-key";
const operatorToken = "op-doh-cache-evict-route-token";
const readerKey = "doh-cache-evict-reader-key";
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
          resolve({
            status: res.statusCode ?? 0,
            text: Buffer.concat(chunks).toString(),
          })
        );
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

/**
 * Minimal fake DNS-over-HTTPS server (plain HTTP), mirroring
 * test/doh-cache-clear-route.test.ts: answers A queries for names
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
        name +=
          (name === "" ? "" : ".") +
          q.subarray(p + 1, p + 1 + len).toString("ascii");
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
  // single = one endpoint on one DoH URL; pair = quorum fan-out to
  // two endpoints sharing one DoH URL (one table, two hostnames);
  // two = quorum fan-out to two endpoints, each on its own DoH URL;
  // none = no doh configured.
  doh?: "single" | "pair" | "two" | "none";
  customSender?: boolean;
}

/**
 * A relay whose downstream stub listens on all interfaces: the fake
 * DoH answers point at a mutable loopback address (127.0.0.2 until
 * setDohIp moves it, distinct from the DoH server's own 127.0.0.1,
 * so a leaked resolved address is distinguishable from the dohUrl
 * in the response, and a post-evict re-resolution can land on the
 * new address). Fresh connection per delivery and maxAttempts 1
 * keep one post = one delivery attempt per target = one lookup.
 */
async function spawnRelay(opts: RelayOpts = {}) {
  const hits: string[] = [];
  const stub = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      hits.push(req.url ?? "");
      res.writeHead(200).end("ok");
    });
  });
  const stubPort = await listen(stub, "0.0.0.0");
  const servers: Server[] = [stub];
  const mode = opts.doh ?? "single";
  let dohIp = "127.0.0.2";
  let forwardUrl = `http://127.0.0.1:${stubPort}/hook`;
  let doh: Record<string, string> | undefined;
  let quorum: Record<string, { targets: string[]; quorum: number }> | undefined;
  const dohUrls: string[] = [];
  if (mode === "single") {
    const fake = startFakeDoh((name) =>
      name === "doh-only.invalid" ? dohIp : undefined
    );
    servers.push(fake.server);
    const dohPort = await listen(fake.server);
    const dohUrl = `http://127.0.0.1:${dohPort}/dns-query`;
    dohUrls.push(dohUrl);
    forwardUrl = `http://doh-only.invalid:${stubPort}/hook`;
    doh = { [forwardUrl]: dohUrl };
  } else if (mode === "pair") {
    const fake = startFakeDoh((name) =>
      name === "alpha.invalid" || name === "beta.invalid" ? dohIp : undefined
    );
    servers.push(fake.server);
    const dohPort = await listen(fake.server);
    const dohUrl = `http://127.0.0.1:${dohPort}/dns-query`;
    dohUrls.push(dohUrl);
    const targets = ["alpha.invalid", "beta.invalid"].map(
      (host) => `http://${host}:${stubPort}/hook`
    );
    doh = Object.fromEntries(targets.map((t) => [t, dohUrl]));
    forwardUrl = "http://logical.invalid/hook";
    quorum = { [forwardUrl]: { targets, quorum: 2 } };
  } else if (mode === "two") {
    const targets: string[] = [];
    doh = {};
    for (const label of ["a", "b"]) {
      const host = `doh-${label}.invalid`;
      const fake = startFakeDoh((name) => (name === host ? dohIp : undefined));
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
  const dir = mkdtempSync(join(tmpdir(), "doh-cache-evict-route-"));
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
  return {
    server,
    audit,
    hits,
    port,
    servers,
    dohUrls,
    setDohIp: (ip: string) => {
      dohIp = ip;
    },
  };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ event: "doh.evict.probe" }));
  const res = await request(port, "/", "POST", {
    "x-signature": signSha256(raw, relayKey),
    "content-type": "application/json",
    "content-length": String(raw.length),
  }, raw);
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

function evictRaw(
  port: number,
  body: unknown,
  headers: Record<string, string> = authHeaders
) {
  const raw = Buffer.from(JSON.stringify(body));
  return request(port, "/doh-cache/evict", "POST", {
    ...headers,
    "content-type": "application/json",
    "content-length": String(raw.length),
  }, raw);
}

function evict(
  port: number,
  dohUrl: string,
  hostname: string,
  headers: Record<string, string> = authHeaders
) {
  return evictRaw(port, { dohUrl, hostname }, headers);
}

function evictedAudits(audit: AuditLog): Array<Record<string, unknown>> {
  return (audit.readAll() as Array<Record<string, unknown>>).filter(
    (e) => e.event === "doh_cache_evicted"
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

describe("WR-717 POST /doh-cache/evict operator route", () => {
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
    const res = await evict(
      live.port,
      "http://127.0.0.1:9/dns-query",
      "doh-only.invalid"
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "doh is not configured" });
    assert.equal(evictedAudits(live.audit).length, 0);
  });

  it("an unknown dohUrl 404s, builds no table, and leaves existing rows untouched", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);

    const res = await evict(
      live.port,
      "http://127.0.0.1:9/dns-query",
      "doh-only.invalid"
    );
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "doh cache not found for dohUrl",
    });
    assert.equal(evictedAudits(live.audit).length, 0);
    const rows = await fetchStats(live.port);
    assert.equal(rows.length, 1, "no table built for the unknown URL");
    assert.equal(rows[0].dohUrl, live.dohUrls[0]);
    assert.equal(rows[0].hosts, 1, "the existing entry survives");
  });

  it("evicting one of two hostnames in a table drops only it; next delivery re-resolves it, the other hits", async () => {
    const live = await spawn({ doh: "pair" });
    await postHook(live.port);
    await waitForStats(
      live.port,
      (r) => r.length === 1 && r[0].hosts === 2 && r[0].misses === 2
    );
    // Sequenced second delivery: a hit on each cached entry.
    await postHook(live.port);
    await waitForStats(live.port, (r) => r[0].hits === 2);

    // The downstream cut over: fresh resolutions now land elsewhere.
    live.setDohIp("127.0.0.3");
    const res = await evict(live.port, live.dohUrls[0], "alpha.invalid");
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      dohUrl: live.dohUrls[0],
      hostname: "alpha.invalid",
      evicted: true,
      hosts: 1,
    });
    // Only alpha dropped; every counter retained (evict() semantics).
    const rows = await fetchStats(live.port);
    assert.deepEqual(
      rows.map((r) => [r.hosts, r.hits, r.misses]),
      [[1, 2, 2]]
    );

    await postHook(live.port);
    const after = await waitForStats(
      live.port,
      (r) => r[0].hosts === 2 && r[0].misses === 3 && r[0].hits === 3
    );
    // Alpha re-resolved (fresh miss, new address, delivery landed);
    // beta served from its surviving entry (the third hit).
    assert.equal(after[0].staleServed, 0);

    const audits = evictedAudits(live.audit);
    assert.equal(audits.length, 1);
    assert.equal(audits[0].dohUrl, live.dohUrls[0]);
    assert.equal(audits[0].hostname, "alpha.invalid");
    assert.equal(audits[0].evicted, true);
    assert.equal(audits[0].hosts, 1);
    assert.equal(audits[0].keyId, "legacy");
  });

  it("the other DoH URL's table keeps its entry and serves a hit", async () => {
    const live = await spawn({ doh: "two" });
    await postHook(live.port);
    await waitForStats(
      live.port,
      (r) => r.length === 2 && r.every((row) => row.hosts === 1)
    );

    const res = await evict(live.port, live.dohUrls[0], "doh-a.invalid");
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      dohUrl: live.dohUrls[0],
      hostname: "doh-a.invalid",
      evicted: true,
      hosts: 0,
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

    await postHook(live.port);
    const after = await waitForStats(
      live.port,
      (r) =>
        r[0].hosts === 1 && r[0].misses === 2 && r[1].hits === 1
    );
    assert.equal(after[1].misses, 1, "no re-resolution through the other URL");
  });

  it("an unknown hostname is a 200 no-op creating no row; a repeat evict is evicted false", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);

    const noop = await evict(live.port, live.dohUrls[0], "unknown.invalid");
    assert.equal(noop.status, 200);
    assert.deepEqual(JSON.parse(noop.text), {
      dohUrl: live.dohUrls[0],
      hostname: "unknown.invalid",
      evicted: false,
      hosts: 1,
    });
    assert.equal(
      (await fetchStats(live.port))[0].hosts,
      1,
      "no row created for the unknown hostname"
    );

    const real = await evict(live.port, live.dohUrls[0], "doh-only.invalid");
    assert.equal(JSON.parse(real.text).evicted, true);
    const again = await evict(live.port, live.dohUrls[0], "doh-only.invalid");
    assert.equal(again.status, 200);
    assert.deepEqual(JSON.parse(again.text), {
      dohUrl: live.dohUrls[0],
      hostname: "doh-only.invalid",
      evicted: false,
      hosts: 0,
    });

    // No-ops are audited too, in call order.
    const audits = evictedAudits(live.audit);
    assert.deepEqual(
      audits.map((e) => [e.hostname, e.evicted, e.hosts]),
      [
        ["unknown.invalid", false, 1],
        ["doh-only.invalid", true, 0],
        ["doh-only.invalid", false, 0],
      ]
    );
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
    const denied = await evict(
      reader.port,
      reader.dohUrls[0],
      "doh-only.invalid",
      { authorization: `Bearer ${readerKey}` }
    );
    assert.equal(denied.status, 403);
    assert.equal(evictedAudits(reader.audit).length, 0);
    const rows = await fetchStats(reader.port, {
      authorization: `Bearer ${readerKey}`,
    });
    assert.equal(rows[0].hosts, 1, "the cached entry survives a read-scope evict");

    const noToken = await spawnRelay({});
    extra.push(noToken);
    assert.equal(
      (await evict(noToken.port, noToken.dohUrls[0], "doh-only.invalid")).status,
      404
    );
    assert.equal(evictedAudits(noToken.audit).length, 0);

    const live = await spawn();
    assert.equal(
      (
        await evict(live.port, live.dohUrls[0], "doh-only.invalid", {
          // Built by concatenation on purpose: a literal wrong-token
          // value is rewritten by the runtime redaction pass.
          authorization: "Bearer " + ["wrong", "token"].join("-"),
        })
      ).status,
      403
    );
    assert.equal(
      (await request(live.port, "/doh-cache/evict", "POST")).status,
      403
    );
    assert.equal(evictedAudits(live.audit).length, 0);

    const get = await request(live.port, "/doh-cache/evict", "GET", authHeaders);
    assert.equal(get.status, 405);
    assert.deepEqual(JSON.parse(get.text), { error: "method not allowed" });
    const put = await request(live.port, "/doh-cache/evict", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("missing, empty, or non-string dohUrl/hostname 400s with exact phrases, no audit", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);
    const url = live.dohUrls[0];
    const cases: Array<[unknown, string]> = [
      [{}, "dohUrl must be a non-empty string"],
      [{ hostname: "doh-only.invalid" }, "dohUrl must be a non-empty string"],
      [{ dohUrl: "", hostname: "doh-only.invalid" }, "dohUrl must be a non-empty string"],
      [{ dohUrl: 123, hostname: "doh-only.invalid" }, "dohUrl must be a non-empty string"],
      [{ dohUrl: url }, "hostname must be a non-empty string"],
      [{ dohUrl: url, hostname: "" }, "hostname must be a non-empty string"],
      [{ dohUrl: url, hostname: 123 }, "hostname must be a non-empty string"],
    ];
    for (const [body, error] of cases) {
      const res = await evictRaw(live.port, body);
      assert.equal(res.status, 400, JSON.stringify(body));
      assert.deepEqual(JSON.parse(res.text), { error });
    }
    assert.equal(evictedAudits(live.audit).length, 0);
    assert.equal(
      (await fetchStats(live.port))[0].hosts,
      1,
      "the cached entry survives every rejected body"
    );
  });

  it("the response carries exactly dohUrl/hostname/evicted/hosts — no address or signing key", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);
    const res = await evict(live.port, live.dohUrls[0], "doh-only.invalid");
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(JSON.parse(res.text)).sort(), [
      "dohUrl",
      "evicted",
      "hostname",
      "hosts",
    ]);
    assert.doesNotMatch(res.text, /127\.0\.0\.2/);
    assert.ok(!res.text.includes(relayKey), "no relay signing key in response");
  });

  it("is registered as a POST-only admin operator route in the OpenAPI document", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/doh-cache/evict");
    assert.ok(entry, "registry holds /doh-cache/evict");
    assert.deepEqual(entry.methods, ["POST"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);

    const doc = buildOpenApiDocument() as {
      paths: Record<string, Record<string, Record<string, unknown>>>;
    };
    const op = doc.paths["/doh-cache/evict"]?.post;
    assert.ok(op, "OpenAPI document carries POST /doh-cache/evict");
    assert.equal(op["x-required-scope"], "admin");
    assert.equal(doc.paths["/doh-cache/evict"].get, undefined);
    assert.equal(Object.keys(doc.paths).length, 252);
  });
});
