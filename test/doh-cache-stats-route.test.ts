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
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import type { Sender } from "../src/retry.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal signing-key name in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below -- never as a plain literal.
const relayKey = "doh-cache-stats-route-relay-key";
const operatorToken = "op-doh-cache-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const ROW_KEYS = [
  "dohUrl",
  "hitRate",
  "hits",
  "hosts",
  "misses",
  "refreshFailures",
  "refreshes",
  "staleServed",
];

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * Minimal fake DNS-over-HTTPS server (plain HTTP), mirroring
 * test/doh-socks5-integration.test.ts: answers A queries for names
 * where `answerFor` returns an IPv4 address, NXDOMAIN otherwise.
 */
function startFakeDoh(answerFor: (name: string) => string | undefined): {
  server: Server;
  queries: () => number;
} {
  let queries = 0;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    queries += 1;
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
  return { server, queries: () => queries };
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
  const dir = mkdtempSync(join(tmpdir(), "doh-cache-stats-route-"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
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
  return { server, hits, port, servers, dohUrls };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number) {
  const raw = Buffer.from(JSON.stringify({ event: "doh.stats.probe" }));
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

async function fetchStats(port: number): Promise<{ rows: StatsRow[]; text: string }> {
  const res = await get(port, "/doh-cache-stats", authHeaders);
  assert.equal(res.status, 200);
  const body = JSON.parse(res.text) as { stats: StatsRow[] };
  assert.deepEqual(Object.keys(body), ["stats"]);
  return { rows: body.stats, text: res.text };
}

async function waitForStats(
  port: number,
  pred: (rows: StatsRow[]) => boolean
): Promise<{ rows: StatsRow[]; text: string }> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const got = await fetchStats(port);
    if (pred(got.rows)) return got;
    assert.ok(Date.now() < deadline, `stats never matched: ${got.text}`);
    await new Promise((r) => setTimeout(r, 25));
  }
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

describe("WR-650 GET /doh-cache-stats operator route", () => {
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
    while (extra.length > 0) {
      const live = extra.pop()!;
      for (const s of live.servers) await stop(s);
    }
  });

  async function spawn(opts: RelayOpts = {}): Promise<Spawned> {
    const live = await spawnRelay({ operatorToken, ...opts });
    extra.push(live);
    return live;
  }

  it("is registered as a GET-only operator route with no query params", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/doh-cache-stats");
    assert.ok(entry, "registry holds /doh-cache-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("a default sender with no DoH configured reads as { stats: [] }, never 404", async () => {
    const live = await spawn({ doh: "none" });
    const { rows } = await fetchStats(live.port);
    assert.deepEqual(rows, []);
  });

  it("DoH configured but nothing delivered yet still reads as { stats: [] } (lazy cache build)", async () => {
    const live = await spawn();
    const { rows } = await fetchStats(live.port);
    assert.deepEqual(rows, []);
  });

  it("404s with the exact phrase when a custom sender owns delivery, even with DoH configured", async () => {
    const live = await spawn({ customSender: true });
    const res = await get(live.port, "/doh-cache-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "doh is not configured" });
  });

  it("a delivery through the fake DoH builds one row: dohUrl, one host, one miss, no hostname or resolved address", async () => {
    const live = await spawn();
    await postHook(live.port);
    const { rows, text } = await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);
    assert.deepEqual(rows, [
      {
        dohUrl: live.dohUrls[0],
        hosts: 1,
        hits: 0,
        misses: 1,
        staleServed: 0,
        refreshes: 0,
        refreshFailures: 0,
        hitRate: 0,
      },
    ]);
    assert.deepEqual(Object.keys(rows[0]).sort(), ROW_KEYS);
    assert.doesNotMatch(text, /doh-only\.invalid/);
    assert.doesNotMatch(text, /127\.0\.0\.2/);
    assert.equal(live.hits.length, 1, "the DoH-resolved target received the delivery");
  });

  it("a repeat delivery counts a hit with exact hitRate; reads never reset the counters", async () => {
    const live = await spawn();
    await postHook(live.port);
    await waitForStats(live.port, (r) => r.length === 1 && r[0].hosts === 1);
    await postHook(live.port);
    const { rows } = await waitForStats(live.port, (r) => r[0]?.hits === 1);
    assert.deepEqual(rows, [
      {
        dohUrl: live.dohUrls[0],
        hosts: 1,
        hits: 1,
        misses: 1,
        staleServed: 0,
        refreshes: 0,
        refreshFailures: 0,
        hitRate: 0.5,
      },
    ]);
    const again = await fetchStats(live.port);
    assert.deepEqual(again.rows, rows);
    assert.equal(live.hits.length, 2);
  });

  it("two DoH URLs read as two rows in cache-creation order, counters not crossed", async () => {
    const live = await spawn({ doh: "two" });
    await postHook(live.port);
    const { rows, text } = await waitForStats(
      live.port,
      (r) => r.length === 2 && r.every((row) => row.misses === 1 && row.hosts === 1)
    );
    assert.deepEqual(
      rows.map((r) => r.dohUrl),
      live.dohUrls
    );
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ROW_KEYS);
      assert.equal(row.hosts, 1);
      assert.equal(row.hits, 0);
      assert.equal(row.hitRate, 0);
    }
    assert.doesNotMatch(text, /doh-[ab]\.invalid/);
    assert.doesNotMatch(text, /127\.0\.0\.2/);
    assert.equal(live.hits.length, 2, "both quorum targets received the delivery");
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const live = await spawnRelay({});
    extra.push(live);
    assert.equal((await get(live.port, "/doh-cache-stats", authHeaders)).status, 404);
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const live = await spawn();
    assert.equal(
      (
        await get(live.port, "/doh-cache-stats", {
          authorization: "Bearer wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(live.port, "/doh-cache-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const live = await spawn();
    const post = await request(live.port, "/doh-cache-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(live.port, "/doh-cache-stats", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const live = await spawn();
    const res = await get(live.port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/doh-cache-stats"], "openapi.json holds /doh-cache-stats");
    assert.equal(
      doc.paths["/doh-cache-stats"].get?.summary,
      "Per-DoH-URL DNS cache stats"
    );
    assert.equal(doc.paths["/doh-cache-stats"].post, undefined);
  });
});
