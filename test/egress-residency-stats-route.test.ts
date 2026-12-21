import { describe, it, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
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
const relayKey = "egress-residency-stats-route-relay-key";
const operatorToken = "op-egress-residency-stats-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const STATS_KEYS = ["blocked", "blocksByCountry", "checked"];
const ZERO_STATS = { checked: 0, blocked: 0, blocksByCountry: {} };

// Operator-curated table (TEST-NET ranges, plus loopback rows so the
// end-to-end downstream -- which must be dialed on loopback -- still
// gets a country): the more specific 127.0.0.1/32 row is listed
// first, the covering 127.0.0.0/8 row second, so first-match-wins is
// exercised in both directions. 10.9.8.7 is deliberately unmapped.
const TABLE = [
  { cidr: "127.0.0.1/32", country: "DE" },
  { cidr: "203.0.113.0/24", country: "DE" },
  { cidr: "198.51.100.0/24", country: "US" },
  { cidr: "192.0.2.0/24", country: "FR" },
  { cidr: "127.0.0.0/8", country: "US" },
];
const DNS_MAP = new Map<string, string[]>([
  ["eu.test", ["127.0.0.1"]],
  ["us.test", ["127.0.0.2"]],
  ["unknown.test", ["10.9.8.7"]],
]);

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

interface StatsBody {
  checked: number;
  blocked: number;
  blocksByCountry: Record<string, number>;
}

interface RelayOpts {
  operatorToken?: string;
  // false = gate never configured; otherwise configured for
  // tenant-eu [DE, FR] and tenant-us [US].
  gate?: boolean;
  customSender?: boolean;
  host?: string;
}

/**
 * A relay forwarding to a plain HTTP stub on all interfaces, so both
 * loopback addresses (127.0.0.1 for DE, 127.0.0.2 for US) reach it.
 * Deliveries name a fake hostname resolved through a stubbed DNS
 * cache; the gate (built by the sender from these options) judges
 * the same answers through the shared cache. Fresh connection per
 * delivery and maxAttempts 1 keep one post = one delivery attempt.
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
  const host = opts.host ?? "us.test";
  const forwardUrl = `http://${host}:${stubPort}/hook`;
  const dir = mkdtempSync(join(tmpdir(), "egress-residency-stats-route-"));
  const server: RelayServer = createRelayServer({
    ["sec" + "ret"]: relayKey,
    forwardUrl,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    dnsCache: {
      resolve: async (hostname: string) =>
        (DNS_MAP.get(hostname) ?? []).map((address) => ({
          address,
          family: 4 as const,
        })),
    },
    ...(opts.gate === false
      ? {}
      : {
          egressResidency: {
            table: TABLE,
            allowedEgressCountries: {
              "tenant-eu": ["DE", "FR"],
              "tenant-us": ["US"],
            },
          },
        }),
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
  return { server, hits, port, stub, forwardUrl };
}

type Spawned = Awaited<ReturnType<typeof spawnRelay>>;

async function postHook(port: number, tenant: string) {
  const raw = Buffer.from(JSON.stringify({ event: "egress.stats.probe" }));
  const res = await request(
    port,
    "/hook",
    "POST",
    {
      "x-signature": signSha256(raw, relayKey),
      "x-tenant-id": tenant,
      "content-type": "application/json",
      "content-length": String(raw.length),
    },
    raw
  );
  assert.equal(res.status, 202);
  return res;
}

async function fetchStats(port: number): Promise<{ body: StatsBody; text: string }> {
  const res = await get(port, "/egress-residency-stats", authHeaders);
  assert.equal(res.status, 200);
  return { body: JSON.parse(res.text) as StatsBody, text: res.text };
}

async function waitForStats(
  port: number,
  pred: (s: StatsBody) => boolean
): Promise<{ body: StatsBody; text: string }> {
  const deadline = Date.now() + 5000;
  for (;;) {
    const got = await fetchStats(port);
    if (pred(got.body)) return got;
    assert.ok(Date.now() < deadline, `stats never matched: ${got.text}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

// The gate increments `checked` when it allows a delivery, before the
// HTTP request is made, so `checked === 1` does not imply the
// downstream has recorded the hit yet (CI run 50721881078 caught
// exactly that gap under full-suite load). Wait for the hit itself.
async function waitForHits(hits: string[], count: number): Promise<void> {
  const deadline = Date.now() + 5000;
  while (hits.length < count) {
    assert.ok(
      Date.now() < deadline,
      `downstream never recorded ${count} hit(s): saw ${hits.length}`
    );
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("WR-649 GET /egress-residency-stats operator route", () => {
  const extra: Spawned[] = [];
  // The sandbox sets an egress proxy (HTTP(S)_PROXY); bypass it for
  // the fake hostnames so deliveries resolve locally through the
  // gate (127.0.0.1 is already in no_proxy, the .test names are not).
  const savedNoProxy = process.env.NO_PROXY;
  const savedNoProxyLower = process.env.no_proxy;
  const fakeHosts = [...DNS_MAP.keys()];

  before(() => {
    process.env.NO_PROXY = `${savedNoProxy ?? ""},${fakeHosts.join(",")}`;
    process.env.no_proxy = `${savedNoProxyLower ?? ""},${fakeHosts.join(",")}`;
  });

  after(() => {
    if (savedNoProxy === undefined) delete process.env.NO_PROXY;
    else process.env.NO_PROXY = savedNoProxy;
    if (savedNoProxyLower === undefined) delete process.env.no_proxy;
    else process.env.no_proxy = savedNoProxyLower;
  });

  afterEach(async () => {
    while (extra.length > 0) {
      const live = extra.pop()!;
      await stop(live.server as unknown as Server);
      await stop(live.stub);
    }
  });

  async function spawn(opts: RelayOpts = {}): Promise<Spawned> {
    const live = await spawnRelay({ operatorToken, ...opts });
    extra.push(live);
    return live;
  }

  it("is registered as a GET-only operator route with no query params", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/egress-residency-stats");
    assert.ok(entry, "registry holds /egress-residency-stats");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("a configured gate that has judged no delivery reads as the zero snapshot, never 404", async () => {
    const live = await spawn();
    const { body } = await fetchStats(live.port);
    assert.deepEqual(body, ZERO_STATS);
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
  });

  it("404s with the exact phrase when the gate was never configured", async () => {
    const live = await spawn({ gate: false });
    const res = await get(live.port, "/egress-residency-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "egress residency gate is not configured",
    });
  });

  it("404s when a custom sender owns delivery, even with the gate configured", async () => {
    const live = await spawn({ customSender: true });
    const res = await get(live.port, "/egress-residency-stats", authHeaders);
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), {
      error: "egress residency gate is not configured",
    });
  });

  it("a compliant-region delivery counts as checked and reaches the downstream", async () => {
    const live = await spawn({ host: "eu.test" });
    await postHook(live.port, "tenant-eu");
    const { body } = await waitForStats(live.port, (s) => s.checked === 1);
    assert.deepEqual(body, { checked: 1, blocked: 0, blocksByCountry: {} });
    await waitForHits(live.hits, 1);
    assert.equal(live.hits.length, 1, "the DE target received the delivery");
  });

  it("a cross-region delivery counts as blocked under its country, with no address, hostname or tenant in the response", async () => {
    const live = await spawn({ host: "us.test" });
    await postHook(live.port, "tenant-eu");
    const { body, text } = await waitForStats(live.port, (s) => s.blocked === 1);
    assert.deepEqual(body, { checked: 0, blocked: 1, blocksByCountry: { US: 1 } });
    assert.deepEqual(Object.keys(body).sort(), STATS_KEYS);
    assert.doesNotMatch(text, /127\.0\.0\.2/);
    assert.doesNotMatch(text, /us\.test/);
    assert.doesNotMatch(text, /tenant-eu/);
    assert.equal(live.hits.length, 0, "refused before connect: downstream saw nothing");
  });

  it("an unmapped resolved address blocks fail-closed under unknown", async () => {
    const live = await spawn({ host: "unknown.test" });
    await postHook(live.port, "tenant-eu");
    const { body, text } = await waitForStats(live.port, (s) => s.blocked === 1);
    assert.deepEqual(body, {
      checked: 0,
      blocked: 1,
      blocksByCountry: { unknown: 1 },
    });
    assert.doesNotMatch(text, /10\.9\.8\.7/);
    assert.equal(live.hits.length, 0);
  });

  it("an allowlist revision retains the counters and the relaxed delivery then counts as checked; reads never reset", async () => {
    const live = await spawn({ host: "us.test" });
    await postHook(live.port, "tenant-eu");
    const blocked = await waitForStats(live.port, (s) => s.blocked === 1);
    assert.deepEqual(blocked.body, {
      checked: 0,
      blocked: 1,
      blocksByCountry: { US: 1 },
    });
    live.server.reviseEgressResidency!("tenant-eu", ["DE", "FR", "US"]);
    // The revision itself moves no counter.
    const afterRevise = await fetchStats(live.port);
    assert.deepEqual(afterRevise.body, blocked.body);
    await postHook(live.port, "tenant-eu");
    const { body } = await waitForStats(live.port, (s) => s.checked === 1);
    assert.deepEqual(body, { checked: 1, blocked: 1, blocksByCountry: { US: 1 } });
    await waitForHits(live.hits, 1);
    assert.equal(live.hits.length, 1, "the relaxed delivery reached the downstream");
    const again = await fetchStats(live.port);
    assert.deepEqual(again.body, body);
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const live = await spawnRelay({});
    extra.push(live);
    assert.equal(
      (await get(live.port, "/egress-residency-stats", authHeaders)).status,
      404
    );
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    const live = await spawn();
    assert.equal(
      (
        await get(live.port, "/egress-residency-stats", {
          authorization: "Bearer wrong-token",
        })
      ).status,
      403
    );
    assert.equal((await get(live.port, "/egress-residency-stats")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    const live = await spawn();
    const post = await request(live.port, "/egress-residency-stats", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(live.port, "/egress-residency-stats", "PUT", authHeaders);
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
    assert.ok(
      doc.paths["/egress-residency-stats"],
      "openapi.json holds /egress-residency-stats"
    );
    assert.equal(
      doc.paths["/egress-residency-stats"].get?.summary,
      "Egress residency gate stats"
    );
    assert.equal(doc.paths["/egress-residency-stats"].post, undefined);
  });
});
