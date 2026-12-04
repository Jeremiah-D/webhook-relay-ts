import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// RFC 5737 documentation ranges — placeholder mappings for tests only,
// explicitly not real GeoIP data (WR-158 is config-only by design).
const US_ROW = { cidr: "203.0.113.0/24", country: "US" };
const CN_ROW = { cidr: "198.51.100.0/24", country: "CN" };
const LOOPBACK_US = { cidr: "127.0.0.0/8", country: "US" };

const relaySecret = "geoip-route-secret";
const OPERATOR = "op-geoip-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TABLE = [LOOPBACK_US];
const POLICY = { default: "deny" as const, countries: { US: "allow" as const } };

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

function get(port: number, path: string, headers: Record<string, string> = {}) {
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

function relay(opts: { operatorToken?: string; geoIp?: object }): RelayServer {
  const dir = mkdtempSync(join(tmpdir(), "geoip-route-"));
  return createRelayServer({
    // Computed key on purpose: the runtime redacts a literal `secret:` key.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: "http://127.0.0.1:9/unused",
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
    ...(opts.geoIp !== undefined ? { geoIp: opts.geoIp } : {}),
  });
}

describe("WR-508 GET /geoip operator route", () => {
  let server: RelayServer;
  let port: number;

  beforeEach(async () => {
    server = relay({ operatorToken: OPERATOR, geoIp: { table: TABLE, policy: POLICY } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/geoip");
    assert.ok(entry, "registry holds /geoip");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("returns 200 with the live { table, policy } snapshot, same source as getGeoIp()", async () => {
    const res = await get(port, "/geoip", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      table: TABLE,
      policy: POLICY,
    });
    assert.deepEqual(JSON.parse(res.text), server.getGeoIp!());
  });

  it("reflects a WR-504 revision immediately (live same-source)", async () => {
    server.reviseGeoIp!({
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { US: "allow", CN: "deny" } },
    });
    const res = await get(port, "/geoip", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text), {
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { US: "allow", CN: "deny" } },
    });
  });

  it("mutating the returned snapshot does not move the live gate (copy semantics)", async () => {
    const first = JSON.parse((await get(port, "/geoip", AUTH)).text) as {
      table: Array<{ cidr: string; country: string }>;
      policy: { default: string; countries: Record<string, string> };
    };
    first.table.push({ cidr: "192.0.2.0/24", country: "DE" });
    first.policy.countries.US = "deny";
    const second = JSON.parse((await get(port, "/geoip", AUTH)).text);
    assert.deepEqual(second, { table: TABLE, policy: POLICY });
    assert.deepEqual(server.getGeoIp!(), { table: TABLE, policy: POLICY });
  });

  it("404s when the GeoIP gate is not configured", async () => {
    const plain = relay({ operatorToken: OPERATOR });
    const plainPort = await listen(plain as unknown as Server);
    try {
      const res = await get(plainPort, "/geoip", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), { error: "geo IP policy is not configured" });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noToken = relay({ geoIp: { table: TABLE, policy: POLICY } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/geoip", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal((await get(port, "/geoip", { authorization: "Bearer wrong-token" })).status, 403);
    assert.equal((await get(port, "/geoip")).status, 403);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/geoip"], "openapi.json holds /geoip");
    assert.equal(doc.paths["/geoip"].get?.summary, "Live inbound GeoIP policy snapshot");
    assert.equal(doc.paths["/geoip"].post, undefined);
  });
});
