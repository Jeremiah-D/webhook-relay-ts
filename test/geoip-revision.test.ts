import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GeoIpInboundPolicy } from "../src/geoip.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// RFC 5737 documentation ranges — placeholder mappings for tests only,
// explicitly not real GeoIP data (WR-158 is config-only by design).
const US_ROW = { cidr: "203.0.113.0/24", country: "US" };
const CN_ROW = { cidr: "198.51.100.0/24", country: "CN" };
const DE_ROW = { cidr: "192.0.2.0/24", country: "DE" };
const LOOPBACK_US = { cidr: "127.0.0.0/8", country: "US" };
const LOOPBACK_CN = { cidr: "127.0.0.0/8", country: "CN" };

const relaySecret = "geoip-revision-secret";
const OPERATOR = "op-geoip-revision-token";
const BODY = Buffer.from(JSON.stringify({ event: "geoip.revision.probe" }));

/** Egress table for the independence test (same shape as egress-residency.test.ts). */
const EGRESS_TABLE = [
  { cidr: "127.0.0.1/32", country: "DE" },
  { cidr: "203.0.113.0/24", country: "DE" },
  { cidr: "198.51.100.0/24", country: "US" },
  { cidr: "192.0.2.0/24", country: "FR" },
];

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

function post(port: number, path: string, body: Buffer) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: { "x-signature": signSha256(body, relaySecret) },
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

function readAudit(dir: string): Record<string, unknown>[] {
  // The audit file is created lazily on the first append — a relay
  // that audited nothing yet has no file at all.
  const path = join(dir, "audit.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe("geoip revision: policy layer (WR-504)", () => {
  it("revising the table re-judges the same IP by the new country; the old mapping is gone", () => {
    const policy = new GeoIpInboundPolicy({
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { CN: "deny" } },
    });
    assert.deepEqual(policy.classify("203.0.113.9"), { verdict: "allow", country: "US" });
    const next = policy.revise({ table: [{ cidr: "203.0.113.0/24", country: "CN" }] });
    assert.deepEqual(next, {
      table: [{ cidr: "203.0.113.0/24", country: "CN" }],
      policy: { default: "allow", countries: { CN: "deny" } },
    });
    // The same IP is now CN (denied); the old CN range no longer maps.
    assert.deepEqual(policy.classify("203.0.113.9"), { verdict: "deny", country: "CN" });
    assert.deepEqual(policy.classify("198.51.100.9"), { verdict: "allow", country: undefined });
  });

  it("revising the policy default re-judges unmapped IPs", () => {
    const policy = new GeoIpInboundPolicy({
      table: [US_ROW],
      policy: { default: "allow", countries: {} },
    });
    assert.deepEqual(policy.classify("10.0.0.1"), { verdict: "allow", country: undefined });
    policy.revise({ policy: { default: "deny", countries: {} } });
    assert.deepEqual(policy.classify("10.0.0.1"), { verdict: "deny", country: undefined });
    // A mapped IP follows the new default too when its country is unlisted.
    assert.deepEqual(policy.classify("203.0.113.9"), { verdict: "deny", country: "US" });
  });

  it("revising countries flips one country's verdict and leaves the others alone", () => {
    const policy = new GeoIpInboundPolicy({
      table: [US_ROW, CN_ROW, DE_ROW],
      policy: { default: "allow", countries: { CN: "deny" } },
    });
    assert.deepEqual(policy.classify("198.51.100.9"), { verdict: "deny", country: "CN" });
    assert.deepEqual(policy.classify("192.0.2.9"), { verdict: "allow", country: "DE" });
    policy.revise({ policy: { default: "allow", countries: { CN: "allow", DE: "deny" } } });
    assert.deepEqual(policy.classify("198.51.100.9"), { verdict: "allow", country: "CN" });
    assert.deepEqual(policy.classify("192.0.2.9"), { verdict: "deny", country: "DE" });
    assert.deepEqual(policy.classify("203.0.113.9"), { verdict: "allow", country: "US" });
  });

  it("an illegal patch throws RangeError and the live gate is completely untouched", () => {
    const policy = new GeoIpInboundPolicy({
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { CN: "deny" } },
    });
    const before = policy.snapshot();
    assert.throws(() => policy.revise({ table: [{ cidr: "bogus", country: "US" }] }), RangeError);
    assert.throws(() => policy.revise({ table: [{ cidr: "203.0.113.0/24", country: "usa" }] }), RangeError);
    assert.throws(
      () => policy.revise({ policy: { default: "sometimes", countries: {} } as never }),
      RangeError
    );
    // Half-valid patch: a good table plus a bad policy must not move
    // the table either — validation happens before anything applies.
    assert.throws(
      () =>
        policy.revise({
          table: [DE_ROW],
          policy: { default: "allow", countries: { us: "deny" } },
        }),
      RangeError
    );
    assert.deepEqual(policy.snapshot(), before);
    assert.deepEqual(policy.classify("203.0.113.9"), { verdict: "allow", country: "US" });
    assert.deepEqual(policy.classify("198.51.100.9"), { verdict: "deny", country: "CN" });
  });

  it("a same-value revision is a no-op, and mutating a snapshot never moves the live gate", () => {
    const policy = new GeoIpInboundPolicy({
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { CN: "deny", RU: "deny" } },
    });
    const before = policy.snapshot();
    assert.deepEqual(policy.revise({}), before);
    assert.deepEqual(policy.revise({ table: [US_ROW, CN_ROW] }), before);
    assert.deepEqual(
      policy.revise({ policy: { default: "allow", countries: { CN: "deny", RU: "deny" } } }),
      before
    );
    // Same countries restated in a different key order is still a no-op.
    assert.deepEqual(
      policy.revise({ policy: { default: "allow", countries: { RU: "deny", CN: "deny" } } }),
      before
    );
    const snap = policy.snapshot();
    snap.table.push({ cidr: "10.0.0.0/8", country: "DE" });
    snap.policy.default = "deny";
    snap.policy.countries.CN = "allow";
    assert.deepEqual(policy.snapshot(), before);
    assert.deepEqual(policy.classify("198.51.100.9"), { verdict: "deny", country: "CN" });
  });
});

describe("geoip revision: relay server (WR-504)", () => {
  let relay: RelayServer;
  let auditDir: string;

  function revisedEvents(): Record<string, unknown>[] {
    return readAudit(auditDir).filter((e) => e.event === "geo_ip_revised");
  }

  beforeEach(async () => {
    auditDir = mkdtempSync(join(tmpdir(), "audit-geoip-revision-"));
    relay = createRelayServer({
      // Computed key on purpose: the runtime redacts a literal `secret:` key.
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:9/unused",
      auditLog: new AuditLog(join(auditDir, "audit.jsonl")),
      operatorToken: OPERATOR,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
      outboundKeepAlive: false,
      geoIp: {
        table: [LOOPBACK_US],
        policy: { default: "deny", countries: { US: "allow" } },
      },
      egressResidency: {
        table: EGRESS_TABLE,
        allowedEgressCountries: { "tenant-eu": ["DE", "FR"] },
      },
    });
    await listen(relay);
  });

  afterEach(async () => {
    await stop(relay);
  });

  it("a real revision audits geo_ip_revised with previous/current exactly", () => {
    const next = relay.reviseGeoIp!({
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { US: "allow", CN: "deny" } },
    });
    assert.deepEqual(next, {
      table: [US_ROW, CN_ROW],
      policy: { default: "allow", countries: { US: "allow", CN: "deny" } },
    });
    const events = revisedEvents();
    assert.equal(events.length, 1);
    // The detail carries summaries only — never full CIDR rows.
    assert.deepEqual(events[0].previous, {
      default: "deny",
      countries: { US: "allow" },
      tableEntryCount: 1,
    });
    assert.deepEqual(events[0].current, {
      default: "allow",
      countries: { US: "allow", CN: "deny" },
      tableEntryCount: 2,
    });
  });

  it("a same-value revision via the server is a silent no-op with no audit", () => {
    const next = relay.reviseGeoIp!({
      table: [LOOPBACK_US],
      policy: { default: "deny", countries: { US: "allow" } },
    });
    assert.deepEqual(next, {
      table: [LOOPBACK_US],
      policy: { default: "deny", countries: { US: "allow" } },
    });
    assert.deepEqual(revisedEvents(), []);
    assert.throws(
      () => relay.reviseGeoIp!({ table: [{ cidr: "bogus", country: "US" }] }),
      RangeError
    );
    assert.deepEqual(revisedEvents(), []);
    assert.deepEqual(relay.getGeoIp!(), {
      table: [LOOPBACK_US],
      policy: { default: "deny", countries: { US: "allow" } },
    });
  });

  it("unconfigured server: revise throws the must-restart Error, get returns undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "audit-geoip-revision-plain-"));
    const plain = createRelayServer({
      // Computed key on purpose: the runtime redacts a literal `secret:` key.
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:9/unused",
      auditLog: new AuditLog(join(plainDir, "audit.jsonl")),
      operatorToken: OPERATOR,
    });
    try {
      assert.throws(
        () => plain.reviseGeoIp!({ policy: { default: "deny", countries: {} } }),
        /reviseGeoIp: geo IP policy is not configured — enabling it requires a restart/
      );
      assert.equal(plain.getGeoIp!(), undefined);
    } finally {
      await stop(plain);
    }
  });

  it("a GeoIP revision leaves the egress residency gate untouched", () => {
    assert.deepEqual(relay.getEgressResidency!("tenant-eu"), ["DE", "FR"]);
    relay.reviseGeoIp!({
      table: [LOOPBACK_CN],
      policy: { default: "deny", countries: { US: "allow" } },
    });
    // The inbound table moved (loopback is now CN)...
    assert.deepEqual(relay.getGeoIp!().table, [LOOPBACK_CN]);
    // ...while the egress gate — its own compiled table — did not.
    assert.deepEqual(relay.getEgressResidency!("tenant-eu"), ["DE", "FR"]);
  });

  it("getGeoIp returns a copy — mutating it does not affect the live gate", () => {
    const snap = relay.getGeoIp!();
    snap.table.push({ cidr: "10.0.0.0/8", country: "CN" });
    snap.policy.default = "allow";
    snap.policy.countries.CN = "deny";
    assert.deepEqual(relay.getGeoIp!(), {
      table: [LOOPBACK_US],
      policy: { default: "deny", countries: { US: "allow" } },
    });
  });

  it("end to end: the next request after a revision is judged by the new table", async () => {
    const dir = mkdtempSync(join(tmpdir(), "audit-geoip-revision-e2e-"));
    const flip = createRelayServer({
      // Computed key on purpose: the runtime redacts a literal `secret:` key.
      ["sec" + "ret"]: relaySecret,
      forwardUrl: "http://127.0.0.1:9/unused",
      auditLog: new AuditLog(join(dir, "audit.jsonl")),
      operatorToken: OPERATOR,
      retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
      outboundKeepAlive: false,
      geoIp: {
        table: [LOOPBACK_CN],
        policy: { default: "deny", countries: { US: "allow" } },
      },
    });
    const port = await listen(flip);
    try {
      // Loopback maps to CN, which the policy does not allow.
      assert.equal((await post(port, "/hooks/x", BODY)).status, 403);
      // Retune the table: loopback is now US, which is allowed.
      flip.reviseGeoIp!({ table: [LOOPBACK_US] });
      assert.equal((await post(port, "/hooks/x", BODY)).status, 202);
    } finally {
      await stop(flip);
    }
  });
});
