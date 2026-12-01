import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelayServer } from "../src/server.ts";
import {
  HmacSha256Verifier,
  StripeSignatureVerifier,
  signSha256,
  signStripe,
  type EndpointVerifierRule,
} from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";

// WR-503: live rotation of a pinned Stripe webhook signing secret set.
// A Stripe secret roll is a security event, not a release: the relay
// must accept the new secret without restarting (which would drop
// in-flight deliveries and retry timers) and without re-supplying the
// whole verifier table (which risks dropping other endpoints' rules).
const BODY = Buffer.from(JSON.stringify({ event: "payment.succeeded", id: "evt_9" }));
const oldKey = "whsec_old_rotation_secret";
const newKey = "whsec_new_rotation_secret";
const thirdKey = "whsec_third_rotation_secret";

// Deterministic clock for the verifier-level tests.
let now = 1_700_000_000_000;
const nowMs = () => now;
const nowSec = () => Math.floor(now / 1000);

function verifier(overrides: Partial<{ secrets: string | string[]; toleranceSec: number }> = {}) {
  return new StripeSignatureVerifier({ secrets: oldKey, nowMs, ...overrides });
}

describe("StripeSignatureVerifier.rotateSecrets", () => {
  it("rotates the secret set: the new secret verifies, the old one fails", () => {
    const v = verifier();
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), true);

    assert.equal(v.rotateSecrets(newKey), true);
    assert.deepEqual(v.describeSecrets(), { count: 1, toleranceSec: 300 });
    assert.equal(v.verify(BODY, signStripe(BODY, newKey, nowSec())), true);
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), false);
  });

  it("rotation window: [old, new] accepts both, closing with [new] rejects the old", () => {
    const v = verifier();
    assert.equal(v.rotateSecrets([oldKey, newKey]), true);
    assert.deepEqual(v.describeSecrets(), { count: 2, toleranceSec: 300 });
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), true);
    assert.equal(v.verify(BODY, signStripe(BODY, newKey, nowSec())), true);

    assert.equal(v.rotateSecrets([newKey]), true);
    assert.deepEqual(v.describeSecrets(), { count: 1, toleranceSec: 300 });
    assert.equal(v.verify(BODY, signStripe(BODY, newKey, nowSec())), true);
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), false);
  });

  it("an illegal patch throws RangeError and the live set is untouched", () => {
    const v = verifier();
    const before = v.describeSecrets();
    for (const bad of [
      { secrets: [] },
      { secrets: "" },
      { secrets: [oldKey, ""] },
      { secrets: newKey, toleranceSec: -1 },
      { secrets: newKey, toleranceSec: NaN },
      { secrets: newKey, toleranceSec: Infinity },
    ]) {
      assert.throws(() => v.rotateSecrets(bad.secrets as never, bad as never), RangeError);
    }
    assert.deepEqual(v.describeSecrets(), before);
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), true);
    assert.equal(v.verify(BODY, signStripe(BODY, newKey, nowSec())), false);
  });

  it("a same-value rotation is a silent no-op", () => {
    const v = verifier({ secrets: [oldKey, newKey] });
    assert.equal(v.rotateSecrets([oldKey, newKey]), false);
    assert.equal(v.rotateSecrets([oldKey, newKey], { toleranceSec: 300 }), false);
    assert.deepEqual(v.describeSecrets(), { count: 2, toleranceSec: 300 });
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec())), true);
    assert.equal(v.verify(BODY, signStripe(BODY, newKey, nowSec())), true);
  });

  it("tolerance can be revised alongside the secrets; omitted tolerance is kept", () => {
    const v = verifier();
    assert.equal(v.rotateSecrets(oldKey, { toleranceSec: 60 }), true);
    assert.deepEqual(v.describeSecrets(), { count: 1, toleranceSec: 60 });
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec() - 61)), false);
    assert.equal(v.verify(BODY, signStripe(BODY, oldKey, nowSec() - 60)), true);

    // New secrets without a tolerance keep the live 60s.
    assert.equal(v.rotateSecrets([newKey, thirdKey]), true);
    assert.deepEqual(v.describeSecrets(), { count: 2, toleranceSec: 60 });
    assert.equal(v.verify(BODY, signStripe(BODY, thirdKey, nowSec())), true);
  });
});

// Server-level rotation: one pinned Stripe rule plus an HMAC rule, so a
// rotation must move exactly one endpoint's trust anchor.
const GLOBAL_KEY = "test-global-key-please-change";
const PATH_KEY = "test-path-key-please-change";

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return addr.port;
}

function post(port: number, path: string, body: Buffer, headers: Record<string, string> = {}) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpRequest(
      { host: "127.0.0.1", port, path, method: "POST", headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString() }));
      }
    );
    r.on("error", reject);
    r.end(body);
  });
}

async function closeRelay(relay: Server): Promise<void> {
  relay.close();
  await new Promise<void>((r) => relay.once("close", r));
}

describe("live Stripe secret rotation (WR-503)", () => {
  let stub: Server;
  let stubPort: number;

  before(async () => {
    stub = createServer((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200).end("ok"));
    });
    stubPort = await listen(stub);
  });

  after(async () => {
    stub.close();
    await new Promise((r) => stub.once("close", r));
  });

  function makeRelay() {
    const dir = mkdtempSync(join(tmpdir(), "audit-"));
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const stripe = new StripeSignatureVerifier({ secrets: oldKey });
    const rules: EndpointVerifierRule[] = [
      { pattern: "/hooks/stripe", verifier: stripe },
      { pattern: "/hooks/hmac", verifier: new HmacSha256Verifier(PATH_KEY) },
    ];
    const relay = createRelayServer({
      verifier: new HmacSha256Verifier(GLOBAL_KEY),
      forwardUrl: `http://127.0.0.1:${stubPort}/hook`,
      auditLog: audit,
      retry: { baseDelayMs: 10, jitterMs: 0, maxAttempts: 2 },
      endpointVerifiers: rules,
    });
    return { relay, audit, stripe };
  }

  function rotations(audit: AuditLog) {
    return audit.query({ event: "stripe_secrets_rotated" }) as Array<Record<string, unknown>>;
  }

  it("rotates one pinned rule: the new key 202s, the old key 401s, other rules untouched", async () => {
    const { relay } = makeRelay();
    const port = await listen(relay);
    try {
      const before = await post(port, "/hooks/stripe", BODY, {
        "x-signature": signStripe(BODY, oldKey),
      });
      assert.equal(before.status, 202);

      relay.rotateStripeSecrets!("/hooks/stripe", { secrets: newKey });

      const stale = await post(port, "/hooks/stripe", BODY, {
        "x-signature": signStripe(BODY, oldKey),
      });
      assert.equal(stale.status, 401);
      const ok = await post(port, "/hooks/stripe", BODY, {
        "x-signature": signStripe(BODY, newKey),
      });
      assert.equal(ok.status, 202);

      // The HMAC rule on the sibling path still verifies with its key.
      const hmac = await post(port, "/hooks/hmac", BODY, {
        "x-signature": signSha256(BODY, PATH_KEY),
      });
      assert.equal(hmac.status, 202);
      const hmacWrong = await post(port, "/hooks/hmac", BODY, {
        "x-signature": signSha256(BODY, GLOBAL_KEY),
      });
      assert.equal(hmacWrong.status, 401);
    } finally {
      await closeRelay(relay);
    }
  });

  it("unknown pattern and non-Stripe verifier throw Error with no audit event", async () => {
    const { relay, audit } = makeRelay();
    const port = await listen(relay);
    try {
      assert.throws(
        () => relay.rotateStripeSecrets!("/hooks/nope", { secrets: newKey }),
        /no endpoint verifier rule matches pattern/
      );
      assert.throws(
        () => relay.rotateStripeSecrets!("/hooks/hmac", { secrets: newKey }),
        /not a StripeSignatureVerifier/
      );
      assert.equal(rotations(audit).length, 0);
      // The live Stripe rule is untouched by the failed calls.
      const ok = await post(port, "/hooks/stripe", BODY, {
        "x-signature": signStripe(BODY, oldKey),
      });
      assert.equal(ok.status, 202);
    } finally {
      await closeRelay(relay);
    }
  });

  it("the rotation is audited with counts only, never key material; same-value adds no event", async () => {
    const { relay, audit } = makeRelay();
    const port = await listen(relay);
    try {
      relay.rotateStripeSecrets!("/hooks/stripe", { secrets: [oldKey, newKey] });
      // Same-value: silent no-op, no second event.
      relay.rotateStripeSecrets!("/hooks/stripe", { secrets: [oldKey, newKey] });

      const events = rotations(audit);
      assert.equal(events.length, 1);
      assert.deepEqual(events[0].detail, {
        pattern: "/hooks/stripe",
        secretCount: 2,
        toleranceSec: 300,
      });
      const raw = JSON.stringify(events[0]);
      assert.ok(!raw.includes(oldKey));
      assert.ok(!raw.includes(newKey));
      assert.ok(!raw.includes("whsec_"));
    } finally {
      await closeRelay(relay);
    }
  });

  it("getStripeSecrets snapshots the live set; undefined for unknown or non-Stripe patterns", async () => {
    const { relay } = makeRelay();
    const port = await listen(relay);
    try {
      assert.deepEqual(relay.getStripeSecrets!("/hooks/stripe"), { count: 1, toleranceSec: 300 });
      relay.rotateStripeSecrets!("/hooks/stripe", { secrets: [oldKey, newKey], toleranceSec: 60 });
      assert.deepEqual(relay.getStripeSecrets!("/hooks/stripe"), { count: 2, toleranceSec: 60 });
      assert.equal(relay.getStripeSecrets!("/hooks/nope"), undefined);
      assert.equal(relay.getStripeSecrets!("/hooks/hmac"), undefined);
    } finally {
      await closeRelay(relay);
    }
  });
});
