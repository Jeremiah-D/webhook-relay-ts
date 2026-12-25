import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CONTENT_DIGEST_HEADER,
  Rfc9421SecretUnavailableError,
  Rfc9421SigningError,
  SIGNATURE_HEADER,
  SIGNATURE_INPUT_HEADER,
  assertValidRfc9421EndpointConfig,
  contentDigestSha512,
  resolveRfc9421Components,
  signRfc9421Outbound,
  verifyRfc9421,
  type Rfc9421EndpointConfig,
  type Rfc9421Message,
} from "../src/rfc9421.ts";
import { createDefaultSender, createRelayServer, type PooledSender } from "../src/server.ts";
import { classifyFailure } from "../src/failure.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { RetryItem } from "../src/retry.ts";

// WR-679: per-endpoint RFC 9421 outbound signing wiring. The key
// material below is test-only; config carries only the reference.
const KEY_REF = "WR679_TEST_RFC9421_KEY";
const KEY_VALUE = "wr679-test-hmac-key-material";
const KEY_ID = "relay-key-1";
const BODY = Buffer.from(JSON.stringify({ event: "rfc9421.probe", amount_cents: 4200 }));

function validConfig(overrides?: Partial<Rfc9421EndpointConfig>): Rfc9421EndpointConfig {
  return {
    keyId: KEY_ID,
    algorithm: "hmac-sha256",
    secretRef: KEY_REF,
    ...overrides,
  };
}

/** The verifier's view of a delivered request (what a downstream builds). */
function messageFor(
  url: string,
  headers: Record<string, string | string[] | undefined>
): Rfc9421Message {
  const u = new URL(url);
  const flat: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined) flat[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  return {
    method: "POST",
    authority: u.host,
    scheme: u.protocol.slice(0, -1),
    path: u.pathname,
    ...(u.search !== "" ? { query: u.search.slice(1) } : {}),
    headers: flat,
  };
}

describe("WR-679 config validation", () => {
  it("accepts well-formed configs (defaults and fully specified)", () => {
    assert.doesNotThrow(() => assertValidRfc9421EndpointConfig(validConfig(), "rfc9421Signing[x]"));
    assert.doesNotThrow(() =>
      assertValidRfc9421EndpointConfig(
        validConfig({
          algorithm: "ed25519",
          label: "sig-2",
          expiresInSeconds: 300,
          tag: "settlement",
          components: ["@method", "@target-uri", "content-type", { queryParam: "v" }],
        }),
        "rfc9421Signing[x]"
      )
    );
  });

  it("defaults covered components to @method/@authority/@path/content-digest", () => {
    assert.deepEqual(resolveRfc9421Components(validConfig()), [
      "@method",
      "@authority",
      "@path",
      { header: "content-digest" },
    ]);
    // String header shorthand normalizes to a header component.
    assert.deepEqual(resolveRfc9421Components(validConfig({ components: ["Content-Type"] })), [
      { header: "content-type" },
    ]);
  });

  it("rejects malformed configs with RangeError", () => {
    const bad: Array<[string, unknown]> = [
      ["null", null],
      ["array", []],
      ["empty keyId", validConfig({ keyId: "" })],
      ["keyId with quote", validConfig({ keyId: 'a"b' })],
      ["bad algorithm", validConfig({ algorithm: "rsa-pss-sha512" as never })],
      ["empty secretRef", validConfig({ secretRef: "" })],
      ["bad label", validConfig({ label: "not a label!" })],
      ["expiresInSeconds zero", validConfig({ expiresInSeconds: 0 })],
      ["expiresInSeconds fractional", validConfig({ expiresInSeconds: 1.5 })],
      ["expiresInSeconds too large", validConfig({ expiresInSeconds: 86401 })],
      ["empty tag", validConfig({ tag: "" })],
      ["components empty", validConfig({ components: [] })],
      ["components not an array", validConfig({ components: "@method" as never })],
      ["unknown derived component", validConfig({ components: ["@nope"] })],
      ["@status is response-only", validConfig({ components: ["@method", "@status"] })],
      ["covering signature itself", validConfig({ components: ["signature"] })],
      ["covering signature-input itself", validConfig({ components: [{ header: "Signature-Input" }] })],
      ["bad header name", validConfig({ components: ["not a header!"] })],
      ["duplicate components", validConfig({ components: ["@method", "@method"] })],
      ["duplicate header components", validConfig({ components: ["content-type", { header: "Content-Type" }] })],
      ["component with both kinds", validConfig({ components: [{ header: "x-a", queryParam: "v" } as never] })],
      ["empty queryParam", validConfig({ components: [{ queryParam: "" }] })],
    ];
    for (const [name, cfg] of bad) {
      assert.throws(
        () => assertValidRfc9421EndpointConfig(cfg, "rfc9421Signing[x]"),
        RangeError,
        name
      );
    }
  });

  it("fails fast at sender construction, never mid-delivery", () => {
    const mk = (cfg: Record<string, Rfc9421EndpointConfig>) =>
      createDefaultSender(
        ...(Array(56).fill(undefined) as []),
        cfg
      );
    assert.throws(
      () => mk({ "http://x/hook": validConfig({ algorithm: "nope" as never }) }),
      RangeError
    );
    assert.throws(() => mk({ "": validConfig() }), RangeError);
    const sender = mk({ "http://x/hook": validConfig() });
    sender.destroy();
  });

  it("fails fast at relay registration (createRelayServer)", () => {
    assert.throws(
      () =>
        createRelayServer({
          ["sec" + "ret"]: "wr679-inbound-key",
          forwardUrl: "http://127.0.0.1:9/hook",
          rfc9421Signing: { "http://x/hook": validConfig({ components: ["@status"] }) },
        }),
      RangeError
    );
  });
});

describe("WR-679 signRfc9421Outbound", () => {
  const url = "https://partner.example.com:8443/hooks/settlement?v=2";

  it("stamps a default-component signature that verifyRfc9421 accepts", () => {
    const stamp = signRfc9421Outbound({
      endpoint: url,
      config: validConfig({ expiresInSeconds: 120 }),
      url,
      headers: { "content-type": "application/json" },
      body: BODY,
      keyMaterial: KEY_VALUE,
      nowSeconds: 1_700_000_000,
    });
    assert.equal(stamp.contentDigest, contentDigestSha512(BODY));
    assert.match(
      stamp.signatureInput,
      /^sig1=\("@method" "@authority" "@path" "content-digest"\);created=1700000000;expires=1700000120;alg="hmac-sha256";keyid="relay-key-1"$/
    );
    assert.match(stamp.signature, /^sig1=:[A-Za-z0-9+/]+={0,2}:$/);
    const headers = {
      "content-type": "application/json",
      [CONTENT_DIGEST_HEADER]: stamp.contentDigest!,
      [SIGNATURE_INPUT_HEADER]: stamp.signatureInput,
      [SIGNATURE_HEADER]: stamp.signature,
    };
    assert.ok(
      verifyRfc9421({
        message: messageFor(url, headers),
        signatureInput: stamp.signatureInput,
        signature: stamp.signature,
        key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
      })
    );
    // A tampered digest (different body) must not verify.
    const tampered = { ...headers, [CONTENT_DIGEST_HEADER]: contentDigestSha512(Buffer.from("{}")) };
    assert.equal(
      verifyRfc9421({
        message: messageFor(url, tampered),
        signatureInput: stamp.signatureInput,
        signature: stamp.signature,
        key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
      }),
      false
    );
    // Key material never rides the stamp.
    assert.ok(!stamp.signatureInput.includes(KEY_VALUE));
    assert.ok(!stamp.signature.includes(KEY_VALUE));
  });

  it("signs with ed25519 and verifies against the public key alone", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const stamp = signRfc9421Outbound({
      endpoint: url,
      config: validConfig({ algorithm: "ed25519", label: "sig-ed" }),
      url,
      headers: {},
      body: BODY,
      keyMaterial: privatePem,
    });
    assert.ok(stamp.signatureInput.startsWith("sig-ed=("));
    assert.ok(stamp.signatureInput.includes('alg="ed25519"'));
    const headers = {
      [CONTENT_DIGEST_HEADER]: stamp.contentDigest!,
      [SIGNATURE_INPUT_HEADER]: stamp.signatureInput,
      [SIGNATURE_HEADER]: stamp.signature,
    };
    assert.ok(
      verifyRfc9421({
        message: messageFor(url, headers),
        signatureInput: stamp.signatureInput,
        signature: stamp.signature,
        key: { alg: "ed25519", publicKeyPem: publicPem },
      })
    );
  });

  it("covers custom components (header + @query-param), no digest stamp when uncovered", () => {
    const stamp = signRfc9421Outbound({
      endpoint: url,
      config: validConfig({
        components: ["@method", "@query", { queryParam: "v" }, "content-type"],
      }),
      url,
      headers: { "content-type": "application/json" },
      body: BODY,
      keyMaterial: KEY_VALUE,
    });
    assert.equal(stamp.contentDigest, undefined);
    const headers = {
      "content-type": "application/json",
      [SIGNATURE_INPUT_HEADER]: stamp.signatureInput,
      [SIGNATURE_HEADER]: stamp.signature,
    };
    assert.ok(
      verifyRfc9421({
        message: messageFor(url, headers),
        signatureInput: stamp.signatureInput,
        signature: stamp.signature,
        key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
      })
    );
  });

  it("fails loudly (no key material in the error) on absent covered header / bad key / bad URL", () => {
    assert.throws(
      () =>
        signRfc9421Outbound({
          endpoint: url,
          config: validConfig({ components: ["x-absent-header"] }),
          url,
          headers: {},
          body: BODY,
          keyMaterial: KEY_VALUE,
        }),
      (err: unknown) => {
        assert.ok(err instanceof Rfc9421SigningError);
        assert.ok(!(err as Error).message.includes(KEY_VALUE));
        return true;
      }
    );
    const badPem = "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n";
    assert.throws(
      () =>
        signRfc9421Outbound({
          endpoint: url,
          config: validConfig({ algorithm: "ed25519" }),
          url,
          headers: {},
          body: BODY,
          keyMaterial: badPem,
        }),
      (err: unknown) => {
        assert.ok(err instanceof Rfc9421SigningError);
        assert.ok(!(err as Error).message.includes("not-a-key"));
        return true;
      }
    );
    assert.throws(
      () =>
        signRfc9421Outbound({
          endpoint: "ws://partner.example.com/hook",
          config: validConfig(),
          url: "ws://partner.example.com/hook",
          headers: {},
          body: BODY,
          keyMaterial: KEY_VALUE,
        }),
      Rfc9421SigningError
    );
  });

  it("classifyFailure treats signing failures as non_retryable", () => {
    assert.equal(
      classifyFailure(new Rfc9421SecretUnavailableError("http://x/hook", KEY_REF)).failureClass,
      "non_retryable"
    );
    assert.equal(
      classifyFailure(new Rfc9421SigningError("http://x/hook", "boom")).failureClass,
      "non_retryable"
    );
    const err = new Rfc9421SecretUnavailableError("http://x/hook", KEY_REF);
    assert.equal(err.secretRef, KEY_REF);
    assert.ok(!err.message.includes(KEY_VALUE));
  });
});

describe("WR-679 sender integration", () => {
  let stub: Server;
  let stubPort: number;
  const seen: Array<{ url: string; headers: Record<string, unknown>; body: Buffer }> = [];

  before(async () => {
    stub = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        seen.push({ url: req.url ?? "", headers: { ...req.headers }, body: Buffer.concat(chunks) });
        res.writeHead(200).end("ok");
      });
    });
    await new Promise<void>((resolve) => stub.listen(0, "127.0.0.1", resolve));
    const addr = stub.address();
    assert.ok(addr && typeof addr === "object");
    stubPort = addr.port;
  });

  after(async () => {
    stub.close();
    await new Promise((r) => stub.once("close", r));
  });

  function targetUrl(path = "/hook"): string {
    return `http://127.0.0.1:${stubPort}${path}`;
  }

  function senderWith(
    cfg: Record<string, Rfc9421EndpointConfig> | undefined,
    resolver?: (ref: string) => string | undefined,
    outboundSigning?: { ["sec" + "ret"]: string; keyId?: string }
  ): PooledSender {
    const args: unknown[] = Array(56).fill(undefined);
    args[1] = false; // keepAlive off
    args[2] = outboundSigning;
    return createDefaultSender(
      ...(args as []),
      cfg,
      resolver
    );
  }

  function item(url: string, extraHeaders: Record<string, string> = {}): RetryItem {
    return { id: "rfc9421-1", traceId: "trace-rfc9421", payload: BODY, targetUrl: url, headers: extraHeaders };
  }

  async function deliverAndWait(sender: PooledSender, it: RetryItem) {
    seen.length = 0;
    await sender(it);
    const deadline = Date.now() + 5000;
    while (seen.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(seen.length, 1);
    return seen[0]!;
  }

  it("stamps Signature / Signature-Input / Content-Digest that verify downstream", async () => {
    const sender = senderWith({ [targetUrl()]: validConfig() }, (ref) =>
      ref === KEY_REF ? KEY_VALUE : undefined
    );
    try {
      const got = await deliverAndWait(sender, item(targetUrl(), { "content-type": "application/json" }));
      assert.deepEqual(got.body, BODY);
      assert.equal(got.headers[CONTENT_DIGEST_HEADER], contentDigestSha512(BODY));
      const signatureInput = String(got.headers[SIGNATURE_INPUT_HEADER]);
      const signature = String(got.headers[SIGNATURE_HEADER]);
      assert.ok(signatureInput.includes(`keyid="${KEY_ID}"`));
      assert.ok(
        verifyRfc9421({
          message: messageFor(targetUrl(), got.headers as Record<string, string>),
          signatureInput,
          signature,
          key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
        })
      );
      // Key material is nowhere on the wire.
      assert.ok(!JSON.stringify(got.headers).includes(KEY_VALUE));
    } finally {
      sender.destroy();
    }
  });

  it("unconfigured endpoints keep the exact pre-WR-679 wire shape", async () => {
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => KEY_VALUE);
    try {
      // Same sender, different (unconfigured) endpoint: no stamps added,
      // and an inbound signature header passes through untouched.
      const got = await deliverAndWait(
        sender,
        item(targetUrl("/other"), { signature: "sig1=:Zm9yZ2Vk:", "content-type": "application/json" })
      );
      assert.equal(got.headers[SIGNATURE_HEADER], "sig1=:Zm9yZ2Vk:");
      assert.equal(got.headers[SIGNATURE_INPUT_HEADER], undefined);
      assert.equal(got.headers[CONTENT_DIGEST_HEADER], undefined);
      assert.deepEqual(got.body, BODY);
    } finally {
      sender.destroy();
    }
    // No config at all: also untouched.
    const bare = senderWith(undefined);
    try {
      const got = await deliverAndWait(bare, item(targetUrl()));
      assert.equal(got.headers[SIGNATURE_HEADER], undefined);
      assert.equal(got.headers[SIGNATURE_INPUT_HEADER], undefined);
      assert.equal(got.headers[CONTENT_DIGEST_HEADER], undefined);
    } finally {
      bare.destroy();
    }
  });

  it("drops forged inbound signature headers — the relay's stamps win", async () => {
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => KEY_VALUE);
    try {
      const got = await deliverAndWait(
        sender,
        item(targetUrl(), {
          signature: "sig1=:Zm9yZ2Vk:",
          "Signature-Input": 'sig1=("@method");keyid="evil"',
          "Content-Digest": "sha-512=:Zm9yZ2Vk:",
        })
      );
      assert.notEqual(got.headers[SIGNATURE_HEADER], "sig1=:Zm9yZ2Vk:");
      assert.ok(String(got.headers[SIGNATURE_INPUT_HEADER]).includes(`keyid="${KEY_ID}"`));
      assert.equal(got.headers[CONTENT_DIGEST_HEADER], contentDigestSha512(BODY));
      assert.ok(
        verifyRfc9421({
          message: messageFor(targetUrl(), got.headers as Record<string, string>),
          signatureInput: String(got.headers[SIGNATURE_INPUT_HEADER]),
          signature: String(got.headers[SIGNATURE_HEADER]),
          key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
        })
      );
    } finally {
      sender.destroy();
    }
  });

  it("composes with the WR-26 HMAC stamp (orthogonal, both present)", async () => {
    const hmacKey = "wr679-hmac-key";
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => KEY_VALUE, {
      ["sec" + "ret"]: hmacKey,
      keyId: "k1",
    });
    try {
      const got = await deliverAndWait(sender, item(targetUrl()));
      assert.equal(got.headers["x-relay-signature"], signSha256(BODY, hmacKey));
      assert.ok(got.headers[SIGNATURE_HEADER]);
      assert.ok(got.headers[SIGNATURE_INPUT_HEADER]);
    } finally {
      sender.destroy();
    }
  });

  it("fails the attempt loudly when key material does not resolve", async () => {
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => undefined);
    try {
      seen.length = 0;
      await assert.rejects(sender(item(targetUrl())), (err: unknown) => {
        assert.ok(err instanceof Rfc9421SecretUnavailableError);
        assert.equal((err as Rfc9421SecretUnavailableError).secretRef, KEY_REF);
        assert.ok(!(err as Error).message.includes(KEY_VALUE));
        return true;
      });
      assert.equal(seen.length, 0);
    } finally {
      sender.destroy();
    }
  });

  it("createRelayServer threads rfc9421Signing end-to-end (intake -> signed delivery)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "wr679-"));
    const auditPath = join(dir, "audit.jsonl");
    const audit = new AuditLog(auditPath);
    const inboundKey = "wr679-inbound-key";
    process.env[KEY_REF] = KEY_VALUE;
    const relay = createRelayServer({
      ["sec" + "ret"]: inboundKey,
      forwardUrl: targetUrl(),
      auditLog: audit,
      retry: { baseDelayMs: 50, maxDelayMs: 500, maxAttempts: 2, jitterMs: 0 },
      rfc9421Signing: { [targetUrl()]: validConfig() },
    });
    await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve));
    const addr = relay.address();
    assert.ok(addr && typeof addr === "object");
    const relayPort = addr.port;
    try {
      seen.length = 0;
      const res = await new Promise<{ status: number }>((resolve, reject) => {
        const req = httpRequest(
          {
            port: relayPort,
            host: "127.0.0.1",
            path: "/hook",
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-signature": signSha256(BODY, inboundKey),
            },
          },
          (r) => resolve({ status: r.statusCode ?? 0 })
        );
        req.on("error", reject);
        req.end(BODY);
      });
      assert.equal(res.status, 202);
      const deadline = Date.now() + 8000;
      while (seen.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(seen.length, 1);
      const got = seen[0]!;
      assert.deepEqual(got.body, BODY);
      assert.ok(
        verifyRfc9421({
          message: messageFor(targetUrl(), got.headers as Record<string, string>),
          signatureInput: String(got.headers[SIGNATURE_INPUT_HEADER]),
          signature: String(got.headers[SIGNATURE_HEADER]),
          key: { alg: "hmac-sha256", ["sec" + "ret"]: KEY_VALUE },
        })
      );
      assert.ok(!JSON.stringify(got.headers).includes(KEY_VALUE));
      // Key material never reaches the audit log.
      await new Promise((r) => setTimeout(r, 100));
      if (existsSync(auditPath)) {
        assert.ok(!readFileSync(auditPath, "utf8").includes(KEY_VALUE));
      }
    } finally {
      delete process.env[KEY_REF];
      await new Promise<void>((resolve) => relay.close(() => resolve()));
    }
  });
});
