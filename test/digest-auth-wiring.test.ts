import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDefaultSender, createRelayServer, type PooledSender } from "../src/server.ts";
import { HttpDeliveryError } from "../src/failure.ts";
import type { DigestAuthConfig } from "../src/digest-auth.ts";
import { signSha256 } from "../src/verify.ts";
import { AuditLog } from "../src/audit.ts";
import type { RetryItem } from "../src/retry.ts";

// WR-680: outbound HTTP Digest auth wiring — the per-endpoint
// `digestAuth` record drives the default sender's 401-challenge
// resend loop. The password below is test-only; config carries only
// the reference, resolved through an injected resolver or the env.
const testUsername = "relay-user";
const testPassword = "wr680-test-password-value";
const passRef = "WR680_TEST_DIGEST_PASSWORD";
const testRealm = "downstream.example";
const BODY = Buffer.from(JSON.stringify({ event: "digest.probe", amount_cents: 4200 }));

function validConfig(overrides?: Partial<DigestAuthConfig>): DigestAuthConfig {
  return {
    username: testUsername,
    passwordSecretRef: passRef,
    cnonceGenerator: () => "0a4f113b",
    ...overrides,
  };
}

/** Parse an `Authorization: Digest ...` header into its parameters. */
function digestParams(header: string): Record<string, string> {
  const params = header.replace(/^Digest\s+/i, "");
  const out: Record<string, string> = {};
  for (const part of params.split(/,(?=(?:[^"]|"[^"]*")*$)/)) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    out[part.slice(0, eq).trim()] = part
      .slice(eq + 1)
      .trim()
      .replace(/^"|"$/g, "");
  }
  return out;
}

/**
 * The downstream's independent verification: recompute the RFC 7616
 * response from the known password and compare — deliberately not
 * using the relay's own digest module, so a wiring mistake (wrong
 * uri, method, nc, cnonce) fails here the way a real downstream
 * would reject it.
 */
function downstreamVerifies(
  authorization: string,
  method: string,
  uri: string
): boolean {
  const p = digestParams(authorization);
  const alg = (p.algorithm ?? "MD5").toUpperCase();
  const hash = (input: string) =>
    createHash(alg === "SHA-256" ? "sha256" : "md5").update(input, "utf8").digest("hex");
  const ha1 = hash(`${p.username}:${p.realm}:${testPassword}`);
  const ha2 = hash(`${method}:${uri}`);
  const expected =
    p.qop === undefined
      ? hash(`${ha1}:${p.nonce}:${ha2}`)
      : hash(`${ha1}:${p.nonce}:${p.nc}:${p.cnonce}:${p.qop}:${ha2}`);
  return p.username === testUsername && p.uri === uri && p.response === expected;
}

interface SeenRequest {
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}

describe("WR-680 digest auth wiring", () => {
  let stub: Server;
  let stubPort: number;
  const seen: SeenRequest[] = [];
  // Programmable downstream: returns [status, extraHeaders].
  let handler: (req: SeenRequest, count: number) => [number, Record<string, string>] =
    () => [200, {}];

  before(async () => {
    stub = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const entry: SeenRequest = {
          url: req.url ?? "",
          headers: { ...req.headers },
          body: Buffer.concat(chunks),
        };
        seen.push(entry);
        const [status, headers] = handler(entry, seen.length);
        res.writeHead(status, headers).end(status === 200 ? "ok" : "no");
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
    cfg: Record<string, DigestAuthConfig> | undefined,
    resolver?: (ref: string) => string | undefined
  ): PooledSender {
    // digestAuth / digestAuthSecretResolver are appended after
    // rfc9421Signing (slot 57) and its resolver (slot 58).
    const args: unknown[] = Array(58).fill(undefined);
    args[1] = false; // keepAlive off
    return createDefaultSender(...(args as []), cfg, resolver);
  }

  function item(url: string, extraHeaders: Record<string, string> = {}): RetryItem {
    return {
      id: "digest-680-1",
      traceId: "trace-digest-680",
      payload: BODY,
      targetUrl: url,
      headers: { "content-type": "application/json", ...extraHeaders },
    };
  }

  const challenge = (nonce: string, extra = "") =>
    `Digest realm="${testRealm}", nonce="${nonce}", algorithm=SHA-256, qop="auth", opaque="opaque-1"${extra}`;

  it("answers a 401 Digest challenge with a resend the downstream verifies", async () => {
    seen.length = 0;
    handler = (req) => {
      const auth = req.headers.authorization;
      if (typeof auth !== "string") {
        return [401, { "www-authenticate": challenge("nonce-aaa") }];
      }
      return downstreamVerifies(auth, "POST", "/hook?tenant=1") ? [200, {}] : [403, {}];
    };
    // Per-config resolver wins over the sender-level one (which
    // would resolve nothing) — both are exercised here.
    const sender = senderWith(
      {
        [targetUrl("/hook?tenant=1")]: validConfig({
          passwordResolver: (ref) => (ref === passRef ? testPassword : undefined),
        }),
      },
      () => undefined
    );
    try {
      const res = await sender(item(targetUrl("/hook?tenant=1")));
      assert.equal(res?.statusCode, 200);
      assert.equal(seen.length, 2);
      // First request goes out normally: no Authorization at all.
      assert.equal(seen[0]!.headers.authorization, undefined);
      assert.deepEqual(seen[0]!.body, BODY);
      // Resend carries the Digest answer over the same body/uri.
      const auth = String(seen[1]!.headers.authorization);
      assert.ok(auth.startsWith("Digest "));
      assert.ok(downstreamVerifies(auth, "POST", "/hook?tenant=1"));
      const p = digestParams(auth);
      assert.equal(p.realm, testRealm);
      assert.equal(p.nonce, "nonce-aaa");
      assert.equal(p.opaque, "opaque-1");
      assert.equal(p.nc, "00000001");
      assert.deepEqual(seen[1]!.body, BODY);
      // The password itself is nowhere on the wire.
      assert.ok(!JSON.stringify(seen.map((s) => s.headers)).includes(testPassword));
    } finally {
      sender.destroy();
    }
  });

  it("re-authenticates once on stale=true against the fresh nonce", async () => {
    seen.length = 0;
    handler = (req, count) => {
      const auth = req.headers.authorization;
      if (typeof auth !== "string") {
        return [401, { "www-authenticate": challenge("nonce-old") }];
      }
      if (count === 2) {
        // The nonce rotated under us: stale, with a fresh nonce.
        return [401, { "www-authenticate": challenge("nonce-new", ", stale=true") }];
      }
      return downstreamVerifies(auth, "POST", "/hook") ? [200, {}] : [403, {}];
    };
    const sender = senderWith({ [targetUrl()]: validConfig() }, (ref) =>
      ref === passRef ? testPassword : undefined
    );
    try {
      const res = await sender(item(targetUrl()));
      assert.equal(res?.statusCode, 200);
      assert.equal(seen.length, 3);
      const first = digestParams(String(seen[1]!.headers.authorization));
      const second = digestParams(String(seen[2]!.headers.authorization));
      assert.equal(first.nonce, "nonce-old");
      assert.equal(first.nc, "00000001");
      // Fresh nonce, fresh counter — never the old nonce's count.
      assert.equal(second.nonce, "nonce-new");
      assert.equal(second.nc, "00000001");
      assert.ok(downstreamVerifies(String(seen[2]!.headers.authorization), "POST", "/hook"));
    } finally {
      sender.destroy();
    }
  });

  it("keeps nonce-count discipline across deliveries in one session", async () => {
    seen.length = 0;
    handler = (req) => {
      const auth = req.headers.authorization;
      if (typeof auth !== "string") {
        return [401, { "www-authenticate": challenge("nonce-shared") }];
      }
      return downstreamVerifies(auth, "POST", "/hook") ? [200, {}] : [403, {}];
    };
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => testPassword);
    try {
      await sender(item(targetUrl()));
      await sender(item(targetUrl()));
      assert.equal(seen.length, 4);
      // Same nonce across deliveries: the session counter advances.
      assert.equal(digestParams(String(seen[1]!.headers.authorization)).nc, "00000001");
      assert.equal(digestParams(String(seen[3]!.headers.authorization)).nc, "00000002");
    } finally {
      sender.destroy();
    }
  });

  it("returns a second non-stale 401 as-is for delivery-layer classification", async () => {
    seen.length = 0;
    handler = () => [401, { "www-authenticate": challenge("nonce-nope") }];
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => testPassword);
    try {
      await assert.rejects(sender(item(targetUrl())), (err: unknown) => {
        assert.ok(err instanceof HttpDeliveryError);
        assert.equal((err as HttpDeliveryError).statusCode, 401);
        assert.ok(!(err as Error).message.includes(testPassword));
        return true;
      });
      // Plain + one authenticated resend, then it stops.
      assert.equal(seen.length, 2);
    } finally {
      sender.destroy();
    }
  });

  it("returns non-Digest and unsupported-challenge 401s as-is, no resend", async () => {
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => testPassword);
    try {
      seen.length = 0;
      handler = () => [401, { "www-authenticate": `Basic realm="${testRealm}"` }];
      await assert.rejects(sender(item(targetUrl())), (err: unknown) => {
        assert.ok(err instanceof HttpDeliveryError);
        assert.equal((err as HttpDeliveryError).statusCode, 401);
        return true;
      });
      assert.equal(seen.length, 1);

      // auth-int only: fail-closed module boundary, 401 stands.
      seen.length = 0;
      handler = () => [
        401,
        {
          "www-authenticate":
            `Digest realm="${testRealm}", nonce="n1", algorithm=MD5, qop="auth-int"`,
        },
      ];
      await assert.rejects(sender(item(targetUrl())), (err: unknown) => {
        assert.ok(err instanceof HttpDeliveryError);
        assert.equal((err as HttpDeliveryError).statusCode, 401);
        return true;
      });
      assert.equal(seen.length, 1);
    } finally {
      sender.destroy();
    }
  });

  it("unconfigured endpoints keep the exact pre-WR-680 behavior", async () => {
    // Configured for /hook only; /other challenges but is not opted in.
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => testPassword);
    try {
      seen.length = 0;
      handler = () => [401, { "www-authenticate": challenge("nonce-other") }];
      await assert.rejects(sender(item(targetUrl("/other"))), (err: unknown) => {
        assert.ok(err instanceof HttpDeliveryError);
        assert.equal((err as HttpDeliveryError).statusCode, 401);
        return true;
      });
      assert.equal(seen.length, 1);
      assert.equal(seen[0]!.headers.authorization, undefined);

      // Passthrough authorization on an unconfigured endpoint is
      // untouched, exactly as before.
      seen.length = 0;
      handler = () => [200, {}];
      await sender(item(targetUrl("/other"), { authorization: "Bearer passthrough" }));
      assert.equal(seen.length, 1);
      assert.equal(seen[0]!.headers.authorization, "Bearer passthrough");
    } finally {
      sender.destroy();
    }
    // No config at all: also untouched.
    const bare = senderWith(undefined);
    try {
      seen.length = 0;
      handler = () => [200, {}];
      await bare(item(targetUrl()));
      assert.equal(seen.length, 1);
      assert.equal(seen[0]!.headers.authorization, undefined);
    } finally {
      bare.destroy();
    }
  });

  it("strips a forged inbound authorization on a configured endpoint", async () => {
    seen.length = 0;
    handler = (req) => {
      const auth = req.headers.authorization;
      if (typeof auth !== "string") {
        return [401, { "www-authenticate": challenge("nonce-forge") }];
      }
      return downstreamVerifies(auth, "POST", "/hook") ? [200, {}] : [403, {}];
    };
    const sender = senderWith({ [targetUrl()]: validConfig() }, () => testPassword);
    try {
      const res = await sender(
        item(targetUrl(), { authorization: 'Digest username="evil", response="forged"' })
      );
      assert.equal(res?.statusCode, 200);
      assert.equal(seen.length, 2);
      // Neither the plain request nor the resend carries the forgery.
      assert.equal(seen[0]!.headers.authorization, undefined);
      assert.ok(!String(seen[1]!.headers.authorization).includes("evil"));
      assert.ok(downstreamVerifies(String(seen[1]!.headers.authorization), "POST", "/hook"));
    } finally {
      sender.destroy();
    }
  });

  it("rejects bad config at sender construction and at registration", () => {
    const badRecords: Array<[string, unknown]> = [
      ["not a record", "nope"],
      ["array record", []],
      ["empty endpoint key", { "": validConfig() }],
      ["empty username", { "http://x/hook": validConfig({ username: "" }) }],
      ["empty passwordSecretRef", { "http://x/hook": validConfig({ passwordSecretRef: "" }) }],
      ["non-object entry", { "http://x/hook": "nope" }],
      [
        "non-function resolver",
        { "http://x/hook": validConfig({ passwordResolver: "nope" as never }) },
      ],
    ];
    for (const [name, record] of badRecords) {
      assert.throws(
        () => senderWith(record as Record<string, DigestAuthConfig>, () => testPassword),
        RangeError,
        `sender: ${name}`
      );
      assert.throws(
        () =>
          createRelayServer({
            ["sec" + "ret"]: "wr680-inbound-key",
            forwardUrl: "http://127.0.0.1:9/hook",
            digestAuth: record as Record<string, DigestAuthConfig>,
            digestAuthSecretResolver: () => testPassword,
          }),
        RangeError,
        `relay: ${name}`
      );
    }
  });

  it("rejects an unresolvable passwordSecretRef at startup, naming only the ref", () => {
    delete process.env[passRef];
    // Sender construction, env-backed default resolver.
    assert.throws(
      () => senderWith({ "http://x/hook": validConfig() }),
      (err: unknown) => {
        assert.ok(err instanceof RangeError);
        assert.ok((err as Error).message.includes(passRef));
        assert.ok(!(err as Error).message.includes(testPassword));
        return true;
      }
    );
    // Relay registration, even though the default sender would also
    // catch it — registration is the gate.
    assert.throws(
      () =>
        createRelayServer({
          ["sec" + "ret"]: "wr680-inbound-key",
          forwardUrl: targetUrl(),
          digestAuth: { [targetUrl()]: validConfig() },
        }),
      (err: unknown) => {
        assert.ok(err instanceof RangeError);
        assert.ok((err as Error).message.includes(passRef));
        assert.ok(!(err as Error).message.includes(testPassword));
        return true;
      }
    );
    // A sender-level resolver that resolves nothing fails the same way.
    assert.throws(
      () => senderWith({ "http://x/hook": validConfig() }, () => undefined),
      RangeError
    );
  });

  it("createRelayServer threads digestAuth end-to-end (intake -> authenticated delivery)", async () => {
    seen.length = 0;
    handler = (req) => {
      const auth = req.headers.authorization;
      if (typeof auth !== "string") {
        return [401, { "www-authenticate": challenge("nonce-e2e") }];
      }
      return downstreamVerifies(auth, "POST", "/hook") ? [200, {}] : [403, {}];
    };
    const dir = mkdtempSync(join(tmpdir(), "wr680-"));
    const auditPath = join(dir, "audit.jsonl");
    const audit = new AuditLog(auditPath);
    const inboundKey = "wr680-inbound-key";
    process.env[passRef] = testPassword;
    const relay = createRelayServer({
      ["sec" + "ret"]: inboundKey,
      forwardUrl: targetUrl(),
      auditLog: audit,
      retry: { baseDelayMs: 50, maxDelayMs: 500, maxAttempts: 2, jitterMs: 0 },
      digestAuth: { [targetUrl()]: validConfig() },
    });
    await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve));
    const addr = relay.address();
    assert.ok(addr && typeof addr === "object");
    const relayPort = addr.port;
    try {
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
      while (seen.length < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(seen.length, 2);
      assert.equal(seen[0]!.headers.authorization, undefined);
      assert.ok(downstreamVerifies(String(seen[1]!.headers.authorization), "POST", "/hook"));
      assert.ok(!JSON.stringify(seen.map((s) => s.headers)).includes(testPassword));
      // The password never reaches the audit log.
      await new Promise((r) => setTimeout(r, 150));
      if (existsSync(auditPath)) {
        assert.ok(!readFileSync(auditPath, "utf8").includes(testPassword));
      }
    } finally {
      delete process.env[passRef];
      await new Promise<void>((resolve) => relay.close(() => resolve()));
    }
  });
});
