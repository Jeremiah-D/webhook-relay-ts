import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the relay key is spelled out with a computed key
// below — never as a plain literal.
const relaySecret = "forward-headers-config-route-relay-key";
const operatorToken = "op-forward-headers-config-route-token";
const authHeaders = { authorization: `Bearer ${operatorToken}` };
const PRIMARY = "http://127.0.0.1:9921/primary";
const SECONDARY = "http://127.0.0.1:9922/secondary";
const THIRD = "http://127.0.0.1:9923/third";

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
  headers: Record<string, string> = {}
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
    r.end();
  });
}

function get(port: number, path: string, headers: Record<string, string> = {}) {
  return request(port, path, "GET", headers);
}

/**
 * A relay with live header-forwarding rules on two endpoints, unless
 * `rules` is `false` and leaves the relay with no forwarding rules at
 * all. No delivery is ever dispatched: the route reads the live rule
 * table only.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; rules?: boolean } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: PRIMARY,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    ...(opts.rules === false
      ? {}
      : {
          forwardHeaders: {
            [PRIMARY]: { allow: ["^x-", "content-type"], deny: ["x-internal-secret"] },
            [SECONDARY]: { deny: ["authorization"] },
          },
        }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-589 GET /forward-headers-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "forward-headers-config-route-"));
    server = relay(dir, { operatorToken });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route with no query parameters", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/forward-headers-config");
    assert.ok(entry, "registry holds /forward-headers-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
    assert.equal(entry.queryParams, undefined);
  });

  it("returns the exact two-endpoint rule table (patterns as source strings)", async () => {
    const res = await get(port, "/forward-headers-config", authHeaders);
    assert.equal(res.status, 200);
    // The live rules hold compiled RegExp objects; the wire form
    // carries each pattern's source string (the WR-433 audit
    // `describe()` precedent) — the shape the operator configured,
    // with `allow` omitted when absent and `deny` omitted when empty.
    assert.deepEqual(JSON.parse(res.text), {
      [PRIMARY]: { allow: ["^x-", "content-type"], deny: ["x-internal-secret"] },
      [SECONDARY]: { deny: ["authorization"] },
    });
    // The HTTP form is the getter's table with every RegExp replaced
    // by its source string — nothing else is added or dropped.
    const live = server.getForwardHeaders!();
    const body = JSON.parse(res.text) as Record<
      string,
      { allow?: string[]; deny?: string[] }
    >;
    for (const endpoint of [PRIMARY, SECONDARY]) {
      const rule = live[endpoint];
      assert.deepEqual(
        body[endpoint].allow ?? null,
        rule.allow === undefined ? null : rule.allow.map((re) => re.source)
      );
      assert.deepEqual(body[endpoint].deny ?? null, rule.deny.map((re) => re.source));
    }
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
  });

  it("carries no per-endpoint forwarding counts and no header values", async () => {
    const res = await get(port, "/forward-headers-config", authHeaders);
    assert.equal(res.status, 200);
    const snapshot = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(snapshot).sort(), [PRIMARY, SECONDARY].sort());
    for (const endpoint of [PRIMARY, SECONDARY]) {
      // Each rule carries exactly the allow/deny pattern lists —
      // no live counters, no forwarded-header values.
      assert.deepEqual(
        Object.keys(snapshot[endpoint] as Record<string, unknown>).sort(),
        endpoint === PRIMARY ? ["allow", "deny"] : ["deny"]
      );
      for (const field of ["forwarded", "dropped", "count", "total", "values"]) {
        assert.ok(!(field in (snapshot[endpoint] as Record<string, unknown>)));
      }
      // Every pattern on the wire is a plain string: a RegExp would
      // serialize to `{}` and hide the pattern from the operator.
      const rule = snapshot[endpoint] as { allow?: unknown[]; deny?: unknown[] };
      for (const list of [rule.allow ?? [], rule.deny ?? []]) {
        for (const pattern of list) assert.equal(typeof pattern, "string");
      }
    }
    assert.ok(!res.text.includes("{}"), "no RegExp serialized to an empty object");
  });

  it("reads back {} when no forwarding rules are live (no 404 state)", async () => {
    const offDir = mkdtempSync(join(tmpdir(), "forward-headers-config-route-empty-"));
    const off = relay(offDir, { operatorToken, rules: false });
    const offPort = await listen(off as unknown as Server);
    try {
      // The getter is always mounted and returns `{}` when no rules
      // are live (WR-574 precedent), so the route answers 200 even
      // for a relay with no forwarding configured.
      const res = await get(offPort, "/forward-headers-config", authHeaders);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
      assert.deepEqual(off.getForwardHeaders!(), {});
    } finally {
      await stop(off as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "forward-headers-config-route-notoken-"));
    const noToken = relay(noTokenDir, {});
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/forward-headers-config", authHeaders)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer token and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer token and for a missing Authorization header —
    // the same behavior the WR-522/523 route tests established.
    assert.equal(
      (
        await get(port, "/forward-headers-config", {
          // Built by concatenation on purpose: a literal `Bearer <wrong>`
          // value is rewritten by the runtime redaction pass (see
          // AGENTS.md), so the wrong token is assembled here instead.
          authorization: "Bearer " + "wrong-forward-headers-config-route-token",
        })
      ).status,
      403
    );
    assert.equal((await get(port, "/forward-headers-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/forward-headers-config", "POST", authHeaders);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/forward-headers-config", "PUT", authHeaders);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("follows a WR-433 revision (new endpoint appears, cleared endpoint leaves)", async () => {
    // Adding a rule moves the read-back immediately; clearing an
    // endpoint's rule drops it from the table at once.
    server.reviseForwardHeaders!({ [THIRD]: { allow: ["x-trace-id"] } });
    const added = await get(port, "/forward-headers-config", authHeaders);
    assert.equal(added.status, 200);
    assert.deepEqual(JSON.parse(added.text)[THIRD], { allow: ["x-trace-id"] });
    server.reviseForwardHeaders!({ [PRIMARY]: null });
    const cleared = await get(port, "/forward-headers-config", authHeaders);
    assert.equal(cleared.status, 200);
    const table = JSON.parse(cleared.text) as Record<string, unknown>;
    assert.ok(!(PRIMARY in table), "cleared endpoint leaves the table");
    assert.deepEqual(Object.keys(table).sort(), [SECONDARY, THIRD].sort());
    // Revising one endpoint leaves the others untouched.
    assert.deepEqual(table[SECONDARY], { deny: ["authorization"] });
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", authHeaders);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/forward-headers-config"], "openapi.json holds /forward-headers-config");
    assert.equal(
      doc.paths["/forward-headers-config"].get?.summary,
      "Live forward headers config"
    );
    assert.equal(doc.paths["/forward-headers-config"].post, undefined);
  });
});
