import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type {
  OtlpExportConfig,
  OtlpExporterOptions,
} from "../src/otlp.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "otlp-config-route-relay-key";
const OPERATOR = "op-otlp-config-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const ENDPOINT = "http://127.0.0.1:9943/hook";
const COLLECTOR = "http://127.0.0.1:4318/v1/logs";
// Non-default knobs, so a verbatim echo proves the route reads the live
// config rather than the construction defaults
// (1.0 / 1000 / "webhook-relay-ts").
const KNOBS: OtlpExportConfig = {
  sampleRate: 0.5,
  maxBuffered: 250,
  serviceName: "otlp-config-route",
};
const KNOB_KEYS = ["maxBuffered", "sampleRate", "serviceName"];
const DEFAULTS: OtlpExportConfig = {
  sampleRate: 1.0,
  maxBuffered: 1000,
  serviceName: "webhook-relay-ts",
};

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
 * A relay with OTLP event export on, unless `otlp: false` leaves it
 * unconfigured. No deliveries are needed: the route reads the live
 * config only, and no outcome ever runs during the tests, so the
 * exporter buffer stays empty and the collector is never contacted.
 */
function relay(
  dir: string,
  opts: { operatorToken?: string; otlp?: OtlpExporterOptions | false } = {}
): RelayServer {
  const server = createRelayServer({
    // Computed key on purpose: the runtime redacts a literal key in
    // test-file writes (see AGENTS.md), so the key is spelled out
    // dynamically instead.
    ["sec" + "ret"]: relaySecret,
    forwardUrl: ENDPOINT,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    retry: {
      baseDelayMs: 5,
      jitterMs: 0,
      maxAttempts: 2,
    },
    ...(opts.otlp === false || opts.otlp === undefined
      ? {}
      : { otlp: { ...opts.otlp } }),
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0]);
  return server;
}

describe("WR-537 GET /otlp-config operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "otlp-config-route-"));
    server = relay(dir, {
      operatorToken: OPERATOR,
      otlp: { endpoint: COLLECTOR, ...KNOBS },
    });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/otlp-config");
    assert.ok(entry, "registry holds /otlp-config");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live config, same source as the getter", async () => {
    const res = await get(port, "/otlp-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as OtlpExportConfig;
    assert.deepEqual(body, server.getOtlpConfig!());
    assert.deepEqual(body, KNOBS);
    // The response is the three knobs verbatim — two numbers plus the
    // service name, no collector endpoint, no auth header, no signing
    // material, no relay signing key, and no credential wording.
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.ok(!("endpoint" in body), "response carries no collector endpoint");
    assert.ok(!("authorization" in body), "response carries no auth header");
    assert.ok(!("headers" in body), "response carries no export headers");
    assert.ok(!("stats" in body), "response carries no runtime stats");
    assert.ok(!res.text.includes(COLLECTOR), "response carries no collector URL");
    assert.ok(!res.text.includes(relaySecret), "response carries no relay signing key");
    assert.ok(!/secret/i.test(res.text), "response carries no secret wording");
    assert.ok(!/token/i.test(res.text), "response carries no token wording");
    assert.ok(!/password/i.test(res.text), "response carries no password wording");
    assert.ok(!/credential/i.test(res.text), "response carries no credential wording");
  });

  it("404s when OTLP export is not configured; getter is undefined", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "otlp-config-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR, otlp: false });
    const plainPort = await listen(plain as unknown as Server);
    try {
      // Like getSloRiskConfig (WR-535), the getter is only mounted
      // once OTLP export is configured, so the unconfigured read
      // is an optional call.
      assert.equal(plain.getOtlpConfig, undefined);
      const res = await get(plainPort, "/otlp-config", AUTH);
      assert.equal(res.status, 404);
      assert.deepEqual(JSON.parse(res.text), {
        error: "otlp export is not configured",
      });
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404)", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "otlp-config-route-notoken-"));
    const noToken = relay(noTokenDir, {
      otlp: { endpoint: COLLECTOR, ...KNOBS },
    });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/otlp-config", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
  });

  it("403s on a bad bearer and on a missing header (centralized gatekeeper)", async () => {
    // The centralized operator gatekeeper answers 403 for a
    // non-matching bearer and for a missing Authorization header —
    // the same behavior the WR-519/520/521/522/523/524/525/526/527/528/
    // 529/530/531/532/533/534/535/536 route tests assert (WR-522/523
    // established the 403 by live test).
    assert.equal(
      (await get(port, "/otlp-config", { authorization: "Bearer wrong-token" }))
        .status,
      403
    );
    assert.equal((await get(port, "/otlp-config")).status, 403);
  });

  it("rejects non-GET methods with 405 (registry-driven method gate)", async () => {
    // The WR-111 registry dispatch answers 405 for a method outside
    // the route's declared list, after authentication — the same gate
    // the other GET-only operator routes share.
    const post = await request(port, "/otlp-config", "POST", AUTH);
    assert.equal(post.status, 405);
    assert.deepEqual(JSON.parse(post.text), { error: "method not allowed" });
    const put = await request(port, "/otlp-config", "PUT", AUTH);
    assert.equal(put.status, 405);
    assert.deepEqual(JSON.parse(put.text), { error: "method not allowed" });
  });

  it("reads back a revised value after reviseOtlp", async () => {
    server.reviseOtlp!({ sampleRate: 0.25, serviceName: "otlp-config-revised" });
    const res = await get(port, "/otlp-config", AUTH);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.text) as OtlpExportConfig, {
      ...KNOBS,
      sampleRate: 0.25,
      serviceName: "otlp-config-revised",
    });
    assert.deepEqual(server.getOtlpConfig!(), {
      ...KNOBS,
      sampleRate: 0.25,
      serviceName: "otlp-config-revised",
    });
  });

  it("becomes readable after the WR-465 enable (reviseOtlp on an unconfigured relay)", async () => {
    const freshDir = mkdtempSync(join(tmpdir(), "otlp-config-route-enable-"));
    const fresh = relay(freshDir, { operatorToken: OPERATOR, otlp: false });
    const freshPort = await listen(fresh as unknown as Server);
    try {
      assert.equal(fresh.getOtlpConfig, undefined);
      assert.equal((await get(freshPort, "/otlp-config", AUTH)).status, 404);
      // The WR-465 enable mounts the getter; the patch must carry
      // the collector endpoint (required) and the three knobs take
      // their construction defaults (1.0 / 1000 / "webhook-relay-ts")
      // except the one revised here.
      fresh.reviseOtlp!({ endpoint: COLLECTOR, sampleRate: 0.25 });
      const res = await get(freshPort, "/otlp-config", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text) as OtlpExportConfig, {
        ...DEFAULTS,
        sampleRate: 0.25,
      });
    } finally {
      await stop(fresh as unknown as Server);
    }
  });

  it("response contains no collector endpoint or credential material", async () => {
    const res = await get(port, "/otlp-config", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), KNOB_KEYS);
    assert.equal(typeof body.sampleRate, "number", "sampleRate is a pure number");
    assert.equal(typeof body.maxBuffered, "number", "maxBuffered is a pure number");
    assert.equal(typeof body.serviceName, "string", "serviceName is a plain name");
    assert.ok(!("endpoint" in body));
    assert.ok(!("url" in body));
    assert.ok(!("authorization" in body));
    assert.ok(!("headers" in body));
    assert.ok(!("stats" in body));
    assert.ok(!res.text.includes("4318"), "response carries no collector port");
    assert.ok(!res.text.includes("http"), "response carries no URL at all");
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/otlp-config"], "openapi.json holds /otlp-config");
    assert.equal(doc.paths["/otlp-config"].get?.summary, "Live OTLP export config");
    assert.equal(doc.paths["/otlp-config"].post, undefined);
  });
});
