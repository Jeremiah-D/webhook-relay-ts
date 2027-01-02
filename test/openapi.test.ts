import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OPERATOR_ROUTES,
  buildOpenApiDocument,
  findOperatorRoute,
  matchOperatorRoute,
  requiredScopeForMethod,
} from "../src/operator-routes.ts";
import { createRelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

const OPERATOR_TOKEN = "openapi-operator-token";

/**
 * WR-111: the operator API route registry, the OpenAPI 3.1 document it
 * generates, and the `/openapi.json` endpoint that serves it.
 *
 * The inline INVENTORY below is the snapshot: it pins the registry's
 * route list, so adding/removing/retargeting an operator route without
 * updating the registry (and this snapshot) fails loudly instead of
 * silently drifting the published spec.
 */
const INVENTORY: Array<[string, Array<"GET" | "POST" | "PUT" | "PATCH" | "DELETE">]> = [
  ["/dead-letter", ["GET"]],
  ["/dead-letter/export", ["GET"]],
  ["/dead-letter/stats", ["GET"]],
  ["/dead-letter/clusters", ["GET", "POST"]],
  ["/dead-letter/replay", ["POST"]],
  ["/dead-letter/replay/approve-request", ["POST"]],
  ["/dead-letter/{id}/replay", ["POST"]],
  ["/dead-letter/{id}/purge", ["POST"]],
  ["/dead-letter/auto-replay/status", ["GET"]],
  ["/dead-letter/auto-replay/pause", ["POST"]],
  ["/dead-letter/auto-replay/resume", ["POST"]],
  ["/dead-letter/auto-replay/trigger", ["POST"]],
  ["/audit", ["GET"]],
  ["/audit/verify", ["GET"]],
  ["/audit/prune", ["POST"]],
  ["/latency", ["GET"]],
  ["/maintenance/windows", ["GET", "POST", "PATCH", "DELETE"]],
  ["/maintenance/windows/clear", ["POST"]],
  ["/slo-risk", ["GET"]],
  ["/endpoint-health", ["GET"]],
  ["/quorum", ["GET"]],
  ["/quorum/stats", ["GET"]],
  ["/quorum-retention-config", ["GET"]],
  ["/geoip", ["GET"]],
  ["/audit-sink", ["GET"]],
  ["/syslog-sink", ["GET"]],
  ["/dns-pin", ["GET"]],
  ["/dns-pin/reset", ["POST"]],
  ["/deadletter-s3-sink", ["GET"]],
  ["/archive-s3-sink", ["GET"]],
  ["/escalation", ["GET"]],
  ["/escalation/stats", ["GET"]],
  ["/escalation/acknowledge", ["POST"]],
  ["/ordered", ["GET"]],
  ["/adaptive-backoff", ["GET"]],
  ["/adaptive-concurrency", ["GET"]],
  ["/adaptive-timeout", ["GET"]],
  ["/adaptive-max-delay", ["GET"]],
  ["/slow-start", ["GET"]],
  ["/slow-start-stats", ["GET"]],
  ["/slow-start/reset", ["POST"]],
  ["/delivery-deadline", ["GET"]],
  ["/error-budget", ["GET"]],
  ["/probe", ["GET"]],
  ["/probe-endpoints-config", ["GET"]],
  ["/weight-tuning", ["GET"]],
  ["/weight-tuning/retune", ["POST"]],
  ["/stale-pause", ["GET"]],
  ["/stale-pause-stats", ["GET"]],
  ["/stale-pause/sweep", ["POST"]],
  ["/auto-replay-schedule", ["GET"]],
  ["/replay-idempotency", ["GET"]],
  ["/replay-idempotency-stats", ["GET"]],
  ["/replay-idempotency/reset", ["POST"]],
  ["/replay-egress", ["GET"]],
  ["/slo-risk-config", ["GET"]],
  ["/endpoint-health-config", ["GET"]],
  ["/otlp-config", ["GET"]],
  ["/endpoint-auto-disable-config", ["GET"]],
  ["/batch-config", ["GET"]],
  ["/latency-config", ["GET"]],
  ["/latency-phases-config", ["GET"]],
  ["/latency-phases", ["GET"]],
  ["/max-followers-config", ["GET"]],
  ["/coalesce-stats", ["GET"]],
  ["/hedge-delay-config", ["GET"]],
  ["/inbound-tenant-rate-limit-config", ["GET"]],
  ["/tenant-rate-limit-config", ["GET"]],
  ["/tenant-rate-limit-stats", ["GET"]],
  ["/circuit-breaker-config", ["GET"]],
  ["/circuit-breaker-probe-config", ["GET"]],
  ["/outbound-signing-config", ["GET"]],
  ["/tenant-retry-budget-config", ["GET"]],
  ["/tenant-budget-config", ["GET"]],
  ["/tenant-concurrency-config", ["GET"]],
  ["/tenant-concurrency-stats", ["GET"]],
  ["/bulkhead-stats", ["GET"]],
  ["/scheduled-stats", ["GET"]],
  ["/lane-stats", ["GET"]],
  ["/tenant-retry-budget-stats", ["GET"]],
  ["/concurrency-stats", ["GET"]],
  ["/delivery-window-stats", ["GET"]],
  ["/durable-queue-stats", ["GET"]],
  ["/retry-budget-stats", ["GET"]],
  ["/otel-tracing-stats", ["GET"]],
  ["/queue-depth-stats", ["GET"]],
  ["/paused-endpoints", ["GET"]],
  ["/dry-run-endpoints", ["GET"]],
  ["/tenant-key-stats", ["GET"]],
  ["/tenant-key/rotate", ["POST"]],
  ["/bulkhead-rejections", ["GET"]],
  ["/source-baselines", ["GET"]],
  ["/chaos-stats", ["GET"]],
  ["/outbound-schema-stats", ["GET"]],
  ["/keepalive-pool-stats", ["GET"]],
  ["/secret-scan-patterns", ["GET"]],
  ["/http2-pool-stats", ["GET"]],
  ["/websocket-pool-stats", ["GET"]],
  ["/endpoint-bulkhead-config", ["GET"]],
  ["/endpoint-circuit-breaker-config", ["GET"]],
  ["/circuit-breakers-config", ["GET"]],
  ["/circuit-probes-config", ["GET"]],
  ["/endpoint-circuit-probe-config", ["GET"]],
  ["/endpoint-concurrency-config", ["GET"]],
  ["/endpoint-min-normal-share-config", ["GET"]],
  ["/min-normal-shares-config", ["GET"]],
  ["/endpoint-retry-budget-config", ["GET"]],
  ["/endpoint-retry-policy-config", ["GET"]],
  ["/endpoint-retry-policies-config", ["GET"]],
  ["/effective-retry-config", ["GET"]],
  ["/holiday-calendars-config", ["GET"]],
  ["/endpoint-holiday-calendar-config", ["GET"]],
  ["/endpoint-delivery-window-config", ["GET"]],
  ["/delivery-receipts-config", ["GET"]],
  ["/global-rate-limit-stats", ["GET"]],
  ["/global-concurrency-stats", ["GET"]],
  ["/urgent-rate-config", ["GET"]],
  ["/urgent-stats", ["GET"]],
  ["/delivery-stats", ["GET"]],
  ["/tenant-budget-stats", ["GET"]],
  ["/otlp-stats", ["GET"]],
  ["/endpoint-dependency-stats", ["GET"]],
  ["/weighted-stats", ["GET"]],
  ["/consistent-hash-stats", ["GET"]],
  ["/adaptive-timeout-stats", ["GET"]],
  ["/adaptive-timeout/reset", ["POST"]],
  ["/adaptive-max-delay-stats", ["GET"]],
  ["/adaptive-max-delay/reset", ["POST"]],
  ["/adaptive-concurrency-stats", ["GET"]],
  ["/adaptive-concurrency/reset", ["POST"]],
  ["/adaptive-backoff-stats", ["GET"]],
  ["/adaptive-backoff/reset", ["POST"]],
  ["/shadow-stats", ["GET"]],
  ["/dry-run-stats", ["GET"]],
  ["/failover-stats", ["GET"]],
  ["/batch-stats", ["GET"]],
  ["/batch/flush", ["POST"]],
  ["/circuit-stats", ["GET"]],
  ["/circuit-breaker/reset", ["POST"]],
  ["/endpoint-disable-stats", ["GET"]],
  ["/max-body-bytes-config", ["GET"]],
  ["/max-json-depth-config", ["GET"]],
  ["/forward-headers-config", ["GET"]],
  ["/operator-rate-limit-stats", ["GET"]],
  ["/outbound-ssrf-allowlist-config", ["GET"]],
  ["/response-guard-config", ["GET"]],
  ["/response-compression-config", ["GET"]],
  ["/tls-min-version-config", ["GET"]],
  ["/tls-sni-override-config", ["GET"]],
  ["/compress-outbound-config", ["GET"]],
  ["/endpoint-body-limits-config", ["GET"]],
  ["/response-assertions-config", ["GET"]],
  ["/canary-rollout-config", ["GET"]],
  ["/canary-stats", ["GET"]],
  ["/chaos-rules-config", ["GET"]],
  ["/payload-transforms-config", ["GET"]],
  ["/endpoint-quota-config", ["GET"]],
  ["/delivery-windows-config", ["GET"]],
  ["/tls-pins-config", ["GET"]],
  ["/egress-residency-config", ["GET"]],
  ["/cloud-events-config", ["GET"]],
  ["/tenant-body-limits-config", ["GET"]],
  ["/endpoint-verifiers-config", ["GET"]],
  ["/stripe-secrets-config", ["GET"]],
  ["/completion-callback-config", ["GET"]],
  ["/dead-letter-retention", ["GET"]],
  ["/dead-letter-retention/sweep", ["POST"]],
  ["/outbound-rate-limit-config", ["GET"]],
  ["/outbound-rate-limit-stats", ["GET"]],
  ["/sender-reputation-config", ["GET"]],
  ["/fail2ban-config", ["GET"]],
  ["/dns-cache-config", ["GET"]],
  ["/dns-cache-stats", ["GET"]],
  ["/dns-cache/clear", ["POST"]],
  ["/dns-cache/evict", ["POST"]],
  ["/outbound-ssrf-guard-stats", ["GET"]],
  ["/egress-residency-stats", ["GET"]],
  ["/doh-cache-stats", ["GET"]],
  ["/doh-cache/clear", ["POST"]],
  ["/doh-cache/evict", ["POST"]],
  ["/inbound-schema-stats", ["GET"]],
  ["/audit-sink-stats", ["GET"]],
  ["/delivery-receipts-stats", ["GET"]],
  ["/delivery-receipts", ["GET"]],
  ["/syslog-sink-stats", ["GET"]],
  ["/probe-stats", ["GET"]],
  ["/probe/trigger", ["POST"]],
  ["/quota-stats", ["GET"]],
  ["/compression-stats", ["GET"]],
  ["/hedge-stats", ["GET"]],
  ["/failover", ["GET"]],
  ["/failover/reset", ["POST"]],
  ["/proxy-health", ["GET"]],
  ["/proxy-health/trigger", ["POST"]],
  ["/phase-timeouts", ["GET"]],
  ["/usage", ["GET"]],
  ["/operator-audit", ["GET"]],
  ["/operator-audit-stats", ["GET"]],
  ["/adaptive-inbound-stats", ["GET"]],
  ["/replay-journal-stats", ["GET"]],
  ["/s3-offload-stats", ["GET"]],
  ["/s3-offload/{lane}/trigger", ["POST"]],
  ["/event-archive-stats", ["GET"]],
  ["/event-archive/compact", ["POST"]],
  ["/cert-expiry-stats", ["GET"]],
  ["/ocsp-stats", ["GET"]],
  ["/dedup-stats", ["GET"]],
  ["/mesh-stats", ["GET"]],
  ["/ip-acl-stats", ["GET"]],
  ["/inbound-tenant-rate-limit-stats", ["GET"]],
  ["/tls-version-stats", ["GET"]],
  ["/inbound-version-stats", ["GET"]],
  ["/error-budget-stats", ["GET"]],
  ["/sender-reputation-stats", ["GET"]],
  ["/fail2ban-stats", ["GET"]],
  ["/inbound-schema-intake-stats", ["GET"]],
  ["/delivery-deadline-stats", ["GET"]],
  ["/latency-changepoint-stats", ["GET"]],
  ["/srv-discovery-stats", ["GET"]],
  ["/srv-discovery/clear", ["POST"]],
  ["/srv-discovery/evict", ["POST"]],
  ["/queue-depth-breach-stats", ["GET"]],
  ["/latency-histogram-stats", ["GET"]],
  ["/canary-rollout-event-stats", ["GET"]],
  ["/failover-switch-stats", ["GET"]],
  ["/circuit-blocked-stats", ["GET"]],
  ["/watermarks", ["GET"]],
  ["/health/summary", ["GET"]],
  ["/events", ["GET"]],
  ["/events/audit", ["GET"]],
  ["/events/archive", ["GET"]],
  ["/metrics", ["GET"]],
  ["/config/endpoint", ["POST"]],
  ["/config/snapshot", ["GET", "POST"]],
  ["/config/version-sunset", ["GET", "POST"]],
  ["/routing/rules", ["GET", "POST"]],
  ["/endpoints/pause", ["POST"]],
  ["/endpoints/resume", ["POST"]],
  ["/endpoints/enable", ["POST"]],
  ["/endpoints/bulk-enable", ["POST"]],
  ["/endpoints/bulk-disable", ["POST"]],
  ["/endpoints/bulk-delete", ["POST"]],
  ["/endpoints/bulk-resume", ["POST"]],
  ["/endpoints", ["GET", "POST"]],
  ["/endpoints/dry-run", ["POST"]],
  ["/endpoints/{id}", ["PUT", "DELETE"]],
  ["/scheduled", ["GET"]],
  ["/scheduled/{id}/{action}", ["POST"]],
  ["/deliveries/{traceId}", ["GET"]],
  ["/bans", ["GET"]],
  ["/bans/{ip}/unban", ["POST"]],
  ["/openapi.json", ["GET"]],
];

describe("WR-111 operator route registry", () => {
  it("matches the pinned route inventory exactly (snapshot against drift)", () => {
    assert.deepEqual(
      OPERATOR_ROUTES.map((r) => [r.path, r.methods]),
      INVENTORY
    );
  });

  it("every route has a summary, description, and okDescription", () => {
    for (const r of OPERATOR_ROUTES) {
      assert.ok(r.summary.length > 0, `${r.path}: summary`);
      assert.ok(r.description.length > 0, `${r.path}: description`);
      assert.ok(r.okDescription.length > 0, `${r.path}: okDescription`);
    }
  });

  it("no two routes overlap on the same pathname", () => {
    const probes = [
      "/dead-letter",
      "/dead-letter/stats",
      "/dead-letter/replay",
      "/dead-letter/replay/approve-request",
      "/dead-letter/abc/replay",
      "/dead-letter/auto-replay/status",
      "/scheduled",
      "/scheduled/abc/pause",
      "/scheduled/abc/resume",
      "/deliveries/trace-1",
      "/endpoints",
      "/endpoints/pause",
      "/endpoints/resume",
      "/endpoints/enable",
      "/endpoints/bulk-enable",
      "/endpoints/bulk-disable",
      "/endpoints/bulk-delete",
      "/endpoints/bulk-resume",
      "/endpoints/some-id",
      "/openapi.json",
    ];
    for (const probe of probes) {
      const hits = OPERATOR_ROUTES.filter((r) => r.pattern.test(probe));
      assert.equal(hits.length, 1, `${probe}: matched ${hits.map((h) => h.path).join(",")}`);
    }
  });

  it("findOperatorRoute / matchOperatorRoute mirror the server's 404/405 dispatch", () => {
    assert.equal(findOperatorRoute("/nope"), undefined);
    assert.equal(findOperatorRoute("/dead-letter")?.path, "/dead-letter");
    // Path known, wrong method -> undefined (the server answers 405).
    assert.equal(matchOperatorRoute("/dead-letter", "POST"), undefined);
    assert.equal(matchOperatorRoute("/metrics", "POST"), undefined);
    assert.equal(matchOperatorRoute("/dead-letter/abc/replay", "GET"), undefined);
    // Both methods served where the server allows both.
    assert.equal(matchOperatorRoute("/config/snapshot", "GET")?.path, "/config/snapshot");
    assert.equal(matchOperatorRoute("/config/snapshot", "POST")?.path, "/config/snapshot");
    assert.equal(matchOperatorRoute("/config/snapshot", "DELETE"), undefined);
  });

  it("requiredScopeForMethod follows WR-82 (GET=read, mutating=admin)", () => {
    assert.equal(requiredScopeForMethod("GET"), "read");
    assert.equal(requiredScopeForMethod("POST"), "admin");
    assert.equal(requiredScopeForMethod("PUT"), "admin");
    assert.equal(requiredScopeForMethod("PATCH"), "admin");
    assert.equal(requiredScopeForMethod("DELETE"), "admin");
  });
});

describe("WR-111 OpenAPI 3.1 document", () => {
  const doc = buildOpenApiDocument() as {
    openapi: string;
    info: { title: string; version: string };
    paths: Record<string, Record<string, Record<string, unknown>>>;
    components: { securitySchemes: Record<string, { type: string; scheme: string }> };
    security: unknown[];
  };

  it("is a valid OpenAPI 3.1 document with the operatorToken scheme", () => {
    assert.equal(doc.openapi, "3.1.0");
    assert.ok(doc.info.title.length > 0);
    assert.deepEqual(doc.security, [{ operatorToken: [] }]);
    assert.equal(doc.components.securitySchemes.operatorToken.type, "http");
    assert.equal(doc.components.securitySchemes.operatorToken.scheme, "bearer");
  });

  it("covers every registered route, no more and no fewer", () => {
    assert.deepEqual(Object.keys(doc.paths).sort(), INVENTORY.map(([p]) => p).sort());
  });

  it("every operation carries x-required-scope matching its method", () => {
    for (const [path, methods] of INVENTORY) {
      for (const method of methods) {
        const op = doc.paths[path][method.toLowerCase()];
        assert.ok(op, `${method} ${path}`);
        const want = method === "GET" ? "read" : "admin";
        assert.equal(op["x-required-scope"], want, `${method} ${path}`);
        assert.deepEqual(op.security, [{ operatorToken: [] }]);
        assert.ok(typeof op.summary === "string" && (op.summary as string).length > 0);
        const responses = op.responses as Record<string, { description: string }>;
        for (const code of ["200", "400", "401", "403", "404", "405"]) {
          assert.ok(responses[code]?.description, `${method} ${path}: ${code}`);
        }
      }
    }
  });

  it("documents query, path, and body parameters faithfully", () => {
    const auditGet = doc.paths["/audit"].get;
    const params = auditGet.parameters as Array<{ name: string; in: string; required: boolean }>;
    const byName = Object.fromEntries(params.map((p) => [p.name, p]));
    for (const name of ["event", "endpoint", "tenant", "traceId", "since", "until", "limit"]) {
      assert.equal(byName[name]?.in, "query", `audit ?${name}`);
      assert.equal(byName[name]?.required, false);
    }
    const replayPost = doc.paths["/dead-letter/replay"].post;
    const body = (
      replayPost.requestBody as {
        content: { "application/json": { schema: { required: string[]; properties: object } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(body.required, []);
    assert.ok("dryRun" in body.properties && "ids" in body.properties);
    const schedPost = doc.paths["/scheduled/{id}/{action}"].post;
    const schedParams = schedPost.parameters as Array<{ name: string; in: string; required: boolean }>;
    assert.deepEqual(
      schedParams.map((p) => [p.name, p.in, p.required]),
      [
        ["id", "path", true],
        ["action", "path", true],
      ]
    );
    const endpointPost = doc.paths["/config/endpoint"].post;
    const epBody = (
      endpointPost.requestBody as {
        content: { "application/json": { schema: { required: string[] } } };
      }
    ).content["application/json"].schema;
    assert.deepEqual(epBody.required, ["endpoint"]);
  });

  it("generation is deterministic", () => {
    assert.equal(
      JSON.stringify(buildOpenApiDocument()),
      JSON.stringify(buildOpenApiDocument())
    );
  });
});

describe("WR-111 GET /openapi.json endpoint", () => {
  let relay: Server;
  let port: number;
  let plainRelay: Server;
  let plainPort: number;

  function req(
    targetPort: number,
    method: string,
    path: string,
    headers: Record<string, string> = {}
  ): Promise<{ status: number; text: string; contentType: string }> {
    return new Promise((resolve, reject) => {
      const r = httpRequest({ host: "127.0.0.1", port: targetPort, path, method, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            text: Buffer.concat(chunks).toString(),
            contentType: String(res.headers["content-type"] ?? ""),
          })
        );
      });
      r.on("error", reject);
      r.end();
    });
  }

  before(async () => {
    const dir = mkdtempSync(join(tmpdir(), "openapi-"));
    relay = createRelayServer({
      secret: "openapi-secret",
      forwardUrl: "http://127.0.0.1:9/hook",
      auditLog: new AuditLog(join(dir, "audit.jsonl")),
      operatorToken: OPERATOR_TOKEN,
    }) as unknown as Server;
    await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve));
    port = (relay.address() as { port: number }).port;
    // No operator credential: the whole operator plane is fail-closed.
    const dir2 = mkdtempSync(join(tmpdir(), "openapi-"));
    plainRelay = createRelayServer({
      secret: "openapi-secret",
      forwardUrl: "http://127.0.0.1:9/hook",
      auditLog: new AuditLog(join(dir2, "audit.jsonl")),
    }) as unknown as Server;
    await new Promise<void>((resolve) => plainRelay.listen(0, "127.0.0.1", resolve));
    plainPort = (plainRelay.address() as { port: number }).port;
  });

  after(async () => {
    relay.close();
    plainRelay.close();
    await Promise.all([
      new Promise((r) => relay.once("close", r)),
      new Promise((r) => plainRelay.once("close", r)),
    ]);
  });

  const auth = { authorization: `Bearer ${OPERATOR_TOKEN}` };

  it("serves the generated document, byte-identical to buildOpenApiDocument()", async () => {
    const res = await req(port, "GET", "/openapi.json", auth);
    assert.equal(res.status, 200);
    assert.match(res.contentType, /application\/json/);
    assert.deepEqual(JSON.parse(res.text), buildOpenApiDocument());
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const missing = await req(plainPort, "GET", "/openapi.json", auth);
    assert.equal(missing.status, 404);
    const bad = await req(port, "GET", "/openapi.json", { authorization: "Bearer wrong" });
    assert.equal(bad.status, 403);
    const none = await req(port, "GET", "/openapi.json");
    assert.equal(none.status, 403);
  });

  it("rejects non-GET methods with 405", async () => {
    const res = await req(port, "POST", "/openapi.json", auth);
    assert.equal(res.status, 405);
  });

  it("a read-scoped operator key may fetch it (WR-82)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "openapi-"));
    const scoped = createRelayServer({
      secret: "openapi-secret",
      forwardUrl: "http://127.0.0.1:9/hook",
      auditLog: new AuditLog(join(dir, "audit.jsonl")),
      operatorKeys: [{ id: "reader", key: "read-key-1", scopes: ["read"] }],
    }) as unknown as Server;
    await new Promise<void>((resolve) => scoped.listen(0, "127.0.0.1", resolve));
    const scopedPort = (scoped.address() as { port: number }).port;
    try {
      const ok = await req(scopedPort, "GET", "/openapi.json", {
        authorization: "Bearer read-key-1",
      });
      assert.equal(ok.status, 200);
      // ...but the same key cannot POST an admin route.
      const denied = await req(scopedPort, "POST", "/dead-letter/replay", {
        authorization: "Bearer read-key-1",
      });
      assert.equal(denied.status, 403);
    } finally {
      scoped.close();
      await new Promise((r) => scoped.once("close", r));
    }
  });

  it("live dispatch honors the registry: wrong method on every route is 405, never 404", async () => {
    // A concrete pathname per registry entry (path params substituted).
    const concrete: Record<string, string> = {
      "/dead-letter/{id}/replay": "/dead-letter/probe-id/replay",
      "/dead-letter/{id}/purge": "/dead-letter/probe-id/purge",
      "/scheduled/{id}/{action}": "/scheduled/probe-id/pause",
      "/deliveries/{traceId}": "/deliveries/probe-trace",
      // WR-693: the lane param is an enum, so the literal template
      // segment matches no route — probe a real lane.
      "/s3-offload/{lane}/trigger": "/s3-offload/archive/trigger",
    };
    for (const [path, methods] of INVENTORY) {
      const url = concrete[path] ?? path;
      // Pick a method the route genuinely does not allow (the old
      // GET/POST-only probe picked DELETE, which WR-316 now allows on
      // /maintenance/windows).
      const wrong = (["PUT", "DELETE", "PATCH", "POST", "GET"] as const).find(
        (m) => !methods.includes(m)
      )!;
      const res = await req(port, wrong, url, auth);
      assert.equal(
        res.status,
        405,
        `${wrong} ${url}: expected 405 (registry says ${methods.join("/")} only)`
      );
    }
  });

  it("unknown operator-ish paths still 404", async () => {
    const res = await req(port, "GET", "/dead-letter/nope/deeper", auth);
    assert.equal(res.status, 404);
  });
});
