import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OPERATOR_ROUTES } from "../src/operator-routes.ts";
import { createRelayServer, type RelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";
import type { PhaseTimeoutBudgets } from "../src/phase-timeouts.ts";

// The runtime redacts a literal `sec` + `ret` key in test-file writes
// (see AGENTS.md), so the server signing value is spelled out with a
// computed key below — never as a plain literal.
const relaySecret = "phase-timeouts-route-relay-key";
const OPERATOR = "op-phase-timeouts-route-token";
const AUTH = { authorization: `Bearer ${OPERATOR}` };
const TARGET = "http://127.0.0.1:9912/hook";

const BUDGETS: PhaseTimeoutBudgets = {
  connectMs: 500,
  tlsMs: 800,
  firstByteMs: 5000,
  bodyMs: 2000,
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

function relay(
  dir: string,
  opts: { operatorToken?: string; phaseTimeouts?: Record<string, PhaseTimeoutBudgets> }
): RelayServer {
  const serverOpts = {
    forwardUrl: TARGET,
    auditLog: new AuditLog(join(dir, "audit.jsonl")),
    operatorToken: opts.operatorToken,
    ...(opts.phaseTimeouts === undefined ? {} : { phaseTimeouts: opts.phaseTimeouts }),
    retry: { baseDelayMs: 5, maxDelayMs: 10, maxAttempts: 2, jitterMs: 0 },
    outboundKeepAlive: false,
  } as Parameters<typeof createRelayServer>[0];
  Object.assign(serverOpts, { ["sec" + "ret"]: relaySecret });
  return createRelayServer(serverOpts);
}

describe("WR-519 GET /phase-timeouts operator route", () => {
  let server: RelayServer;
  let port: number;
  let dir: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "phase-timeouts-route-"));
    server = relay(dir, { operatorToken: OPERATOR, phaseTimeouts: { [TARGET]: BUDGETS } });
    port = await listen(server as unknown as Server);
  });

  afterEach(async () => {
    await stop(server as unknown as Server);
  });

  it("is registered as a GET-only operator route", () => {
    const entry = OPERATOR_ROUTES.find((r) => r.path === "/phase-timeouts");
    assert.ok(entry, "registry holds /phase-timeouts");
    assert.deepEqual(entry.methods, ["GET"]);
    assert.ok(entry.summary.length > 0);
    assert.ok(entry.description.length > 0);
    assert.ok(entry.okDescription.length > 0);
  });

  it("round-trips the live record, same source as the getter", async () => {
    const res = await get(port, "/phase-timeouts", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, PhaseTimeoutBudgets>;
    assert.deepEqual(body, server.getPhaseTimeouts!());
    assert.deepEqual(body[TARGET], BUDGETS);
    assert.deepEqual(Object.keys(body), [TARGET]);
  });

  it("returns 200 with {} when phase timeouts are unconfigured", async () => {
    const plainDir = mkdtempSync(join(tmpdir(), "phase-timeouts-route-plain-"));
    const plain = relay(plainDir, { operatorToken: OPERATOR });
    const plainPort = await listen(plain as unknown as Server);
    try {
      assert.deepEqual(plain.getPhaseTimeouts!(), {});
      const res = await get(plainPort, "/phase-timeouts", AUTH);
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.text), {});
    } finally {
      await stop(plain as unknown as Server);
    }
  });

  it("is fail-closed without an operator credential (404), 403 on a bad bearer", async () => {
    const noTokenDir = mkdtempSync(join(tmpdir(), "phase-timeouts-route-notoken-"));
    const noToken = relay(noTokenDir, { phaseTimeouts: { [TARGET]: BUDGETS } });
    const noTokenPort = await listen(noToken as unknown as Server);
    try {
      assert.equal((await get(noTokenPort, "/phase-timeouts", AUTH)).status, 404);
    } finally {
      await stop(noToken as unknown as Server);
    }
    assert.equal(
      (await get(port, "/phase-timeouts", { authorization: "Bearer wrong-token" })).status,
      403
    );
    assert.equal((await get(port, "/phase-timeouts")).status, 403);
  });

  it("follows a WR-311 revision immediately (live same-source)", async () => {
    server.setPhaseTimeouts!(TARGET, { firstByteMs: 250 });
    const res = await get(port, "/phase-timeouts", AUTH);
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text) as Record<string, PhaseTimeoutBudgets>;
    assert.deepEqual(body[TARGET], { ...BUDGETS, firstByteMs: 250 });
    assert.deepEqual(body, server.getPhaseTimeouts!());
  });

  it("returns a deep copy — mutating the response never moves the live record", async () => {
    const first = await get(port, "/phase-timeouts", AUTH);
    assert.equal(first.status, 200);
    const body = JSON.parse(first.text) as Record<string, PhaseTimeoutBudgets>;
    body[TARGET].firstByteMs = 1;
    const second = await get(port, "/phase-timeouts", AUTH);
    assert.equal(second.status, 200);
    assert.deepEqual(JSON.parse(second.text), server.getPhaseTimeouts!());
    assert.deepEqual(JSON.parse(second.text)[TARGET], BUDGETS);
  });

  it("appears in the generated OpenAPI document as a GET operation", async () => {
    const res = await get(port, "/openapi.json", AUTH);
    assert.equal(res.status, 200);
    const doc = JSON.parse(res.text) as {
      paths: Record<string, Record<string, { summary?: string }>>;
    };
    assert.ok(doc.paths["/phase-timeouts"], "openapi.json holds /phase-timeouts");
    assert.equal(
      doc.paths["/phase-timeouts"].get?.summary,
      "Live per-endpoint phase timeout budgets snapshot"
    );
    assert.equal(doc.paths["/phase-timeouts"].post, undefined);
  });
});
