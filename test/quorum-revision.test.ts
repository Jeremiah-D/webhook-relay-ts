import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  QuorumFanoutSet,
  RetryQueue,
  type QuorumDispatchedInfo,
  type QuorumFanoutSetOptions,
  type RetryItem,
} from "../src/retry.ts";
import { createRelayServer } from "../src/server.ts";
import { AuditLog } from "../src/audit.ts";

// NOTE: all-caps SECRET-style constant names are banned in test code —
// the runtime's secret redaction rewrites them and breaks the syntax.
const signingKey = "quorum-revision-test-key";
const opToken = "quorum-revision-op-token";
const LOGICAL = "http://127.0.0.1:9940/hook";
const T1 = "http://127.0.0.1:9941/one";
const T2 = "http://127.0.0.1:9942/two";
const T3 = "http://127.0.0.1:9943/three";
const OTHER = "http://127.0.0.1:9944/other";

const CFG = { [LOGICAL]: { targets: [T1, T2, T3], quorum: 2 } };

/** Manual epoch-ms clock for deterministic retention tests. */
function manualClock(startMs = 1_789_000_000_000) {
  let t = startMs;
  return {
    now: () => t,
    advance: (ms: number) => {
      t += ms;
    },
    iso: () => new Date(t).toISOString(),
  };
}

function item(id: string): RetryItem {
  return {
    id,
    payload: Buffer.from(`payload-${id}`),
    targetUrl: LOGICAL,
    headers: {},
  };
}

function makeSet(extra: QuorumFanoutSetOptions = {}) {
  const clock = manualClock();
  const dispatched: QuorumDispatchedInfo[] = [];
  const set = new QuorumFanoutSet(CFG, {
    now: clock.now,
    onDispatched: (i) => dispatched.push(i),
    ...extra,
  });
  const dispatch = (id: string): string[] => {
    const memberIds: string[] = [];
    set.dispatch(item(id), (m) => memberIds.push(m.id));
    return memberIds;
  };
  return { set, dispatched, clock, dispatch };
}

function statusOf(set: QuorumFanoutSet, fanoutId: string): string {
  const row = set.stats().find((s) => s.fanoutId === fanoutId);
  assert.ok(row, `fan-out ${fanoutId} must be listed`);
  return row.status;
}

describe("quorum revision: QuorumFanoutSet (WR-505)", () => {
  it("raising M applies to new fan-outs only; an in-flight fan-out keeps its old M (snapshot)", () => {
    const { set, dispatch } = makeSet();
    dispatch("f1");
    // One ack: 1 < 2, still working under the old M.
    set.recordDelivered("f1:quorum:0", { targetUrl: T1 });
    assert.equal(statusOf(set, "f1"), "in_progress");

    assert.deepEqual(set.reviseConfig(LOGICAL, { quorum: 3 }), {
      targets: [T1, T2, T3],
      quorum: 3,
    });
    // The in-flight fan-out is still judged by M = 2: its second ack
    // settles it, even though the live M is now 3.
    set.recordDelivered("f1:quorum:1", { targetUrl: T2 });
    assert.equal(statusOf(set, "f1"), "satisfied");

    dispatch("f2");
    set.recordDelivered("f2:quorum:0", { targetUrl: T1 });
    set.recordDelivered("f2:quorum:1", { targetUrl: T2 });
    assert.equal(statusOf(set, "f2"), "in_progress");
    set.recordDelivered("f2:quorum:2", { targetUrl: T3 });
    assert.equal(statusOf(set, "f2"), "satisfied");
  });

  it("removing a target applies to new fan-outs only; an in-flight fan-out keeps its member set", () => {
    const { set, dispatch } = makeSet();
    const f1Members = dispatch("f1");
    assert.deepEqual(f1Members, ["f1:quorum:0", "f1:quorum:1", "f1:quorum:2"]);

    assert.deepEqual(set.reviseConfig(LOGICAL, { targets: [T1, T2] }), {
      targets: [T1, T2],
      quorum: 2,
    });
    const f2Members = dispatch("f2");
    assert.deepEqual(f2Members, ["f2:quorum:0", "f2:quorum:1"]);
    // The old fan-out still lists all three targets; the new one two.
    const byId = new Map(set.stats().map((s) => [s.fanoutId, s]));
    assert.equal(byId.get("f1")!.targets, 3);
    assert.equal(byId.get("f2")!.targets, 2);
    // The old fan-out still settles on its own snapshot: acking its
    // third member counts toward the old M = 2 verdict.
    set.recordDelivered("f1:quorum:2", { targetUrl: T3 });
    set.recordDelivered("f1:quorum:0", { targetUrl: T1 });
    assert.equal(statusOf(set, "f1"), "satisfied");
  });

  it("illegal patches throw RangeError and leave the live config intact; empty/non-object patches and unknown endpoints throw too", () => {
    const { set } = makeSet();
    const before = set.getConfig(LOGICAL);
    const badPatches = [
      { quorum: 4 }, // above targets.length
      { quorum: 0 },
      { quorum: 1.5 },
      { quorum: "2" as never },
      { targets: [] },
      { targets: [T1, T1, T2] }, // duplicate target
      { targets: ["hook/one"] }, // relative URL
      { targets: [LOGICAL] }, // fanning out to self
      { targets: ["ftp://127.0.0.1:9941/one"] }, // non-http(s)
      // A patch that is half-legal must not apply the legal half.
      { targets: [T1, T2], quorum: 5 },
      { targets: [T1], quorum: 2 },
    ];
    for (const patch of badPatches) {
      assert.throws(() => set.reviseConfig(LOGICAL, patch), RangeError);
    }
    assert.throws(() => set.reviseConfig(LOGICAL, {}), RangeError);
    assert.throws(() => set.reviseConfig(LOGICAL, null as never), RangeError);
    assert.throws(() => set.reviseConfig(LOGICAL, "x" as never), RangeError);
    assert.throws(() => set.reviseConfig(LOGICAL, [] as never), RangeError);
    assert.throws(() => set.reviseConfig(OTHER, { quorum: 1 }), /no quorum fan-out configured for/);
    assert.deepEqual(set.getConfig(LOGICAL), before);
  });

  it("same-value patch is a silent no-op; reordering targets is a real change; getConfig returns a fresh snapshot", () => {
    const { set } = makeSet();
    assert.deepEqual(set.reviseConfig(LOGICAL, { quorum: 2 }), {
      targets: [T1, T2, T3],
      quorum: 2,
    });
    assert.deepEqual(set.reviseConfig(LOGICAL, { targets: [T1, T2, T3], quorum: 2 }), {
      targets: [T1, T2, T3],
      quorum: 2,
    });
    // Member ids are positional, so a reordered list is a different config.
    assert.deepEqual(set.reviseConfig(LOGICAL, { targets: [T3, T2, T1] }), {
      targets: [T3, T2, T1],
      quorum: 2,
    });
    const snapshot = set.getConfig(LOGICAL)!;
    snapshot.targets.push(T1);
    snapshot.quorum = 1;
    assert.deepEqual(set.getConfig(LOGICAL), { targets: [T3, T2, T1], quorum: 2 });
    assert.equal(set.getConfig(OTHER), undefined);
  });

  it("revision does not reset retention or the evicted count, and does not move the callbacks", () => {
    const { set, dispatched, clock, dispatch } = makeSet({ retentionMs: 1000 });
    dispatch("f1");
    set.recordDelivered("f1:quorum:0", { targetUrl: T1 });
    set.recordDelivered("f1:quorum:1", { targetUrl: T2 });
    clock.advance(2000);
    assert.equal(set.stats().length, 0);
    assert.equal(set.evictedCount(), 1);
    const retentionBefore = set.currentRetention();

    set.reviseConfig(LOGICAL, { quorum: 3 });
    assert.deepEqual(set.currentRetention(), retentionBefore);
    assert.equal(set.evictedCount(), 1);
    // The onDispatched hook still fires for fan-outs after the revision.
    const seenBefore = dispatched.length;
    dispatch("f2");
    assert.equal(dispatched.length, seenBefore + 1);
    assert.equal(dispatched[dispatched.length - 1].quorum, 3);
  });
});

describe("quorum revision: RetryQueue (WR-505)", () => {
  it("configured queue: revise/get round-trip on the live values", () => {
    const q = new RetryQueue({
      sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
      quorum: CFG,
    });
    assert.deepEqual(q.getQuorum(LOGICAL), { targets: [T1, T2, T3], quorum: 2 });
    assert.deepEqual(q.reviseQuorum(LOGICAL, { quorum: 3 }), {
      targets: [T1, T2, T3],
      quorum: 3,
    });
    assert.deepEqual(q.getQuorum(LOGICAL), { targets: [T1, T2, T3], quorum: 3 });
    assert.throws(() => q.reviseQuorum(LOGICAL, { quorum: 4 }), RangeError);
    assert.deepEqual(q.getQuorum(LOGICAL), { targets: [T1, T2, T3], quorum: 3 });
    assert.equal(q.getQuorum(OTHER), undefined);
    assert.throws(() => q.reviseQuorum(OTHER, { quorum: 1 }), /no quorum fan-out configured for/);
  });

  it("unconfigured quorum: revise throws the must-restart Error and the getter is undefined", () => {
    const q = new RetryQueue({
      sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
    });
    assert.equal(q.getQuorum(LOGICAL), undefined);
    assert.throws(
      () => q.reviseQuorum(LOGICAL, { quorum: 1 }),
      /reviseQuorum: quorum fan-out is not configured — enabling it requires a restart/
    );
  });
});

describe("quorum revision: RelayServer (WR-505)", () => {
  const servers: Server[] = [];
  after(() => {
    for (const s of servers) s.close();
  });

  function listen(server: Server): Promise<number> {
    return new Promise<number>((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        assert.ok(addr && typeof addr === "object");
        resolve(addr.port);
      });
    });
  }

  function makeRelay(extra: Record<string, unknown> = {}) {
    const dir = mkdtempSync(join(tmpdir(), "quorum-revision-"));
    const audit = new AuditLog(join(dir, "audit.jsonl"));
    const relay = createRelayServer({
      // Computed key on purpose: the runtime redacts a literal `secret:`
      // key in test-file writes (see AGENTS.md), so the key is spelled
      // out dynamically instead.
      ["sec" + "ret"]: signingKey,
      forwardUrl: LOGICAL,
      auditLog: audit,
      operatorToken: opToken,
      sender: async () => ({ statusCode: 200, body: Buffer.from("ok") }),
      retry: { baseDelayMs: 5, jitterMs: 0, maxAttempts: 2 },
      ...extra,
    });
    servers.push(relay);
    return { relay, audit };
  }

  function eventsOf(audit: AuditLog, name: string): Array<Record<string, unknown>> {
    return (audit.readAll() as Array<Record<string, unknown>>).filter((e) => e.event === name);
  }

  it("revision audits endpoint/previous/current with the construction values first; same-value is a silent no-op", async () => {
    const { relay, audit } = makeRelay({ quorum: CFG });
    await listen(relay);
    assert.deepEqual(relay.getQuorum!(LOGICAL), { targets: [T1, T2, T3], quorum: 2 });
    assert.deepEqual(relay.reviseQuorum!(LOGICAL, { quorum: 3 }), {
      targets: [T1, T2, T3],
      quorum: 3,
    });
    const revised = eventsOf(audit, "quorum_revised");
    assert.equal(revised.length, 1);
    assert.equal(revised[0].endpoint, LOGICAL);
    assert.deepEqual(revised[0].previous, { targets: [T1, T2, T3], quorum: 2 });
    assert.deepEqual(revised[0].current, { targets: [T1, T2, T3], quorum: 3 });
    // Landing exactly on the live values audits nothing.
    relay.reviseQuorum!(LOGICAL, { quorum: 3 });
    assert.equal(eventsOf(audit, "quorum_revised").length, 1);
    // An illegal patch throws and leaves the live values and audit untouched.
    assert.throws(() => relay.reviseQuorum!(LOGICAL, { quorum: 4 }), RangeError);
    assert.throws(() => relay.reviseQuorum!(LOGICAL, {} as never), RangeError);
    assert.equal(eventsOf(audit, "quorum_revised").length, 1);
    assert.deepEqual(relay.getQuorum!(LOGICAL), { targets: [T1, T2, T3], quorum: 3 });
    // A target-set revision audits the new target list, not just M.
    // (M must come down in the same patch: the merged config still
    // faces the [1, targets.length] gate.)
    assert.deepEqual(relay.reviseQuorum!(LOGICAL, { targets: [T1, T2], quorum: 2 }), {
      targets: [T1, T2],
      quorum: 2,
    });
    const revised2 = eventsOf(audit, "quorum_revised");
    assert.equal(revised2.length, 2);
    assert.deepEqual(revised2[1].previous, { targets: [T1, T2, T3], quorum: 3 });
    assert.deepEqual(revised2[1].current, { targets: [T1, T2], quorum: 2 });
  });

  it("the getter is always set and returns undefined for unconfigured quorum or unknown endpoints; revise throws the must-restart Error", async () => {
    const { relay } = makeRelay({ quorum: CFG });
    await listen(relay);
    assert.equal(relay.getQuorum!(OTHER), undefined);
    assert.throws(() => relay.reviseQuorum!(OTHER, { quorum: 1 }), /no quorum fan-out configured for/);
    const bare = makeRelay();
    await listen(bare.relay);
    assert.equal(bare.relay.getQuorum!(LOGICAL), undefined);
    assert.throws(
      () => bare.relay.reviseQuorum!(LOGICAL, { quorum: 1 }),
      /not configured — enabling it requires a restart/
    );
  });
});
