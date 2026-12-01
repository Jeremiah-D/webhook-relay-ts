/**
 * Operator health summary (WR-87): one human-readable JSON aggregate over
 * the relay's per-endpoint health signals — circuit state and
 * consecutive-failure streaks (WR-10), quota exhaustion (WR-15),
 * downstream probe state (WR-34), per-endpoint queue depth (WR-153),
 * the global retry-budget headroom
 * (WR-38), and the top-N tenants by delivery volume (WR-78 usage meter).
 * WR-499 adds the three S3 cold-backup lanes' read-only counts
 * (uploaded / failures / pending per lane).
 *
 * Pure read aggregation: it only calls the queue's stats getters and the
 * usage meter's snapshot, so it has zero write impact. It complements
 * `/metrics` (machine-readable exposition) with a human-readable view —
 * one call answers "which endpoints are unhealthy and who is driving
 * volume" instead of correlating five series by hand.
 */

import type { CircuitState, CircuitStats } from "./circuit.ts";
import type { QuotaStats } from "./quota.ts";
import type { ProbeEndpointStats } from "./downstream-probe.ts";
import type { TenantUsage } from "./usage.ts";
import type { QueueDepthStatsRow } from "./queue-depth.ts";
import { tenantScopeKey } from "./tenant.ts";

/** WR-10 circuit snapshot for one (tenant, endpoint) row. */
export interface HealthSummaryCircuit {
  state: CircuitState;
  /** Consecutive failures since the last success (0 once closed). */
  consecutiveFailures: number;
  /** Total closed->open and half_open->open trips since construction. */
  trips: number;
  /** ms epoch when the circuit last opened; absent when never tripped. */
  openedAtMs?: number;
}

/** WR-34 downstream probe snapshot (endpoint-scoped, not per tenant). */
export interface HealthSummaryProbe {
  success: number;
  failure: number;
  /** Consecutive failures since the last success (0 once healthy). */
  consecutiveFailures: number;
  /** ms epoch of the last completed round; absent before the first round. */
  lastProbeAtMs?: number;
}

/**
 * WR-153 queue-depth snapshot (endpoint-scoped, not per tenant): the
 * endpoint's current backlog depth — queued + in-flight +
 * backoff-waiting deliveries — plus its alert threshold when one is
 * configured.
 */
export interface HealthSummaryQueueDepth {
  /** Current backlog depth. */
  depth: number;
  /** Configured alert threshold; absent when the endpoint has no alert. */
  threshold?: number;
  /** Whether the depth is currently at/above the threshold. */
  breached: boolean;
}

/** One merged health row. */
export interface HealthSummaryEndpoint {
  endpoint: string;
  /** Tenant id; absent for the default tenant (WR-48 row convention). */
  tenant?: string;
  /** WR-10 circuit state; absent when the breaker is disabled. */
  circuit?: HealthSummaryCircuit;
  /** WR-15 quota delays (attempts parked on an exhausted budget); absent when the quota is disabled or never exhausted. */
  quotaDelayed?: number;
  /**
   * WR-34 downstream probe state. The prober is endpoint-scoped, so the
   * same probe object repeats on every tenant row of that endpoint —
   * read it as endpoint-global, not per tenant. Absent when probing is
   * disabled.
   */
  probe?: HealthSummaryProbe;
  /**
   * WR-153 queue-depth state. Like the probe, depth is endpoint-scoped:
   * the same object repeats on every tenant row of that endpoint —
   * read it as endpoint-global, not per tenant. Absent when the
   * endpoint has no queued deliveries (the summary stays quiet for an
   * idle endpoint).
   */
  queueDepth?: HealthSummaryQueueDepth;
}

/** WR-38 global retry-budget headroom. */
export interface HealthSummaryRetryBudget {
  /** Configured retries-per-minute budget. */
  retriesPerMinute: number;
  /** Retries parked because the budget was exhausted. */
  depleted: number;
}

/** WR-136 adaptive inbound throttle snapshot (intake self-protection). */
export interface HealthSummaryInboundRateLimit {
  /** Whether the throttle has engaged (queue depth at/above the high mark). */
  throttled: boolean;
  /** Per-endpoint budget currently enforced (requests/sec). */
  effectivePerEndpointPerSecond: number;
  /** Retry-queue pending depth the snapshot was taken at. */
  pendingDepth: number;
}

/** One WR-78 usage row, trimmed to the fields a health reader needs. */
export interface HealthSummaryTenantUsage {
  tenant: string;
  windowMs: number;
  delivered: number;
  failed: number;
  retried: number;
  deadLetter: number;
  bytesIn: number;
  bytesOut: number;
  urgent: number;
}

/**
 * WR-499 one S3 cold-backup lane's read-only counts — the same three
 * numbers every offloader's `stats()` reports. Counts only: no
 * endpoint, bucket, key prefix, or secret material ever reaches the
 * summary, so this is safe to show on the operator dashboard.
 */
export interface HealthSummaryS3OffloadCounts {
  /** Segments/entries successfully uploaded (real, not dry-run). */
  uploaded: number;
  /** Upload attempts that failed (counted, retried on the next scan). */
  uploadFailures: number;
  /** Segments/entries currently awaiting upload (in dry-run: the intended keys a scan rehearsed). */
  pending: number;
}

/** WR-499 the three S3 cold-backup lanes' read-only counts; a lane is absent when unconfigured. */
export interface HealthSummaryS3Offload {
  archive?: HealthSummaryS3OffloadCounts;
  audit?: HealthSummaryS3OffloadCounts;
  deadLetter?: HealthSummaryS3OffloadCounts;
}

/** The `GET /health/summary` response body. */
export interface HealthSummary {
  /** ISO-8601 instant the snapshot was taken. */
  at: string;
  /** Global retry budget (WR-38); absent when the budget is disabled. */
  retryBudget?: HealthSummaryRetryBudget;
  /**
   * Adaptive inbound throttle (WR-136); absent when the adaptive
   * limiter is unconfigured.
   */
  inboundRateLimit?: HealthSummaryInboundRateLimit;
  /**
   * WR-499 S3 cold-backup offload counts (archive / audit /
   * dead-letter); absent when no offload lane is configured, and a
   * lane is absent when that lane is unconfigured.
   */
  s3Offload?: HealthSummaryS3Offload;
  /** One row per (tenant, endpoint) with any health signal, first-seen order. */
  endpoints: HealthSummaryEndpoint[];
  /** Top tenants by delivery volume in the usage window (WR-78); empty when usage metering is unconfigured. */
  tenantUsageTop: HealthSummaryTenantUsage[];
}

export interface HealthSummaryInput {
  circuits: CircuitStats[];
  quotas: QuotaStats[];
  probes: ProbeEndpointStats[];
  /** WR-153 per-endpoint queue-depth rows; `undefined` (or empty) when nothing is queued. */
  queueDepth?: QueueDepthStatsRow[];
  /** `undefined` when the global retry budget is disabled. */
  retryBudget?: HealthSummaryRetryBudget;
  /** `undefined` (or empty) when usage metering is unconfigured. */
  usage?: TenantUsage[];
  /**
   * WR-136 adaptive inbound throttle state; `undefined` when the
   * adaptive limiter is not configured.
   */
  inboundRateLimit?: HealthSummaryInboundRateLimit;
  /**
   * WR-499 the three S3 cold-backup lanes' read-only counts;
   * `undefined` (or all lanes absent) when no offload lane is
   * configured. Each lane carries only the three count keys.
   */
  s3Offload?: HealthSummaryS3Offload;
  /** Rows to keep in `tenantUsageTop`. Default 10. */
  topTenants?: number;
}

function deliveryTotal(u: TenantUsage): number {
  return u.delivered + u.failed + u.retried + u.deadLetter;
}

/**
 * Merge the relay's health signals into one snapshot. All inputs are
 * already-aggregated getters — this function never touches the queue or
 * any mutable state.
 */
export function buildHealthSummary(input: HealthSummaryInput): HealthSummary {
  const topTenants = input.topTenants ?? 10;
  if (!Number.isInteger(topTenants) || topTenants < 1) {
    throw new RangeError(`topTenants must be an integer >= 1, got ${input.topTenants}`);
  }

  // Merge keyed by the WR-48 tenant scope key so the same (tenant,
  // endpoint) rows line up exactly like `getCircuitStats`/`getQuotaStats`.
  const rows = new Map<string, HealthSummaryEndpoint>();
  const rowFor = (tenant: string | undefined, endpoint: string): HealthSummaryEndpoint => {
    const key = tenantScopeKey(tenant, endpoint);
    let row = rows.get(key);
    if (row === undefined) {
      row = tenant === undefined ? { endpoint } : { endpoint, tenant };
      rows.set(key, row);
    }
    return row;
  };

  for (const c of input.circuits) {
    rowFor(c.tenant, c.endpoint).circuit = {
      state: c.state,
      consecutiveFailures: c.consecutiveFailures,
      trips: c.trips,
      ...(c.openedAtMs !== undefined ? { openedAtMs: c.openedAtMs } : {}),
    };
  }
  for (const q of input.quotas) {
    rowFor(q.tenant, q.endpoint).quotaDelayed = q.delayed;
  }
  // Probes are endpoint-scoped: fan the same probe state out to every
  // tenant row of that endpoint, and add a tenant-less row when the
  // endpoint has no other health signal yet.
  for (const p of input.probes) {
    const probe: HealthSummaryProbe = {
      success: p.success,
      failure: p.failure,
      consecutiveFailures: p.consecutiveFailures,
      ...(p.lastProbeAtMs !== undefined ? { lastProbeAtMs: p.lastProbeAtMs } : {}),
    };
    let fannedOut = false;
    for (const row of rows.values()) {
      if (row.endpoint === p.endpoint) {
        row.probe = probe;
        fannedOut = true;
      }
    }
    if (!fannedOut) {
      rows.set(tenantScopeKey(undefined, p.endpoint), { endpoint: p.endpoint, probe });
    }
  }
  // WR-153: queue depth is endpoint-scoped like probes — fan the same
  // object out to every tenant row of that endpoint, and add a
  // tenant-less row when the endpoint has no other health signal yet.
  // Rows are activity-gated upstream (`getQueueDepthStats` only emits
  // endpoints with live queued deliveries), so an idle relay adds no
  // rows here.
  for (const q of input.queueDepth ?? []) {
    const queueDepth: HealthSummaryQueueDepth = {
      depth: q.depth,
      ...(q.threshold !== undefined ? { threshold: q.threshold } : {}),
      breached: q.breached,
    };
    let fannedOut = false;
    for (const row of rows.values()) {
      if (row.endpoint === q.endpoint) {
        row.queueDepth = queueDepth;
        fannedOut = true;
      }
    }
    if (!fannedOut) {
      rows.set(tenantScopeKey(undefined, q.endpoint), { endpoint: q.endpoint, queueDepth });
    }
  }

  // Top-N tenants by delivery volume (deliveries dominate bytes for a
  // health reader); ties break by tenant name for a deterministic order.
  const tenantUsageTop: HealthSummaryTenantUsage[] = (input.usage ?? [])
    .slice()
    .sort(
      (a, b) =>
        deliveryTotal(b) - deliveryTotal(a) ||
        (a.tenant < b.tenant ? -1 : a.tenant > b.tenant ? 1 : 0)
    )
    .slice(0, topTenants)
    .map((u) => ({
      tenant: u.tenant,
      windowMs: u.windowMs,
      delivered: u.delivered,
      failed: u.failed,
      retried: u.retried,
      deadLetter: u.deadLetter,
      bytesIn: u.bytesIn,
      bytesOut: u.bytesOut,
      urgent: u.urgent,
    }));

  // WR-499: copy each configured lane's three counts into fresh
  // objects — the snapshot carries counts only (no endpoint, bucket,
  // key prefix, or secret material), and mutating the snapshot can
  // never touch the live offloader stats. The whole section is absent
  // when no lane is configured.
  const copyCounts = (
    c: HealthSummaryS3OffloadCounts
  ): HealthSummaryS3OffloadCounts => ({
    uploaded: c.uploaded,
    uploadFailures: c.uploadFailures,
    pending: c.pending,
  });
  const s3Offload: HealthSummaryS3Offload | undefined =
    input.s3Offload === undefined
      ? undefined
      : {
          ...(input.s3Offload.archive !== undefined
            ? { archive: copyCounts(input.s3Offload.archive) }
            : {}),
          ...(input.s3Offload.audit !== undefined
            ? { audit: copyCounts(input.s3Offload.audit) }
            : {}),
          ...(input.s3Offload.deadLetter !== undefined
            ? { deadLetter: copyCounts(input.s3Offload.deadLetter) }
            : {}),
        };
  const hasS3Lane =
    s3Offload !== undefined &&
    (s3Offload.archive !== undefined ||
      s3Offload.audit !== undefined ||
      s3Offload.deadLetter !== undefined);

  return {
    at: new Date().toISOString(),
    ...(input.retryBudget !== undefined
      ? {
          retryBudget: {
            retriesPerMinute: input.retryBudget.retriesPerMinute,
            depleted: input.retryBudget.depleted,
          },
        }
      : {}),
    ...(input.inboundRateLimit !== undefined
      ? {
          inboundRateLimit: {
            throttled: input.inboundRateLimit.throttled,
            effectivePerEndpointPerSecond: input.inboundRateLimit.effectivePerEndpointPerSecond,
            pendingDepth: input.inboundRateLimit.pendingDepth,
          },
        }
      : {}),
    ...(hasS3Lane ? { s3Offload: s3Offload! } : {}),
    endpoints: [...rows.values()],
    tenantUsageTop,
  };
}
