/**
 * WR-107: relay mesh forwarding.
 *
 * A mesh is two or more relays chained so an event can hop from relay A
 * to relay B before reaching the final downstream. The forwarding itself
 * needs no new transport: relay A simply targets relay B's inbound
 * endpoint, and the *mutual trust* between the hops rides the existing
 * mechanisms —
 *
 * - relay A signs the outbound delivery with `x-relay-signature`
 *   (WR-26 outbound signing);
 * - relay B verifies it with a registered verifier holding relay A's key
 *   (WR-01 verifier registry, WR-20 rotation, WR-29 per-endpoint rules).
 *
 * What this module adds is the mesh *protocol* on top of that trust:
 *
 * - the `x-relay-hops` header counts how many relays the event has
 *   traversed (0 = arrived directly from a producer);
 * - inbound parsing + a `maxHops` loop guard: an event that already
 *   traversed `maxHops` relays is rejected 400 (`mesh_hop_limit_exceeded`)
 *   instead of looping forever through a misconfigured cycle
 *   (A → B → A → …);
 * - the hop count rides the `RetryItem` (`meshHops`) through enqueue,
 *   retries, dead-letter + replay, and the durable-queue journal, and is
 *   stamped back out as `x-relay-hops: meshHops + 1` on every outbound
 *   wire request;
 * - `traceId` needs no mesh-specific handling: the relay already forces
 *   `x-trace-id` downstream (WR-18), so one trace threads the whole mesh;
 * - the hop count lands on the `accepted` / `delivered` / `dead_letter`
 *   audit events and on two Prometheus counters
 *   (`relay_mesh_forwarded_total`, `relay_mesh_hop_limit_rejections_total`).
 *
 * Trust model (read this before wiring a mesh): `x-relay-hops` is a
 * *cooperative* loop guard, not a security boundary — `x-relay-signature`
 * covers the body, not the header, so a man in the middle could bump the
 * count. Run mesh links over TLS and verify the peer's signature with a
 * registered key; treat the hop count as operator telemetry. A malformed
 * header is fail-closed (400 `mesh_hops_invalid`), and when mesh is
 * disabled (the default) the header is stripped at intake and never
 * stamped — zero behavior change for non-mesh relays.
 *
 * WR-112 upgrades the link to mutual TLS (opt-in, `mesh.mtls`): inbound,
 * a request that claims to be a mesh peer (presents `x-relay-signature`)
 * must additionally present a client certificate verified through the
 * inbound-mtls chain (WR-103: CA + fingerprint whitelist, certificate
 * required on the mesh path); outbound, a mesh hop is only sent over
 * `https:` and only with a client identity configured (WR-36
 * `tlsClientCerts`). Either side missing → the hop is refused.
 */

export const RELAY_HOPS_HEADER = "x-relay-hops";

/** Default hop budget when `maxHops` is not configured. */
export const DEFAULT_MAX_MESH_HOPS = 8;

/** Server option: `mesh?: MeshOptions`. Absent = mesh disabled. */
export interface MeshOptions {
  /**
   * Maximum relay hops an event may traverse. An inbound event whose
   * `x-relay-hops` is already at this count is rejected 400. Must be an
   * integer >= 1. Default: 8.
   */
  maxHops?: number;
  /**
   * WR-112: mutual TLS on the mesh link (opt-in; absent = disabled).
   * Presence enables it — there is nothing else to tune here, because
   * both halves reuse existing trust material:
   *
   * - inbound: a request claiming to be a mesh peer (it presents
   *   `x-relay-signature`) must present a client certificate verified
   *   through the `inboundMtls` chain (WR-103) — the CA chain plus the
   *   fingerprint whitelist, with the certificate required on the mesh
   *   path. (When the global `inboundMtls.requireCert` is already true
   *   the mesh gate is redundant and skipped.)
   * - outbound: a mesh hop is only forwarded over `https:` and only
   *   with a client identity configured for the peer endpoint (WR-36
   *   `tlsClientCerts`, WR-198 target resolution — exact, wildcard, or
   *   path-prefix match). A mesh hop to a peer
   *   without one is refused locally instead of being sent
   *   unauthenticated.
   *
   * Enabling it requires `inboundMtls` with TLS terminated on the intake
   * listener — a client certificate cannot be verified without a TLS
   * handshake — so the server throws `RangeError` at startup otherwise
   * (fail-fast, never a silent no-op).
   */
  mtls?: MeshMtlsOptions;
}

/**
 * WR-112: marker for mesh-link mutual TLS. Empty by design — trust
 * material lives where it already lives (`inboundMtls` for the
 * inbound chain, `tlsClientCerts` for outbound identities), so there is
 * nothing new to configure and nothing that can disagree.
 */
export interface MeshMtlsOptions {}

export interface ResolvedMeshConfig {
  maxHops: number;
  /** Present only when `mesh.mtls` was configured. */
  mtls?: boolean;
}

/**
 * Validate the `mesh` server option. Returns `undefined` when mesh is
 * disabled (option absent) so call sites can branch on a single check.
 * Throws `RangeError` on invalid configuration (fail-fast, the repo's
 * convention for contradictory/illegal options).
 */
export function assertValidMeshOptions(opts?: MeshOptions): ResolvedMeshConfig | undefined {
  if (opts === undefined) return undefined;
  const maxHops = opts.maxHops ?? DEFAULT_MAX_MESH_HOPS;
  if (!Number.isInteger(maxHops) || maxHops < 1) {
    throw new RangeError(`mesh.maxHops must be an integer >= 1, got ${opts.maxHops}`);
  }
  if (opts.mtls !== undefined) {
    // A marker object: presence enables. Anything else is a typo that
    // must not silently disable mutual TLS.
    if (typeof opts.mtls !== "object" || opts.mtls === null || Array.isArray(opts.mtls)) {
      throw new RangeError(`mesh.mtls must be an object, got ${JSON.stringify(opts.mtls)}`);
    }
  }
  return { maxHops, ...(opts.mtls !== undefined ? { mtls: true as const } : {}) };
}

/**
 * Parse the inbound `x-relay-hops` header. Absent = 0: the event arrived
 * directly from a producer and no relay has forwarded it yet. Throws
 * `RangeError` on malformed values (fail-closed — a forged hop count
 * never enters the mesh accounting).
 */
export function parseRelayHops(raw: string | string[] | undefined): number {
  if (raw === undefined) return 0;
  const first = Array.isArray(raw) ? raw[0] : raw;
  if (typeof first !== "string" || !/^\d+$/.test(first)) {
    throw new RangeError(`invalid ${RELAY_HOPS_HEADER}: ${String(first)}`);
  }
  const n = Number(first);
  if (!Number.isSafeInteger(n)) {
    throw new RangeError(`invalid ${RELAY_HOPS_HEADER}: ${String(first)}`);
  }
  return n;
}

/** The hop count stamped on the outbound wire request for this item. */
export function nextRelayHops(hops: number): number {
  return hops + 1;
}

function escapeLabelValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/"/g, '\\"');
}

/**
 * WR-667: one mesh counter row, as returned by `MeshMetrics.series()`
 * and the operator `GET /mesh-stats` route. `kind` names the counter:
 * `forwarded` (deliveries stamped toward the next hop),
 * `hop_limit_rejected` (inbound events refused by the `maxHops` loop
 * guard), or `mtls_rejected` (mesh-peer claims refused for a missing
 * or invalid client certificate). `endpoint` is the counter's label
 * value: the target URL for `forwarded` / `hop_limit_rejected`, and
 * the inbound request path for `mtls_rejected` (that rejection happens
 * at intake, before the target URL is resolved -- the same value the
 * Prometheus exposition labels `path`).
 */
export interface MeshMetricsRow {
  kind: "forwarded" | "hop_limit_rejected" | "mtls_rejected";
  endpoint: string;
  count: number;
}

/**
 * Activity-gated mesh counters. Rendered into the Prometheus exposition
 * by the server's `/metrics` handler; renders `""` while no mesh traffic
 * has been seen, so an untouched relay's exposition is byte-identical.
 */
export class MeshMetrics {
  private readonly forwarded = new Map<string, number>();
  private readonly hopLimitRejections = new Map<string, number>();
  private readonly mtlsRejections = new Map<string, number>();

  /** One outbound delivery stamped with an incremented `x-relay-hops`. */
  recordForwarded(endpoint: string): void {
    this.forwarded.set(endpoint, (this.forwarded.get(endpoint) ?? 0) + 1);
  }

  /** One inbound event rejected for exceeding `maxHops`. */
  recordHopLimitRejected(endpoint: string): void {
    this.hopLimitRejections.set(endpoint, (this.hopLimitRejections.get(endpoint) ?? 0) + 1);
  }

  /**
   * WR-112: one inbound mesh-peer claim rejected for a missing/invalid
   * client certificate. Labeled by request path — the rejection happens
   * at intake, before the target URL is resolved.
   */
  recordMtlsRejected(path: string): void {
    this.mtlsRejections.set(path, (this.mtlsRejections.get(path) ?? 0) + 1);
  }

  /**
   * WR-667: current counter rows -- one per (kind, endpoint) ever
   * counted, grouped by kind in render order (`forwarded`,
   * `hop_limit_rejected`, `mtls_rejected`) and first-seen within each
   * kind. `[]` while no mesh traffic has been seen. Pure read: it
   * records nothing and triggers no forwarding or rejection path.
   */
  series(): MeshMetricsRow[] {
    const rows: MeshMetricsRow[] = [];
    for (const [endpoint, count] of this.forwarded) {
      rows.push({ kind: "forwarded", endpoint, count });
    }
    for (const [endpoint, count] of this.hopLimitRejections) {
      rows.push({ kind: "hop_limit_rejected", endpoint, count });
    }
    for (const [endpoint, count] of this.mtlsRejections) {
      rows.push({ kind: "mtls_rejected", endpoint, count });
    }
    return rows;
  }

  render(): string {
    const blocks: Record<
      MeshMetricsRow["kind"],
      { metric: string; help: string; label: string }
    > = {
      forwarded: {
        metric: "relay_mesh_forwarded_total",
        help: "Deliveries forwarded toward the next mesh hop (x-relay-hops stamped).",
        label: "endpoint",
      },
      hop_limit_rejected: {
        metric: "relay_mesh_hop_limit_rejections_total",
        help: "Inbound events rejected for exceeding the mesh maxHops loop guard.",
        label: "endpoint",
      },
      mtls_rejected: {
        metric: "relay_mesh_mtls_rejects_total",
        help: "Inbound mesh-peer claims rejected for a missing or invalid TLS client certificate (mesh.mtls).",
        label: "path",
      },
    };
    const lines: string[] = [];
    let current: MeshMetricsRow["kind"] | undefined;
    for (const row of this.series()) {
      const block = blocks[row.kind];
      if (row.kind !== current) {
        current = row.kind;
        lines.push(`# HELP ${block.metric} ${block.help}`);
        lines.push(`# TYPE ${block.metric} counter`);
      }
      lines.push(
        `${block.metric}{${block.label}="${escapeLabelValue(row.endpoint)}"} ${row.count}`
      );
    }
    return lines.length === 0 ? "" : lines.join("\n") + "\n";
  }
}
