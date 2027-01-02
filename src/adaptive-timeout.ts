/**
 * WR-166: adaptive outbound timeout.
 *
 * A static per-attempt timeout is always a compromise: set it tight and
 * a legitimately slow endpoint gets killed mid-call; set it loose and a
 * hung fast endpoint holds a pool slot for the whole budget. This module
 * derives the per-attempt timeout from the endpoint's own recent latency
 * instead: `p99 * (1 + marginRatio)`, clamped to `[minTimeoutMs,
 * maxTimeoutMs]`.
 *
 * - A slow endpoint's p99 is high, so the timeout floats *above* its
 *   observed latency — the margin is headroom against false kills.
 * - A stable fast endpoint's p99 is low, so the timeout tightens — a
 *   hung request trips the adaptive cap instead of holding a connection
 *   for the whole static budget.
 * - Cold start (fewer than `minSamples` samples) falls back to
 *   `baseTimeoutMs`: the relay behaves exactly like the static
 *   configuration until it has evidence.
 *
 * Sampling basis: the module reuses {@link LatencyTracker} (WR-13) with
 * its accepted→delivered clock. That clock includes queue wait and
 * backoff between attempts, so the derived cap is conservative — the
 * margin exists precisely to absorb that slop. It is *not* a measurement
 * of a single downstream call; treat the timeout as a defensive ceiling,
 * not a precise SLO.
 *
 * Enforcement: the queue stamps the computed cap on the wire copy as
 * `RetryItem.adaptiveTimeoutMs`; the default sender enforces it exactly
 * like the WR-99 deadline budget (request destroyed on fire, typed
 * {@link AdaptiveTimeoutError}). The error carries no `statusCode`, so
 * `classifyFailure` routes it to `"retryable"` via the default
 * fallthrough — the normal backoff / circuit-breaker / dead-letter
 * path. No new failure class: an adaptive timeout is a transient
 * downstream condition, exactly like any other timeout. It composes with
 * the WR-99 deadline budget and WR-143 phase budgets — each arms its own
 * timer and the tightest fires first.
 *
 * Opt-in: when `RetryQueueOptions.adaptiveTimeout` is absent the wire
 * copy carries no adaptive timeout and behavior is byte-identical to the
 * static configuration. Custom (injected) senders simply ignore the
 * stamped field — same limitation as `deadlineBudgetMs`.
 *
 * Zero dependencies.
 */

import { LatencyTracker } from "./latency.ts";

/** Options for {@link AdaptiveTimeout}. */
export interface AdaptiveTimeoutOptions {
  /**
   * Cold-start per-attempt timeout in ms: used until `minSamples`
   * accepted→delivered samples exist for the endpoint, and the fallback
   * when the feature is misconfigured. Must be a finite number > 0.
   */
  baseTimeoutMs: number;
  /**
   * Headroom above the endpoint's recent p99: the timeout is
   * `p99 * (1 + marginRatio)`. Default: 0.5 (50% headroom). Must be a
   * finite number >= 0. Larger values kill slow endpoints less often
   * but tighten fast endpoints less.
   */
  marginRatio?: number;
  /**
   * Floor for the derived timeout in ms: the cap never tightens below
   * this, no matter how fast the endpoint is. Default: 100. Must be a
   * finite number > 0.
   */
  minTimeoutMs?: number;
  /**
   * Ceiling for the derived timeout in ms: the cap never loosens past
   * this, no matter how slow the endpoint is. Default:
   * `4 * baseTimeoutMs`. Must be a finite number > 0 and >=
   * `minTimeoutMs`.
   */
  maxTimeoutMs?: number;
  /**
   * Samples required before the timeout adapts (cold-start guard).
   * Default: 10. Must be an integer >= 1.
   */
  minSamples?: number;
  /**
   * Rolling sample window per endpoint, forwarded to the underlying
   * {@link LatencyTracker}. Default: 1024. Must be an integer >= 1.
   */
  maxSamplesPerEndpoint?: number;
  /** Clock in ms; defaults to `Date.now`. Injectable for deterministic tests. */
  now?: () => number;
}

/**
 * WR-334: a partial revision of the adaptive timeout config
 * (`baseTimeoutMs` / `marginRatio` / `minTimeoutMs` / `maxTimeoutMs` /
 * `minSamples`, at least one field set). Omitted fields keep their live
 * values; an empty patch is a `RangeError`. WR-354 adds
 * `maxSamplesPerEndpoint`: the sample window is revisable after all —
 * retune resizes the LatencyTracker in place (oldest samples evicted
 * on shrink, samples otherwise preserved), so the WR-334 "deliberately
 * not revisable" exclusion is superseded.
 */
export type AdaptiveTimeoutRevision = Partial<
  Pick<
    AdaptiveTimeoutOptions,
    | "baseTimeoutMs"
    | "marginRatio"
    | "minTimeoutMs"
    | "maxTimeoutMs"
    | "minSamples"
    | "maxSamplesPerEndpoint"
  >
>;

/** WR-334: live adaptive timeout config — the five formula inputs plus the sample window, after any revision. */
export interface AdaptiveTimeoutConfig {
  baseTimeoutMs: number;
  marginRatio: number;
  minTimeoutMs: number;
  maxTimeoutMs: number;
  minSamples: number;
  /** Rolling sample window per endpoint (WR-354, live-revisable via resize). */
  maxSamplesPerEndpoint: number;
}

/** Per-endpoint adaptive timeout view. All JSON-serializable. */
export interface AdaptiveTimeoutEndpointStats {
  endpoint: string;
  /** The timeout the next dispatch to this endpoint will be capped at. */
  timeoutMs: number;
  /** Samples currently in the rolling window. */
  samples: number;
  /** Recent p99 the timeout was derived from (`baseTimeoutMs` basis when cold). */
  p99Ms: number;
}

/**
 * The error a timeout-enforcing sender rejects with when the adaptive
 * per-attempt cap fires mid-call. Carries no `statusCode`, so
 * `classifyFailure` routes it to `"retryable"` — the normal backoff /
 * circuit-breaker / dead-letter path. The payload never rides along:
 * the error carries the target and the cap, never payload bytes.
 */
export class AdaptiveTimeoutError extends Error {
  /** Physical target the attempt was bound for. */
  readonly targetUrl: string;
  /** The adaptive cap (ms) the attempt was held to. */
  readonly timeoutMs: number;
  constructor(targetUrl: string, timeoutMs: number) {
    super(
      `adaptive outbound timeout: downstream call to ${targetUrl} ` +
        `exceeded ${Math.max(0, Math.round(timeoutMs))}ms (p99-derived) budget`
    );
    this.name = "AdaptiveTimeoutError";
    this.targetUrl = targetUrl;
    this.timeoutMs = timeoutMs;
  }
}

/** Validate an {@link AdaptiveTimeoutOptions}. Throws `RangeError` on anything invalid. */
export function assertValidAdaptiveTimeoutOptions(opts: unknown): void {
  if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
    throw new RangeError(`adaptiveTimeout must be an options object, got ${String(opts)}`);
  }
  const o = opts as Record<string, unknown>;
  const base = o.baseTimeoutMs;
  if (typeof base !== "number" || !Number.isFinite(base) || base <= 0) {
    throw new RangeError(`adaptiveTimeout.baseTimeoutMs must be a finite number > 0, got ${String(base)}`);
  }
  const margin = o.marginRatio ?? 0.5;
  if (typeof margin !== "number" || !Number.isFinite(margin) || margin < 0) {
    throw new RangeError(`adaptiveTimeout.marginRatio must be a finite number >= 0, got ${String(o.marginRatio)}`);
  }
  const min = o.minTimeoutMs ?? 100;
  if (typeof min !== "number" || !Number.isFinite(min) || min <= 0) {
    throw new RangeError(`adaptiveTimeout.minTimeoutMs must be a finite number > 0, got ${String(o.minTimeoutMs)}`);
  }
  const max = o.maxTimeoutMs ?? 4 * (base as number);
  if (typeof max !== "number" || !Number.isFinite(max) || max <= 0) {
    throw new RangeError(`adaptiveTimeout.maxTimeoutMs must be a finite number > 0, got ${String(o.maxTimeoutMs)}`);
  }
  if (max < min) {
    throw new RangeError(
      `adaptiveTimeout.maxTimeoutMs (${max}) must be >= minTimeoutMs (${min})`
    );
  }
  const minSamples = o.minSamples ?? 10;
  if (!Number.isInteger(minSamples) || (minSamples as number) < 1) {
    throw new RangeError(`adaptiveTimeout.minSamples must be an integer >= 1, got ${String(o.minSamples)}`);
  }
  const maxSamples = o.maxSamplesPerEndpoint ?? 1024;
  if (!Number.isInteger(maxSamples) || (maxSamples as number) < 1) {
    throw new RangeError(
      `adaptiveTimeout.maxSamplesPerEndpoint must be an integer >= 1, got ${String(o.maxSamplesPerEndpoint)}`
    );
  }
  if (o.now !== undefined && typeof o.now !== "function") {
    throw new RangeError(`adaptiveTimeout.now must be a function, got ${String(o.now)}`);
  }
}

/**
 * Per-endpoint adaptive outbound timeout, derived from recent
 * accepted→delivered latency percentiles.
 *
 * The queue feeds the same delivery-lifecycle events as the WR-13
 * latency tracker (`recordAccepted` on admission, `recordDelivered` on
 * success, `discard` on dead letter) and reads the next dispatch's cap
 * via `timeoutFor()`.
 */
export class AdaptiveTimeout {
  // WR-334: live-revisable via `retune()` (the constructor still
  // validates every value through the same gates), so these are
  // deliberately not `readonly`. WR-354: retune resizes the tracker
  // in place — the rolling samples survive, oldest-first eviction
  // only on shrink — so the sample window is revisable without
  // rebuilding the tracker.
  private baseTimeoutMs: number;
  private marginRatio: number;
  private minTimeoutMs: number;
  private maxTimeoutMs: number;
  private minSamples: number;
  private maxSamplesPerEndpoint: number;
  private readonly tracker: LatencyTracker;

  constructor(opts: AdaptiveTimeoutOptions) {
    assertValidAdaptiveTimeoutOptions(opts);
    this.baseTimeoutMs = opts.baseTimeoutMs;
    this.marginRatio = opts.marginRatio ?? 0.5;
    this.minTimeoutMs = opts.minTimeoutMs ?? 100;
    this.maxTimeoutMs = opts.maxTimeoutMs ?? 4 * opts.baseTimeoutMs;
    this.minSamples = opts.minSamples ?? 10;
    this.maxSamplesPerEndpoint = opts.maxSamplesPerEndpoint ?? 1024;
    // The tracker's own SLO bookkeeping is irrelevant here — only the
    // rolling p99 window is used — so sloMs just needs to be valid.
    this.tracker = new LatencyTracker({
      sloMs: this.baseTimeoutMs,
      maxSamplesPerEndpoint: this.maxSamplesPerEndpoint,
      now: opts.now,
    });
  }

  /**
   * WR-334: revise the live config (partial — omitted fields keep
   * their live values). Merge-then-validate reusing the construction
   * gates (`assertValidAdaptiveTimeoutOptions`, including the
   * `maxTimeoutMs >= minTimeoutMs` cross-check and, since WR-354, the
   * sample-window gate): an illegal patch throws `RangeError` and the
   * live values are left completely untouched, and an empty patch is a
   * `RangeError`. A patch equal to the live values is a silent no-op.
   * A real revision updates the six inputs in place, resizes the
   * tracker window in place (oldest samples evicted on shrink, the
   * rest preserved — the tracker is never rebuilt), and the next
   * `timeoutFor()` recomputes every endpoint from the new window; the
   * rolling samples are otherwise untouched — p99 only moves when the
   * window itself evicted samples. There are no derived caps to clear
   * (unlike WR-352: the timeout is computed live from p99 on every
   * read). Shrinking the window below `minSamples` returns an endpoint
   * to cold (samples < threshold → falls back to the new
   * `baseTimeoutMs`); widening keeps warm endpoints warm. Deliveries
   * already stamped keep their original cap, and in-flight attempts
   * are unaffected. Raising `minSamples` can return a warm endpoint
   * to cold (samples < new threshold → falls back to the new
   * `baseTimeoutMs`); lowering keeps warm endpoints warm.
   * Raising `baseTimeoutMs` does not affect warm endpoints' derived
   * cap (only the cold fallback). Tightening `maxTimeoutMs` takes
   * effect on the next dispatch immediately. Returns the live config
   * after the revision.
   */
  retune(patch: AdaptiveTimeoutRevision): AdaptiveTimeoutConfig {
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `adaptiveTimeout revision must be an object, got ${JSON.stringify(patch)}`
      );
    }
    if (
      patch.baseTimeoutMs === undefined &&
      patch.marginRatio === undefined &&
      patch.minTimeoutMs === undefined &&
      patch.maxTimeoutMs === undefined &&
      patch.minSamples === undefined &&
      patch.maxSamplesPerEndpoint === undefined
    ) {
      throw new RangeError(
        "adaptiveTimeout revision must set at least one of baseTimeoutMs, marginRatio, minTimeoutMs, maxTimeoutMs, minSamples, maxSamplesPerEndpoint"
      );
    }
    const next: AdaptiveTimeoutConfig = {
      baseTimeoutMs: patch.baseTimeoutMs ?? this.baseTimeoutMs,
      marginRatio: patch.marginRatio ?? this.marginRatio,
      minTimeoutMs: patch.minTimeoutMs ?? this.minTimeoutMs,
      maxTimeoutMs: patch.maxTimeoutMs ?? this.maxTimeoutMs,
      minSamples: patch.minSamples ?? this.minSamples,
      maxSamplesPerEndpoint: patch.maxSamplesPerEndpoint ?? this.maxSamplesPerEndpoint,
    };
    // Validate-then-apply: the merged values must pass the
    // construction gates (including the max >= min cross-check)
    // before any live value moves.
    assertValidAdaptiveTimeoutOptions(next);
    if (
      next.baseTimeoutMs === this.baseTimeoutMs &&
      next.marginRatio === this.marginRatio &&
      next.minTimeoutMs === this.minTimeoutMs &&
      next.maxTimeoutMs === this.maxTimeoutMs &&
      next.minSamples === this.minSamples &&
      next.maxSamplesPerEndpoint === this.maxSamplesPerEndpoint
    ) {
      return this.snapshot();
    }
    this.baseTimeoutMs = next.baseTimeoutMs;
    this.marginRatio = next.marginRatio;
    this.minTimeoutMs = next.minTimeoutMs;
    this.maxTimeoutMs = next.maxTimeoutMs;
    this.minSamples = next.minSamples;
    this.maxSamplesPerEndpoint = next.maxSamplesPerEndpoint;
    // A narrowed window rewrites the p99: resize the tracker in
    // place (oldest samples evicted, the rest preserved — the tracker
    // object is never rebuilt). Widening keeps every sample; the
    // resize is still the only window move. No derived caps exist to
    // clear — the next timeoutFor() computes live from the new window.
    this.tracker.resize(next.maxSamplesPerEndpoint);
    return this.snapshot();
  }

  /** WR-334: live config snapshot (the five formula inputs plus the sample window). */
  snapshot(): AdaptiveTimeoutConfig {
    return {
      baseTimeoutMs: this.baseTimeoutMs,
      marginRatio: this.marginRatio,
      minTimeoutMs: this.minTimeoutMs,
      maxTimeoutMs: this.maxTimeoutMs,
      minSamples: this.minSamples,
      maxSamplesPerEndpoint: this.maxSamplesPerEndpoint,
    };
  }

  /** Mark a delivery accepted: starts its latency clock. */
  recordAccepted(id: string): void {
    this.tracker.recordAccepted(id);
  }

  /** Mark a delivery delivered: appends its latency to the endpoint's window. */
  recordDelivered(id: string, endpoint: string): void {
    this.tracker.recordDelivered(id, endpoint);
  }

  /** Drop a pending accepted record without sampling (e.g. dead-lettered). */
  discard(id: string): void {
    this.tracker.discard(id);
  }

  /**
   * The per-attempt timeout (ms) for the next dispatch to `endpoint`:
   * `clamp(p99 * (1 + marginRatio), minTimeoutMs, maxTimeoutMs)`, or
   * `baseTimeoutMs` while the endpoint is cold (fewer than `minSamples`
   * samples).
   */
  timeoutFor(endpoint: string): number {
    const [s] = this.tracker.stats(endpoint);
    if (s === undefined || s.count < this.minSamples) return this.baseTimeoutMs;
    const adaptive = s.p99 * (1 + this.marginRatio);
    return Math.min(this.maxTimeoutMs, Math.max(this.minTimeoutMs, adaptive));
  }

  /**
   * WR-714: manually clear one endpoint's rolling latency samples
   * so its per-attempt cap returns to the cold-start
   * `baseTimeoutMs` immediately — the controller half of the
   * operator `POST /adaptive-timeout/reset` action. For the
   * downstream-repaired-after-a-latency-spike moment: a spike
   * that polluted the p99 window pins the derived cap at the
   * ceiling (or, after a repair, keeps it loosened by stale slow
   * samples) until the window rolls over on its own; forgetting
   * the samples now makes the very next dispatch cold again
   * instead of waiting out the window or restarting the relay.
   * Returns the cap before the reset, the cap after it (always
   * `baseTimeoutMs` — with no samples the endpoint is cold by
   * definition), and how many samples were cleared. An unknown
   * or already-cold endpoint is a no-op: `clearedSamples` 0 and
   * `previousTimeoutMs === timeoutMs === baseTimeoutMs`, with no
   * stats row created. Only the named endpoint moves; in-flight
   * attempts keep the cap stamped on them at dispatch and their
   * accepted clocks still sample on delivery, so fresh evidence
   * re-derives the cap once `minSamples` new samples land — the
   * guard is reset, never disabled. The six knobs are untouched
   * (they stay programmatic via `retune`).
   */
  reset(endpoint: string): {
    previousTimeoutMs: number;
    timeoutMs: number;
    clearedSamples: number;
  } {
    const previousTimeoutMs = this.timeoutFor(endpoint);
    const clearedSamples = this.tracker.clearEndpointSamples(endpoint);
    return {
      previousTimeoutMs,
      timeoutMs: this.timeoutFor(endpoint),
      clearedSamples,
    };
  }

  /** Per-endpoint adaptive timeout view for operator observability. */
  stats(): AdaptiveTimeoutEndpointStats[] {
    return this.tracker.stats().map((s) => ({
      endpoint: s.endpoint,
      timeoutMs: this.timeoutFor(s.endpoint),
      samples: s.count,
      p99Ms: s.count < this.minSamples ? this.baseTimeoutMs : s.p99,
    }));
  }
}

/**
 * Read the stamped per-attempt adaptive timeout off a wire item.
 * Returns `undefined` when the queue did not stamp one (feature off) —
 * the sender then keeps its current behavior untouched.
 */
export function readAdaptiveTimeoutMs(item: { adaptiveTimeoutMs?: unknown }): number | undefined {
  const v = item.adaptiveTimeoutMs;
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : undefined;
}
