import { mkdirSync, appendFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

/**
 * WR-155: structured delivery receipts — the business-semantic delivery
 * record. Metrics (`src/metrics.ts`) and the audit log answer "how is the
 * relay doing"; a receipt answers "what happened to *this* delivery":
 * which endpoint, on which attempt, how long it took, the last status
 * code, and the terminal outcome. The two layers are complementary, and
 * the receipt channel is strictly opt-in: disabled by default, zero
 * overhead when off.
 */

/** Terminal delivery outcomes a receipt can carry. */
export type DeliveryReceiptOutcome = "delivered" | "dead_letter";

/**
 * One delivery's terminal receipt. `attempt` is 1-based (the attempt that
 * settled it); `latencyMs` runs from queue admission to terminal;
 * `statusCode` is the last attempt's HTTP status, present only when the
 * sender actually saw a response. `traceId` / `tenant` ride along for
 * correlation with audit events and OTLP records.
 */
export interface DeliveryReceipt {
  deliveryId: string;
  endpoint: string;
  attempt: number;
  latencyMs: number;
  statusCode?: number;
  outcome: DeliveryReceiptOutcome;
  /** Terminal timestamp, on the receipt clock (`DeliveryReceiptOptions.now`). */
  at: number;
  traceId?: string;
  tenant?: string;
}

/**
 * Opt-in callbacks fired per terminal delivery. A callback that throws
 * never breaks the delivery path — the store records first and isolates
 * callback failures.
 */
export interface DeliveryReceiptCallbacks {
  onDelivered?: (receipt: DeliveryReceipt) => void;
  onFailed?: (receipt: DeliveryReceipt) => void;
}

/**
 * WR-467: patch for `RetryQueue.reviseDeliveryReceiptCallbacks` /
 * `RelayServer.reviseDeliveryReceiptCallbacks`. Each field is optional —
 * an omitted field keeps its live value; `null` clears that hook back
 * to no observer (the receipt is still recorded and still journaled,
 * only the forwarding stops). At least one field must be present, else
 * the patch throws `RangeError` and the live hooks are untouched.
 * Throws `Error` when delivery receipts were never configured —
 * enabling them needs a restart.
 */
export interface DeliveryReceiptCallbacksRevision {
  onDelivered?: ((receipt: DeliveryReceipt) => void) | null;
  onFailed?: ((receipt: DeliveryReceipt) => void) | null;
}

export interface DeliveryReceiptOptions extends DeliveryReceiptCallbacks {
  /**
   * How many receipts the in-memory ring keeps; older ones are evicted.
   * Default 1000. Must be a positive integer.
   */
  maxEntries?: number;
  /**
   * Optional persistence: receipts are appended as JSONL to
   * `<journalDir>/delivery-receipts.jsonl`, and the ring is recovered
   * from the file's tail on construction. The directory is created when
   * missing; all journal I/O is best-effort and never throws.
   */
  journalDir?: string;
  /** Receipt clock (for `at` and the `latencyMs` fallback). Defaults to `Date.now`. */
  now?: () => number;
}

/**
 * WR-586: live delivery-receipt store config snapshot — the resolved
 * ring bound, the journal directory (`null` when no journal), and the
 * per-callback presence (`'set'` / `'cleared'`), never a function body.
 * Returned by `RelayServer.getDeliveryReceiptsConfig()`; `undefined`
 * when receipts are disabled. Same four fields the WR-471 enable
 * audits as `current`.
 */
export interface DeliveryReceiptsConfig {
  maxEntries: number;
  journalDir: string | null;
  onDelivered: "set" | "cleared";
  onFailed: "set" | "cleared";
}

/**
 * WR-653: delivery-receipt store counters — the object
 * `DeliveryReceiptStore.stats()` returns. `stored` is the live ring
 * size, `dropped` the cumulative count of receipts evicted past the
 * ring bound (or trimmed by a bound revision), and `journalEnabled`
 * whether a journal directory is configured (a boolean only — the
 * path itself stays on the WR-586 config snapshot). Returned by
 * `RetryQueue.getDeliveryReceiptStats()` /
 * `RelayServer.getDeliveryReceiptStats()`; `undefined` when receipts
 * are disabled.
 */
export interface DeliveryReceiptStats {
  stored: number;
  dropped: number;
  journalEnabled: boolean;
}

/** Query filters for `DeliveryReceiptStore.query`. */
export interface DeliveryReceiptFilter {
  endpoint?: string;
  outcome?: DeliveryReceiptOutcome;
  /** Inclusive lower bound on `at`. */
  since?: number;
  /** Inclusive upper bound on `at`. */
  until?: number;
  /** Maximum receipts returned (newest first). */
  limit?: number;
}

const JOURNAL_FILE = "delivery-receipts.jsonl";

/** Bounded in-memory receipt log with an optional append-only JSONL journal. */
export class DeliveryReceiptStore {
  // WR-468: deliberately *not* readonly — `setMaxEntries` moves the
  // ring bound live, so the store reads this field on every `record`
  // and `recover` instead of caching the construction value.
  private maxEntries: number;
  // WR-469: deliberately *not* readonly either — `setJournalDir`
  // moves the journal directory live. `journalDir` is the directory
  // as configured (what the server audits as previous / current);
  // `journalPath` is the derived `<journalDir>/delivery-receipts.jsonl`
  // that `record` appends to and `recover` reads.
  private journalDir: string | undefined;
  private journalPath: string | undefined;
  private readonly now: () => number;
  private readonly ring: DeliveryReceipt[] = [];
  private dropped = 0;

  constructor(opts?: DeliveryReceiptOptions) {
    const maxEntries = opts?.maxEntries ?? 1000;
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError(`deliveryReceipts.maxEntries must be a positive integer, got ${maxEntries}`);
    }
    this.maxEntries = maxEntries;
    this.now = opts?.now ?? Date.now;
    const journalDir = opts?.journalDir;
    if (journalDir !== undefined) {
      if (typeof journalDir !== "string" || journalDir.length === 0) {
        throw new RangeError("deliveryReceipts.journalDir must be a non-empty string");
      }
      try {
        mkdirSync(journalDir, { recursive: true });
      } catch {
        // Best-effort: without a writable directory the journal stays off,
        // the in-memory ring still works.
      }
      this.journalDir = journalDir;
      this.journalPath = join(journalDir, JOURNAL_FILE);
      this.recover();
    }
  }

  /** WR-469: the live journal directory, or `undefined` when no
   * journal was configured. The server reads this before and after a
   * revision to audit the directory strings as `previous` / `current`. */
  getJournalDir(): string | undefined {
    return this.journalDir;
  }

  /**
   * WR-469: move the journal directory live — the store-side setter
   * behind `RetryQueue.reviseDeliveryReceiptJournalDir`. A non-string
   * or empty directory throws `RangeError` (same check as the
   * constructor) and the live path is left completely untouched. A
   * missing directory is created best-effort, as at construction. The switch takes
   * effect from the next `record`: the old journal file is never
   * rewritten and never deleted — it stays on disk as the archive —
   * receipts already written there are not migrated and not replayed,
   * and the ring and `dropped` are untouched. Revising to the same
   * directory (compared after `join`, so `./receipts` and `receipts`
   * are the same directory) is a silent no-op. A restart recovers
   * only the current directory's tail — receipts journaled to a
   * previous directory are not recovered.
   *
   * WR-470: the "never configured" Error above is gone — calling
   * this on a journal-less store now *enables* the journal instead
   * of throwing (the whole-store gate, receipts never configured at
   * all, still lives in the queue layer). The enable validates
   * before installing, creates the directory best-effort, adopts the
   * path, and then `recover()`s the new journal's tail into the ring
   * — receipts already on disk are not lost. The recover can push
   * the ring past `maxEntries` (the ring may already hold live
   * receipts recorded while the journal was off), so the enable
   * trims the oldest receipts back to the bound and the trimmed
   * count joins `dropped`, exactly as over-capacity eviction in
   * `record` — the ring invariant `stored <= maxEntries` holds at
   * all times. A restart restores the construction state (journal
   * off) — the enable is live-only.
   */
  setJournalDir(journalDir: string): void {
    if (typeof journalDir !== "string" || journalDir.length === 0) {
      throw new RangeError("deliveryReceipts.journalDir must be a non-empty string");
    }
    if (join(journalDir, JOURNAL_FILE) === this.journalPath) return;
    try {
      mkdirSync(journalDir, { recursive: true });
    } catch {
      // Best-effort, as at construction: if the directory cannot be
      // created the new path is still adopted and journal writes fail
      // silently per `record` — the in-memory ring still works.
    }
    const enabling = this.journalPath === undefined;
    this.journalDir = journalDir;
    this.journalPath = join(journalDir, JOURNAL_FILE);
    if (enabling) {
      // WR-470: pull the new journal's tail into the ring, as the
      // constructor does — then re-assert the ring bound (see the
      // doc comment above).
      this.recover();
      if (this.ring.length > this.maxEntries) {
        const removed = this.ring.length - this.maxEntries;
        this.ring.splice(0, removed);
        this.dropped += removed;
      }
    }
  }

  /** WR-468: the live ring bound. `record` / `recover` read this on
   * every call, so a revision via `setMaxEntries` takes effect
   * immediately without a restart. */
  getMaxEntries(): number {
    return this.maxEntries;
  }

  /**
   * WR-468: move the ring bound live — the store-side setter behind
   * `RetryQueue.reviseDeliveryReceiptMaxEntries`. A non-positive
   * integer throws `RangeError` and the live bound and ring are
   * untouched; the same value is a silent no-op. Tightening trims
   * the oldest receipts to the new bound on the spot and the trimmed
   * count joins `dropped`, exactly as with over-capacity eviction
   * in `record`; widening only moves the bound, the ring stays whole.
   * The journal file is never rewritten — already-journaled receipts
   * stay journaled — and a later `recover` still reads the tail by
   * the bound in force at construction of the *new* store.
   */
  setMaxEntries(maxEntries: number): void {
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError(
        `deliveryReceipts.maxEntries must be a positive integer, got ${maxEntries}`
      );
    }
    if (maxEntries === this.maxEntries) return;
    this.maxEntries = maxEntries;
    if (this.ring.length > maxEntries) {
      const removed = this.ring.length - maxEntries;
      this.ring.splice(0, removed);
      this.dropped += removed;
    }
  }

  /** Stamp `at`, append to the ring (evicting the oldest past capacity),
   * and append to the journal when configured. Returns the stored receipt. */
  record(input: Omit<DeliveryReceipt, "at">): DeliveryReceipt {
    const receipt: DeliveryReceipt = { ...input, at: this.now() };
    this.ring.push(receipt);
    if (this.ring.length > this.maxEntries) {
      this.ring.splice(0, this.ring.length - this.maxEntries);
      this.dropped += 1;
    }
    if (this.journalPath !== undefined) {
      try {
        appendFileSync(this.journalPath, JSON.stringify(receipt) + "\n");
      } catch {
        // A failed journal write must never break the delivery path.
      }
    }
    return receipt;
  }

  /** Newest-first query over the in-memory ring. */
  query(filter?: DeliveryReceiptFilter): DeliveryReceipt[] {
    const out: DeliveryReceipt[] = [];
    for (let i = this.ring.length - 1; i >= 0; i--) {
      const r = this.ring[i];
      if (filter?.endpoint !== undefined && r.endpoint !== filter.endpoint) continue;
      if (filter?.outcome !== undefined && r.outcome !== filter.outcome) continue;
      if (filter?.since !== undefined && r.at < filter.since) continue;
      if (filter?.until !== undefined && r.at > filter.until) continue;
      out.push({ ...r });
      if (filter?.limit !== undefined && out.length >= filter.limit) break;
    }
    return out;
  }

  /** Export the ring as JSONL (newest last, matching the journal order). */
  exportJsonl(): string {
    return this.ring.map((r) => JSON.stringify(r)).join("\n") + (this.ring.length > 0 ? "\n" : "");
  }

  stats(): DeliveryReceiptStats {
    return { stored: this.ring.length, dropped: this.dropped, journalEnabled: this.journalPath !== undefined };
  }

  /** Load the journal's tail into the ring; malformed lines are skipped. */
  private recover(): void {
    if (this.journalPath === undefined || !existsSync(this.journalPath)) return;
    try {
      const lines = readFileSync(this.journalPath, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      const tail = lines.slice(-this.maxEntries);
      for (const line of tail) {
        try {
          const parsed = JSON.parse(line) as DeliveryReceipt;
          if (
            typeof parsed.deliveryId === "string" &&
            typeof parsed.endpoint === "string" &&
            (parsed.outcome === "delivered" || parsed.outcome === "dead_letter")
          ) {
            this.ring.push(parsed);
          }
        } catch {
          // Skip corrupt lines; the journal stays append-only.
        }
      }
    } catch {
      // A failed recovery starts with an empty ring, never a crash.
    }
  }
}
