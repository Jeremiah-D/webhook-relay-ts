/**
 * WR-111: operator API route registry + OpenAPI 3.1 document generation.
 *
 * The operator surface (`handleOperator` in `src/server.ts`) used to list
 * its routes in three separate places — the split-plane gate
 * (`isOperatorPath`), the "not found" recognition check, and the
 * "method not allowed" check — with no single source of truth. This
 * module is that source: every operator route is declared once, with its
 * OpenAPI path template, its runtime matcher, its allowed methods, and
 * the parameters it accepts. `src/server.ts` derives both the 404
 * recognition check and the 405 method check from the registry, and
 * `GET /openapi.json` serves the generated document — so the spec can
 * only drift from the server if the registry itself is wrong, and the
 * snapshot test (`test/openapi.test.ts`) pins the registry's route
 * inventory to catch exactly that.
 *
 * Conventions (mirroring the server):
 * - Every route is behind the operator bearer token (`operatorToken` or
 *   an `operatorKeys` ring entry): 404 when no operator credential is
 *   configured (fail-closed), 403 on a bad bearer.
 * - WR-82 scopes: GET routes need the `read` scope, mutating routes
 *   (POST/PUT/PATCH/DELETE) need `admin`. The spec records this as the
 *   `x-required-scope` vendor extension on each operation.
 * - Declaration order matters where patterns overlap: `/endpoints/pause`,
 *   `/endpoints/resume`, `/endpoints/enable`, and the WR-230 bulk
 *   routes are declared before `/endpoints/{id}`, whose pattern
 *   excludes them with a negative lookahead anyway, so no pathname
 *   matches two routes.
 *
 * Zero dependencies (pure data + string building).
 */

export type OperatorHttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

/** One query parameter accepted by a route. All operator query params are optional. */
export interface OperatorRouteQueryParam {
  name: string;
  type: "string" | "integer" | "boolean";
  description: string;
  /** Allowed values, when the server validates against an enum. */
  enum?: string[];
  /** Notes on repeated/edge behavior the server implements. */
  note?: string;
}

/** One `{param}` segment of an OpenAPI path template. Always required. */
export interface OperatorRoutePathParam {
  name: string;
  description: string;
  enum?: string[];
}

/** The JSON request body a POST route accepts. */
export interface OperatorRouteBody {
  description: string;
  required: string[];
  properties: Record<
    string,
    { type: string; description: string; items?: { type: string }; enum?: string[] }
  >;
}

export interface OperatorRoute {
  /**
   * OpenAPI path template, e.g. `/dead-letter/{id}/replay`.
   */
  path: string;
  /**
   * Runtime matcher. Must accept exactly the pathnames the server
   * dispatches for this route — anchored, no partial matches.
   */
  pattern: RegExp;
  methods: OperatorHttpMethod[];
  summary: string;
  description: string;
  /** What a 200 response carries (shape summary, not a full schema). */
  okDescription: string;
  queryParams?: OperatorRouteQueryParam[];
  pathParams?: OperatorRoutePathParam[];
  requestBody?: OperatorRouteBody;
}

const exact = (path: string): RegExp =>
  new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`);

/**
 * The full operator route inventory. Order is documentation order
 * (dead letters, audit, observability, replay control, config, misc);
 * runtime matching is order-independent — no two patterns overlap.
 */
export const OPERATOR_ROUTES: readonly OperatorRoute[] = [
  {
    path: "/dead-letter",
    pattern: exact("/dead-letter"),
    methods: ["GET"],
    summary: "List dead-letter entries (metadata only)",
    description:
      "Live dead-letter queue entries. Payloads are never exposed here — only metadata (id, targetUrl, attempts, lastError, deadLetteredAt, payloadBytes, encrypted flag).",
    okDescription: "JSON array of dead-letter entry metadata objects.",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Restrict the list to one tenant's entries.",
      },
    ],
  },
  {
    path: "/dead-letter/export",
    pattern: exact("/dead-letter/export"),
    methods: ["GET"],
    summary: "Export dead-letter entries (filtered download)",
    description:
      "WR-128: stream dead-letter entries as JSONL or CSV, filtered by endpoint/tenant/since/until (ms epoch or ISO-8601, inclusive). Sealed payloads (WR-11) are transparently decrypted; per-row payloads are truncated past 64 KiB (CSV cells carry a ...[truncated] marker, JSONL rows a payloadTruncated flag). Exports larger than 10000 rows answer 409 — re-request with ?cursor= to page (cursor is an inclusive start id). Audited as `dead_letter_exported`.",
    okDescription:
      "JSONL or CSV stream of dead-letter rows, with x-export-has-more / x-export-next-cursor headers for paging.",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Only export entries dead-lettered for this target URL.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Only export this tenant's entries.",
      },
      {
        name: "since",
        type: "string",
        description: "ms epoch or ISO-8601 lower bound (inclusive) on deadLetteredAt.",
      },
      {
        name: "until",
        type: "string",
        description: "ms epoch or ISO-8601 upper bound (inclusive) on deadLetteredAt.",
      },
      {
        name: "format",
        type: "string",
        description: '"jsonl" (default) or "csv".',
      },
      {
        name: "cursor",
        type: "string",
        description:
          "Inclusive dead-letter id to start the page at; pages hold 10000 rows in dead-letter order.",
      },
    ],
  },
  {
    path: "/dead-letter/stats",
    pattern: exact("/dead-letter/stats"),
    methods: ["GET"],
    summary: "Dead-letter queue statistics",
    description:
      "WR-64 observability: live entry count, retention purges so far, and live entries per logical endpoint.",
    okDescription: "JSON object with live/retention/per-endpoint counters.",
  },
  {
    path: "/dead-letter/clusters",
    pattern: exact("/dead-letter/clusters"),
    methods: ["GET", "POST"],
    summary: "Dead-letter error-signature clusters (list / replay)",
    description:
      "WR-175: GET lists dead-letter entries clustered by (endpoint, failure_class, normalized error signature) — error messages are templated (numbers/UUIDs/timestamps/hex become placeholders), count-descending, each cluster carrying count, firstSeen/lastSeen, and a sample entry for drill-in. POST replays every dead letter matching the cluster selector {endpoint, failureClass?, signature?} with the same fresh-budget semantics and WR-135/WR-149 gates as POST /dead-letter/replay (dryRun supported, approvalToken or the x-replay-approval-token header when two-phase approval is enabled). A selector that matches nothing answers 404. Audited as `dead_letter_cluster_replayed`.",
    okDescription:
      "GET: `{ clusters: [...] }`. POST: `{ replayed, failed, skipped }`, or `{ dryRun: true, entries }` for a preview.",
    queryParams: [
      {
        name: "top",
        type: "integer",
        description: "Return at most this many clusters (default 50).",
      },
    ],
    requestBody: {
      description: "Cluster replay selector; endpoint is required, the rest optional.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "The endpoint (targetUrl) the cluster was dead-lettered for.",
        },
        failureClass: {
          type: "string",
          description: "Restrict the replay to one failure_class (e.g. \"retryable\").",
        },
        signature: {
          type: "string",
          description: "Restrict the replay to one normalized error signature.",
        },
        dryRun: {
          type: "boolean",
          description: "Preview only: return the would-be-replayed metadata with zero side effects.",
        },
        approvalToken: {
          type: "string",
          description:
            "WR-135: one-shot approval token; required for a real replay when two-phase approval is enabled, never for a dry run. The x-replay-approval-token header is an alternative carrier.",
        },
        force: {
          type: "boolean",
          description:
            "WR-149: override the replay-idempotency guard for the whole cluster (replay even when a newer delivered copy exists, audited per entry as `replay_forced`).",
        },
      },
    },
  },
  {
    path: "/dead-letter/replay",
    pattern: exact("/dead-letter/replay"),
    methods: ["POST"],
    summary: "Batch-replay dead letters",
    description:
      "WR-23: replay dead letters back into the delivery queue with a fresh retry budget, grouped per endpoint. `dryRun: true` returns the would-be-replayed metadata with zero side effects (nothing re-queued, nothing audited, payloads never touched). WR-135: when two-phase replay approval is enabled, a real (non-dry-run) replay consumes a one-shot `approvalToken` issued by `POST /dead-letter/replay/approve-request` — pass it in the body or the `x-replay-approval-token` header; missing, expired, reused, or scope-mismatched tokens answer 403. WR-149: when the replay-idempotency guard is enabled, entries whose (endpoint, payload) was delivered after dead-lettering are suppressed (`skipped`, audited as `replay_skipped_delivered`) unless `force: true` overrides the guard (audited as `replay_forced`).",
    okDescription:
      "`{ replayed, failed, skipped }`, or `{ dryRun: true, entries: [...] }` for a dry run (suppressible rows carry `will_skip: true`).",
    requestBody: {
      description: "Replay filter; all fields optional.",
      required: [],
      properties: {
        endpoint: { type: "string", description: "Only replay entries for this target URL." },
        tenant: { type: "string", description: "Only replay this tenant's entries." },
        ids: {
          type: "array",
          items: { type: "string" },
          description: "Only replay these dead-letter ids; unknown ids are an explicit error.",
        },
        dryRun: { type: "boolean", description: "Preview only: return metadata, change nothing." },
        force: {
          type: "boolean",
          description:
            "WR-149: override the replay-idempotency guard — replay entries even when a newer delivered copy of the same (endpoint, payload) exists. Audited per entry as `replay_forced`.",
        },
        approvalToken: {
          type: "string",
          description:
            "WR-135: one-shot approval token (see POST /dead-letter/replay/approve-request); required for a real replay when two-phase approval is enabled, never for a dry run. The x-replay-approval-token header is an alternative carrier.",
        },
      },
    },
  },
  {
    path: "/dead-letter/replay/approve-request",
    pattern: exact("/dead-letter/replay/approve-request"),
    methods: ["POST"],
    summary: "Issue a one-shot replay approval token",
    description:
      "WR-135: two-phase approval for dead-letter replays (opt-in via `replayApproval`). Issues a one-shot `approvalToken` (default TTL 5 minutes, configurable) scoped to the requested filter — `endpoint` / `tenant` / `ids`; an empty scope approves any replay. A real (non-dry-run) `POST /dead-letter/replay` or `POST /dead-letter/{id}/replay` consumes the token; missing, expired, reused, or scope-mismatched tokens answer 403, and dry-run previews never need approval. Token consumption is audited as `replay_approved`; executing with an expired token is audited as `replay_approval_expired`. 404 when replay approval is not configured.",
    okDescription: "`{ approvalToken, expiresAt }` — the token and its expiry as a unix-ms timestamp.",
    requestBody: {
      description: "Approval scope; all fields optional.",
      required: [],
      properties: {
        endpoint: { type: "string", description: "Restrict the token to this target URL." },
        tenant: { type: "string", description: "Restrict the token to this tenant's entries." },
        ids: {
          type: "array",
          items: { type: "string" },
          description: "Restrict the token to these dead-letter ids.",
        },
      },
    },
  },
  {
    path: "/dead-letter/{id}/replay",
    pattern: /^\/dead-letter\/([^/]+)\/replay$/,
    methods: ["POST"],
    summary: "Replay one dead letter",
    description:
      "Re-queue a single dead-letter entry with a fresh retry budget. Audited as `dead_letter_replayed`. WR-135: when two-phase replay approval is enabled, the replay consumes a one-shot `approvalToken` (body or `x-replay-approval-token` header); missing, expired, reused, or scope-mismatched tokens answer 403. WR-149: the optional JSON body accepts `force: true` to override the replay-idempotency guard (replay even when a newer delivered copy exists, audited as `replay_forced`); when the guard suppresses the replay the response is `{ id, replayed: false, skipped: true }` (audited as `replay_skipped_delivered`).",
    okDescription: "`{ id, replayed: true }`, `{ id, replayed: false, skipped: true }` when the WR-149 guard suppresses it, or 404 for an unknown id.",
    pathParams: [{ name: "id", description: "The dead-letter entry id." }],
    requestBody: {
      description: "Optional replay modifiers; all fields optional.",
      required: [],
      properties: {
        approvalToken: {
          type: "string",
          description:
            "WR-135: one-shot approval token (see POST /dead-letter/replay/approve-request); required when two-phase approval is enabled. The x-replay-approval-token header is an alternative carrier.",
        },
        force: {
          type: "boolean",
          description:
            "WR-149: override the replay-idempotency guard — replay even when a newer delivered copy of the same (endpoint, payload) exists. Audited as `replay_forced`.",
        },
      },
    },
  },
  {
    path: "/dead-letter/{id}/purge",
    pattern: /^\/dead-letter\/([^/]+)\/purge$/,
    methods: ["POST"],
    summary: "Manually purge one dead letter",
    description:
      "WR-689: permanently delete a single dead-letter entry on operator request (e.g. a sensitive payload, an upstream-retracted event, or a compliance erasure) instead of waiting for the retention TTL. Audited as `dead_letter_manually_purged` (id + operator keyId only, never payload/endpoint material). The queue guard is a dedicated tri-state method (`RetryQueue.purgeDeadLetterManually`): an entry currently claimed by an in-progress replay answers 409 and is retained, an unknown or already-purged id answers a fail-closed 404 with no audit event, and the WR-493 S3-offloader purge hook keeps its existing boolean semantics untouched. Distinct from retention auto-purge (TTL sweep, audited as `dead_letter_purged`) and from the S3 offloader's delete-local-after-upload purge (best-effort bookkeeping, deliberately unaudited). No bulk/filter purge and no payload read over HTTP.",
    okDescription: "`{ id, purged: true }`, 409 when a replay claims the entry, or 404 for an unknown id.",
    pathParams: [{ name: "id", description: "The dead-letter entry id." }],
  },
  {
    path: "/dead-letter/auto-replay/status",
    pattern: exact("/dead-letter/auto-replay/status"),
    methods: ["GET"],
    summary: "Dead-letter auto-replay status",
    description:
      "WR-31: status of the opt-in scheduled dead-letter replayer. Readable even when never configured (`enabled: false` explains the empty control surface).",
    okDescription:
      "`{ enabled, paused, stopped, consecutiveEmptyRounds, totalReplayed, lastRunAt, nextRunAt }`.",
  },
  {
    path: "/dead-letter/auto-replay/pause",
    pattern: exact("/dead-letter/auto-replay/pause"),
    methods: ["POST"],
    summary: "Pause dead-letter auto-replay",
    description:
      "Freeze the auto-replay schedule with state retained: a pending round is cancelled, but the rounds counter and totals survive for resume.",
    okDescription: "`{ paused: true }`, or 404 when auto-replay is not configured.",
  },
  {
    path: "/dead-letter/auto-replay/resume",
    pattern: exact("/dead-letter/auto-replay/resume"),
    methods: ["POST"],
    summary: "Resume dead-letter auto-replay",
    description:
      "Resume a paused scheduler. Resuming a rounds-exhausted scheduler is the operator's explicit “try again”: the counter resets to 0 and the schedule restarts.",
    okDescription: "`{ paused: false, restarted }`, or 404 when auto-replay is not configured.",
  },
  {
    path: "/dead-letter/auto-replay/trigger",
    pattern: exact("/dead-letter/auto-replay/trigger"),
    methods: ["POST"],
    summary: "Trigger one auto-replay round now",
    description:
      "Run one replay round immediately, outside the schedule, through the same accounting as a scheduled round (it can itself trigger the rounds-exhausted stop).",
    okDescription: "`{ replayed, failed, consecutiveEmptyRounds, stopped }`.",
  },
  {
    path: "/audit",
    pattern: exact("/audit"),
    methods: ["GET"],
    summary: "Query the delivery audit log",
    description:
      "WR-04: read the append-only audit trail (accepted / delivered / retrying / dead_letter / rejected / operator actions …) filtered by event, endpoint, tenant, trace id, and time range.",
    okDescription: "JSON array of audit events, oldest first.",
    queryParams: [
      {
        name: "event",
        type: "string",
        description: "Filter to these audit event kinds.",
        note: "Repeatable: ?event=delivered&event=dead_letter.",
      },
      { name: "endpoint", type: "string", description: "Filter to one target URL." },
      { name: "tenant", type: "string", description: "Filter to one tenant." },
      { name: "traceId", type: "string", description: "Filter to one end-to-end trace." },
      { name: "since", type: "string", description: "ISO-8601 lower bound (inclusive)." },
      { name: "until", type: "string", description: "ISO-8601 upper bound (inclusive)." },
      { name: "limit", type: "integer", description: "Max events to return (positive integer)." },
    ],
  },
  {
    path: "/audit/verify",
    pattern: exact("/audit/verify"),
    methods: ["GET"],
    summary: "Verify the audit log hash chain",
    description:
      "WR-77: tamper-evidence report for the audit log's hash chain — recomputes every link and reports the first break, if any.",
    okDescription: "JSON tamper-evidence report (`{ ok, ... }`).",
  },
  {
    path: "/audit/prune",
    pattern: exact("/audit/prune"),
    methods: ["POST"],
    summary: "Manually prune expired audit log entries",
    description:
      "WR-701: run one audit-retention prune immediately (admin scope) — the action counterpart of the read-only GET /audit and GET /audit/verify surfaces. Retention (WR-209) is operator-driven with no background sweep timer, and until now the library prune had no caller outside the process, so a deployment that configured auditRetention had no way to actually execute the prune and the live audit file grew without bound. No body parameters: the prune runs against the wall clock (a nowMs override would let a future timestamp mass-expire entries) and there is no dry-run preview. Expired live-file entries drop per their tenant's retention (override beats the global default), survivors are re-chained from genesis so GET /audit/verify stays clean across the cut, malformed / unparseable-ts lines are kept fail-closed, and sealed segments are never touched. A run that drops at least one entry appends the library's counts-only audit_pruned event; the trigger itself audits audit_prune_triggered with the pruned total and the operator keyId, including zero-prune runs, so manual prunes stay distinguishable from library calls. 404 when audit retention is not configured; configured with nothing expired answers all-zero counts. The retention configuration itself (defaultDays / tenants) stays construction-time — it cannot be changed over HTTP, and no background timer is added.",
    okDescription:
      "{ pruned, prunedByTenant, prunedWithoutTenant } — counts only, never any entry content.",
  },
  {
    path: "/latency",
    pattern: exact("/latency"),
    methods: ["GET"],
    summary: "Delivery latency distributions",
    description:
      "WR-13: per-endpoint accepted→delivered latency distributions (p50/p95/p99, min/max/mean) and SLO attainment, sampled into a bounded rolling window.",
    okDescription: "JSON object keyed by endpoint with latency summaries.",
    queryParams: [
      { name: "endpoint", type: "string", description: "Restrict to one target URL." },
      { name: "tenant", type: "string", description: "Restrict to one tenant." },
    ],
  },
  {
    path: "/maintenance/windows",
    pattern: exact("/maintenance/windows"),
    methods: ["GET", "POST", "PATCH", "DELETE"],
    summary: "List, add, revise, or cancel one-shot maintenance windows",
    description:
      "WR-127: per-endpoint one-shot maintenance windows (RFC3339 start/end) — a downstream cutover's blackout window, orthogonal to the WR-52 daily quiet hours. Deliveries due inside a window are parked until it ends without consuming the retry budget, a quota token, or a circuit-breaker verdict. GET lists the live window table; POST adds one window. WR-316: PATCH revises one stored window (addressed by its live start/end, at least one of newStart/newEnd — a revision that overlaps a neighbour merges, and a real revision is audited as maintenance_window_revised); DELETE cancels exactly one stored window (audited as maintenance_window_cancelled).",
    okDescription:
      "GET: array of { endpoint, windows: [{ start, end }], delayed, parked }. POST: { ok, window } for the added (possibly merged) window. PATCH: { ok, window } for the revised (possibly merged) window. DELETE: { ok: true, removed: true }.",
    requestBody: {
      description:
        "One maintenance window to add (POST), revise (PATCH: newStart/newEnd, at least one required), or cancel (DELETE) for the endpoint.",
      required: ["endpoint", "start", "end"],
      properties: {
        endpoint: { type: "string", description: "Exact targetUrl the window applies to." },
        start: { type: "string", description: 'Window start, RFC3339, e.g. "2026-11-01T02:00:00Z".' },
        end: { type: "string", description: "Window end, RFC3339; must be after start." },
        newStart: { type: "string", description: "PATCH only: revised window start, RFC3339." },
        newEnd: { type: "string", description: "PATCH only: revised window end, RFC3339." },
      },
    },
  },
  {
    path: "/maintenance/windows/clear",
    pattern: exact("/maintenance/windows/clear"),
    methods: ["POST"],
    summary: "Clear every maintenance window for one endpoint",
    description:
      "WR-696: remove all live one-shot maintenance windows for one endpoint in one call (admin scope) — the bulk counterpart of DELETE /maintenance/windows, which cancels exactly one stored window. Only the named endpoint is cleared; other endpoints, quiet hours, and the delivery window are untouched, and there is no all-endpoints clear. A real clear is audited as maintenance_windows_cleared with the endpoint and the cleared count (an announced-but-active window also fires maintenance_window_closed); an endpoint with no windows answers cleared: 0 with no audit event. 404 when maintenance windows were never configured — enabling them needs a restart, never an HTTP call.",
    okDescription: "{ endpoint, cleared } — cleared is how many live windows were removed (0 when the endpoint had none).",
    requestBody: {
      description: "The one endpoint whose maintenance windows are all cleared.",
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "Exact targetUrl whose windows are cleared." },
      },
    },
  },
  {
    path: "/slo-risk",
    pattern: exact("/slo-risk"),
    methods: ["GET"],
    summary: "SLO-breach early-warning snapshot",
    description:
      "WR-71: one row per endpoint with at least one risk evaluation — the early-warning view over latency SLO burn.",
    okDescription: "JSON array of per-endpoint risk rows.",
    queryParams: [{ name: "tenant", type: "string", description: "Restrict to one tenant." }],
  },
  {
    path: "/endpoint-health",
    pattern: exact("/endpoint-health"),
    methods: ["GET"],
    summary: "Outbound endpoint health snapshot",
    description:
      "WR-179: one row per endpoint with at least one recorded delivery outcome — the 0-100 health score (success-rate EWMA + p95 latency deviation vs sloMs + circuit-open penalty), the degraded state, and the consecutive low-score count.",
    okDescription: "JSON array of per-endpoint health rows.",
    queryParams: [{ name: "tenant", type: "string", description: "Restrict to one tenant." }],
  },
  {
    path: "/quorum",
    pattern: exact("/quorum"),
    methods: ["GET"],
    summary: "Fan-out acknowledgement progress",
    description:
      "WR-106: per-fanout acknowledgement progress (`fanoutId`, `endpoint`, `targets`, `acked`, `status`, lost targets), in dispatch order.",
    okDescription: "JSON array of per-fanout progress objects.",
  },
  {
    path: "/quorum/stats",
    pattern: exact("/quorum/stats"),
    methods: ["GET"],
    summary: "Fan-out acknowledgement progress with retention stats",
    description:
      "WR-109: object-shaped companion to the array-shaped `GET /quorum` (whose array response is pinned by clients): the same per-fanout progress plus the cumulative retention-eviction count.",
    okDescription: "`{ fanouts: [...], evicted }`.",
  },
  {
    path: "/quorum-retention-config",
    pattern: exact("/quorum-retention-config"),
    methods: ["GET"],
    summary: "Live quorum retention config",
    description:
      "WR-547: the live quorum fan-out retention knobs (the two tunables { retentionMs, maxFanouts } — same source as server.getQuorumRetention()); 404 when quorum fan-out is not configured; read-only, no audit event; no per-fanout rows.",
    okDescription: "JSON quorum retention config (two tunables).",
  },
  {
    path: "/geoip",
    pattern: exact("/geoip"),
    methods: ["GET"],
    summary: "Live inbound GeoIP policy snapshot",
    description:
      "WR-508: the live inbound GeoIP table and policy after a WR-504 revision ({ table, policy }, same source as server.getGeoIp(); table rows are CIDR + country code, no secret material); 404 when unconfigured; read-only, revisions still go through the programmatic reviseGeoIp.",
    okDescription: "JSON GeoIP policy snapshot.",
  },
  {
    path: "/audit-sink",
    pattern: exact("/audit-sink"),
    methods: ["GET"],
    summary: "Live audit sink config snapshot",
    description:
      "WR-509: the live audit-event webhook sink config ({ origin, tenantSinkCount, version }, same source as server.getAuditSink(); target origin and per-tenant override count only, no secret material); 404 when unconfigured; read-only, enabling/revising/disabling still go through the programmatic enableAuditSink / reviseAuditSink / disableAuditSink.",
    okDescription: "JSON audit sink config snapshot.",
  },
  {
    path: "/syslog-sink",
    pattern: exact("/syslog-sink"),
    methods: ["GET"],
    summary: "Live syslog sink config snapshot",
    description:
      "WR-511: the live audit-event syslog sink config ({ host, port, transport, facility, format, version }, same source as server.getSyslogSink(); collector identity, envelope, and format only, a syslog sink carries no secret material); 404 when unconfigured; read-only, enabling/revising/disabling still go through the programmatic enableSyslogSink / reviseSyslogSink / disableSyslogSink.",
    okDescription: "JSON syslog sink config snapshot.",
  },
  {
    path: "/dns-pin",
    pattern: exact("/dns-pin"),
    methods: ["GET"],
    summary: "Live DNS pin baseline and counters snapshot",
    description:
      "WR-512: the live DNS pin state (counters from server.getDnsPinStats() — hosts, checked, mismatches, refused, warned — plus the hostname -> pinned address map from DnsPin.listPinned(); pinned baselines and mismatch counts only, a DNS pin holds no secret material); 404 when pinning is unconfigured; read-only — dropping a baseline is the POST /dns-pin/reset action (WR-709).",
    okDescription: "JSON DNS pin stats and pinned baselines.",
  },
  {
    path: "/dns-pin/reset",
    pattern: exact("/dns-pin/reset"),
    methods: ["POST"],
    summary: "Manually drop one hostname's DNS pin baseline",
    description:
      "WR-709: manually drop one hostname's DNS pin baseline (admin scope) — the action counterpart of the read-only GET /dns-pin snapshot (WR-512), mirroring POST /adaptive-backoff/reset (WR-708). For the legitimate-address-change moment (cloud migration / failover cutover verified out of band): in enforce mode every drifted lookup is refused until the old baseline goes, and this forgets it now so the next successful resolution re-baselines on the new addresses — no relay restart, no other hostname's pin touched. Only the named hostname moves: there is no all-hostnames reset, the body cannot name a replacement baseline (the next real resolution establishes it), mode and maxHosts stay programmatic, and the checked/mismatches/refused/warned counters are kept. The trigger audits dns_pin_reset with hostname, wasPinned and the operator keyId — including no-ops — so a manual drop stays distinguishable from warn mode's automatic adoption. A never-pinned hostname answers 200 with wasPinned false (the pinned table is not enumerated — the WR-705 no-op precedent). 404 when pinning is not configured (custom sender included).",
    okDescription:
      "{ hostname, wasPinned, previousPinned? } — previousPinned is the dropped baseline address array (present only when wasPinned).",
    requestBody: {
      description: "The one hostname whose DNS pin baseline is dropped.",
      required: ["hostname"],
      properties: {
        hostname: {
          type: "string",
          description: "Hostname whose pinned DNS baseline is dropped.",
        },
      },
    },
  },
  {
    path: "/deadletter-s3-sink",
    pattern: exact("/deadletter-s3-sink"),
    methods: ["GET"],
    summary: "Live dead-letter S3 sink config snapshot",
    description:
      "WR-514: the live dead-letter S3 offload config ({ endpoint, bucket, keyPrefix, version }, same source as server.getDeadLetterS3Sink(); offload target identity and the revision counter only, no secret material); 404 when unconfigured; read-only, enabling/revising/disabling still go through the programmatic enableDeadLetterS3 / reviseDeadLetterS3 / disableDeadLetterS3.",
    okDescription: "JSON dead-letter S3 sink config snapshot.",
  },
  {
    path: "/archive-s3-sink",
    pattern: exact("/archive-s3-sink"),
    methods: ["GET"],
    summary: "Live archive S3 sink config snapshot",
    description:
      "WR-515: the live archive S3 offload config ({ endpoint, bucket, keyPrefix, version }, same source as server.getArchiveS3Sink(); offload target identity and the revision counter only, no secret material); 404 when unconfigured; read-only, enabling/revising/disabling still go through the programmatic enableArchiveS3 / reviseArchiveS3 / disableArchiveS3.",
    okDescription: "JSON archive S3 sink config snapshot.",
  },
  {
    path: "/escalation",
    pattern: exact("/escalation"),
    methods: ["GET"],
    summary: "Live dead-letter storm escalation config snapshot",
    description:
      "WR-516: the live dead-letter storm escalation config (the six knobs { windowMs, threshold, cooldownMs, maxAttempts, backoffMs, timeoutMs }, same source as server.getEscalationConfig(); knobs only — never the operator url, signingSecret, or keyId); 404 when unconfigured; read-only, enabling/revising still go through the programmatic enableEscalation / reviseEscalation.",
    okDescription: "JSON dead-letter storm escalation config snapshot.",
  },
  {
    path: "/escalation/stats",
    pattern: exact("/escalation/stats"),
    methods: ["GET"],
    summary: "Live per-scope dead-letter storm escalation state",
    description:
      "WR-520: the per-scope dead-letter storm escalation state (one DeadLetterEscalationStatsRow per (tenant, endpoint) scope — endpoint, tenant, windowDeadLetters, threshold, alerted, lastAlertAt, escalations — same source as server.getEscalationStats(); observation rows only, never the operator url, signingSecret, or keyId); 404 when unconfigured, empty array when no scope has dead-lettered; read-only, no audit event.",
    okDescription: "JSON per-scope escalation stats rows.",
  },
  {
    path: "/escalation/acknowledge",
    pattern: exact("/escalation/acknowledge"),
    methods: ["POST"],
    summary: "Acknowledge a dead-letter storm escalation scope",
    description:
      "WR-687: acknowledge one (tenant, endpoint) dead-letter storm scope seen alerted in GET /escalation/stats — the scope returns to quiet and the next threshold crossing dispatches a fresh alert (subject to the cooldown), the operator action behind RetryQueue.acknowledgeDeadLetterEscalation. Body { endpoint, tenant? }: endpoint is required, tenant omitted means the default-tenant scope. 404 when escalation is unconfigured, and 404 fail-closed when the scope is absent from the stats rows (the library-level silent no-op is never dressed up as success). A real alerted→quiet transition is audited once as `escalation_acknowledged` (endpoint, tenant when set, operator key id); acknowledging an already-quiet scope is idempotent — 200 with acknowledged: false and no second audit event. Never exposes the operator url, signingSecret, or keyId; thresholds, cooldown, and alert delivery are untouched.",
    okDescription:
      "`{ endpoint, tenant?, acknowledged, alerted: false }` — acknowledged is true only on a real alerted→quiet transition.",
    requestBody: {
      description: "The storm scope to acknowledge.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "The storming target URL, exactly as listed in GET /escalation/stats.",
        },
        tenant: {
          type: "string",
          description: "The scope's tenant; omit for the default-tenant scope.",
        },
      },
    },
  },
  {
    path: "/ordered",
    pattern: exact("/ordered"),
    methods: ["GET"],
    summary: "Live ordered-delivery config and per-endpoint line state",
    description:
      "WR-521: the live ordered-delivery config (the global and per-endpoint maxHeadOfLineHoldMs bounds, same source as server.getOrderedConfig()) plus the per-endpoint line state (one OrderedEndpointStats row per endpoint — endpoint, queued, headId, headBlockedCount, headOfLineParked, urgentBypassed — same source as server.getOrderedStats()); 404 when unconfigured, empty stats array when the queue is empty; read-only, no audit event.",
    okDescription: "JSON ordered-delivery config and per-endpoint line stats.",
  },
  {
    path: "/adaptive-backoff",
    pattern: exact("/adaptive-backoff"),
    methods: ["GET"],
    summary: "Live adaptive backoff config",
    description:
      "WR-522: the live adaptive backoff config (the four numeric knobs — minBaseMs, maxBaseMs, upFactor, downFactor — same source as server.getAdaptiveBackoffConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON adaptive backoff config (four numeric knobs).",
  },
  {
    path: "/adaptive-concurrency",
    pattern: exact("/adaptive-concurrency"),
    methods: ["GET"],
    summary: "Live adaptive concurrency config",
    description:
      "WR-523: the live adaptive concurrency config (the seven numeric knobs — minLimit, maxLimit, initialLimit, increaseStep, decreaseFactor, failureRateThreshold, windowSize — same source as server.getAdaptiveConcurrencyConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON adaptive concurrency config (seven numeric knobs).",
  },
  {
    path: "/adaptive-timeout",
    pattern: exact("/adaptive-timeout"),
    methods: ["GET"],
    summary: "Live adaptive timeout config",
    description:
      "WR-524: the live adaptive timeout config (the six numeric knobs — baseTimeoutMs, marginRatio, minTimeoutMs, maxTimeoutMs, minSamples, maxSamplesPerEndpoint — same source as server.getAdaptiveTimeoutConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON adaptive timeout config (six numeric knobs).",
  },
  {
    path: "/adaptive-max-delay",
    pattern: exact("/adaptive-max-delay"),
    methods: ["GET"],
    summary: "Live adaptive max delay config",
    description:
      "WR-525: the live adaptive max delay config (the six numeric knobs — marginRatio, floorMs, ceilMs, minSamples, maxSamplesPerEndpoint, tightenFactor — same source as server.getAdaptiveMaxDelayConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON adaptive max delay config (six numeric knobs).",
  },
  {
    path: "/slow-start",
    pattern: exact("/slow-start"),
    methods: ["GET"],
    summary: "Live slow start config",
    description:
      "WR-526: the live slow-start config (the three ramp inputs — curve, floor, maxLimit — same source as server.getSlowStartConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON slow start config (three knobs).",
  },
  {
    path: "/slow-start-stats",
    pattern: exact("/slow-start-stats"),
    methods: ["GET"],
    summary: "Live slow start stats",
    description:
      "WR-621: the live per-(tenant, endpoint) slow-start ramp state table (the rows queue.getSlowStartStats() returns — endpoint, tenant when set, limit, floor, ceiling, curve — one row per endpoint currently mid-ramp, in ramp-start order), wrapped as { stats }; no query parameters; 404 { error: \"slow start is not configured\" } when slow start is unconfigured (the getter returns undefined then — the same signal and wording as the WR-526 GET /slow-start config read-back), while a configured relay with no ramp in progress reads as { stats: [] } with no 404 (absent endpoints run at the full limit), so how far each recovering endpoint's ramp has climbed toward its ceiling is confirmable out of process while traffic is still being paced (the WR-526 route reads back only the three ramp inputs, and no metrics series carries the current limit); read-only, no audit event; ramp rows only — the delivery payload is not exposed.",
    okDescription: "JSON slow start ramp stats rows (stats).",
  },
  {
    path: "/slow-start/reset",
    pattern: exact("/slow-start/reset"),
    methods: ["POST"],
    summary: "Manually end one endpoint's slow-start ramp",
    description:
      "WR-710: manually end one (tenant, endpoint) slow-start recovery ramp (admin scope) — the action counterpart of the read-only GET /slow-start-stats rows (WR-621), mirroring POST /adaptive-backoff/reset (WR-708). For the downstream-repaired-and-verified-healthy moment: instead of waiting for successful deliveries to climb the recovery curve step by step to the ceiling (or restarting the relay and dropping in-flight state), forget the ramp entry now and the endpoint runs at the full limit (maxLimit) on the next dispatch. Only the named endpoint moves — there is no all-endpoints reset, no force-ramp, the circuit state and adaptive concurrency limit are untouched, and no cumulative counters reset. The trigger audits slow_start_reset with endpoint, tenant when set, previousLimit, limit, wasRamping and the operator keyId — including no-ops. An unknown or not-ramping endpoint answers 200 with previousLimit === limit === maxLimit and wasRamping false (no ramp row created, the endpoint table is not enumerated — the WR-705 no-op precedent). 404 when slow start is not configured; curve/floor/maxLimit stay programmatic via reviseSlowStart.",
    okDescription:
      "{ endpoint, tenant?, previousLimit, limit, wasRamping } — previousLimit is the ramp limit before the reset, limit the full limit (maxLimit) it returns to, wasRamping whether a ramp was actually in progress (equal limits and wasRamping false for a no-op).",
    requestBody: {
      description: "The one endpoint whose slow-start ramp is ended.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "Logical endpoint URL whose slow-start ramp is ended.",
        },
        tenant: {
          type: "string",
          description:
            "Tenant whose controller instance holds the endpoint; omit for the default tenant.",
        },
      },
    },
  },
  {
    path: "/delivery-deadline",
    pattern: exact("/delivery-deadline"),
    methods: ["GET"],
    summary: "Live delivery deadline config",
    description:
      "WR-527: the live delivery-deadline config (the per-endpoint deadlines map plus the two knobs — propagateBudget, minAttemptBudgetMs — same source as server.getDeliveryDeadlineConfig()); 404 when unconfigured; read-only, no audit event; the per-(tenant, endpoint) expiry counters are on GET /delivery-deadline-stats (WR-676).",
    okDescription: "JSON delivery deadline config (deadlines map plus two knobs).",
  },
  {
    path: "/error-budget",
    pattern: exact("/error-budget"),
    methods: ["GET"],
    summary: "Live error budget config",
    description:
      "WR-528: the live error-budget config (the five burn-rate knobs — fastWindowMs, slowWindowMs, budgetErrorRate, alertThreshold, minEvents — same source as server.getErrorBudgetConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON error budget config (five numeric knobs).",
  },
  {
    path: "/probe",
    pattern: exact("/probe"),
    methods: ["GET"],
    summary: "Live downstream probe config",
    description:
      "WR-529: the live downstream probe config (the three cadence knobs — intervalMs, timeoutMs, method — same source as server.getProbeConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON downstream probe config (three cadence knobs).",
  },
  {
    path: "/probe-endpoints-config",
    pattern: exact("/probe-endpoints-config"),
    methods: ["GET"],
    summary: "Live probe endpoints config",
    description:
      "WR-575: the live probed endpoint list (the target URLs currently being probed, in live order — same source as server.getProbeEndpoints()); 404 when downstream probing is unconfigured; read-only, no audit event.",
    okDescription: "JSON probed endpoint list (target URLs, live order).",
  },
  {
    path: "/weight-tuning",
    pattern: exact("/weight-tuning"),
    methods: ["GET"],
    summary: "Live weight tuning config",
    description:
      "WR-530: the live adaptive weight-tuning config (the six knobs — ewmaAlpha, maxStepRatio, hysteresisPoints, minWeightFloor, retuneEpsilon, retuneIntervalMs — same source as server.getWeightTuningConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON weight tuning config (six numeric knobs).",
  },
  {
    path: "/weight-tuning/retune",
    pattern: exact("/weight-tuning/retune"),
    methods: ["POST"],
    summary: "Trigger one weight-tuning retune round now",
    description:
      "WR-692: run one adaptive weight-tuning round immediately, outside the retuneIntervalMs schedule — the manual counterpart of the WR-530 config read-back and the WR-605 weighted-stats table, mirroring POST /stale-pause/sweep. Retunes every weighted endpoint whose targets' smoothed health scores drifted past the hysteresis through the same queue path as the scheduled round (each real retune keeps its existing `weight_retuned` audit with before/after weights; a seed round or no drift answers an empty detail list), and audits the trigger itself as `weight_tuning_retune_triggered` with the retuned count and the operator keyId, including zero-result rounds, so a manual round is distinguishable from a scheduled one. 404 when weight tuning is not configured. No six-knob mutation over HTTP (that stays on the programmatic reviseWeightTuning), no single-endpoint partial retune, and the response carries endpoint/weight/score metadata only — never payloads.",
    okDescription:
      "`{ retuned: [{ endpoint, at, before, after, scores, smoothed }] }`, or 404 when weight tuning is not configured.",
  },
  {
    path: "/stale-pause",
    pattern: exact("/stale-pause"),
    methods: ["GET"],
    summary: "Live stale pause config",
    description:
      "WR-531: the live stale-endpoint auto-pause config (the two knobs — staleAfterDays, sweepIntervalMs — same source as server.getStalePauseConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON stale pause config (two numeric knobs).",
  },
  {
    path: "/stale-pause-stats",
    pattern: exact("/stale-pause-stats"),
    methods: ["GET"],
    summary: "Live stale pause stats",
    description:
      "WR-619: the live per-endpoint stale-pause activity table (the rows queue.getStalePauseStats() returns — endpoint, idleDays, lastSuccessfulDeliveryAt when the endpoint has ever delivered, pending, paused, autoPauses — in first-seen order), wrapped as { stats }; no query parameters; an empty table reads as { stats: [] } with no 404 whether stale pause is unconfigured or configured with no endpoint seen yet (the getter returns [] in both cases, unlike the WR-531 GET /stale-pause config read-back, which 404s when unconfigured — the asymmetry is the getter's own signal), so how close each endpoint is to the stale threshold, and whether it is already paused and how often the sweep paused it, is confirmable out of process before the sweep stops a live endpoint (the WR-531 route reads back only the two knobs, and the metrics auto-pause counter carries no idle/pending/paused state); read-only, no audit event; activity rows only — the delivery payload is not exposed and the staleAfterDays/sweepIntervalMs knobs are not read back here.",
    okDescription: "JSON stale pause stats rows (stats).",
  },
  {
    path: "/stale-pause/sweep",
    pattern: exact("/stale-pause/sweep"),
    methods: ["POST"],
    summary: "Trigger one stale-endpoint sweep now",
    description:
      "WR-691: run one stale-endpoint auto-pause sweep immediately, outside the sweepIntervalMs schedule — the manual counterpart of the WR-531 config read-back and the WR-619 activity table, mirroring POST /dead-letter-retention/sweep. Auto-pauses every endpoint idle at least staleAfterDays with nothing pending through the same queue path as the scheduled sweep (each real pause keeps its existing `endpoint_auto_paused` audit and relay_endpoint_auto_pauses_total count; already-paused endpoints, manual holds included, are skipped without re-processing), and audits the trigger itself as `stale_pause_sweep_triggered` with the paused count and the operator keyId, including zero-result sweeps. 404 when stale pause is not configured. No staleAfterDays/sweepIntervalMs mutation over HTTP (that stays on the programmatic reviseStalePause), no single-endpoint partial sweep, and the response carries endpoint/idle metadata only — never payloads.",
    okDescription:
      "`{ paused: [{ endpoint, idleMs }] }`, or 404 when stale pause is not configured.",
  },
  {
    path: "/auto-replay-schedule",
    pattern: exact("/auto-replay-schedule"),
    methods: ["GET"],
    summary: "Live auto-replay schedule config",
    description:
      "WR-532: the live dead-letter auto-replay schedule config (the three knobs — intervalMs, maxRounds, maxIntervalMs — same source as server.getAutoReplayScheduleConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON auto-replay schedule config (three numeric knobs).",
  },
  {
    path: "/replay-idempotency",
    pattern: exact("/replay-idempotency"),
    methods: ["GET"],
    summary: "Live replay idempotency guard config",
    description:
      "WR-533: the live dead-letter replay idempotency guard config (the two knobs — windowMs, maxEntries — same source as server.getReplayIdempotencyConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON replay idempotency config (two numeric knobs).",
  },
  {
    path: "/replay-idempotency-stats",
    pattern: exact("/replay-idempotency-stats"),
    methods: ["GET"],
    summary: "Live replay idempotency stats",
    description:
      "WR-622: the live per-tenant replay-idempotency guard index table (the rows queue.getReplayIdempotencyStats() returns — trackedPairs, oldestRecordAtMs when the index is non-empty, tenant when set — one row per tenant whose guard has indexed a delivery, in first-delivery order), wrapped as { stats }; no query parameters; 404 { error: \"replay idempotency is not configured\" } when the guard is unconfigured (the getter returns undefined then — the same signal and wording as the WR-533 GET /replay-idempotency config read-back), while a configured relay whose guard has indexed no delivery yet reads as { stats: [] } with no 404 (the getter is activity-gated: guards that never indexed a delivery are absent), so how many (endpoint, payload) pairs the index actually holds, how old the oldest record is, and whether maxEntries eviction is already trimming it is confirmable out of process when a dead-letter replay is suppressed (the WR-533 route reads back only the two knobs, and no metrics series carries the index size); read-only, no audit event; counts and the oldest timestamp only — no payload, no payload hash, and no endpoint detail is exposed.",
    okDescription: "JSON replay idempotency index stats rows (stats).",
  },
  {
    path: "/replay-idempotency/reset",
    pattern: exact("/replay-idempotency/reset"),
    methods: ["POST"],
    summary: "Manually drop one (tenant, endpoint)'s replay idempotency index",
    description:
      "WR-713: manually drop one (tenant, endpoint)'s delivered-pair index from the dead-letter replay idempotency guard (admin scope) — the action counterpart of the read-only GET /replay-idempotency-stats rows (WR-622), mirroring POST /adaptive-max-delay/reset (WR-712). For the downstream-rebuilt-and-lost-its-processed-state (or endpoint identity migrated) moment: instead of forcing every backed-up dead-letter replay one by one (force: true, a replay_forced audit line each), waiting out windowMs, or restarting and dropping every tenant's index, forget just this endpoint's records now and its dead letters replay normally again. Only the named (tenant, endpoint) moves — there is no all-endpoints or all-tenants clear (that would dismantle the duplicate-delivery suppression wholesale), no per-pair eviction, and the force override plus replay_skipped_delivered / replay_forced audit shapes are untouched. The trigger audits replay_idempotency_reset with endpoint, tenant (when set), clearedPairs, trackedPairs and the operator keyId — including no-ops, because dropping the index relaxes a suppression and must stay distinguishable from the window expiring on its own. An unknown endpoint or a tenant with no guard yet answers 200 with clearedPairs 0 (no guard or stats row created, tenants/endpoints are not enumerated — the WR-705 no-op precedent). 404 when replay idempotency is not configured; the two knobs stay programmatic via reviseReplayIdempotency, and new successful deliveries re-index immediately.",
    okDescription:
      "{ endpoint, tenant?, clearedPairs, trackedPairs } — clearedPairs is how many delivered (endpoint, payload) records were forgotten, trackedPairs how many the tenant's guard still holds (clearedPairs 0 for a no-op).",
    requestBody: {
      description:
        "The one endpoint (and tenant, when set) whose delivered-pair index is dropped.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description:
            "Logical endpoint URL whose delivered-pair records are forgotten.",
        },
        tenant: {
          type: "string",
          description:
            "Tenant whose guard is reset; omit for the default tenant.",
        },
      },
    },
  },
  {
    path: "/replay-egress",
    pattern: exact("/replay-egress"),
    methods: ["GET"],
    summary: "Live replay egress config",
    description:
      "WR-534: the live dead-letter replay egress rate config (the single knob — replaysPerSecond — same source as server.getReplayEgressConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON replay egress config (one numeric knob).",
  },
  {
    path: "/slo-risk-config",
    pattern: exact("/slo-risk-config"),
    methods: ["GET"],
    summary: "Live SLO risk config",
    description:
      "WR-535: the live SLO-breach prediction config (the five knobs — warnRatio, ewmaAlpha, minSamples, clearRatio, trendHorizon — same source as server.getSloRiskConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON SLO risk config (five numeric knobs).",
  },
  {
    path: "/endpoint-health-config",
    pattern: exact("/endpoint-health-config"),
    methods: ["GET"],
    summary: "Live endpoint health config",
    description:
      "WR-536: the live outbound endpoint health scoring config (the eight knobs — ewmaAlpha, maxLatencySamples, sloMs, successWeight, latencyWeight, circuitOpenPenalty, degradeThreshold, recoverThreshold — same source as server.getEndpointHealthConfig()); 404 when unconfigured; read-only, no audit event.",
    okDescription: "JSON endpoint health config (eight numeric knobs).",
  },
  {
    path: "/otlp-config",
    pattern: exact("/otlp-config"),
    methods: ["GET"],
    summary: "Live OTLP export config",
    description:
      "WR-537: the live OTLP event export config (the three knobs — sampleRate, maxBuffered, serviceName — same source as server.getOtlpConfig()); 404 when unconfigured; read-only, no audit event; the collector endpoint is never exposed.",
    okDescription: "JSON OTLP export config (two numeric knobs plus service name).",
  },
  {
    path: "/endpoint-auto-disable-config",
    pattern: exact("/endpoint-auto-disable-config"),
    methods: ["GET"],
    summary: "Live endpoint auto-disable config",
    description:
      "WR-538: the live endpoint auto-disable config (the two knobs — failureThreshold, windowMs — same source as server.getEndpointAutoDisableConfig()); 404 when unconfigured; read-only, no audit event; no per-endpoint disable rows.",
    okDescription: "JSON endpoint auto-disable config (two numeric knobs).",
  },
  {
    path: "/batch-config",
    pattern: exact("/batch-config"),
    methods: ["GET"],
    summary: "Live batch merge config",
    description:
      "WR-539: the live batch merge config (the two knobs — windowMs, maxBatchSize — same source as server.getBatchConfig()); 404 when batching is not configured; read-only, no audit event; no per-endpoint merge rows.",
    okDescription: "JSON batch merge config (two numeric knobs).",
  },
  {
    path: "/latency-config",
    pattern: exact("/latency-config"),
    methods: ["GET"],
    summary: "Live latency SLO config",
    description:
      "WR-540: the live latency SLO config (the two knobs — sloMs, maxSamplesPerEndpoint — same source as server.getLatencyConfig()); 404 when latency tracking is not configured; read-only, no audit event; no per-endpoint latency rows.",
    okDescription: "JSON latency SLO config (two numeric knobs).",
  },
  {
    path: "/latency-phases-config",
    pattern: exact("/latency-phases-config"),
    methods: ["GET"],
    summary: "Live latency phases config",
    description:
      "WR-548: the live latency phase sample window (the single knob — maxSamplesPerEndpoint — same source as server.getLatencyPhaseOptions()); 404 when phase tracking is not configured; read-only, no audit event; no per-endpoint phase distribution rows.",
    okDescription: "JSON latency phases config (one numeric knob).",
  },
  {
    path: "/latency-phases",
    pattern: exact("/latency-phases"),
    methods: ["GET"],
    summary: "Live latency phase stats",
    description:
      "WR-617: the live per-(tenant, endpoint) latency phase distribution rows (the rows queue.getLatencyPhaseStats() returns — endpoint, tenant when set, the per-phase count/p50/p95/latest over the rolling window, and lastSampleAt), wrapped as { stats }; no query parameters; 404 when latency phase tracking is not configured (the getter returns undefined then, like the WR-587 global-rate-limit stats route and the WR-548 config read-back, with the same error wording), while a configured tracker with no samples yet reads as { stats: [] }, so which phase (connect/tls/firstByte/body) is slow is confirmable out of process instead of only after an slo_missed audit attribution (the WR-548 GET /latency-phases-config route reads back only the sample-window knob, not this distribution); phases the sender could not measure are absent from a row, never fabricated; read-only, no audit event; phase distributions only — the delivery payload is not exposed and the maxSamplesPerEndpoint knob is not read back here.",
    okDescription: "JSON latency phase stats snapshot (stats).",
  },
  {
    path: "/max-followers-config",
    pattern: exact("/max-followers-config"),
    methods: ["GET"],
    summary: "Live max followers config",
    description:
      "WR-549: the live coalescing follower bound (the single knob — maxFollowers — same source as server.getMaxFollowers()); 404 when request coalescing is not configured; read-only, no audit event; no per-key merge rows.",
    okDescription: "JSON max followers config (one numeric knob).",
  },
  {
    path: "/coalesce-stats",
    pattern: exact("/coalesce-stats"),
    methods: ["GET"],
    summary: "Live coalesce stats",
    description:
      "WR-618: the live request-coalescing counters (the scalar snapshot queue.getCoalesceStats() returns — physicalAttempts, mergedDeliveries, inFlightKeys), wrapped as { stats }; no query parameters; 404 when request coalescing is not configured (the getter returns undefined then, like the WR-617 latency-phases stats route and the WR-549 config read-back, with the same error wording), while a configured coalescer with no deliveries yet reads as all-zero counters, so the merged/physical ratio proving coalescing actually absorbs a burst is confirmable out of process (the WR-549 GET /max-followers-config route reads back only the follower-bound knob, not these counters); read-only, no audit event; counters only — no per-key rows (the getter exposes no keys), the delivery payload is not exposed and the maxFollowers knob is not read back here.",
    okDescription: "JSON coalesce stats snapshot (stats).",
  },
  {
    path: "/hedge-delay-config",
    pattern: exact("/hedge-delay-config"),
    methods: ["GET"],
    summary: "Live hedge delay config",
    description:
      "WR-550: the live hedge delay (the single knob — hedgeDelayMs — same source as server.getHedgeDelayMs()); 404 when hedged requests are not configured; read-only, no audit event; no per-endpoint hedge rows.",
    okDescription: "JSON hedge delay config (one numeric knob).",
  },
  {
    path: "/inbound-tenant-rate-limit-config",
    pattern: exact("/inbound-tenant-rate-limit-config"),
    methods: ["GET"],
    summary: "Live inbound tenant rate limit config",
    description:
      "WR-551: the live per-tenant inbound rate limit (the single knob — perTenantPerSecond — same source as server.getInboundTenantRateLimit()); 404 when inbound tenant rate limiting is not configured; read-only, no audit event; no per-tenant bucket balances.",
    okDescription: "JSON inbound tenant rate limit config (one numeric knob).",
  },
  {
    path: "/tenant-rate-limit-config",
    pattern: exact("/tenant-rate-limit-config"),
    methods: ["GET"],
    summary: "Live tenant rate limit config",
    description:
      "WR-554: the live per-tenant outbound rate limit (the three knobs — burst, refillPerSecond, mode — same source as server.getTenantRateLimit()); 404 when tenant rate limiting is not configured; read-only, no audit event; no per-endpoint override rows.",
    okDescription: "JSON tenant rate limit config (three knobs).",
  },
  {
    path: "/tenant-rate-limit-stats",
    pattern: exact("/tenant-rate-limit-stats"),
    methods: ["GET"],
    summary: "Live tenant rate limit stats",
    description:
      "WR-623: the live per-(tenant, endpoint) outbound rate-limit scope table (the rows queue.getTenantRateLimitStats() returns — endpoint, tenant when set, limited, and the override-resolved burst / refillPerSecond currently in effect for that scope — one row per scope that has taken at least once, in first-take order), wrapped as { stats }; no query parameters; 404 { error: \"tenant rate limit is not configured\" } when tenant rate limiting is unconfigured (the getter returns undefined then — the same signal and wording as the WR-554 GET /tenant-rate-limit-config read-back), while a configured relay where no scope has taken yet reads as { stats: [] } with no 404, so which scopes are being denied, how often, and whether the default knobs or a per-endpoint override are in effect is confirmable out of process when a tenant is throttled (the WR-554 route reads back only the three default knobs, and the Prometheus relay_tenant_ratelimited_total series appears only for scopes already denied); read-only, no audit event; denial counts and effective knobs only — no token-bucket balances are exposed.",
    okDescription: "JSON tenant rate limit scope stats rows (stats).",
  },
  {
    path: "/circuit-breaker-config",
    pattern: exact("/circuit-breaker-config"),
    methods: ["GET"],
    summary: "Live circuit breaker config",
    description:
      "WR-555: the live fleet-wide circuit-breaker defaults (the six fields — failureThreshold, cooldownMs, tripMode, errorRateWindowSize, errorRateThreshold, errorRateMinSamples — same source as server.getCircuitBreakerDefaults()); 404 when the circuit breaker is not configured; read-only, no audit event; no per-endpoint breaker state rows.",
    okDescription: "JSON circuit breaker config (six fields).",
  },
  {
    path: "/circuit-breaker-probe-config",
    pattern: exact("/circuit-breaker-probe-config"),
    methods: ["GET"],
    summary: "Live circuit breaker probe config",
    description:
      "WR-559: the live fleet-wide half-open probe defaults (the two fields — halfOpenMaxInFlight, halfOpenRetryMs — same source as server.getCircuitBreakerProbeDefaults()); 404 when the circuit breaker is not configured; read-only, no audit event; no per-endpoint probe state rows.",
    okDescription: "JSON circuit breaker probe config (two fields).",
  },
  {
    path: "/outbound-signing-config",
    pattern: exact("/outbound-signing-config"),
    methods: ["GET"],
    summary: "Live outbound signing config",
    description:
      "WR-560: the live outbound signing config metadata — the HMAC keyId when set plus the Ed25519 channel (enabled flag and keyId when set) — same source as server.getOutboundSigning(); 404 when outbound signing is not configured; read-only, no audit event; never carries key material (no HMAC secret, no Ed25519 private key) and no per-endpoint signing rows.",
    okDescription: "JSON outbound signing config metadata (key ids only).",
  },
  {
    path: "/tenant-retry-budget-config",
    pattern: exact("/tenant-retry-budget-config"),
    methods: ["GET"],
    summary: "Live tenant retry budget config",
    description:
      "WR-561: the live per-tenant retry-budget snapshot (the TenantRetryBudgetRevision server.getTenantRetryBudget(tenant?) returns — retriesPerMinute, previous, scope, overridden); the tenant query parameter is optional and reads the default domain when omitted, a tenant without an override reads back the default rate with overridden false; 404 when the tenant retry budget is not configured; read-only, no audit event; the parked-tenant rows and effective rates are on GET /tenant-retry-budget-stats (WR-629); revisions still go through the programmatic reviseTenantRetryBudget.",
    okDescription: "JSON tenant retry budget snapshot (five fields).",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose retry budget to read; omitted reads the default domain.",
      },
    ],
  },
  {
    path: "/tenant-budget-config",
    pattern: exact("/tenant-budget-config"),
    methods: ["GET"],
    summary: "Live tenant budget config",
    description:
      "WR-583: the live per-tenant monthly delivery-budget snapshot (the TenantBudgetSnapshot server.getTenantBudget(tenant?) returns — tenant, deliveriesPerMonth, previous, overridden); the tenant query parameter is optional and reads the default tenant when omitted, an empty value counts as missing; 404 when the tenant has no configured budget; read-only, no audit event; revisions still go through the programmatic reviseTenantBudget and removals through removeTenantBudget.",
    okDescription: "JSON tenant monthly delivery budget snapshot (four fields).",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose monthly delivery budget to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/tenant-concurrency-config",
    pattern: exact("/tenant-concurrency-config"),
    methods: ["GET"],
    summary: "Live tenant concurrency config",
    description:
      "WR-565: the live per-tenant concurrency snapshot (the TenantConcurrencySnapshot server.getTenantConcurrency(tenant) returns — tenant, maxConcurrent, previous, overridden); the tenant query parameter is optional and reads the default domain when omitted, a tenant without an override reads back the default cap with overridden false; the getter is always mounted and always returns a snapshot, so there is no unconfigured 404 state; read-only, no audit event; revisions still go through the programmatic reviseTenantConcurrency.",
    okDescription: "JSON tenant concurrency snapshot (four fields).",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose concurrency cap to read; omitted reads the default domain.",
      },
    ],
  },
  {
    path: "/tenant-concurrency-stats",
    pattern: exact("/tenant-concurrency-stats"),
    methods: ["GET"],
    summary: "Live tenant concurrency stats",
    description:
      "WR-624: the live per-tenant outbound concurrency gate table (the rows queue.getTenantConcurrencyStats() returns — tenant, maxConcurrent, inFlight, queuedDepth, waitsTotal — one row per tenant that has dispatched through the gate, in first-seen order; tenant-less deliveries never touch the gate and produce no row), wrapped as { stats }; no query parameters; the tenant gates are always constructed, so there is no unconfigured 404 state — no tenant dispatched yet reads as { stats: [] }, and a tenant with no cap set (maxConcurrent Infinity) reads as null on the wire, since JSON has no Infinity (the WR-565 precedent), so whether a slow tenant is queued on its own cap, and how deep, is confirmable out of process (the WR-565 GET /tenant-concurrency-config route reads back only one tenant's cap snapshot, and the Prometheus relay_tenant_concurrency_wait_total series appears only for tenants that already waited and carries only the wait count); read-only, no audit event.",
    okDescription: "JSON tenant concurrency gate stats rows (stats).",
  },
  {
    path: "/bulkhead-stats",
    pattern: exact("/bulkhead-stats"),
    methods: ["GET"],
    summary: "Live bulkhead stats",
    description:
      "WR-626: the live per-(tenant, endpoint) bulkhead occupancy table (the rows queue.getBulkheadStats() returns — endpoint, maxConcurrent, maxQueue, inFlight, queuedDepth, waitsTotal, rejectionsTotal, plus tenant only when set — one row per (tenant, endpoint) that has acquired, in first-seen order), wrapped as { stats }; no query parameters; 404 { error: \"bulkhead is not configured\" } when the bulkhead was never configured (the WR-570 wording — the getter alone cannot tell unconfigured from configured-but-nothing-acquired, which reads as { stats: [] }), so whether a slow downstream is saturating its isolation slots, queueing behind them, or being rejected outright is confirmable out of process (the WR-570 GET /endpoint-bulkhead-config route reads back only one endpoint's limits, and the Prometheus relay_bulkhead_rejected_total series is activity-gated and carries only the rejection count); read-only, no audit event; revisions still go through the programmatic reviseEndpointBulkhead / removeEndpointBulkhead, and the rejection trail itself is on GET /bulkhead-rejections (WR-639).",
    okDescription: "JSON bulkhead occupancy stats rows (stats).",
  },
  {
    path: "/scheduled-stats",
    pattern: exact("/scheduled-stats"),
    methods: ["GET"],
    summary: "Live scheduled-delivery stats",
    description:
      "WR-627: the live scheduled-delivery counters (the snapshot queue.getScheduledStats() returns \u2014 pending currently parked, cumulative scheduled / due / canceled, recurring cron schedules currently registered, cumulative fired cron occurrences), returned verbatim as a scalar snapshot (the WR-588 precedent, not wrapped in { stats }); no query parameters; the scheduler is always constructed, so there is no unconfigured 404 state \u2014 an idle relay reads as the all-zero snapshot, so delayed-delivery backlog depth and the registered cron plan count are confirmable out of process (the WR-57 GET /scheduled route lists only the parked detail rows, and the Prometheus scheduled/due/canceled/fired counters are activity-gated and carry neither the current pending depth nor the recurring count); read-only, no audit event; parking, canceling, and cron registration still go through the intake headers and the programmatic queue methods.",
    okDescription: "JSON scheduled-delivery counters (pending, scheduled, due, canceled, recurring, fired).",
  },
  {
    path: "/lane-stats",
    pattern: exact("/lane-stats"),
    methods: ["GET"],
    summary: "Live lane scheduler stats",
    description:
      "WR-628: the live per-endpoint lane-scheduler table (the rows queue.getLaneStats() returns \u2014 endpoint, minNormalShare, normalTurns, urgentTurns, guardActivations \u2014 one row per endpoint that has taken a dispatch turn or been revised, in first-seen order), wrapped as { stats }; no query parameters; the lane scheduler is always constructed, so there is no unconfigured 404 state \u2014 no delivery has taken a turn yet reads as { stats: [] }, so how many dispatch turns each lane has actually been granted and how often the starvation guard engaged are confirmable out of process (the WR-571 / WR-574 share-config routes read back only the configured floor, and the Prometheus relay_starvation_guard_activations series carries only the activation count, never the normal/urgent turn counts); no tenant parameter \u2014 one shared scheduler per queue, so rows are per endpoint, never per tenant; read-only, no audit event; revisions still go through the programmatic reviseEndpointMinNormalShare / removeEndpointMinNormalShare.",
    okDescription: "JSON lane scheduler stats rows (stats).",
  },
  {
    path: "/tenant-retry-budget-stats",
    pattern: exact("/tenant-retry-budget-stats"),
    methods: ["GET"],
    summary: "Live tenant retry budget stats",
    description:
      "WR-629: the live per-tenant retry-budget snapshot (the snapshot queue.getTenantRetryBudgetStats() returns -- defaultRetriesPerMinute plus one activity-gated row per tenant that actually had a retry parked, each row carrying tenant (omitted for the tenant-less default tenant), the effective retriesPerMinute (per-tenant override or the default), and the cumulative depleted park count), returned verbatim; no query parameters; 404 { error: \"tenant retry budget is not configured\" } when the per-tenant budget was never configured (the WR-561 wording), while a configured budget with no tenant parked yet reads as { defaultRetriesPerMinute, tenants: [] }, so whether a parked tenant is gated by the default budget or a per-tenant override, and at what effective rate, is confirmable out of process (the WR-561 GET /tenant-retry-budget-config route reads back only one tenant's config snapshot, and the Prometheus relay_tenant_retry_budget_depleted_total series is activity-gated and carries only the park count, never the effective rate); read-only, no audit event; revisions and live enable still go through the programmatic reviseTenantRetryBudget.",
    okDescription: "JSON tenant retry budget stats (defaultRetriesPerMinute, tenants).",
  },
  {
    path: "/concurrency-stats",
    pattern: exact("/concurrency-stats"),
    methods: ["GET"],
    summary: "Live concurrency stats",
    description:
      "WR-630: the live per-(tenant, endpoint) concurrency table (the rows queue.getConcurrencyStats() returns \u2014 endpoint, tenant (omitted for the tenant-less default tenant), inFlight, queued \u2014 one row per (tenant, endpoint) with a delivery in flight or queued behind the per-endpoint limiter), wrapped as { stats }; no query parameters; the limiter is always constructed, so there is no unconfigured 404 state \u2014 nothing in flight or queued reads as { stats: [] }, so which (tenant, endpoint) pairs are queueing behind a slow downstream is confirmable out of process in one read (the WR-569 GET /endpoint-concurrency-config route reads back only one endpoint's cap snapshot and carries no per-tenant breakdown, and Prometheus has no per-endpoint in-flight/queued series); configured/effective limits stay on GET /endpoint-concurrency-config (WR-569); read-only, no audit event; revisions still go through the programmatic reviseEndpointConcurrency / removeEndpointConcurrency.",
    okDescription: "JSON concurrency stats rows (stats).",
  },
  {
    path: "/delivery-window-stats",
    pattern: exact("/delivery-window-stats"),
    methods: ["GET"],
    summary: "Live delivery window stats",
    description:
      "WR-631: the live per-(tenant, endpoint) delivery-window table (the rows queue.getDeliveryWindowStats() returns \u2014 endpoint, tenant (omitted for the tenant-less default tenant), window, timezone when set, holidayRegion / holidayStrategy when a holiday calendar is set, delayed (deliveries parked outside the window), open \u2014 one activity-gated row per (tenant, endpoint) that actually had a delivery parked), wrapped as { stats }; no query parameters; the getter cannot distinguish unconfigured from configured-but-never-parked (both read as the empty table), so there is no unconfigured 404 state \u2014 either state reads as { stats: [] } (unlike the WR-563 GET /delivery-windows-config table, which 404s while unconfigured and reports only the configured spec + open flag, never the delayed park count or holiday fields), so how often each endpoint's quiet-hours window has parked a delivery, whether it is open now, and which holiday strategy applies are confirmable out of process in one read (Prometheus has no delivery-window series); configured specs stay on GET /delivery-windows-config (WR-563) and GET /endpoint-delivery-window-config (WR-585); read-only, no audit event; revisions still go through the programmatic reviseDeliveryWindow / reviseTzDeliveryWindow / removeDeliveryWindow.",
    okDescription: "JSON delivery window stats rows (stats).",
  },
  {
    path: "/durable-queue-stats",
    pattern: exact("/durable-queue-stats"),
    methods: ["GET"],
    summary: "Live durable queue stats",
    description:
      "WR-632: the live durable delivery queue (WR-49 journal) counters (the snapshot queue.getDurableQueueStats() returns — enabled, liveItems, deadLetters, journalAppends, journalWriteErrors, restoredItems, restoredDeadLetters, skippedLines), returned as a scalar snapshot (the WR-627 precedent, not wrapped in { stats }) with the journal dir stripped — the filesystem path never leaves the process; no query parameters; there is no unconfigured 404 state — with no journal configured the snapshot reads enabled: false while liveItems / deadLetters still report the in-memory counts and the journal counters read zero, so whether crash recovery is on, how deep the live queue and dead-letter list are, whether journal writes are failing, and what the last boot restored (including corrupt lines skipped) are confirmable out of process in one read (Prometheus has no durable-queue series, and the queue_restored audit event is a boot-time record, not a live read); counters only — no journal path, no item or dead-letter detail rows, and no compaction trigger; read-only, no audit event; journal configuration still goes through the startup durableQueueDir option.",
    okDescription:
      "JSON durable queue counters (enabled, liveItems, deadLetters, journalAppends, journalWriteErrors, restoredItems, restoredDeadLetters, skippedLines).",
  },
  {
    path: "/retry-budget-stats",
    pattern: exact("/retry-budget-stats"),
    methods: ["GET"],
    summary: "Live retry budget stats",
    description:
      "WR-633: the live global retry-budget snapshot (the snapshot queue.getRetryBudgetStats() returns -- retriesPerMinute plus the cumulative depleted park count, and, only when per-endpoint overrides are configured, one endpoints row per overridden endpoint in first-configured order, each row carrying endpoint, its own retriesPerMinute, its depleted park count, and remainingTokens, the live refill snapshot of that endpoint bucket), returned verbatim (not wrapped in { stats }); no query parameters; 404 { error: \"retry budget is not configured\" } when the retry budget was never configured (the WR-562 wording), while a configured budget with no per-endpoint overrides reads as { retriesPerMinute, depleted } with no endpoints key, so the global rate, how many retries have parked, and how much headroom each overridden endpoint bucket has left are confirmable out of process in one read (the WR-562 GET /endpoint-retry-budget-config route reads back only one endpoint's config snapshot and reports no park count or remaining tokens, and the Prometheus relay_retry_budget_depleted_total series carries only the park count, never the configured rates or remainingTokens); read-only, no audit event; revisions and live enable still go through the programmatic setRetryBudget / reviseEndpointRetryBudget.",
    okDescription: "JSON retry budget stats (retriesPerMinute, depleted, endpoints?).",
  },
  {
    path: "/otel-tracing-stats",
    pattern: exact("/otel-tracing-stats"),
    methods: ["GET"],
    summary: "Live OTel tracing stats",
    description:
      "WR-634: the live OpenTelemetry span-export snapshot (the snapshot queue.getOtelTracingStats() returns -- enabled, liveTraces, buffered, dropped, exportedSpans, and lastError only while the last export failed), returned verbatim (not wrapped in { stats }); no query parameters; there is no unconfigured 404 state -- with otelTracing never configured the snapshot reads enabled: false with every counter zero (the WR-627/632 always-return shape, unlike the WR-603 GET /otlp-stats log-export read, which 404s while unconfigured), so whether tracing is on, how many traces are live, whether finished traces are piling up in the export buffer, how many were dropped by buffer overflow, how many spans the collector has acknowledged, and whether exports are currently failing are confirmable out of process in one read (Prometheus has no tracing series, and the collector endpoint and export auth headers are never exposed); counters and the last error message only -- no span detail; read-only, no audit event; tracing configuration still goes through the startup otelTracing option.",
    okDescription:
      "JSON OTel tracing stats (enabled, liveTraces, buffered, dropped, exportedSpans, lastError?).",
  },
  {
    path: "/queue-depth-stats",
    pattern: exact("/queue-depth-stats"),
    methods: ["GET"],
    summary: "Live queue depth stats",
    description:
      "WR-635: the live per-endpoint queue-depth table (the rows queue.getQueueDepthStats() returns -- endpoint, depth (queued + in-flight + backoff-waiting deliveries), threshold only when a queue-depth alert threshold is configured for that endpoint, breached -- one row per endpoint with at least one live queued delivery, in first-seen order), wrapped as { stats }; no query parameters; the getter never returns undefined, so there is no unconfigured 404 state -- nothing queued reads as { stats: [] } (the WR-624/628/630 empty-table shape), so how deep each downstream backlog is, how far it sits from its alert threshold, and whether it has breached are confirmable out of process in one read (the health summary fans the same rows out into per-(tenant, endpoint) health rows, repeating an endpoint once per tenant and omitting idle endpoints, and Prometheus carries only the activity-gated relay_queue_depth_breach_total breach counter, never the current depth, threshold, or breached state); counters only -- no payloads; read-only, no audit event; alert thresholds still go through the startup queueDepthAlert option and its programmatic revisions; the cumulative breach-episode counters are on GET /queue-depth-breach-stats (WR-681).",
    okDescription: "JSON queue depth stats rows (stats).",
  },
  {
    path: "/paused-endpoints",
    pattern: exact("/paused-endpoints"),
    methods: ["GET"],
    summary: "Currently paused endpoints",
    description:
      "WR-636: the live manual-pause table (the endpoint URLs queue.getPausedEndpoints() returns, in pause order), wrapped as { endpoints }; no query parameters; the getter never returns undefined, so there is no unconfigured 404 state -- nothing paused reads as { endpoints: [] }, so which downstreams an operator currently holds parked is confirmable out of process in one read instead of replaying endpoint_paused/endpoint_resumed audit events (the stale-pause stats table only carries a paused flag per row and reads [] while stale-pause is unconfigured, and Prometheus carries only auto-pause counters, never the manual pause set), so a forgotten resume cannot silently park deliveries indefinitely unnoticed; endpoint URLs only -- no parked delivery detail or payloads; read-only, no audit event; pausing and resuming still go through POST /endpoints/pause and POST /endpoints/resume.",
    okDescription: "JSON paused endpoint URLs (endpoints).",
  },
  {
    path: "/dry-run-endpoints",
    pattern: exact("/dry-run-endpoints"),
    methods: ["GET"],
    summary: "Installed dry-run drill configurations",
    description:
      "WR-637: the live per-endpoint dry-run drill configuration table (one row per endpoint with a drill config installed -- endpoint, enabled, and the normalized canned { status, body, delayMs } -- in install order, from queue.dryRunEndpoints() + queue.getEndpointDryRun(endpoint)), wrapped as { endpoints }; no query parameters; the getters never return undefined for the table as a whole, so there is no unconfigured 404 state -- no drill installed reads as { endpoints: [] }, so which endpoints still carry a rehearsal config, and with what canned status/body/delay, is confirmable out of process in one read (GET /dry-run-stats, WR-611, carries only the delivered/retried/exhausted/failed outcome counters and Prometheus only the relay_dry_run_deliveries_total outcome counter, neither of which shows the installed configuration), so a drill forgotten after a rehearsal cannot keep swallowing real deliveries unnoticed while the outcome counters look normal; configuration only -- no drill delivery payloads; read-only, no audit event; installing and removing drills still go through POST /endpoints/dry-run.",
    okDescription: "JSON dry-run drill configuration rows (endpoints).",
  },
  {
    path: "/tenant-key-stats",
    pattern: exact("/tenant-key-stats"),
    methods: ["GET"],
    summary: "Per-tenant inbound HMAC key rotation state",
    description:
      "WR-638: the live per-tenant inbound HMAC key table (one row per tenant with a configured key -- tenant, currentKeyId, keyIds (retired previous first, then current), previousInGrace, rotationComplete -- in tenant insertion order, from the same TenantKeyStore inbound verification reads), wrapped as { stats }; no query parameters; 404 { error: tenant keys are not configured } when no tenantKeys store is configured, and { stats: [] } when a store is configured but holds no tenant key, so which key id each tenant currently signs with and whether a rotation's grace window has drained are confirmable out of process in one read instead of replaying tenant_key_previous_used audit events and guessing whether old-key traffic has stopped (Prometheus carries no tenant key series at all), so a grace expiry cannot silently start rejecting a tenant's old-key webhooks with 401s unnoticed; key ids and rotation flags only -- secret material never leaves the store and never appears in the response; read-only, no audit event; setting and removing tenant keys still go through the in-process TenantKeyStore API (rotation is POST /tenant-key/rotate, WR-703).",
    okDescription: "JSON per-tenant key rotation rows (stats).",
  },
  {
    path: "/tenant-key/rotate",
    pattern: exact("/tenant-key/rotate"),
    methods: ["POST"],
    summary: "Manually rotate one tenant's inbound HMAC key",
    description:
      "WR-703: rotate one tenant's inbound HMAC signing key immediately (admin scope) — the action counterpart of the read-only GET /tenant-key-stats (WR-638). TenantKeyStore.rotateTenantSecret was complete in-process (new key primary, old key verifying inside its grace window) but had no HTTP caller, so a leaked tenant secret or a routine rotation could not be executed out of process — graceMs 0 for an instant cut-off of the old key included — without restarting the relay and dropping in-flight state; unlike the Stripe secret set (WR-695), which stays programmatic with a read-only overlap window, tenant keys are operator-held and leak response needs the immediate out-of-process action. Body { tenant, newSecret, graceMs? }: graceMs defaults to 24h, 0 retires the old key instantly; missing/empty tenant or newSecret and a negative/non-finite graceMs are 400s that never echo the presented secret. 404 { error: \"tenant keys are not configured\" } when no tenantKeys store is configured, and a distinct 404 { error: \"tenant has no key configured\" } when the tenant holds no key (the tenant table is never enumerated). Answers { tenant, previousKeyId, currentKeyId, graceMs } and audits tenant_key_rotated with the tenant, previous/current key ids, graceMs, and the operator keyId — secret material never enters the audit log, the response, or any log line. Setting and removing tenant keys stay in-process; there is no bulk rotation.",
    okDescription:
      "{ tenant, previousKeyId, currentKeyId, graceMs } — key ids only, never secret material.",
  },
  {
    path: "/bulkhead-rejections",
    pattern: exact("/bulkhead-rejections"),
    methods: ["GET"],
    summary: "Bulkhead rejection trail",
    description:
      "WR-639: the audited bulkhead rejection trail across tenants and endpoints (the rows queue.getBulkheadRejections() returns -- endpoint, reason (queue_full or queue_timeout), queuedMs, atMs, plus tenant only when set -- oldest first, each endpoint's trail capped at the 1000 most recent by the module), wrapped as { rejections }; no query parameters; 404 { error: \"bulkhead is not configured\" } when the bulkhead was never configured (the WR-626 wording -- the getter alone cannot tell unconfigured from configured-but-nothing-rejected, which reads as { rejections: [] }), so whether a rising rejectionsTotal is queue-full saturation or queue-timeout starvation, how long each rejected acquisition queued, when it happened, and for which tenant is confirmable out of process (the WR-626 GET /bulkhead-stats route carries only the occupancy rows and the cumulative count, and the Prometheus relay_bulkhead_rejected_total series is activity-gated and carries only the rejection count); read-only, no audit event; no payloads, and the trail cannot be cleared or filtered over HTTP.",
    okDescription: "JSON bulkhead rejection trail rows (rejections).",
  },
  {
    path: "/source-baselines",
    pattern: exact("/source-baselines"),
    methods: ["GET"],
    summary: "Learned inbound source baselines",
    description:
      "WR-640: the learned inbound source baseline table (the rows sourceBaseline.learned() returns -- endpoint (the matched pattern), sourceIp, fingerprint (\"plain\" for the plain-HTTP listener, or protocol:cipher for a TLS-like socket), at (ISO-8601 first sighting) -- in learning order, from the same SourceBaselineDetector intake observe() feeds), wrapped as { baselines, writeErrors } where writeErrors counts failed JSONL persistence appends; no query parameters; 404 { error: \"source baseline is not configured\" } when no sourceBaseline detector is configured, and { baselines: [], writeErrors: 0 } when configured but nothing has been learned yet (including sourceBaseline: { endpoints: [] }, which still constructs a detector), so which sender (source IP, fingerprint) triples each guarded endpoint has absorbed -- and whether baseline persistence is silently degrading to memory-only -- is confirmable out of process in one read instead of inferring it from source_anomaly audit events, which disclose only the deviating triple and never the rest of the baseline (Prometheus carries no source baseline series at all); source IPs appear only on this operator plane, behind the same operator guard; read-only, no audit event; the configured pattern list and persistence dir are not read back, no anomaly history is carried, and baselines cannot be forgotten, reset, or deleted over HTTP.",
    okDescription: "JSON learned source baseline rows plus writeErrors (baselines, writeErrors).",
  },
  {
    path: "/chaos-stats",
    pattern: exact("/chaos-stats"),
    methods: ["GET"],
    summary: "Chaos drill injection counts",
    description:
      "WR-641: the live chaos drill injection tally (the Record<endpoint, Record<kind, count>> chaosMetrics.getStats() returns -- one row per endpoint that has actually had a fault injected, keyed by endpoint, each row carrying only the kinds injected so far (latency, reset, status) with their cumulative counts), wrapped as { stats }; no query parameters; 404 { error: \"chaos is not configured\" } when no chaos drill is configured (the metrics object itself is undefined then -- the WR-608 getter-returns-undefined shape -- and a custom or shadow sender never carries chaos, so it 404s too), while a configured drill that has injected nothing yet reads as { stats: {} }, so how many faults of each kind a drill has actually injected into each endpoint is confirmable out of process mid-drill (the WR-581 GET /chaos-rules-config route reads back only the live rule table, and the Prometheus relay_chaos_injected_total series is activity-gated -- a configured-but-never-injected drill exposes no series at all, and after a reviseChaosRules clear the rule table is empty while the tally of what was done remains only in metrics); counts only -- the rule table stays on WR-581 and no chaos_injected audit history is carried; read-only, no audit event; the tally cannot be reset over HTTP and revisions still go through the programmatic reviseChaosRules (enabling a drill still requires a restart).",
    okDescription: "JSON chaos injection tally by endpoint and kind (stats).",
  },
  {
    path: "/outbound-schema-stats",
    pattern: exact("/outbound-schema-stats"),
    methods: ["GET"],
    summary: "Outbound payload schema validation counts",
    description:
      "WR-642: the per-schema/per-endpoint outbound payload schema validation counters (the rows outboundSchemaMetrics.getStats() returns -- schemaName, schemaVersion, endpoint, valid, invalid -- in insertion order, one row per schema name/version/endpoint triple that has actually validated a delivery), wrapped as { stats }; no query parameters; 404 { error: \"outbound schemas are not configured\" } when no outboundSchemas were configured (the metrics object itself is undefined then, and a custom or shadow sender never carries it, so it 404s too), while configured schemas that have validated nothing yet read as { stats: [] } (including outboundSchemas: {}, which still constructs a registry), so the valid/invalid distribution per schema version and endpoint is confirmable out of process in one read instead of inferring it from schema_violation audit events, which disclose only the failing deliveries (the Prometheus relay_outbound_schema_total exposition is activity-gated -- configured-but-never-validated and never-configured are indistinguishable there, both rendering no series, and after a reviseOutboundSchemas version swap the old and new version rows are otherwise not inventoryable over HTTP); counts only -- the schema rule table and validator bodies are not read back, no schema_violation audit history is carried, and no payload bytes appear; read-only, no audit event; the counters cannot be reset over HTTP and revisions still go through the programmatic reviseOutboundSchemas (enabling schemas still requires a restart).",
    okDescription: "JSON outbound schema validation counter rows (stats).",
  },
  {
    path: "/keepalive-pool-stats",
    pattern: exact("/keepalive-pool-stats"),
    methods: ["GET"],
    summary: "Outbound keep-alive pool stats",
    description:
      "WR-643: the live outbound keep-alive connection pool snapshot (the object pool.getStats() returns -- endpoints rows of key / scheme / host / port / pinned / clientCert / created / reused / reaped / activeSockets / freeSockets / probeHits / probeMisses / currentMaxSockets / scaleUps / scaleDowns, plus pool-wide created / reused / reaped / probeHits / probeMisses totals and the live maxSocketsPerHost / idleTimeoutMs, with adaptive bounds and happyEyeballs counters only when those features are on), returned verbatim with no { stats } wrapper; no query parameters; 404 { error: \"outbound keep-alive pool is not configured\" } when pooling was disabled with outboundKeepAlive: false or a custom sender owns delivery (the pool itself is undefined then), while the default-on pool that has delivered nothing yet reads as an empty endpoints table with all-zero totals and the live cap / idle timeout, so the connection reuse rate, dead-socket probe culls, live active/free socket counts, and adaptive cap movement are confirmable out of process instead of only from in-process getStats() calls; counts and live limits only -- no socket detail, certificate material, or payload bytes appear, and reading triggers no reap or warmup; read-only, no audit event; the cap and idle timeout cannot be revised over HTTP and revisions (including live-enabling a disabled pool, WR-485) still go through the programmatic setOutboundKeepAlive.",
    okDescription: "JSON keep-alive pool snapshot (endpoints, totals, live cap/idle).",
  },
  {
    path: "/secret-scan-patterns",
    pattern: exact("/secret-scan-patterns"),
    methods: ["GET"],
    summary: "Inbound secret-scan pattern table",
    description:
      "WR-644: the live inbound secret-scan pattern table (the name list SecretScanner.patternNames() returns -- aws_access_key_id / github_token / stripe_secret_key / slack_bot_token / private_key by default, or exactly the custom secretScan.patterns names when a custom table replaced the defaults) plus the construction-time blockMode flag, wrapped as { patterns, blockMode }; no query parameters; 404 { error: \"secret scanning is not enabled\" } when scanning was disabled with secretScan.enabled: false (the scanner itself is undefined then -- the bare phrase from the reviseSecretLeakCallback must-restart Error), while the default-on scanner reads back the default five names with blockMode false, so whether the effective table is the default or a custom replacement -- and whether a hit blocks admission with 400 secret_detected or only alerts -- is confirmable out of process instead of inferring it from secret_leak_suspected audit events, which disclose only the pattern that fired and never the rest of the table (Prometheus carries no secret-scan series at all); pattern names only -- regex bodies and secret values never appear in the response; read-only, no audit event, and reading triggers no scan; the table and blockMode cannot be revised over HTTP and still come from construction-time secretScan (enabling scanning still requires a restart).",
    okDescription: "JSON secret-scan pattern names plus blockMode (patterns, blockMode).",
  },
  {
    path: "/http2-pool-stats",
    pattern: exact("/http2-pool-stats"),
    methods: ["GET"],
    summary: "Outbound HTTP/2 session pool stats",
    description:
      "WR-645: the live outbound HTTP/2 session pool snapshot (the object http2Pool.getStats() returns -- sessions rows of key / scheme / host / port / pinned / clientCert / activeStreams / connected for origins holding a live session object, plus pool-wide established / reused / fallback counters), returned verbatim with no wrapper; no query parameters; 404 { error: \"HTTP/2 is not configured\" } when no pool was built (outboundHttp2 unconfigured, enabled: false, or an empty hosts list, and a custom sender never carries a pool, so it 404s too), while an enabled pool that has delivered nothing yet reads as { sessions: [], established: 0, reused: 0, fallback: 0 }, so session establishment, reuse, and the silent H2-to-HTTP/1.1 fallback count are confirmable out of process instead of only from in-process getStats() calls (Prometheus carries no HTTP/2 series at all); counts and live session identity only -- pinned / clientCert are booleans, no pin or certificate material and no payload bytes appear, and reading establishes no session; read-only, no audit event; sessions cannot be closed or drained over HTTP and the hosts / enabled configuration is not read back (enabling HTTP/2 still requires a restart).",
    okDescription: "JSON HTTP/2 pool snapshot (sessions, established, reused, fallback).",
  },
  {
    path: "/websocket-pool-stats",
    pattern: exact("/websocket-pool-stats"),
    methods: ["GET"],
    summary: "Outbound WebSocket connection pool stats",
    description:
      "WR-646: the live outbound WebSocket connection pool snapshot (the object wsPool.getStats() returns -- pool-wide created / reused / destroyed / pingTimeouts / deflatedOut / deflatedIn / muxOut / muxIn / muxQueued counters, live idle / busy / muxInFlight connection counts, and per-origin rows of origin / activeConnections / messagesOut / messagesIn / created / reused / deflatedOut / deflatedIn sorted by origin, with pingRttMs / compressionRatio / muxOut / muxIn present on a row only once that origin has pinged, compressed, or multiplexed), returned verbatim with no wrapper; no query parameters; the pool is always created with the default sender and has no off switch, so a fresh relay that has delivered nothing over ws:/wss: yet reads as all-zero counters with origins: [] rather than 404, and the only 404 { error: \"websocket pool is not available\" } case is a custom sender owning delivery (no pool exists to read -- hence \"not available\", not \"not configured\"); pool-level idle / busy / destroyed / pingTimeouts / muxQueued / muxInFlight never render into Prometheus (its WebSocket block is per-origin only and empty until the first origin is observed), so connection churn, reuse, and multiplex backlog are confirmable out of process instead of only from in-process getStats() calls; counts and origin identity only -- no payload bytes and no per-connection detail beyond the origin rows appear, and reading opens no connection and triggers no probe; read-only, no audit event; connections cannot be closed over HTTP and the timeout / multiplex configuration is not read back.",
    okDescription:
      "JSON WebSocket pool snapshot (created, reused, destroyed, pingTimeouts, deflatedOut, deflatedIn, muxOut, muxIn, muxQueued, idle, busy, muxInFlight, origins).",
  },
  {
    path: "/endpoint-bulkhead-config",
    pattern: exact("/endpoint-bulkhead-config"),
    methods: ["GET"],
    summary: "Live endpoint bulkhead config",
    description:
      "WR-570: the live per-endpoint bulkhead snapshot (the { options, overridden } snapshot server.getEndpointBulkhead(endpoint, tenant?) returns — the three limits maxConcurrent, maxQueue, queueTimeoutMs plus whether the endpoint carries an override); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the constructor defaults with overridden false; the tenant query parameter is optional and reads that tenant's bulkhead instance when given, the default tenant when omitted; 404 when the bulkhead is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointBulkhead / removeEndpointBulkhead.",
    okDescription: "JSON per-endpoint bulkhead snapshot (options + overridden).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose bulkhead limits to read.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose bulkhead instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/endpoint-circuit-breaker-config",
    pattern: exact("/endpoint-circuit-breaker-config"),
    methods: ["GET"],
    summary: "Live endpoint circuit breaker config",
    description:
      "WR-567: the live per-endpoint circuit-breaker thresholds (the { thresholds, overridden } snapshot server.getEndpointCircuitBreaker(endpoint, tenant?) returns — the six fields failureThreshold, cooldownMs, tripMode, errorRateWindowSize, errorRateThreshold, errorRateMinSamples plus whether the endpoint carries an override); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the queue defaults with overridden false; the tenant query parameter is optional and reads that tenant's breaker instance when given, the default tenant when omitted; 404 when the circuit breaker is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointCircuitBreaker / removeEndpointCircuitBreaker.",
    okDescription: "JSON per-endpoint circuit-breaker snapshot (thresholds + overridden).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose circuit-breaker thresholds to read.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose breaker instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/circuit-breakers-config",
    pattern: exact("/circuit-breakers-config"),
    methods: ["GET"],
    summary: "Live circuit breakers config",
    description:
      "WR-572: the live circuit-breaker threshold table (the Array<{ endpoint, thresholds, overridden }> server.getCircuitBreakers(tenant?) returns — every endpoint the tenant's breaker knows about, overridden or merely observed, each with the six fields failureThreshold, cooldownMs, tripMode, errorRateWindowSize, errorRateThreshold, errorRateMinSamples plus whether the endpoint carries an override); the tenant query parameter is optional and reads that tenant's breaker instance when given, the default tenant when omitted; an unseen tenant reads back []; 404 when the circuit breaker is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointCircuitBreaker / removeEndpointCircuitBreaker.",
    okDescription: "JSON circuit-breaker threshold table (endpoint rows).",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose breaker instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/circuit-probes-config",
    pattern: exact("/circuit-probes-config"),
    methods: ["GET"],
    summary: "Live circuit probes config",
    description:
      "WR-573: the live half-open probe table (the Array<{ endpoint, probe, overridden }> server.getCircuitProbes(tenant?) returns — every endpoint the tenant's breaker knows about, overridden or merely observed, each with the two fields halfOpenMaxInFlight, halfOpenRetryMs plus whether the endpoint carries an override); the tenant query parameter is optional and reads that tenant's breaker instance when given, the default tenant when omitted; an unseen tenant reads back []; 404 when the circuit breaker is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointCircuitProbe / removeEndpointCircuitProbe.",
    okDescription: "JSON half-open probe table (endpoint rows).",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose breaker instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/endpoint-circuit-probe-config",
    pattern: exact("/endpoint-circuit-probe-config"),
    methods: ["GET"],
    summary: "Live endpoint circuit probe config",
    description:
      "WR-568: the live per-endpoint half-open probe knobs (the { probe, overridden } snapshot server.getEndpointCircuitProbe(endpoint, tenant?) returns — the two fields halfOpenMaxInFlight, halfOpenRetryMs plus whether the endpoint carries a probe override); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the queue defaults with overridden false; the tenant query parameter is optional and reads that tenant's breaker instance when given, the default tenant when omitted; 404 when the circuit breaker is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointCircuitProbe / removeEndpointCircuitProbe.",
    okDescription: "JSON per-endpoint circuit-probe snapshot (probe + overridden).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose half-open probe knobs to read.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose breaker instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/endpoint-concurrency-config",
    pattern: exact("/endpoint-concurrency-config"),
    methods: ["GET"],
    summary: "Live endpoint concurrency config",
    description:
      "WR-569: the live per-endpoint concurrency snapshot (the { configuredLimit, effectiveLimit, inFlight, queued } snapshot server.getEndpointConcurrency(endpoint, tenant?) returns — the fixed limit, the folded effective limit actually enforced, and the live in-flight / queued counts); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the queue default (there is no unconfigured state — the limiter is always constructed); the tenant query parameter is optional and reads that tenant's limiter when given, the default tenant when omitted; the fleet-wide (tenant, endpoint) in-flight/queued table is on GET /concurrency-stats (WR-630); read-only, no audit event; revisions still go through the programmatic reviseEndpointConcurrency / removeEndpointConcurrency.",
    okDescription: "JSON per-endpoint concurrency snapshot (four fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose concurrency snapshot to read.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose limiter to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/endpoint-min-normal-share-config",
    pattern: exact("/endpoint-min-normal-share-config"),
    methods: ["GET"],
    summary: "Live endpoint min normal share config",
    description:
      "WR-571: the live per-endpoint minimum normal share snapshot (the { minNormalShare, overridden } snapshot server.getEndpointMinNormalShare(endpoint) returns — the effective minimum normal share of dispatch turns in (0, 1) plus whether the endpoint carries a runtime override); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the queue default 0.2 with overridden false (there is no unconfigured state — the lane scheduler is always constructed); no tenant parameter — one shared scheduler per queue, so one endpoint's share governs all tenants; read-only, no audit event; revisions still go through the programmatic reviseEndpointMinNormalShare / removeEndpointMinNormalShare.",
    okDescription: "JSON per-endpoint min normal share snapshot (two fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose minimum normal share to read.",
      },
    ],
  },
  {
    path: "/min-normal-shares-config",
    pattern: exact("/min-normal-shares-config"),
    methods: ["GET"],
    summary: "Live min normal shares config",
    description:
      "WR-574: the live min-normal-share table (the Array<{ endpoint, minNormalShare, overridden }> server.getMinNormalShares() returns — every endpoint the lane scheduler has seen, revised or merely observed, in first-seen order, each with its effective minimum normal share of dispatch turns in (0, 1) plus whether the endpoint carries a runtime override); an empty table reads back [] (there is no unconfigured state — the lane scheduler is always constructed); no tenant parameter — one shared scheduler per queue, so one endpoint's share governs all tenants; read-only, no audit event; revisions still go through the programmatic reviseEndpointMinNormalShare / removeEndpointMinNormalShare.",
    okDescription: "JSON min-normal-share table (endpoint rows).",
  },
  {
    path: "/endpoint-retry-budget-config",
    pattern: exact("/endpoint-retry-budget-config"),
    methods: ["GET"],
    summary: "Live endpoint retry budget config",
    description:
      "WR-562: the live per-endpoint retry-budget snapshot (the EndpointRetryBudgetSnapshot server.getEndpointRetryBudget(endpoint) returns — endpoint, retriesPerMinute, overridden); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the global rate with overridden false; 404 when the retry budget is not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointRetryBudget.",
    okDescription: "JSON endpoint retry budget snapshot (three fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose retry budget to read.",
      },
    ],
  },
  {
    path: "/endpoint-retry-policy-config",
    pattern: exact("/endpoint-retry-policy-config"),
    methods: ["GET"],
    summary: "Live endpoint retry policy config",
    description:
      "WR-564: the live per-endpoint retry-policy snapshot (the ResolvedEndpointRetryPolicy server.getEndpointRetryPolicy(endpoint) returns — policyName when a named policy is assigned, statusPolicy when a per-status policy is assigned); 400 when the endpoint query parameter is missing, 404 when the endpoint has no policy on either layer; read-only, no audit event; revisions still go through the programmatic reviseEndpointRetryPolicy / removeEndpointRetryPolicy.",
    okDescription: "JSON per-endpoint retry policy snapshot (two layers).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Logical endpoint URL whose retry policy to read.",
      },
    ],
  },
  {
    path: "/endpoint-retry-policies-config",
    pattern: exact("/endpoint-retry-policies-config"),
    methods: ["GET"],
    summary: "Live endpoint retry policies config",
    description:
      "WR-576: the live endpoint retry-policy table (the Array<{ endpoint, policyName?, statusPolicy? }> server.getRetryPolicies() returns — one row per endpoint carrying a named policy, a per-status policy, or both, in endpoint order; endpoints on the global config are not listed); an empty table reads back [] (there is no unconfigured state — the getter is always mounted); no query parameters, no tenant parameter — the queue's retry-policy maps are keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic reviseEndpointRetryPolicy / removeEndpointRetryPolicy.",
    okDescription: "JSON endpoint retry policy table (endpoint rows).",
  },
  {
    path: "/effective-retry-config",
    pattern: exact("/effective-retry-config"),
    methods: ["GET"],
    summary: "Live effective retry config",
    description:
      "WR-694: the five effective backoff parameters server.getEffectiveRetryConfig(endpoint) resolves — baseDelayMs, maxDelayMs, maxAttempts, jitterMs, jitterStrategy — from the endpoint's named policy when one is assigned (jitter fields the policy omits inherit the global settings; maxDelayMs folds in the WR-196 adaptive cap when one is warm for an endpoint on the global schedule), else the global config. The endpoint query parameter is optional: omitted, the global five values answer with no endpoint or policyName keys; present, the answer adds endpoint and, when a named policy is assigned, policyName (the per-status layer is never reported here). An unknown endpoint reads back the global values with 200, not 404 — deliberately unlike WR-564, where an endpoint with no policy on either layer 404s because there is no snapshot to report; here five effective values always exist. An empty endpoint value 400s. There is no unconfigured state — the getter is always mounted. Read-only, no audit event, no dispatch triggered; the named-policy registry is never exposed, and registering, revising, or detaching policies still goes through the programmatic registerRetryPolicy / reviseEndpointRetryPolicy.",
    okDescription: "JSON effective retry config (five resolved values).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description:
          "Optional target URL of the endpoint whose effective retry config to read; omit for the global values.",
      },
    ],
  },
  {
    path: "/holiday-calendars-config",
    pattern: exact("/holiday-calendars-config"),
    methods: ["GET"],
    summary: "Live holiday calendars config",
    description:
      "WR-577: the live holiday-calendar table (the Array<{ endpoint } & HolidayCalendarSnapshot> server.getHolidayCalendars() returns — one row per calendar-configured endpoint, in first-configured order, each with the full snapshot: region when set, strategy, sorted dates, and the explicit holidayWindow when one was configured); 404 when delivery windows are not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointHolidays / removeEndpointHolidays.",
    okDescription: "JSON holiday calendar table (endpoint rows).",
  },
  {
    path: "/endpoint-holiday-calendar-config",
    pattern: exact("/endpoint-holiday-calendar-config"),
    methods: ["GET"],
    summary: "Live endpoint holiday calendar config",
    description:
      "WR-584: the live per-endpoint holiday-calendar snapshot (the HolidayCalendarSnapshot server.getEndpointHolidays(endpoint) returns — region when set, strategy, sorted dates, and the explicit holidayWindow when one was configured); 400 when the endpoint query parameter is missing, 404 when delivery windows are not configured or when the endpoint carries no calendar; read-only, no audit event; revisions still go through the programmatic reviseEndpointHolidays / removeEndpointHolidays.",
    okDescription: "JSON per-endpoint holiday calendar snapshot (region, strategy, dates, holidayWindow).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose holiday calendar to read.",
      },
    ],
  },
  {
    path: "/endpoint-delivery-window-config",
    pattern: exact("/endpoint-delivery-window-config"),
    methods: ["GET"],
    summary: "Live endpoint delivery window config",
    description:
      "WR-585: the live per-endpoint delivery-window snapshot (the DeliveryWindowSnapshot server.getEndpointDeliveryWindow(endpoint) returns — endpoint echo, the raw window spec, and the IANA timezone when it is a timezone window); 400 when the endpoint query parameter is missing, 404 when delivery windows are not configured or when the endpoint carries no window; read-only, no audit event; revisions still go through the programmatic reviseDeliveryWindow / reviseTzDeliveryWindow / removeDeliveryWindow.",
    okDescription: "JSON per-endpoint delivery window snapshot (endpoint, window, timezone).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose delivery window to read.",
      },
    ],
  },
  {
    path: "/delivery-receipts-config",
    pattern: exact("/delivery-receipts-config"),
    methods: ["GET"],
    summary: "Live delivery receipts config",
    description:
      "WR-586: the live delivery-receipt store config snapshot (the DeliveryReceiptsConfig server.getDeliveryReceiptsConfig() returns — the ring bound maxEntries, the journal directory or null when no journal, and per-callback presence onDelivered / onFailed as 'set' / 'cleared', never a function body); 404 when delivery receipts are not configured; no query parameters — the store is relay-wide, not per-endpoint; read-only, no audit event; revisions still go through the programmatic reviseDeliveryReceiptCallbacks / reviseDeliveryReceiptMaxEntries / reviseDeliveryReceiptJournalDir, enabling still goes through enableDeliveryReceipts.",
    okDescription: "JSON delivery-receipt store config snapshot (maxEntries, journalDir, onDelivered, onFailed).",
  },
  {
    path: "/global-rate-limit-stats",
    pattern: exact("/global-rate-limit-stats"),
    methods: ["GET"],
    summary: "Live global rate limit stats",
    description:
      "WR-587: the live relay-level global outbound rate-limit stats (the GlobalRateLimitStats server.getGlobalRateLimitStats() returns — the configured messagesPerSec, the maxBurst capacity, the cumulative delayedTotal, the live queuedDepth, and the fractional availableTokens bucket level); 404 when the global rate limit is not configured; no query parameters — the bucket is relay-wide, not per-endpoint; read-only, no audit event; revisions still go through the programmatic setGlobalRateLimit, enabling still goes through the same setter (WR-451).",
    okDescription: "JSON global rate limit stats snapshot (messagesPerSec, maxBurst, delayedTotal, queuedDepth, availableTokens).",
  },
  {
    path: "/global-concurrency-stats",
    pattern: exact("/global-concurrency-stats"),
    methods: ["GET"],
    summary: "Live global concurrency stats",
    description:
      "WR-588: the live relay-level global concurrency-gate stats (the GlobalConcurrencyStats server.getGlobalConcurrencyStats() returns — the configured maxConcurrent cap, the live inFlight count, the FIFO queuedDepth, and the cumulative waitsTotal); no query parameters — the gate is relay-wide, not per-endpoint; the gate is always constructed (WR-313), so there is no unconfigured state and no 404; read-only, no audit event; revisions still go through the programmatic setGlobalConcurrency (WR-313).",
    okDescription: "JSON global concurrency stats snapshot (maxConcurrent, inFlight, queuedDepth, waitsTotal).",
  },
  {
    path: "/urgent-rate-config",
    pattern: exact("/urgent-rate-config"),
    methods: ["GET"],
    summary: "Live urgent fast-lane rate",
    description:
      "WR-597: the live relay-level urgent fast-lane rate (the number server.getUrgentRate() returns — the per-second rate every per-endpoint urgent bucket shares); no query parameters — the rate is relay-wide, not per-endpoint; the limiter is always constructed (WR-324, default 100/s), so there is no unconfigured state and no 404; read-only, no audit event; revisions still go through the programmatic setUrgentRate (WR-324).",
    okDescription: "JSON urgent fast-lane rate snapshot (urgentRate).",
  },
  {
    path: "/urgent-stats",
    pattern: exact("/urgent-stats"),
    methods: ["GET"],
    summary: "Live urgent fast-lane stats",
    description:
      "WR-600: the live per-endpoint urgent fast-lane counters (the rows queue.getUrgentStats() returns — endpoint, delivered, retried, throttled, and the WR-121 starvation-guard downgraded count), wrapped as { stats }; no query parameters; the limiter is always constructed (WR-324), so there is no unconfigured state and no 404 — before any urgent delivery the array is simply empty; read-only, no audit event; the rate itself stays on GET /urgent-rate-config (WR-597) and revisions still go through the programmatic setUrgentRate (WR-324).",
    okDescription: "JSON urgent fast-lane stats snapshot (stats).",
  },
  {
    path: "/delivery-stats",
    pattern: exact("/delivery-stats"),
    methods: ["GET"],
    summary: "Live delivery stats",
    description:
      "WR-601: the live cumulative per-(tenant, endpoint) delivery counters (the rows queue.getDeliveryStats() returns — endpoint, tenant when present, delivered, failed, retried, deadLetter, and the WR-118 assertionFailures count; failed includes assertion failures), wrapped as { stats }; no query parameters; the counters are always present, so there is no unconfigured state and no 404 — before any delivery the array is simply empty; read-only, no audit event; counters only, never raw payloads or failure detail; the rolling-window billing meter stays on GET /usage (WR-78).",
    okDescription: "JSON delivery stats snapshot (stats).",
  },
  {
    path: "/tenant-budget-stats",
    pattern: exact("/tenant-budget-stats"),
    methods: ["GET"],
    summary: "Live tenant budget stats",
    description:
      "WR-602: the live per-tenant monthly delivery-budget counters (the rows queue.getTenantBudgetStats() returns — tenant, the current UTC month, used, budget, the over flag, and the cumulative budget-parked delayed reschedule count), wrapped as { stats }; no query parameters; the budget enforcer is always constructed (WR-362), so there is no unconfigured state and no 404 — with no tenant budget configured the array is simply empty; read-only, no audit event; live counters only — the configured allowance snapshot stays on GET /tenant-budget-config (WR-583) and revisions still go through the programmatic reviseTenantBudget (WR-362).",
    okDescription: "JSON tenant budget stats snapshot (stats).",
  },
  {
    path: "/otlp-stats",
    pattern: exact("/otlp-stats"),
    methods: ["GET"],
    summary: "Live OTLP export stats",
    description:
      "WR-603: the live OTLP event export snapshot (enabled / buffered / dropped / exported / lastError when set — the same snapshot server.getOtlpStats() returns), so the operator can confirm whether event export is dropping data; no query parameters; 404 when OTLP export is not configured; read-only, no audit event; the collector endpoint and any auth header are never exposed; the configured knobs stay on GET /otlp-config (WR-537) and revisions still go through the programmatic reviseOtlp (WR-414).",
    okDescription: "JSON OTLP export stats snapshot (enabled, buffered, dropped, exported, lastError).",
  },
  {
    path: "/endpoint-dependency-stats",
    pattern: exact("/endpoint-dependency-stats"),
    methods: ["GET"],
    summary: "Live endpoint dependency stats",
    description:
      "WR-604: the live currently dependency-blocked dependents (the rows queue.getEndpointDependencyStats() returns — endpoint, tenant when present, the blockedBy dependency, and the cumulative parked / transitions counters), wrapped as { stats }; no query parameters; only currently blocked dependents appear — with no dependency graph configured or nothing blocked the array is simply empty, so there is no unconfigured state and no 404; read-only, no audit event; blocked rows only — the configured dependency graph itself is not read back here and recovered endpoints leave no history row.",
    okDescription: "JSON endpoint dependency stats snapshot (stats).",
  },
  {
    path: "/weighted-stats",
    pattern: exact("/weighted-stats"),
    methods: ["GET"],
    summary: "Live weighted dispatch stats",
    description:
      "WR-605: the live per-endpoint weighted dispatch rows (the rows queue.getWeightedStats() returns — endpoint plus its targets in config order, each with targetUrl, weight, effectiveWeight, dispatched, consecutiveFailures and healthy), wrapped as { stats }; no query parameters; with no weighted dispatch configured the array is simply empty, so there is no unconfigured state and no 404; read-only, no audit event; live health state only — the configured weight table itself is not read back here, and metrics still expose only the dispatched counter.",
    okDescription: "JSON weighted dispatch stats snapshot (stats).",
  },
  {
    path: "/consistent-hash-stats",
    pattern: exact("/consistent-hash-stats"),
    methods: ["GET"],
    summary: "Live consistent-hash dispatch stats",
    description:
      "WR-625: the live per-endpoint consistent-hash dispatch rows (the rows queue.getConsistentHashStats() returns — endpoint, ringVersion, migrations, plus its targets in config order, each with targetUrl, virtualNodes, dispatched, consecutiveFailures and healthy), wrapped as { stats }; no query parameters; with no consistent-hash dispatch configured the array is simply empty, so there is no unconfigured state and no 404; read-only, no audit event; live ring and health state only — the sticky-key composition and the configured ring table itself are not read back here, and metrics still expose only the dispatched counter.",
    okDescription: "JSON consistent-hash dispatch stats snapshot (stats).",
  },
  {
    path: "/adaptive-timeout-stats",
    pattern: exact("/adaptive-timeout-stats"),
    methods: ["GET"],
    summary: "Live adaptive timeout stats",
    description:
      "WR-606: the live per-endpoint adaptive timeout rows (the rows queue.getAdaptiveTimeoutStats() returns — endpoint, timeoutMs (the cap the next dispatch to that endpoint will actually be held to), samples in the rolling window, and p99Ms (the recent p99 the cap was derived from, or the baseTimeoutMs basis while cold)), wrapped as { stats }; no query parameters; with adaptive timeout off or no delivery sampled yet the array is simply empty, so there is no unconfigured state and no 404 (unlike the /adaptive-timeout config route, WR-524, which 404s unconfigured and reads back only the six input knobs); read-only, no audit event; derived decision values only — the raw latency samples behind the p99 are not exposed, and this is not the /latency distribution.",
    okDescription: "JSON adaptive timeout stats snapshot (stats).",
  },
  {
    path: "/adaptive-timeout/reset",
    pattern: exact("/adaptive-timeout/reset"),
    methods: ["POST"],
    summary: "Manually clear one endpoint's adaptive timeout samples",
    description:
      "WR-714: manually clear one endpoint's adaptive-timeout rolling latency samples so its per-attempt cap returns to the cold-start baseTimeoutMs immediately (admin scope) — the action counterpart of the read-only GET /adaptive-timeout-stats rows (WR-606), mirroring POST /adaptive-max-delay/reset (WR-712). For the downstream-repaired-after-a-latency-spike moment: instead of waiting for the spike-polluted p99 window to roll over on its own (or revising a knob, which does not clear samples, or restarting the relay and dropping in-flight state), forget the samples now and the next dispatch is capped at baseTimeoutMs, with fresh deliveries re-sampling from an empty window until minSamples re-derives the cap. In-flight attempts keep their stamped cap and their accepted clocks still sample on delivery. Only the named endpoint moves — there is no all-endpoints clear, no operator-supplied target timeout, and the adaptive-backoff base, adaptive max-delay cap, circuit state and slow-start ramp are untouched. The trigger audits adaptive_timeout_reset with endpoint, previousTimeoutMs, timeoutMs, clearedSamples and the operator keyId — including no-ops, so a manual clear stays distinguishable from the window rolling over naturally. An unknown or cold endpoint answers 200 with previousTimeoutMs === timeoutMs === baseTimeoutMs and clearedSamples 0 (no stats row created, the endpoint table is not enumerated — the WR-705 no-op precedent). 404 when adaptive timeout is not configured; the six knobs stay programmatic via reviseAdaptiveTimeout.",
    okDescription:
      "{ endpoint, previousTimeoutMs, timeoutMs, clearedSamples } — previousTimeoutMs is the p99-derived cap before the reset (baseTimeoutMs while cold), timeoutMs the baseTimeoutMs cold-start cap it returns to, clearedSamples how many rolling samples were forgotten (0 for a no-op).",
    requestBody: {
      description: "The one endpoint whose adaptive timeout samples are cleared.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description:
            "Logical endpoint URL whose adaptive timeout samples are cleared.",
        },
      },
    },
  },
  {
    path: "/adaptive-max-delay-stats",
    pattern: exact("/adaptive-max-delay-stats"),
    methods: ["GET"],
    summary: "Live adaptive max delay stats",
    description:
      "WR-607: the live per-endpoint adaptive max-delay rows (the rows queue.getAdaptiveMaxDelayStats() returns — endpoint, capMs (the backoff cap the next retry wait to that endpoint is bounded by), samples in the rolling window, and p99Ms (the recent successful-delivery p99 the cap was derived from, or the baseMaxDelayMs basis while cold)), wrapped as { stats }; no query parameters; with adaptive max delay off or no delivery sampled yet the array is simply empty, so there is no unconfigured state and no 404 (unlike the /adaptive-max-delay config route, WR-525, which 404s unconfigured and reads back only the six input knobs); read-only, no audit event; derived decision values only — the raw latency samples behind the p99 are not exposed, and this is not the /adaptive-backoff base.",
    okDescription: "JSON adaptive max delay stats snapshot (stats).",
  },
  {
    path: "/adaptive-max-delay/reset",
    pattern: exact("/adaptive-max-delay/reset"),
    methods: ["POST"],
    summary: "Manually undo one endpoint's tightened adaptive max-delay cap",
    description:
      "WR-712: manually undo one endpoint's failure-tightened adaptive max-delay cap (admin scope) — the action counterpart of the read-only GET /adaptive-max-delay-stats rows (WR-607), mirroring POST /slow-start/reset (WR-710). For the downstream-repaired-and-verified-healthy moment: instead of waiting for the first successful delivery to relax a storm-tightened cap back to its p99-derived target (or revising a knob, which clears every endpoint's cap, or restarting the relay and dropping in-flight state), forget the adapted cap now and the next retry wait is bounded by the p99-derived target, so backed-up retries pace at the normal cap rather than short intervals against the just-recovered downstream. The rolling sample window and p99 are untouched. Only the named endpoint moves — there is no all-endpoints reset, no operator-supplied target cap, and the adaptive-backoff base, circuit state and slow-start ramp are untouched. The trigger audits adaptive_max_delay_reset with endpoint, previousCapMs, capMs, wasTightened and the operator keyId — including no-ops. An unknown or cold endpoint answers 200 with previousCapMs === capMs === the resting maxDelayMs and wasTightened false (no stats row created, the endpoint table is not enumerated — the WR-705 no-op precedent). 404 when adaptive max delay is not configured; the six knobs stay programmatic via reviseAdaptiveMaxDelay.",
    okDescription:
      "{ endpoint, previousCapMs, capMs, wasTightened } — previousCapMs is the adapted cap before the reset, capMs the p99-derived target (or resting maxDelayMs while cold) it returns to, wasTightened whether the cap had actually been tightened below that target (equal caps and wasTightened false for a no-op).",
    requestBody: {
      description: "The one endpoint whose tightened adaptive max-delay cap is undone.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description:
            "Logical endpoint URL whose tightened adaptive max-delay cap is undone.",
        },
      },
    },
  },
  {
    path: "/adaptive-concurrency-stats",
    pattern: exact("/adaptive-concurrency-stats"),
    methods: ["GET"],
    summary: "Live adaptive concurrency stats",
    description:
      "WR-608: the live per-(tenant, endpoint) adaptive concurrency rows (the rows queue.getAdaptiveConcurrencyStats() returns — endpoint, tenant when set, limit (the current AIMD cap the next dispatch to that endpoint is gated by), windowOutcomes and windowFailures in the current incomplete outcome window, and windowSize), wrapped as { stats }; no query parameters; 404 when adaptive concurrency is not configured (the getter returns undefined — unlike the WR-606/607 stats routes, whose getters never signal unconfigured), and an empty array when configured but no outcome has been recorded yet (unlike the /adaptive-concurrency config route, WR-523, which reads back only the seven input knobs); read-only, no audit event; window fill only — the per-outcome detail behind the window is not exposed, and metrics still expose only the relay_adaptive_concurrency_limit gauge.",
    okDescription: "JSON adaptive concurrency stats snapshot (stats).",
  },
  {
    path: "/adaptive-concurrency/reset",
    pattern: exact("/adaptive-concurrency/reset"),
    methods: ["POST"],
    summary: "Manually reset one endpoint's adaptive concurrency limit",
    description:
      "WR-707: manually reset one (tenant, endpoint) adaptive concurrency limit back to initialLimit (admin scope) — the action counterpart of the read-only GET /adaptive-concurrency-stats rows (WR-608), mirroring POST /circuit-breaker/reset (WR-705). For the downstream-repaired-and-verified-healthy moment: instead of waiting for healthy outcome windows to additively climb a congestion-shrunk AIMD limit back up (or restarting the relay and dropping in-flight state), forget the adapted limit and the partial outcome window now and the next dispatch gates on initialLimit, with fresh outcomes counting from an empty window. Only the named endpoint moves — there is no all-endpoints reset, the slow-start ramp and circuit state are untouched, and no cumulative counters reset. The trigger audits adaptive_concurrency_reset with endpoint, tenant when set, previousLimit, limit and the operator keyId — including no-ops. A never-seen endpoint answers 200 with previousLimit === limit === initialLimit (no record created, the endpoint table is not enumerated — the WR-705 no-op precedent). 404 when adaptive concurrency is not configured; minLimit/maxLimit/initialLimit and the other knobs stay programmatic via reviseAdaptiveConcurrency.",
    okDescription:
      "{ endpoint, tenant?, previousLimit, limit } — previousLimit is the adapted limit before the reset, limit the initialLimit it returns to (equal for a no-op).",
    requestBody: {
      description: "The one endpoint whose adaptive concurrency limit is reset.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "Logical endpoint URL whose adaptive concurrency limit is reset.",
        },
        tenant: {
          type: "string",
          description:
            "Tenant whose controller instance holds the endpoint; omit for the default tenant.",
        },
      },
    },
  },
  {
    path: "/adaptive-backoff-stats",
    pattern: exact("/adaptive-backoff-stats"),
    methods: ["GET"],
    summary: "Live adaptive backoff stats",
    description:
      "WR-609: the live per-(tenant, endpoint) adaptive backoff rows (the rows queue.getAdaptiveBackoffStats() returns — endpoint, tenant when set, baseMs (the current backoff base the next retry wait to that endpoint is scaled from), and the consecutiveFailures / consecutiveSuccesses streaks), wrapped as { stats }; no query parameters; 404 when adaptive backoff is not configured (the getter returns undefined, like the WR-608 concurrency stats route), and an empty array when configured but no outcome has been recorded yet (unlike the /adaptive-backoff config route, WR-522, which reads back only the four input knobs); read-only, no audit event; streaks and current base only — the per-delivery detail behind them is not exposed, and this is the base, not the WR-607 max-delay cap.",
    okDescription: "JSON adaptive backoff stats snapshot (stats).",
  },
  {
    path: "/adaptive-backoff/reset",
    pattern: exact("/adaptive-backoff/reset"),
    methods: ["POST"],
    summary: "Manually reset one endpoint's adaptive backoff base",
    description:
      "WR-708: manually reset one (tenant, endpoint) adaptive backoff base back to the resting base (admin scope) — the action counterpart of the read-only GET /adaptive-backoff-stats rows (WR-609), mirroring POST /adaptive-concurrency/reset (WR-707). For the downstream-repaired-and-verified-healthy moment: instead of waiting for successful deliveries to halve a failure-heated base back down step by step (or restarting the relay and dropping in-flight state), forget the adapted base and both outcome streaks now and the next retry wait is computed from the resting base, with fresh outcomes counting from zero streaks. Only the named endpoint moves — there is no all-endpoints reset, the adaptive max-delay cap and circuit state are untouched, and no cumulative counters reset. The trigger audits adaptive_backoff_reset with endpoint, tenant when set, previousBaseMs, baseMs and the operator keyId — including no-ops. A never-seen endpoint answers 200 with previousBaseMs === baseMs === resting base (no record created, the endpoint table is not enumerated — the WR-705 no-op precedent). 404 when adaptive backoff is not configured; minBaseMs/maxBaseMs/upFactor/downFactor stay programmatic via reviseAdaptiveBackoff.",
    okDescription:
      "{ endpoint, tenant?, previousBaseMs, baseMs } — previousBaseMs is the adapted base before the reset, baseMs the resting base it returns to (equal for a no-op).",
    requestBody: {
      description: "The one endpoint whose adaptive backoff base is reset.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "Logical endpoint URL whose adaptive backoff base is reset.",
        },
        tenant: {
          type: "string",
          description:
            "Tenant whose controller instance holds the endpoint; omit for the default tenant.",
        },
      },
    },
  },
  {
    path: "/shadow-stats",
    pattern: exact("/shadow-stats"),
    methods: ["GET"],
    summary: "Live shadow mirror stats",
    description:
      "WR-610: the live per-(tenant, endpoint, shadow target) shadow mirror rows (the rows queue.getShadowStats() returns — endpoint, tenant when set, shadowTarget, and the cumulative delivered / failed mirror counters), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when shadow mirroring is off or no shadow copy has landed yet (like the WR-606 stats route), so a silently failing shadow target is locatable per endpoint and target instead of only via the aggregate relay_shadow_total counter; read-only, no audit event; counters only — the mirrored payload is not exposed and the shadow configuration is not read back.",
    okDescription: "JSON shadow mirror stats snapshot (stats).",
  },
  {
    path: "/dry-run-stats",
    pattern: exact("/dry-run-stats"),
    methods: ["GET"],
    summary: "Live dry-run drill stats",
    description:
      "WR-611: the live per-(tenant, endpoint) dry-run drill rows (the rows queue.getDryRunStats() returns — endpoint, tenant when set, and the cumulative delivered / retried / exhausted / failed drill counters), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when no drill has run yet (like the WR-606/610 stats routes), so a rehearsal's delivered/exhausted distribution is confirmable out of process instead of only via the aggregate relay_dry_run_deliveries_total counter; read-only, no audit event; counters only — the drill payload is not exposed and the drill configuration is not read back.",
    okDescription: "JSON dry-run drill stats snapshot (stats).",
  },
  {
    path: "/failover-stats",
    pattern: exact("/failover-stats"),
    methods: ["GET"],
    summary: "Live failover stats",
    description:
      "WR-612: the live per-endpoint failover rows (the rows queue.getFailoverStats() returns — endpoint, the activeTarget new dispatches currently go to, the targets list in try order, the cumulative switches count, and the consecutiveFailures streak on the active target), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when failover is not configured (like the WR-606/610/611 stats routes), so after a primary/standby switch the operator can see out of process which target traffic actually lands on instead of only the aggregate relay_failover_switches_total counter (the WR-517 GET /failover route reads back only the switching thresholds, not this runtime state); read-only, no audit event; routing state only — the delivery payload is not exposed and the failover thresholds are not read back.",
    okDescription: "JSON failover stats snapshot (stats).",
  },
  {
    path: "/batch-stats",
    pattern: exact("/batch-stats"),
    methods: ["GET"],
    summary: "Live batch stats",
    description:
      "WR-613: the live per-endpoint batch merge rows (the rows queue.getBatchStats() returns — endpoint, the cumulative batches flushed, the cumulative events merged into them, and the buffered count still sitting inside a merge window), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when batching is not configured (like the WR-606/610/611/612 stats routes), so how much traffic the merge window is currently holding per endpoint is confirmable out of process instead of only waiting for a flush (the WR-539 GET /batch-config route reads back only the window/cap knobs, not these runtime counters); read-only, no audit event; counters only — the delivery payload is not exposed and the batch knobs are not read back.",
    okDescription: "JSON batch stats snapshot (stats).",
  },
  {
    path: "/batch/flush",
    pattern: exact("/batch/flush"),
    methods: ["POST"],
    summary: "Manually flush the batch merge buffers",
    description:
      "WR-699: flush the batch merge buffers immediately, ahead of the windowMs merge window (admin scope) — the action counterpart of the read-only GET /batch-config knobs (WR-539) and GET /batch-stats buffered counts (WR-613). For the downstream cutover/maintenance moment: instead of waiting for the window to expire (or stopping the process) while settlement notifications sit buffered, drain the buffers now. With no endpoint in the body every endpoint holding buffered items is flushed; with one, only that endpoint. Each flushed group becomes one merged delivery queued through the existing onFlush path — delivery itself stays asynchronous, so the flushed counts say what left the buffers, never that delivery succeeded — and is audited as batch_flushed like a window expiry, while the trigger audits batch_flush_triggered with the flushed total and the operator keyId (including all-zero results) so manual flushes stay distinguishable. 404 when batching is not configured, and a distinct 404 when the named endpoint has no batch-stats row (zero flushes, the known endpoints are not enumerated); an empty endpoint is a 400. The windowMs/maxBatchSize knobs stay programmatic via setBatchConfig — batching cannot be enabled or revised over HTTP.",
    okDescription:
      "{ results: [{ endpoint, flushed }] } — one row per flushed endpoint, flushed being its pre-flush buffered count.",
    requestBody: {
      description:
        "Optional: flush only this endpoint's buffer. Omit (or send an empty body) to flush every endpoint holding buffered items.",
      required: [],
      properties: {
        endpoint: {
          type: "string",
          description: "Endpoint whose merge buffer to flush now; omit to flush all of them.",
        },
      },
    },
  },
  {
    path: "/circuit-stats",
    pattern: exact("/circuit-stats"),
    methods: ["GET"],
    summary: "Live circuit stats",
    description:
      "WR-614: the live per-(tenant, endpoint) circuit-breaker state rows (the rows queue.getCircuitStats() returns — endpoint, tenant when set, state, the consecutiveFailures streak, openedAtMs when the circuit has tripped, the cumulative trips count, the effective tripMode, and the rolling-window errorRate with its errorRateSamples), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when the breaker is not configured (like the WR-606/610/611/612/613 stats routes), so which endpoints are currently parked open (and since when) is confirmable out of process instead of only the aggregate health-summary view (the WR-555 GET /circuit-breaker-config route reads back only the fleet-wide defaults, not this runtime state); read-only, no audit event; breaker state only — the delivery payload is not exposed and the breaker thresholds are not read back.",
    okDescription: "JSON circuit stats snapshot (stats).",
  },
  {
    path: "/circuit-breaker/reset",
    pattern: exact("/circuit-breaker/reset"),
    methods: ["POST"],
    summary: "Manually reset one endpoint's circuit breaker to closed",
    description:
      "WR-705: manually reset one (tenant, endpoint) circuit breaker to closed (admin scope) — the action counterpart of the read-only GET /circuit-stats state rows (WR-614), mirroring POST /failover/reset (WR-697). For the downstream-repaired-and-verified-healthy moment: instead of waiting out a long cooldownMs plus the half-open probe (or restarting the relay and dropping in-flight state), close the circuit now and the next delivery is admitted immediately. Only the named endpoint moves — there is no all-endpoints reset and no force-open. The reset clears the consecutive-failure streak, the rolling error-rate window, any in-flight half-open probe slots and openedAtMs; the cumulative trips count is retained. A real move is audited as circuit_closed through the usual state-change path (never duplicated here), and the trigger itself audits circuit_breaker_reset with endpoint, tenant when set, previousState and the operator keyId — including no-ops — so a manual reset stays distinguishable from a probe close. Recovery still paces through slow start: a half-open reset ramps via the existing half_open -> closed hook, an open reset starts the same ramp explicitly, so full concurrency never returns at once. An already-closed or never-seen endpoint answers 200 with previousState \"closed\" (no record created, no circuit_closed audit, the endpoint table is not enumerated — the WR-697 switched:false precedent). 404 when the circuit breaker is not configured; failureThreshold/cooldownMs and the other thresholds stay programmatic via reviseEndpointCircuitBreaker / reviseCircuitBreakerDefaults.",
    okDescription:
      "{ endpoint, tenant?, previousState, state: \"closed\" } — previousState is the state before the reset (\"closed\" for a no-op).",
    requestBody: {
      description: "The one endpoint whose circuit breaker is reset to closed.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "Logical endpoint URL whose circuit breaker is reset.",
        },
        tenant: {
          type: "string",
          description:
            "Tenant whose breaker instance holds the endpoint; omit for the default tenant.",
        },
      },
    },
  },
  {
    path: "/endpoint-disable-stats",
    pattern: exact("/endpoint-disable-stats"),
    methods: ["GET"],
    summary: "Live endpoint disable stats",
    description:
      "WR-615: the live per-endpoint auto-disable state rows (the rows queue.getEndpointDisableStats() returns — endpoint, whether it is currently disabled, the consecutiveFailures streak, disabledAtMs once auto-disabled, the cumulative autoDisables count, and lastFailureAtMs when it has ever failed), wrapped as { stats }; no query parameters; no unconfigured 404 — the getter returns an empty array when auto-disable is not configured (like the WR-606/610/611/612/613/614 stats routes), so how far an endpoint's streak sits from the threshold and when it was disabled is confirmable out of process instead of only the aggregate Prometheus counters (the WR-538 GET /endpoint-auto-disable-config route reads back only the failureThreshold/windowMs knobs, not this runtime state); read-only, no audit event; disable state only — the delivery payload is not exposed and the gate knobs are not read back.",
    okDescription: "JSON endpoint disable stats snapshot (stats).",
  },
  {
    path: "/max-body-bytes-config",
    pattern: exact("/max-body-bytes-config"),
    methods: ["GET"],
    summary: "Live inbound body size limit",
    description:
      "WR-598: the live relay-level inbound body size limit (the number server.getMaxBodyBytes() returns — the global byte budget every inbound request is sized against, default 1 MiB); no query parameters — the limit is relay-wide, not per-endpoint; the getter is always mounted (WR-382: the global always has a value), so there is no unconfigured state and no 404; read-only, no audit event; revisions still go through the programmatic reviseMaxBodyBytes (WR-382).",
    okDescription: "JSON inbound body size limit snapshot (maxBodyBytes).",
  },
  {
    path: "/max-json-depth-config",
    pattern: exact("/max-json-depth-config"),
    methods: ["GET"],
    summary: "Live inbound JSON depth limit",
    description:
      "WR-599: the live relay-level inbound JSON depth limit (the number server.getMaxJsonDepth() returns — the global nesting-depth budget every inbound JSON body is judged against, default 32 levels); no query parameters — the limit is relay-wide, not per-endpoint; the getter is always mounted (WR-383: the global always has a value), so there is no unconfigured state and no 404; read-only, no audit event; revisions still go through the programmatic reviseMaxJsonDepth (WR-383).",
    okDescription: "JSON inbound JSON depth limit snapshot (maxJsonDepth).",
  },
  {
    path: "/forward-headers-config",
    pattern: exact("/forward-headers-config"),
    methods: ["GET"],
    summary: "Live forward headers config",
    description:
      "WR-589: the live per-endpoint header-forwarding rule table (the Record<string, ForwardHeadersRuleConfig> server.getForwardHeaders() returns — one rule per endpoint, keyed by endpoint, each with the allow/deny header-name patterns when set; patterns cross the wire as their source strings, the WR-433 audit describe() precedent, because the live rules hold compiled RegExp objects and JSON has no RegExp form — an absent allow means forward everything the deny lists do not block, an absent deny means nothing is explicitly denied); an empty table reads back {} (there is no unconfigured state — the getter is always mounted); no query parameters, no tenant parameter — the rules are keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic reviseForwardHeaders.",
    okDescription: "JSON header-forwarding rule table (endpoint rows).",
  },
  {
    path: "/operator-rate-limit-stats",
    pattern: exact("/operator-rate-limit-stats"),
    methods: ["GET"],
    summary: "Live operator rate limit stats",
    description:
      "WR-590: the live operator-plane rate-limit stats (the OperatorRateLimitStats server.getOperatorRateLimitStats() returns — the enabled flag, the configured budgetPerMinute, the keyBy attribution mode, and the live per-client sliding-window rows { clientKey, plane, admittedInWindow, budgetPerMinute, windowResetsInMs }); 404 when the operator rate limit is not configured; no query parameters — the limiter is relay-wide, not per-endpoint; read-only, no audit event; the limiter is a startup-only configuration (operatorRateLimit), there is no live revision entry; a client key never carries a raw credential (keyBy \"token\" keys by the SHA-256 digest of the presented bearer, \"ip\" by source IP); denial counts stay on relay_operator_ratelimited_total, not on this snapshot.",
    okDescription: "JSON operator rate limit stats snapshot (enabled, budgetPerMinute, keyBy, clients).",
  },
  {
    path: "/outbound-ssrf-allowlist-config",
    pattern: exact("/outbound-ssrf-allowlist-config"),
    methods: ["GET"],
    summary: "Live outbound SSRF allowlist config",
    description:
      "WR-591: the live outbound SSRF guard allowlist table (the Record<string, boolean> server.getOutboundSsrfAllowlist() returns — one entry per endpoint the operator opted into intentional private targets, keyed by endpoint URL, each `true`); an empty table reads back {} (there is no unconfigured state — the getter is always mounted, and the guard itself was never configured); no query parameters, no tenant parameter — the allowlist is keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic reviseOutboundSsrfAllowlist.",
    okDescription: "JSON outbound SSRF guard allowlist table (endpoint rows).",
  },
  {
    path: "/response-guard-config",
    pattern: exact("/response-guard-config"),
    methods: ["GET"],
    summary: "Live response guard config",
    description:
      "WR-592: the live per-endpoint downstream response guard snapshot (the ResponseGuardConfig server.getResponseGuard(endpoint) returns — maxResponseBytes when a cap is named, verifyContentDigest when digest verification is on); 400 when the endpoint query parameter is missing, 404 when the endpoint carries no guard; read-only, no audit event; revisions still go through the programmatic reviseResponseGuard.",
    okDescription: "JSON per-endpoint response guard snapshot (maxResponseBytes, verifyContentDigest).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose response guard to read.",
      },
    ],
  },
  {
    path: "/response-compression-config",
    pattern: exact("/response-compression-config"),
    methods: ["GET"],
    summary: "Live response compression config",
    description:
      "WR-593: the live per-endpoint downstream response compression snapshot (the ResponseCompressionOptions server.getResponseCompression(endpoint) returns — acceptEncoding when an override is named, maxDecompressedBytes when a cap is named); 400 when the endpoint query parameter is missing, 404 when the endpoint carries no compression entry; read-only, no audit event; revisions still go through the programmatic reviseResponseCompression.",
    okDescription: "JSON per-endpoint response compression snapshot (acceptEncoding, maxDecompressedBytes).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose response compression to read.",
      },
    ],
  },
  {
    path: "/tls-min-version-config",
    pattern: exact("/tls-min-version-config"),
    methods: ["GET"],
    summary: "Live TLS minimum version config",
    description:
      "WR-594: the live per-endpoint outbound TLS minimum version (the MinTlsVersion server.getTlsMinVersion(endpoint) returns — \"1.2\" or \"1.3\"); 400 when the endpoint query parameter is missing, 404 when TLS floors were never configured or when the endpoint carries no floor; read-only, no audit event; revisions still go through the programmatic reviseTlsMinVersion / removeTlsMinVersion.",
    okDescription: "JSON per-endpoint TLS minimum version (endpoint, minTlsVersion).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose TLS minimum version to read.",
      },
    ],
  },
  {
    path: "/tls-sni-override-config",
    pattern: exact("/tls-sni-override-config"),
    methods: ["GET"],
    summary: "Live TLS SNI override config",
    description:
      "WR-595: the live per-endpoint outbound TLS SNI/ALPN override (the TlsSniOverride server.getTlsSniOverride(endpoint) returns — servername?, alpnProtocols?); 400 when the endpoint query parameter is missing, 404 when the endpoint carries no override; read-only, no audit event; revisions still go through the programmatic reviseTlsSniOverride.",
    okDescription: "JSON per-endpoint TLS SNI/ALPN override (servername?, alpnProtocols?).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose TLS SNI override to read.",
      },
    ],
  },
  {
    path: "/compress-outbound-config",
    pattern: exact("/compress-outbound-config"),
    methods: ["GET"],
    summary: "Live outbound compression config",
    description:
      "WR-596: the live per-endpoint outbound gzip compression config (the CompressOutboundOptions server.getCompressOutbound(endpoint) returns — thresholdBytes?); 400 when the endpoint query parameter is missing, 404 when the endpoint carries no compression entry; read-only, no audit event; revisions still go through the programmatic reviseCompressOutbound.",
    okDescription: "JSON per-endpoint outbound compression config (thresholdBytes?).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose outbound compression config to read.",
      },
    ],
  },
  {
    path: "/endpoint-body-limits-config",
    pattern: exact("/endpoint-body-limits-config"),
    methods: ["GET"],
    summary: "Live endpoint body limits config",
    description:
      "WR-578: the live per-endpoint inbound body-limit ruleset (the EndpointBodyLimitRule[] server.getEndpointBodyLimits() returns — one { pattern, maxBodyBytes } row per rule, in config order, first matching rule wins); 404 when per-endpoint body limits are not configured; an empty array reads back [] after reviseEndpointBodyLimits([]) clears every rule; no query parameters, no tenant parameter — the ruleset is keyed by path pattern alone; read-only, no audit event; revisions still go through the programmatic reviseEndpointBodyLimits.",
    okDescription: "JSON endpoint body limit ruleset (pattern rows).",
  },
  {
    path: "/response-assertions-config",
    pattern: exact("/response-assertions-config"),
    methods: ["GET"],
    summary: "Live response assertions config",
    description:
      "WR-579: the live per-endpoint response assertion rule table (the Record<string, ResponseAssertionRule> server.getResponseAssertions() returns — one rule per endpoint, keyed by endpoint, each with its targetUrl, expectedStatuses whitelist when set, and assertions list); an empty table reads back {} (there is no unconfigured state — the getter is always mounted); no query parameters, no tenant parameter — the rules are keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic reviseResponseAssertions.",
    okDescription: "JSON response assertion rule table (endpoint rows).",
  },
  {
    path: "/canary-rollout-config",
    pattern: exact("/canary-rollout-config"),
    methods: ["GET"],
    summary: "Live canary rollout config",
    description:
      "WR-580: the live per-endpoint canary ramp tuning (the five fields { steps, dwellMs, maxConsecutiveStepFailures, maxStepFailureRate, minStepSamples } server.getCanaryRollout(endpoint) returns — the construction values, or the defaults [1, 5, 25, 50, 100] / 60_000 / 5 / 0.1 / 10 when unset); 400 when the endpoint query parameter is missing, 404 when the endpoint has no canary rollout configured; read-only, no audit event; revisions still go through the programmatic reviseCanaryRollout.",
    okDescription: "JSON per-endpoint canary rollout tuning (five fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Logical endpoint URL whose canary rollout tuning to read.",
      },
    ],
  },
  {
    path: "/canary-stats",
    pattern: exact("/canary-stats"),
    methods: ["GET"],
    summary: "Live canary stats",
    description:
      "WR-620: the live per-endpoint canary rollout state table (the rows queue.getCanaryStats() returns — endpoint, candidate, state, step, percent, stepSamples, stepFailures, candidateDispatched — in configuration order), wrapped as { stats }; no query parameters; an empty table reads as { stats: [] } with no 404 when no canary rollout is configured (the getter returns [] then, unlike the WR-580 GET /canary-rollout-config read-back, which 404s for an endpoint with no rollout configured — the asymmetry is the getter's own signal), so where each ramp stands — rolling at which step and percent, promoted, or rolled back — and how much of the current step's error budget it has spent is confirmable out of process while traffic is still ramping (the WR-580 route reads back only the five tuning knobs, and the metrics transition counter carries no step budget state); read-only, no audit event; state rows only — the steps/dwellMs/threshold knobs are not read back here.",
    okDescription: "JSON canary rollout stats rows (stats).",
  },
  {
    path: "/chaos-rules-config",
    pattern: exact("/chaos-rules-config"),
    methods: ["GET"],
    summary: "Live chaos rules config",
    description:
      "WR-581: the live chaos drill rule table (the Record<string, ChaosFaultRule> server.getChaosRules() returns — one rule per endpoint, keyed by endpoint, each with exactly the fault fields configured: latencyMs, resetConnection, or statusCode); an empty table reads back {} (there is no unconfigured state — the getter is always mounted); no query parameters, no tenant parameter — the rules are keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic reviseChaosRules.",
    okDescription: "JSON chaos drill rule table (endpoint rows).",
  },
  {
    path: "/payload-transforms-config",
    pattern: exact("/payload-transforms-config"),
    methods: ["GET"],
    summary: "Live payload transforms config",
    description:
      "WR-582: the live per-endpoint payload transform rule table (the Record<string, PayloadTransformRules> server.getPayloadTransforms() returns — one rule set per endpoint, keyed by endpoint, each with exactly the transform fields configured: fieldRenames, fieldDeletes, fieldMaps, constants, or headerInjections); an empty table reads back {} (there is no unconfigured state — the getter is always mounted); no query parameters, no tenant parameter — the rules are keyed by endpoint alone; read-only, no audit event; revisions still go through the programmatic revisePayloadTransforms.",
    okDescription: "JSON payload transform rule table (endpoint rows).",
  },
  {
    path: "/endpoint-quota-config",
    pattern: exact("/endpoint-quota-config"),
    methods: ["GET"],
    summary: "Live endpoint quota config",
    description:
      "WR-566: the live per-endpoint delivery-quota snapshot (the EndpointQuotaSnapshot server.getEndpointQuota(endpoint, tenant?) returns — limit, delayed, hasOverride); 400 when the endpoint query parameter is missing, an endpoint without an override reads back the constructor default with hasOverride false; the tenant query parameter is optional and reads that tenant's quota instance when given, the default tenant when omitted; 404 when endpoint quotas are not configured; read-only, no audit event; revisions still go through the programmatic reviseEndpointQuota / removeEndpointQuota.",
    okDescription: "JSON per-endpoint delivery quota snapshot (three fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Target URL of the endpoint whose delivery quota to read.",
      },
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose quota instance to read; omitted reads the default tenant.",
      },
    ],
  },
  {
    path: "/delivery-windows-config",
    pattern: exact("/delivery-windows-config"),
    methods: ["GET"],
    summary: "Live delivery windows config",
    description:
      "WR-563: the live delivery-window table (the DeliveryWindowListEntry[] server.getDeliveryWindows() returns — endpoint, window, timezone when set, open); 404 when delivery windows are not configured; read-only, no audit event; revisions still go through the programmatic reviseDeliveryWindow / reviseTzDeliveryWindow / removeDeliveryWindow.",
    okDescription: "JSON delivery-window table (one row per configured endpoint).",
  },
  {
    path: "/tls-pins-config",
    pattern: exact("/tls-pins-config"),
    methods: ["GET"],
    summary: "Live TLS pin whitelist",
    description:
      "WR-556: the live outbound TLS pin whitelist (the full endpoint → pin-list Record<string, string[]> from server.getTlsPins() — SPKI fingerprints, public trust anchors, no key material; 200 with {} when no pins are configured; read-only, no audit event; revisions still go through the programmatic reviseTlsPins).",
    okDescription: "JSON TLS pin whitelist record.",
  },
  {
    path: "/egress-residency-config",
    pattern: exact("/egress-residency-config"),
    methods: ["GET"],
    summary: "Live per-tenant egress residency allowlist",
    description:
      "WR-557: the live egress data-residency allowlist for one tenant (the string[] server.getEgressResidency(tenant) returns); 400 when the tenant query parameter is missing, 404 when the gate is not configured or the tenant is unlimited; read-only, no audit event; revisions still go through the programmatic reviseEgressResidency.",
    okDescription: "JSON per-tenant egress residency allowlist.",
    queryParams: [
      {
        name: "tenant",
        type: "string",
        description: "Tenant whose egress residency allowlist to read.",
      },
    ],
  },
  {
    path: "/cloud-events-config",
    pattern: exact("/cloud-events-config"),
    methods: ["GET"],
    summary: "Live per-endpoint CloudEvents envelope config",
    description:
      "WR-558: the live CloudEvents envelope config for one endpoint (the six data fields { source, type, subject?, idPrefix?, datacontenttype?, extensions? } server.getCloudEvents(endpoint) returns — never the nowMs / randomId test hooks); 400 when the endpoint query parameter is missing, 404 when the endpoint has no CloudEvents config; read-only, no audit event; revisions still go through the programmatic reviseCloudEvents.",
    okDescription: "JSON per-endpoint CloudEvents envelope config (six data fields).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Logical endpoint URL whose CloudEvents envelope config to read.",
      },
    ],
  },
  {
    path: "/tenant-body-limits-config",
    pattern: exact("/tenant-body-limits-config"),
    methods: ["GET"],
    summary: "Live tenant body limits config",
    description:
      "WR-552: the live per-tenant inbound body budgets (the full record — tenant id → max body bytes — same source as server.getTenantBodyLimits()); 404 when per-tenant body limits are not configured; read-only, no audit event; no per-request body byte rows.",
    okDescription: "JSON tenant body limits config (full record).",
  },
  {
    path: "/endpoint-verifiers-config",
    pattern: exact("/endpoint-verifiers-config"),
    methods: ["GET"],
    summary: "Live endpoint verifiers config",
    description:
      "WR-553: the live per-endpoint inbound verifier rule table (the full array of { pattern, verifier } name pairs in first-match-wins order — same source as server.getEndpointVerifiers()); 404 when endpoint verifiers are not configured; read-only, no audit event; verifier objects and key material are never exposed, only pattern + verifier names.",
    okDescription: "JSON endpoint verifiers config (rule table).",
  },
  {
    path: "/stripe-secrets-config",
    pattern: exact("/stripe-secrets-config"),
    methods: ["GET"],
    summary: "Live Stripe secret-set metadata",
    description:
      "WR-695: the live Stripe signing secret-set metadata for one pinned rule — { pattern, count, toleranceSec }, the same { count, toleranceSec } server.getStripeSecrets(pattern) returns — so the operator can confirm out-of-process whether a rotation overlap window ([old, new]) is still open or has closed to [new], and what timestamp tolerance is live, without calling into the process or probing with signed requests. The pattern query parameter is required: missing or empty 400s (fail-closed — it names no rule). An unknown pattern and a pattern whose verifier is not a StripeSignatureVerifier both 404, deliberately indistinguishable (the library-level undefined semantics) so the rule table cannot be enumerated through this route. Read scope, like every GET operator route. Read-only, no audit event, no verification triggered; the response key set is exactly pattern/count/toleranceSec — secret material, fingerprints, and hash prefixes are never exposed, and rotating or revising secrets over HTTP is not offered (rotateStripeSecrets stays programmatic).",
    okDescription: "JSON Stripe secret-set metadata (pattern, count, toleranceSec).",
    queryParams: [
      {
        name: "pattern",
        type: "string",
        description:
          "Required path pattern of the pinned Stripe verifier rule whose secret-set metadata to read; missing or empty 400s.",
      },
    ],
  },
  {
    path: "/completion-callback-config",
    pattern: exact("/completion-callback-config"),
    methods: ["GET"],
    summary: "Live completion callback config",
    description:
      "WR-541: the live completion-callback config (the eleven-field snapshot — url, selfOrigins?, signingSecretSet, keyIdSet, idempotencySecretSet, keyPrefix, maxAttempts, backoffMs, timeoutMs, version, lastChanged — same source as server.getCompletionCallbackConfig()); 404 when completion callbacks are not configured; read-only, no audit event; secret values are never exposed, only presence flags.",
    okDescription: "JSON completion callback config (eleven-field snapshot).",
  },
  {
    path: "/dead-letter-retention",
    pattern: exact("/dead-letter-retention"),
    methods: ["GET"],
    summary: "Live dead-letter retention config",
    description:
      "WR-542: the live dead-letter retention snapshot (retentionMs — a global number or a per-endpoint record — and sweepIntervalMs — same source as server.getDeadLetterRetention()); 404 when dead-letter retention is not configured; read-only, no audit event; no per-entry dead-letter rows.",
    okDescription: "JSON dead-letter retention config (TTL and sweep interval).",
  },
  {
    path: "/dead-letter-retention/sweep",
    pattern: exact("/dead-letter-retention/sweep"),
    methods: ["POST"],
    summary: "Trigger one dead-letter retention sweep now",
    description:
      "WR-690: run one dead-letter retention sweep immediately, outside the sweepIntervalMs schedule — the manual counterpart of the WR-542 config read-back, mirroring POST /dead-letter/auto-replay/trigger. Purges every entry past its endpoint's TTL through the same queue path as the scheduled sweep (each purge keeps its existing `dead_letter_purged` audit; entries claimed by an in-progress replay are skipped, never deleted mid-flight), and audits the trigger itself as `dead_letter_retention_sweep_triggered` with the purged/skipped counts and the operator keyId, including zero-result sweeps. 404 when dead-letter retention is not configured. No TTL or interval mutation over HTTP (that stays on the programmatic setDeadLetterRetention), no per-endpoint partial sweep, and the response carries operator metadata only — never payloads.",
    okDescription:
      "`{ purged: [{ id, endpoint, attempts, deadLetteredAt }], skipped: [id] }`, or 404 when dead-letter retention is not configured.",
  },
  {
    path: "/outbound-rate-limit-config",
    pattern: exact("/outbound-rate-limit-config"),
    methods: ["GET"],
    summary: "Live outbound rate limit config",
    description:
      "WR-543: the live per-endpoint outbound rate-limit knobs (the { refillRps, burst } pair shared by all endpoints — same source as server.getOutboundRateLimit()); 404 when the outbound rate limit is not configured; read-only, no audit event; no per-endpoint bucket balances.",
    okDescription: "JSON outbound rate limit config (refill rate and burst).",
  },
  {
    path: "/outbound-rate-limit-stats",
    pattern: exact("/outbound-rate-limit-stats"),
    methods: ["GET"],
    summary: "Live outbound rate limit stats",
    description:
      "WR-616: the live per-endpoint outbound rate-limit rows (the rows queue.getOutboundRateLimitStats() returns — endpoint, the cumulative throttled count, and the refillRps/burst currently in effect), wrapped as { stats }; no query parameters; 404 when the outbound rate limit is not configured (the getter returns undefined then, like the WR-587 global-rate-limit stats route and the WR-543 config read-back), while a configured limit no endpoint has touched yet reads as { stats: [] }, so which endpoint is eating the quota is confirmable out of process instead of only the aggregate relay_ratelimit_throttled_total counter (the WR-543 GET /outbound-rate-limit-config route reads back only the shared knobs, not this per-endpoint distribution); read-only, no audit event; throttle state only — the delivery payload is not exposed and no bucket balance is read back.",
    okDescription: "JSON outbound rate limit stats snapshot (stats).",
  },
  {
    path: "/sender-reputation-config",
    pattern: exact("/sender-reputation-config"),
    methods: ["GET"],
    summary: "Live sender reputation config",
    description:
      "WR-544: the live inbound sender-reputation knobs (the six scoring knobs { halfLifeMs, lowThreshold, highThreshold, verifyFailurePenalty, rateLimitPenalty, schemaViolationPenalty } — same source as server.getSenderReputationConfig()); 404 when sender reputation is not configured; read-only, no audit event; no per-sender score rows (those are on GET /sender-reputation-stats, WR-673).",
    okDescription: "JSON sender reputation config (six scoring knobs).",
  },
  {
    path: "/fail2ban-config",
    pattern: exact("/fail2ban-config"),
    methods: ["GET"],
    summary: "Live fail2ban config",
    description:
      "WR-545: the live inbound auth-failure IP-banning knobs (the three thresholds { maxConsecutiveFailures, banDurationMs, maxEntries } — same source as server.getFail2BanConfig()); 404 when fail2ban is not configured; read-only, no audit event; no active ban rows (cumulative blocked/activation counters are on GET /fail2ban-stats, WR-674).",
    okDescription: "JSON fail2ban config (three thresholds).",
  },
  {
    path: "/dns-cache-config",
    pattern: exact("/dns-cache-config"),
    methods: ["GET"],
    summary: "Live DNS cache config",
    description:
      "WR-546: the live outbound DNS resolution cache knobs (the three tunables { ttlMs, refreshBackoffMs, maxHosts } — same source as server.getDnsCacheConfig()); 404 when the DNS cache is not configured; read-only, no audit event; no per-host cache rows.",
    okDescription: "JSON DNS cache config (three tunables).",
  },
  {
    path: "/dns-cache-stats",
    pattern: exact("/dns-cache-stats"),
    methods: ["GET"],
    summary: "Outbound DNS cache stats",
    description:
      "WR-647: the live outbound DNS resolution cache counters (the object dnsCache.getStats() returns -- hosts currently cached, hits served from a fresh entry, misses resolved on demand, staleServed served from an expired entry while a refresh ran, background refreshes started, refreshFailures that kept serving the stale entry, and hitRate, the share of lookups that avoided a synchronous resolution), returned verbatim with no wrapper; no query parameters; 404 { error: \"dns cache is not configured\" } when no cache was built (dnsCache unconfigured at startup and never enabled via reviseDnsCache, and a custom sender never carries the shared cache, so it 404s too), while a configured cache that has resolved nothing yet reads as all-zero counters with hitRate: 0, so cache effectiveness and refresh health are confirmable out of process instead of only from in-process getStats() calls (the Prometheus relay_dns_cache_* block is activity-gated -- empty until the first lookup, so configured-but-unused and never-configured look identical there -- and it carries no refreshes total and no hitRate); counts only -- no hostname and no resolved address appears, and reading triggers no lookup or refresh; read-only, no audit event; entries are flushed manually via POST /dns-cache/clear (WR-704) and the ttlMs / refreshBackoffMs / maxHosts configuration is not read back here (that stays on GET /dns-cache-config, WR-546).",
    okDescription:
      "JSON DNS cache snapshot (hosts, hits, misses, staleServed, refreshes, refreshFailures, hitRate).",
  },
  {
    path: "/dns-cache/clear",
    pattern: exact("/dns-cache/clear"),
    methods: ["POST"],
    summary: "Manually clear the outbound DNS cache",
    description:
      "WR-704: drop every entry of the shared outbound DNS resolution cache immediately (admin scope) -- the action counterpart of the read-only GET /dns-cache-config (WR-546) and GET /dns-cache-stats (WR-647). DnsCache.clear() was complete in-process but had no HTTP caller, so after a downstream DNS cutover -- or with a stale entry still being served stale-while-revalidate against a decommissioned address -- the operator could only wait out ttlMs plus a successful refresh, or restart the relay and drop in-flight state. No body parameters. 404 { error: \"dns cache is not configured\" } when no cache was built (dnsCache unconfigured at startup and never enabled via reviseDnsCache, and a custom sender never carries the shared cache, so it 404s too -- the same phrase and field read as WR-647, so a reviseDnsCache live enable makes the clear reachable with no extra wiring). Answers { clearedHosts } with the host count held just before the clear, including 0 on an already-empty cache (still 200), and audits dns_cache_cleared with clearedHosts and the operator keyId, including zero clears, so a manual flush stays distinguishable from natural expiry. The hits/misses/staleServed/refresh counters are retained (clear() semantics); the next delivery to each host re-resolves on demand, so a cut-over address takes effect immediately. Count only -- no hostname and no resolved address appears. Per-hostname eviction is POST /dns-cache/evict (WR-716); the per-DoH-URL caches (sender.dohCaches, read back on GET /doh-cache-stats, WR-650) and the egress-residency cache are untouched, and ttlMs / refreshBackoffMs / maxHosts stay programmatic via reviseDnsCache.",
    okDescription:
      "`{ clearedHosts }` -- hosts dropped by the clear (0 when already empty), or 404 when the DNS cache is not configured.",
  },
  {
    path: "/dns-cache/evict",
    pattern: exact("/dns-cache/evict"),
    methods: ["POST"],
    summary: "Evict one hostname from the outbound DNS cache",
    description:
      "WR-716: drop one hostname's entry from the shared outbound DNS resolution cache immediately (admin scope) -- the per-hostname counterpart of POST /dns-cache/clear (WR-704), which flushes every hostname at once. After a single downstream's DNS cutover, its stale entry kept being served stale-while-revalidate against the old address, and the only manual remedy was the full clear -- forcing every other downstream to re-resolve on its next delivery too -- or waiting out ttlMs plus a successful refresh. The body is { hostname } only: no operator-supplied address or record set is accepted, so the next real resolution rebuilds the entry and delivery cannot be pinned to a chosen address; a missing, empty, or non-string hostname is a 400, and the key is matched exactly as lookup stored it (no case folding or trailing-dot stripping). 404 { error: \"dns cache is not configured\" } when no cache was built (dnsCache unconfigured at startup and never enabled via reviseDnsCache, and a custom sender never carries the shared cache, so it 404s too -- the same phrase and field read as WR-647/704). Answers { hostname, evicted, hosts } with the hostname as given, whether a cached entry was actually dropped, and the post-evict cached-host count -- an unknown hostname answers 200 evicted false and creates no row -- and audits dns_cache_evicted with hostname, evicted, hosts, and the operator keyId, including no-ops, so a manual single-hostname eviction stays distinguishable from natural expiry and from the WR-704 full clear. The hits/misses/staleServed/refresh counters are retained (clear() semantics); the next delivery to the evicted host re-resolves on demand -- there is no forced re-resolution trigger -- and every other hostname keeps its cached entry. The per-DoH-URL caches (WR-706) and the egress-residency cache are untouched, and ttlMs / refreshBackoffMs / maxHosts stay programmatic via reviseDnsCache.",
    okDescription:
      "`{ hostname, evicted, hosts }` -- whether the entry was dropped and the post-evict host count, or 404 when the DNS cache is not configured.",
  },
  {
    path: "/outbound-ssrf-guard-stats",
    pattern: exact("/outbound-ssrf-guard-stats"),
    methods: ["GET"],
    summary: "Outbound SSRF guard stats",
    description:
      "WR-648: the live outbound SSRF guard decision counters (the object outboundSsrfGuard.getStats() returns -- checked lookups served because every resolved address was public, blocked lookups refused because a resolved address was private, allowlisted lookups served despite a private address for an opted-in endpoint, proxiedSkipped endpoints whose proxy skip was audited once, and blocksByCategory, the block count split across the seven address categories loopback / rfc1918 / link-local / unique-local / unspecified / multicast / unparsable), returned verbatim with no wrapper; no query parameters; 404 { error: \"outbound SSRF guard is not configured\" } when the guard was never configured at startup (enabling it needs a restart, and a custom sender never carries the guard, so it 404s too), while a configured guard that has judged no lookup yet reads as all-zero counters with all seven categories at zero, so how much the guard has actually blocked, and by which address category, is confirmable out of process instead of only from in-process getStats() calls or by counting outbound_ssrf_* audit events one by one (the Prometheus relay_outbound_ssrf_* block is activity-gated -- empty until the first guarded lookup, so configured-but-unused and never-configured look identical there); counts and category names only -- no resolved private IP and no hostname appears, and the allowlist table itself is not read back here (that stays on GET /outbound-ssrf-allowlist-config, WR-591); read-only, no audit event, and reading never resets the counters (an allowlist revision does not reset them either).",
    okDescription:
      "JSON outbound SSRF guard snapshot (checked, blocked, allowlisted, proxiedSkipped, blocksByCategory).",
  },
  {
    path: "/egress-residency-stats",
    pattern: exact("/egress-residency-stats"),
    methods: ["GET"],
    summary: "Egress residency gate stats",
    description:
      "WR-649: the live egress data-residency gate decision counters (the object egressResidencyGate.getStats() returns -- checked deliveries allowed because every resolved address sat in a country the tenant allows, blocked deliveries refused before connect because a resolved address sat in a disallowed country or mapped to no country in the operator-curated GeoIP table, and blocksByCountry, the block count split by offending country with \"unknown\" for unmapped or unparsable addresses), returned verbatim with no wrapper; no query parameters; 404 { error: \"egress residency gate is not configured\" } when the gate was never configured at startup (enabling it needs a restart, and a custom sender never carries the gate, so it 404s too), while a configured gate that has judged no delivery yet reads as { checked: 0, blocked: 0, blocksByCountry: {} }, so how many tenant deliveries residency has actually refused, and in which country they landed, is confirmable out of process instead of only from in-process getStats() calls or by counting egress_residency_blocked audit events one by one (the Prometheus relay_egress_residency_* block is activity-gated -- empty until the first check, so configured-but-unused and never-configured look identical there); counts and country codes only -- no resolved address, no hostname and no per-tenant row appears, and the per-tenant allowlist itself is not read back here (that stays on GET /egress-residency-config, WR-557); read-only, no audit event, and reading never resets the counters (an allowlist revision does not reset them either).",
    okDescription:
      "JSON egress residency gate snapshot (checked, blocked, blocksByCountry).",
  },
  {
    path: "/doh-cache-stats",
    pattern: exact("/doh-cache-stats"),
    methods: ["GET"],
    summary: "Per-DoH-URL DNS cache stats",
    description:
      "WR-650: the live per-DoH-URL DNS cache counters -- one row per DoH URL whose cache has been built, { dohUrl, hosts, hits, misses, staleServed, refreshes, refreshFailures, hitRate } (the DnsCache.getStats() object for that URL's cache, prefixed with the URL), wrapped as { stats: [...] } in cache-creation (Map insertion) order; no query parameters; caches are built lazily on the first delivery through a DoH URL, so a default sender with no cache built yet -- DoH never configured, or configured but no endpoint on it has delivered yet, two states this surface cannot tell apart -- reads as { stats: [] }, never 404, while a custom sender (which never carries the per-DoH-URL caches) 404s { error: \"doh is not configured\" }, so whether each DoH URL's cache is absorbing lookups and whether its background refreshes are failing is confirmable out of process instead of only from in-process sender.dohCaches.get(dohUrl)?.getStats() calls (the Prometheus surface carries no per-DoH-URL series at all -- only the shared cache renders); the DoH URL and counts only -- no hostname and no resolved address appears, reading triggers no lookup or refresh, and these per-DoH-URL entries are flushed manually via POST /doh-cache/clear (WR-706), evicted one hostname at a time via POST /doh-cache/evict (WR-717; POST /dns-cache/clear, WR-704, clears only the shared cache); read-only, no audit event, and reading never resets the counters; the shared (non-DoH) cache stays on GET /dns-cache-stats (WR-647) and the DoH resolver's own query/failure/fallback counters are not read back here.",
    okDescription:
      "JSON per-DoH-URL cache rows ({ stats: [{ dohUrl, hosts, hits, misses, staleServed, refreshes, refreshFailures, hitRate }] }).",
  },
  {
    path: "/doh-cache/clear",
    pattern: exact("/doh-cache/clear"),
    methods: ["POST"],
    summary: "Manually clear the per-DoH-URL DNS caches",
    description:
      "WR-706: drop entries of the per-DoH-URL DNS resolution caches immediately (admin scope) -- the action counterpart of the read-only GET /doh-cache-stats (WR-650) and the per-DoH-URL twin of POST /dns-cache/clear (WR-704), which clears only the shared cache. Each per-DoH-URL table is a full DnsCache whose clear() had no HTTP caller, so after a downstream DNS cutover a DoH-routed endpoint kept serving the stale address stale-while-revalidate until ttl expiry plus a successful refresh, or a restart dropped in-flight state. The body is optional { dohUrl }: absent clears every built cache, present clears only that URL's cache. 404 { error: \"doh is not configured\" } when a custom sender owns delivery (it never carries the caches -- the same phrase and field read as WR-650); a named dohUrl with no built cache 404s { error: \"doh cache not found for dohUrl\" } and builds no table; an empty cache Map with no dohUrl -- DoH never configured, or configured but nothing on it has delivered yet -- answers 200 all-zero, never 404 (the WR-650 empty-Map semantics). Answers { clearedHosts, perCache: [{ dohUrl, clearedHosts }] } with the host counts held just before the clear, zero rows included, and audits doh_cache_cleared with clearedHosts, the cache count, dohUrl when specified, and the operator keyId, including zero clears, so a manual flush stays distinguishable from natural expiry. The hits/misses/staleServed/refresh counters are retained per cache (clear() semantics); the next delivery through each cleared URL re-resolves on demand, so a cut-over address takes effect immediately. DoH URL and counts only -- no hostname and no resolved address appears. Per-hostname eviction is POST /doh-cache/evict (WR-717); the shared dnsCache (WR-704) and the egress-residency cache are untouched, and the DoH configuration stays programmatic.",
    okDescription:
      "`{ clearedHosts, perCache: [{ dohUrl, clearedHosts }] }` -- hosts dropped per cleared cache (0 rows included), or 404 for a custom sender / an unknown dohUrl.",
  },
  {
    path: "/doh-cache/evict",
    pattern: exact("/doh-cache/evict"),
    methods: ["POST"],
    summary: "Evict one hostname from a per-DoH-URL DNS cache",
    description:
      "WR-717: drop one hostname's entry from one per-DoH-URL DNS resolution cache immediately (admin scope) -- the per-hostname counterpart of POST /doh-cache/clear (WR-706), which flushes that DoH URL's whole table, and the per-DoH-URL twin of POST /dns-cache/evict (WR-716), which evicts only from the shared cache. After a single DoH-routed downstream's DNS cutover, its stale entry kept being served stale-while-revalidate against the old address, and the only manual remedy was clearing the named DoH URL's entire table -- forcing every other hostname routed through it to re-resolve on its next delivery too -- or waiting out the ttl plus a successful refresh. The body is { dohUrl, hostname } only: no operator-supplied address or record set is accepted, so the next real resolution through that DoH URL rebuilds the entry and delivery cannot be pinned to a chosen address, and there is no cross-table batch form -- each DoH URL's table is named per call; a missing, empty, or non-string dohUrl or hostname is a 400, and the hostname key is matched exactly as lookup stored it (no case folding or trailing-dot stripping). 404 { error: \"doh is not configured\" } when a custom sender owns delivery (it never carries the caches -- the same phrase and field read as WR-650/706); a named dohUrl with no built cache 404s { error: \"doh cache not found for dohUrl\" } and builds no table. Answers { dohUrl, hostname, evicted, hosts } with both names as given, whether a cached entry was actually dropped, and that table's post-evict cached-host count -- an unknown hostname answers 200 evicted false and creates no row -- and audits doh_cache_evicted with dohUrl, hostname, evicted, hosts, and the operator keyId, including no-ops, so a manual single-hostname eviction stays distinguishable from natural expiry and from the WR-706 full-table clear. The hits/misses/staleServed/refresh counters are retained (clear() semantics); the next delivery to the evicted host through that DoH URL re-resolves on demand -- there is no forced re-resolution trigger -- and every other hostname, in that table and in every other DoH URL's table, keeps its cached entry. The shared dnsCache (WR-704/716) and the egress-residency cache are untouched, and the DoH configuration (URLs, ttlMs, maxHosts) stays programmatic.",
    okDescription:
      "`{ dohUrl, hostname, evicted, hosts }` -- whether the entry was dropped and that table's post-evict host count, or 404 for a custom sender / an unknown dohUrl.",
  },
  {
    path: "/inbound-schema-stats",
    pattern: exact("/inbound-schema-stats"),
    methods: ["GET"],
    summary: "Inbound payload schema registry stats",
    description:
      "WR-651: the per-registration inbound payload schema registry rows (the rows InboundSchemaRegistry.getStats() returns -- pattern, schemaName, schemaVersion, compatGate (\"passed\" when the registration-time WR-96 compatibility gate ran against a non-empty corpus, \"not-tested\" when no corpus was supplied), compatCorpusSize (samples the gate ran), corpusSize (manual samples plus auto-accumulated accepted payloads), superseded (whether a newer schema version for the same pattern replaced the row) -- in registration order, every row including superseded ones), wrapped as { stats }; no query parameters; 404 { error: \"payload schemas are not configured\" } when no payloadSchemas were configured at startup (the registry itself is undefined then), while payloadSchemas: [] still constructs a registry and reads as { stats: [] }, so whether each inbound contract's compatibility gate actually ran, how large its corpus has grown, and which older versions have been superseded is confirmable out of process in one read instead of only from in-process getStats() calls (the Prometheus relay_inbound_schema_compat_gate / relay_inbound_schema_corpus_size exposition renders only active registrations with a corpus configured -- superseded rows, not-tested rows without a corpus, and registrations with no corpus at all are invisible there, and configured-but-corpus-less is indistinguishable from never-configured); identity, gate outcome, and counts only -- no corpus sample payload and no validator logic appears, reading triggers no validation, and schemas cannot be registered or revised over HTTP (payloadSchemas is construction-time only, enabling it needs a restart); read-only, no audit event; the outbound validation counters stay on GET /outbound-schema-stats (WR-642) and the per-schema intake accepted/rejected counters are on GET /inbound-schema-intake-stats (WR-675).",
    okDescription:
      "JSON inbound schema registry rows ({ stats: [{ pattern, schemaName, schemaVersion, compatGate, compatCorpusSize, corpusSize, superseded }] }).",
  },
  {
    path: "/audit-sink-stats",
    pattern: exact("/audit-sink-stats"),
    methods: ["GET"],
    summary: "Audit sink delivery counters",
    description:
      "WR-652: the audit-event webhook sink delivery counters (the object AuditSink.stats() returns -- sent (events delivered with an HTTP 2xx), failedAttempts (failed POST attempts, network errors and non-2xx responses including the final attempts of dead-lettered events), deadLetters (events that exhausted maxAttempts, were recorded as audit_sink_dead_letter, and were skipped, leaving a hole in the forwarded stream) -- returned verbatim with no wrapper); no query parameters; 404 { error: \"audit sink is not configured\" } when no sink is configured (never configured, or disabled via disableAuditSink), while a live enableAuditSink flips it to a 200 reading, so whether the SIEM forwarding chain is actually delivering -- and deadLetters, the first alarm surface for a broken chain -- is confirmable out of process in one read instead of only from in-process stats() calls (there is no Prometheus series for the sink, and the config read-back on GET /audit-sink (WR-509) says where the sink points but not whether anything arrived); counts only -- no target URL, no signing key, and no cursor offset appears, reading triggers no poll or POST, counters are never reset by reading, and the sink cannot be enabled, revised, or disabled over HTTP; read-only, no audit event.",
    okDescription:
      "JSON audit sink delivery counters ({ sent, failedAttempts, deadLetters }).",
  },
  {
    path: "/delivery-receipts-stats",
    pattern: exact("/delivery-receipts-stats"),
    methods: ["GET"],
    summary: "Delivery receipt store counters",
    description:
      "WR-653: the delivery-receipt store counters (the object DeliveryReceiptStore.stats() returns -- stored (receipts currently held in the bounded ring), dropped (cumulative receipts evicted past the ring bound or trimmed by a bound revision, the evidence-loss counter for the reconciliation ring), journalEnabled (whether a journal directory is configured, boolean only) -- returned verbatim with no wrapper); no query parameters; 404 { error: \"delivery receipts are not configured\" } when delivery receipts are not configured, while a live enableDeliveryReceipts flips it to a 200 zero snapshot, so whether the ring is holding terminal-delivery evidence and how much it has already evicted is confirmable out of process in one read instead of only from in-process stats() calls (the config read-back on GET /delivery-receipts-config (WR-586) says how the store is bounded but not what it holds); counts and a boolean only -- no per-receipt rows and no journal directory path appears, reading triggers no record or export, counters are never reset by reading, and the store cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON delivery receipt store counters ({ stored, dropped, journalEnabled }).",
  },
  {
    path: "/delivery-receipts",
    pattern: exact("/delivery-receipts"),
    methods: ["GET"],
    summary: "Delivery receipt rows",
    description:
      "WR-686: the per-delivery receipt rows (the DeliveryReceipt[] RetryQueue.getDeliveryReceipts(filter) returns -- deliveryId, endpoint, attempt (1-based, the attempt that settled it), latencyMs, statusCode when the sender saw a response, outcome (delivered | dead_letter), at, and traceId / tenant when present, never a payload -- as a bare JSON array, newest first); query parameters mirror DeliveryReceiptFilter: endpoint, outcome, since / until (inclusive bounds on at), limit (newest N), and no parameters returns the whole bounded ring; tenant appears inside rows but is not a filter; a bad outcome, a non-finite since / until, or a limit that is not a positive integer answers 400 fail-closed before the store is touched; 404 { error: \"delivery receipts are not configured\" } when delivery receipts are not configured (the same phrase GET /delivery-receipts-stats (WR-653) uses), while a configured empty ring is 200 [] and a live enableDeliveryReceipts flips the 404 to that 200, so whether a given delivery landed or dead-lettered, on which attempt, with what last status code is confirmable out of process for reconciliation instead of only from in-process getDeliveryReceipts() calls or the journal file (the config read-back on GET /delivery-receipts-config (WR-586) says how the store is bounded and the counters on GET /delivery-receipts-stats say how many rows the ring holds, neither what the rows say); reading triggers no record or export and moves neither stored nor dropped, and the store cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of delivery receipt rows, newest first ({ deliveryId, endpoint, attempt, latencyMs, statusCode?, outcome, at, traceId?, tenant? }[]).",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Only receipts for this endpoint (target URL).",
      },
      {
        name: "outcome",
        type: "string",
        description: "Only receipts with this terminal outcome.",
        enum: ["delivered", "dead_letter"],
      },
      {
        name: "since",
        type: "integer",
        description: "Inclusive lower bound on at (ms epoch).",
      },
      {
        name: "until",
        type: "integer",
        description: "Inclusive upper bound on at (ms epoch).",
      },
      {
        name: "limit",
        type: "integer",
        description: "Maximum receipts returned, newest first; must be a positive integer.",
      },
    ],
  },
  {
    path: "/syslog-sink-stats",
    pattern: exact("/syslog-sink-stats"),
    methods: ["GET"],
    summary: "Syslog sink delivery counters",
    description:
      "WR-654: the audit-event syslog sink delivery counters (the object SyslogAuditSink.stats() returns -- sent (events whose frame the collector accepted: a completed TCP write or a UDP datagram handed to the kernel), failedAttempts (failed send attempts, connect/write errors and timeouts including the final attempts of dead-lettered events), deadLetters (events that exhausted maxAttempts, were recorded as audit_sink_dead_letter with sink syslog, and were skipped, leaving a hole in the forwarded stream) -- returned verbatim with no wrapper, the same shape as the webhook twin on GET /audit-sink-stats (WR-652)); no query parameters; 404 { error: \"syslog sink is not configured\" } when no sink is configured (never configured, or disabled via disableSyslogSink), while a live enableSyslogSink flips it to a 200 reading, so whether the SIEM syslog chain is actually delivering -- and deadLetters, the first alarm surface for a broken chain -- is confirmable out of process in one read instead of only from in-process stats() calls (there is no Prometheus series for the sink, and the config read-back on GET /syslog-sink (WR-511) says which collector the sink points at but not whether anything arrived); counts only -- no collector host or port and no cursor offset appears, reading triggers no poll or send, counters are never reset by reading, and the sink cannot be enabled, revised, or disabled over HTTP; read-only, no audit event.",
    okDescription:
      "JSON syslog sink delivery counters ({ sent, failedAttempts, deadLetters }).",
  },
  {
    path: "/probe-stats",
    pattern: exact("/probe-stats"),
    methods: ["GET"],
    summary: "Live downstream probe stats",
    description:
      "WR-655: the live per-endpoint downstream health-probe counters (the rows queue.getProbeStats() returns -- endpoint, cumulative success, cumulative failure, the consecutiveFailures streak, and lastProbeAtMs once a round has completed for that endpoint -- in configured endpoint order), wrapped as { stats } like the WR-614 GET /circuit-stats table; no query parameters; 404 { error: \"downstream probing is not configured\" } when downstream probing is not configured (the same phrase GET /probe (WR-529) and GET /probe-endpoints-config (WR-575) use -- determined via queue.getProbeConfig(), since getProbeStats() returns [] in both the unconfigured and the configured-but-no-round-yet cases), while a live reviseProbeEndpoints enable (WR-466) flips it to a 200 reading and a configured relay whose first round has not run yet reads zero rows with no lastProbeAtMs, so whether each probed downstream is actually answering -- and how long its current failure streak is -- is confirmable out of process as a flat table instead of only folded into GET /health/summary or from in-process getProbeStats() calls (the config read-backs say how often probing runs and which targets it covers, not what the rounds found); counters only -- no cadence knobs and no probe-target config beyond the endpoint each row names, reading triggers no probe round, counters are never reset by reading, and probing cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON downstream probe stats rows (stats).",
  },
  {
    path: "/probe/trigger",
    pattern: exact("/probe/trigger"),
    methods: ["POST"],
    summary: "Manually run one downstream health-probe round",
    description:
      "WR-698: run one downstream health-probe round immediately, outside the intervalMs schedule (admin scope) — the action counterpart of the read-only GET /probe cadence knobs (WR-529), GET /probe-endpoints-config target list (WR-575), and GET /probe-stats counters (WR-655). For the downstream-just-repaired moment: instead of waiting for the next scheduled round while consecutiveFailures keeps climbing, probe now and read the verdict in the response. With no endpoint in the body every configured endpoint is probed in configured order; with one, only that endpoint. The round is the prober's existing runRound — outcomes land in the same success/failure/consecutiveFailures counters and probe_failed / probe_recovered audits as a scheduled round, the schedule itself is not disturbed, and the trigger audits probe_round_triggered with the probed/ok counts and the operator keyId (including all-failure rounds) so manual rounds stay distinguishable. 404 when downstream probing is not configured, and a distinct 404 when the named endpoint is not probed (zero probes run, the configured target list is not enumerated); an empty endpoint is a 400. The intervalMs/timeoutMs/method knobs and the target list stay programmatic via reviseProbe / reviseProbeEndpoints — probing cannot be enabled or revised over HTTP.",
    okDescription:
      "{ results: [{ endpoint, ok }] } — one row per probed endpoint, in configured order.",
    requestBody: {
      description:
        "Optional: probe only this endpoint. Omit (or send an empty body) to probe every configured endpoint.",
      required: [],
      properties: {
        endpoint: {
          type: "string",
          description: "Probed endpoint URL to check now; omit to probe all of them.",
        },
      },
    },
  },
  {
    path: "/quota-stats",
    pattern: exact("/quota-stats"),
    methods: ["GET"],
    summary: "Live per-endpoint quota delay counters",
    description:
      "WR-656: the live per-(tenant, endpoint) delivery-quota delay counters (the rows queue.getQuotaStats() returns -- endpoint, tenant only when the row is tenant-scoped (absent for the default tenant), and delayed, the attempts rescheduled because that endpoint's per-minute budget was exhausted), wrapped as { stats } like the WR-614 GET /circuit-stats table; only (tenant, endpoint) pairs that have actually been delayed appear, so an unconfigured quota and a configured-but-never-exhausted quota both read { stats: [] } with no 404 (getQuotaStats() returns [] in both states and they cannot be told apart from the counters -- the WR-611/612 empty-array precedent), and there are no query parameters; until now the counters were visible only folded into GET /health/summary as a per-tenant quotaDelayed total or to in-process getQuotaStats() callers, while GET /endpoint-quota-config (WR-566) reads one endpoint at a time (endpoint query parameter required) and answers the live limit/override, not the whole delayed-only table in one read; counters only -- no limit and no override state appears (those stay on GET /endpoint-quota-config), reading triggers no dispatch and consumes no quota token, counters are never reset by reading, and quotas cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON per-endpoint quota delay counter rows (stats).",
  },
  {
    path: "/compression-stats",
    pattern: exact("/compression-stats"),
    methods: ["GET"],
    summary: "Live per-endpoint compression byte savings",
    description:
      "WR-657: the live per-endpoint outbound-compression byte savings (the rows the default sender's OutboundCompressionTracker.stats() returns -- endpoint and bytesSaved, the cumulative wire bytes guarded gzip/brotli compression has saved on transmissions to that endpoint, in first-seen order), wrapped as { stats } like the WR-614 GET /circuit-stats table; no query parameters; only endpoints that have actually saved bytes appear, and the tracker is always created with the default sender (even with no compression endpoint configured), so an unconfigured relay, a configured-but-never-compressed relay, and a relay running a custom sender (which bypasses the built-in compression paths entirely) all read { stats: [] } with no 404 (the WR-611/612 empty-array precedent); until now the savings were visible only as the Prometheus relay_compressed_bytes_saved_total counter on GET /metrics or to in-process sender.compressionStats.stats() callers, so the per-endpoint bandwidth saving could not be checked as JSON out of process; counters only -- no threshold, whitelist, or other compression config appears (those stay on GET /compress-outbound-config), no payload content is returned, reading triggers no compression and no dispatch, counters are never reset by reading, and compression cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON per-endpoint compression byte-savings rows (stats).",
  },
  {
    path: "/hedge-stats",
    pattern: exact("/hedge-stats"),
    methods: ["GET"],
    summary: "Live per-endpoint hedge counters",
    description:
      "WR-658: the live per-endpoint tail-latency hedge counters (the rows HedgeMetrics.stats() returns -- endpoint and hedges, the cumulative hedged attempts launched against that endpoint, in first-seen order), wrapped as { stats } like the WR-614 GET /circuit-stats table; no query parameters; only endpoints that have actually hedged appear, and the counter is always created (even with hedging never configured), so an unconfigured relay and a configured-but-never-hedged relay both read { stats: [] } with no 404 (the WR-611/612 empty-array precedent); until now the counters were visible only as the Prometheus relay_hedged_total counter on GET /metrics or to in-process HedgeMetrics.stats() callers, while GET /hedge-delay-config (WR-550) reads back only the hedgeDelayMs knob and explicitly no per-endpoint hedge rows, so how often hedging actually fires -- the data that says whether hedgeDelayMs is too aggressive -- could not be checked as JSON out of process; counters only -- no hedgeDelayMs or hedgeable scope appears (those stay on GET /hedge-delay-config), no loser-cancellation detail is returned, reading launches no hedge and no dispatch, counters are never reset by reading, and hedging cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON per-endpoint hedge counter rows (stats).",
  },
  {
    path: "/failover",
    pattern: exact("/failover"),
    methods: ["GET"],
    summary: "Live per-endpoint failover config snapshot",
    description:
      "WR-517: the live per-endpoint failover switching thresholds ({ failureThreshold, autoFailback, failbackIntervalMs }, same source as server.getFailoverConfig(endpoint)); 400 when the endpoint query parameter is missing, 404 when the endpoint has no failover config; read-only, revisions still go through the programmatic reviseFailover.",
    okDescription: "JSON per-endpoint failover config snapshot.",
    queryParams: [
      {
        name: "endpoint",
        type: "string",
        description: "Logical endpoint URL whose failover config to read.",
      },
    ],
  },
  {
    path: "/failover/reset",
    pattern: exact("/failover/reset"),
    methods: ["POST"],
    summary: "Manually return one endpoint to its primary target",
    description:
      "WR-697: manually reset one endpoint's failover back to its primary (admin scope) — the action counterpart of the read-only GET /failover thresholds (WR-517), GET /failover-stats activeTarget table (WR-612), and GET /failover-switch-stats per-edge counters (WR-684). With autoFailback off the relay otherwise stays on the standby until in-process queue.resetFailover(endpoint) runs; this route is that call out of process, for the primary-repaired moment. Only the named endpoint moves — there is no all-endpoints reset and no way to switch onto a chosen standby, only back to the primary. A real move is audited as failover_switched with reason \"manual\" (and lands in the WR-684 per-edge counters as its own standby-to-primary row); an endpoint already on its primary answers switched: false with no audit event. The reset also clears any pending failback canary and the consecutive-failure streak. 404 when failover was never configured, and a distinct 404 when the endpoint has no failover config — enabling failover needs a restart, never an HTTP call; the failureThreshold/autoFailback/failbackIntervalMs knobs stay programmatic via reviseFailover.",
    okDescription:
      "{ endpoint, activeTarget, switched } — activeTarget is the primary after the reset; switched is false when the endpoint was already on its primary.",
    requestBody: {
      description: "The one endpoint to return to its primary target.",
      required: ["endpoint"],
      properties: {
        endpoint: {
          type: "string",
          description: "Logical endpoint URL whose failover is reset to its primary.",
        },
      },
    },
  },
  {
    path: "/proxy-health",
    pattern: exact("/proxy-health"),
    methods: ["GET"],
    summary: "Live outbound proxy health snapshot",
    description:
      "WR-518: the live outbound proxy health snapshot ({ config, stats } — the three probe knobs { intervalMs, probeTimeoutMs, failureThreshold } from server.getProxyHealthConfig() plus one row per tracked proxy from server.getProxyHealthStats() — proxyUrl (userinfo-stripped), healthy, success, failure, consecutiveFailures, lastProbeAtMs; no proxy credentials, no secret material); 404 when proxy health is not configured; read-only, enabling/revising still go through the programmatic reviseProxyHealth.",
    okDescription: "JSON outbound proxy health config and per-proxy stats.",
  },
  {
    path: "/proxy-health/trigger",
    pattern: exact("/proxy-health/trigger"),
    methods: ["POST"],
    summary: "Manually run one outbound proxy health probe round",
    description:
      "WR-700: run one outbound proxy health probe round immediately, outside the intervalMs schedule (admin scope) — the action counterpart of the read-only GET /proxy-health snapshot (WR-518). For the proxy-just-repaired moment: instead of waiting for the next scheduled round while healthy: false keeps traffic degraded off the proxy, probe now and read the verdict in the response. No body parameters: every tracked proxy is probed in first-tracked order (a single-proxy form would put a possibly credential-bearing proxy URL in the request body). The round is the monitor's existing runRound — outcomes land in the same success/failure/consecutiveFailures counters and proxy_recovered / proxy_unhealthy audits as a scheduled round, the schedule itself is not disturbed, and the trigger audits proxy_health_round_triggered with the probed/ok counts and the operator keyId (including all-failure rounds) so manual rounds stay distinguishable. Result proxyUrls are userinfo-stripped, the same redaction boundary as the stats rows. 404 when proxy health is not configured; configured with nothing tracked yet answers an empty results array. The intervalMs/probeTimeoutMs/failureThreshold knobs stay programmatic via reviseProxyHealth — probing cannot be enabled or revised over HTTP, and socks5 proxies stay out of probe scope.",
    okDescription:
      "{ results: [{ proxyUrl, ok }] } — one row per tracked proxy, proxyUrl userinfo-stripped, in first-tracked order.",
  },
  {
    path: "/phase-timeouts",
    pattern: exact("/phase-timeouts"),
    methods: ["GET"],
    summary: "Live per-endpoint phase timeout budgets snapshot",
    description:
      "WR-519: the live Record from server.getPhaseTimeouts() — per-endpoint { connectMs?, tlsMs?, firstByteMs?, bodyMs? }; 200 with {} when unconfigured; read-only, revisions still go through the programmatic setPhaseTimeouts.",
    okDescription: "JSON per-endpoint phase timeout budgets record.",
  },
  {
    path: "/usage",
    pattern: exact("/usage"),
    methods: ["GET"],
    summary: "Tenant usage metering snapshot",
    description:
      "WR-78: rolling-window per-tenant counters (delivered/failed/retried/dead_letter, bytes_in/bytes_out, urgent) for usage-based billing. 404 when the usage meter is not configured.",
    okDescription: "JSON object keyed by tenant with usage counters.",
    queryParams: [{ name: "tenant", type: "string", description: "Restrict to one tenant." }],
  },
  {
    path: "/operator-audit",
    pattern: exact("/operator-audit"),
    methods: ["GET"],
    summary: "Centralized operator action audit log",
    description:
      "WR-197: the centralized operator ledger — one entry per executed operator mutation (endpoint pause/resume/enable, key revocation, config reloads) with the acting operator's key id, the action name, the target resource, and the before/after diff. Stored separately from the delivery audit stream (read scope). Entries never carry secret material: key ids and config-field diffs only, never key bytes.",
    okDescription: "`{ entries: [...] }`, newest first.",
    queryParams: [
      { name: "keyId", type: "string", description: "Only entries recorded by this operator key id." },
      { name: "action", type: "string", description: "Only entries with this action name." },
      { name: "limit", type: "integer", description: "Maximum entries returned, newest first (default 100)." },
    ],
  },
  {
    path: "/operator-audit-stats",
    pattern: exact("/operator-audit-stats"),
    methods: ["GET"],
    summary: "Operator audit ledger capacity",
    description:
      "WR-659: the operator audit ledger size and bound (the object OperatorAuditLog.stats() returns -- entries, the live ledger length, and maxEntries, the ring bound past which the oldest entries are evicted), returned directly with no wrapper; no query parameters; the log instance is always constructed, so a fresh relay reads { entries: 0, maxEntries } with no 404; until now the capacity was visible only to in-process OperatorAuditLog.stats() callers, while GET /operator-audit (WR-197) returns entry contents only, so how full the ledger is -- and how close it is to evicting history -- could not be checked as JSON out of process; capacity only -- no entry contents are returned (those stay on GET /operator-audit), the ring capacity and eviction cannot be revised over HTTP, and the read itself records no audit event, so reading the ledger never enters the ledger; read-only, no audit event.",
    okDescription: "JSON ledger size and bound (entries, maxEntries).",
  },
  {
    path: "/adaptive-inbound-stats",
    pattern: exact("/adaptive-inbound-stats"),
    methods: ["GET"],
    summary: "Adaptive inbound rate-limit throttle state",
    description:
      "WR-660: the live adaptive inbound rate-limit throttle state (the object InboundRateLimiter.adaptiveStats() returns -- enabled, throttled, effectivePerEndpointPerSecond, and pendingDepth, the retry queue depth driving the throttle), returned directly with no wrapper; no query parameters; 404 { error: \"adaptive inbound rate limiting is not configured\" } when rateLimit.adaptiveInbound is not configured (including a relay with no rateLimit at all, matching the section's absence from GET /health/summary); until now the state was visible only folded into GET /health/summary as inboundRateLimit or to in-process adaptiveStats() callers, so whether intake is currently throttled -- and to what effective per-endpoint budget -- could not be checked as its own JSON read out of process; state only -- no queueDepthHigh/queueDepthLow/minPerEndpointPerSecond knobs and no per-IP or per-endpoint bucket state, reading consumes no rate-limit token (no take()) and dispatches nothing, and the throttle cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON throttle state (enabled, throttled, effectivePerEndpointPerSecond, pendingDepth).",
  },
  {
    path: "/replay-journal-stats",
    pattern: exact("/replay-journal-stats"),
    methods: ["GET"],
    summary: "Replay nonce journal durability stats",
    description:
      "WR-661: the replay guard's nonce journal durability state (the object ReplayGuard.journalStats() returns -- enabled, recovered, the nonces rebuilt from disk at construction, corruptLines skipped during recovery, journalErrors, failed journal writes counted never thrown, and pendingLines, accepted nonces waiting for the next async flush), returned directly with no wrapper; no query parameters; 404 { error: \"replay protection is not configured\" } when no replay guard is configured, while a guard without journalDir reads 200 with enabled: false and zero counts, so journal-off is distinguishable from guard-absent; until now journalStats() had no server-side caller at all, so how much of the replay window survived a restart -- and whether journal writes are failing -- could not be checked out of process; counts only -- no nonce or scope contents and no journal path are returned, reading prunes nothing, flushes nothing, and writes nothing to disk, and the journal cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON journal stats (enabled, recovered, corruptLines, journalErrors, pendingLines).",
  },
  {
    path: "/s3-offload-stats",
    pattern: exact("/s3-offload-stats"),
    methods: ["GET"],
    summary: "S3 cold-backup offload lane stats",
    description:
      "WR-662: the three S3 cold-backup lanes' live counts in one read -- archive, audit, and deadLetter, each the object that lane's offloader .stats returns (uploaded, segments or entries successfully uploaded, uploadFailures, failed attempts counted and retried on the next scan, and pending, currently awaiting upload) -- the same shape GET /health/summary folds in as s3Offload, returned directly with no wrapper; no query parameters; a lane is absent from the object when that lane is unconfigured, and 404 { error: \"s3 offload is not configured\" } when no lane is configured at all; until now the counts were visible only folded into GET /health/summary, while the /archive-s3-sink and /deadletter-s3-sink reads carry config snapshots with no counts, so whether a cold-backup lane is backlogged or failing could not be checked as its own JSON read out of process; counts only -- no endpoint, bucket, key prefix, or secret material is returned, reading triggers no scan and no upload and changes no offload rhythm, and lanes cannot be enabled or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON S3 offload stats (archive / audit / deadLetter, each uploaded, uploadFailures, pending).",
  },
  {
    path: "/s3-offload/{lane}/trigger",
    pattern: /^\/s3-offload\/(archive|audit|dead-letter)\/trigger$/,
    methods: ["POST"],
    summary: "Trigger one S3 offload lane scan now",
    description:
      "WR-693: run one S3 cold-backup offload scan for a single lane (archive, audit, or dead-letter) immediately, outside the seal/onDeadLetter rhythm — the manual counterpart of the WR-662 stats read, mirroring POST /weight-tuning/retune. Dispatches to the lane's existing programmatic trigger (triggerArchiveS3Offload / triggerAuditS3Offload / triggerDeadLetterS3Offload): already-uploaded segments/entries are never re-sent (.uploaded markers), a dry-run lane only rehearses with zero network I/O, and remote failures are counted, never thrown, and retried on the next scan. The trigger keeps its existing per-lane audit (archive_s3_offload_triggered / audit_s3_offload_triggered / dead_letter_s3_offload_triggered, detail counts only — no double-logging here). An unknown lane answers a fail-closed 404, as does a lane that is not configured ({ error: \"s3 offload is not configured\" }, the WR-662 wording). Counts only in the response — the per-result segment/entry/key/error detail is stripped, since a key names a remote object. No lane is enabled, revised, or disabled over HTTP (that stays programmatic), the seal/hook rhythm and marker semantics are untouched, and there is no one-shot all-lanes trigger: each lane is triggered explicitly so failures stay isolated.",
    okDescription:
      "`{ lane, uploaded, failed }` counts for the triggered lane, or 404 when the lane is unknown or not configured.",
    pathParams: [
      {
        name: "lane",
        description: "The S3 offload lane to trigger.",
        enum: ["archive", "audit", "dead-letter"],
      },
    ],
  },
  {
    path: "/event-archive-stats",
    pattern: exact("/event-archive-stats"),
    methods: ["GET"],
    summary: "Delivery event archive durability stats",
    description:
      "WR-663: the delivery event archive's live durability counts (the object DeliveryEventArchiver.stats returns -- appends, successful appends since the archiver opened, writeErrors, failed appends/retention writes counted and swallowed so archiving can never fail a delivery, bytes, the live archive file size, and sealedSegments, retention segments sealed since open), returned directly with no wrapper; no query parameters; 404 { error: \"event archive is not configured\" } when no eventArchive is configured; until now the server only ever called seqRange/eventsAfter/query on the archiver and never read .stats, so a silently failing archive -- writeErrors are swallowed by design -- was invisible out of process; counts only -- no archived event contents and no archive path are returned, reading triggers no retention pass, seals nothing, and writes nothing to disk, and retention/sealedDir cannot be revised over HTTP; read-only, no audit event.",
    okDescription: "JSON event archive stats (appends, writeErrors, bytes, sealedSegments).",
  },
  {
    path: "/event-archive/compact",
    pattern: exact("/event-archive/compact"),
    methods: ["POST"],
    summary: "Manually run one event archive retention pass",
    description:
      "WR-702: force one delivery-event-archive retention pass immediately (admin scope) — the action counterpart of the read-only GET /event-archive-stats and GET /events/archive surfaces. Retention runs amortized on the append path (a full pass at most every 64 appends, or immediately when maxBytes is exceeded) plus once at construction, and the library compactNow had no caller outside the process, so a low-frequency deployment with only maxAgeMs configured could leave expired rows in the live archive file indefinitely — no way to force the compliance cleanup or disk reclaim before a restart. No body parameters: the pass runs against the wall clock (a nowMs override would let a future timestamp mass-expire rows) and there is no dry-run preview. Expired rows drop per the configured maxAgeMs/maxBytes exactly as an amortized pass would drop them, unexpired and corrupt (torn) lines are kept fail-closed, and evicted lines seal into sealedDir when configured. The trigger audits event_archive_compact_triggered with the evicted count, the before/after byte sizes, the sealed-segment total, and the operator keyId, including zero-eviction runs. 404 { error: \"event archive is not configured\" } when no eventArchive is configured, and a distinct 404 { error: \"event archive retention is not configured\" } when the archive is configured without maxAgeMs/maxBytes (sealedDir alone is not retention); configured with nothing expired answers evicted 0 with equal before/after sizes. The retention configuration itself (maxAgeMs / maxBytes / sealedDir) stays construction-time — it cannot be changed over HTTP.",
    okDescription:
      "{ evicted, bytesBefore, bytesAfter, sealedSegments } — counts and sizes only, never any archived event content.",
  },
  {
    path: "/cert-expiry-stats",
    pattern: exact("/cert-expiry-stats"),
    methods: ["GET"],
    summary: "TLS certificate expiry countdown rows",
    description:
      "WR-664: the live TLS certificate expiry countdowns (the rows CertExpiryMonitor.series() returns -- one per (kind, endpoint) ever observed, first-seen order, each { endpoint, kind, expirySeconds } with kind downstream for a peer certificate or client for the relay's own mTLS identity and expirySeconds computed at read time against the monitor's clock, negative once already expired), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while tlsCertExpiry is disabled or no certificate has been observed yet (the series() semantics, pinned); until now the countdowns were visible only as the relay_cert_expiry_seconds gauge in the Prometheus text of GET /metrics, so a certificate near or past expiry could not be checked as its own JSON read out of process; endpoint, kind, and countdown only -- no certificate text or fingerprint is returned, reading triggers no handshake and fires no cert_expiring hook, and the warning threshold cannot be revised over HTTP; read-only, no audit event.",
    okDescription: "JSON array of certificate expiry rows (endpoint, kind, expirySeconds).",
  },
  {
    path: "/ocsp-stats",
    pattern: exact("/ocsp-stats"),
    methods: ["GET"],
    summary: "Outbound OCSP revocation outcome rows",
    description:
      "WR-665: the outbound OCSP revocation check outcome counts (the rows OcspMonitor.series() returns -- one per (endpoint, status) ever counted, first-seen order, each { endpoint, status, count } with status good / revoked / unknown / error), returned directly as a JSON array with no wrapper; no query parameters; 404 { error: \"OCSP revocation checking is not configured\" } when no tlsOcsp is configured (the monitor is constructed only when at least one endpoint opts in), while a configured relay that has not checked yet answers 200 []; until now the counts were visible only as the relay_ocsp_total counter in the Prometheus text of GET /metrics, so revocations and fail-open continuations could not be checked as their own JSON read out of process; endpoint, status, and count only -- no certificate serial number or OCSP response bytes are returned, reading triggers no OCSP query and fires no revoked/alert hook, and tlsOcsp cannot be revised over HTTP; read-only, no audit event.",
    okDescription: "JSON array of OCSP outcome rows (endpoint, status, count).",
  },
  {
    path: "/dedup-stats",
    pattern: exact("/dedup-stats"),
    methods: ["GET"],
    summary: "Inbound delivery deduplication stats",
    description:
      "WR-666: the inbound delivery deduplication stats (the object DeliveryDeduplicator.stats() returns -- { checked, suppressed, tracked, windowMs, maxEntries }, plus a journal sub-object { recovered, corruptLines, writeErrors, journaled } only when journalDir was configured), returned directly as JSON with no wrapper; no query parameters; 404 { error: \"delivery deduplication is not configured\" } when dedup was never configured (the deduplicator is constructed only from the dedup option or a live setDedupWindow enable, and this read follows the live binding), while a configured relay that has checked nothing yet answers the zeroed stats object; until now the server only ever read current() for config read-back and never .stats(), so how many repeat deliveries the payment-callback guard suppressed and whether the crash journal recovered cleanly were invisible out of process; counts and the live window/cap only -- no suppressed delivery id or idempotency key is returned, reading triggers no check() and writes nothing to the journal, and windowMs/maxEntries cannot be revised over HTTP; read-only, no audit event.",
    okDescription: "JSON object of dedup stats (checked, suppressed, tracked, windowMs, maxEntries, journal?).",
  },
  {
    path: "/mesh-stats",
    pattern: exact("/mesh-stats"),
    methods: ["GET"],
    summary: "Relay mesh forwarding and rejection counter rows",
    description:
      "WR-667: the relay mesh counter rows (the rows MeshMetrics.series() returns -- one per (kind, endpoint) ever counted, grouped by kind in render order and first-seen within each kind, each { kind, endpoint, count } with kind forwarded / hop_limit_rejected / mtls_rejected; for mtls_rejected rows endpoint carries the inbound request path, the value the Prometheus exposition labels path), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while mesh is disabled or no mesh traffic has been seen (the metrics object is constructed unconditionally, the series() semantics, pinned); until now the counts were visible only as the relay_mesh_forwarded_total / relay_mesh_hop_limit_rejections_total / relay_mesh_mtls_rejects_total counters in the Prometheus text of GET /metrics, so hop-limit loop-guard rejections and mesh mTLS rejections could not be checked as their own JSON read out of process; kind, endpoint, and count only -- no hop header value or peer identity is returned, reading triggers no forwarding or rejection path, and mesh configuration cannot be revised over HTTP; read-only, no audit event.",
    okDescription: "JSON array of mesh counter rows (kind, endpoint, count).",
  },
  {
    path: "/ip-acl-stats",
    pattern: exact("/ip-acl-stats"),
    methods: ["GET"],
    summary: "Inbound IP ACL denial counter rows by endpoint pattern",
    description:
      "WR-668: the inbound IP allowlist/denylist denial counter rows (the rows IpAclMetrics.series() returns -- one per endpoint pattern ever denied, in first-seen order, each { pattern, count }), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while the IP ACL is unconfigured or nothing has been denied yet (the metrics object is constructed unconditionally, the series() semantics, pinned); until now the counts were visible only as the relay_inbound_ip_denied_total counter in the Prometheus text of GET /metrics, so which endpoint patterns were turning senders away could not be checked as their own JSON read out of process; pattern and count only -- no denied client IP address is returned, reading triggers no ACL check, and ACL rules cannot be exposed or revised over HTTP; read-only, no audit event.",
    okDescription: "JSON array of IP ACL denial counter rows (pattern, count).",
  },
  {
    path: "/inbound-tenant-rate-limit-stats",
    pattern: exact("/inbound-tenant-rate-limit-stats"),
    methods: ["GET"],
    summary: "Per-tenant inbound rate limit denial counter rows by tenant",
    description:
      "WR-669: the per-tenant inbound rate-limit denial counter rows (the rows InboundTenantRateLimitMetrics.series() returns -- one per tenant ever denied, in first-seen order, each { tenant, count }), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while the limiter is unconfigured or nothing has been denied yet (the metrics object is constructed unconditionally, the series() semantics, pinned); until now the counts were visible only as the relay_inbound_tenant_limited_total counter in the Prometheus text of GET /metrics, so which tenants were being turned away at intake could not be checked as their own JSON read out of process; tenant and count only -- no bucket balance or configured limit is returned (the live perTenantPerSecond knob stays on GET /inbound-tenant-rate-limit-config), reading consumes no rate-limit token, and the limit cannot be revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of per-tenant inbound rate limit denial counter rows (tenant, count).",
  },
  {
    path: "/tls-version-stats",
    pattern: exact("/tls-version-stats"),
    methods: ["GET"],
    summary: "TLS minimum version floor rejection counter rows by endpoint and version",
    description:
      "WR-670: the outbound TLS minimum-version floor rejection counter rows (the rows TlsVersionMonitor.series() returns -- one per (endpoint, negotiated version) ever rejected below the endpoint's configured floor, sorted by endpoint then version, each { endpoint, version, count }), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while no floor is configured or nothing has been rejected yet (the monitor is constructed unconditionally, the series() semantics, pinned); until now the counts were visible only as the relay_tls_version_rejections_total counter in the Prometheus text of GET /metrics, so which endpoints were turning deliveries away over a weak negotiated TLS version could not be checked as their own JSON read out of process; endpoint, version, and count only -- no certificate material or configured floor is returned (the live floor stays on GET /tls-min-version-config), reading triggers no handshake or floor check, and floors cannot be revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of TLS floor rejection counter rows (endpoint, version, count).",
  },
  {
    path: "/inbound-version-stats",
    pattern: exact("/inbound-version-stats"),
    methods: ["GET"],
    summary: "Inbound API version intake counter rows by version",
    description:
      "WR-671: the inbound API version intake counter rows (the rows VersionMetrics.series() returns -- one per version ever recorded, unversioned requests under \"none\", in first-seen order, each { version, accepted, rejected }), returned directly as a JSON array with no wrapper; no query parameters; 200 [] while no intake has been recorded yet (the metrics object is constructed unconditionally, the series() semantics, pinned); until now the counts were visible only as the relay_inbound_version_total counter in the Prometheus text of GET /metrics, so the live version mix of intake could not be checked as its own JSON read out of process; version and counts only -- no adapter, payload, or credential material is returned, reading triggers no adapt, signature verification, or enqueue, and version routing or sunsets cannot be revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of inbound API version intake counter rows (version, accepted, rejected).",
  },
  {
    path: "/error-budget-stats",
    pattern: exact("/error-budget-stats"),
    methods: ["GET"],
    summary: "Per-endpoint error budget burn rows",
    description:
      "WR-672: the per-endpoint error-budget burn rows (the rows ErrorBudgetMonitor.series() returns -- one per endpoint with outcomes in the slow window, in first-seen order, each { endpoint, burnRatio, alerting }, burnRatio the current fast-window burn rate with 1.0 exactly at budget and 0 while the fast window holds no outcomes, alerting the open-episode latch), returned directly as a JSON array with no wrapper; no query parameters; 404 when the error budget is not configured (same wording as GET /error-budget), 200 [] while configured with no outcomes yet; until now the burn ratio was visible only as the relay_error_budget_burn_ratio gauge in the Prometheus text of GET /metrics and the alert latch was not readable out of process at all; endpoint, burn ratio, and latch only -- the five config knobs stay on GET /error-budget, reading feeds no outcome and neither opens, closes, nor re-arms an alert episode, and knobs cannot be revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of per-endpoint error budget burn rows (endpoint, burnRatio, alerting).",
  },
  {
    path: "/sender-reputation-stats",
    pattern: exact("/sender-reputation-stats"),
    methods: ["GET"],
    summary: "Per-sender reputation score rows",
    description:
      "WR-673: the per-sender inbound reputation rows (the rows SenderReputationTracker.metricsSnapshot() returns -- one per tracked sender, in first-seen order, each { key, score, degraded, downgrades }, key the API key id or \"anonymous\", score the current decayed score in [0, 100], degraded the latched tightening state, downgrades the cumulative downgrade transitions), returned directly as a JSON array with no wrapper; no query parameters; 404 when sender reputation is not configured (same wording as GET /sender-reputation-config; a live reviseSenderReputation enable makes it answer immediately), 200 [] while configured with no sender tracked yet; until now the rows were visible only as the relay_sender_reputation_score gauge and relay_sender_reputation_degraded_total counter in the Prometheus text of GET /metrics (the degraded latch itself was not readable out of process at all); key id, score, latch, and downgrade count only -- no key material or penalty detail, the six scoring knobs stay on GET /sender-reputation-config, reading is a pure metricsSnapshot() read that records no penalty and triggers no threshold transition (it never goes through observe()/isDegraded()), and knobs cannot be revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of per-sender reputation score rows (key, score, degraded, downgrades).",
  },
  {
    path: "/fail2ban-stats",
    pattern: exact("/fail2ban-stats"),
    methods: ["GET"],
    summary: "Cumulative fail2ban blocked and activation counters",
    description:
      "WR-674: the cumulative inbound auth-failure IP-banning counters -- the per-endpoint blocked rows Fail2BanMetrics.series() returns (one per endpoint that has rejected a banned-IP request, in first-seen order, each { endpoint, blocked }) plus the scalar banActivations total, wrapped as { stats, banActivations }; no query parameters; the metrics object is constructed unconditionally, so there is no 404 state -- with fail2ban never enabled or no ban yet it answers 200 { stats: [], banActivations: 0 }, never null; until now both counters were visible only as relay_inbound_ip_banned_total / relay_inbound_ip_ban_activations_total in the Prometheus text of GET /metrics (GET /fail2ban-config reads back only the three thresholds and GET /bans only the currently active bans, neither carries the cumulative counts); endpoint paths and counts only -- no sender IP and no thresholds, reading records nothing and triggers no ban assessment or unban, thresholds cannot be revised and bans cannot be lifted over this route (unban stays on POST /bans/{ip}/unban); read-only, no audit event.",
    okDescription:
      "JSON fail2ban counter snapshot (stats rows of endpoint/blocked, banActivations).",
  },
  {
    path: "/inbound-schema-intake-stats",
    pattern: exact("/inbound-schema-intake-stats"),
    methods: ["GET"],
    summary: "Inbound payload schema intake counter rows by schema",
    description:
      "WR-675: the per-schema inbound payload schema intake counter rows (the rows SchemaMetrics.series() returns -- one per schema ever recorded, in first-seen order, each { schema, accepted, rejected }), returned directly as a JSON array with no wrapper; no query parameters; the metrics object is constructed unconditionally, so there is no 404 state -- with no payloadSchemas configured, or configured with no intake yet, it answers 200 [], never null; until now the counts were visible only as the relay_inbound_schema_total counter in the Prometheus text of GET /metrics, so the accepted/rejected mix per schema could not be checked as its own JSON read out of process (GET /inbound-schema-stats, WR-651, reads back the registry rows -- gate outcome and corpus sizes -- not the per-schema intake counts, hence the intake- infix); schema name and counts only -- no corpus sample, validator, or payload material is returned, reading triggers no validation or registration, and schemas cannot be registered or revised over HTTP; read-only, no audit event.",
    okDescription:
      "JSON array of inbound schema intake counter rows (schema, accepted, rejected).",
  },
  {
    path: "/delivery-deadline-stats",
    pattern: exact("/delivery-deadline-stats"),
    methods: ["GET"],
    summary: "Delivery deadline expiry counter rows by endpoint",
    description:
      "WR-676: the per-(tenant, endpoint) delivery-deadline expiry counter rows (the rows RetryQueue.getDeliveryDeadlineStats() returns -- one per (tenant, endpoint) that has actually expired a delivery, in tenant-then-endpoint first-seen order, each { endpoint, tenant (omitted for tenant-less deliveries), exceeded }), returned directly as a JSON array with no wrapper; no query parameters; 404 { error: \"delivery deadline is not configured\" } when delivery deadlines were never configured (the accessor returns undefined then -- the same signal and wording as the WR-527 GET /delivery-deadline config read-back), while a configured relay with no expiry yet answers 200 [], never null; until now the counts were visible only as the relay_delivery_deadline_exceeded_total counter in the Prometheus text of GET /metrics, so which endpoints (and tenants) are blowing their delivery SLO could not be checked as its own JSON read out of process (GET /delivery-deadline, WR-527, reads back only the deadlines config, not the expiry counts); endpoint, tenant, and count only -- no deadlines config and no payload material is returned, reading triggers no dispatch, dead-letter, or callback, and deadlines cannot be revised over this route; read-only, no audit event.",
    okDescription:
      "JSON array of delivery deadline expiry counter rows (endpoint, tenant?, exceeded).",
  },
  {
    path: "/latency-changepoint-stats",
    pattern: exact("/latency-changepoint-stats"),
    methods: ["GET"],
    summary: "Latency changepoint detector counters",
    description:
      "WR-677: the latency changepoint counters (the object RetryQueue.getLatencyChangepointStats() returns -- { trackedEndpoints, changepoints }: endpoints with a live per-endpoint Page-Hinkley detector, and regime changes detected since construction), returned directly as JSON with no wrapper; no query parameters; 404 { error: \"latency changepoint detection is not configured\" } when the retry.latencyChangepoint opt-in was never configured (the accessor returns undefined then), while a configured relay with no sample yet answers 200 { trackedEndpoints: 0, changepoints: 0 }, never null; the detector (WR-177) watches the same accepted-to-delivered latency stream as the WR-13 SLO tracker and fires onLatencyRegimeChange when an endpoint's latency distribution shifts, catching persistent degradations below the fixed SLO line; counts only -- no detector config and no payload material is returned, reading triggers no dispatch or callback, and detection cannot be revised over this route; read-only, no audit event.",
    okDescription:
      "JSON latency changepoint counters (trackedEndpoints, changepoints).",
  },
  {
    path: "/srv-discovery-stats",
    pattern: exact("/srv-discovery-stats"),
    methods: ["GET"],
    summary: "SRV discovery counters",
    description:
      "WR-678: the DNS SRV discovery counters (the object RetryQueue.getSrvDiscoveryStats() returns -- the WR-211 SrvDiscovery.getStats() shape { hosts, lookups, cacheHits, resolverCalls, resolverFailures }: SRV names cached, resolve calls served, fresh-cache hits, resolver invocations, and resolver failures), returned directly as JSON with no wrapper; no query parameters; 404 { error: \"srv discovery is not configured\" } when the retry.srvDiscovery opt-in was never configured (the accessor returns undefined then), while a configured relay with no lookup yet answers 200 all-zeros, never null; with the opt-in set, srv+https://_service._proto.host/path targets are resolved through RFC 2782 SRV records per delivery attempt (TTL-cached record set, re-selected per attempt) and discovery failure fails the attempt retryable without ever guessing a fallback host; counts only -- no resolver config and no payload material is returned, reading triggers no dispatch or DNS lookup; read-only, no audit event; cached record sets are flushed manually via POST /srv-discovery/clear (WR-711).",
    okDescription:
      "JSON SRV discovery counters (hosts, lookups, cacheHits, resolverCalls, resolverFailures).",
  },
  {
    path: "/srv-discovery/clear",
    pattern: exact("/srv-discovery/clear"),
    methods: ["POST"],
    summary: "Manually clear the SRV discovery cache",
    description:
      "WR-711: drop every cached SRV record set immediately (admin scope) -- the action counterpart of the read-only GET /srv-discovery-stats (WR-678), mirroring POST /dns-cache/clear (WR-704) and POST /doh-cache/clear (WR-706). SrvDiscovery.clear() was complete in-process but had no HTTP caller, so after a downstream SRV record change -- target migration, weight/port adjustment, an old host decommissioned -- the cached record set kept being selected per delivery attempt inside its TTL and payment callbacks kept landing on the decommissioned host:port until the TTL expired or the relay restarted. No body parameters. 404 { error: \"srv discovery is not configured\" } when the retry.srvDiscovery opt-in was never configured (the same phrase and undefined signal as WR-678). Answers { clearedHosts, hosts } with the cached-name count held just before the clear and the post-clear count (always 0), including clearedHosts 0 on an already-empty cache (still 200), and audits srv_discovery_cleared with clearedHosts and the operator keyId, including zero clears, so a manual flush stays distinguishable from natural TTL expiry. The lookups/cacheHits/resolverCalls/resolverFailures counters are retained (clear() semantics); the next srv+ delivery attempt re-resolves on demand, so a changed record set takes effect immediately -- there is no forced re-resolution trigger. Counts only -- no SRV name, host, or port appears. Per-service eviction is POST /srv-discovery/evict (WR-715); the dns-cache (WR-704) and doh-cache (WR-706) layers are untouched, and ttlMs / resolve stay construction-time configuration.",
    okDescription:
      "`{ clearedHosts, hosts }` -- cached SRV names dropped by the clear (0 when already empty) and the post-clear count, or 404 when SRV discovery is not configured.",
  },
  {
    path: "/srv-discovery/evict",
    pattern: exact("/srv-discovery/evict"),
    methods: ["POST"],
    summary: "Manually evict one service's cached SRV record set",
    description:
      "WR-715: drop one service's cached SRV record set immediately (admin scope) -- the per-service counterpart of POST /srv-discovery/clear (WR-711), which flushes every service at once. After a single downstream service's SRV target migration, the cached record set kept being selected per delivery attempt inside its TTL, and the only manual remedy was the full clear -- forcing every other service to re-resolve on its next attempt too -- or waiting out the TTL. The body is { service, proto, name } only: no full srvName and no operator-supplied record set is accepted, so the next real resolution rebuilds the entry and an operator (or anyone inducing one) cannot pin delivery to a chosen host:port. service/proto may carry the leading underscore or not, case is folded, and a trailing dot on name is stripped (buildSrvName normalization); any missing, empty, or non-string field is a 400, and an illegal label is a 400 with buildSrvName's wording. 404 { error: \"srv discovery is not configured\" } when the retry.srvDiscovery opt-in was never configured (the same phrase and undefined signal as WR-678/711). Answers { srvName, evicted, hosts } with the normalized SRV name, whether a cached entry was actually dropped, and the post-evict cached-name count -- an unknown service answers 200 evicted false and creates no row -- and audits srv_discovery_evicted with srvName, evicted, hosts, and the operator keyId, including no-ops, so a manual single-service eviction stays distinguishable from natural TTL expiry and from the WR-711 full clear. The lookups/cacheHits/resolverCalls/resolverFailures counters are retained (clear() semantics); the next srv+ delivery attempt for the evicted service re-resolves on demand -- there is no forced re-resolution trigger -- and every other service keeps its cached set. The dns-cache (WR-704) and doh-cache (WR-706) layers are untouched, and ttlMs / maxEntries / resolve stay construction-time configuration.",
    okDescription:
      "`{ srvName, evicted, hosts }` -- the normalized SRV name, whether its cached record set was dropped (false for an unknown service, a no-op), and the post-evict cached-name count, or 404 when SRV discovery is not configured.",
    requestBody: {
      description: "The one service whose cached SRV record set is evicted.",
      required: ["service", "proto", "name"],
      properties: {
        service: {
          type: "string",
          description:
            "SRV service label, with or without the leading underscore (e.g. \"events\" or \"_events\").",
        },
        proto: {
          type: "string",
          description:
            "SRV protocol label, with or without the leading underscore (e.g. \"tcp\" or \"_tcp\").",
        },
        name: {
          type: "string",
          description:
            "Service name the SRV records hang under (e.g. \"example.com\"; a trailing dot is stripped).",
        },
      },
    },
  },
  {
    path: "/queue-depth-breach-stats",
    pattern: exact("/queue-depth-breach-stats"),
    methods: ["GET"],
    summary: "Queue-depth breach episode counter rows by endpoint",
    description:
      "WR-681: the per-endpoint cumulative queue-depth breach episode counter rows (the rows RetryQueue.getQueueDepthBreachStats() returns -- one per endpoint that has actually breached its configured threshold, in first-seen order, each { endpoint, breaches }), returned directly as a JSON array with no wrapper; no query parameters; 404 { error: \"queue-depth alerting is not configured\" } when queue-depth alerting was never configured (the accessor returns undefined then -- the same wording as the reviseQueueDepthBreachCallback unconfigured error), while a configured relay with no breach yet answers 200 [], never null; until now the counts were visible only as the relay_queue_depth_breach_total counter in the Prometheus text of GET /metrics, and GET /queue-depth-stats (WR-635) carries only endpoints with a live queued delivery, so an endpoint that breached and then drained left no JSON trace out of process; endpoint and count only -- no threshold config and no payload material is returned, reading triggers no depth evaluation or callback, and thresholds cannot be revised over this route; read-only, no audit event.",
    okDescription:
      "JSON array of queue-depth breach counter rows (endpoint, breaches).",
  },
  {
    path: "/latency-histogram-stats",
    pattern: exact("/latency-histogram-stats"),
    methods: ["GET"],
    summary: "Latency histogram rows by tenant and endpoint",
    description:
      "WR-682: the per-(tenant, endpoint) accepted-to-delivered latency histogram rows (the rows RetryQueue.getLatencyHistogramStats() returns -- endpoint, tenant only when set, bucketBounds in seconds without +Inf, cumulative bucketCounts per bound, sum in seconds, count as the +Inf total; a sample above the last bound lands only in count), in tenant-then-endpoint first-seen order, returned directly as a JSON array with no wrapper; no query parameters; 404 { error: \"latency tracking is not configured\" } when latency tracking was never configured (the accessor returns undefined then -- the same wording as GET /latency-config), while a configured relay with no sample yet answers 200 [], never null; until now the histogram was visible only as the relay_delivery_latency_seconds_{bucket,sum,count} series in the Prometheus text of GET /metrics, and GET /latency carries only rolling-window percentiles and SLO attainment, so where samples land against the bucket bounds (and where a histogram alert threshold falls) was not confirmable as JSON; endpoint, tenant, and counts only -- no payload material and no SLO knobs are returned, reading takes no sample and fires no slo_missed, and bucket bounds cannot be revised over this route; read-only, no audit event.",
    okDescription:
      "JSON array of latency histogram rows (endpoint, tenant?, bucketBounds, bucketCounts, sum, count).",
  },
  {
    path: "/canary-rollout-event-stats",
    pattern: exact("/canary-rollout-event-stats"),
    methods: ["GET"],
    summary: "Canary rollout transition counter rows by endpoint, candidate, and event",
    description:
      "WR-683: the cumulative canary rollout transition counter rows (the rows RetryQueue.getCanaryEventStats() returns -- one per (endpoint, candidate, event) triple that has actually transitioned, each { endpoint, candidate, event, count } with event one of canary_step_advanced / canary_rolled_back / canary_promoted, in first-seen order), returned directly as a JSON array with no wrapper; no query parameters; an unconfigured relay -- or a configured one with no transition yet -- answers 200 [], never null and never 404 (the accessor returns [] then, unlike the WR-580 GET /canary-rollout-config per-endpoint read-back, which 404s for an endpoint with no rollout configured -- the asymmetry is the getter's own signal, the same convention as GET /canary-stats); until now the counts were visible only as the relay_canary_rollout_events_total counter in the Prometheus text of GET /metrics, and GET /canary-stats (WR-620) carries only the live state/step/percent table, so how many times each ramp has advanced, rolled back, or promoted since construction -- including across a reviseCanaryRollout experiment restart, which does not reset the counters -- was not confirmable as JSON; endpoint, candidate, event, and count only -- no steps/dwellMs/threshold knobs and no payload material are returned, and reading fires no transition or callback; read-only, no audit event.",
    okDescription:
      "JSON array of canary rollout transition counter rows (endpoint, candidate, event, count).",
  },
  {
    path: "/failover-switch-stats",
    pattern: exact("/failover-switch-stats"),
    methods: ["GET"],
    summary: "Failover switch counter rows by endpoint, from, and to",
    description:
      "WR-684: the cumulative failover switch counter rows (the rows RetryQueue.getFailoverSwitchStats() returns -- one per (endpoint, from, to) edge that has actually switched, each { endpoint, from, to, switches }, in first-seen order), returned directly as a JSON array with no wrapper; no query parameters; an unconfigured relay -- or a configured one with no switch yet -- answers 200 [], never null and never 404 (the accessor returns [] then, the same convention as GET /failover-stats, WR-612); until now the per-edge counts were visible only as the relay_failover_switches_total counter in the Prometheus text of GET /metrics, and GET /failover-stats carries only the live activeTarget table with its per-endpoint switch total, so which from-to edge the switches happened on -- flapping between two targets, a manual resetFailover failback as its own standby-to-primary row, which standby of several actually takes traffic -- was not confirmable as JSON; the counts are cumulative since construction and a reviseFailover threshold retune does not reset them; endpoint, from, to, and switches only -- no failureThreshold/autoFailback/failbackIntervalMs knobs and no payload material are returned, and reading fires no switch or callback; read-only, no audit event.",
    okDescription:
      "JSON array of failover switch counter rows (endpoint, from, to, switches).",
  },
  {
    path: "/circuit-blocked-stats",
    pattern: exact("/circuit-blocked-stats"),
    methods: ["GET"],
    summary: "Circuit-blocked parked-attempt counter rows by tenant and endpoint",
    description:
      "WR-685: the cumulative circuit-parked attempt counter rows (the rows RetryQueue.getCircuitBlockedStats() returns -- one per (tenant, endpoint) pair that has actually parked, each { endpoint, tenant?, blocked } with tenant only when set, in first-seen order), returned directly as a JSON array with no wrapper; no query parameters; an unconfigured relay -- or a configured one where nothing has parked yet -- answers 200 [], never null and never 404 (the accessor returns [] then, the same convention as GET /circuit-stats, WR-614); until now the parked volume existed only as the in-process circuitBlockedCount() scalar -- no Prometheus series carries it, and GET /circuit-stats carries only the live breaker state table (state, consecutiveFailures, trips, errorRate), so how many attempts a downstream outage actually held back, and which tenant bore them, was not confirmable out of process; the rows sum to circuitBlockedCount(), count half-open probe-slot refusals as well as open-circuit parks, and are cumulative since construction -- circuit recovery and threshold retunes do not reset them; endpoint, tenant, and blocked only -- no failureThreshold/cooldownMs/half-open knobs and no payload material are returned, and reading parks, probes, and fires nothing; read-only, no audit event.",
    okDescription:
      "JSON array of circuit-blocked counter rows (endpoint, tenant when set, blocked).",
  },
  {
    path: "/watermarks",
    pattern: exact("/watermarks"),
    methods: ["GET"],
    summary: "Per-endpoint delivery watermark snapshot",
    description:
      "WR-185: one row per endpoint with the highest assigned ingress seq, the max consecutive delivered seq (watermark), and lag = ingressSeq - watermark — admissions the downstream has not yet confirmed. 404 when the watermark is not configured (without leaking its existence to unauthenticated callers — the operator guard runs first).",
    okDescription: "JSON array of per-endpoint watermark rows.",
  },
  {
    path: "/health/summary",
    pattern: exact("/health/summary"),
    methods: ["GET"],
    summary: "Operator health dashboard",
    description:
      "WR-87: one human-readable aggregate over the relay's health signals — per-endpoint circuit state and consecutive-failure streaks, quota exhaustion, downstream probe state, global retry-budget headroom, and the top-N tenants by delivery volume. Pure read aggregation with zero write impact.",
    okDescription: "JSON health summary object.",
  },
  {
    path: "/events",
    pattern: exact("/events"),
    methods: ["GET"],
    summary: "Live delivery-event stream (SSE)",
    description:
      "WR-16: `text/event-stream` of delivery lifecycle events (`delivered` / `retrying` / `dead_letter`) as they happen, with periodic `: ping` heartbeats. Slow consumers (buffer > 1MiB) are disconnected.",
    okDescription: "Server-sent event stream; each event is a JSON delivery event.",
  },
  {
    path: "/events/audit",
    pattern: exact("/events/audit"),
    methods: ["GET"],
    summary: "Live audit-event stream (SSE)",
    description:
      "WR-186: `text/event-stream` of operator audit events as they are appended — `endpoint_paused` / `endpoint_resumed`, `endpoint_config_updated`, `circuit_open` / `circuit_closed`, `failover_switched`, `dead_letter_auto_replay`, and every other audit line — emitted as `event: audit` JSON frames with periodic `: ping` heartbeats. In-memory live subscription (orthogonal to the WR-90 audit webhook sink, which tails the file). Slow consumers (buffer > 1MiB) are disconnected. No replay: a `Last-Event-ID` header answers 210 `events_gone` — rebuild from `GET /audit` instead of silently missing events.",
    okDescription: "Server-sent event stream; each event is a JSON audit line.",
  },
  {
    path: "/events/archive",
    pattern: exact("/events/archive"),
    methods: ["GET"],
    summary: "Query the persistent delivery-event archive",
    description:
      "WR-55: queryable history of past delivery events. 404 when the archive is not configured (without leaking its existence to unauthenticated callers — the operator guard runs first).",
    okDescription: "JSON array of archived delivery events.",
    queryParams: [
      {
        name: "event",
        type: "string",
        description: "Filter to one event kind.",
        enum: ["delivered", "retrying", "dead_letter"],
      },
      { name: "since", type: "string", description: "ISO-8601 lower bound (inclusive)." },
      { name: "until", type: "string", description: "ISO-8601 upper bound (inclusive)." },
      {
        name: "endpoint",
        type: "string",
        description: "Exact match on the event's target URL (no substring matching).",
      },
    ],
  },
  {
    path: "/metrics",
    pattern: exact("/metrics"),
    methods: ["GET"],
    summary: "Prometheus metrics exposition",
    description:
      "Hand-rolled Prometheus 0.0.4 exposition (zero dependencies): per-endpoint delivered/failed/retried/dead_letter counters, circuit state, latency histograms, mesh counters, and every other subsystem's series. Served as `text/plain; version=0.0.4`.",
    okDescription: "Prometheus text exposition.",
  },
  {
    path: "/config/endpoint",
    pattern: exact("/config/endpoint"),
    methods: ["POST"],
    summary: "Hot-reload one endpoint's runtime config",
    description:
      "WR-32: update concurrency caps, breaker thresholds, quotas, and backoff parameters for one endpoint at runtime. The patch is validated before anything is applied — a 400 always means “nothing changed”. Applied changes are audited as `endpoint_config_updated`.",
    okDescription: "`{ endpoint, tenant?, changes }`.",
    requestBody: {
      description: "`endpoint` selects the target; every other field is a config patch.",
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "Target URL of the endpoint to reconfigure." },
        tenant: { type: "string", description: "Scope the patch to this tenant's instance." },
      },
    },
  },
  {
    path: "/config/snapshot",
    pattern: exact("/config/snapshot"),
    methods: ["GET", "POST"],
    summary: "Declarative config snapshot export/apply",
    description:
      "WR-88: `GET` exports the current declarative config (`{ snapshot }`, read scope); `POST` applies a snapshot (`{ snapshot, dryRun? }`, admin scope) item by item through the imperative setter, rolling back to the pre-apply state on any mid-apply failure. Secret-bearing inventory refuses the whole apply fail-closed when it diverged; snapshots carry identifiers only, never key bytes.",
    okDescription:
      "GET: `{ snapshot }`. POST: the apply result, or `{ dryRun: true, plan }` for a dry run.",
    requestBody: {
      description: "POST body. `snapshot` is required; `dryRun` previews without mutating.",
      required: ["snapshot"],
      properties: {
        snapshot: { type: "object", description: "Declarative config snapshot (see GET shape)." },
        dryRun: { type: "boolean", description: "Return the apply plan without mutating anything." },
      },
    },
  },
  {
    path: "/config/version-sunset",
    pattern: exact("/config/version-sunset"),
    methods: ["GET", "POST"],
    summary: "Inspect / hot-update per-version sunsets",
    description:
      "WR-144: `GET` returns every version route's effective sunset (`{ prefix, version, sunsetAt, source }`, read scope); `POST` sets or clears one version's sunset (`{ prefix, sunsetAt }` — epoch-ms, ISO-8601 string, or `null` to clear; admin scope) with immediate effect and no restart. Changes are audited as `version_sunset_updated`. A sunset version's intakes answer `410 Gone` with the RFC 8594 `Sunset` header and are audited as `rejected` with reason `version_sunset`.",
    okDescription: "GET: `{ sunsets }`. POST: `{ prefix, version, sunsetAt }`.",
    requestBody: {
      description: "POST body. `sunsetAt` is required: epoch-ms, ISO-8601 string, or `null` to clear.",
      required: ["prefix", "sunsetAt"],
      properties: {
        prefix: { type: "string", description: "Version route prefix, e.g. \"/v1\"." },
        sunsetAt: { type: "string", description: "Epoch-ms or ISO-8601 moment, or null to clear." },
      },
    },
  },
  {
    path: "/routing/rules",
    pattern: exact("/routing/rules"),
    methods: ["GET", "POST"],
    summary: "Content-based routing rules",
    description:
      "WR-84: `GET` lists the live content-routing table (`{ rules, defaultTargetUrl }`, read scope); `POST` replaces it wholesale (`{ rules: [...], defaultTargetUrl? }`, admin scope). A 400 always means “nothing changed”; a successful replacement is audited as `routing_rules_updated`.",
    okDescription: "`{ rules, defaultTargetUrl? }`.",
    requestBody: {
      description: "POST body: the replacement rule table.",
      required: ["rules"],
      properties: {
        rules: {
          type: "array",
          items: { type: "object" },
          description: "Content-route rules (validated before the swap).",
        },
        defaultTargetUrl: { type: "string", description: "Fallback target when no rule matches." },
      },
    },
  },
  {
    path: "/endpoints/pause",
    pattern: exact("/endpoints/pause"),
    methods: ["POST"],
    summary: "Pause an endpoint",
    description:
      "WR-50: park an endpoint's deliveries — queued items stay queued, new events park, nothing is attempted, budgeted, or dead-lettered. Unknown endpoints are a fail-closed 404 (pausing a typo must be loud). Audited as `endpoint_paused`.",
    okDescription: "`{ endpoint, paused: true }`.",
    requestBody: {
      description: "Names the endpoint to pause.",
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "Target URL of the endpoint to pause." },
      },
    },
  },
  {
    path: "/endpoints/resume",
    pattern: exact("/endpoints/resume"),
    methods: ["POST"],
    summary: "Resume an endpoint",
    description:
      "WR-50: re-arm a paused endpoint's deliveries with their remaining delays. Audited as `endpoint_resumed`.",
    okDescription: "`{ endpoint, paused: false }`.",
    requestBody: {
      description: "Names the endpoint to resume.",
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "Target URL of the endpoint to resume." },
      },
    },
  },
  {
    path: "/endpoints/enable",
    pattern: exact("/endpoints/enable"),
    methods: ["POST"],
    summary: "Re-enable an auto-disabled endpoint",
    description:
      "WR-150: clear an endpoint's auto-disable gate and reset its failure streak — queued deliveries dispatch normally again. Does not touch the pause set (orthogonal states). Unknown endpoints are a fail-closed 404. Audited as `endpoint_enabled`.",
    okDescription: "`{ endpoint, disabled: false, wasDisabled }`.",
    requestBody: {
      description: "Names the endpoint to re-enable.",
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "Target URL of the endpoint to re-enable." },
      },
    },
  },
  {
    path: "/endpoints/bulk-enable",
    pattern: exact("/endpoints/bulk-enable"),
    methods: ["POST"],
    summary: "Bulk re-enable auto-disabled endpoints",
    description:
      "WR-230: apply the WR-150 `enableEndpoint` move to each listed endpoint — clear its auto-disable gate and reset its failure streak. Does not touch the pause set (orthogonal states). The list is deduplicated and validated whole before anything moves (a malformed or empty list answers 400, nothing changed); unknown endpoints are reported per row as `{ endpoint, ok: false, error: \"unknown endpoint\" }` instead of aborting the batch. Each processed endpoint is audited as `endpoint_enabled` on a real transition, like the single route.",
    okDescription: "`{ results: [{ endpoint, ok, error? }] }`, one row per deduplicated endpoint.",
    requestBody: {
      description: "Lists the endpoints to re-enable.",
      required: ["endpoints"],
      properties: {
        endpoints: {
          type: "array",
          items: { type: "string" },
          description: "Target URLs to re-enable; duplicates collapse to the first occurrence.",
        },
      },
    },
  },
  {
    path: "/endpoints/bulk-disable",
    pattern: exact("/endpoints/bulk-disable"),
    methods: ["POST"],
    summary: "Bulk stop endpoints",
    description:
      "WR-230: apply the WR-50 `pauseEndpoint` move to each listed endpoint — park its deliveries (queued items stay queued, new events park, nothing is attempted). The manual stop is orthogonal to the WR-150 auto-disable trip and the WR-100 stale-endpoint sweep, neither of which is cleared or fired here. The list is deduplicated and validated whole before anything moves (a malformed or empty list answers 400, nothing changed); unknown endpoints are reported per row as `{ endpoint, ok: false, error: \"unknown endpoint\" }` instead of aborting the batch. Each processed endpoint is audited as `endpoint_paused` on a real transition, like the single route. Resume with `POST /endpoints/resume`.",
    okDescription: "`{ results: [{ endpoint, ok, error? }] }`, one row per deduplicated endpoint.",
    requestBody: {
      description: "Lists the endpoints to stop.",
      required: ["endpoints"],
      properties: {
        endpoints: {
          type: "array",
          items: { type: "string" },
          description: "Target URLs to stop; duplicates collapse to the first occurrence.",
        },
      },
    },
  },
  {
    path: "/endpoints/bulk-delete",
    pattern: exact("/endpoints/bulk-delete"),
    methods: ["POST"],
    summary: "Bulk delete endpoints",
    description:
      "WR-239: delete each listed endpoint through the WR-114 single-delete semantics, one at a time — the registry record is found by targetUrl, the endpoint is drained first (the same bounded in-flight wait as `DELETE /endpoints/{id}`; a drain timeout fails just that row, never the batch), then the record is removed, its deliver-policy overrides are cleared, and the same audit event as the single route is appended (`endpoint_config_updated` with operation `deleted`). The list is deduplicated and validated whole before anything moves (a malformed or empty list answers 400, nothing changed); endpoints with no registry record — including static startup endpoints, which cannot be removed at runtime — are reported per row as `{ endpoint, ok: false, error: \"unknown endpoint\" }` instead of aborting the batch. Unlike the single route there is no `force` flag: a row whose drain times out must be retried after its deliveries settle.",
    okDescription: "`{ results: [{ endpoint, ok, error? }] }`, one row per deduplicated endpoint.",
    requestBody: {
      description: "Lists the endpoints to delete.",
      required: ["endpoints"],
      properties: {
        endpoints: {
          type: "array",
          items: { type: "string" },
          description: "Target URLs to delete; duplicates collapse to the first occurrence.",
        },
      },
    },
  },
  {
    path: "/endpoints/bulk-resume",
    pattern: exact("/endpoints/bulk-resume"),
    methods: ["POST"],
    summary: "Bulk resume paused endpoints",
    description:
      "WR-240: apply the WR-50 `resumeEndpoint` move to each listed endpoint — clear its pause set entry and re-arm parked items with their remaining delays (attempt counts untouched). A real transition is audited as `endpoint_resumed`, like the single route; resuming a non-paused endpoint is an idempotent success row. Orthogonal to WR-230 bulk-enable (which clears the auto-disable gate, not the pause set) and to WR-239 bulk-delete. The list is deduplicated and validated whole before anything moves (a malformed or empty list answers 400, nothing changed); unknown endpoints are reported per row as `{ endpoint, ok: false, error: \\\"unknown endpoint\\\" }` instead of aborting the batch.",
    okDescription: "`{ results: [{ endpoint, ok, error? }] }`, one row per deduplicated endpoint.",
    requestBody: {
      description: "Lists the endpoints to resume.",
      required: ["endpoints"],
      properties: {
        endpoints: {
          type: "array",
          items: { type: "string" },
          description: "Target URLs to resume; duplicates collapse to the first occurrence.",
        },
      },
    },
  },
  {
    path: "/endpoints",
    pattern: exact("/endpoints"),
    methods: ["GET", "POST"],
    summary: "Endpoint registry: list / register endpoints",
    description:
      "WR-114: `GET` lists the dynamic endpoint registry (`{ endpoints }`, metadata only — no secrets, read scope); `POST` registers a new endpoint (`{ targetUrl, verifier?, circuitBreaker?, quota?, maxConcurrentPerEndpoint?, proxy?, tlsPins?, ordered?, id? }`, admin scope). The body is fully validated before anything is stored — a 400 always means “nothing changed”. Deliver-policy fields apply through the WR-32 hot-reload path and are audited as `endpoint_config_updated`; `ordered` is startup-only and rejected at runtime.",
    okDescription:
      "GET: `{ endpoints: [...] }`. POST: 201 `{ id, targetUrl, endpoint }` (metadata, no secrets).",
    requestBody: {
      description: "The endpoint config to register. `targetUrl` is required; `id` defaults to it.",
      required: ["targetUrl"],
      properties: {
        id: { type: "string", description: "Registry id; defaults to targetUrl. `pause`/`resume`/`dry-run` are reserved." },
        targetUrl: { type: "string", description: "Downstream URL (http:/https:/ws:/wss:)." },
        verifier: { type: "object", description: "Per-endpoint outbound signing override ({ secret, keyId? })." },
        circuitBreaker: { type: "object", description: "Per-endpoint circuit-breaker thresholds (requires the breaker enabled)." },
        quota: { type: "object", description: "Per-endpoint quota limit (requires quota enabled)." },
        maxConcurrentPerEndpoint: { type: "number", description: "Per-endpoint concurrency limit: positive integer or Infinity." },
        proxy: { type: "string", description: "Per-endpoint outbound proxy URL (plain HTTP only)." },
        tlsPins: { type: "array", items: { type: "string" }, description: "Per-endpoint SPKI pin whitelist." },
        ordered: { type: "object", description: "Per-endpoint ordered delivery. Startup-only: rejected at runtime." },
      },
    },
  },
  {
    path: "/endpoints/dry-run",
    pattern: exact("/endpoints/dry-run"),
    methods: ["POST"],
    summary: "Toggle per-endpoint delivery dry-run drill mode",
    description:
      "WR-145: install or remove one endpoint's drill config (`{ endpoint, enabled, canned? }`, admin scope). A drill dispatch walks the intake-to-dispatch pipeline but answers with a canned response (`status`/`body`/`delayMs`) instead of a physical outbound request — and never writes the circuit breaker, the dead-letter queue, the retry budget, or quotas. Audited as `endpoint_dry_run_enabled` / `endpoint_dry_run_disabled`. A 400 always means “nothing changed”.",
    okDescription: "`{ endpoint, dryRun, canned? }`.",
    requestBody: {
      description: "`enabled: true` installs/replaces the drill config; `false` removes it.",
      required: ["endpoint", "enabled"],
      properties: {
        endpoint: { type: "string", description: "Target URL of the endpoint to drill." },
        enabled: { type: "boolean", description: "Install (true) or remove (false) the drill config." },
        canned: { type: "object", description: "Canned response `{ status, body?, delayMs? }`; defaults to `{ status: 200 }`." },
      },
    },
  },
  {
    path: "/endpoints/{id}",
    pattern: /^\/endpoints\/(?!pause$|resume$|enable$|bulk-enable$|bulk-disable$|bulk-delete$|bulk-resume$|dry-run$)(.+)$/,
    methods: ["PUT", "DELETE"],
    summary: "Endpoint registry: update / delete one endpoint",
    description:
      "WR-114: `PUT` replaces one endpoint's config fields (admin scope) — the merged config is validated before anything is swapped, deliver-policy fields re-apply through the WR-32 hot-reload path (in-flight deliveries keep the config they started with), and the change is audited as `endpoint_config_updated`. `ordered` cannot change at runtime (400). `DELETE` removes the endpoint (admin scope): without `force` it first drains in-flight deliveries (409 with the remaining count when the drain times out); `?force=true` (or body `{ force: true }`) skips the drain. Unknown ids are a fail-closed 404.",
    okDescription:
      "PUT: 200 `{ id, targetUrl, endpoint, changes }`. DELETE: 200 `{ id, deleted: true, drained, waitedMs }`.",
    pathParams: [{ name: "id", description: "Registry id (defaults to the endpoint's targetUrl)." }],
    queryParams: [
      {
        name: "force",
        type: "boolean",
        description: "DELETE: skip the in-flight drain and remove immediately.",
      },
    ],
    requestBody: {
      description: "PUT body: the config fields to change. DELETE body: optional `{ force }`.",
      required: [],
      properties: {
        targetUrl: { type: "string", description: "New downstream URL (re-keys deliver-policy overrides)." },
        verifier: { type: "object", description: "Per-endpoint outbound signing override ({ secret, keyId? })." },
        circuitBreaker: { type: "object", description: "Per-endpoint circuit-breaker thresholds." },
        quota: { type: "object", description: "Per-endpoint quota limit." },
        maxConcurrentPerEndpoint: { type: "number", description: "Per-endpoint concurrency limit." },
        proxy: { type: "string", description: "Per-endpoint outbound proxy URL." },
        tlsPins: { type: "array", items: { type: "string" }, description: "Per-endpoint SPKI pin whitelist." },
        force: { type: "boolean", description: "DELETE: skip the in-flight drain." },
      },
    },
  },
  {
    path: "/scheduled",
    pattern: exact("/scheduled"),
    methods: ["GET"],
    summary: "List pending scheduled deliveries",
    description:
      "WR-57: pending scheduled deliveries — operator metadata only (id, targetUrl, deliverAt, traceId, tenant, priority). Payloads are never exposed. Recurring cron schedules are included with `recurring: true` plus `cron` / `nextAt` / `paused`.",
    okDescription: "JSON array of scheduled-delivery metadata objects.",
  },
  {
    path: "/scheduled/{id}/{action}",
    pattern: /^\/scheduled\/([^/]+)\/(pause|resume|cancel)$/,
    methods: ["POST"],
    summary: "Pause or resume a recurring schedule, or cancel a parked delivery",
    description:
      "WR-80: pause/resume a recurring cron schedule. Pausing stops occurrence generation (already-generated deliveries are unaffected); resuming computes the next occurrence from now — missed cycles are skipped, never backfilled. WR-688: cancel drops one parked one-shot deliver_at delivery (the operator action behind queue.cancelScheduled(id)) so a mis-scheduled or upstream-revoked delivery never fires; cancel acts only on a currently parked one-shot row — a recurring schedule id, an already-fired id, and an unknown id are all a fail-closed 404 (stopping a recurring plan itself stays pause, and a generated occurrence is already in the normal delivery path). Unknown ids are a fail-closed 404; real transitions are audited (`schedule_paused` / `schedule_resumed` / `scheduled_cancelled`), failed ones are not.",
    okDescription: "`{ id, paused }` for pause/resume; `{ id, canceled: true }` for cancel.",
    pathParams: [
      { name: "id", description: "The schedule id (pause/resume) or parked delivery id (cancel)." },
      {
        name: "action",
        description: "The transition to apply.",
        enum: ["pause", "resume", "cancel"],
      },
    ],
  },
  {
    path: "/deliveries/{traceId}",
    pattern: /^\/deliveries\/([^/]+)$/,
    methods: ["GET"],
    summary: "Per-trace delivery lifecycle snapshot",
    description:
      "WR-43: aggregate the audit trail for one trace id into `{ state, timeline, attempts, lastError, latencyMs, retry trajectory, replay records }`. 404 for an unknown trace id.",
    okDescription: "JSON delivery-lifecycle snapshot.",
    pathParams: [{ name: "traceId", description: "The end-to-end trace id." }],
  },
  {
    path: "/bans",
    pattern: exact("/bans"),
    methods: ["GET"],
    summary: "List active fail2ban sender-IP bans",
    description:
      "WR-182: the currently active inbound auth-failure IP bans — sender IP, ban start/expiry (ISO-8601), and the consecutive-failure count that armed each ban. Empty when nothing is banned; the route 404s when fail2ban is not configured (fail closed, like the unconfigured event archive).",
    okDescription: "JSON array of `{ ip, bannedAt, expiresAt, consecutiveFailures }`.",
  },
  {
    path: "/bans/{ip}/unban",
    pattern: /^\/bans\/(.+)\/unban$/,
    methods: ["POST"],
    summary: "Lift a fail2ban sender-IP ban early",
    description:
      "WR-182: remove one sender IP's ban before it expires (admin scope). The IP's consecutive-failure counter is reset too — an operator unban is an explicit judgment that the ban was wrong or the sender fixed itself, so the IP starts from a clean slate. Audited as `ip_unbanned`. `{ ip, unbanned }` (`unbanned: false` when the IP was not banned); 404 when fail2ban is not configured.",
    okDescription: "`{ ip, unbanned: true }` on a lifted ban, `{ ip, unbanned: false }` when the IP was not banned.",
    pathParams: [
      {
        name: "ip",
        description:
          "The banned sender IP (URL-decode applies; an IPv6 literal's colons are legal in the path segment).",
      },
    ],
  },
  {
    path: "/openapi.json",
    pattern: exact("/openapi.json"),
    methods: ["GET"],
    summary: "OpenAPI 3.1 document for this operator API",
    description:
      "WR-111: the machine-readable operator API surface, generated from the route registry — the same registry the server's 404/405 dispatch reads, so the document cannot drift from the live routes. Same operator authentication as every other operator endpoint (fail-closed 404 without an operator credential).",
    okDescription: "The OpenAPI 3.1.0 document as JSON.",
  },
];

/** The route whose pattern accepts this pathname, regardless of method. */
export function findOperatorRoute(pathname: string): OperatorRoute | undefined {
  return OPERATOR_ROUTES.find((route) => route.pattern.test(pathname));
}

/** The route for this (pathname, method) pair — `undefined` means 404 or 405. */
export function matchOperatorRoute(
  pathname: string,
  method: string
): OperatorRoute | undefined {
  const route = findOperatorRoute(pathname);
  if (route === undefined) return undefined;
  return (route.methods as string[]).includes(method) ? route : undefined;
}

/** The operator scope a method needs: GET is read-only, mutating methods need `admin` (WR-82). */
export function requiredScopeForMethod(method: OperatorHttpMethod): "read" | "admin" {
  return method === "GET" ? "read" : "admin";
}

function schemaForParam(param: OperatorRouteQueryParam): Record<string, unknown> {
  const schema: Record<string, unknown> = { type: param.type };
  if (param.enum !== undefined) schema.enum = param.enum;
  return schema;
}

/**
 * Generate the OpenAPI 3.1.0 document for the operator API from the
 * registry. Deterministic: the same registry always renders the same
 * document (field order follows declaration order).
 */
export function buildOpenApiDocument(): Record<string, unknown> {
  const paths: Record<string, unknown> = {};
  for (const route of OPERATOR_ROUTES) {
    const pathItem: Record<string, unknown> = {};
    for (const method of route.methods) {
      const scope = requiredScopeForMethod(method);
      const parameters: Record<string, unknown>[] = [];
      for (const p of route.pathParams ?? []) {
        parameters.push({
          name: p.name,
          in: "path",
          required: true,
          description: p.description,
          ...(p.enum !== undefined ? { schema: { type: "string", enum: p.enum } } : { schema: { type: "string" } }),
        });
      }
      for (const q of route.queryParams ?? []) {
        const description =
          q.note !== undefined ? `${q.description} ${q.note}` : q.description;
        parameters.push({
          name: q.name,
          in: "query",
          required: false,
          description,
          schema: schemaForParam(q),
        });
      }
      const operation: Record<string, unknown> = {
        summary: route.summary,
        description: `${route.description}\n\nRequired operator scope: \`${scope}\`.`,
        "x-required-scope": scope,
        ...(parameters.length > 0 ? { parameters } : {}),
        ...(route.requestBody !== undefined
          ? {
              requestBody: {
                required: true,
                description: route.requestBody.description,
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: route.requestBody.required,
                      properties: Object.fromEntries(
                        Object.entries(route.requestBody.properties).map(([name, prop]) => [
                          name,
                          {
                            type: prop.type,
                            description: prop.description,
                            ...(prop.items !== undefined ? { items: prop.items } : {}),
                            ...(prop.enum !== undefined ? { enum: prop.enum } : {}),
                          },
                        ])
                      ),
                    },
                  },
                },
              },
            }
          : {}),
        responses: {
          "200": { description: route.okDescription },
          "400": { description: "Malformed request (bad query params or JSON body)." },
          "401": { description: "Missing bearer token where the route needs one (mTLS gates)." },
          "403": { description: "Bad bearer token, or the key's scopes do not cover this operation." },
          "404": {
            description:
              "No operator credential is configured (fail-closed); unknown path or id.",
          },
          "405": { description: "Method not allowed for this path." },
        },
        security: [{ operatorToken: [] as string[] }],
      };
      pathItem[method.toLowerCase()] = operation;
    }
    paths[route.path] = pathItem;
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "webhook-relay-ts operator API",
      // Matches package.json; bump together with the package version.
      version: "0.1.0",
      description:
        "Operator control plane for webhook-relay-ts: dead letters, audit, observability, replay control, and runtime configuration. " +
        "Every route requires the operator bearer token (`operatorToken` or an `operatorKeys` ring entry); " +
        "the plane answers 404 when no operator credential is configured. " +
        "Generated from the server's own route registry (WR-111), so this document cannot drift from the live dispatch.",
    },
    paths,
    components: {
      securitySchemes: {
        operatorToken: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "opaque",
          description:
            "The configured `operatorToken`, or any `operatorKeys` ring entry's key, as an HTTP Bearer token. " +
            "GET operations need the `read` scope, POST operations need `admin` (WR-82); the legacy single token carries full `admin` semantics.",
        },
      },
    },
    security: [{ operatorToken: [] as string[] }],
  };
}
