import {
  DeadLetterAutoReplayer,
  type AutoReplayOptions,
  type AutoReplayScheduleConfig,
  type AutoReplayScheduleRevision,
  type DeadLetterAutoReplayAuditEvent,
} from "./autoreplay.ts";
import {
  DeadLetterRetentionSweeper,
  resolveRetentionTtl,
  type DeadLetterPurgeResult,
  type DeadLetterPurgedEvent,
  type DeadLetterRetentionOptions,
  type DeadLetterRetentionOwner,
  type DeadLetterRetentionRevision,
  type DeadLetterRetentionSnapshot,
} from "./deadletter-retention.ts";
import {
  StalePauseSweeper,
  resolveStaleAfterMs,
  MS_PER_DAY,
  type StaleEndpointPausedEvent,
  type StalePauseConfig,
  type StalePauseOptions,
  type StalePauseOwner,
  type StalePauseRevision,
  type StalePauseSweepResult,
} from "./stale-pause.ts";
import { EndpointCircuitBreaker, resolveCircuitBreakerOptions, resolveCircuitProbe, resolveCircuitProbeOptions, resolveCircuitThresholds, type CircuitBreakerOptions, type CircuitProbeRevision, type CircuitState, type CircuitStats, type CircuitThresholdPatch, type ResolvedCircuitProbe, type ResolvedCircuitThresholds } from "./circuit.ts";
import {
  EndpointBulkheads,
  BulkheadRejectedError,
  assertBulkheadOptions,
  type BulkheadOptions,
  type BulkheadRejection,
  type BulkheadRejectionReason,
  type BulkheadRevision,
  type BulkheadRevisionSnapshot,
  type BulkheadStats,
} from "./bulkhead.ts";
export type { BulkheadRevision, BulkheadRevisionSnapshot } from "./bulkhead.ts";
import {
  EndpointAutoDisable,
  type DisableFailureOutcome,
  type EndpointAutoDisableOptions,
  type EndpointAutoDisableRevision,
  type EndpointDisableStatsRow,
} from "./endpoint-disable.ts";
import {
  QueueDepthAlert,
  type QueueDepthAlertOptions,
  type QueueDepthBreachInfo,
  type QueueDepthStatsRow,
} from "./queue-depth.ts";
import { OtelTracer, type OtelTracingOptions, type OtelTracingStats } from "./otel-tracing.ts";
import {
  SlowStartController,
  assertSlowStartOptions,
  type SlowStartConfig,
  type SlowStartOptions,
  type SlowStartEndpointStats,
  type SlowStartRevision,
} from "./slowstart.ts";
import {
  ReplayIdempotencyGuard,
  assertReplayIdempotencyValues,
  DEFAULT_REPLAY_IDEMPOTENCY_MAX_ENTRIES,
  DEFAULT_REPLAY_IDEMPOTENCY_WINDOW_MS,
  type ReplayIdempotencyConfig,
  type ReplayIdempotencyOptions,
  type ReplayIdempotencyRevision,
  type ReplayIdempotencyStats,
} from "./replay-idempotency.ts";
import {
  DownstreamProber,
  type ProbeAuditEvent,
  type ProbeConfig,
  type ProbeEndpointsRevision,
  type ProbeEndpointStats,
  type ProbeOptions,
  type ProbeRevision,
} from "./downstream-probe.ts";
import {
  clusterDeadLetters,
  topClusters,
  type DeadLetterCluster,
} from "./deadletter-cluster.ts";
import {
  ErrorBudgetMonitor,
  errorBudgetBurnAuditEvent,
  resolveErrorBudgetOptions,
  type BurnRateAlertInfo,
  type ErrorBudgetBurnAuditEvent,
  type ErrorBudgetConfig,
  type ErrorBudgetOptions,
  type ErrorBudgetRevision,
  type ErrorBudgetStatsRow,
  type ResolvedErrorBudgetOptions,
} from "./error-budget.ts";
import type { EncryptedPayload, PayloadEncryptor } from "./encrypt.ts";
import type { FieldMask } from "./masking.ts";
import {
  HttpDeliveryError,
  classifyFailure,
  parseRetryAfterMs,
  type ClassifiedFailure,
  type FailureClass,
} from "./failure.ts";
import { OcspError } from "./ocsp.ts";
import { OutboundSsrfBlockedError } from "./outbound-ssrf-guard.ts";
import { EgressResidencyBlockedError } from "./egress-residency.ts";
import { PhaseTimeoutError, type PhaseTimeoutPhase } from "./phase-timeouts.ts";
import {
  AssertionFailedError,
  assertValidResponseAssertionRule,
  evaluateResponseAssertionRule,
  isResponseStatusWhitelisted,
  reviseResponseAssertionsMap,
  type AssertionFailureInfo,
  type ResponseAssertionChange,
  type ResponseAssertionRule,
  type ResponseAssertionsRevision,
} from "./response-assertions.ts";
import {
  LatencyTracker,
  type EndpointLatencyStats,
  type LatencyTrackerOptions,
} from "./latency.ts";
import {
  LatencyChangepointDetector,
  LatencyChangepointMonitor,
  type ChangepointOptions,
  type LatencyRegimeChange,
} from "./changepoint.ts";
import {
  SrvDiscovery,
  SrvDiscoveryError,
  type SrvDiscoveryOptions,
  type SrvDiscoveryStats,
} from "./srv-discovery.ts";
import {
  SloRiskPredictor,
  resolveSloRiskOptions,
  type SloRiskConfig,
  type SloRiskInfo,
  type SloRiskObservation,
  type SloRiskOptions,
  type SloRiskRevision,
} from "./slo-risk.ts";
import {
  EndpointHealthTracker,
  assertValidEndpointHealthOptions,
  endpointHealthConfigOf,
  type EndpointDegradedInfo,
  type EndpointHealthConfig,
  type EndpointHealthMetricsInput,
  type EndpointHealthOptions,
  type EndpointHealthRevisedAuditEvent,
  type EndpointHealthRevision,
  type EndpointHealthStatsRow,
  type EndpointRecoveredInfo,
} from "./endpoint-health.ts";
import { EndpointDeliveryWindow, parseDeliveryWindowSpec, type DeliveryWindowListEntry, type DeliveryWindowOptions, type DeliveryWindowSnapshot, type DeliveryWindowStats, type HolidayCalendarConfig, type HolidayCalendarSnapshot, type TimezoneWindowConfig } from "./delivery-window.ts";
import { EndpointMaintenanceWindow, type MaintenanceWindowOptions, type MaintenanceWindowStats } from "./maintenance-window.ts";
export { parseDeliveryWindowSpec, EndpointDeliveryWindow };
export { EndpointMaintenanceWindow };
export type { DeliveryWindowListEntry, DeliveryWindowOptions, DeliveryWindowSnapshot, DeliveryWindowStats, HolidayCalendarConfig, HolidayCalendarSnapshot, TimezoneWindowConfig };
export type { MaintenanceWindowOptions, MaintenanceWindowStats };
import {
  ScheduledDeliveryQueue,
  parseDeliverAtHeader,
  DELIVER_AT_HEADER,
  type ScheduledQueueOptions,
  type ScheduledStats,
  type ScheduledDeliveryInfo,
} from "./scheduled.ts";
export { ScheduledDeliveryQueue, parseDeliverAtHeader, DELIVER_AT_HEADER };
export type { ScheduledQueueOptions, ScheduledStats, ScheduledDeliveryInfo };
import {
  ScheduledDeliveryJournal,
  type ScheduledJournalRecovery,
} from "./scheduled-journal.ts";
export { ScheduledDeliveryJournal };
export type { ScheduledJournalRecovery };
export { CRON_HEADER, parseCronExpression, nextCronOccurrence } from "./cron.ts";
export type { CronExpression } from "./cron.ts";
import {
  ShadowDispatcher,
  type ShadowCallbacksRevision,
  type ShadowDeliveredInfo,
  type ShadowFailedInfo,
  type ShadowTargetConfig,
  type ShadowTargetStats,
  type ShadowTargetsConfig,
} from "./shadow.ts";
export type {
  ShadowCallbacksRevision,
  ShadowDeliveredInfo,
  ShadowFailedInfo,
  ShadowTargetConfig,
  ShadowTargetStats,
  ShadowTargetsConfig,
};
export {
  QuorumFanoutSet,
  assertValidQuorumConfig,
  assertValidQuorumRetentionOptions,
};
export type {
  QuorumAcknowledgedInfo,
  QuorumCallbacksRevision,
  QuorumConfig,
  QuorumDeadTarget,
  QuorumDispatchedInfo,
  QuorumEvictedInfo,
  QuorumFailedInfo,
  QuorumFanoutConfig,
  QuorumFanoutStats,
  QuorumFanoutStatus,
  QuorumMetricsInput,
  QuorumRetention,
  QuorumRetentionRevision,
  QuorumRevision,
  QuorumSatisfiedInfo,
  QuorumTargetDeadLetteredInfo,
};
import { EndpointQuota, type EndpointQuotaSnapshot, type QuotaOptions, type QuotaStats } from "./quota.ts";
export type { EndpointQuotaSnapshot } from "./quota.ts";
import {
  assertValidDeliveryDryRunOptions,
  assertValidEndpointDryRunConfig,
  classifyDryRunStatus,
  normalizeEndpointDryRunConfig,
  type DeliveryDryRunOptions,
  type DryRunDeliveryEvent,
  type DryRunOutcome,
  type EndpointDryRunConfig,
  type NormalizedDryRunConfig,
} from "./delivery-dryrun.ts";
import {
  TenantBudgetEnforcer,
  type TenantBudgetAuditEvent,
  type TenantBudgetConfig,
  type TenantBudgetOptions,
  type TenantBudgetStatsRow,
} from "./budget.ts";
import { DEFAULT_TENANT } from "./usage.ts";
import {
  OrderedTracker,
  assertValidMaxHeadOfLineHoldMs,
  assertValidOrderedConfig,
  resolveOrderedClock,
  resolveOrderedConfig,
  type OrderedAuditEvent,
  type OrderedEndpointStats,
  type OrderedModeOptions,
  type OrderedRevision,
  type ResolvedOrderedConfig,
} from "./ordered.ts";
import { ReplayEgressGate, type ReplayEgressConfig, type ReplayEgressOptions, type ReplayEgressRevision, DEFAULT_REPLAY_EGRESS_RPS } from "./replay-egress.ts";
import {
  ReplayApprovalStore,
  ReplayApprovalError,
  type ReplayApprovalOptions,
  type ReplayApprovalScope,
} from "./replay-approval.ts";
import {
  EndpointDependencyGraph,
  type EndpointDependencyOptions,
} from "./endpoint-dependencies.ts";
import { RetryBudget, type EndpointRetryBudgetSnapshot, type RetryBudgetOptions } from "./retry-budget.ts";
import {
  TenantRetryBudget,
  DEFAULT_TENANT_RETRY_BUDGET_PER_MINUTE,
  type TenantRetryBudgetOptions,
} from "./tenant-retry-budget.ts";
import {
  RetryPolicyRegistry,
  assertValidRetryPolicy,
  type NamedRetryPolicy,
  type RetryPolicyConfig,
} from "./retry-policy.ts";
import {
  assertValidStatusRetryPolicy,
  matchStatusRetryPolicy,
  normalizeStatusRetryPolicy,
  statusRetryDelayMs,
  type StatusRetryPolicyConfig,
  type StatusRetryPolicyEntry,
} from "./status-retry.ts";
import {
  AdaptiveBackoffController,
  assertAdaptiveBackoffOptions,
  type AdaptiveBackoffConfig,
  type AdaptiveBackoffEndpointStats,
  type AdaptiveBackoffOptions,
  type AdaptiveBackoffRevision,
} from "./adaptive-backoff.ts";
import {
  AdaptiveTimeout,
  assertValidAdaptiveTimeoutOptions,
  type AdaptiveTimeoutConfig,
  type AdaptiveTimeoutOptions,
  type AdaptiveTimeoutRevision,
} from "./adaptive-timeout.ts";
import {
  AdaptiveMaxDelay,
  assertValidAdaptiveMaxDelayOptions,
  type AdaptiveMaxDelayConfig,
  type AdaptiveMaxDelayOptions,
  type AdaptiveMaxDelayRevision,
} from "./adaptive-max-delay.ts";
import {
  GlobalRateLimiter,
  assertValidGlobalRateLimit,
  type GlobalRateLimitOptions,
  type GlobalRateLimitRevision,
  type GlobalRateLimitStats,
} from "./global-rate.ts";
import {
  AdaptiveConcurrencyController,
  assertAdaptiveConcurrencyOptions,
  type AdaptiveConcurrencyConfig,
  type AdaptiveConcurrencyEndpointStats,
  type AdaptiveConcurrencyOptions,
  type AdaptiveConcurrencyRevision,
} from "./adaptive-concurrency.ts";
import {
  TenantRateLimiter,
  type TenantRateLimitEndpointOverride,
  type TenantRateLimitMode,
  type TenantRateLimitOptions,
  type TenantRateLimitRevision,
  type TenantRateLimitSnapshot,
  type TenantRateLimitStats,
  type TenantRateLimitVerdict,
} from "./tenant-ratelimit.ts";
import {
  OutboundRateLimiter,
  type OutboundRateLimitOptions,
  type OutboundRateLimitRevision,
  type OutboundRateLimitStats,
} from "./outbound-ratelimit.ts";
import {
  DeliveryReceiptStore,
  type DeliveryReceipt,
  type DeliveryReceiptCallbacks,
  type DeliveryReceiptCallbacksRevision,
  type DeliveryReceiptFilter,
  type DeliveryReceiptOptions,
  type DeliveryReceiptOutcome,
  type DeliveryReceiptStats,
} from "./delivery-receipt.ts";
import {
  LatencyPhasesTracker,
  dominantPhaseOf,
  type EndpointLatencyPhaseStats,
  type LatencyPhaseName,
  type LatencyPhaseOptions,
  type PhaseDurationsMs,
} from "./latency-phases.ts";
import {
  BatchCollector,
  newBatchId,
  resolveBatchOptions,
  type BatchConfigRevision,
  type BatchEnvelopeInput,
  type BatchOptions,
  type ResolvedBatchOptions,
} from "./batch.ts";
import {
  CompletionCallbacker,
  createBoundAddressSelfCheck,
  isSelfCallbackTarget,
  resolveCompletionCallbackConfig,
  type CompletionCallbackFailedInfo,
  type CompletionCallbackOptions,
  type CompletionCallbackRevision,
  type CompletionReceipt,
  type TerminalDeliveryState,
} from "./callback.ts";
import {
  DeadLetterStormEscalator,
  resolveDeadLetterEscalationConfig,
  isSelfEscalationTarget,
  type DeadLetterEscalationFailedInfo,
  type DeadLetterEscalationOptions,
  type DeadLetterEscalationStatsRow,
  type DeadLetterEscalatedInfo,
  type EscalationConfig,
  type EscalationRevision,
} from "./escalation.ts";
import {
  OutboundCoalescer,
  type CoalesceStats,
  type CoalescingOptions,
} from "./coalesce.ts";
import { TENANT_ID_HEADER, assertValidTenantId, tenantScopeKey, splitTenantScopeKey } from "./tenant.ts";
import { newTraceId, TRACE_ID_HEADER } from "./trace.ts";
import { QueueJournal, type CompactItem, type QueueRestoredInfo } from "./durable-queue.ts";
import { DeliveryWatermark, type WatermarkEndpointStats } from "./watermark.ts";
export { DeliveryWatermark };
export type { WatermarkEndpointStats };
import {
  assertValidEndpointConfigPatch,
  type ConfigChange,
  type EndpointConfigPatch,
} from "./hotreload.ts";
import {
  FailoverManager,
  type FailoverConfig,
  type FailoverEndpointConfig,
  type FailoverEndpointStats,
  type FailoverRevision,
  type FailoverSwitchEvent,
} from "./failover.ts";
import {
  CanaryRolloutManager,
  type CanaryRolloutConfig,
  type CanaryRolloutEndpointStats,
  type CanaryRolloutEndpointTuning,
  type CanaryRolloutEvent,
  type CanaryRolloutRevision,
} from "./canary-rollout.ts";
import {
  QuorumFanoutSet,
  assertValidQuorumConfig,
  assertValidQuorumRetentionOptions,
  type QuorumAcknowledgedInfo,
  type QuorumCallbacksRevision,
  type QuorumConfig,
  type QuorumDeadTarget,
  type QuorumDispatchedInfo,
  type QuorumEvictedInfo,
  type QuorumFailedInfo,
  type QuorumFanoutConfig,
  type QuorumFanoutStats,
  type QuorumFanoutStatus,
  type QuorumMetricsInput,
  type QuorumRetention,
  type QuorumRetentionRevision,
  type QuorumRevision,
  type QuorumSatisfiedInfo,
  type QuorumTargetDeadLetteredInfo,
} from "./quorum.ts";
import {
  WeightedDispatcher,
  type WeightedConfig,
  type WeightedEndpointStats,
  type WeightedTargetConfig,
} from "./weighted.ts";
import {
  ConsistentHashDispatcher,
  type ConsistentHashConfig,
  type ConsistentHashEndpointStats,
  type ConsistentHashKey,
  type ConsistentHashTargetConfig,
} from "./consistent-hash.ts";
import {
  WeightTuner,
  WeightTuneSweeper,
  type WeightsRetunedInfo,
  type WeightTunerConfig,
  type WeightTunerOptions,
  type WeightTunerRevision,
  type WeightTuneSweeperOptions,
  type WeightTuningConfig,
  type WeightTuningOptions,
  type WeightTuningRevision,
} from "./weight-tuner.ts";
import {
  GlobalConcurrencyGate,
  type GlobalConcurrencyStats,
} from "./global-concurrency.ts";
import {
  TenantConcurrencyGates,
  type TenantConcurrencySnapshot,
  type TenantConcurrencyStats,
} from "./tenant-concurrency.ts";
import {
  renderPrometheus,
  type CircuitStateInput,
  type CircuitErrorRateInput,
  type CertExpiryMetricsInput,
  type DeliveryCountersInput,
  type DeliveryDeadlineExceededInput,
  type FailoverMetricsInput,
  type CanaryRolloutMetricsInput,
  type LatencyHistogramInput,
  type ProbeMetricsInput,
  type QuorumMetricsInput,
  type ShadowMetricsInput,
  type SloRiskMetricsInput,
  type StarvationGuardMetricsInput,
  type DryRunMetricsInput,
  type WeightedMetricsInput,
  type ConsistentHashMetricsInput,
  type DeadLetterEscalationMetricsInput,
  type EndpointHealthMetricsInput,
  type StalePauseMetricsInput,
  type EndpointDisableMetricsInput,
  type QueueDepthBreachMetricsInput,
  type OcspMetricsInput,
  type OrderedMetricsInput,
  type AssertionFailureMetricsInput,
  type TenantBudgetMetricsInput,
} from "./metrics.ts";
import {
  summarizeDeadLetterFailure,
  summarizeDownstreamResponse,
  type DownstreamResponseSummary,
} from "./response-summary.ts";
import { PayloadTransformer, PayloadTransformError, TemplateError } from "./transform.ts";
import {
  DEFAULT_MIN_ATTEMPT_BUDGET_MS,
  DeadlineBudgetTimeoutError,
  assertValidDeadlineBudgetOptions,
  resolveDeadlineBudget,
} from "./deadline-budget.ts";
import {
  OtlpExporter,
  type OtlpExportConfig,
  type OtlpExporterOptions,
  type OtlpRevision,
  type OtlpStats,
} from "./otlp.ts";
import {
  resolveOutboundTraceContext,
  resolveTraceContextOptions,
  traceAttemptSpanId,
  type ResolvedTraceContextOptions,
  type TraceContext,
  type TraceContextOptions,
} from "./trace-context.ts";
export type { TraceContext, TraceContextOptions };

export { TRACE_ID_HEADER };
export { renderPrometheus };
export { TENANT_ID_HEADER, assertValidTenantId, tenantScopeKey, splitTenantScopeKey };
export type { DeliveryCountersInput, CircuitStateInput, LatencyHistogramInput, StarvationGuardMetricsInput, SloRiskMetricsInput, CertExpiryMetricsInput };
export type { DeadLetterEscalationMetricsInput };
export type { StalePauseMetricsInput };
export type { EndpointDisableMetricsInput };
export type { OrderedMetricsInput };
export {
  OrderedTracker,
  assertValidOrderedConfig,
  resolveOrderedClock,
  resolveOrderedConfig,
};
export type {
  OrderedAuditEvent,
  OrderedEndpointStats,
  OrderedModeOptions,
  OrderedRevision,
  ResolvedOrderedConfig,
  ResolvedOrderedEndpointConfig,
} from "./ordered.ts";
export type { OcspMetricsInput };
export { HttpDeliveryError, classifyFailure, parseRetryAfterMs };
export type { FailureClass, ClassifiedFailure };
export {
  AssertionFailedError,
  assertValidResponseAssertion,
  assertValidResponseAssertionRule,
  evaluateResponseAssertionRule,
  isResponseStatusWhitelisted,
  parseAssertionPath,
  resolveAssertionPath,
} from "./response-assertions.ts";
export type {
  AssertionFailureInfo,
  AssertionOperator,
  ResponseAssertion,
  ResponseAssertionChange,
  ResponseAssertionRule,
  ResponseAssertionVerdict,
  ResponseAssertionsRevision,
} from "./response-assertions.ts";
export type { DownstreamResponseSummary };
export type { FailoverConfig, FailoverEndpointConfig, FailoverEndpointStats, FailoverRevision, FailoverSwitchEvent };
export type {
  CanaryRolloutConfig,
  CanaryRolloutEndpointConfig,
  CanaryRolloutEndpointStats,
  CanaryRolloutEndpointTuning,
  CanaryRolloutEvent,
  CanaryRolloutRevision,
  CanaryRollbackReason,
  CanaryRolloutState,
} from "./canary-rollout.ts";
export type { WeightedConfig, WeightedEndpointStats, WeightedTargetConfig };
export type { WeightedMetricsInput };
export type {
  ConsistentHashConfig,
  ConsistentHashEndpointStats,
  ConsistentHashKey,
  ConsistentHashTargetConfig,
};
export type { ConsistentHashMetricsInput };
export { CompletionCallbacker, createBoundAddressSelfCheck, isSelfCallbackTarget, resolveCompletionCallbackConfig };
export { GlobalConcurrencyGate };
export type { GlobalConcurrencyStats };
export type {
  CompletionCallbackFailedInfo,
  CompletionCallbackOptions,
  CompletionReceipt,
  TerminalDeliveryState,
};
export {
  DeadLetterStormEscalator,
  resolveDeadLetterEscalationConfig,
  isSelfEscalationTarget,
};
export type {
  DeadLetterEscalationAlert,
  DeadLetterEscalatedInfo,
  DeadLetterEscalationFailedInfo,
  DeadLetterEscalationOptions,
  DeadLetterEscalationStatsRow,
  EscalationConfig,
  EscalationPostResult,
  EscalationRevision,
};

export type { CircuitBreakerOptions, CircuitProbeRevision, CircuitState, CircuitStats, CircuitThresholdPatch, ResolvedCircuitProbe, ResolvedCircuitThresholds };
export type { ProbeAuditEvent, ProbeConfig, ProbeEndpointsRevision, ProbeEndpointStats, ProbeOptions, ProbeRevision } from "./downstream-probe.ts";
export { DownstreamProber } from "./downstream-probe.ts";
export type { EndpointDependencyOptions } from "./endpoint-dependencies.ts";
export { EndpointDependencyGraph } from "./endpoint-dependencies.ts";
export type { SlowStartConfig, SlowStartOptions, SlowStartEndpointStats, SlowStartRevision };
export type { ReplayIdempotencyConfig, ReplayIdempotencyOptions, ReplayIdempotencyRevision, ReplayIdempotencyStats };
export type {
  BurnRateAlertInfo,
  ErrorBudgetBurnAuditEvent,
  ErrorBudgetConfig,
  ErrorBudgetOptions,
  ErrorBudgetRevision,
  ErrorBudgetStatsRow,
  ResolvedErrorBudgetOptions,
};
export { ErrorBudgetMonitor, errorBudgetBurnAuditEvent, resolveErrorBudgetOptions };
export type { EncryptedPayload, PayloadEncryptor };
export type { EndpointLatencyStats, LatencyTrackerOptions };
export type {
  ChangepointDirection,
  ChangepointOptions,
  LatencyRegimeChange,
  RegimeSnapshot,
} from "./changepoint.ts";
export type { SloRiskConfig, SloRiskInfo, SloRiskObservation, SloRiskOptions, SloRiskRevision };
export type { FieldMask, FieldMaskRule, MaskStrategy };
export { EndpointHealthTracker, assertValidEndpointHealthOptions, endpointHealthConfigOf };
export type {
  EndpointDegradedInfo,
  EndpointHealthConfig,
  EndpointHealthMetricsInput,
  EndpointHealthOptions,
  EndpointHealthRevisedAuditEvent,
  EndpointHealthRevision,
  EndpointHealthStatsRow,
  EndpointRecoveredInfo,
};
export { WeightTuner, WeightTuneSweeper };
export type {
  WeightsRetunedInfo,
  WeightTunerConfig,
  WeightTunerOptions,
  WeightTunerRevision,
  WeightTuneSweeperOptions,
  WeightTuningConfig,
  WeightTuningOptions,
  WeightTuningRevision,
};
export { PayloadTransformer, PayloadTransformError, TemplateError };
export type { PayloadTransformRules, TransformContext };
export type { QuotaOptions, QuotaStats };
export { TenantBudgetEnforcer };
export type {
  TenantBudgetAuditEvent,
  TenantBudgetConfig,
  TenantBudgetOptions,
  TenantBudgetStatsRow,
  TenantBudgetStats,
  TenantBudgetSnapshot,
};
export type { ReplayEgressOptions, ReplayEgressConfig, ReplayEgressRevision };
export { ReplayEgressGate, DEFAULT_REPLAY_EGRESS_RPS };
export type { EndpointRetryBudgetSnapshot, RetryBudgetOptions } from "./retry-budget.ts";
export type { TenantConcurrencySnapshot } from "./tenant-concurrency.ts";
export { RetryBudget, DEFAULT_RETRY_BUDGET_PER_MINUTE } from "./retry-budget.ts";
export type { TenantRetryBudgetOptions } from "./tenant-retry-budget.ts";
export {
  TenantRetryBudget,
  DEFAULT_TENANT_RETRY_BUDGET_PER_MINUTE,
} from "./tenant-retry-budget.ts";
export type { NamedRetryPolicy, RetryPolicyConfig } from "./retry-policy.ts";
export { RetryPolicyRegistry, assertValidRetryPolicy } from "./retry-policy.ts";
export type { StatusRetryPolicyConfig, StatusRetryPolicyEntry } from "./status-retry.ts";
export {
  assertValidStatusRetryPolicy,
  matchStatusRetryPolicy,
  normalizeStatusRetryPolicy,
  statusRetryDelayMs,
} from "./status-retry.ts";
export type {
  AdaptiveBackoffConfig,
  AdaptiveBackoffOptions,
  AdaptiveBackoffEndpointStats,
  AdaptiveBackoffRevision,
} from "./adaptive-backoff.ts";
export {
  AdaptiveBackoffController,
  assertAdaptiveBackoffOptions,
  DEFAULT_ADAPTIVE_MIN_BASE_MS,
  DEFAULT_ADAPTIVE_MAX_BASE_MS,
  DEFAULT_ADAPTIVE_UP_FACTOR,
  DEFAULT_ADAPTIVE_DOWN_FACTOR,
} from "./adaptive-backoff.ts";
export type {
  AdaptiveConcurrencyConfig,
  AdaptiveConcurrencyOptions,
  AdaptiveConcurrencyEndpointStats,
  AdaptiveConcurrencyRevision,
} from "./adaptive-concurrency.ts";
export {
  AdaptiveConcurrencyController,
  assertAdaptiveConcurrencyOptions,
  DEFAULT_ADAPTIVE_MIN_LIMIT,
  DEFAULT_ADAPTIVE_INCREASE_STEP,
  DEFAULT_ADAPTIVE_DECREASE_FACTOR,
  DEFAULT_ADAPTIVE_FAILURE_RATE_THRESHOLD,
  DEFAULT_ADAPTIVE_WINDOW_SIZE,
} from "./adaptive-concurrency.ts";
export type {
  AdaptiveTimeoutConfig,
  AdaptiveTimeoutOptions,
  AdaptiveTimeoutEndpointStats,
  AdaptiveTimeoutRevision,
} from "./adaptive-timeout.ts";
export { AdaptiveTimeout, AdaptiveTimeoutError, assertValidAdaptiveTimeoutOptions } from "./adaptive-timeout.ts";
export type {
  AdaptiveMaxDelayConfig,
  AdaptiveMaxDelayOptions,
  AdaptiveMaxDelayEndpointStats,
  AdaptiveMaxDelayRevision,
} from "./adaptive-max-delay.ts";
export { AdaptiveMaxDelay, assertValidAdaptiveMaxDelayOptions } from "./adaptive-max-delay.ts";
export type { GlobalRateLimitOptions, GlobalRateLimitRevision, GlobalRateLimitStats } from "./global-rate.ts";
export { GlobalRateLimiter, assertValidGlobalRateLimit } from "./global-rate.ts";
export type {
  TenantRateLimitEndpointOverride,
  TenantRateLimitMode,
  TenantRateLimitOptions,
  TenantRateLimitRevision,
  TenantRateLimitSnapshot,
  TenantRateLimitStats,
  TenantRateLimitVerdict,
} from "./tenant-ratelimit.ts";
export { TenantRateLimiter } from "./tenant-ratelimit.ts";
export type {
  OutboundRateLimitOptions,
  OutboundRateLimitRevision,
  OutboundRateLimitStats,
} from "./outbound-ratelimit.ts";
export { OutboundRateLimiter } from "./outbound-ratelimit.ts";
export type {
  DeliveryReceipt,
  DeliveryReceiptCallbacks,
  DeliveryReceiptCallbacksRevision,
  DeliveryReceiptFilter,
  DeliveryReceiptOptions,
  DeliveryReceiptOutcome,
  DeliveryReceiptStats,
  DeliveryReceiptsConfig,
} from "./delivery-receipt.ts";
export { DeliveryReceiptStore } from "./delivery-receipt.ts";
export type {
  LatencyPhaseName,
  LatencyPhaseOptions,
  EndpointLatencyPhaseStats,
  PhaseDurationsMs,
} from "./latency-phases.ts";
export {
  LatencyPhasesTracker,
  dominantPhaseOf,
  LATENCY_PHASES,
} from "./latency-phases.ts";
export type { BatchConfigRevision, BatchEnvelopeInput, BatchOptions };
export type { AutoReplayOptions, AutoReplayScheduleConfig, AutoReplayScheduleRevision, DeadLetterAutoReplayAuditEvent };
export type {
  DeadLetterRetentionOptions,
  DeadLetterPurgedEvent,
  DeadLetterPurgeInfo,
  DeadLetterPurgeResult,
};
export { DeadLetterRetentionSweeper, resolveRetentionTtl };
export { StalePauseSweeper, resolveStaleAfterMs };
export type {
  StalePauseConfig,
  StalePauseOptions,
  StaleEndpointPausedEvent,
  StalePauseRevision,
  StalePauseSweepResult,
};
export { EndpointAutoDisable };
export type {
  EndpointAutoDisableOptions,
  EndpointAutoDisableRevision,
  EndpointDisableStatsRow,
  DisableFailureOutcome,
};
export { OtelTracer };
export type { OtelTracingOptions, OtelTracingStats, OtelTerminalOutcome };
export type { OtlpExportConfig, OtlpExporterOptions, OtlpRevision, OtlpStats } from "./otlp.ts";
export { OutboundCoalescer, coalesceKey } from "./coalesce.ts";
export type { CoalesceStats, CoalescingOptions } from "./coalesce.ts";

/**
 * Delivery priority of an item.
 *
 * - `"normal"` (default): the standard lane — exponential backoff with
 *   jitter, bounded by the per-endpoint concurrency limiter.
 * - `"urgent"`: the fast lane — skips the exponential backoff (a fixed
 *   `urgent.retryDelayMs` between attempts) and bypasses the per-endpoint
 *   concurrency limiter, so an urgent delivery never waits behind queued
 *   normal deliveries. Each urgent attempt costs one token from the
 *   endpoint's bucket (`urgent.maxUrgentPerSecond`); when the bucket is
 *   empty the item degrades to the normal lane instead of being dropped.
 */
export type DeliveryPriority = "normal" | "urgent";

export interface RetryItem {
  id: string;
  payload: Buffer;
  targetUrl: string;
  headers: Record<string, string | string[] | undefined>;
  /** Delivery lane; defaults to `"normal"` when unset. */
  priority?: DeliveryPriority;
  /**
   * End-to-end trace ID (see `src/trace.ts`): threads the item through
   * receive → delivery → retries → dead-letter, and appears in every audit
   * event, delivery event, and the downstream `x-trace-id` header. When
   * unset, `enqueue()` mints one, so it is always populated on the delivery
   * path and in dead-letter entries.
   */
  traceId?: string;
  /**
   * WR-98: caller-propagated W3C trace context (see `src/trace-context.ts`),
   * from the inbound `traceparent` / `tracestate` headers. When the
   * trace-context option is enabled, outbound deliveries stamp a
   * `traceparent` derived from this (trace id and sampled flag pass
   * through; a fresh child span id is stamped per attempt) instead of a
   * relay-generated one. Unset = no caller context; the relay generates
   * the traceparent from `traceId` when the option is enabled.
   */
  traceContext?: TraceContext;
  /**
   * Tenant id (WR-48; see `src/tenant.ts`), from the inbound `x-tenant-id`
   * header. Scopes the per-(tenant, endpoint) isolation primitives
   * (concurrency limiter, quota, circuit breaker, latency tracker) and is
   * carried as a label on audit events, SSE delivery events, and metrics.
   * Unset = the default tenant: identical code paths with unscoped keys,
   * so behavior matches the pre-tenant relay exactly.
   */
  tenantId?: string;
  /**
   * WR-107: mesh hops already traversed, from the inbound `x-relay-hops`
   * header (0 when the event arrived directly from a producer). The
   * sender stamps `x-relay-hops: meshHops + 1` on the outbound wire
   * request; inbound rejects when `meshHops >= maxHops` (the loop guard).
   * Absent when mesh is disabled. Rides dead-letter replay like `traceId`
   * — a replay re-enters the mesh at the same hop count — and survives
   * the durable-queue journal across restarts.
   */
  meshHops?: number;
  /**
   * WR-57: future delivery time (epoch ms), from the inbound `x-deliver-at`
   * header. When set and in the future, the item is parked in the
   * deliver_at delay queue instead of entering the normal path: nothing is
   * attempted and nothing is consumed (no attempt, no retry budget, no
   * quota, no circuit verdict) until the instant arrives. A past-due value
   * takes the normal path like any other delivery.
   */
  deliverAt?: number;
  /**
   * WR-80: marks a delivery generated by a cron-recurring schedule (the
   * schedule id from `x-schedule-cron` registration). Set by the
   * scheduler on every occurrence — never by callers. The owner audits
   * `scheduled_fired` on items carrying it.
   */
  scheduleId?: string;
  /**
   * WR-44: attempts consumed *before* the in-flight dispatch (0-based),
   * maintained by the queue on its stored entry. The queue hands the
   * sender a spread copy, so the sender-bound item carries the index of
   * the attempt about to be dispatched — the 1-based attempt number the
   * downstream sees is `attempt + 1`. Used to derive the
   * `x-relay-idempotency-key` header when outbound idempotency keys are
   * enabled. Unset on items you enqueue yourself; the sender must treat
   * a missing value as attempt 1 (`(item.attempt ?? 0) + 1`).
   */
  attempt?: number;
  /**
   * WR-76: ms epoch when the item entered the deliverable queue
   * (`enqueueNow`), stamped by the queue — the start of the
   * end-to-end delivery deadline clock. A caller-supplied value is
   * honored (hand-built items, tests); otherwise the queue stamps
   * `deliveryDeadline.now()` at admission. Dead-letter replays refresh
   * it: a replay starts a fresh delivery cycle with a fresh deadline,
   * exactly like the WR-13 latency clock restart.
   */
  enqueuedAt?: number;
  /**
   * WR-99: remaining end-to-end deadline budget (ms) stamped by the queue
   * at dispatch: `deadlineMs - elapsedMs`. The default sender caps the
   * per-attempt downstream call at this budget, so queue wait and the
   * downstream call share one SLO pool instead of each running its own
   * clock. Absent when no deadline is configured (or propagation is
   * off) — custom senders ignore it, which only loses the per-attempt
   * cap, never the queue-side expiry.
   */
  deadlineBudgetMs?: number;
  /**
   * WR-166: per-attempt adaptive outbound timeout (ms) stamped by the
   * queue at dispatch: the endpoint's p99-derived cap (see
   * `src/adaptive-timeout.ts`). The default sender enforces it like the
   * WR-99 deadline budget but raises `AdaptiveTimeoutError`, which the
   * queue routes to the normal retryable path (backoff, circuit
   * breaker, dead letter) — unlike `deadlineBudgetMs`, which expires
   * the delivery. Absent when the feature is off — custom senders
   * ignore it, which only loses the per-attempt cap.
   */
  adaptiveTimeoutMs?: number;
  /**
   * WR-185: per-endpoint ingress sequence number, stamped by the queue at
   * admission (`enqueueNow`) when the delivery watermark is enabled
   * (`watermarkDir`). Monotonic per `targetUrl` in admission order (seqs
   * start at 1); carried on the stored entry across retries and
   * dead-letter replays, and reported back to the watermark on successful
   * delivery so the endpoint's consecutive-delivered prefix can advance.
   * Unset when the watermark is disabled — senders and replays must
   * treat a missing value as "no watermark tracking".
   */
  ingressSeq?: number;
}

/** Options for the urgent delivery lane (see {@link DeliveryPriority}). */
export interface UrgentLaneOptions {
  /**
   * Fixed delay in ms between urgent retries — the fast lane skips the
   * exponential backoff entirely. Default: 0 (immediate). Must be >= 0.
   */
  retryDelayMs?: number;
  /**
   * Maximum urgent attempts per second per endpoint (token bucket; burst
   * capacity is one full second of tokens). The abuse guard for the fast
   * lane: without it a flood of `urgent` items could hammer a downstream.
   * Default: 100. Must be > 0.
   */
  maxUrgentPerSecond?: number;
  /**
   * WR-35 starvation guard: the minimum share of per-endpoint dispatch
   * turns guaranteed to the normal lane while normal deliveries are
   * backlogged for a dispatch slot (deficit round-robin; see
   * {@link LaneScheduler}). Default: 0.2 (20%). Must be in the open
   * interval (0, 1) — anything else throws `RangeError` at construction.
   * Overridable per endpoint via
   * {@link RetryQueue.setEndpointMinNormalShare}.
   */
  minNormalShare?: number;
  /**
   * WR-121 fast-lane starvation guard: the maximum number of *consecutive*
   * urgent admissions the fast lane tolerates per endpoint before the next
   * urgent item is force-downgraded to the normal lane (audited as
   * `urgent_downgraded`, counted in `getUrgentStats().downgraded`). Any
   * normal admission — or any downgrade — resets the streak, so under
   * sustained contention the normal lane keeps at least
   * `1 / (maxConsecutiveUrgent + 1)` of the admission slots. Composes with
   * the WR-35 deficit round-robin (that one paces the urgent *share* while
   * normal demand is backlogged; this one bounds the urgent *run length*
   * regardless of backlog visibility) and with the WR-12 token bucket
   * (guard-downgraded items never consume a token).
   *
   * Disabled by default: when unset the guard is a complete no-op (the
   * streak is not even tracked) and behavior is byte-for-byte the
   * pre-WR-121 one. When set it must be an integer >= 1 — anything else
   * throws `RangeError` at construction.
   */
  maxConsecutiveUrgent?: number;
  /** Clock in ms; defaults to `Date.now`. Injectable for deterministic tests. */
  now?: () => number;
}

/** Tuning for the Prometheus metrics surface (`GET /metrics`). */
export interface MetricsOptions {
  /**
   * Histogram bucket upper bounds in ms for accepted→delivered latency
   * (`relay_delivery_latency_seconds_*`). Default:
   * `[50, 100, 250, 500, 1000, 2500, 5000, 10000]`. Must be a non-empty
   * strictly ascending list of finite positive numbers. The histogram is
   * only emitted when latency tracking is enabled (`latency` option); the
   * delivery counters and circuit gauges are always collected.
   */
  histogramBucketsMs?: number[];
  /**
   * Opt-in dead-letter auto-replay scheduler (see `src/autoreplay.ts`):
   * `DeadLetterAutoReplayer` ticks `intervalMs` apart, replaying the whole
   * dead-letter list with the same fresh-budget semantics as a manual
   * replay (`POST /dead-letter/replay`), backing off exponentially between
   * consecutive empty rounds and stopping permanently after `maxRounds`
   * consecutive empty rounds (audited as `dead_letter_auto_replay`).
   * Disabled by default: when unset (or `enabled: false`) nothing is ever
   * replayed automatically. Invalid values throw `RangeError`. The
   * scheduler starts on `start()` and stops on `stop()` / `shutdown()`.
   */
  autoReplay?: AutoReplayOptions;
  /**
   * Called with the `dead_letter_auto_replay` audit event when the
   * auto-replay scheduler stops on rounds exhaustion. The server wires
   * this to its audit log; a raw queue without it simply loses the event
   * (nothing else is affected). Live-revisable at runtime via
   * `reviseAutoReplayAuditCallback()` (WR-411) — the replacement takes
   * effect from the next exhaustion stop, and stops already reported
   * are never re-delivered.
   */
  onAutoReplayAudit?: (event: DeadLetterAutoReplayAuditEvent) => void;
  /**
   * WR-80: called with the `scheduled_fired` audit event every time a
   * cron-recurring schedule generates an occurrence. The server wires this
   * to its audit log; a raw queue without it simply loses the event
   * (nothing else is affected). Live-revisable via
   * `RetryQueue.reviseScheduledFiredCallback` (WR-399) — the new observer
   * takes effect from the next occurrence.
   */
  onScheduledFired?: (event: ScheduledFiredEvent) => void;
}

/**
 * WR-80: one cron occurrence generated. The occurrence is an independent
 * delivery (fresh id + fresh traceId); `nextAt` is the *following*
 * cycle's fire instant, for operator visibility.
 */
export interface ScheduledFiredEvent {
  event: "scheduled_fired";
  /** The recurring schedule that fired. */
  scheduleId: string;
  /** The generated occurrence's delivery id (`<scheduleId>#<n>`). */
  id: string;
  /** Fresh trace ID minted for this occurrence. */
  traceId: string;
  targetUrl: string;
  tenant?: string;
  priority?: RetryItem["priority"];
  /** Epoch ms of the next scheduled fire after this occurrence. */
  nextAt: number;
}

/** Fired when a delivery's accepted→delivered latency exceeds the SLO budget. */
export interface SloMissInfo {
  id: string;
  /** End-to-end trace ID of the slow delivery. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  endpoint: string;
  latencyMs: number;
  sloMs: number;
  /**
   * WR-95: the phase that dominated this delivery's latency (largest
   * measured phase duration). Absent when phase tracking is disabled or
   * no phase could be measured — never fabricated.
   */
  dominantPhase?: LatencyPhaseName;
  /**
   * WR-95: the measured phase breakdown for this delivery (only phases
   * the sender could measure). Absent under the same conditions as
   * `dominantPhase`.
   */
  phaseBreakdown?: PhaseDurationsMs;
  /**
   * WR-99: set when this SLO miss is a deadline-budget exhaustion (the
   * delivery died because its end-to-end budget ran out, queued or
   * mid-call) rather than a slow-but-completed delivery. Lets operators
   * and OTLP consumers distinguish "ran out of SLO" from "was slow".
   */
  deadlineBudgetExhausted?: boolean;
  /**
   * WR-143: the phase whose per-endpoint timeout budget fired on one of
   * this delivery's attempts, if any (see `src/phase-timeouts.ts`).
   * Lets an SLO miss say which phase blew the budget — the phase name
   * only, never fabricated durations. Absent when no attempt hit a
   * phase budget.
   */
  phaseTimeout?: PhaseTimeoutPhase;
}

/** {@link LatencyTrackerOptions} plus the SLO-miss hook and the SLO-risk predictor. */
export interface LatencyOptions extends LatencyTrackerOptions {
  /**
   * Called once per delivery whose accepted→delivered latency exceeds `sloMs`.
   *
   * Live-revisable via `RetryQueue.reviseSloMissCallback` (WR-388) —
   * `null` clears back to no observer. Under `RelayServer` the queue
   * holds the server's audit closure as the caller callback, so direct
   * calls there would replace the audit wrapper; server users must go
   * through `RelayServer.reviseSloMissCallback` instead.
   */
  onSloMiss?: (info: SloMissInfo) => void;
  /**
   * WR-71: SLO-breach prediction and early warning (see `src/slo-risk.ts`).
   * When set, every `enqueue` and every delivered sample feeds the
   * per-endpoint predictor, which fires `onSloRisk` before the budget is
   * actually breached. Disabled by default (`undefined`) — the relay then
   * behaves exactly as before, with no predictor instances and no
   * `relay_slo_risk_seconds` series.
   *
   * Live-revisable via `RetryQueue.reviseSloRiskCallback` (WR-407) —
   * `null` clears back to no observer. Under `RelayServer` the queue
   * holds the server's audit closure as the caller callback, so direct
   * calls there would replace the audit wrapper; server users must go
   * through `RelayServer.reviseSloRiskCallback` instead.
   */
  sloRisk?: SloRiskOptions;
}

/**
 * WR-677: snapshot of the opt-in latency changepoint detector
 * ({@link RetryQueue.getLatencyChangepointStats}). All JSON-serializable.
 */
export interface LatencyChangepointStats {
  /** Endpoints with a live per-endpoint detector (sampled at least once). */
  trackedEndpoints: number;
  /** Regime changes detected since construction (cumulative). */
  changepoints: number;
}

/** One row of {@link RetryQueue.getSloRiskStats}. All JSON-serializable. */
export interface SloRiskStatsRow {
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Whether the endpoint is currently in the elevated risk state. */
  atRisk: boolean;
  /** `max(latencyPressure, backlogPressure)`; 1.0 = predicted breach. */
  score: number;
  /** Predicted accepted→delivered latency for a newly accepted delivery, ms. */
  predictedLatencyMs: number;
  /** p95 of the rolling latency window behind the prediction, ms. */
  p95Ms: number;
  /** Smoothed per-endpoint backlog (queued + in-flight + backoff-waiting). */
  backlogEwma: number;
  /** Predicted SLO headroom remaining, in seconds (>= 0). */
  headroomSeconds: number;
}

/**
 * Delivery lifecycle event, emitted for operator observability (see
 * {@link RetryQueue.subscribeDeliveryEvents}). Exactly three kinds:
 *
 * - `"delivered"`: a delivery attempt succeeded (`attempts` = total attempts
 *   used, including the successful one).
 * - `"retrying"`: an attempt failed and a retry was scheduled (`attempts` =
 *   attempts consumed so far, `error` = the failure).
 * - `"dead_letter"`: every attempt was exhausted and the item moved to the
 *   dead-letter list.
 *
 * Parking a delivery because the endpoint's circuit is open or its quota
 * bucket is empty is *not* a `retrying` event: no attempt was consumed.
 */
export type DeliveryEventType = "delivered" | "retrying" | "dead_letter";

export interface DeliveryEvent {
  type: DeliveryEventType;
  id: string;
  /** End-to-end trace ID (see `src/trace.ts`), always populated. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  targetUrl: string;
  /** Attempts consumed so far (including the successful one for `delivered`). */
  attempts: number;
  /**
   * Outbound payload bytes for the delivery this event describes (WR-78
   * usage metering). Always populated by the queue; absent on events
   * constructed by hand (e.g. in tests).
   */
  bytesOut?: number;
  /** ISO-8601 timestamp when the event fired. */
  at: string;
  /** Failure message; present for `retrying` and `dead_letter`. */
  error?: string;
  /**
   * WR-98: W3C trace-context span reference for the wire attempt this
   * event describes. Set only when trace-context propagation is enabled
   * and a context resolved for the delivery: `spanId` is the parent-id
   * the relay stamped in that attempt's outbound `traceparent`, so the
   * event joins the downstream trace's spans on (`traceId`, `spanId`)
   * (the OTLP export renders these as `trace.trace_id` /
   * `trace.span_id` attributes). Absent = trace context off or no
   * context resolved; subscribers must not assume it.
   */
  traceSpan?: { spanId: string; sampled: boolean };
  /**
   * WR-123: monotonic per-event sequence assigned by the delivery-event
   * archiver (`DeliveryEventArchiver.record`, which stamps it on the event
   * object before later subscribers run). It is the SSE `Last-Event-ID`
   * cursor: dense, strictly increasing across restarts, and ordered by
   * archive file order. Note `id` is NOT a sequence — it is the delivery's
   * UUID, shared by that delivery's `delivered`/`retrying`/`dead_letter`
   * events. Absent when no archive is configured.
   */
  eventSeq?: number;
  /**
   * WR-146: `true` on `delivered` events whose delivery launched a hedge
   * attempt (the hedged sender marks the winning response; the queue
   * copies it here). Absent = the delivery ran a single attempt — the
   * pre-WR-146 event shape.
   */
  hedged?: boolean;
}

/** Fired every time a batch is flushed (one merged item enqueued). */
export interface BatchInfo {
  batchId: string;
  endpoint: string;
  /** Events merged into this batch. */
  size: number;
  /**
   * Trace IDs of the merged member events, in member order. The merged
   * delivery itself carries a fresh trace ID (see `RetryItem.traceId`), so
   * this is the correlation key back to the original inbound events.
   */
  traceIds: string[];
}

/**
 * WR-146: per-call options a `Sender` may receive. `signal` cancels the
 * in-flight attempt (the hedged sender fires the losing attempt's
 * controller; the relay also forwards its own attempt cancellation).
 * Senders that cannot cancel simply ignore it — the contract stays
 * backwards compatible: existing `(item) => ...` senders typecheck
 * unchanged.
 */
export interface SenderCallOptions {
  /** Abort the in-flight attempt; senders without cancellation support ignore it. */
  signal?: AbortSignal;
}

export type Sender = (item: RetryItem, opts?: SenderCallOptions) => Promise<DownstreamResponse | void>;

/**
 * A downstream HTTP response, as observed by the sender. A sender that can
 * see the response (the default sender always can) returns it on transport
 * success so {@link ResponseValidator}s can check its semantics; senders
 * that cannot simply resolve with `undefined`, in which case validation
 * is skipped for that delivery.
 */
export interface DownstreamResponse {
  /** HTTP status code the downstream returned (2xx on this path). */
  statusCode: number;
  /**
   * Captured response body. The default sender caps the capture at
   * `RESPONSE_CAPTURE_MAX_BYTES` (64 KiB) — enough for semantic markers
   * like `{"ok":false}` — and sets `truncated` when it cut bytes off.
   */
  body: Buffer;
  /** True when the body was cut at the sender's capture cap. */
  truncated: boolean;
  /**
   * WR-62: the downstream's `content-encoding` response header value,
   * when the endpoint opted into response decompression and the
   * downstream sent one. The `body` above is already decoded (when the
   * coding was known); unset on the plain path. Custom senders never
   * set it.
   */
  contentEncoding?: string;
  /**
   * WR-54: time-to-first-byte in ms — measured by the sender from the
   * request being issued to the downstream's first response bytes
   * arriving. Documented as a "首响应头到达耗时" (first-response-header
   * arrival) approximation: it covers connection setup + request write +
   * server think time, not kernel-to-user dispatch. Unset when the sender
   * did not measure it (custom senders, WebSocket/H2 paths) — the audit
   * summary then marks TTFB `"unavailable"` instead of fabricating one.
   */
  timeToFirstByteMs?: number;
  /**
   * WR-89: id of the mTLS client certificate the sender actually
   * presented during this delivery's handshake (a `tlsClientCertRotation`
   * endpoint). Set only for rotation endpoints — WR-36 single-identity
   * endpoints keep the legacy shape — so its presence also marks the
   * delivery as rotation-routed. Copied into
   * `DownstreamResponseSummary.clientCertId` and stamped top-level as
   * `clientCertId` on the `delivered` / `dead_letter` audit events.
   */
  clientCertId?: string;
  /**
   * WR-146: set by the hedged sender when this delivery launched a hedge
   * attempt — the response is the winner of the primary/hedge race. The
   * queue stamps `hedged: true` on the `delivered` delivery event (and the
   * server on the `delivered` audit line) from it. Absent = no hedge.
   */
  hedged?: boolean;
  /**
   * WR-95: per-phase delivery timing measured by the sender
   * (dns/connect/tls/firstByte/body, in ms). A phase the sender could not
   * measure is absent — "unavailable", never fabricated (see
   * `src/latency-phases.ts` for the measurability rules per transport).
   * Unset for custom senders, which never measure phases.
   */
  phases?: PhaseDurationsMs;
}

/**
 * Per-endpoint downstream response semantic validator (WR-37). Some
 * downstreams answer `200 OK` with a body that still means failure —
 * `{"ok":false}`, an `"error"` field, a payment gateway's error code.
 * The validator runs after the transport succeeded (2xx) and decides
 * whether the body actually means success:
 *
 * - return `true`: the response is a genuine success;
 * - return `false`: semantic failure (generic);
 * - return a `string`: semantic failure with that reason;
 * - throw: fail-closed — treated as a semantic failure.
 *
 * A semantic failure follows the normal retry / dead-letter / circuit
 * path: it is classified `"retryable"`, consecutive semantic failures
 * trip the circuit breaker (WR-10), and the accepted→delivered latency
 * clock keeps running until the item is delivered or dead-lettered
 * (WR-13). The failure is audited with reason `semantic_failed`.
 */
export type ResponseValidator = (response: DownstreamResponse) => boolean | string;

/** Structured delivery failure: the 2xx response failed semantic validation. */
export class SemanticDeliveryError extends Error {
  /** The validator's reason, or a generic marker when it returned `false`. */
  readonly reason: string;
  constructor(reason: string) {
    super(`Downstream response failed semantic validation: ${reason}`);
    this.name = "SemanticDeliveryError";
    this.reason = reason;
  }
}

/** Fired when a delivery attempt fails downstream semantic validation. */
export interface SemanticFailureInfo {
  /** Delivery id. */
  id: string;
  /** End-to-end trace ID. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Downstream endpoint (`targetUrl`). */
  endpoint: string;
  /** Attempts consumed so far, including this one. */
  attempts: number;
  /** The validator's reason (`"validator returned false"` when it returned `false`). */
  reason: string;
}

/** Fired when the retry budget (WR-38/WR-125) parks a retry. */
export interface RetryBudgetDepletedInfo {
  /** Delivery id. */
  id: string;
  /** End-to-end trace ID. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Downstream endpoint (`targetUrl`). */
  endpoint: string;
  /** Attempts consumed so far (the failed attempt is already counted). */
  attempts: number;
  /** Milliseconds the retry was parked for. */
  waitMs: number;
  /**
   * Which budget parked the retry (WR-125): `"endpoint"` when the
   * endpoint's own override bucket was exhausted (only that endpoint's
   * retries are parked), `"tenant"` when the tenant's own WR-200 bucket
   * was exhausted (only that tenant's retries are parked), `"global"`
   * when the shared WR-38 bucket was exhausted.
   */
  scope: "endpoint" | "global" | "tenant";
}

/**
 * WR-200: per-tenant retry-budget snapshot. `undefined` when the
 * per-tenant budget is disabled. One activity-gated row per tenant that
 * actually had a retry parked.
 */
export interface TenantRetryBudgetTenantStats {
  /** Tenant id; absent for the default (tenant-less) tenant. */
  tenant?: string;
  /** Effective retries-per-minute for this tenant (override or default). */
  retriesPerMinute: number;
  /** Retries parked because this tenant's budget was exhausted. */
  depleted: number;
}

/** WR-200: per-tenant retry-budget snapshot (see `getTenantRetryBudgetStats`). */
export interface TenantRetryBudgetStats {
  /** Configured default retries-per-minute per tenant. */
  defaultRetriesPerMinute: number;
  /** One row per tenant that actually had a retry parked. */
  tenants: TenantRetryBudgetTenantStats[];
}

/**
 * WR-326: one live per-tenant retry-budget revision. `tenant` is
 * absent for the default domain (every tenant without an override);
 * `scope` says which domain moved. `previous` is the effective rate
 * before the revision (the override, or the default when there was
 * none); on a read it equals the current rate. `overridden` says
 * whether the tenant carries an explicit override after the call.
 */
export interface TenantRetryBudgetRevision {
  /** Tenant id; absent for the default domain. */
  tenant?: string;
  /** Live retries-per-minute for the tenant (or the default domain). */
  retriesPerMinute: number;
  /** Effective retries-per-minute before the revision (a read: same as live). */
  previous: number;
  /** Which domain the revision (or read) addresses. */
  scope: "default" | "tenant";
  /** Whether the tenant carries an explicit override after the call. */
  overridden: boolean;
}

/**
 * Fired once when an endpoint becomes blocked by a dependency, and once
 * when it recovers (WR-199, edge-triggered — not per parked dispatch).
 * Live-revisable via `RetryQueue.reviseEndpointDependencyCallbacks`
 * (WR-370) — `null` clears the hook back to no observer.
 */
export interface EndpointDependencyTransitionInfo {
  /** The dependent endpoint (`targetUrl`) that paused or resumed. */
  endpoint: string;
  /**
   * The (transitive) dependency whose unhealthy circuit blocked the
   * endpoint; on recovery, the dependency that was blocking it.
   */
  dependency: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
}

/**
 * One currently dependency-blocked endpoint (WR-199). Only blocked
 * endpoints appear — a recovered endpoint leaves the list (its
 * transition stays in the audit trail).
 */
export interface EndpointDependencyStats {
  /** The dependent endpoint (`targetUrl`). */
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** The (transitive) dependency currently blocking it. */
  blockedBy: string;
  /** Cumulative dispatches parked while dependency-blocked. */
  parked: number;
  /** Cumulative blocked/unblocked transitions. */
  transitions: number;
}

/**
 * WR-685: one (tenant, endpoint) pair whose delivery attempts have
 * been parked by an open (or probe-busy half-open) circuit. Only
 * pairs that have actually parked appear; `blocked` is cumulative
 * since construction and is never reset by circuit recovery.
 */
export interface CircuitBlockedStats {
  /** The endpoint (`targetUrl`) whose circuit parked the attempts. */
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Cumulative attempts parked because the circuit refused them. */
  blocked: number;
}

/**
 * Fired when a delivery attempt fails and a retry is scheduled (WR-43).
 * The raw material for per-trace delivery snapshots
 * (`GET /deliveries/:traceId`): every non-terminal failure yields one line
 * carrying the error and the scheduled delay, so the operator can
 * reconstruct the retry trajectory instead of guessing it from attempt
 * counts.
 */
export interface AttemptFailedInfo {
  /** Delivery id. */
  id: string;
  /** End-to-end trace ID. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Physical downstream target the failed attempt went to. */
  endpoint: string;
  /** Attempts consumed so far (the failed attempt is already counted). */
  attempts: number;
  /** Failure message of the failed attempt. */
  error: string;
  /** Milliseconds until the retry runs (after budget parking, if any). */
  nextDelayMs: number;
}

/**
 * Jitter strategy for the retry backoff.
 *
 * - `"additive"` (default): uniform(0, `jitterMs`) added on top of the
 *   exponential term. Preserves the original behavior.
 * - `"full"`: uniform(0, min(`maxDelayMs`, `baseDelayMs * 2^attempt`)) — the
 *   AWS-style "full jitter". This is the recommended anti-thundering-herd
 *   choice: when many deliveries fail at once (e.g. a downstream outage),
 *   their retry schedules spread across the whole window instead of
 *   clustering on the exponential grid.
 * - `"decorrelated"`: the AWS "decorrelated jitter" random walk —
 *   `sleep = min(cap, uniform(base, prevSleep * 3))`, where `cap` is the
 *   same per-attempt cap `min(maxDelayMs, base * 2^attempt)` and
 *   `prevSleep` is the previous sleep of the same delivery's retry
 *   sequence (starting at `base`). Each delivery's sequence keeps its own
 *   walk, so two deliveries that fail together decorrelate immediately
 *   instead of sharing the exponential grid. State is released when the
 *   delivery settles (delivered or dead-lettered). Callers of
 *   `delayForAttempt` pass the sequence key (the delivery id on the
 *   internal path); without a key each call is an independent first step
 *   from `base`.
 */
export type JitterStrategy = "additive" | "full" | "decorrelated";

/** Per-endpoint retry-budget override (WR-125) observability. */
export interface RetryBudgetEndpointStats {
  /** Configured endpoint (exact `targetUrl`). */
  endpoint: string;
  /** Configured per-endpoint retries-per-minute budget. */
  retriesPerMinute: number;
  /** Retries parked because this endpoint's budget was exhausted. */
  depleted: number;
  /** Current tokens in this endpoint's bucket (a refill snapshot). */
  remainingTokens: number;
}

/** Retry budget (WR-38/WR-125) observability. */
export interface RetryBudgetStats {
  /** Configured retries-per-minute budget. */
  retriesPerMinute: number;
  /** Retries parked because the budget was exhausted. */
  depleted: number;
  /**
   * Per-endpoint override rows (WR-125), in first-configured order.
   * Absent when no per-endpoint overrides are configured — the stats
   * object is then byte-identical to the pre-WR-125 shape.
   */
  endpoints?: RetryBudgetEndpointStats[];
}

/**
 * A dead-lettered delivery: the original {@link RetryItem} plus the
 * metadata an operator needs to diagnose and replay it.
 *
 * When the queue is configured with a `payloadEncryptor`, the payload is
 * sealed at rest: `payload` is empty, `encryptedPayload` holds the envelope,
 * and `payloadBytes` records the original length (the operator endpoint
 * never exposes raw payloads either way).
 */
export interface DeadLetterEntry extends RetryItem {
  /** Attempts consumed before the item was dead-lettered. */
  attempts: number;
  /** Last delivery error message. */
  lastError: string;
  /**
   * Classification of the final failure (see `src/failure.ts`):
   * `"non_retryable"` means the item was dead-lettered immediately —
   * a poison payload that would never succeed — without burning the
   * rest of the retry budget; `"retryable"` means every attempt was
   * genuinely spent against a transient failure.
   */
  failureClass: FailureClass;
  /** ISO-8601 timestamp when the item entered the dead-letter list. */
  deadLetteredAt: string;
  /** Original payload byte length (also when encrypted). */
  payloadBytes: number;
  /** Sealed payload envelope; present only when `payloadEncryptor` is set. */
  encryptedPayload?: EncryptedPayload;
  /**
   * WR-39: the logical endpoint (the configured primary `targetUrl`) when
   * the entry was dead-lettered on a failover standby. `targetUrl` above
   * is the physical target the final attempt actually went to; a replay
   * re-resolves from this field so it follows the *current* active target
   * instead of pinning to the standby. Absent when failover is not
   * configured or the primary served the delivery.
   */
  failoverEndpoint?: string;
}

/** Selector for batch dead-letter replays (see {@link RetryQueue.replayDeadLetters}). */
export interface DeadLetterReplayFilter {
  /**
   * Only entries dead-lettered for this endpoint (exact `targetUrl` match).
   * Unset: entries for every endpoint are eligible.
   */
  endpoint?: string;
  /**
   * WR-86: only entries dead-lettered for this tenant (exact tenant-id
   * match, WR-48). Unset: every tenant's entries are eligible — including
   * the default tenant's. A replay that omits `tenant` therefore keeps the
   * pre-tenant behavior byte-for-byte.
   */
  tenant?: string;
  /**
   * Only these dead-letter ids — a subset of what the filter would
   * otherwise match. Unset: every matched entry is replayed.
   */
  ids?: string[];
}

/**
 * Dry-run preview of the dead letters a batch replay would pick up:
 * operator metadata only. The payload itself is never exposed here
 * (not even its encrypted envelope), so a dry run is safe to review in a
 * reconciliation workflow before any real replay.
 */
export interface DeadLetterReplayPreview {
  id: string;
  endpoint: string;
  /** Tenant id (WR-86/WR-48); absent for the default tenant. */
  tenant?: string;
  attempts: number;
  lastError: string;
  deadLetteredAt: string;
  payloadBytes: number;
  /**
   * WR-149: present and `true` when the replay-idempotency guard would
   * suppress replaying this entry (a newer delivered copy of the same
   * (endpoint, payload) exists). Absent when the entry would replay —
   * and always absent when the guard is not configured, keeping the
   * pre-WR-149 preview shape byte-identical.
   */
  will_skip?: boolean;
}

/** A dead-letter entry that could not be re-queued. */
export interface DeadLetterReplayFailure {
  id: string;
  error: string;
}

/** Call options for {@link RetryQueue.replayDeadLetter}. */
export interface ReplayDeadLetterOpts {
  /**
   * WR-135: one-shot approval token, consumed by this call. Required when
   * the queue's `replayApproval` option is set, unless `bypassApproval`.
   * The token's scope must cover this entry (an endpoint-scoped token
   * covers entries on its endpoint; an ids-scoped token covers exactly
   * the named ids).
   */
  approvalToken?: string;
  /**
   * WR-135: explicit operator escape hatch — skips the two-phase approval
   * gate. Only an explicit `true` bypasses; omitting the flag keeps the
   * gate. For pre-authorized programmatic paths (the WR-31 auto-replayer,
   * embedded operator tooling) — the operator HTTP layer never passes it.
   */
  bypassApproval?: boolean;
  /**
   * WR-149: override the replay-idempotency guard — replay even when the
   * same (endpoint, payload) was delivered after this entry was
   * dead-lettered. Audited as `replay_forced` via `onReplayForced` (only
   * when the guard is enabled and a newer delivered copy actually
   * exists). Only an explicit `true` forces; omitting the flag keeps the
   * guard.
   */
  force?: boolean;
}

/**
 * Info for {@link RetryQueueOptions.onReplaySkipped}: the WR-149 guard
 * suppressed replaying a dead letter because the downstream already
 * holds a newer delivered copy of the same (endpoint, payload).
 * Live-revisable via `RetryQueue.reviseReplayCallbacks` (WR-368) —
 * `null` clears the hook back to no observer.
 */
export interface ReplaySkippedInfo {
  /** The dead-letter entry id that was not replayed. */
  id: string;
  /** The entry's endpoint (physical target the final attempt went to). */
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** ISO-8601 timestamp when the entry was dead-lettered. */
  deadLetteredAt: string;
  /** ISO-8601 timestamp of the newer delivered record that suppressed it. */
  deliveredAt: string;
}

/**
 * Info for {@link RetryQueueOptions.onReplayForced}: the operator
 * overrode the WR-149 guard and replayed a dead letter despite a newer
 * delivered copy existing. Live-revisable via
 * `RetryQueue.reviseReplayCallbacks` (WR-368) — `null` clears the hook
 * back to no observer.
 */
export interface ReplayForcedInfo {
  /** The dead-letter entry id that was replayed. */
  id: string;
  /** The entry's endpoint (physical target the final attempt went to). */
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** ISO-8601 timestamp of the newer delivered record that was overridden. */
  deliveredAt: string;
}

/** Call options for the executing (non-dry-run) {@link RetryQueue.replayDeadLetters}. */
export interface DeadLetterBatchReplayOpts {
  /**
   * Preview only: return the would-be-replayed metadata with zero side
   * effects. A dry run never needs replay approval.
   */
  dryRun?: boolean;
  /**
   * WR-135: one-shot approval token, consumed once for the whole batch.
   * Required when the queue's `replayApproval` option is set, unless
   * `bypassApproval`. The token's scope must cover the batch filter.
   */
  approvalToken?: string;
  /**
   * WR-135: explicit operator escape hatch — skips the two-phase approval
   * gate. Only an explicit `true` bypasses; omitting the flag keeps the
   * gate. The operator HTTP layer never passes it.
   */
  bypassApproval?: boolean;
  /**
   * WR-149: override the replay-idempotency guard for the whole batch —
   * replay entries even when a newer delivered copy of the same
   * (endpoint, payload) exists. Audited per entry as `replay_forced`
   * via `onReplayForced`. Only an explicit `true` forces; omitting the
   * flag keeps the guard.
   */
  force?: boolean;
}

/** Outcome of {@link RetryQueue.replayDeadLetters}. */
export interface DeadLetterBatchReplayResult {  /** Ids successfully re-queued with a fresh attempt budget. */
  replayed: string[];
  /**
   * Entries that could not be re-queued (e.g. a sealed payload that no
   * longer decrypts); they stay in the dead-letter list untouched.
   */
  failed: DeadLetterReplayFailure[];
  /**
   * Ids matched but held back by the WR-68 replay egress throttle (this
   * call's per-endpoint budget was exhausted). They stay in the
   * dead-letter list — nothing is dropped — and the next replay call
   * (manual or a WR-31 auto round) picks them up. Empty when the egress
   * gate is not configured.
   */
  throttled: string[];
  /**
   * WR-149: ids suppressed by the replay-idempotency guard — the same
   * (endpoint, payload) was delivered *after* the entry was
   * dead-lettered, so the downstream already holds a newer copy and
   * replaying would repeat the business action. They stay in the
   * dead-letter list — nothing is dropped — for operator review, and a
   * later call with `force: true` replays them. Empty when the guard is
   * not configured.
   */
  skipped: string[];
}

/** Dead-letter observability snapshot (see {@link RetryQueue.getDeadLetterStats}). */
export interface DeadLetterStats {
  /** Entries currently live in the dead-letter list. */
  total: number;
  /** Entries auto-purged by the retention sweep (WR-64) since construction. */
  purged: number;
  /**
   * Entries held back by the WR-68 replay egress throttle since
   * construction (cumulative; each is still live in the list until a
   * later replay re-queues it).
   */
  throttled: number;
  /** Live entries per logical endpoint (first-seen order). */
  byEndpoint: Array<{ endpoint: string; count: number }>;
  /**
   * WR-86: live entries per (tenant, endpoint) pair (first-seen order).
   * `tenant` is absent for the default tenant. Operators running several
   * tenants against one relay can see whose dead letters are whose —
   * the unscoped `byEndpoint` row stays the sum across tenants, so old
   * consumers of this shape keep working.
   */
  byTenantEndpoint: Array<{ tenant?: string; endpoint: string; count: number }>;
}

/**
 * One row of {@link RetryQueue.getDeliveryStats} (WR-118): the WR-30
 * per-endpoint delivery counters plus cumulative response-assertion
 * failures. All JSON-serializable.
 */
export interface DeliveryStatsRow {
  endpoint: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Deliveries that reached `delivered`. */
  delivered: number;
  /** Failed attempts (every failed attempt, including assertion failures). */
  failed: number;
  /** Retries scheduled. */
  retried: number;
  /** Items moved to the dead-letter list. */
  deadLetter: number;
  /**
   * Cumulative response-assertion failures (WR-118). `0` when the
   * feature is off or no assertion has failed yet.
   */
  assertionFailures: number;
}

/**
 * Per-endpoint end-to-end delivery deadline (WR-76): the SLO clock for a
 * delivery runs from queue admission (`RetryItem.enqueuedAt`) to delivery
 * confirmation — the full chain, not a connection or read timeout.
 *
 * Design intent: the deadline is an end-to-end SLO, not a retry budget.
 * It is orthogonal to the retry backoff — a delivery may retry normally
 * while inside its deadline, and the moment the deadline passes the item
 * stops: no further backoff is scheduled and the remaining retry budget
 * is not consumed. Time parked in the urgent fast lane (WR-12), the
 * quota hold (WR-15), the circuit-breaker hold (WR-10), the manual pause
 * (WR-50), and the delivery window (WR-52) all counts toward the
 * deadline — only the by-design holds *before* queue admission (the
 * WR-09 batch window, the WR-57 deliver_at delay) do not, the same
 * convention as the WR-13 accepted→delivered latency clock.
 */
export interface DeliveryDeadlineOptions {
  /**
   * Per-endpoint deadline in ms: exact `targetUrl` (the logical endpoint)
   * -> milliseconds from queue admission to delivery confirmation.
   * Endpoints absent from the record have no deadline — the feature is
   * opt-in per endpoint, unset means off. Every value must be a finite
   * number > 0; anything else throws `RangeError` at construction.
   */
  deadlines?: Record<string, number>;
  /**
   * WR-99: propagate the remaining deadline budget into the downstream
   * call — the sender caps the per-attempt timeout at the remaining
   * budget and short-circuits dispatches whose remaining budget is at or
   * below `minAttemptBudgetMs`. Default `true`: a deadline that does not
   * bound the call it guards is not an end-to-end SLO. Set `false` to
   * keep the exact WR-76 behavior (queue-side expiry only).
   */
  propagateBudget?: boolean;
  /**
   * WR-99: dispatch floor in ms. When the remaining budget at dispatch is
   * at or below this value the delivery expires *without* issuing the
   * outbound call — a call that cannot usefully finish inside its budget
   * is a wasted downstream hit. Default `0` (expire only once the budget
   * is fully exhausted, same as WR-76). Must be a finite number >= 0.
   */
  minAttemptBudgetMs?: number;
  /** Clock in ms; defaults to `Date.now`. Injectable for deterministic tests. */
  now?: () => number;
}

/**
 * WR-341: live delivery-deadline config — a snapshot of the three live
 * values. `deadlines` is a plain record (a copy of the live map), never
 * the live Map itself, so callers cannot mutate the queue's state.
 */
export interface DeliveryDeadlineConfig {
  /** Per-endpoint deadline in ms: exact `targetUrl` -> milliseconds. */
  deadlines: Record<string, number>;
  /** Whether the remaining budget is stamped on each dispatch's wire copy. */
  propagateBudget: boolean;
  /** Dispatch floor in ms — remaining budget at or below this expires without a call. */
  minAttemptBudgetMs: number;
}

/**
 * WR-341: partial revision of the live delivery-deadline config.
 * `deadlines` merges per endpoint: a number sets that endpoint's
 * deadline, `null` deletes it — deleting the last endpoint leaves an
 * empty map, and the feature stays configured (it does not switch
 * off). The two knobs merge the same way; omitted fields keep their
 * live values.
 */
export interface DeliveryDeadlineRevision {
  deadlines?: Record<string, number | null>;
  propagateBudget?: boolean;
  minAttemptBudgetMs?: number;
}

/** Fired when a delivery's end-to-end deadline expires before delivery (WR-76). */
export interface DeliveryDeadlineExceededInfo {
  /** Delivery id. */
  id: string;
  /** End-to-end trace ID. */
  traceId: string;
  /** Tenant id (WR-48); absent for the default tenant. */
  tenant?: string;
  /** Logical downstream endpoint (`targetUrl`). */
  endpoint: string;
  /** Attempts actually consumed before the deadline expired (never fabricated). */
  attempts: number;
  /** Milliseconds elapsed from queue admission to expiry. */
  elapsedMs: number;
  /** The endpoint's configured deadline in ms. */
  deadlineMs: number;
}

/**
 * The terminal error carried into the dead-letter entry when a
 * delivery's end-to-end deadline expires (WR-76). Classified
 * `"retryable"` — the payload was not poison, the relay simply ran out
 * of SLO — so the dead-letter record reads honestly.
 */
export class DeliveryDeadlineExceededError extends Error {
  /** Logical endpoint whose deadline expired. */
  readonly endpoint: string;
  /** Milliseconds elapsed from queue admission to expiry. */
  readonly elapsedMs: number;
  /** The endpoint's configured deadline in ms. */
  readonly deadlineMs: number;
  constructor(endpoint: string, elapsedMs: number, deadlineMs: number) {
    super(
      `delivery deadline exceeded for ${endpoint}: ${Math.round(elapsedMs)}ms elapsed (deadline ${deadlineMs}ms)`
    );
    this.name = "DeliveryDeadlineExceededError";
    this.endpoint = endpoint;
    this.elapsedMs = elapsedMs;
    this.deadlineMs = deadlineMs;
  }
}

/** What a scheduled-delivery journal recovery (WR-133) restored. */
export interface ScheduledRestoredInfo {
  dir: string;
  /** Parked items restored into the delay queue (still future-dated). */
  restoredParked: number;
  /** Items past-due at recovery, sent straight to the normal path. */
  restoredPastDue: number;
  skippedLines: number;
}

/**
 * Circuit state-change observer (WR-365): called on every transition
 * (closed->open, open->half_open, half_open->closed, half_open->open).
 * The fourth argument is the tenant (WR-48) whose breaker instance
 * transitioned; absent for the default tenant. Live-revisable via
 * `RetryQueue.reviseCircuitStateChangeCallback` — `null` clears back
 * to no observer.
 */
export type CircuitStateChangeCallback = (
  endpoint: string,
  from: CircuitState,
  to: CircuitState,
  tenant?: string
) => void;

export interface RetryQueueOptions {
  /** Sender function; defaults to a no-op success sender. Injectable for tests. */
  sender?: Sender;
  /**
   * WR-91: in-flight outbound request coalescing (see `src/coalesce.ts`).
   * When enabled, concurrent attempts carrying the identical logical
   * request — same tenant, same physical `targetUrl`, same payload
   * bytes — merge into a single physical outbound attempt: the first
   * delivery sends, the rest attach to its outcome. Every member still
   * gets its own audit events, delivery counters, latency sample, and
   * retry schedule; only the downstream-facing control plane (circuit
   * breaker, failover/weighted routing, adaptive backoff) is recorded
   * once, by the leader. `true` enables with defaults, an options
   * object tunes it; `false`/absent (default) keeps the pre-WR-91
   * behavior where every delivery is its own attempt. Invalid values
   * throw `RangeError` at construction.
   */
  coalesce?: boolean | CoalescingOptions;
  /** Base delay in ms for the exponential backoff. Default: 1000. Must be > 0. */
  baseDelayMs?: number;
  /** Maximum delay in ms between attempts. Default: 60000. Must be > 0. */
  maxDelayMs?: number;
  /** Total attempts per item (initial try + retries). Default: 5. Must be >= 1. */
  maxAttempts?: number;
  /** Jitter added to each delay in ms (uniform 0..jitterMs). Default: 100. Must be >= 0. */
  jitterMs?: number;
  /** Jitter strategy; see {@link JitterStrategy}. Default: "additive". */
  jitterStrategy?: JitterStrategy;
  /**
   * WR-172: named retry policies (see `src/retry-policy.ts`). Each entry
   * registers a policy under its `name` before any endpoint assignment
   * is validated — invalid policies throw `RangeError` at construction,
   * exactly like the global retry parameters above. Policies are
   * re-registrable at runtime via
   * {@link RetryQueue.registerRetryPolicy}; the queue reads the registry
   * at schedule time, so an update only affects future scheduling.
   */
  retryPolicies?: NamedRetryPolicy[];
  /**
   * WR-172: per-endpoint retry-policy assignment — exact `targetUrl`
   * (the logical endpoint) to a registered policy name. Every name
   * must be registered (via `retryPolicies` or
   * {@link RetryQueue.registerRetryPolicy}); an unknown name throws
   * `RangeError` at construction. Endpoints not listed here keep the
   * global retry config. Mutable at runtime via
   * {@link RetryQueue.setEndpointRetryPolicy} /
   * {@link RetryQueue.clearEndpointRetryPolicy} and WR-32 hot-reload
   * (`updateEndpointConfig` with a `retryPolicyName` patch).
   */
  endpointRetryPolicies?: Record<string, string>;
  /**
   * WR-178: per-endpoint per-status retry policies (see
   * `src/status-retry.ts`) — exact `targetUrl` (the logical endpoint)
   * to a policy keyed by status selector (`"429"` exact beats `"5xx"`
   * class). The matched entry tunes *only* the delay schedule and the
   * attempt budget for retries failing with that status; a
   * `Retry-After` (429/503, WR-30) composes as `max(policy delay,
   * retryAfterMs)`, never ignored. Every config is validated with
   * `RangeError` at construction, exactly like `endpointRetryPolicies`.
   * Endpoints not listed here keep the WR-172 policy / global schedule.
   * Mutable at runtime via
   * {@link RetryQueue.setEndpointStatusRetryPolicy} /
   * {@link RetryQueue.clearEndpointStatusRetryPolicy} and WR-32
   * hot-reload (`updateEndpointConfig` with a `statusRetryPolicy`
   * patch, `null` clears).
   */
  endpointStatusRetryPolicies?: Record<string, StatusRetryPolicyConfig>;
  /**
   * Adaptive backoff (WR-59; see `src/adaptive-backoff.ts`): scales the
   * exponential backoff's *base* per endpoint from recent delivery
   * outcomes — consecutive retryable failures double it toward
   * `maxBaseMs`, successes halve it back toward `minBaseMs`. The
   * exponent, jitter strategy (WR-02), and `maxDelayMs` cap are
   * untouched. Composes orthogonally with the global retry budget
   * (WR-38): the budget gate runs before the backoff is computed, so a
   * budget-parked retry waits on the budget, not on an inflated base.
   * Disabled by default (absent = the classic fixed-base backoff).
   * Invalid values throw `RangeError` at construction.
   */
  adaptiveBackoff?: AdaptiveBackoffOptions;
  /**
   * Adaptive outbound concurrency (WR-94; see `src/adaptive-concurrency.ts`):
   * an outcome-driven AIMD cap per endpoint — additive increase per
   * healthy outcome window, multiplicative decrease per congested window.
   * The effective per-endpoint limit is `min(maxConcurrentPerEndpoint,
   * adaptive)`: the adaptive cap can only ever tighten the fixed WR-06
   * cap, never exceed it. Orthogonal to WR-59 adaptive backoff (backoff
   * tunes delay, AIMD tunes concurrency). Disabled by default (absent =
   * the fixed cap alone). Invalid values throw `RangeError` at
   * construction.
   */
  adaptiveConcurrency?: AdaptiveConcurrencyOptions;
  /**
   * Per-(tenant, endpoint) outbound rate limiting (WR-97; see
   * `src/tenant-ratelimit.ts`): a token bucket per (tenant, endpoint)
   * scope — `burst` capacity refilled at `refillPerSecond` — with
   * per-endpoint overrides of the tenant-level defaults. Two over-limit
   * modes:
   *
   * - `"queue"` (default): enforced at dispatch — an over-limit attempt
   *   is rescheduled for the next token refill, never dropped, never
   *   charged to the retry budget, and never reported to the circuit
   *   breaker or the WR-94 AIMD controller as an outcome. Composes with
   *   WR-91 coalescing: the rescheduled delivery keeps its full
   *   lifecycle and still dispatches through the coalescing sender.
   * - `"reject-429"`: enforced at intake via `admitTenantDelivery()` —
   *   an over-limit admission is answered 429 with `retry-after`
   *   instead of entering the queue; the token is consumed at admission
   *   so the dispatch path never re-checks in this mode.
   *
   * Orthogonal to WR-94 AIMD: this paces *rate* (deliveries per second),
   * AIMD paces *concurrency* (simultaneous in-flight attempts). Disabled
   * by default (absent = unlimited). Invalid values throw `RangeError`
   * at construction.
   */
  tenantRateLimit?: TenantRateLimitOptions;
  /**
   * Per-endpoint outbound token-bucket rate limiting (WR-154; see
   * `src/outbound-ratelimit.ts`). Opt-in: `{ refillRps, burst }` paces
   * *outbound* dispatch attempts per endpoint (`targetUrl`, tenant
   * agnostic) — each send attempt costs one token; an over-limit
   * attempt is rescheduled for the next token refill (never dropped,
   * never charged to the retry budget, never shown to the circuit
   * breaker as an outcome), with a little jitter so many delayed items
   * do not re-check in lockstep.
   *
   * Orthogonal to WR-97 (the per-(tenant, endpoint) limiter, same
   * bucket mechanics reused) and to WR-150 endpoint auto-disable
   * (throttling only paces; only auto-disable stops delivery).
   * Throttled attempts bump `relay_ratelimit_throttled_total{endpoint}`
   * and emit the canonical `rate_limited` OTLP event. Disabled by
   * default (absent = unlimited). Invalid values throw `RangeError` at
   * construction.
   */
  outboundRateLimit?: OutboundRateLimitOptions;
  /**
   * Structured delivery receipts (WR-155; see `src/delivery-receipt.ts`).
   * Opt-in: every terminal delivery — delivered or dead-lettered —
   * produces a `DeliveryReceipt{deliveryId, endpoint, attempt, latencyMs,
   * statusCode, outcome}` (the business-semantic delivery record,
   * complementary to metrics/audit), fires the matching
   * `onDelivered`/`onFailed` callback, and lands in a bounded in-memory
   * log with an optional append-only JSONL journal (`journalDir`).
   * Query with `getDeliveryReceipts()`, export with
   * `exportDeliveryReceipts()`. Callback failures are isolated — they
   * never break the delivery path. The observers are live-revisable
   * via `RetryQueue.reviseDeliveryReceiptCallbacks` (WR-467) — the new
   * hooks take effect from the next terminal delivery; receipts that
   * already fired are never re-delivered. Disabled by default (absent = zero
   * overhead: no receipts are built, no callbacks fire, no store exists).
   */
  deliveryReceipts?: DeliveryReceiptOptions;
  /**
   * Random source in [0, 1) used for jitter; defaults to `Math.random`.
   * Injectable so tests can verify jitter bounds deterministically.
   */
  random?: () => number;
  /**
   * Scheduler factory; defaults to the real setTimeout. Injectable so tests
   * can run deterministically. Returns a handle with an `unref`-style
   * `clear()` method. Also accepts a clearTimer to cancel pending timeouts.
   */
  setTimer?: (fn: () => void, ms: number) => { clear(): void };
  clearTimer?: (handle: { clear(): void }) => void;
  /**
   * Maximum concurrent in-flight deliveries per endpoint (`targetUrl`).
   * Deliveries beyond the limit wait in FIFO order for a slot. Default:
   * `Infinity` (no limit). Must be a positive integer or `Infinity`.
   */
  maxConcurrentPerEndpoint?: number;
  /**
   * Callback when an item exhausts all attempts and moves to dead-letter —
   * or is dead-lettered immediately as non-retryable. `failureClass` is
   * the classification of the final failure (see `src/failure.ts`); it is
   * an optional fourth parameter so existing callbacks keep compiling.
   * `summary` is the WR-54 response summary of the last attempt — only
   * the status code is known (from the failing HTTP response), the rest
   * is honestly `"unavailable"`. Also optional, for the same reason.
   */
  onDeadLetter?: (
    item: RetryItem,
    attempts: number,
    lastError: unknown,
    failureClass?: FailureClass,
    summary?: DownstreamResponseSummary
  ) => void;
  /**
   * Callback when an item is successfully delivered. `summary` is the
   * WR-54 downstream response summary (status code, byte count, TTFB,
   * body fingerprint); an optional third parameter so existing callbacks
   * keep compiling. A custom sender returning `void` still yields a
   * summary — every field honestly marked `"unavailable"`.
   */
  onDelivered?: (item: RetryItem, attempts: number, summary?: DownstreamResponseSummary) => void;
  /**
   * WR-147: downstream error-budget burn-rate alerting (Google SRE
   * style, see `src/error-budget.ts`). When set, every delivery attempt
   * outcome feeds the per-endpoint monitor, which alerts (edge-triggered)
   * when both the fast (default 1h) and slow (default 6h) burn rates
   * exceed `alertThreshold` × the budgeted error rate. The alert only
   * notifies — it never blocks, delays, or reroutes a delivery, so it is
   * orthogonal to the circuit breaker above (which *does* gate
   * dispatches) and to WR-34 active probing. A throwing
   * `onBurnRateAlert` can never break the delivery path. Disabled by
   * default (`undefined`) — the relay then behaves exactly as before.
   */
  errorBudget?: ErrorBudgetOptions;
  /**
   * Per-endpoint circuit breaker (see `src/circuit.ts`). When set,
   * `failureThreshold` consecutive delivery failures trip the endpoint's
   * circuit open for `cooldownMs`: attempts made while the circuit is open
   * are parked — rescheduled without consuming the retry budget — instead
   * of hammering a down endpoint. After the cooldown a single half-open
   * probe is let through; its success closes the circuit, its failure
   * re-opens it and restarts the cooldown. Disabled by default.
   */
  circuitBreaker?: CircuitBreakerOptions;
  /**
   * Called on every circuit state transition
   * (closed->open, open->half_open, half_open->closed, half_open->open).
   * Takes precedence over `circuitBreaker.onStateChange` when both are set.
   * The fourth argument is the tenant (WR-48) whose breaker instance
   * transitioned; absent for the default tenant.
   */
  onCircuitStateChange?: CircuitStateChangeCallback;
  /**
   * WR-199: endpoint dependency graph (see `src/endpoint-dependencies.ts`).
   * An endpoint may declare `dependsOn` target URL(s); while any
   * (transitive) dependency's circuit is not closed, the dependent
   * pauses dispatch — parked deliveries re-check without burning a
   * retry-budget token, consuming an attempt, or touching the
   * dependent's own circuit breaker — and resumes automatically on
   * recovery. A dependency cycle throws `RangeError` at construction
   * (fail-fast). Orthogonal to WR-39 failover (routing *within* one
   * endpoint) and WR-106 quorum (fan-out confirmation): this gates
   * *whether* an endpoint may dispatch at all, based on *other*
   * endpoints' health. Opt-in: absent by default (zero behavior change).
   */
  endpointDependencies?: EndpointDependencyOptions;
  /**
   * WR-199: ms between dependency-health rechecks for a parked
   * dependent when the dependency's own cooldown horizon is unknown
   * (no breaker configured). Default: 1000. Must be > 0.
   */
  dependencyRecheckMs?: number;
  /**
   * WR-199: called once when an endpoint becomes blocked by a
   * dependency (edge-triggered). The server audits this as
   * `endpoint_dependency_blocked`.
   */
  onEndpointDependencyBlocked?: (info: EndpointDependencyTransitionInfo) => void;
  /**
   * WR-199: called once when an endpoint recovers from dependency
   * block (edge-triggered). The server audits this as
   * `endpoint_dependency_unblocked`.
   */
  onEndpointDependencyUnblocked?: (info: EndpointDependencyTransitionInfo) => void;
  /**
   * WR-148: slow-start recovery ramp (see `src/slowstart.ts`). When set,
   * a breaker's half_open -> closed transition starts a per-endpoint
   * ramp instead of restoring the full concurrency limit at once: the
   * effective limit drops to `floor` (default 1) and climbs an
   * exponential (`1 -> 2 -> 4`) or additive (`+1`) curve per successful
   * delivery until it reaches the ceiling (default: the fixed
   * `maxConcurrentPerEndpoint` cap). A failure mid-ramp drops the limit
   * back to the floor instantly. The effective per-endpoint limit is
   * `min(fixed, adaptive, ramp)` — the ramp can only ever pace recovery,
   * never exceed the steady-state limits. Disabled by default; and
   * without a `circuitBreaker` configured the ramp can never start, so
   * the option alone changes nothing. WR-476: live-enablable —
   * `reviseSlowStart` installs the resolved config on an unconfigured
   * queue (a circuit breaker must already be configured).
   */
  slowStart?: SlowStartOptions;
  /**
   * WR-149: dead-letter replay idempotency guard (see
   * `src/replay-idempotency.ts`). When set, `replayDeadLetter(s)` checks
   * whether the same (endpoint, payload) was *delivered after* the entry
   * was dead-lettered — the downstream already holds a newer copy, so
   * the replay is suppressed (the entry stays dead-lettered) instead of
   * repeating the business action (the classic lost-response payment
   * callback). An explicit `force` replays anyway. The index is
   * in-memory and bounded (`maxEntries` / `windowMs`); a restart clears
   * it, so the guard degrades to plain replay after a crash. The two
   * tunables are live-revisable via `reviseReplayIdempotency` (WR-441).
   * Disabled by default.
   */
  replayIdempotency?: ReplayIdempotencyOptions;
  /**
   * WR-149: called when the replay-idempotency guard suppresses
   * replaying a dead letter (the downstream holds a newer delivered
   * copy). The server routes this into the audit log as
   * `replay_skipped_delivered`; library users get the hook directly.
   */
  onReplaySkipped?: (info: ReplaySkippedInfo) => void;
  /**
   * WR-149: called when an operator `force` overrides the
   * replay-idempotency guard (only when the guard is enabled and a
   * newer delivered copy actually exists). The server routes this into
   * the audit log as `replay_forced`; library users get the hook
   * directly.
   */
  onReplayForced?: (info: ReplayForcedInfo) => void;
  /**
   * Opt-in active health probing of downstream endpoints (see
   * `src/downstream-probe.ts`). When set, each listed endpoint gets a timed HEAD (or
   * GET) request every `intervalMs` on a lightweight path — independent
   * of the delivery queue, so probes never consume the retry budget and
   * never touch the latency tracker, quota, or batching. Each probe
   * outcome is reported to the circuit breaker exactly like a delivery
   * outcome: `failureThreshold` consecutive probe failures trip the
   * circuit open *before* real deliveries have to fail, and a success
   * resets the counter like any success (a success never closes an open
   * circuit early — recovery still flows through cooldown → half-open).
   * Probe outcomes are counted in the Prometheus exposition
   * (`relay_probe_total`, `relay_probe_consecutive_failures`) and audited
   * via `onProbeAudit`. Disabled by default. The cadence knobs
   * (`intervalMs` / `timeoutMs` / `method`) are live-revisable at
   * runtime via `reviseProbe()` (WR-355), and the probed endpoint list
   * itself is live-revisable via `reviseProbeEndpoints()` (WR-356).
   */
  probe?: ProbeOptions;
  /**
   * Called for every probe outcome worth auditing: `probe_failed` on each
   * failed probe (with the current consecutive-failure streak) and
   * `probe_recovered` when a failing endpoint answers again. The server
   * routes these into the audit log; library users get the hook directly.
   * Live-revisable at runtime via `reviseProbeAuditCallback()` (WR-404) —
   * the replacement takes effect from the next probe round, and
   * `probe_endpoints_revised` (WR-356) flows through the same channel.
   */
  onProbeAudit?: (event: ProbeAuditEvent) => void;
  /**
   * WR-359: called exactly once per real `reviseEndpointHealth`
   * revision with the `endpoint_health_revised` event (previous /
   * current config, all eight knobs). The server routes it into the
   * audit log; library users get the hook directly. Not called for a
   * same-value or empty patch (those never reach this hook — the
   * former is a silent no-op, the latter throws `RangeError`).
   * Live-revisable at runtime via `reviseEndpointHealthAuditCallback()`
   * (WR-408) — the replacement takes effect from the next real revision.
   */
  onEndpointHealthAudit?: (event: EndpointHealthRevisedAuditEvent) => void;
  /**
   * Called after `updateEndpointConfig` applies a hot-reload patch, with
   * the endpoint and the before/after diff of every patched field. The
   * server routes this into the audit log as `endpoint_config_updated`;
   * library users get the same observability hook directly.
   * Live-revisable at runtime via `reviseConfigChangeCallback()`
   * (WR-409) — the replacement takes effect from the next
   * `updateEndpointConfig` patch.
   */
  onConfigChange?: (endpoint: string, changes: ConfigChange[]) => void;
  /**
   * Seals dead-letter payloads at rest: when set, a dead-lettered item's
   * `payload` is replaced by an `encryptedPayload` envelope (default
   * {@link AesGcmEncryptor} via `node:crypto`, zero dependencies) and
   * `replayDeadLetter` transparently decrypts before re-queueing. Unset by
   * default, in which case dead-letter payloads are kept in the clear.
   */
  payloadEncryptor?: PayloadEncryptor;
  /**
   * WR-54: opt-in full downstream response body capture in the audit
   * trail. Off by default — a delivery's audit footprint is just the
   * response summary (status code, byte count, TTFB, body fingerprint),
   * never the body, so sensitive downstream payloads never land on disk
   * unasked. When `true`, the full captured body is sealed with the WR-11
   * `payloadEncryptor` and stored as `response_summary.capturedBody` (an
   * `EncryptedPayload` envelope) on every `delivered` audit event.
   * Requires `payloadEncryptor`: enabling capture without one throws
   * `RangeError` at construction (fail-fast — logging response bodies in
   * the clear would silently defeat the default). Dead-letter events
   * never carry a body: a failed attempt has nothing worth capturing.
   */
  responseBodyCapture?: boolean;
  /**
   * WR-72: field-level masking for captured response bodies (see
   * `src/masking.ts`). When set and the endpoint has rules, a JSON
   * response body is masked *before* the WR-11 encryptor seals it into
   * `response_summary.capturedBody` — raw values never reach the
   * ciphertext. Non-JSON bodies pass through untouched (field paths
   * cannot apply). The summary's `bodyFingerprintSha256` still covers
   * the original bytes, so correlation/dedup keep working on what the
   * downstream actually sent.
   */
  fieldMask?: FieldMask;
  /**
   * Urgent delivery lane for items with `priority: "urgent"` (see
   * {@link DeliveryPriority}). The lane is always available when an item is
   * marked urgent; these options only tune it (defaults are sane: immediate
   * retries, 100 urgent attempts/sec per endpoint).
   */
  urgent?: UrgentLaneOptions;
  /**
   * Accepted→delivered latency SLO tracking (see `src/latency.ts`). When
   * set, `enqueue()` starts each delivery's clock, a successful `deliver()`
   * samples it into the endpoint's rolling window, dead-lettered items are
   * discarded without sampling, and `onSloMiss` fires per delivery slower
   * than `sloMs`. Disabled by default.
   */
  latency?: LatencyOptions;
  /**
   * WR-677: online changepoint detection for per-endpoint
   * accepted→delivered latency (see `src/changepoint.ts`, WR-177).
   * When set, every successful delivery feeds its accepted→delivered
   * latency sample — the same sample source the WR-13
   * {@link LatencyTracker} records — into a per-endpoint Page-Hinkley
   * detector, and `onLatencyRegimeChange` fires when an endpoint's
   * latency *distribution* shifts (endpoint, direction, detection
   * time, before/after p50/p95). It complements the fixed-threshold
   * SLO alerting above: a persistent degradation that stays below
   * `sloMs` still alarms. The option is independent of `latency` —
   * with no latency tracker configured the queue keeps its own
   * accepted clock for the detector, so enabling this alone works.
   * Callback exceptions are swallowed and never affect delivery.
   * Detection is observe-only: no circuit-breaking, degradation, or
   * persistence follows from an alarm. Read the counters back via
   * `getLatencyChangepointStats()` / `GET /latency-changepoint-stats`.
   * Disabled by default (`undefined`) — the relay then behaves
   * exactly as before, with no detector instances. Invalid values
   * throw `RangeError` at construction.
   */
  latencyChangepoint?: ChangepointOptions;
  /**
   * WR-678: DNS SRV endpoint discovery (see `src/srv-discovery.ts`,
   * WR-211). When set, a physical target of the form
   * `srv+https://_service._proto.host/path` (or `srv+http://...`) is
   * resolved through RFC 2782 SRV records on every delivery attempt
   * — the record set is TTL-cached and re-selected per attempt, so
   * weighted targets still spread inside the TTL — and the wire copy
   * goes to the selected host:port with scheme, path, and query
   * preserved. Discovery is fail-closed: no records, a `.` target,
   * or a resolver error fails the attempt as a retryable delivery
   * failure and the sender is never called — the logical host is
   * never guessed as a fallback. Ordinary http(s) targets are
   * untouched, and a `srv+` target without this opt-in is delivered
   * exactly as before (the sender sees it verbatim and fails on the
   * unknown scheme). Read the counters back via
   * `getSrvDiscoveryStats()` / `GET /srv-discovery-stats`. Disabled
   * by default (`undefined`). Invalid values throw `RangeError` at
   * construction.
   */
  srvDiscovery?: SrvDiscoveryOptions;
  /**
   * WR-179: outbound endpoint health scoring (see
   * `src/endpoint-health.ts`). When set, every leader-only delivery
   * verdict feeds the per-(tenant, endpoint) health tracker: the 0–100
   * score weights the success-rate EWMA against the p95 latency
   * deviation from `sloMs`, with a penalty while the endpoint's circuit
   * is open. Scores strictly below `degradeThreshold` fire
   * `onEndpointDegraded` (once per degradation episode, carrying the
   * consecutive low-score count); scores back strictly above
   * `recoverThreshold` fire `onEndpointRecovered` — hysteresis, so a
   * hovering score never flaps. The score is exposed as
   * `relay_endpoint_health_score{endpoint}` and via
   * `getEndpointHealthStats()` / `GET /endpoint-health`. Disabled by
   * default (`undefined`) — the relay then behaves exactly as before,
   * with no tracker instances and no health series.
   */
  endpointHealth?: EndpointHealthOptions;
  /**
   * Delivery-latency phase breakdown (WR-95; see
   * `src/latency-phases.ts`). When set, the queue records per-phase
   * samples (dns/connect/tls/firstByte/body, as measured by the sender)
   * into per-endpoint rolling windows and attributes the dominant phase
   * on every WR-13 SLO miss. Unavailable phases are never fabricated —
   * the sender reports only what it could measure. Disabled by default
   * (absent = zero phase bookkeeping). Invalid values throw `RangeError`
   * at construction.
   */
  latencyPhases?: LatencyPhaseOptions;
  /**
   * Per-endpoint delivery quota (see `src/quota.ts`). When set, each send
   * attempt costs one token from the endpoint's per-minute bucket; an
   * attempt that finds an empty bucket is rescheduled for the next token
   * refill — never dropped, and never counted against the retry budget or
   * the circuit breaker. Disabled (unlimited) by default.
   */
  quota?: QuotaOptions;
  /**
   * WR-137: per-tenant monthly delivery budget (see `src/budget.ts`).
   * Counts terminal `delivered` outcomes (the WR-78 billing vocabulary)
   * against each tenant's allowance; an over-budget tenant's dispatches
   * are rescheduled for the next UTC month — never dropped, never
   * charged to the retry budget, never shown to the circuit breaker —
   * exactly the WR-15 quota pattern, tenant-scoped and
   * calendar-month-windowed. A tenant without a configured budget is
   * unlimited, so the default relay is byte-identical to the pre-WR-137
   * one. Configure budgets at construction (`budgets`) or at runtime
   * (`setTenantBudget`).
   */
  budget?: TenantBudgetOptions;
  /**
   * Batch delivery merging (see `src/batch.ts`). When set, normal-priority
   * items for the same endpoint are held for `windowMs` and merged into a
   * single delivery with a JSON envelope (uniform contract: even a lone
   * item is wrapped). Urgent items bypass batching and go out immediately.
   * Disabled by default.
   */
  batch?: BatchOptions;
  /**
   * Per-endpoint ordered delivery (see `src/ordered.ts`). When enabled,
   * an endpoint's deliveries leave the relay in receive order: the head
   * of the line must reach a terminal state (`delivered` / `dead_letter`)
   * before the next item dispatches — followers held behind a retrying,
   * backing-off, or circuit/quota-parked head consume no attempt, no
   * retry budget, no quota token, and no circuit verdict.
   *
   * Forms (the same exact-`targetUrl` keying convention as
   * `tlsPins` / `responseValidators`):
   *
   * - `true`: every endpoint ordered, with default options.
   * - `OrderedModeOptions`: `{ enabled?, maxHeadOfLineHoldMs?, now? }`
   *   for every endpoint.
   * - `Record<string, boolean | OrderedModeOptions>`: exact `targetUrl`
   *   → per-endpoint config; only endpoints with a truthy config are
   *   ordered.
   *
   * Poison-message policy: `maxHeadOfLineHoldMs` bounds how long a head
   * may stay unsettled before it is parked into the dead-letter list
   * (failure class `"head_of_line_timeout"`, never silently dropped) and
   * the line advances. Default: `Infinity` — the head is held until it
   * settles, so ordering is never broken by a timer; opt into a finite
   * bound explicitly. Invalid values throw `RangeError` at construction.
   *
   * Disabled by default (absent = unordered, exactly the pre-WR-113
   * behavior).
   */
  ordered?: boolean | OrderedModeOptions | Record<string, boolean | OrderedModeOptions>;
  /**
   * Called for ordered-delivery transitions worth auditing:
   * `ordered_bypassed` every time an urgent item skips the ordered gate
   * (the urgent lane bypasses ordering by default — low-latency
   * semantics win), and `head_of_line_parked` when a stuck head is
   * parked into the dead-letter list. The server writes both into the
   * audit log; library users get the hook directly.
   *
   * Live-revisable via `RetryQueue.reviseOrderedAuditCallback` (WR-401) —
   * `null` clears back to no observer. Under `RelayServer` this field
   * holds the server's audit closure, so direct calls there would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseOrderedAuditCallback` instead.
   */
  onOrderedAudit?: (event: OrderedAuditEvent) => void;
  /**
   * Per-endpoint downstream response semantic validators (WR-37; see
   * {@link ResponseValidator}). Either a single validator applied to every
   * endpoint, or a record mapping exact `targetUrl` to its validator (the
   * same exact-match convention as `tlsPins`). Non-function values throw
   * `TypeError` at construction. Disabled by default.
   */
  responseValidators?: ResponseValidator | Record<string, ResponseValidator>;
  /**
   * Called once per delivery attempt that fails downstream semantic
   * validation. The server audits these as `failed` with
   * `reason: "semantic_failed"`.
   *
   * Live-revisable via `RetryQueue.reviseSemanticFailureCallback` (WR-386) —
   * `null` clears back to no observer. Under `RelayServer` this field
   * holds the server's audit closure, so direct calls there would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseSemanticFailureCallback` instead.
   */
  onSemanticFailure?: (info: SemanticFailureInfo) => void;
  /**
   * Per-endpoint declarative response assertions (WR-118; see
   * `src/response-assertions.ts`) — the declarative sibling of WR-37's
   * programmatic `responseValidators`. An array of rules, each binding
   * an exact `targetUrl` to an expected-status whitelist (default: all
   * 2xx) plus JSON-body assertions (`$.status == "ok"` style) that run
   * on responses that would otherwise be delivered.
   *
   * A failing assertion is a retryable delivery failure
   * (`failure_class: "assertion_failed"`): it goes through the normal
   * backoff lane, trips the WR-10 breaker like any retryable failure,
   * and honors the retry budget. Evaluation is fail-closed — a body
   * that is not JSON, a path that resolves to nothing, or an
   * evaluation error counts as a failure, never a silent pass.
   *
   * Illegal rules (bad path syntax, unknown operator, missing `value`,
   * empty status whitelist, duplicate `targetUrl`) throw `RangeError`
   * at construction — fail-fast, with zero partial application.
   * Disabled by default: endpoints without a rule behave exactly as
   * before.
   */
  responseAssertions?: ResponseAssertionRule[];
  /**
   * Called once per delivery attempt that fails a response assertion.
   * The server audits these as `failed` with
   * `reason: "assertion_failed"`.
   *
   * Live-revisable via `RetryQueue.reviseAssertionFailureCallback` (WR-390) —
   * `null` clears back to no observer. Under `RelayServer` this field
   * holds the server's audit closure, so direct calls there would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseAssertionFailureCallback` instead.
   */
  onAssertionFailure?: (info: AssertionFailureInfo) => void;
  /**
   * Global retry budget (WR-38; see `src/retry-budget.ts`). Caps scheduled
   * *retries* — not first attempts — at `retriesPerMinute` per minute,
   * across all endpoints. When the budget is exhausted, a failed attempt's
   * retry is parked until the next token refill: never dropped, and the
   * parking itself consumes neither the item's retry budget nor a circuit
   * event. Retries resume automatically when the budget recovers.
   * Disabled by default; a present-but-empty object uses a generous
   * default budget.
   */
  retryBudget?: RetryBudgetOptions;
  /**
   * WR-200: per-tenant retry budget (see `src/tenant-retry-budget.ts`).
   * Every tenant gets its own token bucket for scheduled retries; a
   * tenant whose bucket is exhausted parks only its own retries until
   * the next refill — never dropped, never burned against the attempt
   * budget, never touching the circuit breaker. Gate order per retry:
   * per-endpoint override (WR-125) -> per-tenant (this) -> global
   * (WR-38). Orthogonal to WR-38 (cross-tenant master gate) and WR-137
   * (per-tenant monthly *delivery* budget — a billing dimension, not a
   * retry gate). Opt-in: absent by default (zero behavior change).
   */
  tenantRetryBudget?: TenantRetryBudgetOptions;
  /**
   * Called once per retry parked by the global retry budget. The server
   * audits these as `retry_budget_depleted`.
   *
   * Live-revisable via `RetryQueue.reviseRetryBudgetDepletedCallback` (WR-387) —
   * `null` clears back to no observer. Under `RelayServer` this field
   * holds the server's audit closure, so direct calls there would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseRetryBudgetDepletedCallback` instead.
   */
  onRetryBudgetDepleted?: (info: RetryBudgetDepletedInfo) => void;
  /**
   * Called once per failed attempt that schedules a retry — i.e. every
   * non-terminal failure. The server audits these as `retrying` (with the
   * error and the scheduled delay) so `GET /deliveries/:traceId` can
   * render the retry trajectory. Failures that dead-letter instead of
   * retrying go through `onDeadLetter`, not here.
   *
   * Live-revisable via `RetryQueue.reviseAttemptFailedCallback` (WR-384) —
   * `null` clears back to no observer. Under `RelayServer` this field
   * holds the server's audit closure, so direct calls there would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseAttemptFailedCallback` instead.
   */
  onAttemptFailed?: (info: AttemptFailedInfo) => void;
  /**
   * Per-endpoint delivery dry-run drill mode (WR-145; see
   * `src/delivery-dryrun.ts`): exact `targetUrl` → drill config. A
   * drill dispatch walks the intake-to-dispatch pipeline but answers
   * with a configurable canned response instead of a physical outbound
   * request — and never writes the circuit breaker, the dead-letter
   * queue, the retry budget, or quotas. Disabled by default: endpoints
   * without an entry behave exactly as before.
   */
  deliveryDryRun?: DeliveryDryRunOptions;
  /**
   * Called once per drill attempt outcome (WR-145). The server audits
   * these with `dry_run: true` (`delivered` / `retrying` /
   * `dry_run_exhausted` / `failed`), keeping drill traffic isolated
   * from real-traffic audit queries. Live-revisable via
   * `RetryQueue.reviseDryRunDeliveryCallback` (WR-403).
   */
  onDryRunDelivery?: (event: DryRunDeliveryEvent) => void;
  /**
   * Called every time a batch is flushed — i.e. a group of buffered events
   * became one merged delivery item. The server audits this as
   * `batch_flushed`. Live-revisable via
   * `RetryQueue.reviseBatchCallback` (WR-400) — the new observer takes
   * effect from the next flush.
   */
  onBatch?: (info: BatchInfo) => void;
  /**
   * Called once per starvation-guard activation episode (see
   * {@link StarvationGuardAuditEvent}): the deficit round-robin lane
   * scheduler started deferring urgent dispatches while normal deliveries
   * were backlogged. Edge-triggered — one call when the guard engages,
   * not one per deferred dispatch. The server audits these as
   * `starvation_guard_activated`; library users get the hook directly.
   *
   * Live-revisable via `RetryQueue.reviseStarvationGuardAuditCallback`
   * (WR-406) — `null` clears back to no observer. Under `RelayServer`
   * this field holds the server's audit closure, so direct calls there
   * would replace the audit wrapper; server users must go through
   * `RelayServer.reviseStarvationGuardAuditCallback` instead.
   */
  onStarvationGuardAudit?: (event: StarvationGuardAuditEvent) => void;
  /**
   * Called once per force-downgrade (see {@link UrgentDowngradedEvent}):
   * the WR-121 fast-lane starvation guard capped a consecutive urgent run
   * and moved one urgent delivery to the normal lane. Per-occurrence —
   * one call per downgraded item, not per episode. The server audits these
   * as `urgent_downgraded`; library users get the hook directly.
   *
   * Live-revisable via `RetryQueue.reviseUrgentDowngradedCallback`
   * (WR-389) — `null` clears back to no observer. Under `RelayServer`
   * this field holds the server's audit closure, so direct calls there
   * would replace the audit wrapper; server users must go through
   * `RelayServer.reviseUrgentDowngradedCallback` instead.
   */
  onUrgentDowngraded?: (event: UrgentDowngradedEvent) => void;
  /**
   * WR-137: called on the first over-budget dispatch for a tenant in a
   * UTC calendar month (see {@link TenantBudgetAuditEvent}). Edge-
   * triggered per tenant per month — one call, never an audit flood;
   * the month rollover re-arms it. The server audits these as
   * `budget_exceeded`; library users get the hook directly.
   * Live-revisable via `RetryQueue.reviseBudgetExceededCallback` —
   * `null` clears back to no observer.
   */
  onBudgetExceeded?: (event: TenantBudgetAuditEvent) => void;
  /**
   * Prometheus metrics tuning (see `src/metrics.ts`). Delivery counters
   * (`relay_deliveries_total`) and circuit gauges
   * (`relay_endpoint_circuit_state`) are always collected; the latency
   * histogram needs `latency` enabled too. Served by the operator
   * `GET /metrics` endpoint; `renderMetrics()` renders the exposition text
   * for embedding or testing.
   */
  metrics?: MetricsOptions;
  /**
   * Per-endpoint active/standby failover (see `src/failover.ts`): a
   * record of primary `targetUrl` -> `{ standbys, failureThreshold?,
   * autoFailback?, failbackIntervalMs? }`. When the active target's
   * circuit opens or it fails `failureThreshold` times in a row,
   * dispatches move to the next standby (audited as `failover_switched`,
   * counted in `relay_failover_switches_total`); with `autoFailback`
   * (default) the primary gets a probationary canary once the quiet
   * period passes. In-flight deliveries keep the target they were
   * dispatched with — a switch never cancels or reroutes them. Invalid
   * configs throw `RangeError` at construction.
   */
  failover?: FailoverConfig;
  /**
   * Failover clock in ms; defaults to `Date.now`. Injectable for
   * deterministic tests (drives the failback quiet period).
   */
  failoverNow?: () => number;
  /**
   * Called on every failover switch (to a standby, failback to the
   * primary, or manual reset). Edge-triggered — one call per switch, not
   * one per failed attempt. The server audits these as
   * `failover_switched`; library users get the hook directly.
   * Live-revisable via `RetryQueue.reviseFailoverSwitchCallback` —
   * `null` clears back to no observer.
   */
  onFailoverSwitch?: (event: FailoverSwitchEvent) => void;
  /**
   * Endpoint canary rollout (see `src/canary-rollout.ts`), opt-in per
   * endpoint: a record of primary `targetUrl` -> `{ candidate, steps?,
   * dwellMs?, maxConsecutiveStepFailures?, maxStepFailureRate?,
   * minStepSamples? }`. Traffic ramps to the candidate in percentage
   * steps (default [1, 5, 25, 50, 100], each held `dwellMs`); the
   * candidate promotes permanently after the final step's dwell, and
   * rolls back to the primary immediately when its per-step error
   * budget burns (consecutive failures or failure rate). Transitions
   * are audited as `canary_step_advanced` / `canary_rolled_back` /
   * `canary_promoted` and counted in
   * `relay_canary_rollout_events_total`. Mutually exclusive with
   * `weighted`, `failover`, and `consistentHash` per endpoint:
   * configuring two routers for the same endpoint throws `RangeError`
   * at construction. Invalid configs throw `RangeError` at construction.
   */
  canaryRollouts?: CanaryRolloutConfig;
  /**
   * Canary rollout clock in ms; defaults to `Date.now`. Injectable for
   * deterministic tests (drives the per-step dwell).
   */
  canaryNow?: () => number;
  /**
   * Canary rollout sampling source in [0, 1); defaults to
   * `Math.random`. Injectable for deterministic tests.
   */
  canaryRandom?: () => number;
  /**
   * Called on every canary rollout transition (step advance, rollback,
   * promotion). Edge-triggered — one call per transition, not one per
   * dispatch. The server audits these; library users get the hook
   * directly.
   * Live-revisable via `RetryQueue.reviseCanaryRolloutEventCallback` —
   * `null` clears back to no observer.
   */
  onCanaryRolloutEvent?: (event: CanaryRolloutEvent) => void;
  /**
   * Weighted multi-target outbound dispatch (see `src/weighted.ts`),
   * opt-in per endpoint: a record of logical endpoint -> `{ targets: [{
   * targetUrl, weight }], failureThreshold?, recoveryIntervalMs? }`.
   * Every dispatch for a configured endpoint is spread across its
   * physical targets with a smooth weighted round-robin (zero
   * dependencies); only healthy targets join the rotation (circuit
   * breaker state plus the dispatcher's own consecutive-failure counter,
   * so it works with the breaker disabled). When every target is
   * unhealthy the first configured target is pinned and the normal
   * retry / dead-letter machinery owns the outcome. Weights are tunable
   * at runtime through `updateEndpointConfig` (`weighted` patch).
   * Mutually exclusive with `failover` per endpoint: configuring both
   * for the same endpoint throws `RangeError` at construction. Invalid
   * configs throw `RangeError` at construction.
   */
  weighted?: WeightedConfig;
  /**
   * Weighted dispatch clock in ms; defaults to `Date.now`. Injectable
   * for deterministic tests (drives the recovery interval).
   */
  weightedNow?: () => number;
  /**
   * Consistent-hash sticky routing (see `src/consistent-hash.ts`),
   * opt-in per endpoint: a record of logical endpoint -> `{ targets: [{
   * targetUrl }], virtualNodes?, stickyKey?, failureThreshold?,
   * recoveryIntervalMs? }`. Every dispatch for a configured endpoint is
   * routed to the physical target owning its sticky key (default
   * `["tenant", "endpoint"]`; also supports `"event"`), so the same
   * tenant keeps landing on the same target — for stateful downstreams
   * (session affinity, sharded consumers). Only healthy targets join the
   * ring (circuit breaker state plus the dispatcher's own
   * consecutive-failure counter, so it works with the breaker disabled);
   * adding or removing a target only remigrates the keys on the changed
   * arcs. When every target is unhealthy the first configured target is
   * pinned and the normal retry / dead-letter machinery owns the
   * outcome. Target lists are replaceable at runtime through
   * `updateEndpointConfig` (`consistentHash` patch). Mutually exclusive
   * with `weighted`, `failover`, and `weightTuning` per endpoint:
   * configuring more than one routing mode for the same endpoint throws
   * `RangeError` at construction. Invalid configs throw `RangeError` at
   * construction.
   */
  consistentHash?: ConsistentHashConfig;
  /**
   * Consistent-hash clock in ms; defaults to `Date.now`. Injectable for
   * deterministic tests (drives the recovery interval).
   */
  consistentHashNow?: () => number;
  /**
   * WR-201: adaptive weight tuning on top of WR-66 weighted dispatch.
   * Opt-in: periodically retunes each weighted endpoint's per-target
   * weights against their WR-179 health scores (EWMA-smoothed,
   * hysteresis-guarded, bounded single-round steps). Requires
   * `weighted` to be configured — configuring `weightTuning` without
   * it throws `RangeError` at construction. Every applied retune fires
   * `onWeightsRetuned` (audited as `weight_retuned` by the server).
   * Manual weight changes (WR-32 `updateEndpointConfig` `weighted`
   * patches) always win: they re-baseline the tuner. Defaults:
   * 60s interval, EWMA 0.3, 25% max step, 5-point hysteresis.
   */
  weightTuning?: WeightTuningOptions;
  /**
   * Delivery completion callbacks (WR-47; see `src/callback.ts`). Opt-in:
   * when a delivery reaches a terminal state (`delivered` or
   * `dead_letter`), the relay POSTs a signed receipt (traceId,
   * WR-44-style idempotency key, WR-26-style `x-relay-signature`) to the
   * caller's URL — the active counterpart to the passive
   * `GET /deliveries/:traceId` query. Disabled by default.
   * Live-revisable via `RetryQueue.reviseCompletionCallback` (WR-412) —
   * the receipt target, secrets, and knobs move at runtime; the
   * failure observer stays with
   * `reviseCompletionCallbackFailedCallback` (WR-398). WR-478: the
   * same call also *enables* the feature on a queue constructed
   * without it — a patch carrying a `url` installs the receipt
   * sender, omitted knobs taking the construction defaults.
   */
  completionCallback?: CompletionCallbackOptions;
  /**
   * Called once when a completion receipt exhausts its attempts
   * (`maxAttempts`, at most 3). The server audits these as
   * `callback_failed`. Receipts never enter the retry queue or the
   * dead-letter list — a failing callback cannot recurse.
   * Live-revisable via
   * `RetryQueue.reviseCompletionCallbackFailedCallback` (WR-398) — the
   * new observer takes effect from the next exhausted receipt.
   */
  onCompletionCallbackFailed?: (info: CompletionCallbackFailedInfo) => void;
  /**
   * Dead-letter storm escalation alerts (WR-93; see `src/escalation.ts`).
   * Opt-in, disabled by default: when the dead-letter count for one
   * (tenant, endpoint) scope inside the sliding window (`windowMs`,
   * default 10 minutes) reaches `threshold` (default 20), the relay
   * POSTs one HMAC-SHA256-signed JSON alert (`x-relay-signature`,
   * WR-26 style; `x-relay-key-id` when `keyId` is set) to the
   * operator's `url`.
   *
   * This is the aggregate counterpart to the WR-47 completion
   * callbacks: completion callbacks are per-delivery receipts to the
   * *caller's* URL (one POST per terminal delivery); storm escalation
   * is per-scope storm telemetry to the *operator's* URL (one POST per
   * threshold crossing). An operator drowning in per-delivery
   * `dead_letter` receipts gets one alert here instead.
   *
   * Edge-triggered with a cooldown: one storm produces one alert; the
   * scope rearms when the operator acknowledges (see
   * {@link RetryQueue.acknowledgeDeadLetterEscalation}) or when the
   * sliding-window count falls back below the threshold on its own.
   * A new episode starting inside `cooldownMs` (default 1 hour) of the
   * previous alert stays silent. Invalid values throw `RangeError` at
   * construction.
   */
  escalation?: DeadLetterEscalationOptions;
  /**
   * Called once when a storm alert is dispatched for a scope. The server
   * audits these as `dead_letter_escalated`. Live-revisable via
   * `RetryQueue.reviseDeadLetterEscalationCallbacks` (WR-394) — the new
   * observer takes effect from the next dispatched alert.
   */
  onDeadLetterEscalated?: (info: DeadLetterEscalatedInfo) => void;
  /**
   * Called once when a storm alert exhausts its POST attempts
   * (`maxAttempts`, at most 3). The server audits these as
   * `dead_letter_escalation_failed`. A failing alert never enters the
   * retry queue or the dead-letter list — alert delivery must not
   * recurse into the machinery it observes. Live-revisable via
   * `RetryQueue.reviseDeadLetterEscalationCallbacks` (WR-394) — the new
   * observer takes effect from the next exhausted alert.
   */
  onDeadLetterEscalationFailed?: (info: DeadLetterEscalationFailedInfo) => void;
  /**
   * Durable delivery queue (WR-49; see `src/durable-queue.ts`). Opt-in:
   * when set to a directory path, pending and backoff-waiting deliveries
   * plus the dead-letter list are journaled to `<dir>/queue.jsonl`
   * (append-only JSONL, fsync'd per append) and restored on restart —
   * retries resume with their remaining backoff and consumed attempts are
   * preserved. Payloads are sealed with the WR-11 `payloadEncryptor`
   * when one is configured, base64-encoded in the clear otherwise (the
   * same at-rest rule as the dead-letter list). Unset (or empty) means
   * disabled: purely in-memory behavior, exactly as before. A set but
   * invalid value throws `RangeError` at construction; an uncreatable
   * directory throws (fail-fast: crash recovery that cannot write is a
   * misconfiguration, not a degradation).
   */
  durableQueueDir?: string;
  /**
   * Per-endpoint delivery watermark (WR-185; see `src/watermark.ts`).
   * Opt-in: when set to a directory path, every admitted item gets a
   * per-endpoint monotonic ingress seq stamped at `enqueueNow` (inbound
   * receive order), and each successful delivery advances the endpoint's
   * watermark (max consecutive delivered seq, out-of-order deliveries
   * buffered). Assignments and deliveries are journaled to
   * `<dir>/watermarks.jsonl` and restored on restart. Unset means
   * disabled: purely in-memory behavior, exactly as before — no ingress
   * seqs are stamped and no watermark is tracked. A set but invalid
   * value throws `RangeError` at construction; an uncreatable directory
   * throws (fail-fast, like the WR-49 journal). Orthogonal to WR-49
   * (durable queue = pending items) and WR-55 (event archive = event
   * history): this tracks confirmed-delivery progress only.
   */
  watermarkDir?: string;
  /**
   * Clock (ms epoch) for durable-queue retry resume math; defaults to
   * `Date.now`. Injectable so tests can verify remaining-backoff resume
   * deterministically.
   */
  durableQueueNow?: () => number;
  /**
   * Called once after a journal recovery at construction (only when
   * `durableQueueDir` is set and recovery ran — even when it restored
   * nothing). The server audits this as `queue_restored`.
   */
  onQueueRestored?: (info: QueueRestoredInfo) => void;
  /**
   * Durable scheduled deliveries (WR-133; see `src/scheduled-journal.ts`).
   * Opt-in: when set to a directory path, one-shot `deliver_at` parked
   * deliveries are journaled to `<dir>/scheduled.jsonl` (append-only
   * JSONL, fsync'd per append) and restored on restart — items past-due
   * at recovery go straight to the normal delivery path, the rest resume
   * parked with their remaining delay. Payloads are sealed with the WR-11
   * `payloadEncryptor` when one is configured, base64-encoded in the
   * clear otherwise (the same at-rest rule as the WR-49 queue journal).
   * Unset (or empty) means disabled: purely in-memory parking, exactly as
   * before. A set but invalid value throws `RangeError` at construction;
   * an uncreatable directory throws (fail-fast: crash recovery that
   * cannot write is a misconfiguration, not a degradation). Recurring
   * cron schedules (WR-80) are intentionally not journaled — their
   * future occurrences do not exist yet as deliveries.
   */
  durableScheduledDir?: string;
  /**
   * Called once after a scheduled-delivery journal recovery at
   * construction (only when `durableScheduledDir` is set and recovery
   * ran — even when it restored nothing). The server audits this as
   * `scheduled_restored`.
   */
  onScheduledRestored?: (info: ScheduledRestoredInfo) => void;
  /**
   * Called once per endpoint pause-state transition (see
   * {@link RetryQueue.pauseEndpoint}). Edge-triggered: a pause of an
   * already-paused endpoint is a no-op and does not fire. The server
   * audits transitions as `endpoint_paused` / `endpoint_resumed`;
   * library users get the same hook directly.
   */
  onEndpointPaused?: (info: EndpointPauseInfo) => void;
  /**
   * Called once per endpoint resume transition (see
   * {@link RetryQueue.resumeEndpoint}). Edge-triggered like
   * `onEndpointPaused`.
   */
  onEndpointResumed?: (info: EndpointPauseInfo) => void;
  /**
   * Called once per endpoint auto-disable transition (see
   * {@link EndpointAutoDisable}). Edge-triggered: one event per
   * transition. The server audits these as `endpoint_auto_disabled` —
   * endpoint/consecutiveFailures/failureThreshold — which is the
   * operator alert channel for this feature; library users get the
   * hook directly.
   */
  onEndpointAutoDisabled?: (info: EndpointAutoDisabledInfo) => void;
  /**
   * Called once per operator re-enable of an auto-disabled endpoint
   * (see {@link RetryQueue.enableEndpoint}). Edge-triggered. The
   * server audits these as `endpoint_enabled`.
   */
  onEndpointEnabled?: (info: EndpointEnabledInfo) => void;
  /**
   * WR-153: per-endpoint queue-depth breach alerting (see
   * `src/queue-depth.ts`). When set, an endpoint whose backlog —
   * queued + in-flight + backoff-waiting deliveries, the WR-71 pending
   * counter — reaches its configured threshold fires `onQueueDepthBreach`
   * exactly once per episode (edge-triggered; the gate re-arms after
   * the depth drops back below the threshold). The alert only
   * notifies: it never pauses, gates, or reroutes a delivery, so it is
   * orthogonal to the circuit breaker (WR-10) and to the WR-150
   * auto-disable gate (which *does* stop deliveries). Invalid
   * thresholds throw `RangeError` at construction. Disabled by default
   * (`undefined`) — the relay then behaves exactly as before.
   */
  queueDepthAlert?: QueueDepthAlertOptions;
  /**
   * WR-153: called once per queue-depth breach episode (see
   * {@link QueueDepthAlert}). Edge-triggered: one call per episode.
   * A throwing callback can never break the delivery path — the
   * exception is swallowed and the backlog keeps moving. The server
   * audits these as `queue_depth_breached` (endpoint, depth,
   * threshold) — the operator alert channel for this feature;
   * library users get the hook directly. Live-revisable via
   * `RetryQueue.reviseQueueDepthBreachCallback` (WR-371) — `null`
   * clears back to no observer.
   */
  onQueueDepthBreach?: (info: QueueDepthBreachInfo) => void;
  /**
   * Relay-level cap on concurrent in-flight deliveries *across all
   * endpoints* (see {@link GlobalConcurrencyGate}). Orthogonal to
   * `maxConcurrentPerEndpoint` (WR-06, per endpoint): both gates compose
   * — a dispatch needs a slot from each. When the cap is hit, excess
   * dispatches wait FIFO: never dropped, never burning retry budget,
   * never touching the circuit breaker. The urgent lane bypasses the
   * per-endpoint limiter but not this gate — the cap is relay-level
   * capacity. Default: `Infinity` (unlimited, exactly the pre-WR-51
   * behavior). Must be a positive integer or `Infinity`; anything else
   * throws `RangeError` at construction.
   */
  globalMaxConcurrent?: number;
  /**
   * Per-endpoint bulkhead isolation (WR-312; see `src/bulkhead.ts`):
   * each endpoint gets an independent in-flight cap plus a bounded FIFO
   * queue. When the cap is hit, at most `maxQueue` acquisitions wait;
   * the next one is rejected immediately (`queue_full`), and a waiter
   * that sits longer than `queueTimeoutMs` is rejected with
   * `queue_timeout`. Both rejections are transient downstream
   * backpressure: the delivery is rescheduled on the normal backoff
   * lane without consuming an attempt, a breaker verdict, or the retry
   * budget — and never dead-lettered for this reason alone. The gate
   * sits after the per-endpoint limiter and before the sender; the
   * urgent lane bypasses it like the limiter. All three fields are
   * required when the option is present; invalid values throw
   * `RangeError` at construction. Disabled by default (`undefined`) —
   * the relay then behaves exactly as before. Reachable over HTTP via
   * `opts.retry.bulkhead` on the relay server.
   */
  bulkhead?: BulkheadOptions;
  /**
   * Relay-level cap on the outbound dispatch *rate* across all
   * endpoints (see {@link GlobalRateLimiter}). Orthogonal to
   * `globalMaxConcurrent` (WR-51, bounds in-flight *count*) and to the
   * per-endpoint quota `quota` (WR-15, bounds per-downstream rate):
   * a dispatch needs a token from each. When the bucket is empty,
   * excess dispatches wait FIFO for the next refill — never dropped,
   * never burning retry budget, never touching the circuit breaker.
   * The urgent lane does not bypass this gate: it is relay-level egress
   * capacity, not per-endpoint policy (same rationale as the WR-51
   * global gate). Default: absent (unlimited, exactly the pre-WR-167
   * behavior). Invalid values throw `RangeError` at construction.
   */
  globalRateLimit?: GlobalRateLimitOptions;
  /**
   * Per-tenant cap on concurrent in-flight deliveries *for one tenant
   * across all of its endpoints* (see {@link TenantConcurrencyGates}).
   * Each tenant gets an independent gate (WR-48 isolation): one tenant's
   * flood queues against its own cap and never occupies another tenant's
   * slots. The gate sits inside the WR-51 global gate and outside the
   * per-endpoint limiter — the last tenant-granularity gate before the
   * sender. When the cap is hit, excess dispatches wait FIFO: never
   * dropped, never burning retry budget, never touching the circuit
   * breaker. The urgent lane bypasses it (like the per-endpoint limiter —
   * both are tenant policy, not relay-level capacity) but not the global
   * gate. Tenant-less deliveries never touch it: with no `x-tenant-id`
   * the path is exactly the pre-WR-140 behavior. Default: `Infinity`
   * (unlimited). Must be a positive integer or `Infinity`; anything else
   * throws `RangeError` at construction.
   */
  tenantMaxConcurrent?: number;
  /**
   * Per-endpoint delivery time windows ("quiet hours"; WR-52, see
   * `src/delivery-window.ts`): exact `targetUrl` -> window spec
   * (`"HH:MM-HH:MM"` in UTC, e.g. `"09:00-18:00"` for daytime-only
   * deliveries). Opt-in: endpoints without a configured window are always
   * deliverable. A delivery due outside its endpoint's window is parked
   * until the window opens — never dropped, never consuming the retry
   * budget, a quota token, or a circuit-breaker verdict, and never
   * dead-lettered for being out of window. Disabled (undefined) by
   * default: purely backward-compatible. Invalid specs throw `RangeError`
   * at construction. Reachable over HTTP via
   * `opts.retry.deliveryWindow` on the relay server.
   */
  deliveryWindow?: DeliveryWindowOptions;
  /**
   * Per-endpoint one-shot maintenance windows (WR-127, see
   * `src/maintenance-window.ts`): exact `targetUrl` -> array of RFC3339
   * `{ start, end }` blackout windows (e.g. a downstream cutover
   * `"2026-11-01T02:00:00Z"`–`"2026-11-01T06:00:00Z"`). Opt-in: endpoints
   * without a configured window are never parked. A delivery due inside
   * a window is parked until the window ends — the same no-burn park
   * semantics as WR-52 (no quota token, no circuit-breaker verdict, no
   * retry-budget token, never dead-lettered for being in a window) —
   * and the two gates stack orthogonally: either one parks the item.
   * Window transitions are observable via the module's `onTransition`
   * (`maintenance_window_opened`/`maintenance_window_closed`). Disabled
   * (undefined) by default: purely backward-compatible. Invalid windows
   * throw `RangeError` at construction.
   */
  maintenanceWindow?: MaintenanceWindowOptions;
  /**
   * Timed delivery (WR-57; see `src/scheduled.ts`): clock/timer injection
   * for the deliver_at delay queue. The feature itself is always on — an
   * inbound `x-deliver-at` header parks the delivery until its instant —
   * these options only make the scheduler deterministic in tests.
   * Reachable over HTTP via the `x-deliver-at` request header on the
   * relay server.
   */
  scheduled?: ScheduledQueueOptions;
  /**
   * Dead-letter retention TTL (WR-64; see
   * `src/deadletter-retention.ts`): per-endpoint opt-in TTL in ms —
   * `retentionMs` as a number (every endpoint) or a record of exact
   * `targetUrl` -> TTL (only listed endpoints). A background sweep every
   * `sweepIntervalMs` (default 60s, unref'd) purges entries older than
   * their endpoint's TTL, auditing each as `dead_letter_purged`
   * (id/endpoint/attempts/deadLetteredAt — never the payload) and
   * skipping entries currently claimed by a WR-23 batch replay or the
   * WR-31 auto-replay. Disabled by default: dead letters live until
   * replayed manually. Invalid values throw `RangeError` at
   * construction. Reachable over HTTP via the `deadLetterRetention`
   * server option; stats via `getDeadLetterStats()` /
   * `GET /dead-letter/stats`.
   */
  deadLetterRetention?: DeadLetterRetentionOptions;
  /**
   * Stale-endpoint auto-pause (WR-100; see `src/stale-pause.ts`): opt-in
   * configuration-rot hygiene. A background sweep (default every 60s,
   * unref'd) auto-pauses a logical endpoint that has seen no successful
   * delivery for `staleAfterDays` (default 30) *and* has nothing pending
   * — queued, retrying, batch-buffered, or deliver_at-parked, across all
   * tenants. The pause reuses the exact WR-50 operator-switch mechanics
   * (parking, no retry-budget burn, no breaker verdict, no dead-letter,
   * in-flight untouched) and is audited as `endpoint_auto_paused`
   * (endpoint/idleDays/staleAfterDays/lastSuccessfulDeliveryAt — never
   * the payload); resuming uses the ordinary `resumeEndpoint` path and
   * restarts the idle clock. This is not the WR-10 circuit breaker: the
   * breaker is transient fault handling, auto-pause is rot hygiene.
   * Paused endpoints still accept inbound events (they park, they are
   * not discarded). Disabled by default. Invalid values throw
   * `RangeError` at construction. Reachable over HTTP via the
   * `stalePause` server option; stats via `getStalePauseStats()` and
   * the `relay_endpoint_auto_pauses_total` Prometheus counter. WR-378:
   * the two knobs are live-revisable via `reviseStalePause()` (see
   * `getStalePauseConfig()` for the live values) — no restart.
   */
  stalePause?: StalePauseOptions;
  /**
   * Endpoint auto-disable (WR-150): `failureThreshold` consecutive
   * delivery failures auto-disable the endpoint — new deliveries
   * dead-letter immediately with `failureClass: "endpoint_disabled"`
   * (no attempt, no retry budget, no backoff) until an operator
   * re-enables it (`enableEndpoint` / `POST /endpoints/enable`). This
   * is the human-intervention gate above the WR-10 circuit breaker:
   * the breaker sheds load transiently and probes back; a disable
   * holds until a human looks. Both keep separate streaks and are
   * orthogonal. Disabled by default (absent = zero behavior change).
   * Invalid values throw `RangeError` at construction. Stats via
   * `getEndpointDisableStats()` and the
   * `relay_endpoint_auto_disables_total` / `relay_endpoint_disabled`
   * Prometheus series.
   */
  endpointAutoDisable?: EndpointAutoDisableOptions;
  /**
   * OpenTelemetry span export (WR-151): opt-in OTel traces for the
   * delivery lifecycle — one trace per delivery with the intake →
   * dispatch → delivery span chain — exported as OTLP/HTTP JSON to a
   * configurable collector (`<endpoint>/v1/traces`). Sampling is
   * head-based (`sampleRate`, default 1.0). The trace id reuses the
   * delivery's W3C trace context (WR-98) when present, and each
   * `relay.delivery` attempt span id is the exact parent-id the relay
   * stamps on that attempt's outbound `traceparent`, so the OTel trace
   * joins the downstream trace. Disabled by default (absent = zero
   * behavior change). Invalid values throw `RangeError` at
   * construction. Stats via `getOtelTracingStats()`.
   */
  otelTracing?: OtelTracingOptions;
  /**
   * Called once per dead-letter entry auto-purged by the retention
   * sweep. The server audits these as `dead_letter_purged`; library
   * users get the hook directly. Live-revisable via
   * `RetryQueue.reviseDeadLetterPurgedCallback` (WR-397).
   */
  onDeadLetterPurged?: (event: DeadLetterPurgedEvent) => void;
  /**
   * Called once per endpoint auto-paused by the stale-endpoint sweep
   * (WR-100). The server audits these as `endpoint_auto_paused` —
   * endpoint/idleDays/staleAfterDays/lastSuccessfulDeliveryAt — which is
   * the operator alert channel for this feature (edge-triggered: one
   * event per transition), alongside the
   * `relay_endpoint_auto_pauses_total` Prometheus counter. Library
   * users get the hook directly. Live-revisable via
   * `RetryQueue.reviseStalePauseAuditCallback` (WR-402).
   */
  onStalePauseAudit?: (event: StaleEndpointPausedEvent) => void;
  /**
   * Dead-letter replay egress throttle (WR-68; see
   * `src/replay-egress.ts`). Opt-in per-endpoint RPS cap on the
   * *re-queue* admission of `replayDeadLetters` — manual, operator
   * (`POST /dead-letter/replay`), and WR-31 auto-replay rounds all draw
   * from the same shared bucket, so a big backlog replays at a bounded
   * rate instead of stampeding the downstream. Entries beyond the
   * budget are held back in the dead-letter list (nothing dropped, FIFO
   * preserved) and reported in the batch result's `throttled` field and
   * `getDeadLetterStats().throttled`; the next replay call picks them
   * up. The single-id `replayDeadLetter(id)` escape hatch is not gated.
   * Once re-queued, entries walk the normal path — circuit breaker,
   * quota, weighted dispatch, failover — untouched and independent.
   * Disabled by default (absent = unlimited, exactly the pre-WR-68
   * behavior). A present-but-empty object uses the default
   * `replaysPerSecond` (10). Invalid values throw `RangeError` at
   * construction.
   */
  replayEgress?: ReplayEgressOptions;
  /**
   * WR-135: opt-in two-phase approval for dead-letter replays (see
   * `src/replay-approval.ts`). A replay re-fires the downstream handler,
   * so when this is set a non-dry-run `replayDeadLetters` or
   * `replayDeadLetter` call consumes a one-shot approval token issued by
   * `issueReplayApprovalToken` (operator: `POST
   * /dead-letter/replay/approve-request`) — missing, expired, reused, or
   * scope-mismatched tokens throw `ReplayApprovalError`; dry runs never
   * need approval (zero side effects). Explicit `bypassApproval: true` on
   * the call is the operator escape hatch for pre-authorized programmatic
   * paths (e.g. the WR-31 auto-replayer). Disabled by default (absent =
   * the exact pre-WR-135 behavior). Invalid values throw `RangeError` at
   * construction.
   */
  replayApproval?: ReplayApprovalOptions;
  /**
   * Per-endpoint end-to-end delivery deadline (WR-76; see
   * {@link DeliveryDeadlineOptions}): exact `targetUrl` -> ms from queue
   * admission to delivery confirmation. When the deadline expires the
   * item is audited as `delivery_deadline_exceeded` and dead-lettered
   * immediately with its actual attempt count — no further backoff is
   * scheduled and the remaining retry budget is untouched. The expired
   * dead-letter entry carries a normal `deadLetteredAt` timestamp, so it
   * participates in the WR-64 retention sweep like any other dead
   * letter. Disabled by default (absent = no deadline, exactly the
   * pre-WR-76 behavior). Invalid values throw `RangeError` at
   * construction. Reachable over HTTP via `opts.retry.deliveryDeadline`
   * on the relay server.
   */
  deliveryDeadline?: DeliveryDeadlineOptions;
  /**
   * Called once per delivery whose end-to-end deadline expires before
   * delivery. The server audits these as `delivery_deadline_exceeded`;
   * library users get the hook directly.
   *
   * Live-revisable via `RetryQueue.reviseDeliveryDeadlineExceededCallback`
   * (WR-391) — `null` clears back to no observer. Under `RelayServer`
   * this field holds the server's audit closure, so direct calls there
   * would replace the audit wrapper; server users must go through
   * `RelayServer.reviseDeliveryDeadlineExceededCallback` instead.
   */
  onDeliveryDeadlineExceeded?: (info: DeliveryDeadlineExceededInfo) => void;
  /**
   * Adaptive outbound timeout (WR-166; see `src/adaptive-timeout.ts`):
   * the per-attempt timeout is derived from each endpoint's recent
   * accepted→delivered p99 (`p99 * (1 + marginRatio)`, clamped to
   * `[minTimeoutMs, maxTimeoutMs]`) instead of one static value — slow
   * endpoints get headroom against false kills, stable fast endpoints
   * get tightened so a hung request cannot hold a pool slot. Opt-in:
   * absent means no adaptive timeout (exactly the pre-WR-166 static
   * behavior). A timed-out attempt raises `AdaptiveTimeoutError`,
   * which routes to the normal retryable path — backoff, circuit
   * breaker, and dead letter all see it as a regular timeout; the
   * WR-99 deadline-expiry semantics are untouched. Invalid values
   * throw `RangeError` at construction.
   */
  adaptiveTimeout?: AdaptiveTimeoutOptions;
  /**
   * WR-196: adaptive retry-backoff cap. When set, the queue derives each
   * endpoint's `maxDelayMs` from its own recent successful-delivery
   * latency (`clamp(p99 * (1 + marginRatio), floorMs, ceilMs)`) instead
   * of using the fixed `maxDelayMs` — and tightens the cap toward
   * `floorMs` on retryable-failure storms. Cold endpoints use the fixed
   * `maxDelayMs` until they have `minSamples` samples. Orthogonal to
   * WR-59 (adaptive base) and WR-143 (per-attempt budgets); named retry
   * policies (WR-172) skip adaptation. Absent means the fixed cap
   * everywhere (exactly the pre-WR-196 behavior). Invalid values throw
   * `RangeError` at construction.
   */
  adaptiveMaxDelay?: AdaptiveMaxDelayOptions;
  /**
   * WR-85: shadow-target dry-run mirroring (see `src/shadow.ts`).
   * Per-endpoint opt-in: exact `targetUrl` -> shadow target list. After
   * every main delivery *attempt* completes (success or failure), the
   * relay asynchronously mirrors the identical wire request (same
   * payload, signature headers, idempotency key, compression encoding —
   * an independent sender copy rebuilds it from the same item with only
   * the `targetUrl` swapped) to each shadow target, for downstream
   * migration / contract verification without touching production
   * traffic. Shadow outcomes are only *observed*: the
   * `onShadowDelivered` / `onShadowFailed` hooks (audited as
   * `shadow_delivered` / `shadow_failed` by the server) and the
   * `relay_shadow_total` metrics counter. A shadow copy never triggers a
   * main retry, never dead-letters, never trips the circuit breaker,
   * never consumes a quota token, and never pollutes the main delivery
   * counters; a shadow failure is silent (recorded, not retried).
   * Disabled by default (absent = zero behavior change). Invalid values
   * throw `RangeError` at construction. Reachable over HTTP via the
   * `shadowTargets` server option.
   */
  shadowTargets?: ShadowTargetsConfig;
  /**
   * Called once per mirrored copy a shadow target answers (transport
   * success). The server audits these as `shadow_delivered`; library
   * users get the hook directly. Live-revisable via
   * `RetryQueue.reviseShadowCallbacks` (WR-395).
   */
  onShadowDelivered?: (info: ShadowDeliveredInfo) => void;
  /**
   * Called once per mirrored copy that fails to reach a shadow target.
   * Silent by design: the failure is recorded (audit + metrics) and
   * never retried, never escalated. The server audits these as
   * `shadow_failed`; library users get the hook directly.
   * Live-revisable via `RetryQueue.reviseShadowCallbacks` (WR-395).
   */
  onShadowFailed?: (info: ShadowFailedInfo) => void;
  /**
   * WR-106: quorum fan-out — M-of-N downstream acknowledgement (see
   * `src/quorum.ts`). Per-endpoint opt-in: exact `targetUrl` -> fan-out
   * config (`targets` + `quorum`). Admit one event for a configured
   * endpoint via `enqueueFanout()` (not `enqueue()`) and the queue
   * dispatches one member item per target; M member acknowledgements
   * settle the fan-out as `satisfied`. Each member keeps the relay's
   * normal per-endpoint machinery — backoff, the WR-12 urgent lane
   * (priority rides the admitted item into every member), the circuit
   * breaker, quota, the retry budget, and the dead-letter list — because
   * each member *is* a normal queue item. The quorum layer never
   * schedules its own retries: unacknowledged members are retried by the
   * queue, and a member that exhausts its budget (or fails non-retryable
   * per WR-30) dead-letters individually — the fan-out itself never
   * becomes a single dead-letter entry. Disabled by default (absent =
   * zero behavior change). Invalid values throw `RangeError` at
   * construction. Reachable over HTTP via the `quorum` server option.
   * Settled fan-outs are retained by a retention window (WR-109): see
   * `quorumRetentionMs` / `quorumMaxFanouts`; evictions fire
   * `onQuorumEvicted`, are counted by `getQuorumEvictedCount()`, and are
   * rendered as `relay_quorum_evicted_total` in `renderMetrics()`.
   */
  quorum?: QuorumConfig;
  /**
   * Called once per quorum fan-out dispatch (one admission -> N member
   * items). The server audits these as `quorum_dispatched`; library
   * users get the hook directly. Live-revisable via
   * `RetryQueue.reviseQuorumCallbacks` (WR-396).
   */
  onQuorumDispatched?: (info: QuorumDispatchedInfo) => void;
  /**
   * Called once per member acknowledgement. The server audits these as
   * `quorum_acknowledged`; library users get the hook directly.
   * Live-revisable via `RetryQueue.reviseQuorumCallbacks` (WR-396).
   */
  onQuorumAcknowledged?: (info: QuorumAcknowledgedInfo) => void;
  /**
   * Called once when a fan-out reaches its quorum. The server audits
   * these as `quorum_satisfied`; library users get the hook directly.
   * Live-revisable via `RetryQueue.reviseQuorumCallbacks` (WR-396).
   */
  onQuorumSatisfied?: (info: QuorumSatisfiedInfo) => void;
  /**
   * Called once when a fan-out's quorum becomes unreachable. The server
   * audits these as `quorum_failed`; library users get the hook
   * directly. Live-revisable via `RetryQueue.reviseQuorumCallbacks`
   * (WR-396).
   */
  onQuorumFailed?: (info: QuorumFailedInfo) => void;
  /**
   * Called once per member that exhausts its own retry lifecycle, with
   * the WR-30 classification of the final failure. The server audits
   * these as `quorum_target_dead_lettered`; library users get the hook
   * directly. Live-revisable via `RetryQueue.reviseQuorumCallbacks`
   * (WR-396).
   */
  onQuorumTargetDeadLettered?: (info: QuorumTargetDeadLetteredInfo) => void;
  /**
   * Called once per settled quorum fan-out evicted by the retention
   * window (WR-109: `quorumRetentionMs` / `quorumMaxFanouts`). The
   * server audits these as `quorum_evicted`; library users get the hook
   * directly. Live-revisable via `RetryQueue.reviseQuorumCallbacks`
   * (WR-396).
   */
  onQuorumEvicted?: (info: QuorumEvictedInfo) => void;
  /**
   * WR-109: retention window for settled quorum fan-outs — milliseconds
   * after the verdict, after which the fan-out is archived and evicted
   * from memory (in-progress fan-outs are never evicted). Passed to
   * `QuorumFanoutSet`: must be a positive integer, `undefined` = 1h
   * (3_600_000). Invalid values throw `RangeError` at construction.
   */
  quorumRetentionMs?: number;
  /**
   * WR-109: cap on retained settled quorum fan-outs (LRU by verdict
   * time; oldest verdict evicted first). In-progress fan-outs are
   * exempt. Must be a positive integer, `undefined` = 10_000. Invalid
   * values throw `RangeError` at construction.
   */
  quorumMaxFanouts?: number;
  /**
   * OTLP/HTTP JSON delivery-event export (WR-83; see `src/otlp.ts`).
   * Opt-in: exports the `delivered` / `retrying` / `dead_letter`
   * delivery events (WR-16) plus `slo_missed` latency events (WR-13) to
   * a configurable collector endpoint as OTLP logs JSON
   * (`Content-Type: application/json`). Sampling is configurable
   * (default 1.0 = everything); export failures are buffered locally
   * (bounded, drop-oldest) and retried on an unref'd background timer,
   * so export can never block or break the delivery path. Disabled by
   * default (absent = zero behavior change). Invalid values throw
   * `RangeError` at construction.
   */
  otlp?: OtlpExporterOptions;
  /**
   * WR-98: W3C Trace Context propagation (see `src/trace-context.ts`).
   * Opt-in: outbound deliveries stamp `traceparent` / `tracestate`
   * (caller-propagated context keeps its sampled flag; otherwise the
   * traceparent is generated from the delivery's trace ID with the
   * configured `sampled` flag), and delivery events carry the wire
   * span reference for OTLP correlation. Disabled by default (absent =
   * zero behavior change — no parsing, no stamping). Invalid values
   * throw `RangeError` at construction.
   */
  traceContext?: TraceContextOptions;
}

/**
 * Why an endpoint was paused. `"manual"` is an operator/API/library call
 * to `pauseEndpoint`; `"auto"` is the WR-100 stale-endpoint sweep.
 * Both ride the exact same WR-50 parking mechanics — the cause only
 * distinguishes the audit event (`endpoint_paused` vs
 * `endpoint_auto_paused`).
 */
export type EndpointPauseCause = "manual" | "auto";

/**
 * Fired on an endpoint auto-disable transition (WR-150). The endpoint is
 * the physical `targetUrl` that earned the consecutive-failure verdicts
 * (the same key the WR-10 breaker records on).
 * Live-revisable via `RetryQueue.reviseEndpointAutoDisableCallbacks`
 * (WR-369) — `null` clears the hook back to no observer.
 */
export interface EndpointAutoDisabledInfo {
  /** The auto-disabled endpoint (physical `targetUrl`). */
  endpoint: string;
  /** Consecutive failures that tripped the gate. */
  consecutiveFailures: number;
  /** Effective failure threshold. */
  failureThreshold: number;
}

/**
 * Fired on an operator re-enable of an auto-disabled endpoint (WR-150).
 * Live-revisable via `RetryQueue.reviseEndpointAutoDisableCallbacks`
 * (WR-369) — `null` clears the hook back to no observer.
 */
export interface EndpointEnabledInfo {
  /** The re-enabled endpoint. */
  endpoint: string;
}

/**
 * One row of the WR-100 stale-endpoint observability snapshot (see
 * `RetryQueue.getStalePauseStats`). Operator metadata only — no payloads.
 */
export interface StalePauseStatsRow {
  /** The known endpoint (logical `targetUrl`). */
  endpoint: string;
  /** Whole idle days since the last successful delivery / first sighting / last resume. */
  idleDays: number;
  /** ISO-8601 of the last successful delivery; absent when the endpoint never delivered. */
  lastSuccessfulDeliveryAt?: string;
  /** Current pending (not-yet-terminal) delivery count, across all tenants. */
  pending: number;
  /** Whether the endpoint is currently paused (manual or auto). */
  paused: boolean;
  /** Cumulative auto-pauses for this endpoint since construction. */
  autoPauses: number;
}

/**
 * Fired on an endpoint pause/resume transition (WR-50). Pause is keyed by
 * the logical endpoint (`targetUrl` as enqueued) and applies across
 * tenants — pausing a downstream holds every tenant's deliveries to it.
 * Live-revisable via `RetryQueue.reviseEndpointPauseCallbacks` (WR-367)
 * — `null` clears a hook back to no observer.
 */
export interface EndpointPauseInfo {
  /** The paused/resumed endpoint (logical `targetUrl`). */
  endpoint: string;
  /**
   * Why the pause happened. Present on pause transitions; resumes carry
   * no cause. Defaults to `"manual"` for direct `pauseEndpoint` calls —
   * the WR-100 sweeper passes `"auto"`.
   */
  cause?: EndpointPauseCause;
}

/**
 * WR-367: patch for `RetryQueue.reviseEndpointPauseCallbacks` /
 * `RelayServer.reviseEndpointPauseCallbacks`. Each field is optional —
 * an omitted field keeps its live value; `null` clears that hook back
 * to no observer (the pause mechanism itself is always on, so there is
 * no must-restart gate). At least one field must be present, else the
 * patch throws `RangeError` and the live hooks are untouched.
 */
export interface EndpointPauseCallbacksRevision {
  onEndpointPaused?: ((info: EndpointPauseInfo) => void) | null;
  onEndpointResumed?: ((info: EndpointPauseInfo) => void) | null;
}

/**
 * WR-368: patch for `RetryQueue.reviseReplayCallbacks` /
 * `RelayServer.reviseReplayCallbacks`. Each field is optional —
 * an omitted field keeps its live value; `null` clears that hook back
 * to no observer (the guard keeps skipping and forcing exactly as
 * before — only the observation stops). At least one field must be
 * present, else the patch throws `RangeError` and the live hooks are
 * untouched. Throws `Error` when replay idempotency was never
 * configured — enabling it needs a restart.
 */
export interface ReplayCallbacksRevision {
  onReplaySkipped?: ((info: ReplaySkippedInfo) => void) | null;
  onReplayForced?: ((info: ReplayForcedInfo) => void) | null;
}

/**
 * WR-394: patch for `RetryQueue.reviseDeadLetterEscalationCallbacks` /
 * `RelayServer.reviseDeadLetterEscalationCallbacks`. Each field is optional —
 * an omitted field keeps its live value; `null` clears that hook back
 * to no observer (the storm is still evaluated, the alert is still
 * POSTed and audited, only the forwarding stops). At least one field
 * must be present, else the patch throws `RangeError` and the live
 * hooks are untouched. Throws `Error` when dead-letter escalation was
 * never configured — enabling it needs a restart.
 */
export interface DeadLetterEscalationCallbacksRevision {
  onDeadLetterEscalated?: ((info: DeadLetterEscalatedInfo) => void) | null;
  onDeadLetterEscalationFailed?: ((info: DeadLetterEscalationFailedInfo) => void) | null;
}

/**
 * WR-369: patch for `RetryQueue.reviseEndpointAutoDisableCallbacks` /
 * `RelayServer.reviseEndpointAutoDisableCallbacks`. Each field is
 * optional — an omitted field keeps its live value; `null` clears that
 * hook back to no observer (the gate keeps disabling and re-enabling
 * exactly as before — only the observation stops). At least one field
 * must be present, else the patch throws `RangeError` and the live
 * hooks are untouched. Throws `Error` when auto-disable was never
 * configured — enabling it needs a restart.
 */
export interface EndpointAutoDisableCallbacksRevision {
  onEndpointAutoDisabled?: ((info: EndpointAutoDisabledInfo) => void) | null;
  onEndpointEnabled?: ((info: EndpointEnabledInfo) => void) | null;
}

/**
 * WR-370: patch for `RetryQueue.reviseEndpointDependencyCallbacks` /
 * `RelayServer.reviseEndpointDependencyCallbacks`. Each field is
 * optional — an omitted field keeps its live value; `null` clears that
 * hook back to no observer (the graph keeps parking and resuming
 * exactly as before — only the observation stops). At least one field
 * must be present, else the patch throws `RangeError` and the live
 * hooks are untouched. Throws `Error` when the dependency graph was
 * never configured — enabling it needs a restart.
 */
export interface EndpointDependencyCallbacksRevision {
  onEndpointDependencyBlocked?: ((info: EndpointDependencyTransitionInfo) => void) | null;
  onEndpointDependencyUnblocked?: ((info: EndpointDependencyTransitionInfo) => void) | null;
}

/**
 * WR-372: patch for `RetryQueue.reviseEndpointDegradedCallbacks` /
 * `RelayServer.reviseEndpointDegradedCallbacks`. Each field is
 * optional — an omitted field keeps its live value; `null` clears that
 * hook back to no observer (the scoring keeps degrading and recovering
 * exactly as before — only the observation stops). At least one field
 * must be present, else the patch throws `RangeError` and the live
 * hooks are untouched. Throws `Error` when health scoring was never
 * configured — enabling it needs a restart.
 */
export interface EndpointDegradedCallbacksRevision {
  onEndpointDegraded?: ((info: EndpointDegradedInfo) => void) | null;
  onEndpointRecovered?: ((info: EndpointRecoveredInfo) => void) | null;
}

/**
 * Effective hot-reloadable config for one (tenant, endpoint) — the
 * WR-88 config-snapshot read shape. Returned by
 * `RetryQueue.endpointConfig`: `maxConcurrentPerEndpoint` is always the
 * effective value (override or queue default, `Infinity` when unlimited);
 * circuit-breaker/quota rows are present only when the endpoint carries
 * an override; weighted targets only when weighted dispatch is enabled
 * for the endpoint.
 */
export interface EndpointConfigState {
  /** Effective concurrency limit; `Infinity` when unlimited. */
  maxConcurrentPerEndpoint: number;
  /** Effective trip/cooldown thresholds; present only with an override. */
  circuitBreaker?: { failureThreshold: number; cooldownMs: number };
  /** Effective per-minute budget; present only with an override. */
  quota?: { deliveriesPerMinute: number };
  /** Weighted target list; present only when weighted dispatch is on. */
  weighted?: { targets: Array<{ targetUrl: string; weight: number }> };
  /** Consistent-hash target list; present only when consistent-hash routing is on. */
  consistentHash?: { targets: Array<{ targetUrl: string }> };
}

/**
 * WR-412: live snapshot of the completion-callback config, as returned
 * by `RetryQueue.getCompletionCallbackConfig`. A snapshot — mutating
 * the returned object never moves the callbacker. Secret values are
 * never exposed: only presence flags (`signingSecretSet` / `keyIdSet` /
 * `idempotencySecretSet`), so a secret rotation shows up as a
 * `version` bump and a `lastChanged` entry, never as secret material.
 * `selfOrigins` is present only when declared at construction (or
 * revised in since).
 */
export interface CompletionCallbackConfigSnapshot {
  /** The caller's receipt endpoint. */
  url: string;
  /** Declared self origins for the configuration-time loop check. */
  selfOrigins?: string[];
  /** Whether a signing secret is currently set. */
  signingSecretSet: boolean;
  /** Whether a key id is currently set. */
  keyIdSet: boolean;
  /** Whether an idempotency secret is currently set. */
  idempotencySecretSet: boolean;
  /** Prefix prepended to the derived idempotency key. */
  keyPrefix: string;
  /** Receipt POST attempts per terminal event, including the first. */
  maxAttempts: number;
  /** Backoff between receipt retries in ms (`backoffMs * attempt`). */
  backoffMs: number;
  /** Per-attempt socket timeout in ms. */
  timeoutMs: number;
  /**
   * Monotonic revision counter; bumps only when a real revision
   * lands, so the server can tell a same-value no-op from a change
   * without ever comparing secret values.
   */
  version: number;
  /** Knob names changed by the most recent real revision (empty before any revision). */
  lastChanged: string[];
}

interface Scheduled {
  handle: { clear(): void };
}

const noopSender: Sender = async () => {};

/**
 * Largest delay a single `setTimeout` can hold without overflowing.
 * Node collapses a longer delay to ~1ms with a TimeoutOverflowWarning,
 * so `schedule()` arms long parks (e.g. a tenant-budget park until the
 * next UTC month, up to ~31 days) in chunks of at most this size and
 * re-arms the remainder on each chunk fire — the same clamp-and-rearm
 * pattern `src/scheduled.ts` uses for far-future `deliver_at` items.
 */
const MAX_TIMER_MS = 2 ** 31 - 1;

/**
 * Shared validation for concurrency limits: a positive integer, or
 * `Infinity` for "no limit". Used at construction and at runtime
 * (WR-32 hot reload) so both paths enforce the same rule.
 */
function assertConcurrencyLimit(maxConcurrentPerEndpoint: number): void {
  if (
    !(
      maxConcurrentPerEndpoint === Infinity ||
      (Number.isInteger(maxConcurrentPerEndpoint) && maxConcurrentPerEndpoint >= 1)
    )
  ) {
    throw new RangeError(
      `maxConcurrentPerEndpoint must be a positive integer or Infinity, got ${maxConcurrentPerEndpoint}`
    );
  }
}

/**
 * WR-50: shared endpoint-name validation for the pause/resume operator
 * surface — the same fail-fast rule as `updateEndpointConfig`: a
 * non-empty string, never a silent no-op on garbage.
 */
function assertValidPauseEndpoint(endpoint: string, method: string): void {
  if (typeof endpoint !== "string" || endpoint.length === 0) {
    throw new RangeError(`${method}: endpoint must be a non-empty string`);
  }
}

/**
 * WR-48 tenant scope key. The default (tenant-less) scope keys plain
 * endpoints — byte-identical to the pre-tenant relay — while a tenant
 * prefixes its id. (Implementation lives in `src/tenant.ts` so the server
 * can scope its dedup keys the same way.)
 */
/** Map key for a tenant's private instance (`""` = the default tenant). */
function tenantInstanceKey(tenant: string | undefined): string {
  return tenant ?? "";
}

/**
 * The inner per-endpoint map for `tenant` inside a two-level
 * tenant -> endpoint map, creating it on first use. Nested maps keep the
 * endpoint bytes verbatim — no string encoding, so a newline (or any byte)
 * in an endpoint can never corrupt the tenant split.
 */
function innerFor<K, V>(outer: Map<string, Map<K, V>>, tenant: string | undefined): Map<K, V> {
  const k = tenantInstanceKey(tenant);
  let inner = outer.get(k);
  if (inner === undefined) {
    inner = new Map<K, V>();
    outer.set(k, inner);
  }
  return inner;
}

/**
 * WR-321: live per-endpoint concurrency snapshot. `configuredLimit`
 * is the FIXED limit — the runtime override when one exists, otherwise
 * the queue default — and is what a revision audits as
 * previous/current; `effectiveLimit` is the folded value actually
 * enforced (`min(fixed, adaptive, ramp)` — WR-94 / WR-148), so the two
 * differ while adaptive concurrency or the slow-start ramp tightens the
 * cap. `inFlight` / `queued` are the live counts for that endpoint.
 */
export interface EndpointConcurrencySnapshot {
  configuredLimit: number;
  effectiveLimit: number;
  inFlight: number;
  queued: number;
}

/**
 * Per-endpoint concurrency gate: at most `max` deliveries in flight to the
 * same endpoint (`targetUrl`) at once; excess acquisitions wait in FIFO
 * order. This keeps one slow or rate-limited downstream from being hammered
 * by parallel redeliveries, while other endpoints keep their own budget.
 *
 * Callers must check their own liveness after `acquire()` resolves (the
 * queue may have stopped while they waited) and must always call the
 * returned release function exactly once, even when bailing out — releases
 * cascade to the next waiter, so no one hangs.
 */
export class EndpointConcurrencyLimiter {
  private readonly defaultMax: number;
  /**
   * Per-endpoint runtime overrides (WR-32 hot reload). Endpoints without
   * an override use `defaultMax`.
   */
  private readonly endpointMax = new Map<string, number>();
  /**
   * WR-94: optional outcome-driven adaptive cap per endpoint. When set,
   * the effective limit is `min(fixed, adaptive)` — the adaptive cap can
   * only ever tighten the fixed cap, never exceed it.
   */
  private readonly adaptiveLimitFor?: (endpoint: string) => number;
  /**
   * WR-148: optional slow-start recovery ramp per endpoint. When set,
   * the effective limit folds it in as `min(fixed, adaptive, ramp)` —
   * the ramp paces breaker-close recoveries and is a no-op otherwise.
   */
  private readonly rampLimitFor?: (endpoint: string) => number;
  private readonly inFlight = new Map<string, number>();
  private readonly waiters = new Map<string, Array<() => void>>();

  constructor(
    maxConcurrentPerEndpoint: number = Infinity,
    opts: { adaptiveLimitFor?: (endpoint: string) => number; rampLimitFor?: (endpoint: string) => number } = {}
  ) {
    assertConcurrencyLimit(maxConcurrentPerEndpoint);
    this.defaultMax = maxConcurrentPerEndpoint;
    this.adaptiveLimitFor = opts.adaptiveLimitFor;
    this.rampLimitFor = opts.rampLimitFor;
  }

  /**
   * Effective concurrency limit for `endpoint`: the WR-32 override wins
   * over the default, and the WR-94 adaptive cap and WR-148 slow-start
   * ramp (when configured) each tighten whichever of those applies —
   * the effective limit is `min(fixed, adaptive, ramp)`.
   */
  maxFor(endpoint: string): number {
    const fixed = this.endpointMax.get(endpoint) ?? this.defaultMax;
    let limit = fixed;
    const adaptive = this.adaptiveLimitFor?.(endpoint);
    if (adaptive !== undefined) limit = Math.min(limit, adaptive);
    const ramp = this.rampLimitFor?.(endpoint);
    if (ramp !== undefined) limit = Math.min(limit, ramp);
    return limit;
  }

  /**
   * WR-321: the FIXED concurrency limit for `endpoint` — the runtime
   * override when one exists, otherwise the queue default. Unlike
   * `maxFor`, the WR-94 adaptive cap and WR-148 slow-start ramp never
   * fold in here: the fixed value is what the server audits as
   * previous/current on a revision, so a folded effective limit can
   * never leak into the audit trail.
   */
  fixedMaxFor(endpoint: string): number {
    return this.endpointMax.get(endpoint) ?? this.defaultMax;
  }

  /**
   * Endpoints carrying a runtime concurrency-limit override (WR-32).
   * Used by the WR-88 config snapshot to enumerate the configured
   * keyspace.
   */
  configuredEndpoints(): string[] {
    return [...this.endpointMax.keys()];
  }

  /** Whether `endpoint` carries a runtime override. */
  hasEndpointOverride(endpoint: string): boolean {
    return this.endpointMax.has(endpoint);
  }

  /**
   * Drop the runtime override so `endpoint` falls back to the queue
   * default. Used by the WR-88 apply rollback to restore the exact
   * pre-apply override state. Never throws for unknown endpoints.
   */
  clearEndpointOverride(endpoint: string): void {
    this.endpointMax.delete(endpoint);
  }

  /**
   * Override the concurrency limit for one endpoint at runtime.
   * Raising it immediately grants slots to queued waiters in FIFO order;
   * lowering it below the current in-flight count never revokes running
   * deliveries — new acquisitions simply queue until the count drains.
   * Illegal values throw `RangeError` and leave the current limit intact.
   */
  setEndpointMax(endpoint: string, maxConcurrentPerEndpoint: number): void {
    assertConcurrencyLimit(maxConcurrentPerEndpoint);
    this.endpointMax.set(endpoint, maxConcurrentPerEndpoint);
    this.grantWaiting(endpoint);
  }

  /**
   * Resolve when a slot for `endpoint` is free. Always call the returned
   * function exactly once to hand the slot on.
   */
  acquire(endpoint: string): Promise<() => void> {
    const n = this.inFlight.get(endpoint) ?? 0;
    if (n < this.maxFor(endpoint)) {
      this.inFlight.set(endpoint, n + 1);
      return Promise.resolve(() => this.release(endpoint));
    }
    return new Promise<() => void>((resolve) => {
      const wake = (): void => {
        // Slot transfers from the releaser to this waiter; the in-flight
        // count is unchanged (no increment here).
        resolve(() => this.release(endpoint));
      };
      const q = this.waiters.get(endpoint);
      if (q) q.push(wake);
      else this.waiters.set(endpoint, [wake]);
    });
  }

  /** Hand newly-freed headroom to queued waiters after a limit raise. */
  private grantWaiting(endpoint: string): void {
    const max = this.maxFor(endpoint);
    let n = this.inFlight.get(endpoint) ?? 0;
    const q = this.waiters.get(endpoint);
    while (q && q.length > 0 && n < max) {
      n += 1;
      this.inFlight.set(endpoint, n);
      const wake = q.shift()!;
      if (q.length === 0) this.waiters.delete(endpoint);
      wake(); // transfers the newly-created slot; count already incremented
    }
  }

  private release(endpoint: string): void {
    const q = this.waiters.get(endpoint);
    const next = q?.shift();
    if (q && q.length === 0) this.waiters.delete(endpoint);
    if (next) {
      next(); // slot transfers to the waiter; in-flight count unchanged
      return;
    }
    const n = (this.inFlight.get(endpoint) ?? 1) - 1;
    if (n <= 0) this.inFlight.delete(endpoint);
    else this.inFlight.set(endpoint, n);
  }

  /** Current in-flight delivery count for `endpoint`. */
  inFlightCount(endpoint: string): number {
    return this.inFlight.get(endpoint) ?? 0;
  }

  /** Deliveries currently queued waiting for a slot on `endpoint`. */
  queuedCount(endpoint: string): number {
    return this.waiters.get(endpoint)?.length ?? 0;
  }

  /** Snapshot of every endpoint with in-flight or queued deliveries. */
  stats(): Array<{ endpoint: string; inFlight: number; queued: number }> {
    const endpoints = new Set([...this.inFlight.keys(), ...this.waiters.keys()]);
    return [...endpoints].map((endpoint) => ({
      endpoint,
      inFlight: this.inFlightCount(endpoint),
      queued: this.queuedCount(endpoint),
    }));
  }
}

/**
 * Per-endpoint token bucket guarding the urgent lane: `ratePerSecond`
 * tokens refill every second, and the bucket holds at most one second of
 * tokens (burst == rate). Refills lazily on each `take`, so idle endpoints
 * cost nothing. A monotonic-ish clock is assumed; backward jumps are
 * clamped to zero refill rather than granting extra tokens.
 *
 * Revisable at runtime via `retune()` (WR-324): the per-second rate
 * moves live, so an operator can tighten it mid-flood (hemostasis) or
 * widen it once the downstream recovers, without a redeploy.
 */
export class UrgentRateLimiter {
  /** Mutable (WR-324): the live rate, revised by `retune()`. */
  private ratePerSecond: number;
  private readonly buckets = new Map<string, { tokens: number; updatedMs: number }>();
  private readonly now: () => number;

  constructor(ratePerSecond: number, now: () => number = Date.now) {
    if (!Number.isFinite(ratePerSecond) || ratePerSecond <= 0) {
      throw new RangeError(`maxUrgentPerSecond must be > 0, got ${ratePerSecond}`);
    }
    this.ratePerSecond = ratePerSecond;
    this.now = now;
  }

  /** Configured rate per second. */
  rate(): number {
    return this.ratePerSecond;
  }

  /**
   * WR-324: revise the per-second rate live. An illegal value throws
   * `RangeError` and the live rate and buckets are untouched;
   * revising to the current value is a silent no-op.
   *
   * - Tightening takes effect at once: every bucket is refilled
   *   first (against the old rate), then its token count is clamped
   *   to the new rate — a full old bucket cannot keep admitting
   *   urgent attempts at the old rate after a tightening.
   * - Widening never tops a bucket up: tokens stay where they are
   *   and refill lazily against the new rate, so a widening cannot
   *   over-issue a second's budget in one instant.
   *
   * `take()` / `available()` / `rate()` all read the live value, so
   * the next urgent admission judges by the new rate. An attempt
   * already in flight keeps the token it took — granted tokens are
   * never revoked, only future admissions are re-judged.
   */
  retune(newRate: number): number {
    if (!Number.isFinite(newRate) || newRate <= 0) {
      throw new RangeError(`maxUrgentPerSecond must be > 0, got ${newRate}`);
    }
    if (newRate === this.ratePerSecond) {
      return this.ratePerSecond;
    }
    // Refill every bucket against the old rate first, then clamp to
    // the new one: tightening bites immediately, widening adds no tokens.
    const at = this.now();
    for (const b of this.buckets.values()) {
      const elapsedMs = Math.max(0, at - b.updatedMs);
      b.tokens = Math.min(this.ratePerSecond, b.tokens + (elapsedMs * this.ratePerSecond) / 1000);
      b.updatedMs = at;
      b.tokens = Math.min(b.tokens, newRate);
    }
    this.ratePerSecond = newRate;
    return this.ratePerSecond;
  }

  /**
   * Consume one token for `endpoint`. Returns false when the bucket is
   * empty — the caller should degrade to the normal lane, never drop.
   */
  take(endpoint: string): boolean {
    const at = this.now();
    let b = this.buckets.get(endpoint);
    if (!b) {
      b = { tokens: this.ratePerSecond, updatedMs: at };
      this.buckets.set(endpoint, b);
    } else {
      const elapsedMs = Math.max(0, at - b.updatedMs);
      b.tokens = Math.min(this.ratePerSecond, b.tokens + (elapsedMs * this.ratePerSecond) / 1000);
      b.updatedMs = at;
    }
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  /** Tokens currently available for `endpoint` (0 when the endpoint is unknown). */
  available(endpoint: string): number {
    return this.buckets.get(endpoint)?.tokens ?? 0;
  }
}

/** Per-endpoint fast-lane counters. */
export interface UrgentStats {
  endpoint: string;
  /** Urgent deliveries that succeeded on the fast lane. */
  delivered: number;
  /** Retries scheduled on the fast lane (fixed delay, no backoff). */
  retried: number;
  /** Urgent attempts that found an empty bucket and degraded to the normal lane. */
  throttled: number;
  /**
   * WR-121: urgent items force-downgraded to the normal lane because the
   * fast lane was continuously occupied (`maxConsecutiveUrgent`
   * consecutive admissions). 0 unless the starvation guard is configured.
   */
  downgraded: number;
}

/**
 * Fired once per starvation-guard activation episode: the deficit
 * round-robin scheduler (WR-35, see {@link LaneScheduler}) started
 * deferring urgent dispatches because normal deliveries were backlogged
 * for a dispatch slot. Edge-triggered — a sustained flood produces one
 * event when the guard engages, not one per deferred dispatch (the same
 * transition-auditing convention as the circuit breaker). The server
 * audits these as `starvation_guard_activated`; library users get the
 * hook directly.
 */
export interface StarvationGuardAuditEvent {
  event: "starvation_guard_activated";
  /** The endpoint whose lanes the guard rebalanced. */
  endpoint: string;
  /** Normal deliveries waiting for a dispatch slot when the guard engaged. */
  waitingNormal: number;
  /** Urgent deliveries parked by the guard when it engaged. */
  waitingUrgent: number;
  /** Effective minimum normal share of dispatch turns, in (0, 1). */
  minNormalShare: number;
}

/**
 * Fired once per force-downgrade (WR-121): the fast-lane starvation guard
 * capped a consecutive urgent run and moved one urgent delivery to the
 * normal lane. Per-occurrence — every downgraded item gets its own event
 * (unlike the episode-level `starvation_guard_activated`), because the
 * downgrade is a per-delivery outcome, exactly like a WR-12 empty-bucket
 * degrade. The server audits these as `urgent_downgraded`; library users
 * get the hook directly.
 */
export interface UrgentDowngradedEvent {
  event: "urgent_downgraded";
  /** The endpoint whose fast lane was continuously occupied. */
  endpoint: string;
  /** The downgraded delivery's id. */
  id: string;
  /** The downgraded delivery's trace id. */
  traceId: string;
  /** Consecutive urgent admissions that triggered the downgrade. */
  consecutiveUrgent: number;
  /** Configured `maxConsecutiveUrgent` bound. */
  maxConsecutiveUrgent: number;
}

/** Per-endpoint lane-scheduler counters (WR-35 starvation guard). */
export interface LaneStats {
  endpoint: string;
  /** Effective minimum normal share of dispatch turns, in (0, 1). */
  minNormalShare: number;
  /** Dispatch turns granted to the normal lane. */
  normalTurns: number;
  /** Dispatch turns granted to the urgent lane. */
  urgentTurns: number;
  /** Guard activation episodes (urgent deferred while normal was backlogged). */
  guardActivations: number;
}

/**
 * WR-323: live per-endpoint starvation-guard snapshot — the effective
 * minimum normal share of dispatch turns and whether the endpoint
 * carries a runtime override (vs the queue default). Lane counters
 * (`normalTurns` / `urgentTurns` / `guardActivations`) stay on
 * {@link LaneStats} via `getLaneStats()` and are deliberately not
 * duplicated here.
 */
export interface MinNormalShareSnapshot {
  /** Effective minimum normal share of dispatch turns, in (0, 1). */
  minNormalShare: number;
  /** Whether a runtime override is in force for this endpoint. */
  overridden: boolean;
}

/** A delivery lane for the deficit round-robin dispatch scheduler. */
export type Lane = "normal" | "urgent";

/** Shared validation for the starvation-guard share: the open interval (0, 1). */
function assertMinNormalShare(minNormalShare: number): void {
  if (!Number.isFinite(minNormalShare) || minNormalShare <= 0 || minNormalShare >= 1) {
    throw new RangeError(`minNormalShare must be in the open interval (0, 1), got ${minNormalShare}`);
  }
}

/** Options for {@link LaneScheduler}. */
export interface LaneSchedulerOptions {
  /**
   * Default minimum normal share of dispatch turns, in (0, 1).
   * Default: 0.2. Invalid values throw `RangeError`.
   */
  minNormalShare?: number;
  /** Called once per guard-activation episode (edge-triggered). */
  onActivation?: (event: StarvationGuardAuditEvent) => void;
}

interface LaneEndpointState {
  minNormalShare: number;
  /** Earned-but-unspent urgent dispatch turns. */
  deficitUrgent: number;
  /** Parked urgent turn requests, FIFO. */
  waitersUrgent: Array<() => void>;
  /**
   * Normal turns granted but not yet recorded as dispatched. Covers the
   * handoff between the concurrency limiter granting a slot and the
   * dispatch actually starting: without it the backlog probe would see a
   * transient zero (the successor was shifted out of the limiter queue
   * but hasn't dispatched yet) and work-conservingly release every parked
   * urgent turn one dispatch early. Actively dispatching (in-flight)
   * normals are *not* counted — only waiting or imminent demand.
   */
  undispatchedNormal: Set<symbol>;
  /** Whether urgent is currently being deferred (episode latch). */
  guardActive: boolean;
  activations: number;
  turnsNormal: number;
  turnsUrgent: number;
}

/**
 * Deficit round-robin lane gate (WR-35): starvation protection for the
 * normal lane while the urgent fast lane (WR-12) is under load.
 *
 * Both lanes take a dispatch turn here before invoking the sender. The
 * normal lane is *never* delayed by the gate — its waits stay exactly the
 * ones it already had (concurrency limiter, quota, circuit, backoff). The
 * urgent lane is granted immediately whenever no normal demand is
 * backlogged (work-conserving: a lone lane is never throttled). While
 * normal deliveries are backlogged for a dispatch slot, every normal
 * *dispatch* (see {@link LaneScheduler.recordNormalDispatch}) earns the
 * urgent lane `(1 - minNormalShare) / minNormalShare` turns of deficit,
 * and urgent turns are granted FIFO only while deficit allows — so over
 * any sustained contention window the normal lane keeps at least
 * `minNormalShare` of dispatch turns.
 *
 * The gate is ordering-only: it never sheds a delivery, never burns an
 * urgent token-bucket token, and never consumes retry budget — it composes
 * with the WR-12 `UrgentRateLimiter` without double rate-limiting (the
 * bucket still bounds the urgent *rate*; the gate only paces the urgent
 * *share* while normal is backlogged). Deficit accrues only while urgent
 * demand is actually backlogged (no retroactive credit for idle periods,
 * per classic DRR), and resets when the normal backlog drains.
 */
export class LaneScheduler {
  private readonly defaultShare: number;
  private readonly onActivation?: (event: StarvationGuardAuditEvent) => void;
  private readonly states = new Map<string, LaneEndpointState>();
  /**
   * WR-323: endpoints carrying a runtime share override. Tracked
   * separately from `states` because `stateFor()` builds state on
   * demand — mere observation (a turn taken) must not read as "was
   * overridden". Recorded on set, cleared on clear.
   */
  private readonly overrides = new Set<string>();

  constructor(opts: LaneSchedulerOptions = {}) {
    const share = opts.minNormalShare ?? 0.2;
    assertMinNormalShare(share);
    this.defaultShare = share;
    this.onActivation = opts.onActivation;
  }

  private stateFor(endpoint: string): LaneEndpointState {
    let st = this.states.get(endpoint);
    if (!st) {
      st = {
        minNormalShare: this.defaultShare,
        deficitUrgent: 0,
        waitersUrgent: [],
        undispatchedNormal: new Set(),
        guardActive: false,
        activations: 0,
        turnsNormal: 0,
        turnsUrgent: 0,
      };
      this.states.set(endpoint, st);
    }
    return st;
  }

  /** Effective minimum normal share for `endpoint` (override wins over default). */
  shareFor(endpoint: string): number {
    return this.stateFor(endpoint).minNormalShare;
  }

  /**
   * WR-323: live starvation-guard snapshot for `endpoint` without
   * creating state — an endpoint that has never taken a turn (and was
   * never revised) reports the constructor default with
   * `overridden: false` and stays unlisted by `stats()`, so merely
   * reading an unseen endpoint never makes it "seen" (the WR-321
   * getter is likewise read-only for per-endpoint state).
   */
  snapshotFor(endpoint: string): MinNormalShareSnapshot {
    const st = this.states.get(endpoint);
    if (st === undefined) {
      return { minNormalShare: this.defaultShare, overridden: false };
    }
    return { minNormalShare: st.minNormalShare, overridden: this.overrides.has(endpoint) };
  }

  /**
   * WR-323: the constructor-configured default share — the value an
   * endpoint falls back to when its override is cleared (0.2 unless
   * `minNormalShare` was configured). Read point for the clear path;
   * `shareFor()` reports the effective value instead.
   */
  defaultMinNormalShare(): number {
    return this.defaultShare;
  }

  /** WR-323: whether `endpoint` carries a runtime share override. */
  hasEndpointMinNormalShareOverride(endpoint: string): boolean {
    return this.overrides.has(endpoint);
  }

  /**
   * Override the minimum normal share for one endpoint at runtime.
   * Invalid values throw `RangeError` and leave the current share intact.
   * The revision only changes the pacing from here on: already-earned
   * `deficitUrgent` is not recomputed — each later normal dispatch
   * earns `(1 - newShare) / newShare` turns at the new rate (see
   * {@link LaneScheduler.recordNormalDispatch}) — and turns already
   * granted (in flight) run to completion. The `pump()` re-runs the
   * scheduler immediately: loosening the share (a lower value) lets a
   * drained normal backlog release parked urgent turns work-conservingly
   * at once instead of waiting for the next turn event, while
   * tightening it constricts subsequent urgent grants.
   */
  setEndpointMinNormalShare(endpoint: string, minNormalShare: number): void {
    assertMinNormalShare(minNormalShare);
    this.stateFor(endpoint).minNormalShare = minNormalShare;
    this.overrides.add(endpoint);
    this.pump(endpoint);
  }

  /**
   * WR-323: drop one endpoint's runtime share override — it falls back
   * to the constructor default. Only the share resets: `deficitUrgent`,
   * parked waiters, and turn counters are left exactly as they are, and
   * the endpoint's state is never deleted (an observed endpoint stays
   * listed). Returns `true` when an override was actually removed,
   * `false` when the endpoint carried none. The `pump()` re-runs the
   * scheduler so a loosened default releases parked urgent turns at
   * once, mirroring the setter.
   */
  clearEndpointMinNormalShare(endpoint: string): boolean {
    if (!this.overrides.has(endpoint)) return false;
    this.overrides.delete(endpoint);
    this.stateFor(endpoint).minNormalShare = this.defaultShare;
    this.pump(endpoint);
    return true;
  }

  /**
   * Normal demand visible to the scheduler: turns granted but not yet
   * recorded as dispatched. Because the queue takes the turn *before* the
   * concurrency limiter, this set is exactly the waiting set — the
   * limiter's FIFO, the limiter-to-dispatch handoff, everything short of
   * the sender invocation. Actively dispatching (in-flight) normals are
   * not demand — they're being served.
   */
  private backlogOf(st: LaneEndpointState): number {
    return st.undispatchedNormal.size;
  }

  /**
   * Take a dispatch turn for `lane` on `endpoint`. Resolves with a release
   * function the caller must invoke exactly once when the dispatch
   * settles — releasing re-runs the scheduler, so parked urgent turns may
   * become affordable and a drained normal backlog releases them all.
   *
   * The normal lane is never delayed here: its waits stay exactly the ones
   * it already had (concurrency limiter, quota, circuit, backoff). A
   * granted normal turn is tracked as undispatched until
   * {@link LaneScheduler.recordNormalDispatch} runs, so the handoff never
   * looks like a drained backlog.
   */
  acquireTurn(endpoint: string, lane: Lane): Promise<() => void> {
    const st = this.stateFor(endpoint);
    if (lane === "normal") {
      st.turnsNormal += 1;
      const token = Symbol();
      st.undispatchedNormal.add(token);
      this.pump(endpoint);
      return Promise.resolve(() => {
        // Idempotent: a turn whose dispatch was recorded was already
        // removed from the undispatched set there.
        st.undispatchedNormal.delete(token);
        this.releaseTurn(endpoint);
      });
    }
    return new Promise<() => void>((resolve) => {
      st.waitersUrgent.push(() => resolve(() => this.releaseTurn(endpoint)));
      this.pump(endpoint);
    });
  }

  /**
   * Record that a normal dispatch is starting (called after the limiter
   * granted its slot and the liveness check passed, right before the
   * sender is invoked). Each dispatch earns the urgent lane
   * `(1 - minNormalShare) / minNormalShare` turns of deficit — but only
   * while urgent demand is actually backlogged (classic DRR grants quantum
   * to backlogged flows only; idle periods earn no retroactive credit).
   * The share is read live here, so a runtime revision (WR-323) changes
   * the earning rate from the next dispatch on without recomputing
   * deficit already earned at the old rate.
   *
   * The pump runs *before* this dispatch leaves the undispatched set, so
   * a successor shifted out of the limiter queue mid-handoff still counts
   * as backlogged demand instead of triggering a work-conserving release.
   */
  recordNormalDispatch(endpoint: string): void {
    const st = this.stateFor(endpoint);
    if (st.waitersUrgent.length > 0) {
      st.deficitUrgent += (1 - st.minNormalShare) / st.minNormalShare;
    }
    this.pump(endpoint);
    // Normal dispatches leave the limiter in FIFO order, matching
    // turn-grant order, so the oldest undispatched turn is this dispatch's.
    // (Only the set's size feeds the backlog probe; order is bookkeeping.)
    const oldest = st.undispatchedNormal.values().next().value;
    if (oldest !== undefined) st.undispatchedNormal.delete(oldest);
  }

  /** Release a dispatch turn; re-runs the scheduler for the endpoint. */
  private releaseTurn(endpoint: string): void {
    // The turn carries no capacity — releasing only re-runs the
    // scheduler, so a drained normal backlog work-conservingly releases
    // parked urgent turns.
    this.pump(endpoint);
  }

  private pump(endpoint: string): void {
    const st = this.states.get(endpoint);
    if (!st) return;
    const backlog = this.backlogOf(st);
    if (backlog === 0) {
      // Work-conserving: no normal demand — every parked urgent turn goes
      // immediately, and earned deficit resets (no credit is carried
      // across idle periods).
      const waiting = st.waitersUrgent.splice(0);
      st.deficitUrgent = 0;
      st.turnsUrgent += waiting.length;
      for (const grant of waiting) grant();
      st.guardActive = false;
      return;
    }
    // Contention: serve affordable urgent turns FIFO.
    while (st.waitersUrgent.length > 0 && st.deficitUrgent >= 1) {
      const grant = st.waitersUrgent.shift()!;
      st.deficitUrgent -= 1;
      st.turnsUrgent += 1;
      grant();
    }
    if (st.waitersUrgent.length > 0) {
      // Urgent dispatches are being deferred while normal demand is
      // backlogged: the guard is engaged. Edge-triggered — one activation
      // per episode, not one per deferred dispatch.
      if (!st.guardActive) {
        st.guardActive = true;
        st.activations += 1;
        this.onActivation?.({
          event: "starvation_guard_activated",
          endpoint,
          waitingNormal: backlog,
          waitingUrgent: st.waitersUrgent.length,
          minNormalShare: st.minNormalShare,
        });
      }
    } else {
      st.guardActive = false;
    }
  }

  /** Per-endpoint lane counters, in first-seen endpoint order. */
  stats(): LaneStats[] {
    return [...this.states.entries()].map(([endpoint, st]) => ({
      endpoint,
      minNormalShare: st.minNormalShare,
      normalTurns: st.turnsNormal,
      urgentTurns: st.turnsUrgent,
      guardActivations: st.activations,
    }));
  }
}

/**
 * One row of {@link RetryQueue.getTenantBudgetStats} (WR-137): the
 * enforcer's monthly row plus the queue's cumulative budget-parked
 * reschedule count. All JSON-serializable.
 */
export interface TenantBudgetStats extends TenantBudgetStatsRow {
  /** Dispatches rescheduled because the tenant was over budget (cumulative). */
  delayed: number;
}

/**
 * WR-362: the live monthly delivery budget for one tenant — the
 * snapshot `RelayServer.reviseTenantBudget` / `getTenantBudget`
 * return. `previous` is the allowance before the revision
 * (`undefined` on a first revision); a tenant without a configured
 * budget has no snapshot at all (`getTenantBudget` returns
 * `undefined`), so `overridden` is always `true` here — the flag
 * exists so the shape stays uniform with the other revision
 * snapshots (WR-326/WR-327/WR-328).
 */
export interface TenantBudgetSnapshot {
  /** Tenant id, or `"default"` for the default tenant. */
  tenant: string;
  /** Configured monthly delivery allowance. */
  deliveriesPerMonth: number;
  /** Allowance before the revision; `undefined` on a first revision. */
  previous?: number;
  /** Always `true`: a snapshot only exists for a configured budget. */
  overridden: boolean;
}

/**
 * WR-320: a partial revision of one endpoint's live retry policy —
 * the two layers are independent: `policyName` re-points (or, with
 * `null`, detaches) the named WR-172 policy, `statusPolicy` replaces
 * (or, with `null`, detaches) the WR-178 per-status policy. A field
 * left `undefined` is untouched.
 */
export interface EndpointRetryPolicyRevision {
  policyName?: string | null;
  statusPolicy?: StatusRetryPolicyConfig | null;
}

/**
 * WR-320: the live retry-policy snapshot for one endpoint — the
 * layers actually attached. A layer is absent (`undefined`) when the
 * endpoint runs on the global retry config (named layer) or the
 * WR-172 / global schedule (status layer). `statusPolicy` is a
 * detached normalized copy.
 */
export interface ResolvedEndpointRetryPolicy {
  policyName?: string;
  statusPolicy?: StatusRetryPolicyConfig;
}

/**
 * WR-412: origin-list equality for completion-callback `selfOrigins`
 * (order-sensitive; `undefined` and an empty list mean the same thing
 * — no declared origins — so a revision between them is a no-op).
 */
function completionCallbackOriginsEqual(a?: string[], b?: string[]): boolean {
  const x = a ?? [];
  const y = b ?? [];
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

/**
 * RetryQueue holds outbound deliveries and retries them with exponential
 * backoff + jitter. Items that exhaust `maxAttempts` are moved to an
 * in-memory dead-letter list for later inspection.
 */
export class RetryQueue {
  /**
   * WR-475: deliberately *not* readonly — `reviseMaxFollowers` re-wraps
   * the live sender when coalescing is enabled at runtime.
   */
  private sender: Sender;
  /**
   * WR-486: the sender underneath the coalescer (when one is installed),
   * i.e. `this.sender` before the WR-91 wrap. `installHedgedSender`
   * re-wraps this base so the hedge sits *inside* the coalescer — the
   * hedge's second attempt must never be merged away as the same
   * logical request. Deliberately *not* readonly for the same reason
   * as `sender`.
   */
  private baseSender: Sender;
  /**
   * WR-91: in-flight request coalescer, wrapping `sender` when the
   * `coalesce` option is enabled. `undefined` = every delivery is its
   * own physical attempt (pre-WR-91 behavior). WR-475: deliberately
   * *not* readonly — `reviseMaxFollowers` installs the coalescer live
   * when the queue was constructed without one.
   */
  private coalescer?: OutboundCoalescer;
  /**
   * Backoff parameters are deliberately *not* readonly: WR-32 hot reload
   * retunes them at runtime. `delayForAttempt` reads them at schedule
   * time, so retries scheduled before an update keep their old delay and
   * only future scheduling sees the new values.
   */
  private baseDelayMs: number;
  private maxDelayMs: number;
  private maxAttempts: number;
  private jitterMs: number;
  private jitterStrategy: JitterStrategy;
  /**
   * WR-172: named retry policies (see `src/retry-policy.ts`). The
   * registry is deliberately *not* readonly: policies are re-registrable
   * at runtime, and `delayForAttempt` / `maxAttemptsFor` read the
   * registry at schedule time, so a policy update affects only future
   * scheduling — same rule as WR-32 hot reload for the global params.
   */
  private readonly retryPolicyRegistry = new RetryPolicyRegistry();
  /**
   * WR-172: per-endpoint policy assignment — exact `targetUrl` (the
   * logical endpoint) to policy name. Endpoints with no entry fall back
   * to the queue's global retry config.
   */
  private readonly endpointRetryPolicy = new Map<string, string>();
  /** WR-178: per-endpoint per-status retry policy configs (normalized copies). */
  private readonly endpointStatusRetryPolicy = new Map<string, StatusRetryPolicyConfig>();
  private readonly random: () => number;
  private readonly setTimer: (fn: () => void, ms: number) => { clear(): void };
  private readonly clearTimer: (handle: { clear(): void }) => void;
  private readonly onDeadLetter?: (
    item: RetryItem,
    attempts: number,
    lastError: unknown,
    failureClass?: FailureClass,
    summary?: DownstreamResponseSummary
  ) => void;
  private readonly onDelivered?: (
    item: RetryItem,
    attempts: number,
    summary?: DownstreamResponseSummary
  ) => void;
  /**
   * WR-48: per-tenant circuit breaker instances, keyed by tenant
   * (`""` = the default tenant). One tenant's downstream outage trips
   * only its own breaker — another tenant's deliveries to the same
   * endpoint keep flowing. Lazily created so a tenant that never appears
   * costs nothing.
   */
  private readonly breakers = new Map<string, EndpointCircuitBreaker>();
  // WR-363: deliberately *not* readonly — `reviseCircuitBreakerDefaults`
  // replaces the stored options (resolved thresholds over the raw
  // constructor options) so tenants born later start from the revised
  // defaults. The raw knobs (`nowMs`, `onStateChange`, half-open
  // pacing) are preserved across revisions.
  private circuitBreakerOpts?: CircuitBreakerOptions;
  /**
   * WR-148: per-tenant slow-start ramp controllers, keyed by tenant
   * instance key; `undefined` options mean the feature is off.
   * WR-338: live-revisable — `reviseSlowStart` replaces this with the
   * merged options so tenants born later start from the revised values.
   */
  private slowStartOpts?: SlowStartOptions;
  private readonly slowStarts = new Map<string, SlowStartController>();
  /**
   * WR-149: per-tenant replay-idempotency guards, keyed by tenant
   * instance key; `undefined` options mean the feature is off.
   * WR-441: live-revisable — `reviseReplayIdempotency` replaces this
   * with the merged options so tenants born later start from the
   * revised values. WR-460: live-enablable — `reviseReplayIdempotency`
   * installs the resolved config on an unconfigured queue.
   */
  private replayIdempotencyOpts?: ReplayIdempotencyOptions;
  private readonly replayIdempotencyGuards = new Map<string, ReplayIdempotencyGuard>();
  /** WR-149: replay-idempotency guard decision hooks (audited by the server). */
  // WR-368: deliberately *not* readonly — `reviseReplayCallbacks`
  // replaces the live skip/force observers at runtime. The server's
  // audit closures (which forward to the operator callbacks) are held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callbacks in the same fields.
  private onReplaySkipped?: (info: ReplaySkippedInfo) => void;
  private onReplayForced?: (info: ReplayForcedInfo) => void;
  /**
   * WR-147: the per-endpoint error-budget burn-rate monitor. `undefined`
   * when the feature is off — the hot path then has one extra branch,
   * nothing more.
   * WR-443: deliberately *not* readonly — `reviseErrorBudget` enables
   * the monitor at runtime on a queue that started without one.
   */
  private errorBudget?: ErrorBudgetMonitor;
  // WR-365: deliberately *not* readonly — `reviseCircuitStateChangeCallback`
  // replaces the live state-change observer at runtime. The server's
  // audit closure (which forwards to the operator callback) is held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callback in the same field.
  private circuitBreakerOnStateChange?: CircuitStateChangeCallback;
  // WR-409: deliberately *not* readonly — `reviseConfigChangeCallback`
  // swaps the live config-change observer at runtime. It holds the
  // *caller's* callback (the server's audit closure when the queue runs
  // under `RelayServer`); `updateEndpointConfig` reads this field live
  // at fire time, so a revision swaps the observer in place (see
  // `reviseConfigChangeCallback`).
  private onConfigChange?: (endpoint: string, changes: ConfigChange[]) => void;
  /** WR-50: operator pause/resume transition hooks (audited by the server). */
  // WR-367: deliberately *not* readonly — `reviseEndpointPauseCallbacks`
  // replaces the live pause/resume observers at runtime. The server's
  // audit closures (which forward to the operator callbacks) are held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callbacks in the same fields.
  private onEndpointPaused?: (info: EndpointPauseInfo) => void;
  private onEndpointResumed?: (info: EndpointPauseInfo) => void;
  /** WR-150: auto-disable transition hooks (audited by the server). */
  // WR-369: deliberately *not* readonly — `reviseEndpointAutoDisableCallbacks`
  // replaces the live auto-disable/enable observers at runtime. The
  // server's audit closures (which forward to the operator callbacks)
  // are held here when the queue runs under `RelayServer`; direct queue
  // users hold their own callbacks in the same fields.
  private onEndpointAutoDisabled?: (info: EndpointAutoDisabledInfo) => void;
  private onEndpointEnabled?: (info: EndpointEnabledInfo) => void;
  /**
   * WR-150: per-endpoint consecutive-failure tracker with the disable
   * gate. `undefined` when the `endpointAutoDisable` option is absent —
   * the gate, the streaks, and the series are all compiled out of the
   * delivery path then. WR-461: deliberately *not* readonly —
   * `reviseEndpointAutoDisable` installs a fresh tracker at runtime
   * when the option was never configured, so the gate can be enabled
   * live instead of needing a restart.
   */
  private autoDisable?: EndpointAutoDisable;
  /**
   * WR-153: per-endpoint queue-depth breach tracker. `undefined` when
   * the `queueDepthAlert` option is absent — the tracker, the edge
   * state, and the series are all compiled out of the delivery path
   * then. The tracker itself never touches delivery: it only feeds
   * `onQueueDepthBreach`, so the feature is pure observation.
   */
  private readonly queueDepthAlert?: QueueDepthAlert;
  // WR-371: deliberately *not* readonly — `reviseQueueDepthBreachCallback`
  // replaces the live breach observer at runtime. The server's audit
  // closure (which forwards to the operator callback) is held here when
  // the queue runs under `RelayServer`; direct queue users hold their own
  // callback in the same field.
  private onQueueDepthBreach?: (info: QueueDepthBreachInfo) => void;
  /** `relay_queue_depth_breach_total`, cumulative breach episodes per endpoint. */
  private readonly queueDepthBreachCounts = new Map<string, number>();
  /**
   * WR-151: per-delivery OTel trace lifecycle. `undefined` when the
   * `otelTracing` option is absent — every hook is then a single
   * `undefined` check on the delivery path.
   */
  private readonly otelTracer?: OtelTracer;
  /**
   * WR-50: operator pause set, keyed by logical endpoint (`targetUrl` as
   * enqueued). A paused endpoint's deliveries are parked: they stay
   * queued with their attempt counts intact, no delivery attempt is
   * scheduled, no retry budget is consumed, the circuit breaker is not
   * touched, and nothing moves to dead-letter. Orthogonal to the WR-10
   * circuit: pausing never changes breaker state, and breaker
   * transitions never unpause.
   */
  private readonly pausedEndpoints = new Set<string>();
  /**
   * WR-50: parked deliveries — item id → absolute next-dispatch time
   * (ms epoch). An item lands here instead of getting a timer when
   * `schedule()` runs for a paused endpoint, when `pauseEndpoint`
   * disarms an armed timer, or when `deliver()` bails on a mid-wait
   * pause. `resumeEndpoint` re-arms each entry with its remaining delay
   * (`nextAt - now`, floored at 0), so a backoff window interrupted by
   * the pause continues instead of restarting — and attempt counts are
   * never reset. Parked timing is in-memory only: a restart resumes
   * parked items promptly (attempt counts survive via the WR-49
   * journal; the remaining backoff does not).
   */
  private readonly parked = new Map<string, number>();
  /**
   * WR-50: absolute fire time (ms epoch) of every armed retry timer.
   * Lets `pauseEndpoint` park an in-backoff item with its *remaining*
   * delay instead of restarting the backoff on resume. Maintained
   * alongside `timers`; entries for settled items are dropped where the
   * queue entry is dropped.
   */
  private readonly armedNextAt = new Map<string, number>();
  /** Attempts parked because the endpoint's circuit was open. */
  private circuitBlocked = 0;
  /**
   * WR-685: the same parked attempts split per (tenant, endpoint),
   * keyed by `tenantScopeKey` in first-seen order. Incremented at the
   * exact site that bumps the `circuitBlocked` scalar, so the rows
   * always sum to `circuitBlockedCount()`.
   */
  private readonly circuitBlockedBy = new Map<string, CircuitBlockedStats>();
  /** WR-199: endpoint dependency graph; undefined when unconfigured. */
  private readonly endpointDependencies?: EndpointDependencyGraph;
  /** WR-199: dependency-health recheck delay for parked dependents. */
  private readonly dependencyRecheckMs: number;
  /**
   * WR-199: scoped key (WR-48) -> the dependency target currently
   * blocking that dependent. Only blocked dependents appear.
   */
  private readonly dependencyBlockedBy = new Map<string, string>();
  /** WR-199: cumulative dispatches parked while dependency-blocked, per scoped key. */
  private readonly dependencyParkedBy = new Map<string, number>();
  /** WR-199: cumulative blocked/unblocked transitions, per scoped key. */
  private readonly dependencyTransitionsBy = new Map<string, number>();
  // WR-370: deliberately *not* readonly — `reviseEndpointDependencyCallbacks`
  // replaces the live dependency-block/unblock observers at runtime. The
  // server's audit closures (which forward to the operator callbacks) are
  // held here when the queue runs under `RelayServer`; direct queue users
  // hold their own callbacks in the same fields.
  private onEndpointDependencyBlocked?: (info: EndpointDependencyTransitionInfo) => void;
  private onEndpointDependencyUnblocked?: (info: EndpointDependencyTransitionInfo) => void;
  private readonly payloadEncryptor?: PayloadEncryptor;
  /** WR-54: opt-in sealed response-body capture on `delivered` audit events. */
  private readonly responseBodyCapture: boolean;
  /** WR-72: field-level masking for captured response bodies. */
  private readonly fieldMask?: FieldMask;
  private readonly urgentRetryDelayMs: number;
  private readonly urgentLimiter: UrgentRateLimiter;
  private readonly urgentStats = new Map<string, { delivered: number; retried: number; throttled: number; downgraded: number }>();
  /**
   * WR-121: per-endpoint consecutive urgent fast-lane admissions. Tracked
   * only while `maxConsecutiveUrgent` is configured — the guard is a
   * complete no-op when unset (not even bookkept).
   */
  private readonly urgentConsecutive = new Map<string, number>();
  /** WR-121: configured consecutive-occupancy bound; undefined = guard disabled. */
  private readonly maxConsecutiveUrgent: number | undefined;
  /**
   * Deficit round-robin lane gate (WR-35): paces urgent dispatches while
   * normal deliveries are backlogged, guaranteeing the normal lane its
   * `minNormalShare` of dispatch turns. Ordering-only — never a second
   * rate limit on top of the urgent token bucket.
   */
  private readonly laneScheduler: LaneScheduler;
  // WR-406: deliberately *not* readonly — `reviseStarvationGuardAuditCallback`
  // swaps this field live (see `reviseUrgentDowngradedCallback`, WR-389).
  private onStarvationGuardAudit?: (event: StarvationGuardAuditEvent) => void;
  // WR-389: deliberately *not* readonly — `reviseUrgentDowngradedCallback`
  // swaps this field live (see `reviseAttemptFailedCallback`, WR-384).
  private onUrgentDowngraded?: (event: UrgentDowngradedEvent) => void;
  /**
   * WR-48: per-tenant latency trackers, keyed by tenant (`""` = default).
   * Accepted→delivered latency is sampled per (tenant, endpoint) so one
   * tenant's slow downstream does not pollute another's SLO picture.
   */
  private readonly latencies = new Map<string, LatencyTracker>();
  // WR-474: deliberately *not* readonly — `enableLatency` installs the
  // options here when tracking is enabled at runtime (it was undefined
  // before, so there is nothing to merge in place).
  private latencyOpts?: LatencyOptions;
  /**
   * WR-677: per-endpoint latency changepoint monitor; `undefined`
   * when the feature is off (zero bookkeeping then). The accepted
   * clock map mirrors the latency trackers' lifecycle (recorded at
   * enqueue/replay/recovery, discarded on dead-letter) so the
   * detector works with or without WR-13 latency tracking; when
   * both are configured the tracker's own sample is fed instead.
   */
  private readonly latencyChangepointMonitor?: LatencyChangepointMonitor;
  private readonly latencyChangepointAcceptedAt = new Map<string, number>();
  private readonly latencyChangepointNow: () => number;
  /** WR-677: cumulative detected regime changes since construction. */
  private latencyChangepointCount = 0;
  /** WR-678: SRV discovery instance; `undefined` when the feature is off. */
  private readonly srvDiscovery?: SrvDiscovery;
  /** WR-98: resolved trace-context option; `undefined` = feature off. */
  private readonly traceContextOpts?: ResolvedTraceContextOptions;
  // WR-388: deliberately *not* readonly — `reviseSloMissCallback`
  // swaps this field live. It holds the *caller's* callback; the
  // dispatch field `onSloMiss` below is a stable closure (the OTLP
  // wrapper when OTLP is configured, a plain forwarder otherwise) that
  // reads this field live — so a revision can never drop the
  // `slo_missed` OTLP export (see the constructor).
  private callerOnSloMiss?: (info: SloMissInfo) => void;
  /**
   * WR-388: the SLO-miss dispatch closure. Always a stable closure
   * reading `callerOnSloMiss` live (never the caller callback itself),
   * so `reviseSloMissCallback` only ever moves the inner field.
   * WR-465: deliberately *not* readonly — `reviseOtlp` installs the
   * OTLP export wrapper here when export is enabled at runtime (it
   * was the plain forwarder before, so there is no export to preserve).
   */
  private onSloMiss?: (info: SloMissInfo) => void;
  /**
   * WR-143: most recent phase-timeout phase per in-flight delivery
   * (see `src/phase-timeouts.ts`) — set when an attempt's phase budget
   * fires, read when a later SLO miss is attributed, cleared when the
   * delivery settles (delivered or dead-letter).
   */
  private readonly phaseTimeoutByDelivery = new Map<string, PhaseTimeoutPhase>();
  /**
   * WR-193: previous decorrelated-jitter sleep per retry sequence, keyed
   * by the sequence key passed to `delayForAttempt` (the delivery id on
   * the internal path). The AWS decorrelated walk needs the last sleep
   * to compute the next one (`min(cap, uniform(base, prev*3))`);
   * sequences are per delivery, so entries are dropped when the delivery
   * settles (delivered or dead-lettered) — next to the other per-delivery
   * cleanups.
   */
  private readonly decorrelatedPrevSleep = new Map<string, number>();
  /**
   * WR-71: per-tenant SLO-breach predictors, keyed by tenant (`""` =
   * default) — mirrors `latencies` above.
   */
  private readonly sloRisks = new Map<string, SloRiskPredictor>();
  /** WR-71: SLO-risk options; undefined when disabled. WR-347: live-revisable — `reviseSloRisk` replaces this with the merged options so tenants born later start from the revised values. */
  private sloRiskOpts?: SloRiskOptions;
  private readonly endpointHealths = new Map<string, EndpointHealthTracker>();
  /** WR-179: endpoint-health options; undefined when disabled. WR-359: live-revisable — `reviseEndpointHealth` replaces this with the merged options so tenants born later start from the revised values. WR-448: deliberately *not* readonly — `reviseEndpointHealth` installs the options here when scoring is enabled at runtime (it was undefined before, so there is nothing to merge in place). */
  private endpointHealthOpts?: EndpointHealthOptions;
  // WR-372: deliberately *not* readonly — `reviseEndpointDegradedCallbacks`
  // replaces the live degrade/recover observers at runtime. The server's
  // audit closures (which forward to the operator callbacks) are held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callbacks in the same fields.
  private onEndpointDegraded?: (info: EndpointDegradedInfo) => void;
  private onEndpointRecovered?: (info: EndpointRecoveredInfo) => void;
  /** WR-359: receives the single `endpoint_health_revised` audit event per real revision. */
  // WR-408: deliberately *not* readonly — `reviseEndpointHealthAuditCallback`
  // swaps the live audit observer at runtime. It holds the *caller's*
  // callback (the server's audit closure when the queue runs under
  // `RelayServer`); `reviseEndpointHealth` reads this field live at
  // fire time, so a revision swaps the observer in place (see
  // `reviseEndpointHealthAuditCallback`).
  private onEndpointHealthAudit?: (event: EndpointHealthRevisedAuditEvent) => void;
  // WR-407: deliberately *not* readonly — `reviseSloRiskCallback`
  // swaps this field live. It holds the *caller's* callback (the
  // server's audit closure when the queue runs under `RelayServer`);
  // each live per-tenant predictor holds a tenant-attaching closure
  // built around this field at construction, so a revision swaps
  // every live predictor in place (see `reviseSloRiskCallback`).
  private onSloRisk?: (info: SloRiskInfo) => void;
  /**
   * WR-71: per-(tenant, endpoint) pending deliveries (queued + in-flight
   * + backoff-waiting), keyed by tenant instance key then logical
   * `targetUrl`. Maintained alongside `queue` so the predictor can read
   * the backlog in O(1) instead of scanning the queue per observation.
   */
  private readonly pendingByEndpoint = new Map<string, Map<string, number>>();
  /**
   * WR-48: per-tenant quota instances, keyed by tenant (`""` = default).
   * Each tenant gets its own per-endpoint delivery budget.
   */
  private readonly quotas = new Map<string, EndpointQuota>();
  private readonly quotaDeliveriesPerMinute?: number;
  private readonly quotaNow: () => number;
  /** Attempts rescheduled because the endpoint's quota bucket was empty. Keyed by scoped key (WR-48). */
  private readonly quotaStats = new Map<string, Map<string, number>>();
  /**
   * WR-137: tenant monthly delivery budget enforcer. Always present — a
   * tenant without a configured budget is unlimited, so the gate is a
   * cheap no-op until the first budget is set.
   */
  private readonly budget: TenantBudgetEnforcer;
  // WR-392: deliberately *not* readonly — `reviseBudgetExceededCallback`
  // replaces the live budget-exceeded observer at runtime. The server's
  // audit closure (which forwards to the operator callback) is held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callback in the same field.
  private onBudgetExceeded?: (event: TenantBudgetAuditEvent) => void;
  /**
   * WR-137: dispatches rescheduled because the tenant was over its
   * monthly delivery budget. Keyed by tenant key (`"default"` for the
   * default tenant).
   */
  private readonly budgetDelayed = new Map<string, number>();
  /**
   * WR-52: per-endpoint delivery time windows ("quiet hours"). Shared
   * across tenants like the WR-50 pause switch — the window is a property
   * of the downstream, not of the sender.
   */
  private readonly deliveryWindow?: EndpointDeliveryWindow;
  /** WR-127: one-shot per-endpoint maintenance windows. */
  private readonly maintenanceWindow?: EndpointMaintenanceWindow;
  /**
   * WR-57: the deliver_at delay queue. Always available (the header is a
   * per-request contract); `opts.scheduled` only injects the clock and
   * timers for deterministic tests. Starts disarmed; `start()` arms it.
   */
  private readonly scheduler: ScheduledDeliveryQueue;
  private readonly scheduledNow: () => number;
  /**
   * WR-133: opt-in durable scheduled-delivery journal (undefined when
   * `durableScheduledDir` is unset). Parked one-shot deliveries are
   * journaled before the in-memory mutation — a crash between the two
   * can only cause a redelivery (at-least-once), never a loss.
   */
  private readonly scheduledJournal?: ScheduledDeliveryJournal;
  /** Attempts parked outside an endpoint's delivery window. Keyed by scoped key (WR-48). */
  private readonly deliveryWindowStats = new Map<string, Map<string, number>>();
  /** WR-127: per-(tenant, endpoint) in-window park counts. */
  private readonly maintenanceWindowStats = new Map<string, Map<string, number>>();
  /** WR-76: per-endpoint delivery deadline in ms (exact logical `targetUrl` match); undefined when disabled. WR-341: live-revisable — `reviseDeliveryDeadline` clears and refills this map in place on a configured queue. WR-444: deliberately *not* readonly — `reviseDeliveryDeadline` installs a fresh map here when the feature is enabled at runtime (it was undefined before, so there is nothing to refill in place). */
  private deliveryDeadlines?: Map<string, number>;
  /** WR-76: clock for the deadline; defaults to `Date.now`. Injectable for deterministic tests. */
  private readonly deadlineNow: () => number;
  /**
   * WR-99: whether the remaining budget is stamped on each dispatch's
   * wire copy so the sender can cap the per-attempt call. Default true.
   * WR-341: live-revisable via `reviseDeliveryDeadline`.
   */
  private deadlinePropagateBudget: boolean;
  /**
   * WR-99: dispatch floor in ms — remaining budget at or below this
   * expires the delivery without issuing the outbound call.
   * WR-341: live-revisable via `reviseDeliveryDeadline`.
   */
  private deadlineMinAttemptBudgetMs: number;
  // WR-391: deliberately *not* readonly — `reviseDeliveryDeadlineExceededCallback`
  // swaps this field live (see `reviseSemanticFailureCallback`, WR-386).
  private onDeliveryDeadlineExceeded?: (info: DeliveryDeadlineExceededInfo) => void;
  // WR-399: deliberately *not* readonly — `reviseScheduledFiredCallback`
  // swaps this field live (see `reviseDeadLetterPurgedCallback`, WR-397).
  // It holds the *caller's* callback; `releaseScheduled` reads this field
  // live, so a revision can never drop the occurrence generation, the
  // `scheduled_fired` audit, or the fired count. The server's audit
  // closure (which forwards to the operator callback) is held here when
  // the queue runs under `RelayServer`; direct queue users hold their own
  // callback in the same field.
  private onScheduledFired?: (event: ScheduledFiredEvent) => void;
  /** WR-76: cumulative deadline expirations per (tenant, endpoint) — see `src/metrics.ts`. */
  private readonly deliveryDeadlineExceeded = new Map<string, Map<string, number>>();
  /**
   * WR-37: per-endpoint response semantic validators (exact `targetUrl`
   * match) plus an optional global fallback. Validators run after a 2xx
   * transport success; a failing verdict becomes a `SemanticDeliveryError`
   * and follows the normal retry / dead-letter / circuit path.
   */
  private readonly endpointResponseValidators = new Map<string, ResponseValidator>();
  private readonly globalResponseValidator?: ResponseValidator;
  // WR-386: deliberately *not* readonly — `reviseSemanticFailureCallback`
  // swaps this field live (see `reviseAttemptFailedCallback`, WR-384).
  private onSemanticFailure?: (info: SemanticFailureInfo) => void;
  /**
   * WR-118: per-endpoint declarative response assertion rules, keyed by
   * exact `targetUrl` (with the same physical-target → logical-endpoint
   * fallback lookup as the WR-37 validators above). Empty when the
   * feature is off — endpoints without a rule keep byte-exact current
   * behavior.
   */
  private readonly responseAssertionRules = new Map<string, ResponseAssertionRule>();
  // WR-390: deliberately *not* readonly — `reviseAssertionFailureCallback`
  // swaps this field live (see `reviseSemanticFailureCallback`, WR-386).
  private onAssertionFailure?: (info: AssertionFailureInfo) => void;
  /** WR-118: cumulative assertion failures per (tenant, endpoint) — see `getDeliveryStats` / `renderMetrics`. */
  private readonly assertionFailureCounts = new Map<string, Map<string, number>>();
  /** WR-38: global retry budget; undefined when disabled. WR-453: deliberately *not* readonly — `setRetryBudget` installs it live on a never-configured queue (see WR-451). */
  private retryBudget?: RetryBudget;
  /**
   * WR-327: clock shared by the global and per-endpoint retry budgets
   * (injected for deterministic tests); a runtime-created endpoint
   * bucket must read the same clock as the construction-time ones.
   */
  private readonly retryBudgetNow: () => number;
  /**
   * WR-125: per-endpoint retry-budget overrides, keyed by exact
   * `targetUrl` (the logical endpoint, stable across WR-39 failover).
   * Each is an independent token bucket sharing the global clock;
   * endpoints without an override use the global budget only.
   */
  private readonly retryBudgetEndpoints = new Map<string, RetryBudget>();
  /** WR-125: retries parked because the budget was exhausted, per logical endpoint. */
  private readonly retryBudgetDepletedByEndpoint = new Map<string, number>();
  /** WR-59: adaptive backoff options; undefined when disabled. WR-339: live-revisable — `reviseAdaptiveBackoff` replaces this with the merged options so tenants born later start from the revised values. WR-458: live-enablable — `reviseAdaptiveBackoff` installs the resolved config on an unconfigured queue. */
  private adaptiveBackoffOpts?: AdaptiveBackoffOptions;
  /** WR-59: per-tenant adaptive backoff controllers (WR-48 scoping). */
  private readonly adaptiveBackoffs = new Map<string, AdaptiveBackoffController>();
  /** WR-94: adaptive concurrency options; undefined when disabled. WR-337: live-revisable — `reviseAdaptiveConcurrency` replaces this with the merged options so tenants born later start from the revised values. WR-459: live-enablable — `reviseAdaptiveConcurrency` installs the resolved config on an unconfigured queue. */
  private adaptiveConcurrencyOpts?: AdaptiveConcurrencyOptions;
  /** WR-97: the shared per-(tenant, endpoint) outbound rate limiter; undefined when disabled. WR-463: deliberately *not* readonly — `reviseTenantRateLimit` installs a fresh limiter at runtime when the option was never configured, so the cap can be enabled live instead of needing a restart. */
  private tenantRateLimiter?: TenantRateLimiter;
  /** WR-154: the shared per-endpoint outbound token-bucket rate limiter; undefined when disabled. WR-462: deliberately *not* readonly — `reviseOutboundRateLimit` installs a fresh limiter at runtime when the option was never configured, so the cap can be enabled live instead of needing a restart. */
  private outboundRateLimiter?: OutboundRateLimiter;
  /** WR-155: the structured delivery-receipt log; undefined when disabled.
   * WR-471: deliberately *not* readonly — `enableDeliveryReceipts`
   * installs the store live on an unconfigured queue, so the whole
   * receipt store can be enabled without a restart. */
  private deliveryReceipts?: DeliveryReceiptStore;
  /** WR-155: receipt callbacks and clock; undefined when receipts are disabled.
   * WR-471: deliberately *not* readonly, for the same live enable. */
  private deliveryReceiptOpts?: DeliveryReceiptOptions;
  // WR-467: deliberately *not* readonly —
  // `reviseDeliveryReceiptCallbacks` swaps these fields live.
  // They hold the *caller's* callbacks; `emitDeliveryReceipt` reads
  // these fields live (along WR-394's
  // `callerOnDeadLetterEscalated`), so a revision can never drop the
  // receipt record or the journal append. The server holds no audit
  // closure here — the receipt callbacks pass straight through at
  // construction — so the server method delegates to the queue setter
  // and audits the revision itself; direct queue users hold their own
  // callbacks in the same fields.
  private callerOnReceiptDelivered?: (receipt: DeliveryReceipt) => void;
  private callerOnReceiptFailed?: (receipt: DeliveryReceipt) => void;
  /** WR-94: per-tenant adaptive concurrency controllers (WR-48 scoping). */
  private readonly adaptiveConcurrencies = new Map<string, AdaptiveConcurrencyController>();
  /** WR-95: latency phase options; undefined when disabled. Mutable only via `reviseLatencyPhases` (WR-360) — the stored options are what lazily-built per-tenant trackers are constructed from, so a revision must reach tenants born later. */
  private latencyPhasesOpts?: LatencyPhaseOptions;
  /** WR-95: per-tenant latency phase trackers (WR-48 scoping). */
  private readonly latencyPhaseTrackers = new Map<string, LatencyPhasesTracker>();
  // WR-387: deliberately *not* readonly — `reviseRetryBudgetDepletedCallback`
  // swaps this field live (see `reviseAttemptFailedCallback`, WR-384).
  private onRetryBudgetDepleted?: (info: RetryBudgetDepletedInfo) => void;
  // WR-384: deliberately *not* readonly — `reviseAttemptFailedCallback`
  // replaces the live failed-attempt observer at runtime. The server's
  // audit closure (which forwards to the operator callback) is held here
  // when the queue runs under `RelayServer`; direct queue users hold
  // their own callback in the same field.
  private onAttemptFailed?: (info: AttemptFailedInfo) => void;
  /**
   * WR-145: per-endpoint drill configs, keyed by exact `targetUrl` (the
   * logical endpoint, stable across WR-39 failover). Empty when the
   * feature is off — endpoints without an entry keep byte-exact current
   * behavior.
   */
  private readonly dryRunConfigs = new Map<string, NormalizedDryRunConfig>();
  // WR-403: deliberately *not* readonly — `reviseDryRunDeliveryCallback`
  // swaps this field live (see `reviseDeadLetterPurgedCallback`,
  // WR-397). It holds the *caller's* callback; the drill `report`
  // closure reads this field live, so a revision can never drop the
  // drill, the canned classification, or the
  // `relay_dry_run_deliveries_total` counter. The server's audit
  // closure (which forwards to the operator callback) is held here when
  // the queue runs under `RelayServer`; direct queue users hold their
  // own callback in the same field.
  private onDryRunDelivery?: (event: DryRunDeliveryEvent) => void;
  /**
   * WR-145: drill outcome counters — tenant key ("" = default) →
   * endpoint → outcome → count. Only endpoints that actually drilled
   * appear, so exposition is byte-identical to the pre-WR-145 shape
   * until the first drill.
   */
  private readonly dryRunCounters = new Map<string, Map<string, Map<DryRunOutcome, number>>>();
  /** Retries parked because the global retry budget was exhausted. */
  private retryBudgetDepleted = 0;
  /** WR-200: per-tenant retry budget; undefined when unconfigured. WR-454: deliberately *not* readonly — `reviseTenantRetryBudget` installs it live on a never-configured queue (see WR-453). */
  private tenantRetryBudget?: TenantRetryBudget;
  /**
   * WR-200: retries parked because the tenant's own budget was
   * exhausted, per tenant key (`""` = the default tenant-less tenant).
   */
  private readonly tenantRetryBudgetDepletedByTenant = new Map<string, number>();
  // WR-450: deliberately *not* readonly — `setBatchConfig` installs a
  // fresh collector here when batching is enabled at runtime (it was
  // undefined before, so there is nothing to retune in place).
  private batcher?: BatchCollector;
  // WR-450: deliberately *not* readonly — same enable path as `batcher`.
  private batchResolved?: ResolvedBatchOptions;
  // WR-400: deliberately *not* readonly — `reviseBatchCallback` swaps
  // this field live (see `reviseDeadLetterPurgedCallback`, WR-397).
  // It holds the *caller's* callback; `flushBatch` reads this field
  // live, so a revision can never drop the merge, the flush, the
  // `batch_flushed` audit, or the batch stats. The server's audit
  // closure (which forwards to the operator callback) is held here when
  // the queue runs under `RelayServer`; direct queue users hold their own
  // callback in the same field.
  private onBatch?: (info: BatchInfo) => void;
  /** Per-endpoint flushed-batch counters. */
  private readonly batchStats = new Map<string, { batches: number; events: number }>();
  /**
   * WR-113: per-endpoint ordered-delivery state. `undefined` when the
   * `ordered` option is absent/disabled — the gate, the tracker, and
   * the series are all compiled out of the dispatch path then.
   */
  /**
   * WR-113: per-endpoint ordered-delivery state. `undefined` when the
   * `ordered` option is absent/disabled — the gate, the tracker, and
   * the series are all compiled out of the dispatch path then.
   * WR-464: deliberately *not* readonly — `reviseOrdered` installs
   * the tracker + config live when ordered delivery was never
   * configured (same enable path as `batcher`, WR-450). The gate,
   * the settle/track read points, and `orderedConfigured()` all read
   * these fields live, so an enable can never strand a half-built
   * pair: both are assigned together, after full validation.
   */
  private orderedTracker?: OrderedTracker;
  /** WR-113: normalized ordered config (global scope + exact-targetUrl records). */
  private orderedConfig?: ResolvedOrderedConfig;
  // WR-401: deliberately *not* readonly — `reviseOrderedAuditCallback`
  // swaps this field live (see `reviseDeadLetterPurgedCallback`,
  // WR-397). It holds the *caller's* callback; the ordered gate and
  // `parkOrderedHead` read this field live, so a revision can never
  // drop the gate, the park, the `ordered_bypassed` /
  // `head_of_line_parked` audits, or the `relay_ordered_*` counters.
  // The server's audit closure (which forwards to the operator
  // callback) is held here when the queue runs under `RelayServer`;
  // direct queue users hold their own callback in the same field.
  private onOrderedAudit?: (event: OrderedAuditEvent) => void;
  /** WR-113: cumulative per-endpoint ordered counters (stats + metrics source). */
  private readonly orderedHeadBlockedTotal = new Map<string, number>();
  private readonly orderedHeadOfLineParkedTotal = new Map<string, number>();
  private readonly orderedUrgentBypassedTotal = new Map<string, number>();
  /** Prometheus delivery counters per (tenant, endpoint) — see `src/metrics.ts`. Outer key is the tenant (`""` = default), inner key the plain endpoint. */
  private readonly deliveryCounters = new Map<
    string,
    Map<string, { delivered: number; failed: number; retried: number; deadLetter: number }>
  >();
  /** Last observed circuit state per (tenant, endpoint) — only endpoints that tripped. */
  private readonly circuitStates = new Map<string, Map<string, "closed" | "half_open" | "open">>();
  /** Histogram bucket upper bounds in ms (validated ascending). */
  private readonly histBucketsMs: number[];
  /** Per-endpoint latency histogram: per-bucket individual counts + sum. */
  private readonly latencyHist = new Map<
    string,
    Map<string, { counts: number[]; sumMs: number; count: number }>
  >();
  private readonly deliveryEventListeners = new Set<(e: DeliveryEvent) => void>();
  /** Opt-in dead-letter auto-replay scheduler; undefined when disabled. WR-447: deliberately *not* readonly — `reviseAutoReplaySchedule` constructs it live when the feature is enabled at runtime. */
  private autoReplayer?: DeadLetterAutoReplayer;
  /** WR-64: opt-in dead-letter retention sweeper; undefined when disabled. WR-449: deliberately *not* readonly — `setDeadLetterRetention` constructs it live when the feature is enabled at runtime. */
  private retentionSweeper?: DeadLetterRetentionSweeper;
  /** WR-100: opt-in stale-endpoint auto-pause sweeper; undefined when disabled. WR-445: deliberately *not* readonly — `reviseStalePause` constructs it live when the feature is enabled at runtime. */
  private stalePauser?: StalePauseSweeper;
  /**
   * WR-100: per-endpoint idle activity, keyed by logical `targetUrl`.
   * `firstSeenAt` is stamped on first sighting (enqueue) and reset on
   * resume; `lastSuccessAt` is stamped only on a genuinely successful
   * delivery — semantic (validator-rejected) and non-retryable (4xx
   * poison) outcomes are not success, per WR-30. The sweep's idle
   * baseline is `lastSuccessAt ?? firstSeenAt`.
   */
  private readonly endpointActivity = new Map<string, { firstSeenAt: number; lastSuccessAt?: number }>();
  /** WR-100: clock shared by the activity stamps and the stale sweep. */
  private readonly stalePauseNow: () => number;
  /** WR-100: whether stale-endpoint auto-pause is configured (gates activity stamping). WR-445: deliberately *not* readonly — `reviseStalePause` flips it when the feature is enabled at runtime, so activity from the enable onward is stamped; activity before the enable was never recorded and is never evaluated retroactively. */
  private stalePauseEnabled: boolean;
  /** WR-100: cumulative auto-pauses per logical endpoint (metric source). */
  private readonly autoPauseCounts = new Map<string, number>();
  // WR-402: deliberately *not* readonly — `reviseStalePauseAuditCallback`
  // swaps this field live (see `reviseDeadLetterPurgedCallback`,
  // WR-397). It holds the *caller's* callback; the sweeper reads this
  // field live, so a revision can never drop the sweep, the pause, the
  // `endpoint_auto_paused` audit, or the
  // `relay_endpoint_auto_pauses_total` counter. The server's audit
  // closure (which forwards to the operator callback) is held here when
  // the queue runs under `RelayServer`; direct queue users hold their
  // own callback in the same field.
  private onStalePauseAudit?: (event: StaleEndpointPausedEvent) => void;
  /**
   * Dead-letter ids currently claimed by a replay operation (WR-23
   * batch replay, including the WR-31 auto-replay, which runs through
   * the same batch replay), with claim counts. The retention sweep
   * skips claimed ids so a purge never deletes an entry out from under
   * an in-progress replay. Counted because a batch replay claims every
   * matched id for its whole run while the per-entry replay inside it
   * claims/releases its own id — the batch-level claim must survive the
   * inner release.
   */
  private readonly deadLetterReplayInFlight = new Map<string, number>();

  /** Claim a dead-letter id against retention purges (ref-counted). */
  private claimReplay(id: string): void {
    this.deadLetterReplayInFlight.set(id, (this.deadLetterReplayInFlight.get(id) ?? 0) + 1);
  }

  /** Release one replay claim on a dead-letter id. */
  private releaseReplay(id: string): void {
    const n = (this.deadLetterReplayInFlight.get(id) ?? 1) - 1;
    if (n <= 0) this.deadLetterReplayInFlight.delete(id);
    else this.deadLetterReplayInFlight.set(id, n);
  }

  /** Whether any replay operation currently claims the id. */
  private isClaimedByReplay(id: string): boolean {
    return this.deadLetterReplayInFlight.has(id);
  }
  /** Entries auto-purged by the retention sweep since construction. */
  private deadLetterPurged = 0;
  // WR-397: deliberately *not* readonly — `reviseDeadLetterPurgedCallback`
  // replaces the live dead-letter-purged observer at runtime. The
  // server's audit closure (which forwards to the operator callback) is
  // held here when the queue runs under `RelayServer`; direct queue
  // users hold their own callback in the same field. The retention
  // sweeper's `onPurged` owner closure already reads this field live,
  // so no extra indirection is needed.
  private onDeadLetterPurged?: (event: DeadLetterPurgedEvent) => void;
  // WR-447: the rounds-exhaustion audit observer, retained from
  // construction so `reviseAutoReplaySchedule` can wire it into a
  // live-enabled replayer exactly as construction does. The server's
  // audit closure (which appends `dead_letter_auto_replay` first, then
  // forwards to the operator cell) is held here when the queue runs
  // under `RelayServer`; direct queue users hold their own callback in
  // the same field.
  private readonly onAutoReplayAudit?: (event: DeadLetterAutoReplayAuditEvent) => void;
  /** WR-68: shared replay egress gate; undefined when not configured. WR-446: deliberately *not* readonly — `reviseReplayEgress` installs a fresh gate here when the feature is enabled at runtime (it was undefined before, so there is nothing to retune in place). */
  private replayEgress?: ReplayEgressGate;
  /** WR-135: two-phase replay approval store; undefined when not configured. */
  private readonly replayApproval?: ReplayApprovalStore;
  /** WR-68: cumulative entries held back by the egress gate. */
  private replayEgressThrottled = 0;
  /** WR-34: the downstream health prober; undefined when not configured. WR-466: deliberately *not* readonly — `reviseProbeEndpoints` installs a fresh prober here when probing is enabled at runtime (it was undefined before, so there is nothing to retune in place). */
  private prober?: DownstreamProber;
  /**
   * WR-466: the probe audit channel, retained at construction so
   * `reviseProbeEndpoints` can wire the audit channel when probing is
   * enabled at runtime (construction only passed it to the prober, it
   * never stored it). Under `RelayServer` this is the server's audit
   * wrapper, which appends to the audit log first and then forwards to
   * the operator cell — the wrapper reads that cell live, so a
   * server-side callback revision stays in effect after an enable.
   * Only ever read while `prober` is undefined: a configured prober's
   * observer can only move via `reviseProbeAuditCallback`, which throws
   * while unconfigured — so the retained reference can never go stale.
   */
  private readonly onProbeAudit?: (event: ProbeAuditEvent) => void;
  /** WR-201: adaptive weight tuner; undefined when `weightTuning` is unset. */
  private readonly weightTuner?: WeightTuner;
  /** WR-201: periodic retune sweeper; undefined when `weightTuning` is unset. */
  private readonly weightTuneSweeper?: WeightTuneSweeper;
  /** WR-83: OTLP delivery-event exporter; undefined when not configured. WR-465: deliberately *not* readonly — `reviseOtlp` installs a fresh exporter here when the feature is enabled at runtime (it was undefined before, so there is nothing to retune in place). */
  private otlpExporter?: OtlpExporter;
  /**
   * WR-85: shadow-target dry-run mirroring dispatcher; undefined when
   * `shadowTargets` is unset (zero behavior change).
   */
  private readonly shadow?: ShadowDispatcher;
  private readonly quorum?: QuorumFanoutSet;
  /** WR-39: active/standby target selection; undefined when not configured. */
  private readonly failover?: FailoverManager;
  // WR-366: deliberately *not* readonly — `reviseFailoverSwitchCallback`
  // replaces the live failover-switch observer at runtime. The server's
  // audit closure (which forwards to the operator callback) is held
  // here when the queue runs under `RelayServer`; direct queue users
  // hold their own callback in the same field.
  private onFailoverSwitch?: (event: FailoverSwitchEvent) => void;
  /** `relay_failover_switches_total`, one counter per (endpoint, from, to). */
  private readonly failoverSwitchCounts = new Map<
    string,
    { endpoint: string; from: string; to: string; switches: number }
  >();
  /** WR-214: staged candidate promotion; undefined when not configured. */
  private readonly canary?: CanaryRolloutManager;
  // WR-393: deliberately *not* readonly — `reviseCanaryRolloutEventCallback`
  // replaces the live canary-rollout-event observer at runtime. The
  // server's audit closure (which forwards to the operator callback) is
  // held here when the queue runs under `RelayServer`; direct queue
  // users hold their own callback in the same field.
  private onCanaryRolloutEvent?: (event: CanaryRolloutEvent) => void;
  /** `relay_canary_rollout_events_total`, one counter per (endpoint, candidate, event). */
  private readonly canaryEventCounts = new Map<string, CanaryRolloutMetricsInput>();
  /** WR-66: smooth weighted round-robin routing; undefined when not configured. */
  private readonly weighted?: WeightedDispatcher;
  /** WR-202: consistent-hash sticky routing; undefined when not configured. */
  private readonly consistentHash?: ConsistentHashDispatcher;
  /** WR-47: completion-receipt sender; undefined when the feature is off. WR-478: deliberately *not* readonly — `reviseCompletionCallback` installs a fresh callbacker here when completion callbacks are enabled at runtime (it was undefined before, so there is nothing to retune in place). */
  private callbacker?: CompletionCallbacker;
  // WR-412: the construction-time completion-callback options, kept so
  // `reviseCompletionCallback` can merge a patch over the live values
  // (notably `selfOrigins`, which the resolved config drops, and the
  // injected transport / clock / timers). Replaced wholesale on each
  // real revision; undefined when the feature is off.
  private completionCallbackOpts?: CompletionCallbackOptions;
  /** WR-412: revision counter for the completion-callback config; bumps only on a real change. */
  private completionCallbackVersion = 0;
  /** WR-412: knob names changed by the most recent real completion-callback revision. */
  private completionCallbackLastChanged: string[] = [];
  // WR-93: dead-letter storm escalator; undefined when the feature is
  // off. WR-472: deliberately *not* readonly — `enableEscalation`
  // installs it live on an unconfigured queue (along WR-471's
  // delivery-receipt store).
  private escalation?: DeadLetterStormEscalator;
  // WR-394: deliberately *not* readonly —
  // `reviseDeadLetterEscalationCallbacks` swaps these fields live.
  // They hold the *caller's* callbacks; the escalator's hooks below
  // are stable closures reading these fields live (along WR-388's
  // `callerOnSloMiss`), so a revision can never drop the escalation
  // evaluation, the alert POST, or the escalation statistics. The
  // server's audit closures (which forward to the operator callbacks)
  // are held here when the queue runs under `RelayServer`; direct
  // queue users hold their own callbacks in the same fields.
  private callerOnDeadLetterEscalated?: (info: DeadLetterEscalatedInfo) => void;
  private callerOnDeadLetterEscalationFailed?: (info: DeadLetterEscalationFailedInfo) => void;
  // WR-398: deliberately *not* readonly —
  // `reviseCompletionCallbackFailedCallback` swaps this field live.
  // It holds the *caller's* callback; the callbacker's `onFailed` hook
  // below is a stable closure reading this field live (along WR-394's
  // `callerOnDeadLetterEscalationFailed`), so a revision can never drop
  // the receipt POST, the receipt retry, or the receipt statistics.
  // The server's audit closure (which forwards to the operator
  // callback) is held here when the queue runs under `RelayServer`;
  // direct queue users hold their own callback in the same field.
  private callerOnCompletionCallbackFailed?: (info: CompletionCallbackFailedInfo) => void;

  private readonly queue = new Map<string, RetryItem & { attempt: number }>();
  private readonly timers = new Map<string, Scheduled>();
  private readonly deadLetter: DeadLetterEntry[] = [];
  /**
   * WR-49: opt-in durable queue journal (undefined when
   * `durableQueueDir` is unset). Every state transition with a
   * crash-recovery meaning — enqueue, retry armed, delivered,
   * dead-lettered, replayed — is journaled before the in-memory
   * mutation, so a crash between the two can only redeliver
   * (at-least-once), never lose.
   */
  private readonly durable?: QueueJournal;
  private readonly durableDir?: string;
  /**
   * WR-185: opt-in per-endpoint delivery watermark (undefined when
   * `watermarkDir` is unset). Tracks confirmed-delivery progress only —
   * orthogonal to the WR-49 durable queue (pending items) and the WR-55
   * event archive (event history).
   */
  private readonly watermark?: DeliveryWatermark;
  private readonly durableNow: () => number;
  /**
   * Armed retry fire-times per item (ms epoch), tracked so compaction
   * can rewrite truthful `retry` lines. Cleared when the timer fires,
   * when the item leaves the queue, and when timers are dropped
   * (`stop()`/`shutdown()`).
   */
  private readonly durablePendingRetry = new Map<string, number>();
  /**
   * Pending-retry fire-times recovered from the journal, consumed once by
   * the first `start()` so restored retries resume with their remaining
   * backoff instead of firing immediately.
   */
  private readonly restoredNextAt = new Map<string, number>();
  private durableRestoredItems = 0;
  private durableRestoredDeadLetters = 0;
  private durableSkippedLines = 0;
  /**
   * WR-48: per-tenant concurrency limiters, keyed by tenant (`""` =
   * default). Each tenant gets its own per-endpoint in-flight budget, so
   * one tenant's slow downstream cannot starve another's deliveries.
   */
  private readonly limiters = new Map<string, EndpointConcurrencyLimiter>();
  private readonly maxConcurrentPerEndpoint: number;
  /**
   * WR-312: per-tenant endpoint bulkheads, keyed by tenant (`""` =
   * default). Each tenant gets its own per-endpoint fail-fast budget, so
   * one tenant's saturated downstream can neither block nor reject
   * another tenant's deliveries to the same URL. Instances are created
   * lazily by `bulkheadsFor()` so tenants that never appear cost nothing.
   */
  private readonly bulkheads = new Map<string, EndpointBulkheads>();
  private readonly bulkheadOptions?: BulkheadOptions;
  /** WR-312: cumulative bulkhead rejections per (endpoint, reason) — see `renderMetrics`. */
  private readonly bulkheadRejected = new Map<string, Map<BulkheadRejectionReason, number>>();
  /**
   * WR-51: relay-level global dispatch gate (one instance — the cap is
   * relay-wide, across endpoints and tenants). Always constructed; with
   * the default `Infinity` cap every acquisition grants immediately, so
   * unconfigured behavior is byte-for-byte the pre-WR-51 behavior.
   */
  private readonly globalGate: GlobalConcurrencyGate;
  private globalMaxConcurrent: number;
  /**
   * WR-166: adaptive outbound timeout (one instance, per-endpoint
   * windows inside). `undefined` when the feature is off — every feed
   * point and the dispatch stamp no-op, so unconfigured behavior is
   * byte-for-byte the pre-WR-166 behavior.
   */
  // WR-452: deliberately *not* readonly — `reviseAdaptiveTimeout`
  // installs a fresh tracker here when the timeout is enabled at
  // runtime (it was undefined before, so there is nothing to
  // retune in place).
  private adaptiveTimeout?: AdaptiveTimeout;
  /**
   * WR-196: adaptive retry-backoff cap (one instance, per-endpoint
   * windows inside). `undefined` when the feature is off — every feed
   * point and the cap lookup no-op, so unconfigured behavior is
   * byte-for-byte the pre-WR-196 behavior.
   */
  // WR-456: deliberately *not* readonly — `reviseAdaptiveMaxDelay`
  // installs a fresh tracker here when the cap is enabled at
  // runtime (it was undefined before, so there is nothing to
  // retune in place).
  private adaptiveMaxDelay?: AdaptiveMaxDelay;
  /**
   * WR-167: relay-level outbound rate gate (one instance — the rate is
   * relay-wide, across endpoints and tenants). `undefined` when the
   * feature is off — dispatches never wait on it, so unconfigured
   * behavior is byte-for-byte the pre-WR-167 behavior.
   */
  // WR-451: deliberately *not* readonly — `setGlobalRateLimit`
  // installs a fresh limiter here when the cap is enabled at
  // runtime (it was undefined before, so there is nothing to
  // retune in place).
  private globalRateLimiter?: GlobalRateLimiter;
  /**
   * WR-140: per-tenant dispatch gates (one independent gate per tenant,
   * created lazily). Always constructed; with the default `Infinity` cap
   * every acquisition grants immediately, and tenant-less deliveries skip
   * the gate entirely, so unconfigured behavior is byte-for-byte the
   * pre-WR-140 behavior.
   */
  private readonly tenantGates: TenantConcurrencyGates;
  private readonly tenantMaxConcurrent: number;
  /** Deliveries currently executing (inside `deliver()`), for graceful drain. */
  private readonly inFlight = new Set<Promise<void>>();
  private running = false;

  constructor(opts: RetryQueueOptions = {}) {
    this.baseSender = opts.sender ?? noopSender;
    this.sender = this.baseSender;
    // WR-91: in-flight request coalescing (see `src/coalesce.ts`). The
    // wrapper is installed here, before the shadow dispatcher captures
    // the sender below, so shadow mirrors go through the same coalescing —
    // keyed by their own (shadow) targetUrl, so they never merge with
    // main-path attempts. `false`/absent keeps the exact pre-WR-91
    // behavior; invalid options throw here, at construction.
    //
    // WR-475: the dispatcher does not capture `this.sender` directly —
    // it captures a stable forwarder that reads the queue's live sender
    // on every call. That is what lets a later live-enable
    // (`reviseMaxFollowers` re-wrapping `this.sender`) reach the shadow
    // mirrors too, with no second sender and no rewiring: at
    // construction the forwarder and `this.sender` are the same
    // function either way, so configured behavior is unchanged.
    if (opts.coalesce === undefined || opts.coalesce === false) {
      this.coalescer = undefined;
    } else {
      this.coalescer = new OutboundCoalescer(opts.coalesce === true ? {} : opts.coalesce);
      this.sender = this.coalescer.wrap(this.sender);
    }
    this.baseDelayMs = opts.baseDelayMs ?? 1000;
    this.maxDelayMs = opts.maxDelayMs ?? 60000;
    this.maxAttempts = opts.maxAttempts ?? 5;
    this.jitterMs = opts.jitterMs ?? 100;
    this.jitterStrategy = opts.jitterStrategy ?? "additive";
    this.random = opts.random ?? Math.random;
    if (!Number.isFinite(this.baseDelayMs) || this.baseDelayMs <= 0) {
      throw new RangeError(`baseDelayMs must be > 0, got ${this.baseDelayMs}`);
    }
    if (!Number.isFinite(this.maxDelayMs) || this.maxDelayMs <= 0) {
      throw new RangeError(`maxDelayMs must be > 0, got ${this.maxDelayMs}`);
    }
    if (!Number.isInteger(this.maxAttempts) || this.maxAttempts < 1) {
      throw new RangeError(`maxAttempts must be an integer >= 1, got ${this.maxAttempts}`);
    }
    if (!Number.isFinite(this.jitterMs) || this.jitterMs < 0) {
      throw new RangeError(`jitterMs must be >= 0, got ${this.jitterMs}`);
    }
    if (
      this.jitterStrategy !== "additive" &&
      this.jitterStrategy !== "full" &&
      this.jitterStrategy !== "decorrelated"
    ) {
      throw new RangeError(
        `jitterStrategy must be "additive", "full" or "decorrelated", got ${this.jitterStrategy}`
      );
    }
    // WR-172: register named retry policies first, so the endpoint
    // assignment below (and any later `setEndpointRetryPolicy`) can
    // validate names against a complete registry. Registration is
    // all-or-nothing: every policy is validated before any of them is
    // stored, so a bad policy leaves the registry empty rather than
    // half-filled.
    if (opts.retryPolicies !== undefined) {
      if (!Array.isArray(opts.retryPolicies)) {
        throw new RangeError(
          `retryPolicies must be an array of { name, ...config }, got ${typeof opts.retryPolicies}`
        );
      }
      for (const p of opts.retryPolicies) {
        if (typeof p !== "object" || p === null || Array.isArray(p)) {
          throw new RangeError("retryPolicies must be an array of { name, ...config }");
        }
        assertValidRetryPolicy((p as NamedRetryPolicy).name, p);
      }
      for (const p of opts.retryPolicies) {
        const { name, ...config } = p as NamedRetryPolicy;
        this.retryPolicyRegistry.register(name, config);
      }
    }
    // WR-172: endpoint policy assignment — validate every name before
    // assigning any, so a typo leaves no endpoint half-configured.
    if (opts.endpointRetryPolicies !== undefined) {
      if (
        typeof opts.endpointRetryPolicies !== "object" ||
        opts.endpointRetryPolicies === null ||
        Array.isArray(opts.endpointRetryPolicies)
      ) {
        throw new RangeError("endpointRetryPolicies must be an object mapping targetUrl to policy name");
      }
      for (const [targetUrl, name] of Object.entries(opts.endpointRetryPolicies)) {
        if (typeof targetUrl !== "string" || targetUrl.length === 0) {
          throw new RangeError("endpointRetryPolicies keys must be non-empty targetUrl strings");
        }
        this.assertRetryPolicyRegistered(name);
      }
      for (const [targetUrl, name] of Object.entries(opts.endpointRetryPolicies)) {
        this.endpointRetryPolicy.set(targetUrl, name);
      }
    }
    // WR-178: per-endpoint per-status retry policies. Two passes like
    // the WR-172 block above: validate every config first so an illegal
    // one throws before any endpoint is touched (zero partial
    // application), then store normalized copies.
    if (opts.endpointStatusRetryPolicies !== undefined) {
      if (
        typeof opts.endpointStatusRetryPolicies !== "object" ||
        opts.endpointStatusRetryPolicies === null ||
        Array.isArray(opts.endpointStatusRetryPolicies)
      ) {
        throw new RangeError("endpointStatusRetryPolicies must be an object mapping targetUrl to status retry policy configs");
      }
      for (const [targetUrl, config] of Object.entries(opts.endpointStatusRetryPolicies)) {
        if (typeof targetUrl !== "string" || targetUrl.length === 0) {
          throw new RangeError("endpointStatusRetryPolicies keys must be non-empty targetUrl strings");
        }
        assertValidStatusRetryPolicy(config);
      }
      for (const [targetUrl, config] of Object.entries(opts.endpointStatusRetryPolicies)) {
        this.endpointStatusRetryPolicy.set(targetUrl, normalizeStatusRetryPolicy(config));
      }
    }
    this.setTimer =
      opts.setTimer ?? ((fn, ms) => {
        const t = setTimeout(fn, ms);
        return { clear: () => clearTimeout(t) };
      });
    this.clearTimer = opts.clearTimer ?? ((h) => h.clear());
    this.onDeadLetter = opts.onDeadLetter;
    this.onDeadLetterPurged = opts.onDeadLetterPurged;
    this.onAutoReplayAudit = opts.onAutoReplayAudit;
    this.onStalePauseAudit = opts.onStalePauseAudit;
    // WR-100: the activity stamps (first-seen, success, resume) and the
    // sweep share one clock so a test-injected `now` stays consistent
    // across both. Defaults to the wall clock when the feature is off.
    this.stalePauseNow = opts.stalePause?.now ?? Date.now;
    this.stalePauseEnabled = opts.stalePause !== undefined;
    this.onDelivered = opts.onDelivered;
    this.onConfigChange = opts.onConfigChange;
    this.onEndpointPaused = opts.onEndpointPaused;
    this.onEndpointResumed = opts.onEndpointResumed;
    this.onEndpointAutoDisabled = opts.onEndpointAutoDisabled;
    this.onEndpointEnabled = opts.onEndpointEnabled;
    // WR-150: the tracker validates eagerly — an illegal threshold or
    // window throws RangeError here, at construction, never mid-delivery.
    this.autoDisable =
      opts.endpointAutoDisable !== undefined
        ? new EndpointAutoDisable(opts.endpointAutoDisable)
        : undefined;
    // WR-153: the tracker validates eagerly — an illegal threshold
    // throws RangeError here, at construction, never mid-delivery.
    // The hook itself is read-only observation: it is invoked on the
    // backlog-mutation path (see `bumpPending`) but never consults or
    // alters any dispatch gate.
    this.onQueueDepthBreach = opts.onQueueDepthBreach;
    this.queueDepthAlert =
      opts.queueDepthAlert !== undefined ? new QueueDepthAlert(opts.queueDepthAlert) : undefined;
    // WR-151: the tracer validates eagerly — an illegal endpoint or
    // sample rate throws RangeError here, at construction, never
    // mid-delivery.
    this.otelTracer = opts.otelTracing !== undefined ? new OtelTracer(opts.otelTracing) : undefined;
    // WR-48: the limiter is per-tenant now; instances are created lazily
    // by `limiterFor()` so tenants that never appear cost nothing. The
    // limit itself is still validated eagerly, at construction.
    this.maxConcurrentPerEndpoint = opts.maxConcurrentPerEndpoint ?? Infinity;
    assertConcurrencyLimit(this.maxConcurrentPerEndpoint);
    // WR-51: invalid values throw here, at construction — never mid-delivery.
    this.globalMaxConcurrent = opts.globalMaxConcurrent ?? Infinity;
    this.globalGate = new GlobalConcurrencyGate(this.globalMaxConcurrent);
    // WR-312: invalid values throw here, at construction — never mid-delivery.
    // Unconfigured (`undefined`) means the bulkhead is off entirely.
    this.bulkheadOptions = opts.bulkhead !== undefined ? { ...opts.bulkhead } : undefined;
    if (this.bulkheadOptions !== undefined) assertBulkheadOptions(this.bulkheadOptions);
    // WR-167: invalid values throw here, at construction — never mid-delivery.
    this.globalRateLimiter =
      opts.globalRateLimit !== undefined ? new GlobalRateLimiter(opts.globalRateLimit) : undefined;
    // WR-166: invalid values throw here, at construction — never mid-delivery.
    this.adaptiveTimeout =
      opts.adaptiveTimeout !== undefined ? new AdaptiveTimeout(opts.adaptiveTimeout) : undefined;
    // WR-196: invalid values throw here, at construction — never mid-delivery.
    // The resting cap reads the queue's maxDelayMs live, so a WR-32
    // hot-reload of the base stays in sync for cold endpoints.
    if (opts.adaptiveMaxDelay !== undefined) {
      assertValidAdaptiveMaxDelayOptions(this.maxDelayMs, opts.adaptiveMaxDelay);
      this.adaptiveMaxDelay = new AdaptiveMaxDelay(() => this.maxDelayMs, opts.adaptiveMaxDelay);
    }
    // WR-140: invalid values throw here, at construction — never mid-delivery.
    this.tenantMaxConcurrent = opts.tenantMaxConcurrent ?? Infinity;
    this.tenantGates = new TenantConcurrencyGates(this.tenantMaxConcurrent);
    // WR-52: invalid window specs throw here, at construction — an invalid
    // quiet-hours config is a misconfiguration, never a runtime surprise.
    if (opts.deliveryWindow !== undefined) {
      this.deliveryWindow = new EndpointDeliveryWindow(opts.deliveryWindow);
    }
    // WR-127: invalid maintenance windows throw here, at construction —
    // an invalid blackout config is a misconfiguration, never a runtime
    // surprise.
    if (opts.maintenanceWindow !== undefined) {
      this.maintenanceWindow = new EndpointMaintenanceWindow(opts.maintenanceWindow);
    }
    // WR-76: invalid deadlines throw here, at construction — a typo must
    // not silently leave an endpoint without its SLO. `undefined` (no
    // deadlines) keeps the exact pre-WR-76 behavior.
    if (opts.deliveryDeadline?.deadlines !== undefined) {
      const deadlines = new Map<string, number>();
      const raw = opts.deliveryDeadline.deadlines;
      if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
        throw new RangeError("deliveryDeadline.deadlines must be a record of targetUrl -> ms");
      }
      for (const [endpoint, ms] of Object.entries(raw)) {
        if (endpoint.length === 0) {
          throw new RangeError("deliveryDeadline.deadlines keys must be non-empty endpoint URLs");
        }
        if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) {
          throw new RangeError(
            `deliveryDeadline.deadlines[${JSON.stringify(endpoint)}] must be a finite number > 0, got ${String(ms)}`
          );
        }
        deadlines.set(endpoint, ms);
      }
      this.deliveryDeadlines = deadlines;
    }
    // WR-99: budget-propagation options ride on the deadline config —
    // validated here so a typo fails fast instead of silently leaving
    // the per-attempt cap off.
    assertValidDeadlineBudgetOptions(opts.deliveryDeadline ?? {});
    this.deadlinePropagateBudget = opts.deliveryDeadline?.propagateBudget ?? true;
    this.deadlineMinAttemptBudgetMs =
      opts.deliveryDeadline?.minAttemptBudgetMs ?? DEFAULT_MIN_ATTEMPT_BUDGET_MS;
    this.deadlineNow = opts.deliveryDeadline?.now ?? Date.now;
    this.onDeliveryDeadlineExceeded = opts.onDeliveryDeadlineExceeded;
    // WR-80: cron occurrence audit hook (the server wires it to its audit log).
    // WR-85: opt-in shadow-target dry-run mirroring. The dispatcher
    // validates eagerly — `RangeError` at construction, never
    // mid-delivery. Absent = the relay behaves exactly as before: no
    // mirror calls, no shadow metrics series, no audit events.
    this.shadow =
      opts.shadowTargets !== undefined
        ? new ShadowDispatcher(opts.shadowTargets, {
            // WR-475: stable forwarder over the queue's live sender (see
            // the coalescing install above) — a live-enable re-wrap
            // reaches the mirrors through it.
            sender: (item, senderOpts) => this.sender(item, senderOpts),
            onDelivered: opts.onShadowDelivered,
            onFailed: opts.onShadowFailed,
          })
        : undefined;
    // WR-106: opt-in quorum fan-out (M-of-N downstream acknowledgement).
    // The set validates eagerly — `RangeError` at construction, never
    // mid-delivery. Absent = the relay behaves exactly as before: no
    // fan-outs, no quorum metrics series, no audit events.
    this.quorum =
      opts.quorum !== undefined
        ? new QuorumFanoutSet(opts.quorum, {
            onDispatched: opts.onQuorumDispatched,
            onAcknowledged: opts.onQuorumAcknowledged,
            onSatisfied: opts.onQuorumSatisfied,
            onFailed: opts.onQuorumFailed,
            onTargetDeadLettered: opts.onQuorumTargetDeadLettered,
            // WR-109: retention window + LRU cap; the set validates
            // (RangeError) and defaults both when absent.
            onEvicted: opts.onQuorumEvicted,
            retentionMs: opts.quorumRetentionMs,
            maxFanouts: opts.quorumMaxFanouts,
          })
        : undefined;
    this.onScheduledFired = opts.onScheduledFired;
    // WR-57: the deliver_at delay queue is always on; the option only
    // injects clock/timers (the module validates their shapes).
    this.scheduledNow = opts.scheduled?.now ?? Date.now;
    this.scheduler = new ScheduledDeliveryQueue({
      now: this.scheduledNow,
      setTimer: opts.scheduled?.setTimer,
      clearTimer: opts.scheduled?.clearTimer,
      onDue: (items) => this.releaseScheduled(items),
    });
    // Wrap the caller's state-change hook so the metrics gauge always sees
    // the latest circuit state, even when nobody subscribes to the hook.
    // The wrapper is installed per tenant instance in `breakerFor()`.
    this.circuitBreakerOpts = opts.circuitBreaker;
    // WR-148: opt-in slow-start recovery ramp. The default tenant's
    // controller is created eagerly so invalid options throw at
    // construction, never mid-delivery; other tenants' controllers stay
    // lazy (WR-48). The ramp ceiling defaults to the fixed
    // `maxConcurrentPerEndpoint`, so the ramp can never climb past the
    // static cap even without explicit configuration.
    this.slowStartOpts = opts.slowStart;
    if (opts.slowStart !== undefined) {
      this.slowStartFor(undefined);
    }
    // WR-149: opt-in dead-letter replay idempotency guard. The default
    // tenant's guard is created eagerly so invalid options throw at
    // construction, never mid-replay; other tenants' guards stay lazy
    // (WR-48).
    this.replayIdempotencyOpts = opts.replayIdempotency;
    if (opts.replayIdempotency !== undefined) {
      this.replayIdempotencyFor(undefined);
    }
    this.onReplaySkipped = opts.onReplaySkipped;
    this.onReplayForced = opts.onReplayForced;
    this.circuitBreakerOnStateChange = opts.onCircuitStateChange ?? opts.circuitBreaker?.onStateChange;
    // WR-147: build the error-budget monitor eagerly so an invalid
    // config throws at construction, never mid-delivery. `enabled:
    // false` (or an absent block) leaves the relay exactly as before.
    this.errorBudget =
      opts.errorBudget !== undefined && opts.errorBudget.enabled !== false
        ? new ErrorBudgetMonitor(opts.errorBudget)
        : undefined;
    this.payloadEncryptor = opts.payloadEncryptor;
    // WR-54: fail-fast — capturing response bodies without an encryptor
    // would log them in the clear; refuse at construction, never
    // mid-delivery.
    this.responseBodyCapture = opts.responseBodyCapture ?? false;
    this.fieldMask = opts.fieldMask;
    if (this.responseBodyCapture && this.payloadEncryptor === undefined) {
      throw new RangeError(
        "responseBodyCapture requires a payloadEncryptor: refusing to audit response bodies in the clear"
      );
    }
    this.urgentRetryDelayMs = opts.urgent?.retryDelayMs ?? 0;
    if (!Number.isFinite(this.urgentRetryDelayMs) || this.urgentRetryDelayMs < 0) {
      throw new RangeError(`urgent.retryDelayMs must be >= 0, got ${opts.urgent?.retryDelayMs}`);
    }
    this.urgentLimiter = new UrgentRateLimiter(
      opts.urgent?.maxUrgentPerSecond ?? 100,
      opts.urgent?.now ?? Date.now
    );
    // WR-121: fail-fast on an invalid consecutive-occupancy bound; unset
    // keeps the guard disabled (pre-WR-121 behavior, no bookkeeping).
    const maxConsecutiveUrgent = opts.urgent?.maxConsecutiveUrgent;
    if (maxConsecutiveUrgent !== undefined) {
      if (!Number.isInteger(maxConsecutiveUrgent) || maxConsecutiveUrgent < 1) {
        throw new RangeError(
          `urgent.maxConsecutiveUrgent must be an integer >= 1, got ${opts.urgent?.maxConsecutiveUrgent}`
        );
      }
    }
    this.maxConsecutiveUrgent = maxConsecutiveUrgent;
    this.onStarvationGuardAudit = opts.onStarvationGuardAudit;
    this.onUrgentDowngraded = opts.onUrgentDowngraded;
    // WR-137: the enforcer is always constructed — unlimited-by-default
    // keeps it a no-op until the first budget is set; option validation
    // (initial `budgets`, `maxTenants`, clock) still throws at
    // construction, never mid-request.
    this.budget = new TenantBudgetEnforcer(opts.budget ?? {});
    this.onBudgetExceeded = opts.onBudgetExceeded;
    // WR-39: built after the breaker so the manager can read live circuit
    // state for the "circuit open" switch trigger. Invalid configs throw
    // here, at construction — never mid-delivery.
    // WR-48: routing is per-endpoint (shared downstream), while breakers
    // are per-tenant. A target counts as open when any tenant's breaker
    // says so — a real failure signal from any tenant's deliveries should
    // move the shared routing. WR-66 reuses the same reader for weighted
    // dispatch health filtering.
    const routingCircuitState = (target: string): CircuitState => {
      let seen: CircuitState = "closed";
      for (const b of this.breakers.values()) {
        const s = b.state(target);
        if (s === "open") return "open";
        if (s === "half_open") seen = "half_open";
      }
      return seen;
    };
    // WR-66: weighted multi-target dispatch and WR-39 failover are
    // mutually exclusive per endpoint — "share traffic" and "ordered
    // standby" routing must never both claim the same endpoint. Fail-fast
    // at construction, house style.
    if (opts.weighted !== undefined && opts.failover !== undefined) {
      for (const endpoint of Object.keys(opts.weighted)) {
        if (Object.prototype.hasOwnProperty.call(opts.failover, endpoint)) {
          throw new RangeError(
            `weighted and failover are mutually exclusive for endpoint ${JSON.stringify(endpoint)}: configure only one`
          );
        }
      }
    }
    // WR-202: consistent-hash sticky routing is mutually exclusive with
    // WR-66 weighted, WR-39 failover, and WR-201 weight tuning —
    // "own this key", "share traffic", and "ordered standby" must never
    // all claim the same endpoint. Fail-fast at construction.
    if (opts.consistentHash !== undefined && opts.weightTuning !== undefined) {
      throw new RangeError(
        "consistent-hash and weightTuning are mutually exclusive: weight tuning requires weighted dispatch"
      );
    }
    if (opts.consistentHash !== undefined) {
      for (const endpoint of Object.keys(opts.consistentHash)) {
        if (
          opts.weighted !== undefined &&
          Object.prototype.hasOwnProperty.call(opts.weighted, endpoint)
        ) {
          throw new RangeError(
            `consistent-hash and weighted are mutually exclusive for endpoint ${JSON.stringify(endpoint)}: configure only one`
          );
        }
        if (
          opts.failover !== undefined &&
          Object.prototype.hasOwnProperty.call(opts.failover, endpoint)
        ) {
          throw new RangeError(
            `consistent-hash and failover are mutually exclusive for endpoint ${JSON.stringify(endpoint)}: configure only one`
          );
        }
      }
    }
    // WR-214: canary rollout is mutually exclusive with WR-66 weighted,
    // WR-39 failover, and WR-202 consistent-hash per endpoint —
    // "ramp to a candidate", "share traffic", "ordered standby", and
    // "own this key" must never all claim the same endpoint. Fail-fast
    // at construction, house style.
    if (opts.canaryRollouts !== undefined) {
      for (const endpoint of Object.keys(opts.canaryRollouts)) {
        for (const [name, cfg] of [
          ["weighted", opts.weighted],
          ["failover", opts.failover],
          ["consistent-hash", opts.consistentHash],
        ] as const) {
          if (cfg !== undefined && Object.prototype.hasOwnProperty.call(cfg, endpoint)) {
            throw new RangeError(
              `canaryRollouts and ${name} are mutually exclusive for endpoint ${JSON.stringify(endpoint)}: configure only one`
            );
          }
        }
      }
    }
    this.weighted =
      opts.weighted !== undefined
        ? new WeightedDispatcher(opts.weighted, {
            now: opts.weightedNow ?? Date.now,
            circuitState: routingCircuitState,
          })
        : undefined;
    // WR-202: consistent-hash sticky routing; undefined when not
    // configured. Built after the breaker so the dispatcher can read
    // live circuit state for its health filtering (open = excluded,
    // half_open = retained).
    this.consistentHash =
      opts.consistentHash !== undefined
        ? new ConsistentHashDispatcher(opts.consistentHash, {
            now: opts.consistentHashNow ?? Date.now,
            circuitState: routingCircuitState,
          })
        : undefined;
    this.failover =
      opts.failover !== undefined
        ? new FailoverManager(opts.failover, {
            now: opts.failoverNow ?? Date.now,
            circuitState: routingCircuitState,
            onSwitch: (event) => this.recordFailoverSwitch(event),
          })
        : undefined;
    this.onFailoverSwitch = opts.onFailoverSwitch;
    this.canary =
      opts.canaryRollouts !== undefined
        ? new CanaryRolloutManager(opts.canaryRollouts, {
            now: opts.canaryNow ?? Date.now,
            random: opts.canaryRandom ?? Math.random,
            onEvent: (event) => this.recordCanaryEvent(event),
          })
        : undefined;
    this.onCanaryRolloutEvent = opts.onCanaryRolloutEvent;
    // WR-201: adaptive weight tuning on WR-66 weighted dispatch.
    // Opt-in; the tuner's `healthOf` reads the WR-179 per-target scores
    // on the default tenant (health is already recorded per physical
    // target, leader-only, alongside the breaker verdicts). Without
    // WR-179 every target scores 100 and the tuner is a steady-state
    // no-op. Requires `weighted` — tuning without targets to tune is
    // a configuration error, not a silent no-op.
    if (opts.weightTuning !== undefined) {
      if (this.weighted === undefined) {
        throw new RangeError("weightTuning requires weighted dispatch to be configured");
      }
      const tuning = opts.weightTuning;
      this.weightTuner = new WeightTuner({
        dispatcher: this.weighted,
        healthOf: (endpoint, target) => this.endpointHealthFor(undefined)?.score(target) ?? 100,
        now: tuning.now,
        ewmaAlpha: tuning.ewmaAlpha,
        maxStepRatio: tuning.maxStepRatio,
        hysteresisPoints: tuning.hysteresisPoints,
        minWeightFloor: tuning.minWeightFloor,
        retuneEpsilon: tuning.retuneEpsilon,
        onWeightsRetuned: tuning.onWeightsRetuned,
      });
      this.weightTuneSweeper = new WeightTuneSweeper({
        tuner: this.weightTuner,
        retuneIntervalMs: tuning.retuneIntervalMs,
        setTimer: tuning.setTimer,
        clearTimer: tuning.clearTimer,
      });
    }
    this.laneScheduler = new LaneScheduler({
      minNormalShare: opts.urgent?.minNormalShare ?? 0.2,
      onActivation: (event) => this.onStarvationGuardAudit?.(event),
    });
    // WR-47: invalid callback configs throw here, at construction — never
    // mid-delivery. The runtime loop check (against the actually bound
    // address) is installed later via `setCompletionCallbackSelfCheck`,
    // because the server does not know its listen port yet at this point.
    const callbackConfig = resolveCompletionCallbackConfig(opts.completionCallback);
    // WR-398: the caller's callback lives in the mutable inner field;
    // the callbacker's `onFailed` hook is a stable closure reading it
    // live (along WR-394's `callerOnDeadLetterEscalationFailed`), so
    // `reviseCompletionCallbackFailedCallback` can swap the observer
    // without ever touching — or dropping — the callbacker itself.
    this.callerOnCompletionCallbackFailed = opts.onCompletionCallbackFailed;
    this.completionCallbackOpts =
      opts.completionCallback === undefined ? undefined : { ...opts.completionCallback };
    this.callbacker =
      callbackConfig === undefined
        ? undefined
        : new CompletionCallbacker(callbackConfig, {
            onFailed: (info) => this.callerOnCompletionCallbackFailed?.(info),
          });
    // WR-93: invalid escalation configs throw here, at construction —
    // never mid-delivery. The runtime loop check (against the actually
    // bound address) is installed later via `setEscalationSelfCheck`,
    // because the server does not know its listen port yet at this
    // point. Off by default — no alert POSTs unless the operator opts
    // in explicitly.
    const escalationConfig = resolveDeadLetterEscalationConfig(opts.escalation);
    // WR-394: the caller's callbacks live in the mutable inner fields;
    // the escalator's hooks are stable dispatch closures reading them
    // live (along WR-388's `callerOnSloMiss`), so
    // `reviseDeadLetterEscalationCallbacks` can swap the observers
    // without ever touching — or dropping — the escalator itself.
    this.callerOnDeadLetterEscalated = opts.onDeadLetterEscalated;
    this.callerOnDeadLetterEscalationFailed = opts.onDeadLetterEscalationFailed;
    this.escalation =
      escalationConfig === undefined
        ? undefined
        : new DeadLetterStormEscalator(escalationConfig, {
            onEscalated: (info) => this.callerOnDeadLetterEscalated?.(info),
            onFailed: (info) => this.callerOnDeadLetterEscalationFailed?.(info),
          });
    this.latencyOpts = opts.latency;
    // WR-677: opt-in latency changepoint detection. Validated eagerly
    // through a probe detector (the SLO-risk/endpoint-health pattern)
    // so bad config throws `RangeError` at construction, never
    // mid-delivery; per-endpoint detectors stay lazy inside the
    // monitor. The caller's callback is wrapped so the cumulative
    // count moves exactly once per alarm and a throwing callback is
    // swallowed — detection can never break the delivery path.
    if (opts.latencyChangepoint !== undefined) {
      if (
        opts.latencyChangepoint === null ||
        typeof opts.latencyChangepoint !== "object" ||
        Array.isArray(opts.latencyChangepoint)
      ) {
        throw new RangeError("latencyChangepoint must be an options object");
      }
      if (
        opts.latencyChangepoint.nowMs !== undefined &&
        typeof opts.latencyChangepoint.nowMs !== "function"
      ) {
        throw new RangeError("latencyChangepoint.nowMs must be a function");
      }
      new LatencyChangepointDetector("latency-changepoint-probe", opts.latencyChangepoint);
      const onLatencyRegimeChange = opts.latencyChangepoint.onLatencyRegimeChange;
      this.latencyChangepointNow = opts.latencyChangepoint.nowMs ?? Date.now;
      this.latencyChangepointMonitor = new LatencyChangepointMonitor({
        ...opts.latencyChangepoint,
        onLatencyRegimeChange: (change) => {
          this.latencyChangepointCount += 1;
          try {
            onLatencyRegimeChange?.(change);
          } catch {
            // Swallowed by contract: an observer bug must never
            // affect the delivery that produced the sample.
          }
        },
      });
    } else {
      this.latencyChangepointNow = Date.now;
    }
    // WR-678: opt-in SRV discovery. The SrvDiscovery constructor
    // validates every knob eagerly, so bad config throws `RangeError`
    // here, never mid-delivery.
    if (opts.srvDiscovery !== undefined) {
      if (
        opts.srvDiscovery === null ||
        typeof opts.srvDiscovery !== "object" ||
        Array.isArray(opts.srvDiscovery)
      ) {
        throw new RangeError("srvDiscovery must be an options object");
      }
      this.srvDiscovery = new SrvDiscovery(opts.srvDiscovery);
    }
    // WR-388: the caller's callback lives in the mutable inner field;
    // `onSloMiss` is a stable dispatch closure reading it live (a plain
    // forwarder here, replaced by the OTLP wrapper below when OTLP is
    // configured), so `reviseSloMissCallback` can swap the observer
    // without ever touching — or dropping — the export path.
    this.callerOnSloMiss = opts.latency?.onSloMiss;
    this.onSloMiss = (info) => {
      this.callerOnSloMiss?.(info);
    };
    // WR-98: opt-in W3C trace-context propagation. Resolved (and
    // validated) eagerly — `RangeError` at construction, never
    // mid-delivery. `undefined` keeps the exact pre-WR-98 behavior.
    this.traceContextOpts = resolveTraceContextOptions(opts.traceContext);
    if (opts.otlp !== undefined) {
      // WR-83: opt-in OTLP export. The exporter validates eagerly —
      // `RangeError` at construction, never mid-delivery. Delivery
      // events are observed through the public subscription (the
      // exporter's `record()` never throws and never blocks), and the
      // caller's slo-miss hook is wrapped so misses export alongside
      // delivery events while still firing exactly once.
      this.otlpExporter = new OtlpExporter(opts.otlp);
      const exporter = this.otlpExporter;
      this.subscribeDeliveryEvents((event) => {
        try {
          exporter.record({
            eventType: event.type,
            eventId: event.id,
            traceId: event.traceId,
            endpoint: event.targetUrl,
            attempts: event.attempts,
            error: event.error,
            tenant: event.tenant,
            // WR-98: W3C trace-context span correlation attributes.
            ...(event.traceSpan === undefined
              ? {}
              : { traceSpanId: event.traceSpan.spanId, traceSampled: event.traceSpan.sampled }),
          });
        } catch {
          // Unreachable by contract (`record()` never throws) — the
          // delivery path must never see an export throw.
        }
      });
      // WR-388: the wrapper reads `callerOnSloMiss` live off `this`,
      // never a captured snapshot — a revision swaps the caller
      // callback underneath while the `slo_missed` export keeps firing.
      this.onSloMiss = (info) => {
        this.callerOnSloMiss?.(info);
        try {
          exporter.record({
            eventType: "slo_missed",
            eventId: info.id,
            traceId: info.traceId,
            endpoint: info.endpoint,
            tenant: info.tenant,
            sloMs: info.sloMs,
            latencyMs: info.latencyMs,
            // WR-95: the dominant latency phase, when phase tracking is
            // enabled and a phase was measurable.
            dominantPhase: info.dominantPhase,
          });
        } catch {
          // Same contract as above: export never breaks the hook path.
        }
      };
    }
    this.sloRiskOpts = opts.latency?.sloRisk;
    this.onSloRisk = opts.latency?.sloRisk?.onSloRisk;
    if (this.sloRiskOpts !== undefined) {
      // Eager validation: invalid predictor config throws at
      // construction, never mid-request. (The per-tenant instances stay
      // lazy, like the latency trackers.)
      new SloRiskPredictor(this.sloRiskOpts);
    }
    // WR-179: outbound endpoint health scoring. Same eager-validation
    // treatment as the SLO-risk predictor: bad config throws at
    // construction, never mid-delivery. Per-tenant trackers stay lazy.
    this.endpointHealthOpts = opts.endpointHealth;
    this.onEndpointDegraded = opts.endpointHealth?.onEndpointDegraded;
    this.onEndpointRecovered = opts.endpointHealth?.onEndpointRecovered;
    this.onEndpointHealthAudit = opts.onEndpointHealthAudit;
    if (this.endpointHealthOpts !== undefined) {
      new EndpointHealthTracker(this.endpointHealthOpts);
    }
    // WR-48: latency trackers and quotas are per-tenant now; instances are
    // created lazily by `latencyFor()` / `quotaFor()`.
    this.quotaDeliveriesPerMinute = opts.quota?.deliveriesPerMinute;
    this.quotaNow = opts.quota?.now ?? Date.now;
    // WR-48: the default tenant's breaker/quota/latency instances are
    // created eagerly (as before), so option validation still throws at
    // construction and probe outcomes behave identically with no tenant in
    // play; other tenants' instances stay lazy.
    this.breakerFor(undefined);
    this.quotaFor(undefined);
    this.latencyFor(undefined);
    // WR-37: normalize the response validators — either a single global
    // validator or a record of exact-targetUrl → validator. Bad values
    // throw at construction, never mid-delivery.
    const validators = opts.responseValidators;
    if (validators !== undefined) {
      if (typeof validators === "function") {
        this.globalResponseValidator = validators;
      } else if (validators !== null && typeof validators === "object" && !Array.isArray(validators)) {
        for (const [endpoint, v] of Object.entries(validators)) {
          if (typeof v !== "function") {
            throw new TypeError(
              `responseValidators[${JSON.stringify(endpoint)}] must be a function, got ${typeof v}`
            );
          }
          this.endpointResponseValidators.set(endpoint, v);
        }
      } else {
        throw new TypeError("responseValidators must be a ResponseValidator or a record of ResponseValidators");
      }
    }
    this.onSemanticFailure = opts.onSemanticFailure;
    // WR-118: normalize the declarative response assertion rules —
    // exact-`targetUrl` keying, like the WR-37 validator record. Every
    // rule is validated before any of them is installed: an illegal
    // rule throws RangeError at construction with zero partial
    // application (a bad rule never silently disables the good ones).
    const assertionRules = opts.responseAssertions;
    if (assertionRules !== undefined) {
      if (!Array.isArray(assertionRules)) {
        throw new TypeError("responseAssertions must be an array of ResponseAssertionRule");
      }
      const staged = new Map<string, ResponseAssertionRule>();
      assertionRules.forEach((rule, index) => {
        assertValidResponseAssertionRule(rule, `responseAssertions[${index}]`);
        if (staged.has(rule.targetUrl)) {
          throw new RangeError(
            `responseAssertions[${index}]: duplicate rule for targetUrl ${JSON.stringify(rule.targetUrl)}`
          );
        }
        staged.set(rule.targetUrl, rule);
      });
      for (const [endpoint, rule] of staged) {
        this.responseAssertionRules.set(endpoint, rule);
      }
    }
    this.onAssertionFailure = opts.onAssertionFailure;
    // WR-199: the dependency graph validates at construction — a cycle,
    // self-dependency, or malformed entry throws RangeError/TypeError
    // fail-fast, before any delivery can observe the graph.
    this.endpointDependencies =
      opts.endpointDependencies !== undefined
        ? new EndpointDependencyGraph(opts.endpointDependencies.dependsOn)
        : undefined;
    const dependencyRecheckMs = opts.dependencyRecheckMs ?? 1000;
    if (!Number.isFinite(dependencyRecheckMs) || dependencyRecheckMs <= 0) {
      throw new RangeError(
        `dependencyRecheckMs must be a finite number > 0, got ${dependencyRecheckMs}`
      );
    }
    this.dependencyRecheckMs = dependencyRecheckMs;
    this.onEndpointDependencyBlocked = opts.onEndpointDependencyBlocked;
    this.onEndpointDependencyUnblocked = opts.onEndpointDependencyUnblocked;
    // WR-38: a present-but-empty object means "enabled with the generous
    // default budget"; absent means disabled. RangeError comes from the
    // RetryBudget constructor on an illegal budget.
    const retryBudgetNow = opts.retryBudget?.now ?? Date.now;
    this.retryBudgetNow = retryBudgetNow;
    this.retryBudget =
      opts.retryBudget !== undefined
        ? new RetryBudget(opts.retryBudget.retriesPerMinute, retryBudgetNow)
        : undefined;
    // WR-200: the TenantRetryBudget constructor validates (RangeError on
    // an illegal budget) — fail-fast at construction, zero partial
    // application.
    this.tenantRetryBudget =
      opts.tenantRetryBudget !== undefined
        ? new TenantRetryBudget(opts.tenantRetryBudget)
        : undefined;
    // WR-125: per-endpoint retry-budget overrides. Validated before any
    // budget is installed: an illegal override throws RangeError at
    // construction with zero partial application (a bad override never
    // silently disables the good ones). Each endpoint bucket shares the
    // global clock so tests pin both with one injected `now`.
    const perEndpoint = opts.retryBudget?.perEndpointRetriesPerMinute;
    if (perEndpoint !== undefined) {
      if (typeof perEndpoint !== "object" || perEndpoint === null || Array.isArray(perEndpoint)) {
        throw new RangeError(
          "retryBudget.perEndpointRetriesPerMinute must be a record of targetUrl -> retriesPerMinute"
        );
      }
      for (const [endpoint, perMinute] of Object.entries(perEndpoint)) {
        if (typeof endpoint !== "string" || endpoint.length === 0) {
          throw new RangeError(
            "retryBudget.perEndpointRetriesPerMinute keys must be non-empty target URLs"
          );
        }
        // RetryBudget constructor throws RangeError on an illegal budget.
        this.retryBudgetEndpoints.set(endpoint, new RetryBudget(perMinute, retryBudgetNow));
      }
    }
    this.onRetryBudgetDepleted = opts.onRetryBudgetDepleted;
    // WR-59: opt-in adaptive backoff. The default tenant's controller is
    // created eagerly so invalid options throw at construction, never
    // mid-delivery; other tenants' controllers stay lazy (WR-48). The
    // resting base is read live from `baseDelayMs`, so a WR-32 hot-reload
    // of the fixed base stays in sync for endpoints with no outcomes yet.
    this.adaptiveBackoffOpts = opts.adaptiveBackoff;
    if (opts.adaptiveBackoff !== undefined) {
      this.adaptiveBackoffFor(undefined);
    }
    // WR-94: opt-in adaptive concurrency. The default tenant's
    // controller is created eagerly so invalid options throw at
    // construction, never mid-delivery; other tenants' controllers stay
    // lazy (WR-48). The ceiling defaults to the fixed
    // `maxConcurrentPerEndpoint`, so the adaptive limit can never exceed
    // the fixed cap even without explicit configuration.
    this.adaptiveConcurrencyOpts = opts.adaptiveConcurrency;
    if (opts.adaptiveConcurrency !== undefined) {
      this.adaptiveConcurrencyFor(undefined);
    }
    // WR-97: opt-in per-(tenant, endpoint) outbound rate limiting. The
    // limiter validates eagerly so illegal configs throw at
    // construction, never mid-delivery. Buckets are per (tenant,
    // endpoint) inside the one shared instance (WR-48 `tenantScopeKey`),
    // so no per-tenant instances are needed.
    if (opts.tenantRateLimit !== undefined) {
      this.tenantRateLimiter = new TenantRateLimiter(opts.tenantRateLimit);
    }
    // WR-154: opt-in per-endpoint outbound token-bucket rate limiting.
    // The limiter validates eagerly so illegal configs throw at
    // construction, never mid-delivery. Buckets are per endpoint inside
    // the one shared instance, so no per-endpoint instances are needed.
    if (opts.outboundRateLimit !== undefined) {
      this.outboundRateLimiter = new OutboundRateLimiter(opts.outboundRateLimit);
    }
    // WR-155: opt-in structured delivery receipts. The store validates
    // eagerly so illegal configs throw at construction, never
    // mid-delivery. Absent = zero overhead: no receipts are built.
    if (opts.deliveryReceipts !== undefined) {
      this.deliveryReceipts = new DeliveryReceiptStore(opts.deliveryReceipts);
      this.deliveryReceiptOpts = opts.deliveryReceipts;
      // WR-467: the live receipt observers start as the construction
      // callbacks; `reviseDeliveryReceiptCallbacks` swaps them.
      this.callerOnReceiptDelivered = opts.deliveryReceipts.onDelivered;
      this.callerOnReceiptFailed = opts.deliveryReceipts.onFailed;
    }
    // WR-95: opt-in latency phase tracking. Same eager-default/lazy-tenant
    // pattern: invalid options throw at construction.
    this.latencyPhasesOpts = opts.latencyPhases;
    if (opts.latencyPhases !== undefined) {
      this.latencyPhasesFor(undefined);
    }
    this.onAttemptFailed = opts.onAttemptFailed;
    this.onBatch = opts.onBatch;
    // WR-145: drill configs are validated before any is installed — an
    // illegal config throws RangeError at construction with zero partial
    // application (a bad drill never silently disables the good ones).
    if (opts.deliveryDryRun !== undefined) {
      assertValidDeliveryDryRunOptions(opts.deliveryDryRun);
      for (const [endpoint, config] of Object.entries(opts.deliveryDryRun)) {
        this.dryRunConfigs.set(endpoint, normalizeEndpointDryRunConfig(config));
      }
    }
    this.onDryRunDelivery = opts.onDryRunDelivery;
    const histBuckets = opts.metrics?.histogramBucketsMs ?? [50, 100, 250, 500, 1000, 2500, 5000, 10000];
    if (
      histBuckets.length === 0 ||
      histBuckets.some((b) => !Number.isFinite(b) || b <= 0) ||
      histBuckets.some((b, i) => i > 0 && b <= histBuckets[i - 1])
    ) {
      throw new RangeError(
        `metrics.histogramBucketsMs must be a non-empty strictly ascending list of finite positive numbers, got ${JSON.stringify(histBuckets)}`
      );
    }
    this.histBucketsMs = [...histBuckets];
    if (opts.batch) {
      this.batchResolved = resolveBatchOptions(opts.batch, {
        setTimer: this.setTimer,
        clearTimer: this.clearTimer,
      });
      this.batcher = new BatchCollector(this.batchResolved, (endpoint, items) =>
        this.flushBatch(endpoint, items)
      );
    }
    // WR-113: opt-in per-endpoint ordered delivery. Invalid values throw
    // `RangeError` here, at construction — never mid-delivery. When the
    // option resolves to disabled, no tracker exists and the dispatch
    // path keeps the exact pre-WR-113 behavior.
    assertValidOrderedConfig(opts.ordered);
    const orderedResolved = resolveOrderedConfig(opts.ordered);
    if (orderedResolved !== undefined) {
      this.orderedConfig = orderedResolved;
      this.orderedTracker = new OrderedTracker(resolveOrderedClock(opts.ordered));
    }
    this.onOrderedAudit = opts.onOrderedAudit;
    if (opts.autoReplay !== undefined) {
      // Constructed even with `enabled: false` so the operator surface can
      // always report a status; it only ticks when enabled and started.
      this.autoReplayer = new DeadLetterAutoReplayer({
        ...opts.autoReplay,
        // WR-135: the auto-replay schedule is pre-authorized by
        // configuration — the operator explicitly armed it — so rounds
        // use the explicit escape hatch instead of per-round tokens.
        replayAll: () => this.replayDeadLetters({}, { bypassApproval: true }),
        onAudit: this.onAutoReplayAudit,
      });
    }
    if (opts.deadLetterRetention !== undefined) {
      // The sweeper validates eagerly (illegal values throw RangeError)
      // but only arms when a TTL is actually configured.
      this.retentionSweeper = new DeadLetterRetentionSweeper({
        ...opts.deadLetterRetention,
        owner: this.retentionOwner(),
      });
    }
    if (opts.stalePause !== undefined) {
      // WR-100: opt-in stale-endpoint auto-pause. The sweeper validates
      // eagerly (illegal values throw RangeError at construction) and
      // arms only on `start()` — like the retention sweeper. Present =
      // enabled; absent = the exact pre-WR-100 behavior.
      this.stalePauser = new StalePauseSweeper({
        ...opts.stalePause,
        owner: this.stalePauseOwner(),
      });
    }
    if (opts.replayEgress !== undefined) {
      // WR-68: constructed eagerly so invalid values throw RangeError at
      // construction, never mid-replay. Manual replays, the operator
      // `POST /dead-letter/replay`, and the WR-31 auto-replayer all flow
      // through `replayDeadLetters`, so they share this one gate.
      this.replayEgress = new ReplayEgressGate(opts.replayEgress);
    }
    if (opts.replayApproval !== undefined) {
      // WR-135: constructed eagerly so invalid values throw RangeError at
      // construction, never mid-replay. The store lives on the queue so
      // manual, operator, and programmatic replays share one token
      // ledger; the operator HTTP layer issues tokens from it.
      this.replayApproval = new ReplayApprovalStore(opts.replayApproval);
    }
    // WR-466: retain the probe audit channel even when probing is
    // unconfigured, so a runtime enable can wire it (see the field
    // doc — the reference can never go stale).
    this.onProbeAudit = opts.onProbeAudit;
    if (opts.probe !== undefined) {
      // A probe outcome feeds the circuit breaker exactly like a delivery
      // outcome: consecutive probe failures trip the circuit early, a
      // success resets the counter. Probes never touch anything else —
      // no retry budget, no latency samples, no quota.
      this.prober = new DownstreamProber({
        ...opts.probe,
        recordOutcome: (endpoint, ok) => {
          // WR-48: probes measure the downstream itself (shared across
          // tenants), so a probe outcome feeds every tenant's breaker
          // instance for that endpoint.
          for (const b of this.breakers.values()) {
            if (ok) b.recordSuccess(endpoint);
            else b.recordFailure(endpoint);
          }
        },
        onAudit: opts.onProbeAudit,
      });
    }
    // WR-49: opt-in durable queue. Recovery runs here, at construction,
    // so a restarted process resumes delivery from the journal before it
    // serves anything. Corrupt lines are skipped and counted — a torn
    // write never prevents recovery of the rest.
    this.durableNow = opts.durableQueueNow ?? Date.now;
    if (opts.durableQueueDir !== undefined) {
      if (typeof opts.durableQueueDir !== "string" || opts.durableQueueDir.length === 0) {
        throw new RangeError(
          `durableQueueDir must be a non-empty string, got ${JSON.stringify(opts.durableQueueDir)}`
        );
      }
      this.durableDir = opts.durableQueueDir;
      this.durable = new QueueJournal(opts.durableQueueDir, this.payloadEncryptor);
      const rec = this.durable.recover();
      this.durableSkippedLines = rec.skippedLines;
      for (const item of rec.items) {
        this.queue.set(item.id, { ...item, attempt: item.attempt });
        // WR-113: recovered items rejoin the ordered line in journal
        // order, which is the original enqueue order.
        this.orderedTrackEnqueue(item.targetUrl, item.id);
        this.bumpPending(item.tenantId, item.targetUrl, 1);
        // WR-100: recovered items count as sightings, so a restarted
        // relay does not immediately auto-pause endpoints it just
        // recovered.
        this.recordEndpointSeen(item.targetUrl);
        if (item.nextAt !== undefined) this.restoredNextAt.set(item.id, item.nextAt);
        // A recovery restarts the accepted→delivered clock: the sample
        // measures the post-restart delivery, not the pre-crash wait.
        this.latencyFor(item.tenantId)?.recordAccepted(item.id);
        // WR-677: same lifecycle event starts the changepoint clock.
        this.recordChangepointAccepted(item.id);
        // WR-166: same lifecycle event feeds the adaptive-timeout tracker.
        this.adaptiveTimeout?.recordAccepted(item.id);
        // WR-196: same lifecycle event feeds the adaptive-max-delay tracker.
        this.adaptiveMaxDelay?.recordAccepted(item.id);
        this.durableRestoredItems += 1;
      }
      for (const entry of rec.deadLetters) {
        this.deadLetter.push(entry);
        this.durableRestoredDeadLetters += 1;
      }
      opts.onQueueRestored?.({
        dir: opts.durableQueueDir,
        restoredItems: this.durableRestoredItems,
        restoredDeadLetters: this.durableRestoredDeadLetters,
        restoredRetries: this.restoredNextAt.size,
        skippedLines: rec.skippedLines,
      });
      // Recovery rewrites the journal down to live state: superseded
      // lines from before the crash never accumulate.
      this.compactDurable(true);
    }
    // WR-185: opt-in per-endpoint delivery watermark. Recovery runs here,
    // at construction — a restarted process resumes each endpoint's
    // confirmed-delivery progress from the journal before it serves
    // anything. Corrupt lines are skipped and counted, like the WR-49
    // journal — a torn write never prevents recovery of the rest.
    if (opts.watermarkDir !== undefined) {
      if (typeof opts.watermarkDir !== "string" || opts.watermarkDir.length === 0) {
        throw new RangeError(
          `watermarkDir must be a non-empty string, got ${JSON.stringify(opts.watermarkDir)}`
        );
      }
      this.watermark = new DeliveryWatermark(opts.watermarkDir);
    }
    // WR-133: opt-in durable scheduled-delivery journal. Recovery runs at
    // construction, like the WR-49 queue journal: parked one-shot
    // deliveries come back with their remaining delay, past-due items go
    // straight to the normal delivery path (past-due semantics match the
    // live intake — a past-due deliver_at never parks).
    if (opts.durableScheduledDir !== undefined) {
      if (typeof opts.durableScheduledDir !== "string" || opts.durableScheduledDir.length === 0) {
        throw new RangeError(
          `durableScheduledDir must be a non-empty string, got ${JSON.stringify(opts.durableScheduledDir)}`
        );
      }
      this.scheduledJournal = new ScheduledDeliveryJournal(
        opts.durableScheduledDir,
        this.payloadEncryptor
      );
      const rec = this.scheduledJournal.recover();
      let restoredParked = 0;
      let restoredPastDue = 0;
      const now = this.scheduledNow();
      for (const item of rec.items) {
        if (item.deliverAt <= now) {
          // Past-due: straight into the normal path. The `fired` line is
          // written after the item entered the queue (at-least-once —
          // see the journal module doc).
          this.enqueueNow(item);
          this.scheduledJournal.appendFired(item.id);
          restoredPastDue += 1;
        } else {
          this.scheduler.park(item);
          restoredParked += 1;
        }
      }
      opts.onScheduledRestored?.({
        dir: opts.durableScheduledDir,
        restoredParked,
        restoredPastDue,
        skippedLines: rec.skippedLines,
      });
    }
  }

  /**
   * WR-48: the calling tenant's circuit breaker, created on first use.
   * `undefined` when the breaker is not configured. State changes are
   * recorded under the tenant-scoped key and the tenant is passed to the
   * user hook, so metrics and audits can label them.
   */
  private breakerFor(tenant: string | undefined): EndpointCircuitBreaker | undefined {
    if (this.circuitBreakerOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let b = this.breakers.get(key);
    if (b === undefined) {
      const t = tenant;
      b = new EndpointCircuitBreaker({
        ...this.circuitBreakerOpts,
        onStateChange: (endpoint, from, to) => {
          innerFor(this.circuitStates, t).set(endpoint, to);
          // WR-148: a half-open probe that succeeded closed the circuit —
          // the downstream just proved it can serve again. Start the
          // slow-start ramp instead of restoring full concurrency at
          // once; without slow start this is a no-op.
          if (from === "half_open" && to === "closed") {
            this.slowStartFor(t)?.onCircuitClosed(endpoint);
          }
          this.circuitBreakerOnStateChange?.(endpoint, from, to, t);
        },
      });
      this.breakers.set(key, b);
    }
    return b;
  }

  /**
   * WR-199: the first (transitive) dependency of `target` whose circuit
   * is not closed, or `undefined` when every dependency is healthy.
   * Reads the (tenant, endpoint) circuit breakers without side effects —
   * a dependency with no circuit data counts as healthy (no evidence it
   * is down). The caller must have checked
   * `this.endpointDependencies !== undefined`.
   */
  private dependencyBlocker(tenant: string | undefined, target: string): string | undefined {
    const graph = this.endpointDependencies as EndpointDependencyGraph;
    if (!graph.hasDependencies(target)) return undefined;
    const breaker = this.breakerFor(tenant);
    for (const dep of graph.allDependencies(target)) {
      if ((breaker?.state(dep) ?? "closed") !== "closed") return dep;
    }
    return undefined;
  }

  /** WR-48: the calling tenant's quota instance; `undefined` when quotas are off. */
  private quotaFor(tenant: string | undefined): EndpointQuota | undefined {
    if (this.quotaDeliveriesPerMinute === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let q = this.quotas.get(key);
    if (q === undefined) {
      q = new EndpointQuota(this.quotaDeliveriesPerMinute, this.quotaNow);
      this.quotas.set(key, q);
    }
    return q;
  }

  /** WR-48: the calling tenant's concurrency limiter (always present). */
  private limiterFor(tenant: string | undefined): EndpointConcurrencyLimiter {
    const key = tenantInstanceKey(tenant);
    let l = this.limiters.get(key);
    if (l === undefined) {
      // WR-94: the limiter consults the tenant's adaptive controller for
      // the outcome-driven cap; effective limit = min(fixed, adaptive).
      // When adaptive concurrency is disabled the callback yields
      // Infinity, so behavior is byte-identical to the fixed cap alone.
      // WR-148: the limiter also consults the tenant's slow-start ramp;
      // inactive (or disabled) it yields Infinity, so the min() below is
      // a no-op and behavior is byte-identical to the pre-ramp code.
      l = new EndpointConcurrencyLimiter(this.maxConcurrentPerEndpoint, {
        adaptiveLimitFor: (endpoint) =>
          this.adaptiveConcurrencyFor(tenant)?.limitFor(endpoint) ?? Infinity,
        rampLimitFor: (endpoint) =>
          this.slowStartFor(tenant)?.limitFor(endpoint) ?? Infinity,
      });
      this.limiters.set(key, l);
    }
    return l;
  }

  /**
   * WR-312: the calling tenant's endpoint bulkheads; `undefined` when
   * the bulkhead is off, so callers skip the gate entirely and behavior
   * is byte-identical to the pre-WR-312 path. Instances are created
   * lazily, like `limiterFor()` above.
   */
  private bulkheadsFor(tenant: string | undefined): EndpointBulkheads | undefined {
    if (this.bulkheadOptions === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let b = this.bulkheads.get(key);
    if (b === undefined) {
      b = new EndpointBulkheads(this.bulkheadOptions);
      this.bulkheads.set(key, b);
    }
    return b;
  }

  /** WR-48: the calling tenant's latency tracker; `undefined` when latency tracking is off. */
  private latencyFor(tenant: string | undefined): LatencyTracker | undefined {
    if (this.latencyOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let l = this.latencies.get(key);
    if (l === undefined) {
      l = new LatencyTracker(this.latencyOpts);
      this.latencies.set(key, l);
    }
    return l;
  }

  /**
   * WR-71: the calling tenant's SLO-risk predictor; `undefined` when the
   * predictor is disabled. The queue's `onSloRisk` wrapper re-attaches the
   * tenant (mirroring how the server wraps `onSloMiss` for auditing).
   */
  private sloRiskFor(tenant: string | undefined): SloRiskPredictor | undefined {
    if (this.sloRiskOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let p = this.sloRisks.get(key);
    if (p === undefined) {
      const onSloRisk = this.onSloRisk;
      p = new SloRiskPredictor({
        ...this.sloRiskOpts,
        onSloRisk:
          onSloRisk === undefined
            ? undefined
            : (info) => onSloRisk({ ...info, ...(tenant === undefined ? {} : { tenant }) }),
      });
      this.sloRisks.set(key, p);
    }
    return p;
  }

  /**
   * WR-179: the calling tenant's endpoint-health tracker; `undefined`
   * when health scoring is disabled. Outcomes are keyed by the physical
   * target — the same key the circuit breaker uses — so the score tracks
   * the downstream that was actually hit. The circuit-state provider is
   * the tenant's own breaker (absent = closed, no penalty), so the
   * open-penalty term follows the same breaker the queue consults for
   * dispatch. The queue's `onEndpointDegraded` / `onEndpointRecovered`
   * wrappers re-attach the tenant (mirroring the `onSloRisk` wrap).
   */
  private endpointHealthFor(tenant: string | undefined): EndpointHealthTracker | undefined {
    if (this.endpointHealthOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let h = this.endpointHealths.get(key);
    if (h === undefined) {
      // WR-372: the tracker closures read the live queue fields at fire
      // time — never a snapshot taken here. A callback revised after
      // this tracker was built still reaches it, and a tracker built
      // before any callback was set starts observing as soon as one is
      // revised in. The closures are always installed (even when both
      // hooks are currently unset): the tracker only ever invokes them
      // with `?.`, so an unset hook is a silent no-op either way.
      h = new EndpointHealthTracker({
        ...this.endpointHealthOpts,
        circuitState: (endpoint) => this.breakerFor(tenant)?.state(endpoint) ?? "closed",
        onEndpointDegraded: (info) =>
          this.onEndpointDegraded?.({ ...info, ...(tenant === undefined ? {} : { tenant }) }),
        onEndpointRecovered: (info) =>
          this.onEndpointRecovered?.({ ...info, ...(tenant === undefined ? {} : { tenant }) }),
      });
      this.endpointHealths.set(key, h);
    }
    return h;
  }

  /**
   * WR-179: feed one leader-only delivery verdict into the endpoint's
   * health tracker, at exactly the sites where the circuit breaker
   * records its own verdict — the score's success-rate EWMA and the
   * breaker's failure counting then see the same events. `latencyMs`
   * (the WR-13 accepted→delivered sample, when known) refreshes the
   * p95-latency term in the same evaluation. No-op when health scoring
   * is disabled.
   */
  private recordHealthOutcome(
    tenant: string | undefined,
    endpoint: string,
    ok: boolean,
    latencyMs?: number
  ): void {
    this.endpointHealthFor(tenant)?.recordOutcome(endpoint, ok, latencyMs);
  }

  /** WR-71: adjust the per-(tenant, endpoint) pending count; zero rows are dropped. */
  private bumpPending(tenantId: string | undefined, targetUrl: string, delta: number): void {
    const inner = innerFor(this.pendingByEndpoint, tenantId);
    const next = (inner.get(targetUrl) ?? 0) + delta;
    if (next <= 0) inner.delete(targetUrl);
    else inner.set(targetUrl, next);
    // WR-153: the backlog changed — re-evaluate the endpoint's
    // queue-depth alert gate. `bumpPending` is the single choke point
    // for every queue admission and settle, so no path can mutate the
    // depth without the gate seeing it.
    this.checkQueueDepth(targetUrl);
  }

  /** WR-71: current pending count for one (tenant, endpoint). */
  private pendingFor(tenantId: string | undefined, targetUrl: string): number {
    return this.pendingByEndpoint.get(tenantInstanceKey(tenantId))?.get(targetUrl) ?? 0;
  }

  /**
   * WR-153: current backlog depth for one logical endpoint, across all
   * tenants — queued + in-flight + backoff-waiting deliveries (the
   * WR-71 pending counter). Pre-queue staging is excluded by design:
   * batch-window-buffered (WR-09) and deliver_at-parked (WR-57) items
   * have not entered the queue yet, so the depth measures what the
   * queue is actually holding.
   */
  private queueDepthFor(endpoint: string): number {
    let n = 0;
    for (const inner of this.pendingByEndpoint.values()) {
      n += inner.get(endpoint) ?? 0;
    }
    return n;
  }

  /**
   * WR-153: evaluate the endpoint's queue-depth alert gate after a
   * backlog mutation. The gate is pure observation — a breach counts
   * one `relay_queue_depth_breach_total{endpoint}` and fans out to
   * `onQueueDepthBreach`; the dispatch path, the circuit breaker, and
   * the WR-150 auto-disable streak are never touched.
   */
  private checkQueueDepth(endpoint: string): void {
    const tracker = this.queueDepthAlert;
    if (tracker === undefined) return;
    const breach = tracker.evaluate(endpoint, this.queueDepthFor(endpoint));
    if (breach === undefined) return;
    this.queueDepthBreachCounts.set(endpoint, (this.queueDepthBreachCounts.get(endpoint) ?? 0) + 1);
    // The alert is lost, the delivery is not: a throwing observer must
    // never break the backlog-mutation path (same rule as WR-147's
    // `onBurnRateAlert`).
    try {
      this.onQueueDepthBreach?.(breach);
    } catch {
      // Alerting must never break the delivery path.
    }
  }

  /**
   * WR-71: feed one observation into the endpoint's SLO-risk predictor.
   * The endpoint key is the *logical* `targetUrl` — the same key the
   * pending counters use. In the default single-target setup it coincides
   * with the physical target the latency samples carry; with failover /
   * weighted dispatch active the latency side degrades gracefully (no
   * samples under the logical key → cold-start guard → no latency-driven
   * risk) while the backlog trend still evaluates.
   */
  private evaluateSloRisk(tenantId: string | undefined, endpoint: string): void {
    const predictor = this.sloRiskFor(tenantId);
    if (predictor === undefined) return;
    const tracker = this.latencyFor(tenantId);
    if (tracker === undefined) return; // Unreachable: sloRisk nests under latency.
    const row = tracker.stats(endpoint)[0];
    const obs: SloRiskObservation = {
      backlog: this.pendingFor(tenantId, endpoint),
      ...(row === undefined ? {} : { stats: { p95: row.p95, min: row.min, count: row.count } }),
      concurrency: this.limiterFor(tenantId).maxFor(endpoint),
      sloMs: tracker.sloMs,
    };
    predictor.observe(endpoint, obs);
  }

  /**
   * WR-59: the calling tenant's adaptive backoff controller; `undefined`
   * when adaptive backoff is disabled. Outcomes are keyed by the physical
   * target — the same key the circuit breaker uses — so the base tracks
   * the downstream that was actually hit.
   */
  private adaptiveBackoffFor(tenant: string | undefined): AdaptiveBackoffController | undefined {
    if (this.adaptiveBackoffOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let c = this.adaptiveBackoffs.get(key);
    if (c === undefined) {
      c = new AdaptiveBackoffController(() => this.baseDelayMs, this.adaptiveBackoffOpts);
      this.adaptiveBackoffs.set(key, c);
    }
    return c;
  }

  /**
   * WR-94: the calling tenant's adaptive concurrency controller;
   * `undefined` when adaptive concurrency is disabled. Outcomes are keyed
   * by the physical target — the same key the concurrency limiter uses —
   * so the limit tracks the downstream that was actually hit. The
   * controller's ceiling defaults to the queue's fixed
   * `maxConcurrentPerEndpoint`, so the adaptive limit can never exceed
   * the fixed cap.
   */
  private adaptiveConcurrencyFor(tenant: string | undefined): AdaptiveConcurrencyController | undefined {
    if (this.adaptiveConcurrencyOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let c = this.adaptiveConcurrencies.get(key);
    if (c === undefined) {
      c = new AdaptiveConcurrencyController(
        this.adaptiveConcurrencyOpts,
        this.maxConcurrentPerEndpoint
      );
      this.adaptiveConcurrencies.set(key, c);
    }
    return c;
  }

  /**
   * WR-148: the calling tenant's slow-start controller; `undefined` when
   * slow start is disabled. The ramp ceiling defaults to the queue's
   * fixed `maxConcurrentPerEndpoint`, so the ramp can never climb past
   * the static cap; the adaptive controller (when set) tightens the
   * effective limit further through the limiter's `min()`.
   */
  private slowStartFor(tenant: string | undefined): SlowStartController | undefined {
    if (this.slowStartOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let c = this.slowStarts.get(key);
    if (c === undefined) {
      c = new SlowStartController({
        ...this.slowStartOpts,
        maxLimit: this.slowStartOpts.maxLimit ?? this.maxConcurrentPerEndpoint,
      });
      this.slowStarts.set(key, c);
    }
    return c;
  }

  /**
   * WR-149: the calling tenant's replay-idempotency guard; `undefined`
   * when the guard is disabled. Outcomes are keyed by the physical
   * target — the same key the dead-letter entries carry in `targetUrl`
   * — so a replayed entry is compared against the downstream that
   * actually delivered the newer copy.
   */
  private replayIdempotencyFor(tenant: string | undefined): ReplayIdempotencyGuard | undefined {
    if (this.replayIdempotencyOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let g = this.replayIdempotencyGuards.get(key);
    if (g === undefined) {
      g = new ReplayIdempotencyGuard(this.replayIdempotencyOpts);
      this.replayIdempotencyGuards.set(key, g);
    }
    return g;
  }

  /**
   * WR-149: plaintext payload bytes of a dead-letter entry for hashing —
   * decrypts sealed entries with the queue's `payloadEncryptor`. Throws
   * on undecryptable envelopes (callers treat that like any failed
   * replay: the entry stays dead-lettered).
   */
  private replayPayloadBytes(entry: DeadLetterEntry): Buffer {
    if (entry.encryptedPayload !== undefined) {
      if (!this.payloadEncryptor) {
        throw new Error("replayDeadLetter: entry payload is encrypted but no payloadEncryptor is configured");
      }
      return this.payloadEncryptor.decrypt(entry.encryptedPayload);
    }
    return entry.payload;
  }

  /**
   * WR-149: the delivery timestamp (ms epoch) that suppresses replaying
   * `entry`, or `undefined` when the guard allows the replay. A replay
   * is suppressed only when the guard is enabled *and* the same
   * (endpoint, payload) was delivered strictly *after* the entry was
   * dead-lettered — the downstream already holds a newer copy. Pure
   * read: safe to call from the single, batch, and dry-run paths.
   */
  private replayGuardDeliveredAfterMs(entry: DeadLetterEntry): number | undefined {
    const guard = this.replayIdempotencyFor(entry.tenantId);
    if (guard === undefined) return undefined;
    const deliveredAtMs = guard.deliveredAtMs(entry.targetUrl, this.replayPayloadBytes(entry));
    if (deliveredAtMs === undefined) return undefined;
    const deadLetteredAtMs = Date.parse(entry.deadLetteredAt);
    return deliveredAtMs > deadLetteredAtMs ? deliveredAtMs : undefined;
  }

  /**
   * WR-95: the calling tenant's latency phase tracker; `undefined` when
   * phase tracking is off.
   */
  private latencyPhasesFor(tenant: string | undefined): LatencyPhasesTracker | undefined {
    if (this.latencyPhasesOpts === undefined) return undefined;
    const key = tenantInstanceKey(tenant);
    let t = this.latencyPhaseTrackers.get(key);
    if (t === undefined) {
      t = new LatencyPhasesTracker(this.latencyPhasesOpts);
      this.latencyPhaseTrackers.set(key, t);
    }
    return t;
  }

  /**
   * WR-48: default-tenant views of the per-tenant instances, preserving the
   * pre-tenant private field names (`breaker`, `quota`, `limiter`,
   * `latency`) that white-box tests reach for. New code should use the
   * `*For(tenant)` accessors above.
   */
  private get breaker(): EndpointCircuitBreaker | undefined {
    return this.breakerFor(undefined);
  }
  private get quota(): EndpointQuota | undefined {
    return this.quotaFor(undefined);
  }
  private get limiter(): EndpointConcurrencyLimiter {
    return this.limiterFor(undefined);
  }
  private get latency(): LatencyTracker | undefined {
    return this.latencyFor(undefined);
  }
  private get adaptiveBackoff(): AdaptiveBackoffController | undefined {
    return this.adaptiveBackoffFor(undefined);
  }
  private get adaptiveConcurrency(): AdaptiveConcurrencyController | undefined {
    return this.adaptiveConcurrencyFor(undefined);
  }
  private get slowStart(): SlowStartController | undefined {
    return this.slowStartFor(undefined);
  }
  private get latencyPhases(): LatencyPhasesTracker | undefined {
    return this.latencyPhasesFor(undefined);
  }

  private recordQuotaStat(tenant: string | undefined, endpoint: string): void {
    const inner = innerFor(this.quotaStats, tenant);
    inner.set(endpoint, (inner.get(endpoint) ?? 0) + 1);
  }

  /** WR-137: count one budget-parked reschedule for the tenant row. */
  private recordBudgetDelayed(tenantKey: string): void {
    this.budgetDelayed.set(tenantKey, (this.budgetDelayed.get(tenantKey) ?? 0) + 1);
  }

  /** WR-52: count one window-outside park for the (tenant, endpoint) row. */
  private recordDeliveryWindowStat(tenant: string | undefined, endpoint: string): void {
    const inner = innerFor(this.deliveryWindowStats, tenant);
    inner.set(endpoint, (inner.get(endpoint) ?? 0) + 1);
  }

  /** WR-127: count one in-window park for the (tenant, endpoint) row. */
  private recordMaintenanceWindowStat(tenant: string | undefined, endpoint: string): void {
    const inner = innerFor(this.maintenanceWindowStats, tenant);
    inner.set(endpoint, (inner.get(endpoint) ?? 0) + 1);
  }

  private recordUrgentStat(endpoint: string, kind: "delivered" | "retried" | "throttled" | "downgraded"): void {
    let s = this.urgentStats.get(endpoint);
    if (!s) {
      s = { delivered: 0, retried: 0, throttled: 0, downgraded: 0 };
      this.urgentStats.set(endpoint, s);
    }
    s[kind] += 1;
  }

  /**
   * WR-121: enforce the fast-lane consecutive-occupancy bound for
   * `endpoint`. Returns `{ fired, streak }`: `fired` when the streak hit
   * `maxConsecutiveUrgent` and the caller must downgrade the item to the
   * normal lane (the streak resets), otherwise the admission proceeds and
   * the streak increments. A complete no-op while the guard is disabled —
   * nothing is tracked, so the hot path is untouched.
   */
  private checkUrgentConsecutiveGuard(endpoint: string): { fired: boolean; streak: number } {
    const max = this.maxConsecutiveUrgent;
    if (max === undefined) return { fired: false, streak: 0 };
    const streak = this.urgentConsecutive.get(endpoint) ?? 0;
    if (streak >= max) {
      this.urgentConsecutive.set(endpoint, 0);
      return { fired: true, streak };
    }
    this.urgentConsecutive.set(endpoint, streak + 1);
    return { fired: false, streak: streak + 1 };
  }

  /**
   * WR-121: reset the consecutive-urgent streak for `endpoint` — any
   * normal admission, any WR-12 empty-bucket degrade, or any guard
   * downgrade breaks the run. No-op while the guard is disabled.
   */
  private resetUrgentConsecutive(endpoint: string): void {
    if (this.maxConsecutiveUrgent === undefined) return;
    this.urgentConsecutive.delete(endpoint);
  }

  /** Increment one Prometheus delivery counter for (tenant, endpoint). */
  private recordDelivery(
    tenant: string | undefined,
    endpoint: string,
    kind: "delivered" | "failed" | "retried" | "deadLetter"
  ): void {
    const inner = innerFor(this.deliveryCounters, tenant);
    let c = inner.get(endpoint);
    if (!c) {
      c = { delivered: 0, failed: 0, retried: 0, deadLetter: 0 };
      inner.set(endpoint, c);
    }
    c[kind] += 1;
    // WR-147: feed the error-budget monitor exactly one outcome per
    // delivery attempt — `delivered` / `failed` are the per-attempt
    // outcomes (`retried` / `deadLetter` are lifecycle states, not
    // outcomes, so they are not double-counted). Per-endpoint, tenant
    // included or not — the budget is about the downstream.
    if (kind === "delivered" || kind === "failed") {
      this.errorBudget?.recordOutcome(endpoint, kind === "delivered");
    }
  }

  /** WR-118: count one response-assertion failure for `getDeliveryStats` / `renderMetrics`. */
  private recordAssertionFailure(tenant: string | undefined, endpoint: string): void {
    const inner = innerFor(this.assertionFailureCounts, tenant);
    inner.set(endpoint, (inner.get(endpoint) ?? 0) + 1);
  }

  /** Count one canary rollout transition for `relay_canary_rollout_events_total{endpoint,candidate,event}` and fan out the hook. */
  private recordCanaryEvent(event: CanaryRolloutEvent): void {
    const key = JSON.stringify([event.endpoint, event.candidate, event.event]);
    const prev = this.canaryEventCounts.get(key);
    if (prev) prev.count += 1;
    else
      this.canaryEventCounts.set(key, {
        endpoint: event.endpoint,
        candidate: event.candidate,
        event: event.event,
        count: 1,
      });
    this.onCanaryRolloutEvent?.(event);
  }

  /** Count one failover switch for `relay_failover_switches_total{endpoint,from,to}` and fan out the hook. */
  private recordFailoverSwitch(event: FailoverSwitchEvent): void {
    const key = JSON.stringify([event.endpoint, event.from, event.to]);
    const prev = this.failoverSwitchCounts.get(key);
    if (prev) prev.switches += 1;
    else
      this.failoverSwitchCounts.set(key, {
        endpoint: event.endpoint,
        from: event.from,
        to: event.to,
        switches: 1,
      });
    this.onFailoverSwitch?.(event);
  }

  /** WR-677: start one delivery's changepoint accepted clock (no-op when off). */
  private recordChangepointAccepted(id: string): void {
    if (this.latencyChangepointMonitor === undefined) return;
    this.latencyChangepointAcceptedAt.set(id, this.latencyChangepointNow());
  }

  /**
   * WR-677: feed one successful delivery's accepted→delivered latency
   * to the per-endpoint changepoint detector. `latencyMs` is the WR-13
   * tracker's sample when latency tracking is configured; otherwise
   * the value is derived from this queue's own accepted clock, so the
   * detector works standalone. Unknown ids (no accepted record) are
   * skipped unsampled. Every failure — including a throwing
   * `onLatencyRegimeChange` callback, already swallowed at the
   * monitor boundary — is contained here: detection is observe-only
   * and must never affect delivery.
   */
  private observeLatencyChangepoint(
    endpoint: string,
    latencyMs: number | undefined,
    id: string
  ): void {
    const monitor = this.latencyChangepointMonitor;
    if (monitor === undefined) return;
    const acceptedAt = this.latencyChangepointAcceptedAt.get(id);
    this.latencyChangepointAcceptedAt.delete(id);
    try {
      const sampleMs =
        latencyMs ??
        (acceptedAt === undefined
          ? undefined
          : Math.max(0, this.latencyChangepointNow() - acceptedAt));
      if (sampleMs === undefined || !Number.isFinite(sampleMs)) return;
      monitor.observe(endpoint, sampleMs);
    } catch {
      // Observe-only: a detector/clock/callback failure never
      // propagates into the delivery path.
    }
  }

  /** Bucket one accepted→delivered sample into the (tenant, endpoint) latency histogram. */
  private recordLatencySample(tenant: string | undefined, endpoint: string, latencyMs: number): void {
    const inner = innerFor(this.latencyHist, tenant);
    let h = inner.get(endpoint);
    if (!h) {
      h = { counts: new Array(this.histBucketsMs.length).fill(0), sumMs: 0, count: 0 };
      inner.set(endpoint, h);
    }
    const idx = this.histBucketsMs.findIndex((b) => latencyMs <= b);
    // A sample above the last bound lands in +Inf only (the `count` series).
    if (idx >= 0) h.counts[idx] += 1;
    h.sumMs += latencyMs;
    h.count += 1;
  }

  /**
   * WR-72: mask configured PII fields in a captured response body *before*
   * WR-11 sealing. Only JSON bodies can take field paths; anything else is
   * sealed as-is (a documented limitation, not a silent drop).
   */
  private maskResponseBody(endpoint: string, body: Buffer): Buffer {
    const mask = this.fieldMask;
    if (mask === undefined || !mask.hasRules(endpoint)) return body;
    let parsed: unknown;
    try {
      parsed = JSON.parse(body.toString("utf8"));
    } catch {
      return body;
    }
    if (parsed === null || typeof parsed !== "object") return body;
    return Buffer.from(JSON.stringify(mask.maskJson(endpoint, parsed)), "utf8");
  }

  /** Number of items currently pending (queued or awaiting retry). */
  pendingCount(): number {
    return this.queue.size;
  }

  /**
   * Subscribe to delivery lifecycle events (`delivered` / `retrying` /
   * `dead_letter`). Returns an unsubscribe function. The server wires this
   * to its SSE endpoint (`GET /events`); listeners run synchronously on the
   * delivery path, so keep them fast and non-blocking.
   */
  subscribeDeliveryEvents(listener: (e: DeliveryEvent) => void): () => void {
    this.deliveryEventListeners.add(listener);
    return () => {
      this.deliveryEventListeners.delete(listener);
    };
  }

  private emitDeliveryEvent(event: DeliveryEvent): void {
    for (const listener of this.deliveryEventListeners) listener(event);
  }

  /**
   * WR-98: the W3C span reference for one delivery attempt, for delivery
   * events and the OTLP export. `undefined` when trace-context
   * propagation is off or no context resolved for the item (zero-overhead
   * skip). `attempt1Based` is the 1-based attempt number the wire
   * `traceparent` was stamped with.
   */
  private traceSpanFor(
    entry: RetryItem,
    attempt1Based: number
  ): { spanId: string; sampled: boolean } | undefined {
    const ctx = resolveOutboundTraceContext(entry, this.traceContextOpts);
    if (ctx === undefined) return undefined;
    return { spanId: traceAttemptSpanId(ctx.traceId, attempt1Based), sampled: ctx.sampled };
  }

  /**
   * Per-endpoint batch counters: batches flushed, events merged, and items
   * still sitting inside a batch window. Empty when batching is disabled.
   */
  /**
   * Per-endpoint batch counters: batches flushed, events merged, and items
   * still sitting inside a batch window. Empty when batching is disabled.
   */
  getBatchStats(): Array<{ endpoint: string; batches: number; events: number; buffered: number }> {
    if (!this.batcher) return [];
    const endpoints = new Set([...this.batchStats.keys(), ...this.batcher.endpoints()]);
    return [...endpoints].map((endpoint) => ({
      endpoint,
      batches: this.batchStats.get(endpoint)?.batches ?? 0,
      events: this.batchStats.get(endpoint)?.events ?? 0,
      buffered: this.batcher!.bufferedCount(endpoint),
    }));
  }

  /**
   * WR-333: revise the live batch-merge config at runtime (merge window
   * and/or cap, partial — omitted fields keep their live values). The
   * next buffer judges by the new values; a timer already armed runs
   * out on the old window, and tightening `maxBatchSize` flushes any
   * buffer already over the new cap at once (see
   * `BatchCollector.retune`). An illegal patch throws `RangeError` and
   * the live config is untouched; revising to the current values is a
   * no-op. Returns the live values after the revision.
   *
   * WR-450: when batching was never configured, the same call *enables*
   * it instead of throwing: the patch is resolved against the
   * construction defaults (250 ms / 50 items) through the same resolver
   * as construction, and a fresh empty collector is built — items
   * enqueued before the enable were already delivered directly and are
   * never retroactively batched, and only items enqueued after the
   * enable (non-urgent) are merged. An empty patch is a `RangeError`
   * (there is nothing to enable with) and an illegal patch throws
   * `RangeError` with the queue left unconfigured. The collector uses
   * the construction flush callback and the default envelope; the clock
   * defaults to `Date.now` and the timers are the queue's injected
   * ones, exactly as at construction. No persistence: a restart returns
   * to unconfigured — the enable is live-only.
   */
  setBatchConfig(patch: BatchConfigRevision): { windowMs: number; maxBatchSize: number } {
    if (this.batcher === undefined) {
      // WR-450: enable — validate with the construction-time rules,
      // then install a fresh collector. Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured. `retune`'s own guards are mirrored here
      // (non-object and empty patches are `RangeError`) because the
      // enable path cannot delegate to it — there is no collector to
      // retune yet.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`batchConfig revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (patch.windowMs === undefined && patch.maxBatchSize === undefined) {
        throw new RangeError("batchConfig revision must set windowMs or maxBatchSize");
      }
      const resolved = resolveBatchOptions(patch, {
        setTimer: this.setTimer,
        clearTimer: this.clearTimer,
      });
      this.batchResolved = resolved;
      this.batcher = new BatchCollector(resolved, (endpoint, items) =>
        this.flushBatch(endpoint, items)
      );
      return this.batcher.current();
    }
    return this.batcher.retune(patch);
  }

  /**
   * WR-333: live batch-merge config, or `undefined` when batching was
   * never configured. Reads the same resolved options object the
   * collector rewrites in place, so the snapshot is always live.
   */
  getBatchConfig(): { windowMs: number; maxBatchSize: number } | undefined {
    if (this.batchResolved === undefined) return undefined;
    return { windowMs: this.batchResolved.windowMs, maxBatchSize: this.batchResolved.maxBatchSize };
  }

  /**
   * WR-699: flush the batch merge buffers now, ahead of the window —
   * the operator action behind `POST /batch/flush`, for draining the
   * buffers before a downstream cutover or maintenance window instead
   * of waiting for `windowMs` expiry or stop/shutdown. With no
   * `endpoint`, every endpoint holding buffered items is flushed;
   * with one, only that endpoint. Each flushed group goes through the
   * collector's existing `onFlush` path — the merged item is queued
   * for delivery (still asynchronous; this never waits for the
   * delivery outcome) and audited as `batch_flushed` like a window
   * expiry, so nothing is double-logged here. Returns one
   * `{ endpoint, flushed }` row per flushed endpoint, `flushed` being
   * the buffered count captured before the flush; a named endpoint
   * with an empty buffer reads `flushed: 0`, and a full flush with
   * nothing buffered returns `[]`. `null` when batching was never
   * configured (the HTTP layer maps that to its 404). A named endpoint
   * with no row in `getBatchStats()` — never buffered and never
   * flushed — throws `RangeError` before anything is flushed, so an
   * unknown endpoint cannot half-drain the buffers.
   */
  flushBatchBuffers(
    endpoint?: string
  ): Array<{ endpoint: string; flushed: number }> | null {
    if (!this.batcher) return null;
    if (endpoint !== undefined) {
      const known = this.getBatchStats().some((row) => row.endpoint === endpoint);
      if (!known) {
        throw new RangeError(`batch endpoint is not known: ${endpoint}`);
      }
      const flushed = this.batcher.bufferedCount(endpoint);
      this.batcher.flushEndpoint(endpoint);
      return [{ endpoint, flushed }];
    }
    const targets = this.batcher
      .endpoints()
      .map((ep) => ({ endpoint: ep, flushed: this.batcher!.bufferedCount(ep) }))
      .filter((row) => row.flushed > 0);
    for (const row of targets) this.batcher.flushEndpoint(row.endpoint);
    return targets;
  }

  /**
   * WR-147: the error-budget burn-rate monitor, or `undefined` when the
   * feature is off. The server renders its gauge into `GET /metrics`;
   * library users can read per-endpoint burn rates directly.
   */
  getErrorBudgetMonitor(): ErrorBudgetMonitor | undefined {
    return this.errorBudget;
  }

  /**
   * WR-346: revise the live error-budget burn-rate knobs (partial —
   * omitted fields keep their live values). Takes effect on the next
   * `recordOutcome`: the prune cutoff and the fast/slow window
   * evaluation read the live values, so tightening the slow window
   * prunes older samples on the next record while widening it never
   * resurrects samples already pruned. Already-accumulated outcomes
   * are not recomputed, and an open alert episode is neither opened
   * nor closed early by a retune — the next outcome re-evaluates the
   * latch under the new threshold. An illegal patch throws `RangeError`
   * and the live values are untouched; an empty patch is a `RangeError`;
   * revising to the live values is a no-op.
   *
   * WR-443: when the monitor was never configured, the same call
   * *enables* it instead of throwing: the patch is resolved against
   * the construction defaults (1h / 6h / 0.01 / 2 / 10) through the
   * same resolver as construction, and a fresh monitor with an empty
   * sample table is built — outcomes recorded before the enable are
   * never evaluated, and no alert episode can be open. An empty patch
   * is a `RangeError` (there is nothing to enable with) and an illegal
   * patch throws `RangeError` with the queue left unconfigured.
   * Enabling also unlocks `reviseErrorBudgetAlertCallback`: the
   * callback gate opens the moment the monitor exists. No persistence:
   * a restart returns to unconfigured — the enable is live-only.
   * Returns the live config.
   */
  reviseErrorBudget(patch: ErrorBudgetRevision): ErrorBudgetConfig {
    if (this.errorBudget === undefined) {
      // WR-443: enable — the same patch guards as `retune`, then a
      // fresh monitor from the construction resolver (missing fields
      // take the defaults, `now` defaults to `Date.now`). Validation
      // throws before anything is assigned, so an illegal patch leaves
      // the queue unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `errorBudget revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (Object.keys(patch).length === 0) {
        throw new RangeError("errorBudget revision must not be empty");
      }
      this.errorBudget = new ErrorBudgetMonitor(patch);
      return this.errorBudget.config();
    }
    return this.errorBudget.retune(patch);
  }

  /**
   * WR-353: replace the live error-budget burn-rate alert callback —
   * no restart. `undefined` clears the callback back to unset; a
   * non-function callback throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Only the callback moves: the five
   * knobs, the clock, the accumulated outcomes, and the open-episode
   * latches are untouched, and the new callback takes effect from the
   * next episode open. Throws `Error` while the error budget was never
   * configured — enable it first with `reviseErrorBudget` (WR-443),
   * which opens this gate the moment the monitor exists.
   */
  reviseErrorBudgetAlertCallback(cb?: (info: BurnRateAlertInfo) => void): void {
    if (this.errorBudget === undefined) {
      throw new Error(
        "reviseErrorBudgetAlertCallback: error budget is not configured — enabling it requires a restart"
      );
    }
    this.errorBudget.replaceAlertCallback(cb);
  }

  /**
   * WR-346: live error-budget burn-rate config — the five knobs.
   * `undefined` when the feature was never configured. Reads the live
   * values, so a runtime revision is visible immediately.
   */
  getErrorBudgetConfig(): ErrorBudgetConfig | undefined {
    if (this.errorBudget === undefined) return undefined;
    return this.errorBudget.config();
  }

  /**
   * WR-113: resolve the ordered-delivery config for a logical endpoint.
   * Per-endpoint records win over the global scope; `undefined` = the
   * endpoint is unordered.
   */
  private orderedConfigFor(targetUrl: string): ResolvedOrderedEndpointConfig | undefined {
    const cfg = this.orderedConfig;
    if (cfg === undefined) return undefined;
    return cfg.endpoints.get(targetUrl) ?? cfg.global;
  }

  /**
   * WR-113: the head-of-line gate — the first gate in `deliver()`,
   * ahead of the deadline, pause, delivery-window, quota, rate-limit,
   * circuit, lane-scheduler, and concurrency gates. Rationale for
   * "first": a head parked behind any of those gates still holds its
   * followers with identical semantics — the hold is about line
   * position, not about why the head is waiting — and a held follower
   * must not consume anything (no attempt, no retry budget, no quota
   * token, no circuit verdict, no latency bookkeeping) that a gate
   * further down would touch.
   *
   * Returns `"dispatch"` (proceed), `"held"` (not the head — stay
   * queued; the head's settlement wakes the next head), or `"settled"`
   * (the head was poison-parked into the dead-letter list and the line
   * already advanced — this dispatch is done).
   */
  private orderedGate(
    entry: RetryItem & { attempt: number },
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string
  ): "dispatch" | "held" | "settled" {
    const tracker = this.orderedTracker;
    if (tracker === undefined) return "dispatch";
    const cfg = this.orderedConfigFor(logicalEndpoint);
    if (cfg === undefined) return "dispatch";
    // WR-12: the urgent lane bypasses the ordered gate by default —
    // low-latency semantics win over ordering. Every bypass is audited
    // as `ordered_bypassed` so the ordering gap is visible, not silent.
    // (A later urgent→normal degradation for an empty token bucket does
    // not re-enter the line: the bypass verdict is about the gate, made
    // here.)
    if (entry.priority === "urgent") {
      this.bumpOrderedCounter(this.orderedUrgentBypassedTotal, logicalEndpoint);
      this.onOrderedAudit?.({
        kind: "ordered_bypassed",
        id: entry.id,
        traceId,
        ...(tenant === undefined ? {} : { tenant }),
        endpoint: logicalEndpoint,
      });
      return "dispatch";
    }
    // Self-healing: every live queue entry point registers with the
    // tracker, but an item that somehow missed registration (e.g. a
    // journal format from before WR-113) joins the tail instead of
    // wedging the line.
    if (!tracker.isTracked(logicalEndpoint, entry.id)) {
      tracker.track(logicalEndpoint, entry.id);
    }
    if (tracker.head(logicalEndpoint) === entry.id) {
      // Head-of-line poison guard: a head that has held the line longer
      // than maxHeadOfLineHoldMs is parked into the dead-letter list —
      // never silently dropped — and the line advances.
      const blockedMs = tracker.headBlockedMs(logicalEndpoint) ?? 0;
      if (blockedMs > cfg.maxHeadOfLineHoldMs) {
        this.parkOrderedHead(entry, traceId, tenant, logicalEndpoint, blockedMs, cfg.maxHeadOfLineHoldMs);
        return "settled";
      }
      return "dispatch";
    }
    // Not the head: hold behind it. The item stays queued with its
    // attempt count intact; no timer is re-armed here (no polling loop)
    // — the head's settlement wakes the next head via `orderedSettle`.
    this.bumpOrderedCounter(this.orderedHeadBlockedTotal, logicalEndpoint);
    return "held";
  }

  /**
   * WR-113: park a poison head into the dead-letter list. The entry
   * keeps its honest attempt count and rides the normal dead-letter
   * machinery (audit, SSE event, retention sweep, replayable); the
   * `"head_of_line_timeout"` failure class tells it apart from
   * downstream rejections.
   */
  private parkOrderedHead(
    entry: RetryItem & { attempt: number },
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string,
    blockedMs: number,
    maxHeadOfLineHoldMs: number
  ): void {
    // Settle in the tracker first so the wake-up below sees the next head.
    this.orderedTracker?.settle(logicalEndpoint, entry.id);
    this.bumpOrderedCounter(this.orderedHeadOfLineParkedTotal, logicalEndpoint);
    this.onOrderedAudit?.({
      kind: "head_of_line_parked",
      id: entry.id,
      traceId,
      ...(tenant === undefined ? {} : { tenant }),
      endpoint: logicalEndpoint,
      blockedMs: Math.max(0, Math.round(blockedMs)),
      maxHeadOfLineHoldMs,
    });
    const err = new Error(
      `head-of-line hold exceeded maxHeadOfLineHoldMs (${maxHeadOfLineHoldMs}ms); ` +
        `head blocked for ${Math.max(0, Math.round(blockedMs))}ms`
    );
    // Never attempted on this dispatch — the physical target is the
    // logical endpoint; there is no failure signal to feed the breaker.
    this.moveToDeadLetter(
      entry,
      entry.id,
      err,
      { failureClass: "head_of_line_timeout" },
      new Date().toISOString(),
      traceId,
      logicalEndpoint
    );
    this.orderedWakeNext(logicalEndpoint);
  }

  /** WR-113: register a live item on its endpoint's ordered line (enqueue points). */
  private orderedTrackEnqueue(targetUrl: string, id: string): void {
    this.orderedTracker?.track(targetUrl, id);
  }

  /**
   * WR-113: settle a live item on its endpoint's ordered line. When the
   * head settles, the next head is woken immediately — held followers
   * never wait on a timer.
   */
  private orderedSettle(targetUrl: string, id: string): void {
    const tracker = this.orderedTracker;
    if (tracker === undefined) return;
    const wasHead = tracker.head(targetUrl) === id;
    tracker.settle(targetUrl, id);
    if (wasHead) this.orderedWakeNext(targetUrl);
  }

  /** WR-113: dispatch the next head of an endpoint's ordered line, if any. */
  private orderedWakeNext(targetUrl: string): void {
    const tracker = this.orderedTracker;
    if (tracker === undefined || !this.running) return;
    const next = tracker.head(targetUrl);
    if (next !== undefined && this.queue.has(next)) {
      this.schedule(next, 0);
    }
  }

  private bumpOrderedCounter(counter: Map<string, number>, endpoint: string): void {
    counter.set(endpoint, (counter.get(endpoint) ?? 0) + 1);
  }

  /**
   * Per-endpoint ordered-delivery stats (WR-113). Empty when ordered
   * delivery is disabled. Rows carry the live line depth, the current
   * head id, and the cumulative hold / poison-park / urgent-bypass
   * counters that feed `relay_ordered_*`.
   */
  getOrderedStats(): OrderedEndpointStats[] {
    const tracker = this.orderedTracker;
    if (tracker === undefined) return [];
    return tracker.endpoints().map((endpoint) => {
      const headId = tracker.head(endpoint);
      return {
        endpoint,
        queued: tracker.depth(endpoint),
        ...(headId === undefined ? {} : { headId }),
        headBlockedCount: this.orderedHeadBlockedTotal.get(endpoint) ?? 0,
        headOfLineParked: this.orderedHeadOfLineParkedTotal.get(endpoint) ?? 0,
        urgentBypassed: this.orderedUrgentBypassedTotal.get(endpoint) ?? 0,
      };
    });
  }

  /**
   * WR-416: the live ordered-delivery configuration — the global bound
   * and the per-endpoint bounds — or `undefined` when the `ordered`
   * option was never configured. A snapshot — mutating the returned
   * object never moves the queue — so the server can audit a revision
   * with the previous and current values.
   */
  getOrderedConfig(): OrderedRevision | undefined {
    const cfg = this.orderedConfig;
    if (cfg === undefined) return undefined;
    const snapshot: OrderedRevision = {};
    if (cfg.global !== undefined) {
      snapshot.global = { maxHeadOfLineHoldMs: cfg.global.maxHeadOfLineHoldMs };
    }
    if (cfg.endpoints.size > 0) {
      snapshot.endpoints = {};
      for (const [endpoint, epCfg] of cfg.endpoints) {
        snapshot.endpoints[endpoint] = { maxHeadOfLineHoldMs: epCfg.maxHeadOfLineHoldMs };
      }
    }
    return snapshot;
  }

  /** Merge a flushed batch window into one delivery item and queue it. */
  private flushBatch(endpoint: string, items: RetryItem[]): void {
    const batchId = newBatchId();
    const body = this.batchResolved!.envelope({ batchId, items });
    let s = this.batchStats.get(endpoint);
    if (!s) {
      s = { batches: 0, events: 0 };
      this.batchStats.set(endpoint, s);
    }
    s.batches += 1;
    s.events += items.length;
    this.enqueueNow({
      id: batchId,
      payload: body,
      targetUrl: endpoint,
      headers: {
        "content-type": "application/json",
        "x-batch-id": batchId,
        "x-batch-size": String(items.length),
      },
    });
    this.onBatch?.({
      batchId,
      endpoint,
      size: items.length,
      traceIds: items.map((i) => i.traceId ?? ""),
    });
  }

  /** Items that exhausted all attempts, in dead-letter order. */
  getDeadLetter(): DeadLetterEntry[] {
    return [...this.deadLetter];
  }

  /**
   * WR-493: remove a dead-letter entry from the local store (the
   * `purge` hook the dead-letter S3 offloader uses for its
   * `deleteLocalAfterUpload` opt-in). Reuses the retention purge
   * path below: journaled (WR-49) and counted toward
   * `getDeadLetterStats().purged`, so a restarted process never
   * resurrects the entry. Returns `true` when the entry was actually
   * removed. Unlike a retention purge, no `dead_letter_purged` audit
   * event is emitted — the successful S3 upload is the compliance
   * record for the removal, and the offloader's purge is best-effort
   * bookkeeping, never a delivery-path event.
   */
  purgeDeadLetter(id: string): boolean {
    return this.removeDeadLetterEntry(id) !== undefined;
  }

  /**
   * WR-689: manually purge one dead-letter entry at an operator's
   * request (the queue half of `POST /dead-letter/{id}/purge`).
   * Deliberately a separate method from the WR-493 S3-offloader hook
   * above, whose boolean semantics stay unchanged: a manual purge
   * must distinguish "no such entry" from "a replay currently claims
   * this id", because deleting an entry out from under an in-progress
   * WR-23/WR-31 replay would lose it mid-flight. The claim check runs
   * first — a claimed id reports `"claimed"` even when the replay has
   * already spliced the entry out of the list — and the entry is left
   * untouched. Otherwise the removal reuses the same journaled,
   * counted path as every other purge (`removeDeadLetterEntry`), so
   * the entry never resurrects after a restart and
   * `getDeadLetterStats().purged` moves by one. No audit event is
   * emitted here: the HTTP layer audits `dead_letter_manually_purged`
   * on `"purged"`, mirroring `dead_letter_replayed`.
   */
  purgeDeadLetterManually(id: string): "purged" | "not_found" | "claimed" {
    if (this.isClaimedByReplay(id)) return "claimed";
    return this.removeDeadLetterEntry(id) !== undefined ? "purged" : "not_found";
  }

  /**
   * WR-128: open a dead-letter entry's payload for operator export.
   * Entries sealed at rest (WR-11) are transparently decrypted;
   * cleartext entries are returned as-is. Throws when the entry is
   * sealed but no `payloadEncryptor` is configured — an invariant
   * violation, since sealing only happens with one configured.
   */
  decryptDeadLetterPayload(entry: DeadLetterEntry): Buffer {
    if (entry.encryptedPayload !== undefined) {
      if (!this.payloadEncryptor) {
        throw new Error(
          "decryptDeadLetterPayload: entry payload is encrypted but no payloadEncryptor is configured"
        );
      }
      return this.payloadEncryptor.decrypt(entry.encryptedPayload);
    }
    return entry.payload;
  }

  /**
   * The opt-in dead-letter auto-replay scheduler, or `undefined` when no
   * `autoReplay` option was configured. The server exposes it through the
   * `POST/GET /dead-letter/auto-replay/*` operator endpoints.
   */
  getAutoReplayer(): DeadLetterAutoReplayer | undefined {
    return this.autoReplayer;
  }

  /**
   * WR-344: revise the live dead-letter auto-replay schedule cadence
   * (partial — omitted fields keep their live values). A running
   * scheduler re-arms its pending timer on the new cadence; a paused
   * or rounds-exhausted scheduler only stores the values until
   * `resume()`. An illegal patch throws `RangeError` and the live
   * values are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op. Returns the live config.
   *
   * WR-447: when auto replay was never configured, the same call
   * *enables* it instead of throwing: the patch is validated with
   * the construction-time rules (an empty or non-object patch is a
   * `RangeError`, same as `retune`), missing fields take the
   * construction defaults (60_000/10/3_600_000), and a fresh
   * scheduler is built with the same `replayAll` / `onAudit` wiring
   * as construction — enabled, because the operator explicitly armed
   * it, so rounds use the WR-135 bypassApproval escape hatch. The
   * state starts empty — rounds before the enable never happened and
   * are never evaluated retroactively. When the queue is already
   * running the schedule arms immediately, otherwise it arms at the
   * next `start()`. No persistence: a restart returns to unconfigured
   * — the enable is live-only.
   */
  reviseAutoReplaySchedule(patch: AutoReplayScheduleRevision): AutoReplayScheduleConfig {
    if (this.autoReplayer === undefined) {
      // WR-447: enable — the same patch guards as `retune`, then a
      // fresh scheduler from the construction defaults (missing fields
      // take the defaults, `enabled` is true because the operator
      // explicitly armed it). The constructor validates before anything
      // is assigned, so an illegal patch leaves the queue unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`autoReplay schedule revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (patch.intervalMs === undefined && patch.maxRounds === undefined && patch.maxIntervalMs === undefined) {
        throw new RangeError(
          "autoReplay schedule revision must set at least one of intervalMs, maxRounds, maxIntervalMs"
        );
      }
      this.autoReplayer = new DeadLetterAutoReplayer({
        ...patch,
        enabled: true,
        // WR-135: the auto-replay schedule is pre-authorized by
        // configuration — the operator explicitly armed it — so rounds
        // use the explicit escape hatch instead of per-round tokens.
        replayAll: () => this.replayDeadLetters({}, { bypassApproval: true }),
        onAudit: this.onAutoReplayAudit,
      });
      if (this.running) {
        // The queue is already started: arm the schedule now —
        // otherwise the first round would wait for the next start().
        this.autoReplayer.start();
      }
      return this.autoReplayer.config();
    }
    return this.autoReplayer.retune(patch);
  }

  /**
   * WR-344: live dead-letter auto-replay schedule cadence — the three
   * round-rhythm inputs. `undefined` when auto replay was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getAutoReplayScheduleConfig(): AutoReplayScheduleConfig | undefined {
    return this.autoReplayer?.config();
  }

  /**
   * WR-411: live-redirect the dead-letter auto-replay exhaustion audit
   * observer — the queue-side setter behind
   * `RelayServer.reviseAutoReplayAuditCallback`. The new callback takes
   * effect from the next exhaustion stop; stops already reported are
   * never re-delivered, and the round cadence, the counters, the
   * `stopped` latch, and `retune` are untouched — only the observation
   * moves. `null` clears back to no observer (the scheduler still stops
   * on rounds exhaustion — only the forwarding stops). A non-function
   * value throws `RangeError` and the live callback is untouched;
   * replacing with the same reference (or clearing when already unset)
   * is a no-op. Throws `Error` when auto replay was never configured —
   * enable it first with `reviseAutoReplaySchedule` (WR-447). Under `RelayServer` the replayer holds
   * the server's audit closure, so direct calls here would replace the
   * audit wrapper; server users must go through
   * `RelayServer.reviseAutoReplayAuditCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseAutoReplayAuditCallback(
    cb: ((event: DeadLetterAutoReplayAuditEvent) => void) | null
  ): void {
    if (this.autoReplayer === undefined) {
      throw new Error("auto replay is not configured — enabling it requires a restart");
    }
    this.autoReplayer.reviseAuditCallback(cb);
  }

  /**
   * The opt-in downstream health prober, or `undefined` when no `probe`
   * option was configured. Library users (and tests) can drive
   * `runRound()` directly; the server runs it on its schedule.
   */
  getProber(): DownstreamProber | undefined {
    return this.prober;
  }

  /**
   * Per-endpoint health-probe counters (`success` / `failure` /
   * `consecutiveFailures` / `lastProbeAtMs`). Empty when probing is
   * disabled.
   */
  getProbeStats(): ProbeEndpointStats[] {
    return this.prober?.stats() ?? [];
  }

  /**
   * WR-355: revise the live downstream probe cadence (partial —
   * omitted fields keep their live values). A running prober re-arms
   * its pending timers at the new interval (no extra round, counts
   * untouched); `method` / `timeoutMs` changes take effect from the
   * next round, and an in-flight round settles on its original flow.
   * An illegal patch throws `RangeError` and the live values are
   * untouched; an empty patch is a `RangeError`; revising to the live
   * values is a no-op. Throws `Error` when probing was never
   * configured — enable it first via `reviseProbeEndpoints()` (WR-466);
   * cadence alone cannot create probe targets. The probed endpoint
   * list is revised separately, via `reviseProbeEndpoints()` (WR-356).
   * Returns the live config.
   */
  reviseProbe(patch: ProbeRevision): ProbeConfig {
    const prober = this.prober;
    if (prober === undefined) {
      throw new Error(
        "reviseProbe: downstream probing is not configured — enabling it requires a restart: " +
          "the prober is created at startup and a running relay cannot start probing new endpoints without one"
      );
    }
    return prober.retune(patch);
  }

  /**
   * WR-355: live downstream probe config — the three cadence knobs.
   * `undefined` when probing was never configured. Reads the live
   * values, so a runtime revision is visible immediately.
   */
  getProbeConfig(): ProbeConfig | undefined {
    return this.prober?.snapshot();
  }

  /**
   * WR-359: revise the live endpoint-health scoring knobs (partial —
   * omitted fields keep their live values). Validate-then-apply at the
   * queue level first: the merged config must pass the construction
   * gates (`assertValidEndpointHealthOptions`, including the strict
   * degrade < recover gap) before any live tracker moves, so an
   * illegal patch throws `RangeError` and every tracker — and the
   * queue-level options — stay completely untouched; an empty patch is
   * a `RangeError`; revising to the live values is a silent no-op with
   * no audit event. A real revision updates the queue-level options
   * (tenants born later start from the revised values) and retunes
   * every live per-tenant tracker in place: the new knobs govern the
   * next score evaluation — already-recorded EWMA / samples / degraded
   * state / `consecutiveLowScores` are untouched, and a shrunken
   * `maxLatencySamples` truncates every rolling sample window at once.
   * The revision is audited exactly once as
   * `endpoint_health_revised` with `previous` / `current` (all eight
   * knobs), via the `onEndpointHealthAudit` channel.
   *
   * WR-448: when health scoring was never configured, the same call
   * *enables* it instead of throwing: the patch is resolved through
   * `endpointHealthConfigOf` — explicit knobs win, the rest fall back
   * to the construction defaults (ewmaAlpha 0.2 / maxLatencySamples
   * 256 / sloMs 5000 / successWeight 0.7 / latencyWeight 0.3 /
   * circuitOpenPenalty 100 / degradeThreshold 40 / recoverThreshold
   * 70) — and the resolved config must pass the construction gates
   * (`assertValidEndpointHealthOptions`) before anything is stored,
   * so an illegal patch throws `RangeError` and the queue stays
   * unconfigured; an empty or non-object patch is a `RangeError` too.
   * The enable stores the resolved options, audits exactly once as
   * `endpoint_health_revised` with `previous: null`, and returns the
   * live config. Per-tenant trackers stay lazy: none exists before the
   * enable, so the next scoring builds a fresh tracker with empty
   * statistics — verdicts delivered before the enable are never scored
   * retroactively. The degrade / recover callbacks are empty at the
   * enable (no construction-time `opts` carried them); they can be
   * revised in afterwards via `reviseEndpointDegradedCallbacks`, whose
   * unconfigured gate opens with the enable. A callback passed at
   * construction as `onEndpointHealthAudit` receives the enable audit
   * through the same channel as any later revision. No persistence: a
   * restart returns to unconfigured — the enable is live-only.
   * The degrade / recover callbacks are revised separately
   * (not part of this patch); the circuit-state provider is never
   * rebound. Returns the live config.
   */
  reviseEndpointHealth(patch: EndpointHealthRevision): EndpointHealthConfig {
    if (this.endpointHealthOpts === undefined) {
      // WR-448: enable — validate with the construction-time rules,
      // then install the resolved options. Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `endpoint health revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (
        patch.ewmaAlpha === undefined &&
        patch.maxLatencySamples === undefined &&
        patch.sloMs === undefined &&
        patch.successWeight === undefined &&
        patch.latencyWeight === undefined &&
        patch.circuitOpenPenalty === undefined &&
        patch.degradeThreshold === undefined &&
        patch.recoverThreshold === undefined
      ) {
        throw new RangeError(
          "endpoint health revision must set at least one of ewmaAlpha, maxLatencySamples, sloMs, successWeight, latencyWeight, circuitOpenPenalty, degradeThreshold, recoverThreshold to enable endpoint health scoring"
        );
      }
      const next: EndpointHealthConfig = endpointHealthConfigOf(patch);
      assertValidEndpointHealthOptions(next);
      this.endpointHealthOpts = { ...next };
      this.onEndpointHealthAudit?.({
        event: "endpoint_health_revised",
        previous: null,
        current: { ...next },
      });
      return { ...next };
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `endpoint health revision must be an object, got ${JSON.stringify(patch)}`
      );
    }
    const previous = endpointHealthConfigOf(this.endpointHealthOpts);
    const next: EndpointHealthConfig = {
      ewmaAlpha: patch.ewmaAlpha ?? previous.ewmaAlpha,
      maxLatencySamples: patch.maxLatencySamples ?? previous.maxLatencySamples,
      sloMs: patch.sloMs ?? previous.sloMs,
      successWeight: patch.successWeight ?? previous.successWeight,
      latencyWeight: patch.latencyWeight ?? previous.latencyWeight,
      circuitOpenPenalty: patch.circuitOpenPenalty ?? previous.circuitOpenPenalty,
      degradeThreshold: patch.degradeThreshold ?? previous.degradeThreshold,
      recoverThreshold: patch.recoverThreshold ?? previous.recoverThreshold,
    };
    // Validate-then-apply: the merged values must pass the
    // construction gates before any live tracker moves. The merge above
    // is pure (no side effects, cannot throw); the empty-patch check
    // follows it, then the gates.
    if (
      patch.ewmaAlpha === undefined &&
      patch.maxLatencySamples === undefined &&
      patch.sloMs === undefined &&
      patch.successWeight === undefined &&
      patch.latencyWeight === undefined &&
      patch.circuitOpenPenalty === undefined &&
      patch.degradeThreshold === undefined &&
      patch.recoverThreshold === undefined
    ) {
      throw new RangeError(
        "endpoint health revision must set at least one of ewmaAlpha, maxLatencySamples, sloMs, successWeight, latencyWeight, circuitOpenPenalty, degradeThreshold, recoverThreshold"
      );
    }
    assertValidEndpointHealthOptions({ ...this.endpointHealthOpts, ...next });
    if (
      next.ewmaAlpha === previous.ewmaAlpha &&
      next.maxLatencySamples === previous.maxLatencySamples &&
      next.sloMs === previous.sloMs &&
      next.successWeight === previous.successWeight &&
      next.latencyWeight === previous.latencyWeight &&
      next.circuitOpenPenalty === previous.circuitOpenPenalty &&
      next.degradeThreshold === previous.degradeThreshold &&
      next.recoverThreshold === previous.recoverThreshold
    ) {
      return { ...previous };
    }
    this.endpointHealthOpts = { ...this.endpointHealthOpts, ...next };
    for (const tracker of this.endpointHealths.values()) {
      tracker.retune(patch);
    }
    this.onEndpointHealthAudit?.({
      event: "endpoint_health_revised",
      previous,
      current: { ...next },
    });
    return { ...next };
  }

  /**
   * WR-408: live-redirect the endpoint-health revision audit observer —
   * the queue-side setter behind
   * `RelayServer.reviseEndpointHealthAuditCallback`. The new callback
   * takes effect from the next real `reviseEndpointHealth` revision;
   * revisions already reported are never re-delivered, and the eight
   * knobs, the thresholds, the hysteresis, and the scoring logic are
   * untouched — only the observation moves. `null` clears back to no
   * observer (revisions carry on and are still audited as
   * `endpoint_health_revised` and visible via `getEndpointHealthConfig`
   * — only the forwarding stops). A non-function value throws
   * `RangeError` and the live callback is untouched; replacing with
   * the same reference (or clearing when already unset) is a silent
   * no-op. Throws `Error` when health scoring was never configured —
   * enable it first with `reviseEndpointHealth` (WR-448). Under `RelayServer` the field holds
   * the server's audit closure, so direct calls here would replace the
   * audit wrapper; server users must go through
   * `RelayServer.reviseEndpointHealthAuditCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseEndpointHealthAuditCallback(
    cb: ((event: EndpointHealthRevisedAuditEvent) => void) | null
  ): void {
    if (this.endpointHealthOpts === undefined) {
      throw new Error(
        "reviseEndpointHealthAuditCallback: endpoint health scoring is not configured — enabling it requires a restart: " +
          "the trackers are created at startup and a running relay cannot start scoring endpoints without one"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseEndpointHealthAuditCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onEndpointHealthAudit) return;
    this.onEndpointHealthAudit = next;
  }

  /**
   * WR-372: live-redirect the endpoint degrade/recover observers —
   * the queue-side setter behind
   * `RelayServer.reviseEndpointDegradedCallbacks`. The new hooks take
   * effect from the next transition; transitions that already fired
   * are never re-delivered. `null` clears a hook back to no observer
   * (the scoring keeps degrading and recovering exactly as before —
   * only the observation stops). An omitted field keeps its live
   * value, so one hook can move without touching the other. An empty
   * or non-object patch throws `RangeError`; a non-function value for
   * a provided field throws `RangeError` and the live hooks are left
   * completely intact. A patch identical to the live values is a
   * no-op. Only the observers move: the scores, EWMA, samples,
   * thresholds, hysteresis, degraded state, and
   * `consecutiveLowScores` are untouched. Throws `Error` when health
   * scoring was never configured — the degrade / recover transitions
   * only ever fire when scoring is set, so enable it first with
   * `reviseEndpointHealth` (WR-448). The per-tenant trackers read these fields live at fire
   * time (see `endpointHealthFor`), so a revision reaches trackers
   * built before it — including tenants born earlier — with no fan-out
   * pass. Under `RelayServer` the fields hold the server's audit
   * closures, so direct calls here would replace the audit wrappers;
   * server users must go through
   * `RelayServer.reviseEndpointDegradedCallbacks`, which swaps only
   * the operator cells behind the audit closures. The queue itself
   * holds no audit log — the server audits a real revision as
   * `endpoint_degraded_callbacks_revised`.
   */
  reviseEndpointDegradedCallbacks(patch: EndpointDegradedCallbacksRevision): void {
    if (this.endpointHealthOpts === undefined) {
      throw new Error(
        "reviseEndpointDegradedCallbacks: endpoint health scoring is not configured — enabling it requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseEndpointDegradedCallbacks: patch must be an object with at least one of onEndpointDegraded / onEndpointRecovered"
      );
    }
    const hasDegraded = patch.onEndpointDegraded !== undefined;
    const hasRecovered = patch.onEndpointRecovered !== undefined;
    if (!hasDegraded && !hasRecovered) {
      throw new RangeError(
        "reviseEndpointDegradedCallbacks: patch must set at least one of onEndpointDegraded / onEndpointRecovered"
      );
    }
    if (
      hasDegraded &&
      patch.onEndpointDegraded !== null &&
      typeof patch.onEndpointDegraded !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointDegradedCallbacks: onEndpointDegraded must be a function or null"
      );
    }
    if (
      hasRecovered &&
      patch.onEndpointRecovered !== null &&
      typeof patch.onEndpointRecovered !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointDegradedCallbacks: onEndpointRecovered must be a function or null"
      );
    }
    const nextDegraded = hasDegraded
      ? patch.onEndpointDegraded ?? undefined
      : this.onEndpointDegraded;
    const nextRecovered = hasRecovered
      ? patch.onEndpointRecovered ?? undefined
      : this.onEndpointRecovered;
    if (nextDegraded === this.onEndpointDegraded && nextRecovered === this.onEndpointRecovered) return;
    this.onEndpointDegraded = nextDegraded;
    this.onEndpointRecovered = nextRecovered;
  }

  /**
   * WR-359: live endpoint-health config — the eight scoring knobs.
   * `undefined` when health scoring was never configured. Reads the
   * live values, so a runtime revision is visible immediately.
   */
  getEndpointHealthConfig(): EndpointHealthConfig | undefined {
    return this.endpointHealthOpts === undefined
      ? undefined
      : endpointHealthConfigOf(this.endpointHealthOpts);
  }

  /**
   * WR-356: revise the live probed endpoint list (partial — `add`
   * endpoints to start probing, `remove` endpoints to stop probing).
   * A newly added endpoint gets a fresh probe record and, when the
   * prober is running, is armed at once at the live interval; a
   * removed endpoint loses its record and its pending timer, and an
   * in-flight round for it settles but its result is discarded. The
   * circuit breaker keeps its own per-endpoint state untouched, so a
   * re-added endpoint starts with fresh probe stats while its breaker
   * state follows the old value. An illegal patch throws `RangeError`
   * and the live list is untouched; an empty patch is a `RangeError`;
   * a patch with no net change is a silent no-op. A real revision is
   * audited as `probe_endpoints_revised` with `previous` / `current`
   * endpoint lists, via the `onProbeAudit` channel.
   *
   * WR-466: when probing was never configured, the same call *enables*
   * it instead of throwing — but unlike the revise path, the patch
   * must carry an `add` list with at least one endpoint: there is no
   * live list to fall back on, so an empty patch, a non-object patch,
   * a patch without `add`, an empty `add`, or a patch whose `add` is
   * not an array throws `RangeError` and the queue stays unconfigured
   * (and can still be enabled afterwards). `remove` must be empty or
   * absent at enable time — with no live endpoints every named
   * endpoint is unknown, so a non-empty `remove` throws `RangeError`
   * exactly like `retuneEndpoints` does for an unknown endpoint. The
   * `add` entries pass through the same construction gates as `new
   * DownstreamProber` (non-empty strings, no duplicates), which throw
   * before the field is assigned — no half-built prober is left
   * behind. The enable mirrors construction (retry.ts:6056-6074): a
   * fresh `DownstreamProber` with the `add` endpoints, the same-shaped
   * `recordOutcome` closure feeding every tenant's breaker, and the
   * audit channel retained at construction (`onProbeAudit`), taking
   * the construction cadence defaults (`intervalMs` 30_000, `method`
   * `"HEAD"`, `timeoutMs` 5_000) — the cadence itself is not part of
   * this patch, so no `probe_revised` is emitted for the defaults.
   * When the queue is already running the prober is started at once
   * (first round one interval later, no startup burst); when it is
   * stopped or paused, `start()` arms it, exactly as for a
   * construction-configured prober. The fresh prober starts with empty
   * counters: outcomes from before the enable are never retroactively
   * recorded, and the breaker keeps its own pre-enable state. The
   * enable is audited exactly once as `probe_endpoints_revised` with
   * `previous: []` and `current` the enabled endpoint list. Once
   * enabled, later calls revise per WR-356. No persistence: a restart
   * returns to unconfigured — the enable is live-only. The queue
   * itself holds no audit log — the server audits nothing extra; the
   * one event above is the whole audit. Direct queue users call this
   * method; server users must go through
   * `RelayServer.reviseProbeEndpoints`, which mounts the getters.
   * Returns the live endpoint list.
   */
  reviseProbeEndpoints(patch: ProbeEndpointsRevision): string[] {
    const prober = this.prober;
    if (prober === undefined) {
      // WR-466: enable — validate first, mirroring the
      // `retuneEndpoints` gates, so an illegal patch throws
      // `RangeError` and the queue stays unconfigured (and can still
      // be enabled afterwards). The `add` entries themselves are
      // validated by the `DownstreamProber` constructor below, which
      // throws before the field is assigned.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `probe endpoints revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      const add = patch.add ?? [];
      const remove = patch.remove ?? [];
      if (!Array.isArray(add) || !Array.isArray(remove)) {
        throw new RangeError("probe endpoints revision add/remove must be arrays of target URLs");
      }
      if (add.length === 0) {
        throw new RangeError(
          "reviseProbeEndpoints: enabling downstream probing requires an add list with at least one endpoint — the patch must carry the endpoints to probe; an empty patch cannot enable it"
        );
      }
      if (remove.length > 0) {
        for (const ep of remove) {
          if (typeof ep !== "string" || ep === "") {
            throw new RangeError("`probe.endpoints` entries must be non-empty strings");
          }
        }
        // Nothing is live yet, so every named endpoint is unknown —
        // the same gate `retuneEndpoints` applies to a remove with no
        // live target.
        throw new RangeError(`unknown probe endpoint ${JSON.stringify(remove[0])}`);
      }
      // Mirror the construction wiring (retry.ts:6056-6074): the
      // recordOutcome closure feeds every tenant's breaker exactly
      // like a delivery outcome, and the audit channel is the one
      // retained at construction (the server's audit wrapper when the
      // queue runs under `RelayServer`). Cadence takes the
      // construction defaults inside `new DownstreamProber`.
      const enabled = new DownstreamProber({
        endpoints: add,
        recordOutcome: (endpoint, ok) => {
          // WR-48: probes measure the downstream itself (shared across
          // tenants), so a probe outcome feeds every tenant's breaker
          // instance for that endpoint.
          for (const b of this.breakers.values()) {
            if (ok) b.recordSuccess(endpoint);
            else b.recordFailure(endpoint);
          }
        },
        onAudit: this.onProbeAudit,
      });
      this.prober = enabled;
      // A running queue probes from now: `start()` is idempotent and
      // schedules the first round one interval later (no burst). A
      // stopped queue picks the prober up on the next `start()`, via
      // the live `this.prober` read there.
      if (this.running) enabled.start();
      this.onProbeAudit?.({
        event: "probe_endpoints_revised",
        previous: [],
        current: [...add],
      });
      return enabled.snapshotEndpoints();
    }
    return prober.retuneEndpoints(patch);
  }

  /**
   * WR-356: live probed endpoint list — the target URLs currently
   * being probed, in live order. `undefined` when probing was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getProbeEndpoints(): string[] | undefined {
    return this.prober?.snapshotEndpoints();
  }

  /**
   * WR-83: OTLP export snapshot (`enabled` / `buffered` / `dropped` /
   * `exported` / `lastError`). `enabled` is false (and every counter 0)
   * when the `otlp` option was never set.
   */
  getOtlpStats(): OtlpStats {
    return (
      this.otlpExporter?.stats() ?? { enabled: false, buffered: 0, dropped: 0, exported: 0 }
    );
  }

  /**
   * WR-414: the live OTLP export parameters, or `undefined` when the
   * feature is off. A snapshot — mutating the returned object never
   * moves the exporter — so the server can audit a revision with the
   * previous and current values and nothing else (the endpoint is
   * never exposed here).
   */
  getOtlpConfig(): OtlpExportConfig | undefined {
    return this.otlpExporter?.current();
  }

  /**
   * WR-414: live-revise the OTLP export parameters — the queue-side
   * setter behind `RelayServer.reviseOtlp`. The patch is partial: an
   * omitted field keeps its live value. The exporter validates the
   * merged values with the construction rules first — an illegal
   * value throws `RangeError` and the live parameters stay completely
   * unchanged. A patch identical to the live values — including an
   * empty patch — is a silent no-op. Returns the resolved live
   * parameters after the revision. The new `sampleRate` applies from
   * the next `record()` admission, the new `maxBuffered` from the
   * next overflow check (tightening below the current buffer size
   * drops the oldest records down to the new cap on the next enqueue,
   * never retroactively), and the new `serviceName` from the next
   * payload build; the in-flight buffer is kept (nothing is cleared,
   * re-sent, or dropped by the revision itself), the flush timer is
   * untouched, and `getOtlpStats()` counting is unchanged.
   *
   * WR-465: when OTLP export was never configured, the same call
   * *enables* it instead of throwing — but unlike the revise path,
   * the patch must carry an `endpoint`: there is no live value to fall
   * back on, so a patch without one (including an empty patch), a
   * non-object patch, or `null` throws `RangeError` and the queue stays
   * unconfigured (and can still be enabled afterwards). The three
   * knobs are optional at enable time and take their construction
   * defaults (`sampleRate` 1.0, `maxBuffered` 1000, `serviceName`
   * `"webhook-relay-ts"`); `random` / `now` are not part of the patch
   * and keep their defaults. The values pass through the same
   * construction gates as `new OtlpExporter`, so an illegal endpoint
   * or knob throws `RangeError` before anything is assigned — no
   * half-built exporter is left behind. The enable wires the exporter
   * exactly as construction does (retry.ts:5726-5773): the delivery-event
   * subscription (so the next delivery event exports) and the
   * `onSloMiss` wrapper (so the next SLO miss exports alongside
   * delivery events while the caller callback still fires exactly
   * once, via the live `callerOnSloMiss` read). The fresh exporter
   * starts with an empty buffer: deliveries made before the enable are
   * never retroactively exported, and there is nothing to drain. When
   * the queue is already running the subscription is live immediately;
   * when it is paused or stopped, `start()` re-arms the exporter via
   * the live `resume()` read point, exactly as for a
   * construction-configured exporter. Once enabled, later calls revise
   * per WR-414 (an `endpoint` in the patch is rejected — the collector
   * destination stays fixed). No persistence: a restart returns to
   * unconfigured — the enable is live-only. The queue itself holds no
   * audit log — the server audits the enable as `otlp_export_revised`
   * (`previous: null`, `current` the three values, never the endpoint).
   * Direct queue users call this method; server users must go through
   * `RelayServer.reviseOtlp`, which adds the audit.
   */
  reviseOtlp(patch: OtlpRevision): OtlpRevision {
    if (this.otlpExporter === undefined) {
      // WR-465: enable — the patch must carry the collector endpoint
      // (there is no construction default for it); the knobs fall back
      // to the construction defaults inside `new OtlpExporter`, which
      // re-validates everything through the same gates and throws
      // before the field is assigned, so a bad patch can never leave a
      // half-built exporter behind. `null` is a `RangeError` like any
      // non-object patch (WR-443 family precedent), never a silent
      // no-op — there is nothing to no-op on.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `reviseOtlp: patch must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (patch.endpoint === undefined) {
        throw new RangeError(
          "reviseOtlp: enabling OTLP export requires an endpoint — the patch must carry the collector URL; an empty patch cannot enable it"
        );
      }
      const exporter = new OtlpExporter({
        endpoint: patch.endpoint,
        sampleRate: patch.sampleRate,
        maxBuffered: patch.maxBuffered,
        serviceName: patch.serviceName,
      });
      this.otlpExporter = exporter;
      // Mirror the construction wiring (retry.ts:5726-5773): delivery
      // events are observed through the public subscription (the
      // exporter's `record()` never throws and never blocks), and the
      // caller's slo-miss hook is wrapped so misses export alongside
      // delivery events while still firing exactly once.
      this.subscribeDeliveryEvents((event) => {
        try {
          exporter.record({
            eventType: event.type,
            eventId: event.id,
            traceId: event.traceId,
            endpoint: event.targetUrl,
            attempts: event.attempts,
            error: event.error,
            tenant: event.tenant,
            // WR-98: W3C trace-context span correlation attributes.
            ...(event.traceSpan === undefined
              ? {}
              : { traceSpanId: event.traceSpan.spanId, traceSampled: event.traceSpan.sampled }),
          });
        } catch {
          // Unreachable by contract (`record()` never throws) — the
          // delivery path must never see an export throw.
        }
      });
      // WR-388: the wrapper reads `callerOnSloMiss` live off `this`,
      // never a captured snapshot — a revision swaps the caller
      // callback underneath while the `slo_missed` export keeps firing.
      this.onSloMiss = (info) => {
        this.callerOnSloMiss?.(info);
        try {
          exporter.record({
            eventType: "slo_missed",
            eventId: info.id,
            traceId: info.traceId,
            endpoint: info.endpoint,
            tenant: info.tenant,
            sloMs: info.sloMs,
            latencyMs: info.latencyMs,
            // WR-95: the dominant latency phase, when phase tracking is
            // enabled and a phase was measurable.
            dominantPhase: info.dominantPhase,
          });
        } catch {
          // Same contract as above: export never breaks the hook path.
        }
      };
      return exporter.current();
    }
    return this.otlpExporter.revise(patch);
  }

  /**
   * Move a dead-lettered item back into the queue with a fresh attempt
   * budget (attempts reset to 0, scheduled immediately when running).
   * Returns false when no dead-letter entry matches `id`. A replay that
   * fails (e.g. a sealed payload that no longer decrypts) leaves the entry
   * in the dead-letter list and rethrows, so the operator can inspect and
   * retry it again after fixing the cause.
   *
   * WR-135: when the queue's `replayApproval` option is set, this call
   * consumes a one-shot approval token (or takes the explicit
   * `bypassApproval` escape hatch) — a denied token throws
   * `ReplayApprovalError` instead of replaying.
   *
   * WR-149: also returns false (entry stays dead-lettered) when the
   * replay-idempotency guard suppresses the replay — the same (endpoint,
   * payload) was delivered after the entry was dead-lettered. Pass
   * `force: true` to replay anyway.
   */
  replayDeadLetter(id: string, opts: ReplayDeadLetterOpts = {}): boolean {
    // WR-149: replay-idempotency guard, checked before the approval
    // gate — a suppressed replay consumes no approval token and leaves
    // the entry dead-lettered for operator review. Returns false (the
    // entry stays in the list); an explicit `force` replays anyway and
    // fires `onReplayForced`.
    const guarded = this.deadLetter.find((e) => e.id === id);
    if (guarded !== undefined) {
      const deliveredAtMs = this.replayGuardDeliveredAfterMs(guarded);
      if (deliveredAtMs !== undefined) {
        const info = {
          id,
          endpoint: guarded.targetUrl,
          ...(guarded.tenantId !== undefined ? { tenant: guarded.tenantId } : {}),
          deadLetteredAt: guarded.deadLetteredAt,
          deliveredAt: new Date(deliveredAtMs).toISOString(),
        };
        if (opts.force === true) {
          this.onReplayForced?.(info);
        } else {
          this.onReplaySkipped?.(info);
          return false;
        }
      }
    }
    // WR-135: opt-in two-phase approval. The token check runs before the
    // entry is touched: an unknown id answers the same 404 as before
    // (the token is not consumed), while a denied token throws. Scope
    // binds to the live entry so an endpoint-scoped token still works on
    // a single replay of one of that endpoint's entries.
    if (this.replayApproval !== undefined && opts.bypassApproval !== true) {
      const entry = this.deadLetter.find((e) => e.id === id);
      if (entry === undefined) return false;
      const verdict = this.replayApproval.consume(opts.approvalToken, {
        endpoint: entry.targetUrl,
        ...(entry.tenantId !== undefined ? { tenant: entry.tenantId } : {}),
        ids: [id],
      });
      if (!verdict.ok) throw new ReplayApprovalError(verdict.reason);
    }
    // Claim the id for the whole synchronous run so the retention sweep
    // (WR-64) never purges the entry out from under an in-progress replay.
    this.claimReplay(id);
    try {
      const idx = this.deadLetter.findIndex((e) => e.id === id);
      if (idx < 0) return false;
      const [entry] = this.deadLetter.splice(idx, 1);
      try {
        this.requeueDeadLetter(entry);
      } catch (err) {
        // The entry was already removed from the list: put it back so a
        // failed replay never loses the dead letter.
        this.deadLetter.splice(Math.min(idx, this.deadLetter.length), 0, entry);
        throw err;
      }
      // WR-49: the re-queued item journaled its own `enqueue` inside
      // requeueDeadLetter; this line supersedes the `dead_letter` line.
      this.durable?.appendReplayed(id);
      this.compactDurable();
      return true;
    } finally {
      this.releaseReplay(id);
    }
  }

  /** Re-queue a dead-letter entry that has already been removed from the list. */
  private requeueDeadLetter(entry: DeadLetterEntry): void {
    const {
      attempts: _attempts,
      lastError: _lastError,
      deadLetteredAt: _ts,
      encryptedPayload: _encryptedPayload,
      payloadBytes: _payloadBytes,
      failoverEndpoint,
      // WR-76: a replay starts a fresh delivery cycle — drop the original
      // admission instant and stamp a new one below, exactly like the
      // WR-13 latency clock restart.
      enqueuedAt: _enqueuedAt,
      ...item
    } = entry;
    // WR-149: shared helper resolves the plaintext payload, decrypting
    // sealed entries (throws on undecryptable envelopes, like before).
    const payload = this.replayPayloadBytes(entry);
    // WR-39: replays re-enter through the logical endpoint so the next
    // dispatch resolves the *current* active target instead of pinning to
    // whatever standby served the dead-lettered attempt.
    const requeued = {
      ...item,
      payload,
      targetUrl: failoverEndpoint ?? item.targetUrl,
      attempt: 0,
      enqueuedAt: this.deadlineNow(),
    };
    // WR-49: journal before the in-memory mutation, like enqueueNow.
    this.durable?.appendEnqueue(requeued);
    this.queue.set(item.id, requeued);
    // WR-113: a replay starts a fresh delivery cycle, so it takes the
    // tail of the ordered line — not its original position.
    this.orderedTrackEnqueue(requeued.targetUrl, item.id);
    this.bumpPending(item.tenantId, requeued.targetUrl, 1);
    // A replay starts a fresh delivery cycle: restart the latency clock so
    // the sample measures the replayed attempt, not the original one.
    // WR-48: the replay keeps the dead letter's tenant, so the clock
    // restarts on the same tenant's tracker.
    this.latencyFor(item.tenantId)?.recordAccepted(item.id);
    // WR-677: same lifecycle event starts the changepoint clock.
    this.recordChangepointAccepted(item.id);
    // WR-166: same lifecycle event feeds the adaptive-timeout tracker.
    this.adaptiveTimeout?.recordAccepted(item.id);
    // WR-196: same lifecycle event feeds the adaptive-max-delay tracker.
    this.adaptiveMaxDelay?.recordAccepted(item.id);
    // WR-151: a replay is a fresh delivery cycle — start a new OTel trace
    // for it (the original trace already terminated at dead_letter).
    this.otelTracer?.intake(requeued);
    if (this.running) {
      this.schedule(item.id, 0);
    }
    this.compactDurable();
  }

  /**
   * Replay every dead-lettered item. Returns the number replayed.
   * WR-135: with the `replayApproval` option set this is a programmatic
   * replay, so it needs the explicit `bypassApproval` escape hatch — a
   * per-entry token cannot be shared across entries (one-shot).
   */
  replayAllDeadLetters(opts: { bypassApproval?: boolean } = {}): number {
    const ids = this.deadLetter.map((e) => e.id);
    let replayed = 0;
    for (const id of ids) {
      if (this.replayDeadLetter(id, opts)) replayed += 1;
    }
    return replayed;
  }

  /**
   * Run one dead-letter retention sweep immediately (WR-64): purge every
   * entry whose per-endpoint TTL has expired, skipping entries currently
   * claimed by a WR-23 batch replay or the WR-31 auto-replay. Each purge
   * is journaled (WR-49) and reported via `onDeadLetterPurged`. The
   * armed sweep timer calls this on its schedule; calling it directly is
   * safe and does not disturb the schedule. Returns
   * `{ purged: [], skipped: [] }` when retention is not configured.
   */
  purgeExpiredDeadLetters(): DeadLetterPurgeResult {
    return this.retentionSweeper?.sweepNow() ?? { purged: [], skipped: [] };
  }

  /**
   * The opt-in dead-letter retention sweeper, or `undefined` when no
   * `deadLetterRetention` option was configured.
   */
  getRetentionSweeper(): DeadLetterRetentionSweeper | undefined {
    return this.retentionSweeper;
  }

  /**
   * WR-315: revise the dead-letter retention TTL and/or sweep interval
   * at runtime (`retentionMs` / `sweepIntervalMs`, partial — omitted
   * fields keep their live values). The next scheduled sweep (or a
   * manual `purgeExpiredDeadLetters`) judges by the new TTL; entries
   * already purged never come back. An illegal patch throws `RangeError`
   * and the live values are untouched; an empty patch (or values equal
   * to the live ones) is a no-op.
   *
   * WR-449: when retention was never configured, the same call
   * *enables* it instead of throwing: the patch is validated with
   * the construction-time rules (`resolveRetentionTtl` — an empty,
   * non-object, or illegal patch is a `RangeError`), `retentionMs`
   * is mandatory (a sweeper with no TTL is inert, so there is
   * nothing to enable), `sweepIntervalMs` defaults to 60 s, and a
   * fresh sweeper is built with the same owner wiring as
   * construction. Dead-letter timestamps already exist,
   * so the TTL judges by age: entries already past it at enable
   * time are purged on the next sweep, the rest when they age out.
   * When the queue is already running the sweep schedule arms
   * immediately, otherwise it arms at the next `start()`. No
   * persistence: a restart returns to unconfigured — the enable is
   * live-only. Returns the live config.
   */
  setDeadLetterRetention(patch: DeadLetterRetentionRevision): DeadLetterRetentionSnapshot {
    if (this.retentionSweeper === undefined) {
      // WR-449: enable — the same patch guards as `retune`, then a
      // fresh sweeper from the construction resolver. `retentionMs`
      // is mandatory here (unlike WR-445, there is no meaningful
      // default TTL — an inert sweeper is nothing to enable).
      // Validation throws before anything is assigned, so an illegal
      // patch leaves the queue unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `deadLetterRetention revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (Object.keys(patch).length === 0) {
        throw new RangeError("deadLetterRetention revision must not be empty");
      }
      if (patch.retentionMs === undefined) {
        throw new RangeError("deadLetterRetention revision must set retentionMs to enable retention");
      }
      // The constructor re-validates every value through
      // `resolveRetentionTtl` (a null TTL inside a record, a
      // non-finite number, or an illegal interval throws RangeError
      // there, before anything is assigned), so this narrowing cast
      // is safe: only values the constructor itself accepts ever
      // reach the sweeper.
      this.retentionSweeper = new DeadLetterRetentionSweeper({
        ...patch,
        retentionMs: patch.retentionMs as number | Record<string, number>,
        owner: this.retentionOwner(),
      });
      if (this.running) {
        // The queue is already started: arm the sweep schedule now —
        // otherwise the first sweep would wait for the next start().
        this.retentionSweeper.start();
      }
      return this.retentionSweeper.current();
    }
    return this.retentionSweeper.retune(patch);
  }

  /**
   * WR-315: live dead-letter retention snapshot (the live TTL and sweep
   * interval). `undefined` when retention was never configured.
   */
  getDeadLetterRetention(): DeadLetterRetentionSnapshot | undefined {
    return this.retentionSweeper?.current();
  }

  /**
   * Run one stale-endpoint sweep immediately (WR-100): auto-pause every
   * known endpoint idle for at least the configured `staleAfterDays`
   * with nothing pending, skipping already-paused endpoints. The armed
   * sweep timer calls this on its schedule; calling it directly is safe
   * and does not disturb the schedule. Returns `{ paused: [] }` when
   * stale-endpoint auto-pause is not configured.
   */
  sweepStaleEndpoints(): StalePauseSweepResult {
    return this.stalePauser?.sweepNow() ?? { paused: [] };
  }

  /**
   * Run one adaptive weight-tuning round immediately (WR-201): retune
   * every weighted endpoint whose targets' smoothed WR-179 scores have
   * drifted past the hysteresis. The armed sweep timer calls this on
   * its schedule; calling it directly is safe and does not disturb the
   * schedule. Returns `[]` when weight tuning is not configured.
   */
  retuneWeightedTargets(): WeightsRetunedInfo[] {
    return this.weightTuneSweeper?.sweepNow() ?? [];
  }

  /**
   * The opt-in weight-tuning sweeper, or `undefined` when no
   * `weightTuning` option was configured.
   */
  getWeightTuneSweeper(): WeightTuneSweeper | undefined {
    return this.weightTuneSweeper;
  }

  /**
   * The opt-in stale-endpoint auto-pause sweeper, or `undefined` when
   * no `stalePause` option was configured.
   */
  getStalePauseSweeper(): StalePauseSweeper | undefined {
    return this.stalePauser;
  }

  /**
   * WR-378: revise the live stale-pause knobs (partial — omitted
   * fields keep their live values). Takes effect on the next
   * `sweepNow()`: a tightened `staleAfterDays` pauses endpoints
   * already past the new threshold on the next sweep, a widened one
   * leaves them unpaused, and an already-paused endpoint is never
   * resumed by a revision — resuming still goes through the ordinary
   * `resumeEndpoint` path. Revising `sweepIntervalMs` while the
   * sweeper is started clears the pending timer and re-arms
   * immediately at the new interval; while stopped, the new interval
   * applies at the next `start()`. Idle baselines are never
   * recomputed. An illegal patch throws `RangeError` and the live
   * values are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op.
   *
   * WR-445: when the sweeper was never configured, the same call
   * *enables* it instead of throwing: the patch is validated with
   * the construction-time rules (an empty or non-object patch is a
   * `RangeError`, same as `retune`), missing fields take the
   * construction defaults (30 days / 60 s), and a fresh sweeper is
   * built on the queue's clock with the same owner wiring as
   * construction. Activity stamping switches on at the enable, so
   * the state starts empty — endpoints seen before the enable have
   * no baseline and are never evaluated retroactively; an endpoint
   * first seen after the enable pauses on the next sweep once past
   * the threshold. When the queue is already running the sweep
   * schedule arms immediately, otherwise it arms at the next
   * `start()`. No persistence: a restart returns to unconfigured —
   * the enable is live-only. Returns the live config.
   */
  reviseStalePause(patch: StalePauseRevision): StalePauseConfig {
    if (this.stalePauser === undefined) {
      // WR-445: enable — the same patch guards as `retune`, then a
      // fresh sweeper from the construction resolver (missing fields
      // take the defaults, `now` is the queue's shared clock).
      // Validation throws before anything is assigned, so an illegal
      // patch leaves the queue unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`stalePause revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (Object.keys(patch).length === 0) {
        throw new RangeError("stalePause revision must not be empty");
      }
      this.stalePauser = new StalePauseSweeper({
        ...patch,
        owner: this.stalePauseOwner(),
        now: this.stalePauseNow,
      });
      this.stalePauseEnabled = true;
      if (this.running) {
        // The queue is already started: arm the sweep schedule now —
        // otherwise the first sweep would wait for the next start().
        this.stalePauser.start();
      }
      return this.stalePauser.config();
    }
    return this.stalePauser.retune(patch);
  }

  /**
   * WR-378: the live two-knob stale-pause config, or `undefined` when
   * the feature is off. A snapshot — mutating the returned object
   * never moves the sweeper.
   */
  getStalePauseConfig(): StalePauseConfig | undefined {
    return this.stalePauser?.config();
  }

  /**
   * Stale-endpoint observability snapshot (WR-100): one row per known
   * endpoint — current idle days (from the last successful delivery,
   * first sighting, or last resume), pending count, pause state, and
   * cumulative auto-pauses. Empty when the feature is off. The idle
   * clock restarts on every successful delivery and every resume, so a
   * row's `idleDays` is always "days since the endpoint last proved it
   * is alive".
   */
  getStalePauseStats(): StalePauseStatsRow[] {
    if (this.stalePauser === undefined) return [];
    const nowMs = this.stalePauseNow();
    const rows: StalePauseStatsRow[] = [];
    for (const [endpoint, a] of this.endpointActivity) {
      const baseline = a.lastSuccessAt ?? a.firstSeenAt;
      rows.push({
        endpoint,
        idleDays: Math.floor(Math.max(0, nowMs - baseline) / MS_PER_DAY),
        ...(a.lastSuccessAt !== undefined
          ? { lastSuccessfulDeliveryAt: new Date(a.lastSuccessAt).toISOString() }
          : {}),
        pending: this.pendingForEndpoint(endpoint),
        paused: this.pausedEndpoints.has(endpoint),
        autoPauses: this.autoPauseCounts.get(endpoint) ?? 0,
      });
    }
    return rows;
  }

  /**
   * Dead-letter observability snapshot: live entry count, entries
   * auto-purged by the retention sweep since construction, entries held
   * back by the WR-68 replay egress throttle (cumulative), and live
   * entries per logical endpoint (first-seen order). Served over HTTP
   * as `GET /dead-letter/stats`.
   */
  getDeadLetterStats(): DeadLetterStats {
    const byEndpoint = new Map<string, number>();
    const byTenantEndpoint = new Map<string, { tenant?: string; endpoint: string; count: number }>();
    for (const e of this.deadLetter) {
      const endpoint = e.failoverEndpoint ?? e.targetUrl;
      byEndpoint.set(endpoint, (byEndpoint.get(endpoint) ?? 0) + 1);
      // WR-86: the key separates tenants, so one tenant's dead letters can
      // never leak into another tenant's count. `\n` cannot appear in a
      // tenant id (WR-48 charset) or a URL, matching `tenantScopeKey`.
      const key = e.tenantId === undefined ? endpoint : `${e.tenantId}\n${endpoint}`;
      const row = byTenantEndpoint.get(key);
      if (row) row.count += 1;
      else
        byTenantEndpoint.set(key, {
          ...(e.tenantId !== undefined ? { tenant: e.tenantId } : {}),
          endpoint,
          count: 1,
        });
    }
    return {
      total: this.deadLetter.length,
      purged: this.deadLetterPurged,
      throttled: this.replayEgressThrottled,
      byEndpoint: [...byEndpoint].map(([endpoint, count]) => ({ endpoint, count })),
      byTenantEndpoint: [...byTenantEndpoint.values()],
    };
  }

  /**
   * WR-175: dead-letter entries clustered by `(endpoint,
   * failure_class, normalized error signature)` — count-descending,
   * capped at `top` clusters. Served over HTTP as
   * `GET /dead-letter/clusters`.
   */
  getDeadLetterClusters(top = 50): DeadLetterCluster[] {
    return topClusters(clusterDeadLetters(this.getDeadLetter()), top);
  }

  /**
   * The opt-in WR-68 replay egress gate, or `undefined` when no
   * `replayEgress` option was configured.
   */
  getReplayEgressGate(): ReplayEgressGate | undefined {
    return this.replayEgress;
  }

  /**
   * WR-345: revise the live dead-letter replay egress rate (partial —
   * omitted fields keep their live values). Takes effect on the next
   * `take()` inside `replayDeadLetters`: tightening clamps every
   * endpoint's bucket balance on the next read, loosening adds no
   * tokens. Entries already replayed are unaffected, the cumulative
   * `throttled` counter is never reset, and the single-id
   * `replayDeadLetter(id)` escape hatch stays ungated. An illegal
   * patch throws `RangeError` and the live value is untouched; an
   * empty patch is a `RangeError`; revising to the live value is a
   * no-op.
   *
   * WR-446: when replay egress was never configured, the same call
   * *enables* it instead of throwing: the patch must set
   * `replaysPerSecond` (an empty patch is a `RangeError`, exactly as
   * on the configured path — a single-knob feature has no partial
   * patch to resolve against defaults), the rate is validated with
   * the construction-time rules, and a fresh gate is installed. The
   * gate starts with empty buckets — a new endpoint's first bucket
   * still starts full at the new rate on first `take()`, exactly as
   * at construction — and replays admitted before the enable stay
   * admitted: the enable never retroactively throttles. The clock is
   * `Date.now`: the feature was never configured, so no injected
   * clock exists to reuse (WR-443 precedent). No persistence: a
   * restart returns to unconfigured — the enable is live-only.
   * Returns the live config.
   */
  reviseReplayEgress(patch: ReplayEgressRevision): ReplayEgressConfig {
    if (this.replayEgress === undefined) {
      // WR-446: enable — validate with the construction-time rules,
      // then install a fresh gate. Validation throws before anything
      // is assigned, so an illegal patch leaves the queue unconfigured.
      // `retune`'s own guards are mirrored here (non-object and empty
      // patches are `RangeError`) because the enable path cannot
      // delegate to it — there is no gate to retune yet.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`replayEgress revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (patch.replaysPerSecond === undefined) {
        throw new RangeError("replayEgress revision must set replaysPerSecond");
      }
      this.replayEgress = new ReplayEgressGate({ replaysPerSecond: patch.replaysPerSecond });
      return this.replayEgress.config();
    }
    return this.replayEgress.retune(patch);
  }

  /**
   * WR-345: live replay egress rate — the single shared per-second
   * budget. `undefined` when the feature was never configured. Reads
   * the live values, so a runtime revision is visible immediately.
   */
  getReplayEgressConfig(): ReplayEgressConfig | undefined {
    if (this.replayEgress === undefined) return undefined;
    return this.replayEgress.config();
  }

  /**
   * WR-135: the opt-in two-phase replay approval store, or `undefined`
   * when no `replayApproval` option was configured. The operator
   * `POST /dead-letter/replay/approve-request` endpoint issues tokens
   * from this store.
   */
  getReplayApprovalStore(): ReplayApprovalStore | undefined {
    return this.replayApproval;
  }

  /**
   * WR-135: issue a one-shot replay approval token bound to `scope`, or
   * `undefined` when the `replayApproval` option was not configured.
   * The token is spent by the next non-dry-run `replayDeadLetters` /
   * `replayDeadLetter` call whose execution fits inside `scope`.
   */
  issueReplayApprovalToken(scope: ReplayApprovalScope): { approvalToken: string; expiresAt: number } | undefined {
    return this.replayApproval?.issue(scope);
  }

  /**
   * Remove a dead-letter entry for retention purging (WR-64). Journaled
   * (WR-49: the `purged` line supersedes the `dead_letter` line, so a
   * restarted process never resurrects the entry) and counted toward
   * `getDeadLetterStats().purged`. Returns the removed entry, or
   * `undefined` when the id is already gone.
   */
  private removeDeadLetterEntry(id: string): DeadLetterEntry | undefined {
    const idx = this.deadLetter.findIndex((e) => e.id === id);
    if (idx < 0) return undefined;
    const [entry] = this.deadLetter.splice(idx, 1);
    this.durable?.appendPurged(id);
    this.deadLetterPurged += 1;
    this.compactDurable();
    return entry;
  }

  /** Dead-letter entries matching `filter`, in dead-letter order. */
  private matchDeadLetters(filter: DeadLetterReplayFilter): DeadLetterEntry[] {
    const ids = filter.ids !== undefined ? new Set(filter.ids) : undefined;
    return this.deadLetter.filter(
      (e) =>
        // WR-39: an entry dead-lettered on a failover standby also matches
        // its logical endpoint, so operators filter by the endpoint they
        // configured, not the physical target that happened to serve it.
        (filter.endpoint === undefined ||
          e.targetUrl === filter.endpoint ||
          e.failoverEndpoint === filter.endpoint) &&
        // WR-86: exact tenant match. Omitting `tenant` keeps the
        // pre-tenant behavior — every tenant's entries are eligible.
        (filter.tenant === undefined || e.tenantId === filter.tenant) &&
        (ids === undefined || ids.has(e.id))
    );
  }

  /**
   * Batch replay of dead letters with a dry-run preview mode.
   *
   * With `dryRun: true` this returns the dead letters the filter would pick
   * up as metadata-only previews — no side effects: nothing is re-queued,
   * nothing is audited, and payloads are never touched (let alone
   * decrypted). Use it in a payment-reconciliation review before committing
   * to a real replay.
   *
   * A real replay processes the matched entries grouped by endpoint (each
   * endpoint's backlog together, in dead-letter order) and replays them
   * with a fresh attempt budget, like {@link RetryQueue.replayDeadLetter}.
   * Every entry is replayed independently: one failure cannot stop or roll
   * back the others — failures stay in the dead-letter list and are
   * reported in `failed` with their error.
   *
   * WR-135: when the queue's `replayApproval` option is set, a real replay
   * consumes one one-shot approval token for the whole batch (or takes the
   * explicit `bypassApproval` escape hatch) — a denied token throws
   * `ReplayApprovalError` before anything is re-queued. Dry runs never
   * need approval.
   */
  replayDeadLetters(
    filter: DeadLetterReplayFilter,
    opts: { dryRun: true }
  ): DeadLetterReplayPreview[];
  replayDeadLetters(
    filter?: DeadLetterReplayFilter,
    opts?: Omit<DeadLetterBatchReplayOpts, "dryRun"> & { dryRun?: false }
  ): DeadLetterBatchReplayResult;
  replayDeadLetters(
    filter: DeadLetterReplayFilter = {},
    opts: DeadLetterBatchReplayOpts = {}
  ): DeadLetterReplayPreview[] | DeadLetterBatchReplayResult {
    if (opts.dryRun === true) {
      return this.matchDeadLetters(filter).map((e) => {
        // WR-149: preview whether the guard would suppress this entry.
        // A dry run never touches payloads, so an undecryptable sealed
        // entry previews as replayable (the real replay would fail with
        // a decrypt error instead) — the preview stays metadata-only.
        let willSkip = false;
        try {
          willSkip = opts.force !== true && this.replayGuardDeliveredAfterMs(e) !== undefined;
        } catch {
          willSkip = false;
        }
        return {
          id: e.id,
          endpoint: e.targetUrl,
          ...(e.tenantId !== undefined ? { tenant: e.tenantId } : {}),
          attempts: e.attempts,
          lastError: e.lastError,
          deadLetteredAt: e.deadLetteredAt,
          payloadBytes: e.payloadBytes,
          ...(willSkip ? { will_skip: true as const } : {}),
        };
      });
    }
    // WR-135: one-shot approval for the whole batch, consumed before any
    // entry is touched — a denial replays nothing. The per-entry calls
    // below ride this same approval (they are one execution, not one
    // token each), hence the explicit bypass on the inner calls.
    if (this.replayApproval !== undefined && opts.bypassApproval !== true) {
      const verdict = this.replayApproval.consume(opts.approvalToken, {
        ...(filter.endpoint !== undefined ? { endpoint: filter.endpoint } : {}),
        ...(filter.tenant !== undefined ? { tenant: filter.tenant } : {}),
        ...(filter.ids !== undefined ? { ids: filter.ids } : {}),
      });
      if (!verdict.ok) throw new ReplayApprovalError(verdict.reason);
    }
    // WR-64: claim every matched id for the whole batch so the retention
    // sweep skips them — the sweep can never interleave inside this
    // synchronous loop, but the claim is what a reentrant caller (e.g. a
    // decrypt hook that sweeps mid-batch) observes. The WR-31 auto-replay
    // runs through this same method, so its rounds are covered too.
    const matched = this.matchDeadLetters(filter);
    for (const entry of matched) this.claimReplay(entry.id);
    try {
      // Group by endpoint (first-seen order): each endpoint's backlog is
      // replayed together so the downstream pressure stays grouped instead
      // of interleaved across endpoints.
      const groups = new Map<string, DeadLetterEntry[]>();
      for (const entry of matched) {
        const group = groups.get(entry.targetUrl);
        if (group) group.push(entry);
        else groups.set(entry.targetUrl, [entry]);
      }
      const replayed: string[] = [];
      const failed: DeadLetterReplayFailure[] = [];
      const throttled: string[] = [];
      const skipped: string[] = [];
      const seen = new Set<string>();
      for (const entries of groups.values()) {
        for (const entry of entries) {
          seen.add(entry.id);
          // WR-149: collect guard-suppressed entries here so the batch
          // reports them as `skipped`, not `failed`. A suppressed entry
          // stays dead-lettered (audited as `replay_skipped_delivered`
          // via the hook); `force` skips this pre-check and rides the
          // inner per-entry call instead (which fires `replay_forced`
          // once). A decrypt failure lands in `failed` like any replay
          // failure.
          if (opts.force !== true) {
            try {
              const deliveredAtMs = this.replayGuardDeliveredAfterMs(entry);
              if (deliveredAtMs !== undefined) {
                skipped.push(entry.id);
                this.onReplaySkipped?.({
                  id: entry.id,
                  endpoint: entry.targetUrl,
                  ...(entry.tenantId !== undefined ? { tenant: entry.tenantId } : {}),
                  deadLetteredAt: entry.deadLetteredAt,
                  deliveredAt: new Date(deliveredAtMs).toISOString(),
                });
                continue;
              }
            } catch (err) {
              failed.push({ id: entry.id, error: err instanceof Error ? err.message : String(err) });
              continue;
            }
          }
          // WR-68: the shared egress gate throttles re-queue admission.
          // The bucket is keyed by the *logical* endpoint the entry will
          // be re-queued on (`failoverEndpoint ?? targetUrl` — the same
          // key `getDeadLetterStats` groups by), so a standby failover
          // does not buy extra budget. A held-back entry stays in the
          // dead-letter list — nothing is dropped, FIFO order is
          // preserved — and the next replay call picks it up. The gate is
          // orthogonal to breaker/quota/weighted/limiter: it only paces
          // re-queue admission, never the delivery path.
          const egressEndpoint = entry.failoverEndpoint ?? entry.targetUrl;
          if (this.replayEgress && !this.replayEgress.take(egressEndpoint)) {
            throttled.push(entry.id);
            this.replayEgressThrottled += 1;
            continue;
          }
          try {
            // WR-135: the batch already consumed the approval token above
            // (or took the explicit bypass) — the per-entry calls are one
            // execution, not one token each. WR-149: `force` rides along
            // so the inner call fires `replay_forced` for entries the
            // pre-check above skipped over.
            if (this.replayDeadLetter(entry.id, { bypassApproval: true, force: opts.force })) {
              replayed.push(entry.id);
            } else {
              failed.push({ id: entry.id, error: "dead-letter entry no longer present" });
            }
          } catch (err) {
            failed.push({ id: entry.id, error: err instanceof Error ? err.message : String(err) });
          }
        }
      }
      // Like the single-item endpoint (which 404s on an unknown id), report
      // requested ids that match nothing instead of silently ignoring them —
      // a typo in `ids` should be visible, not invisible.
      if (filter.ids !== undefined) {
        for (const id of filter.ids) {
          if (!seen.has(id)) failed.push({ id, error: "unknown dead-letter id" });
        }
      }
      return { replayed, failed, throttled, skipped };
    } finally {
      for (const entry of matched) this.releaseReplay(entry.id);
    }
  }

  enqueue(item: RetryItem): void {
    if (this.queue.has(item.id) || this.batcher?.has(item.id) || this.scheduler.has(item.id)) {
      throw new Error(`Duplicate item id: ${item.id}`);
    }
    // Mint the trace ID up front so even batch-buffered items (which skip
    // `enqueueNow` until flush) carry one, and `flushBatch` can correlate
    // the merged delivery back to its members.
    const traced: RetryItem = { ...item, traceId: item.traceId ?? newTraceId() };
    // WR-57: a future deliver_at parks the item in the delay queue instead
    // of entering the normal path — no batching (a batch window would blur
    // the per-event deliver_at), no attempt counting, and no budget, quota,
    // or circuit consumption until the instant arrives. A past-due value
    // falls through to the normal path below.
    if (traced.deliverAt !== undefined && traced.deliverAt > this.scheduledNow()) {
      // WR-133: journal before the in-memory mutation — a crash between
      // the two can only cause a redelivery (at-least-once), never a loss.
      this.scheduledJournal?.appendPark(traced);
      this.scheduler.park(traced);
      this.scheduledJournal?.maybeCompact();
      return;
    }
    // The urgent lane is never batched: an urgent delivery must go out
    // immediately, not wait for a batch window. WR-106 quorum members
    // are never batched either: a batch merge rewrites the item id
    // (`newBatchId`), which would destroy the member's ack attribution —
    // the quorum set maps member ids to (fanout, target), and a merged
    // batch carries neither.
    if (this.batcher && traced.priority !== "urgent" && !this.quorum?.isMemberId(traced.id)) {
      this.batcher.add(traced);
      return;
    }
    this.enqueueNow(traced);
  }

  /**
   * WR-106: whether `targetUrl` has a quorum fan-out configured. The
   * server consults this at admission to decide between `enqueue()` and
   * `enqueueFanout()`.
   */
  hasQuorumConfig(targetUrl: string): boolean {
    return this.quorum?.hasConfig(targetUrl) ?? false;
  }

  /**
   * WR-106: admit one event for a quorum-configured endpoint — one member
   * item per target, each riding the queue's normal machinery (backoff /
   * urgent lane / circuit / quota / retry budget / dead-letter) as its own
   * delivery. Returns the fan-out id (the admitted item's id). Throws
   * when the endpoint has no quorum config or the id is already live.
   */
  enqueueFanout(item: RetryItem): string {
    if (this.quorum === undefined || !this.quorum.hasConfig(item.targetUrl)) {
      throw new Error(`no quorum fan-out configured for ${item.targetUrl}`);
    }
    return this.quorum.dispatch(item, (member) => this.enqueue(member));
  }

  /**
   * WR-57: the delay queue hands due items back. Each enters the normal
   * path via `enqueueNow` — the accepted→delivered latency clock starts
   * here (the parking delay is by design, not lateness, exactly like the
   * WR-09 batch window), attempt counting starts at the first *actual*
   * dispatch, and retry / dead-letter / circuit / quota / budget plus the
   * SSE delivery-event stream all apply from here.
   *
   * WR-80: items carrying `scheduleId` are cron occurrences — each is
   * audited as `scheduled_fired` (via `onScheduledFired`) before entering
   * the normal path, with the *next* cycle's fire instant attached.
   */
  private releaseScheduled(items: RetryItem[]): void {
    for (const item of items) {
      if (item.scheduleId !== undefined) {
        this.onScheduledFired?.({
          event: "scheduled_fired",
          scheduleId: item.scheduleId,
          id: item.id,
          traceId: item.traceId as string,
          targetUrl: item.targetUrl,
          ...(item.tenantId !== undefined ? { tenant: item.tenantId } : {}),
          ...(item.priority !== undefined ? { priority: item.priority } : {}),
          nextAt: this.scheduler.nextFireAt(item.scheduleId) ?? 0,
        });
      }
      this.enqueueNow(item);
      // WR-133: the `fired` line is written *after* the item entered the
      // normal path — a crash in between leaves the `park` line live and
      // recovery re-parks (at-least-once) instead of losing the delivery.
      // Cron occurrences (WR-80) were never journaled, so only one-shot
      // items (no `scheduleId`) write here.
      if (item.scheduleId === undefined) {
        this.scheduledJournal?.appendFired(item.id);
        this.scheduledJournal?.maybeCompact();
      }
    }
  }

  /**
   * Cancel a parked deliver_at delivery (WR-57): the item is dropped from
   * the delay queue and will never be delivered. Returns `true` on a real
   * cancellation, `false` for an unknown id — including ids that already
   * fired or were never scheduled.
   */
  cancelScheduled(id: string): boolean {
    // WR-133: journal the tombstone before the in-memory cancel — a crash
    // between the two can only cause a redelivery, never a loss.
    if (this.scheduledJournal !== undefined && this.scheduler.has(id)) {
      this.scheduledJournal.appendCancel(id);
    }
    const canceled = this.scheduler.cancel(id);
    this.scheduledJournal?.maybeCompact();
    return canceled;
  }

  /** True when `id` is currently parked in the deliver_at delay queue (WR-57). */
  isScheduled(id: string): boolean {
    return this.scheduler.has(id);
  }

  /**
   * Pending scheduled deliveries (WR-57), earliest deliver_at first:
   * operator metadata only (id, targetUrl, deliverAt, traceId, tenant,
   * priority) — the payload is never exposed.
   */
  getScheduled(): ScheduledDeliveryInfo[] {
    return this.scheduler.list();
  }

  /**
   * Scheduled-delivery counters (WR-57): currently parked (`pending`) plus
   * cumulative parked / released-due / canceled; WR-80 adds `recurring`
   * (registered cron schedules) and `fired` (cumulative occurrences).
   */
  getScheduledStats(): ScheduledStats {
    return this.scheduler.stats();
  }

  /**
   * WR-185: whether the per-endpoint delivery watermark is enabled
   * (`watermarkDir` set at construction). The operator `GET /watermarks`
   * route 404s when this is false (fail-closed, without leaking
   * anything).
   */
  isWatermarkEnabled(): boolean {
    return this.watermark !== undefined;
  }

  /**
   * WR-185: per-endpoint delivery-watermark snapshot — one row per
   * endpoint with `{ endpoint, ingressSeq, watermark, lag }`, where
   * `lag = ingressSeq - watermark` is the number of admissions the
   * downstream has not yet confirmed. Empty when the watermark is
   * disabled.
   */
  getWatermarkStats(): WatermarkEndpointStats[] {
    return this.watermark?.getWatermarkStats() ?? [];
  }

  /**
   * WR-80: register a recurring cron schedule. `template.id` becomes the
   * schedule id (unique across queued and scheduled ids); every cycle
   * generates one fresh delivery (`<id>#<n>`, fresh traceId) into the
   * normal path. Returns the schedule id. Throws `RangeError` on an
   * invalid cron expression, `Error` on a duplicate id.
   */
  addRecurringDelivery(template: RetryItem, cronExpression: string): string {
    if (this.queue.has(template.id)) {
      throw new Error(`Duplicate item id: ${template.id}`);
    }
    return this.scheduler.addRecurring(template, cronExpression);
  }

  /**
   * WR-80: pause a recurring schedule — no further occurrences until
   * {@link resumeSchedule}. Already-generated deliveries are unaffected.
   * Returns `false` for an unknown schedule id.
   */
  pauseSchedule(id: string): boolean {
    return this.scheduler.pauseSchedule(id);
  }

  /**
   * WR-80: resume a paused schedule; the next occurrence is computed from
   * now (missed cycles are skipped, never backfilled). Returns `false`
   * for an unknown schedule id.
   */
  resumeSchedule(id: string): boolean {
    return this.scheduler.resumeSchedule(id);
  }

  /** WR-80: next fire instant of a recurring schedule, or `undefined` when unknown/paused. */
  nextScheduleFire(id: string): number | undefined {
    return this.scheduler.nextFireAt(id);
  }

  private enqueueNow(item: RetryItem): void {
    if (this.queue.has(item.id)) {
      throw new Error(`Duplicate item id: ${item.id}`);
    }
    // A defensive second mint: items enqueued through paths that skip
    // `enqueue()` (replayed dead letters keep their original traceId via
    // spread, flushed batches arrive here already traced) still land with a
    // trace ID rather than an undefined one.
    // WR-76: stamp the queue-admission instant — the start of the
    // end-to-end delivery deadline clock. A caller-supplied `enqueuedAt`
    // is honored (hand-built items, deterministic tests); batch-window
    // and deliver_at parking end here, so by-design holds before this
    // point never count against the deadline.
    const stored = {
      ...item,
      traceId: item.traceId ?? newTraceId(),
      attempt: 0,
      enqueuedAt: item.enqueuedAt ?? this.deadlineNow(),
    };
    // WR-185: stamp the endpoint's next ingress seq at queue admission —
    // inbound receive order for normal admissions (batch-window and
    // deliver_at parking end here, so a merged/flushed item takes its
    // seq at flush). A caller-supplied `ingressSeq` is honored (dead-letter
    // replays keep their original seq via spread, so a redelivered item
    // never consumes a second seq). Unset when the watermark is
    // disabled: the spread above leaves `ingressSeq` untouched.
    if (this.watermark !== undefined && stored.ingressSeq === undefined) {
      stored.ingressSeq = this.watermark.assign(stored.targetUrl);
    }
    // WR-49: journal before the in-memory mutation — a crash between the
    // two redelivers (at-least-once), never loses.
    this.durable?.appendEnqueue(stored);
    this.queue.set(item.id, stored);
    // WR-113: take the tail position on the endpoint's ordered line.
    this.orderedTrackEnqueue(stored.targetUrl, item.id);
    // Start the latency clock only after the item is really queued — a
    // duplicate-id throw must not leave a stale pending record behind.
    // (Batched items start their clock at flush time, when the merged item
    // is queued: the batching delay is by design, not lateness.)
    // WR-48: per-tenant tracker.
    this.latencyFor(item.tenantId)?.recordAccepted(item.id);
    // WR-677: same lifecycle event starts the changepoint clock.
    this.recordChangepointAccepted(item.id);
    // WR-166: same lifecycle event feeds the adaptive-timeout tracker.
    this.adaptiveTimeout?.recordAccepted(item.id);
    // WR-196: same lifecycle event feeds the adaptive-max-delay tracker.
    this.adaptiveMaxDelay?.recordAccepted(item.id);
    // WR-71: the backlog changed — feed the SLO-risk predictor.
    this.bumpPending(item.tenantId, stored.targetUrl, 1);
    // WR-100: first-sighting stamp for the stale-endpoint sweep.
    this.recordEndpointSeen(stored.targetUrl);
    this.evaluateSloRisk(item.tenantId, stored.targetUrl);
    // WR-151: start the delivery's OTel trace here — when the item
    // becomes a live delivery — not in `enqueue()`. Batch-window and
    // deliver_at parking end here (like the latency clock: the hold is
    // by design, not lateness), and flushed batches arrive as their own
    // item. Head-based sampling happens inside; a no-op when the option
    // is unset or the delivery is unsampled.
    this.otelTracer?.intake(stored);
    if (this.running) {
      this.schedule(item.id, 0);
    }
    this.compactDurable();
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    for (const id of this.queue.keys()) {
      // WR-50: already-parked items keep their recorded next-dispatch
      // time across the restart instead of being re-parked as due-now.
      if (this.parked.has(id)) continue;
      // WR-49: items restored from the journal resume with their
      // remaining backoff (nextAt - now, floored at 0) instead of firing
      // immediately; everything else schedules at once, as before.
      const nextAt = this.restoredNextAt.get(id);
      this.schedule(id, nextAt === undefined ? 0 : Math.max(0, nextAt - this.durableNow()));
    }
    this.restoredNextAt.clear();
    // Opt-in only: undefined when `autoReplay` was never configured, and
    // a no-op when constructed with `enabled: false`.
    this.autoReplayer?.start();
    // Opt-in only: undefined when `deadLetterRetention` was never
    // configured, and a no-op when no TTL is set.
    this.retentionSweeper?.start();
    // WR-100: opt-in only — undefined when `stalePause` was never
    // configured.
    this.stalePauser?.start();
    // Opt-in only: undefined when `probe` was never configured.
    this.prober?.start();
    // WR-201: opt-in only — undefined when `weightTuning` was never configured.
    this.weightTuneSweeper?.start();
    // WR-83: opt-in only — re-arm a pending OTLP export retry timer
    // (cleared by `stop()`) when records are still buffered.
    this.otlpExporter?.resume();
    // WR-151: opt-in only — same for the trace export retry timer.
    this.otelTracer?.resume();
    // WR-57: arm the deliver_at delay queue — parked items whose instant
    // already passed while stopped fire immediately (past-due semantics).
    this.scheduler.arm();
  }

  stop(): void {
    this.autoReplayer?.stop();
    this.retentionSweeper?.stop();
    // WR-100: no staleness sweeps while stopped — a stopped relay's
    // endpoints must not be auto-paused for not delivering.
    this.stalePauser?.stop();
    this.prober?.stop();
    this.callbacker?.stop();
    this.escalation?.stop();
    // WR-201: no retune rounds while stopped.
    this.weightTuneSweeper?.stop();
    // WR-83: opt-in only — clear the export retry timer and kick off one
    // best-effort flush (fire-and-forget; `stop()` is synchronous).
    this.otlpExporter?.stop();
    // WR-151: opt-in only — clear the trace export timer.
    this.otelTracer?.stop();
    // WR-57: disarm the delay-queue timer but keep the heap — parked items
    // stay parked with their absolute deliver_at; the next start() re-arms.
    this.scheduler.disarm();
    this.running = false;
    for (const [id, s] of this.timers) {
      this.clearTimer(s.handle);
      this.timers.delete(id);
    }
    // No timer is armed anymore, so no fire-time is meaningful either.
    // Parked (WR-50) items stay parked: the next start() reschedules
    // everything in the queue, pause-aware.
    this.armedNextAt.clear();
    // WR-51: wake global-gate waiters — with the queue stopped their
    // liveness check bails them out instead of dispatching, so a stop
    // never leaves a deliver parked on the gate across a restart.
    this.globalGate.releaseWaiters();
    // WR-167: same for rate-gate waiters — the head timer is cleared and
    // woken waiters bail out on the liveness check, consuming no token.
    this.globalRateLimiter?.releaseWaiters();
    // WR-140: same for every tenant's gate waiters.
    this.tenantGates.releaseWaiters();
    // WR-312: same for every tenant's bulkhead waiters — woken waiters
    // bail out on the post-acquire liveness check, so a stop never
    // leaves a deliver parked on a bulkhead across a restart.
    for (const bulkheads of this.bulkheads.values()) bulkheads.releaseWaiters();
    // The timers are gone, so no retry fire-time is armed anymore; the
    // next start() (or a restart, via the journaled enqueue lines)
    // schedules fresh.
    this.durablePendingRetry.clear();
    // A batch window is not a delivery: flush pending batches into the queue
    // so accepted events are never silently dropped by a stop. They stay
    // queued (unscheduled) until the next start(), like backoff-waiting
    // items.
    this.batcher?.flushAll();
  }

  /**
   * Graceful shutdown: stop scheduling new attempts, then wait for the
   * deliveries already in flight to settle. Items still waiting on a backoff
   * timer are dropped (they were never delivered); the caller is expected to
   * exit the process afterwards.
   *
   * @param timeoutMs maximum time to wait for in-flight deliveries.
   * @returns `true` when every in-flight delivery settled within the timeout,
   * `false` on timeout — in which case the caller should force-exit so a hung
   * downstream cannot pin the process forever.
   */
  async shutdown(timeoutMs = 30_000): Promise<boolean> {
    // Buffered batches were accepted (202) but never queued: flush them now
    // and give each merged batch one immediate delivery attempt, so a
    // deploy landing inside a batch window does not silently strand them.
    // A forced attempt that needs to reschedule (retry, quota/circuit park)
    // stays queued instead — `schedule()` is a no-op once the queue is
    // stopped — the same contract as backoff-waiting items.
    const batchIds: string[] = [];
    if (this.batcher && this.batcher.bufferedCount() > 0) {
      const before = new Set(this.queue.keys());
      this.batcher.flushAll();
      for (const id of this.queue.keys()) {
        if (!before.has(id)) batchIds.push(id);
      }
    }
    // An auto-replay timer must not fire mid-shutdown: a round would
    // re-queue dead letters the operator expected to stay parked. The
    // timer is unref'd anyway; this is about not doing work, not process
    // lifetime.
    this.autoReplayer?.stop();
    // Same for the retention sweep: no purges mid-shutdown — an entry
    // whose TTL expired during the drain window stays visible for the
    // operator's post-mortem instead of vanishing.
    this.retentionSweeper?.stop();
    // WR-100: same for the staleness sweep — no auto-pauses mid-shutdown.
    this.stalePauser?.stop();
    // Same for the health prober: no new probe rounds mid-shutdown.
    this.prober?.stop();
    // WR-201: same for the weight tuner — a round must not rewire
    // weights while the queue is draining.
    this.weightTuneSweeper?.stop();
    // WR-57: parked-but-not-due deliveries are dropped, exactly like
    // backoff-waiting ones — they were never delivered. (The delay queue
    // is in-memory only; a restart does not recover it either.)
    // WR-133: with a durable scheduled journal the parked set survives a
    // restart via the journal, so shutdown keeps the heap (disarmed) and
    // compacts the journal to the parked set instead of dropping it —
    // a same-instance start() keeps the items, and a new process
    // recovers them from the journal.
    if (this.scheduledJournal !== undefined) {
      this.scheduler.disarm();
      this.scheduledJournal.compact();
    } else {
      this.scheduler.clear();
    }
    this.running = false;
    for (const [id, s] of this.timers) {
      this.clearTimer(s.handle);
      this.timers.delete(id);
    }
    this.armedNextAt.clear();
    // WR-51: wake global-gate waiters before draining — woken waiters see
    // the stopped queue and bail out, so shutdown() waits only for
    // deliveries genuinely in flight instead of hanging on the gate.
    this.globalGate.releaseWaiters();
    // WR-167: same for rate-gate waiters — the head timer is cleared and
    // woken waiters bail out on the liveness check, consuming no token.
    this.globalRateLimiter?.releaseWaiters();
    // WR-140: same for every tenant's gate waiters.
    this.tenantGates.releaseWaiters();
    // WR-312: same for every tenant's bulkhead waiters — woken waiters
    // bail out on the post-acquire liveness check, so shutdown() waits
    // only for deliveries genuinely in flight instead of hanging on a
    // bulkhead.
    for (const bulkheads of this.bulkheads.values()) bulkheads.releaseWaiters();
    this.durablePendingRetry.clear();
    // WR-83: best-effort OTLP export flush — bounded (1s) so a dead
    // collector can never pin shutdown; the exporter clears its own
    // timers. Buffered records that don't make it are dropped with the
    // process, exactly like backoff-waiting items.
    await this.otlpExporter?.shutdown(1000);
    // WR-151: opt-in only — best-effort final trace export flush.
    await this.otelTracer?.shutdown(1000);
    // WR-49: leave the journal compact — a shutdown is the natural
    // checkpoint; the next boot recovers from live state only.
    this.compactDurable(true);
    for (const id of batchIds) {      const p = this.deliver(id, true);
      // `deliver` never rejects (sender errors are caught internally), but
      // track both outcomes so a bug can never leak a hanging shutdown.
      this.inFlight.add(p);
      p.then(
        () => this.inFlight.delete(p),
        () => this.inFlight.delete(p)
      );
    }
    if (this.inFlight.size === 0) return true;
    let timer: { clear(): void } | undefined;
    try {
      await Promise.race([
        Promise.allSettled([...this.inFlight]),
        new Promise<void>((resolve) => {
          timer = this.setTimer(resolve, timeoutMs);
        }),
      ]);
    } finally {
      if (timer) this.clearTimer(timer);
    }
    return this.inFlight.size === 0;
  }

  /** Number of deliveries currently executing (not just scheduled). */
  inFlightCount(): number {
    return this.inFlight.size;
  }

  /**
   * Backoff for the *next* retry given the completed attempt index (0-based).
   *
   * WR-59: with adaptive backoff enabled and an `endpoint` given, the base
   * is the endpoint's current adaptive base (per its recent delivery
   * outcomes); otherwise the configured fixed base. `tenant` selects the
   * tenant's controller (WR-48); omit it for the default tenant. The
   * global retry budget (WR-38) gates before this is computed — the two
   * compose orthogonally.
   *
   * WR-193: `seqKey` scopes the decorrelated-jitter random walk (the
   * `"decorrelated"` strategy): consecutive calls with the same key form
   * one walk (`sleep = min(cap, uniform(base, prevSleep * 3))`, starting
   * from `base`), so pass a per-delivery key (the internal path uses the
   * delivery id). Calls without a key are independent first steps from
   * `base` — still bounded by `cap`, never negative. Ignored by the
   * `"additive"` / `"full"` strategies.
   */
  delayForAttempt(attempt: number, endpoint?: string, tenant?: string, seqKey?: string): number {
    // WR-172: a named policy replaces the queue's global backoff
    // parameters for this endpoint. The policy's base is used as-is:
    // WR-59 adaptive backoff is skipped for policy-assigned endpoints
    // (explicit operator intent beats auto-tuning), while jitter fields
    // the policy omits inherit the queue's current settings.
    const policy = endpoint !== undefined ? this.policyForEndpoint(endpoint) : undefined;
    const baseDelayMs = policy?.baseDelayMs ?? this.baseDelayMs;
    // WR-196: with adaptive max-delay enabled and an `endpoint` given,
    // the cap is the endpoint's current adaptive cap (from its recent
    // successful-delivery p99, tightened during failure storms);
    // otherwise the configured fixed cap. A named policy replaces the
    // cap wholesale — explicit operator intent beats auto-tuning.
    const maxDelayMs =
      policy?.maxDelayMs ??
      (endpoint !== undefined
        ? (this.adaptiveMaxDelay?.capFor(endpoint) ?? this.maxDelayMs)
        : this.maxDelayMs);
    const jitterMs = policy?.jitterMs ?? this.jitterMs;
    const jitterStrategy = policy?.jitterStrategy ?? this.jitterStrategy;
    const base =
      policy !== undefined
        ? baseDelayMs
        : endpoint !== undefined
          ? (this.adaptiveBackoffFor(tenant)?.baseFor(endpoint) ?? baseDelayMs)
          : baseDelayMs;
    const cap = Math.min(maxDelayMs, base * 2 ** attempt);
    if (jitterStrategy === "full") {
      return this.random() * cap;
    }
    if (jitterStrategy === "decorrelated") {
      // WR-193: AWS "decorrelated jitter" — the walk starts at `base`
      // and each step is `min(cap, uniform(base, prevSleep * 3))`.
      // `prevSleep >= base` is the loop invariant (a step never lands
      // below `base`), so `prevSleep * 3 - base` is always non-negative.
      const prev = seqKey !== undefined ? (this.decorrelatedPrevSleep.get(seqKey) ?? base) : base;
      const next = Math.min(cap, base + this.random() * (prev * 3 - base));
      if (seqKey !== undefined) {
        this.decorrelatedPrevSleep.set(seqKey, next);
      }
      return next;
    }
    const jitter = jitterMs > 0 ? this.random() * jitterMs : 0;
    return Math.min(maxDelayMs, base * 2 ** attempt + jitter);
  }

  /** Current backoff parameters (reflects any hot-reload updates). */
  retryConfig(): { baseDelayMs: number; maxDelayMs: number; maxAttempts: number; jitterMs: number; jitterStrategy: JitterStrategy } {
    return {
      baseDelayMs: this.baseDelayMs,
      maxDelayMs: this.maxDelayMs,
      maxAttempts: this.maxAttempts,
      jitterMs: this.jitterMs,
      jitterStrategy: this.jitterStrategy,
    };
  }

  /**
   * WR-172: the live policy object for `targetUrl` (the logical
   * endpoint, exact match), or `undefined` when the endpoint has no
   * assigned policy and the global config applies. Read at schedule
   * time, so a policy re-registration takes effect immediately.
   */
  private policyForEndpoint(targetUrl: string): NamedRetryPolicy | undefined {
    const name = this.endpointRetryPolicy.get(targetUrl);
    return name === undefined ? undefined : this.retryPolicyRegistry.get(name);
  }

  /** WR-172: throws `RangeError` when `name` is not a registered policy. */
  private assertRetryPolicyRegistered(name: unknown): void {
    if (typeof name !== "string" || !this.retryPolicyRegistry.has(name)) {
      throw new RangeError(
        `retry policy ${JSON.stringify(name)} is not registered; register it with registerRetryPolicy() first`
      );
    }
  }

  /**
   * WR-172: register (or re-register) a named retry policy. Validated
   * eagerly — a bad config throws `RangeError` and leaves the running
   * registry untouched. Re-registering an existing name updates it in
   * place: every endpoint pointing at it picks up the new schedule on
   * its next retry computation, which is the runtime-update story that
   * composes with WR-32 hot-reload.
   */
  registerRetryPolicy(name: string, config: RetryPolicyConfig): void {
    this.retryPolicyRegistry.register(name, config);
  }

  /**
   * WR-320: whether `name` is a registered retry policy — the
   * server-side revise path pre-validates with this so an unknown
   * name throws before either retry-policy layer moves.
   */
  hasRetryPolicy(name: string): boolean {
    return this.retryPolicyRegistry.has(name);
  }

  /**
   * WR-172: assign a registered policy to an endpoint (exact
   * `targetUrl`, the logical endpoint). Throws `RangeError` for an
   * unknown name — fail fast at configuration time, never mid-delivery.
   */
  setEndpointRetryPolicy(targetUrl: string, policyName: string): void {
    if (typeof targetUrl !== "string" || targetUrl.length === 0) {
      throw new RangeError("setEndpointRetryPolicy: targetUrl must be a non-empty string");
    }
    this.assertRetryPolicyRegistered(policyName);
    this.endpointRetryPolicy.set(targetUrl, policyName);
  }

  /**
   * WR-172: detach the endpoint's policy — it falls back to the global
   * retry config. Returns `true` when a policy was actually assigned.
   */
  clearEndpointRetryPolicy(targetUrl: string): boolean {
    return this.endpointRetryPolicy.delete(targetUrl);
  }

  /**
   * WR-172: the policy name selected for `targetUrl`, or `undefined`
   * when the global retry config applies. The server stamps this on the
   * `accepted` audit event so the audit trail shows which backoff
   * schedule governs each delivery.
   */
  retryPolicyFor(targetUrl: string): string | undefined {
    return this.endpointRetryPolicy.get(targetUrl);
  }

  /**
   * WR-178: attach a per-status retry policy to an endpoint (exact
   * `targetUrl`, the logical endpoint). Validated eagerly — a bad
   * config throws `RangeError` and leaves the running config untouched.
   * Stores a normalized copy, so the caller's object can never mutate
   * the live schedule.
   */
  setEndpointStatusRetryPolicy(targetUrl: string, config: StatusRetryPolicyConfig): void {
    if (typeof targetUrl !== "string" || targetUrl.length === 0) {
      throw new RangeError("setEndpointStatusRetryPolicy: targetUrl must be a non-empty string");
    }
    assertValidStatusRetryPolicy(config);
    this.endpointStatusRetryPolicy.set(targetUrl, normalizeStatusRetryPolicy(config));
  }

  /**
   * WR-178: detach the endpoint's per-status retry policy — its retries
   * fall back to the WR-172 policy / global schedule. Returns `true`
   * when a policy was actually attached.
   */
  clearEndpointStatusRetryPolicy(targetUrl: string): boolean {
    return this.endpointStatusRetryPolicy.delete(targetUrl);
  }

  /**
   * WR-178: the endpoint's per-status retry policy as a detached copy,
   * or `undefined` when the endpoint has none. The server stamps nothing
   * on the `accepted` audit event for this — the schedule only becomes
   * visible when a retry actually matches a status selector.
   */
  statusRetryPolicyFor(targetUrl: string): StatusRetryPolicyConfig | undefined {
    const found = this.endpointStatusRetryPolicy.get(targetUrl);
    return found === undefined ? undefined : normalizeStatusRetryPolicy(found);
  }

  /**
   * WR-178: the matched schedule entry for `targetUrl`'s policy and a
   * failure's status code (exact selector beats class), or `undefined`
   * when the endpoint has no policy or nothing matched — the caller
   * then falls back to the normal schedule. Keyed by the *logical*
   * endpoint (like the WR-172 attempt budget), not the physical
   * target: failover routing never changes which policy governs.
   */
  private matchStatusRetryEntry(
    targetUrl: string,
    statusCode: number | undefined
  ): StatusRetryPolicyEntry | undefined {
    return matchStatusRetryPolicy(this.endpointStatusRetryPolicy.get(targetUrl), statusCode);
  }

  /**
   * WR-172: observability snapshot of every registered policy, in
   * registration order. The returned objects are copies.
   */
  getRetryPolicies(): NamedRetryPolicy[] {
    return this.retryPolicyRegistry.snapshot();
  }

  /**
   * WR-320: the live per-endpoint retry-policy assignments — one
   * row per endpoint carrying a named policy, a per-status policy,
   * or both, in endpoint order. Endpoints on the global config are
   * not listed. `statusPolicy` entries are detached normalized
   * copies. (Unlike `getRetryPolicies`, which snapshots the
   * *registry* of named policies, this lists the *assignments*.)
   */
  getEndpointRetryPolicies(): Array<{ endpoint: string } & ResolvedEndpointRetryPolicy> {
    const endpoints = new Set<string>();
    for (const endpoint of this.endpointRetryPolicy.keys()) endpoints.add(endpoint);
    for (const endpoint of this.endpointStatusRetryPolicy.keys()) endpoints.add(endpoint);
    return [...endpoints].sort().map((endpoint) => {
      const policyName = this.endpointRetryPolicy.get(endpoint);
      const statusPolicy = this.statusRetryPolicyFor(endpoint);
      return {
        endpoint,
        ...(policyName === undefined ? {} : { policyName }),
        ...(statusPolicy === undefined ? {} : { statusPolicy }),
      };
    });
  }

  /**
   * WR-172: the effective backoff parameters for `targetUrl` — the
   * endpoint's policy when assigned, else the global config. Jitter
   * fields a policy omits inherit the queue's current settings.
   */
  effectiveRetryConfig(targetUrl?: string): { baseDelayMs: number; maxDelayMs: number; maxAttempts: number; jitterMs: number; jitterStrategy: JitterStrategy } {
    const policy = targetUrl !== undefined ? this.policyForEndpoint(targetUrl) : undefined;
    return {
      baseDelayMs: policy?.baseDelayMs ?? this.baseDelayMs,
      // WR-196: report the endpoint's adaptive cap when one is active.
      maxDelayMs:
        policy?.maxDelayMs ??
        (targetUrl !== undefined
          ? (this.adaptiveMaxDelay?.capFor(targetUrl) ?? this.maxDelayMs)
          : this.maxDelayMs),
      maxAttempts: policy?.maxAttempts ?? this.maxAttempts,
      jitterMs: policy?.jitterMs ?? this.jitterMs,
      jitterStrategy: policy?.jitterStrategy ?? this.jitterStrategy,
    };
  }

  /** WR-172: attempt budget for a delivery — the endpoint's policy wins. */
  private maxAttemptsFor(targetUrl: string): number {
    return this.policyForEndpoint(targetUrl)?.maxAttempts ?? this.maxAttempts;
  }

  /** Whether the circuit-breaker subsystem is enabled (queue-level). */
  circuitBreakerConfigured(): boolean {
    return this.circuitBreakerOpts !== undefined;
  }

  /** WR-366: whether the failover subsystem is enabled (queue-level). */
  failoverConfigured(): boolean {
    return this.failover !== undefined;
  }

  /** WR-393: whether the canary rollout subsystem is enabled (queue-level). */
  canaryConfigured(): boolean {
    return this.canary !== undefined;
  }

  /** WR-368: whether the replay-idempotency subsystem is enabled (queue-level). */
  replayIdempotencyConfigured(): boolean {
    return this.replayIdempotencyOpts !== undefined;
  }

  /** WR-394: whether the dead-letter storm escalation subsystem is enabled (queue-level). */
  escalationConfigured(): boolean {
    return this.escalation !== undefined;
  }

  /** WR-467: whether the delivery-receipt subsystem is enabled (queue-level). */
  deliveryReceiptsConfigured(): boolean {
    return this.deliveryReceipts !== undefined;
  }

  /** WR-398: whether the completion-callback subsystem is enabled (queue-level). */
  completionCallbackConfigured(): boolean {
    return this.callbacker !== undefined;
  }

  /**
   * WR-412: the live completion-callback config, or `undefined` when
   * the feature is off. A snapshot — mutating the returned object
   * never moves the callbacker — and secret values are never exposed
   * (only presence flags), so the server can audit a revision with
   * the target origin and the changed knob names and nothing else.
   */
  getCompletionCallbackConfig(): CompletionCallbackConfigSnapshot | undefined {
    if (this.callbacker === undefined) return undefined;
    const config = this.callbacker.currentConfig();
    return {
      url: config.url,
      ...(this.completionCallbackOpts?.selfOrigins !== undefined
        ? { selfOrigins: [...this.completionCallbackOpts.selfOrigins] }
        : {}),
      signingSecretSet: config.signingSecret !== undefined,
      keyIdSet: config.keyId !== undefined,
      idempotencySecretSet: config.idempotencySecret !== undefined,
      keyPrefix: config.keyPrefix,
      maxAttempts: config.maxAttempts,
      backoffMs: config.backoffMs,
      timeoutMs: config.timeoutMs,
      version: this.completionCallbackVersion,
      lastChanged: [...this.completionCallbackLastChanged],
    };
  }

  /** WR-395: whether the shadow-target mirroring subsystem is enabled (queue-level). */
  shadowConfigured(): boolean {
    return this.shadow !== undefined;
  }

  /** WR-396: whether the quorum fan-out subsystem is enabled (queue-level). */
  quorumConfigured(): boolean {
    return this.quorum !== undefined;
  }

  /** WR-397: whether the dead-letter retention sweeper is enabled (queue-level). */
  retentionConfigured(): boolean {
    return this.retentionSweeper !== undefined;
  }

  /** WR-400: whether batch merging is enabled (queue-level). */
  batchConfigured(): boolean {
    return this.batcher !== undefined;
  }

  /** WR-402: whether stale-endpoint auto-pause is enabled (queue-level). */
  stalePauseConfigured(): boolean {
    return this.stalePauser !== undefined;
  }

  /** WR-401: whether per-endpoint ordered delivery is enabled (queue-level). */
  orderedConfigured(): boolean {
    return this.orderedTracker !== undefined;
  }

  /** WR-404: whether downstream probing is enabled (queue-level). */
  probeConfigured(): boolean {
    return this.prober !== undefined;
  }

  /** WR-369: whether the auto-disable subsystem is enabled (queue-level). */
  autoDisableConfigured(): boolean {
    return this.autoDisable !== undefined;
  }

  /** WR-370: whether the endpoint-dependency subsystem is enabled (queue-level). */
  endpointDependenciesConfigured(): boolean {
    return this.endpointDependencies !== undefined;
  }

  /** WR-371: whether the queue-depth alert subsystem is enabled (queue-level). */
  queueDepthAlertConfigured(): boolean {
    return this.queueDepthAlert !== undefined;
  }

  /** WR-386: whether any response validator is configured (queue-level) — a global validator or at least one per-endpoint validator. */
  responseValidatorConfigured(): boolean {
    return (
      this.globalResponseValidator !== undefined ||
      this.endpointResponseValidators.size > 0
    );
  }

  /**
   * WR-390: whether any response assertion rule is configured
   * (queue-level) — the `reviseAssertionFailureCallback` gate.
   * Assertion failures can only happen with at least one rule in place;
   * without one there is no failure channel to observe, so enabling
   * observation needs a restart. NOTE: `responseValidatorConfigured()`
   * does NOT cover assertion rules — the two hooks are orthogonal
   * (WR-37 programmatic validators vs WR-118 declarative assertions),
   * so it must never be reused as this gate.
   */
  responseAssertionsConfigured(): boolean {
    return this.responseAssertionRules.size > 0;
  }

  /** Whether the per-endpoint quota subsystem is enabled (queue-level). */
  quotaConfigured(): boolean {
    return this.quotaDeliveriesPerMinute !== undefined;
  }

  /** WR-325: whether the per-endpoint bulkhead subsystem is enabled (queue-level). */
  bulkheadConfigured(): boolean {
    return this.bulkheadOptions !== undefined;
  }

  /** WR-327: whether the global retry budget is enabled (queue-level). */
  retryBudgetConfigured(): boolean {
    return this.retryBudget !== undefined;
  }

  /**
   * WR-387: whether any retry budget that can park a retry is configured
   * (queue-level) — the global budget, at least one per-endpoint
   * override, or the per-tenant budget. Any one of the three passes the
   * `reviseRetryBudgetDepletedCallback` gate.
   */
  anyRetryBudgetConfigured(): boolean {
    return (
      this.retryBudget !== undefined ||
      this.retryBudgetEndpoints.size > 0 ||
      this.tenantRetryBudget !== undefined
    );
  }

  /**
   * WR-388: whether latency tracking is configured (queue-level) — the
   * `reviseSloMissCallback` gate. SLO misses can only be observed when
   * `opts.latency` is set; without it there is no miss channel to
   * observe — enable it live with `enableLatency` (WR-474), which opens
   * this gate the moment the tracker exists.
   */
  latencyConfigured(): boolean {
    return this.latencyOpts !== undefined;
  }

  /**
   * WR-389: whether the urgent consecutive-occupancy guard is configured
   * (queue-level) — the `reviseUrgentDowngradedCallback` gate. Downgrade
   * events can only happen when `urgent.maxConsecutiveUrgent` is set;
   * without it there is no downgrade channel to observe, so enabling
   * observation needs a restart.
   */
  urgentGuardConfigured(): boolean {
    return this.maxConsecutiveUrgent !== undefined;
  }

  /**
   * WR-391: whether any delivery deadline is configured (queue-level) —
   * the `reviseDeliveryDeadlineExceededCallback` gate. Deadline
   * expirations can only happen with the per-endpoint deadline table in
   * place; without it there is no expiry channel to observe, so enabling
   * observation needs a restart. Same presence test as
   * `reviseDeliveryDeadline`'s own gate: deleting the last endpoint
   * leaves an empty map, and the feature stays configured.
   */
  deliveryDeadlineConfigured(): boolean {
    return this.deliveryDeadlines !== undefined;
  }

  /**
   * Whether weighted dispatch is enabled for `endpoint`. Tenant-agnostic,
   * like `updateEndpointConfig`'s weighted path.
   */
  weightedHasEndpoint(endpoint: string): boolean {
    return this.weighted?.hasEndpoint(endpoint) ?? false;
  }

  /**
   * Effective hot-reloadable config for one (tenant, endpoint) — the
   * WR-88 snapshot read path. Reads the same effective values
   * `updateEndpointConfig` reports as `from`: overrides win over
   * defaults, and circuit-breaker/quota rows appear only when the
   * endpoint carries an override. Weighted targets appear when weighted
   * dispatch is enabled for the endpoint.
   */
  endpointConfig(tenant: string | undefined, endpoint: string): EndpointConfigState {
    const state: EndpointConfigState = {
      maxConcurrentPerEndpoint: this.limiterFor(tenant).maxFor(endpoint),
    };
    const breaker = this.breakerFor(tenant);
    if (breaker !== undefined && breaker.configuredEndpoints().includes(endpoint)) {
      const t = breaker.thresholdsFor(endpoint);
      state.circuitBreaker = { failureThreshold: t.failureThreshold, cooldownMs: t.cooldownMs };
    }
    const quota = this.quotaFor(tenant);
    if (quota !== undefined && quota.configuredEndpoints().includes(endpoint)) {
      state.quota = { deliveriesPerMinute: quota.limit(endpoint) };
    }
    const w = this.weighted?.stats().find((s) => s.endpoint === endpoint);
    if (w !== undefined) {
      state.weighted = {
        targets: w.targets.map((t) => ({ targetUrl: t.targetUrl, weight: t.weight })),
      };
    }
    const ch = this.consistentHash?.getConsistentHashStats().find((s) => s.endpoint === endpoint);
    if (ch !== undefined) {
      state.consistentHash = {
        targets: ch.targets.map((t) => ({ targetUrl: t.targetUrl })),
      };
    }
    return state;
  }

  /**
   * Every (tenant, endpoint) pair carrying config state — the WR-88
   * snapshot keyspace. Default-tenant rows omit `tenant`. Weighted
   * dispatch is endpoint-scoped (not per-tenant), so its rows are
   * tenant-less.
   */
  configuredEndpoints(): Array<{ tenant?: string; endpoint: string }> {
    const seen = new Set<string>();
    const out: Array<{ tenant?: string; endpoint: string }> = [];
    const add = (tenant: string | undefined, endpoint: string): void => {
      const key = `${tenant ?? ""}\n${endpoint}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push(tenant === undefined ? { endpoint } : { tenant, endpoint });
    };
    for (const [key, limiter] of this.limiters) {
      for (const endpoint of limiter.configuredEndpoints()) add(key === "" ? undefined : key, endpoint);
    }
    for (const [key, breaker] of this.breakers) {
      for (const endpoint of breaker.configuredEndpoints()) add(key === "" ? undefined : key, endpoint);
      // WR-331: a probe-only endpoint is configured state too, so it
      // joins the WR-88 snapshot keyspace even with no threshold
      // override (its snapshot row carries no circuitBreaker section
      // until a threshold override exists, matching limiter-only rows).
      for (const endpoint of breaker.configuredProbeEndpoints()) add(key === "" ? undefined : key, endpoint);
    }
    for (const [key, quota] of this.quotas) {
      for (const endpoint of quota.configuredEndpoints()) add(key === "" ? undefined : key, endpoint);
    }
    if (this.weighted !== undefined) {
      for (const s of this.weighted.stats()) add(undefined, s.endpoint);
    }
    if (this.consistentHash !== undefined) {
      for (const s of this.consistentHash.getConsistentHashStats()) add(undefined, s.endpoint);
    }
    return out;
  }

  /**
   * Which hot-reloadable fields carry an explicit runtime override for
   * one (tenant, endpoint) — the WR-88 apply rollback uses this to
   * restore the exact pre-apply override state (overrides that did not
   * exist are removed again, not frozen to their effective value).
   */
  endpointConfigOverrides(
    tenant: string | undefined,
    endpoint: string
  ): { maxConcurrentPerEndpoint: boolean; circuitBreaker: boolean; quota: boolean } {
    return {
      maxConcurrentPerEndpoint: this.limiterFor(tenant).hasEndpointOverride(endpoint),
      circuitBreaker: this.breakerFor(tenant)?.hasEndpointOverride(endpoint) ?? false,
      quota: this.quotaFor(tenant)?.hasEndpointOverride(endpoint) ?? false,
    };
  }

  /**
   * Drop one runtime override so the endpoint falls back to the queue
   * default. Used by the WR-88 apply rollback. Never throws for unknown
   * endpoints; `tenant` scopes to that tenant's instance (WR-48).
   */
  clearEndpointConfigOverride(
    tenant: string | undefined,
    endpoint: string,
    field: "maxConcurrentPerEndpoint" | "circuitBreaker" | "circuitProbe" | "quota"
  ): void {
    if (field === "maxConcurrentPerEndpoint") {
      this.limiterFor(tenant).clearEndpointOverride(endpoint);
    } else if (field === "circuitBreaker") {
      this.breakerFor(tenant)?.clearEndpointOverride(endpoint);
    } else if (field === "circuitProbe") {
      this.breakerFor(tenant)?.clearEndpointProbeOverride(endpoint);
    } else {
      this.quotaFor(tenant)?.clearEndpointOverride(endpoint);
    }
  }

  /**
   * Hot-reload one endpoint's delivery configuration at runtime (WR-32).
   *
   * The whole patch is validated first: an illegal value throws
   * `RangeError` and the previous configuration is left completely
   * intact (no partial application). Patching `circuitBreaker` or
   * `quota` while that subsystem is disabled also throws `RangeError`.
   *
   * Applied changes take effect immediately for all *future* scheduling
   * decisions — already-scheduled retry timers keep the delay they were
   * scheduled with, and in-flight deliveries are never revoked (a
   * lowered concurrency limit only gates new acquisitions). Returns the
   * before/after diff of every patched field, and reports it through
   * `onConfigChange` (audited by the server as `endpoint_config_updated`).
   */
  /**
   * Apply a runtime config patch to one endpoint (WR-32 hot reload).
   * WR-48: pass `tenant` to patch that tenant's instance; without it the
   * default tenant's instance is patched (pre-tenant behavior). Invalid
   * values throw `RangeError` and leave the current config intact.
   */
  updateEndpointConfig(endpoint: string, patch: EndpointConfigPatch = {}, tenant?: string): ConfigChange[] {
    if (typeof endpoint !== "string" || endpoint.length === 0) {
      throw new RangeError("updateEndpointConfig: endpoint must be a non-empty string");
    }
    assertValidEndpointConfigPatch(patch);
    const breaker = this.breakerFor(tenant);
    const quota = this.quotaFor(tenant);
    const limiter = this.limiterFor(tenant);
    if (patch.circuitBreaker !== undefined && breaker === undefined) {
      throw new RangeError("updateEndpointConfig: circuitBreaker is not enabled; cannot patch circuit thresholds");
    }
    if (patch.quota !== undefined && quota === undefined) {
      throw new RangeError("updateEndpointConfig: quota is not enabled; cannot patch quota limits");
    }

    const changes: ConfigChange[] = [];
    const rec = (field: string, from: unknown, to: unknown): void => {
      changes.push({ field, from, to });
    };

    if (patch.maxConcurrentPerEndpoint !== undefined) {
      rec("maxConcurrentPerEndpoint", limiter.maxFor(endpoint), patch.maxConcurrentPerEndpoint);
      limiter.setEndpointMax(endpoint, patch.maxConcurrentPerEndpoint);
    }
    if (patch.circuitBreaker !== undefined) {
      const before = breaker!.thresholdsFor(endpoint);
      if (patch.circuitBreaker.failureThreshold !== undefined) {
        rec("circuitBreaker.failureThreshold", before.failureThreshold, patch.circuitBreaker.failureThreshold);
      }
      if (patch.circuitBreaker.cooldownMs !== undefined) {
        rec("circuitBreaker.cooldownMs", before.cooldownMs, patch.circuitBreaker.cooldownMs);
      }
      if (patch.circuitBreaker.tripMode !== undefined) {
        rec("circuitBreaker.tripMode", before.tripMode, patch.circuitBreaker.tripMode);
      }
      if (patch.circuitBreaker.errorRateWindowSize !== undefined) {
        rec("circuitBreaker.errorRateWindowSize", before.errorRateWindowSize, patch.circuitBreaker.errorRateWindowSize);
      }
      if (patch.circuitBreaker.errorRateThreshold !== undefined) {
        rec("circuitBreaker.errorRateThreshold", before.errorRateThreshold, patch.circuitBreaker.errorRateThreshold);
      }
      if (patch.circuitBreaker.errorRateMinSamples !== undefined) {
        rec("circuitBreaker.errorRateMinSamples", before.errorRateMinSamples, patch.circuitBreaker.errorRateMinSamples);
      }
      breaker!.setEndpointThresholds(endpoint, patch.circuitBreaker);
    }
    if (patch.quota !== undefined && patch.quota.deliveriesPerMinute !== undefined) {
      rec("quota.deliveriesPerMinute", quota!.limit(endpoint), patch.quota.deliveriesPerMinute);
      quota!.setEndpointLimit(endpoint, patch.quota.deliveriesPerMinute);
    }
    if (patch.weighted !== undefined) {
      // WR-66: runtime weight retuning. The patch was validated
      // structurally by assertValidEndpointConfigPatch; setWeights
      // re-validates the full per-endpoint config before applying, so an
      // illegal list throws RangeError and leaves the running config
      // completely intact — zero partial application.
      if (this.weighted === undefined || !this.weighted.hasEndpoint(endpoint)) {
        throw new RangeError(
          "updateEndpointConfig: weighted dispatch is not enabled for this endpoint; cannot patch weights"
        );
      }
      const before = this.weighted.stats().find((s) => s.endpoint === endpoint);
      rec(
        "weighted.targets",
        before?.targets.map((t) => ({ targetUrl: t.targetUrl, weight: t.weight })) ?? [],
        patch.weighted.targets.map((t) => ({ targetUrl: t.targetUrl, weight: t.weight }))
      );
      this.weighted.setWeights(endpoint, patch.weighted.targets);
      // WR-201: the operator's weights are the truth — re-baseline the
      // tuner so the next automatic round derives from them instead of
      // fighting the manual edit.
      this.weightTuner?.noteManualWeights(endpoint, patch.weighted.targets);
    }
    if (patch.consistentHash !== undefined) {
      // WR-202: runtime ring-membership change. The patch was validated
      // structurally by assertValidEndpointConfigPatch; setTargets
      // re-validates the full target list before applying, so an illegal
      // list throws RangeError and leaves the running ring completely
      // intact — zero partial application. The ring rebuilds atomically,
      // the ring version bumps, and only keys on the changed arcs
      // remigrate.
      if (this.consistentHash === undefined || !this.consistentHash.hasEndpoint(endpoint)) {
        throw new RangeError(
          "updateEndpointConfig: consistent-hash routing is not enabled for this endpoint; cannot patch targets"
        );
      }
      const before = this.consistentHash
        .getConsistentHashStats()
        .find((s) => s.endpoint === endpoint);
      rec(
        "consistentHash.targets",
        before?.targets.map((t) => ({ targetUrl: t.targetUrl })) ?? [],
        patch.consistentHash.targets.map((t) => ({ targetUrl: t.targetUrl }))
      );
      this.consistentHash.setTargets(endpoint, patch.consistentHash.targets);
    }
    if (patch.retry !== undefined) {
      const r = patch.retry;
      const before = this.retryConfig();
      if (r.baseDelayMs !== undefined) {
        rec("retry.baseDelayMs", before.baseDelayMs, r.baseDelayMs);
        this.baseDelayMs = r.baseDelayMs;
      }
      if (r.maxDelayMs !== undefined) {
        rec("retry.maxDelayMs", before.maxDelayMs, r.maxDelayMs);
        this.maxDelayMs = r.maxDelayMs;
      }
      if (r.maxAttempts !== undefined) {
        rec("retry.maxAttempts", before.maxAttempts, r.maxAttempts);
        this.maxAttempts = r.maxAttempts;
      }
      if (r.jitterMs !== undefined) {
        rec("retry.jitterMs", before.jitterMs, r.jitterMs);
        this.jitterMs = r.jitterMs;
      }
      if (r.jitterStrategy !== undefined) {
        rec("retry.jitterStrategy", before.jitterStrategy, r.jitterStrategy);
        this.jitterStrategy = r.jitterStrategy;
      }
    }
    // WR-172: re-point (or detach) the endpoint's named retry policy.
    // The name check happens here, at apply time, because the validator
    // has no registry handle. Zero partial application: the throw below
    // fires before the endpoint's assignment changes.
    if (patch.retryPolicyName !== undefined) {
      const name = patch.retryPolicyName;
      const before = this.endpointRetryPolicy.get(endpoint) ?? null;
      if (name === null) {
        this.endpointRetryPolicy.delete(endpoint);
        rec("retryPolicyName", before, null);
      } else {
        this.assertRetryPolicyRegistered(name);
        this.endpointRetryPolicy.set(endpoint, name);
        rec("retryPolicyName", before, name);
      }
    }
    // WR-178: replace (or clear) the endpoint's per-status retry policy.
    // The patch was validated structurally by
    // assertValidEndpointConfigPatch; a normalized copy is stored so the
    // caller's object can never mutate the live config. Zero partial
    // application — already-scheduled retries keep the delay they were
    // scheduled with (the schedule is read at schedule time).
    if (patch.statusRetryPolicy !== undefined) {
      const policy = patch.statusRetryPolicy;
      const before = this.statusRetryPolicyFor(endpoint) ?? null;
      if (policy === null) {
        this.endpointStatusRetryPolicy.delete(endpoint);
        rec("statusRetryPolicy", before, null);
      } else {
        this.endpointStatusRetryPolicy.set(endpoint, normalizeStatusRetryPolicy(policy));
        rec("statusRetryPolicy", before, this.statusRetryPolicyFor(endpoint));
      }
    }

    this.onConfigChange?.(endpoint, changes);
    return changes;
  }

  /**
   * WR-409: live-redirect the endpoint-config-change observer — the
   * queue-side setter behind `RelayServer.reviseConfigChangeCallback`.
   * The new callback takes effect from the next `updateEndpointConfig`
   * patch; changes already reported are never re-delivered, and the
   * patch validation gate, atomicity, and in-flight timer semantics
   * are untouched — only the observation moves. `null` clears back to
   * no observer (patches carry on; under `RelayServer` they are still
   * audited as `endpoint_config_updated` — only the forwarding stops).
   * A non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a silent no-op. There is no must-restart gate
   * here: `onConfigChange` is a pure optional hook with no
   * configuration object behind it. Under `RelayServer` the field
   * holds the server's audit closure, so direct calls here would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseConfigChangeCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseConfigChangeCallback(
    cb: ((endpoint: string, changes: ConfigChange[]) => void) | null
  ): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseConfigChangeCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onConfigChange) return;
    this.onConfigChange = next;
  }

  private schedule(id: string, delayMs: number): void {
    if (!this.running || !this.queue.has(id)) return;
    const entry = this.queue.get(id)!;
    // WR-50: a paused endpoint parks instead of arming a timer — the
    // item stays queued with its attempt count intact; `resumeEndpoint`
    // re-arms it with the recorded delay.
    if (this.pausedEndpoints.has(entry.targetUrl)) {
      const existing = this.timers.get(id);
      if (existing) {
        this.clearTimer(existing.handle);
        this.timers.delete(id);
      }
      this.armedNextAt.delete(id);
      this.park(id, delayMs);
      return;
    }
    const existing = this.timers.get(id);
    if (existing) {
      this.clearTimer(existing.handle);
    }
    // Clamp-and-rearm: a park longer than MAX_TIMER_MS (a tenant-budget
    // park early in a month runs ~30 days) would overflow Node's
    // setTimeout and collapse to ~1ms, re-checking the gate in a busy
    // loop and inflating its park counter thousands of times. Arm at
    // most MAX_TIMER_MS at a time against the absolute target; a chunk
    // fire that finds the target still ahead only re-arms the
    // remainder — no delivery, no counter, no journal rewrite (the
    // durable entry below already carries the full target instant).
    const targetAt = Date.now() + Math.max(0, delayMs);
    const arm = (chunkMs: number, clamped: boolean): void => {
      const handle = this.setTimer(() => {
        // Only a clamped chunk re-checks the wall clock: an unclamped
        // fire is the due instant (manual timers in tests fire early
        // on purpose) and delivers unconditionally, as before.
        if (clamped) {
          const remainingMs = targetAt - Date.now();
          if (remainingMs > 0) {
            arm(Math.min(remainingMs, MAX_TIMER_MS), remainingMs > MAX_TIMER_MS);
            return;
          }
        }
        this.timers.delete(id);
        this.armedNextAt.delete(id);
        this.durablePendingRetry.delete(id);
        const p = this.deliver(id);
        // `deliver` never rejects (sender errors are caught internally), but
        // track both outcomes so a bug can never leak a hanging shutdown.
        this.inFlight.add(p);
        p.then(
          () => this.inFlight.delete(p),
          () => this.inFlight.delete(p)
        );
      }, chunkMs);
      this.timers.set(id, { handle });
    };
    arm(
      delayMs > MAX_TIMER_MS ? MAX_TIMER_MS : delayMs,
      delayMs > MAX_TIMER_MS
    );
    // WR-50: absolute fire time, so a pause mid-backoff can park the
    // item with its *remaining* delay.
    this.armedNextAt.set(id, Date.now() + Math.max(0, delayMs));
    // WR-49: every armed timer is journaled with its absolute fire time,
    // so a restart resumes the *remaining* backoff instead of restarting
    // it — and the consumed attempt count travels with it.
    if (this.durable !== undefined) {
      const nextAt = this.durableNow() + delayMs;
      this.durablePendingRetry.set(id, nextAt);
      this.durable.appendRetry(id, this.queue.get(id)?.attempt ?? 0, nextAt);
      this.compactDurable();
    }
  }

  /**
   * WR-145: one drill dispatch. Answers with the canned response after
   * the canned delay — no socket is ever opened. Outcomes follow the
   * WR-30 taxonomy (see `src/delivery-dryrun.ts`): canned 2xx delivers,
   * canned retryable failures ride the normal backoff lane (without
   * touching the retry budget), exhaustion and canned 4xx settle
   * terminally WITHOUT the dead-letter queue. Every outcome is counted
   * in the isolated dry-run metrics dimension and reported through
   * `onDryRunDelivery`; nothing else in the control plane is written.
   */
  private async deliverDryRun(
    id: string,
    entry: RetryItem,
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string,
    target: string,
    cfg: NormalizedDryRunConfig,
    force: boolean
  ): Promise<void> {
    entry.attempt += 1;
    const attempt = entry.attempt;
    const startedAt = Date.now();
    if (cfg.canned.delayMs > 0) {
      // The queue's injectable timer (manual in tests) — the drill
      // "network" latency is as deterministic as the rest of the queue.
      await new Promise<void>((resolve) => {
        this.setTimer(() => resolve(), cfg.canned.delayMs);
      });
    }
    // The queue may have stopped, or the item may have been settled,
    // while the drill slept — bail out; the item stays queued for the
    // normal lifecycle (or the shutdown drain drops it).
    if ((!this.running && !force) || !this.queue.has(id)) return;
    const status = cfg.canned.status;
    const latencyMs = Date.now() - startedAt;
    const report = (outcome: DryRunOutcome, extra: { error?: string; nextDelayMs?: number }): void => {
      this.recordDryRun(tenant, logicalEndpoint, outcome);
      this.onDryRunDelivery?.({
        id: entry.id,
        traceId,
        ...(tenant === undefined ? {} : { tenant }),
        endpoint: logicalEndpoint,
        targetUrl: target,
        attempts: attempt,
        outcome,
        statusCode: status,
        latencyMs,
        ...extra,
      });
    };
    const classified = classifyDryRunStatus(status);
    if (classified === "delivered") {
      this.settleDryRun(id, entry);
      report("delivered", {});
      return;
    }
    const error = `dry-run canned response ${status}`;
    if (classified === "failed") {
      // Poison canned answer (e.g. a canned 400): retrying can never
      // succeed, so settle terminally — audited as `failed`, never
      // dead-lettered. The endpoint is not sick (it "answered"), so no
      // breaker verdict is recorded — same neutrality as the real
      // path's non_retryable branch, minus the dead letter.
      this.settleDryRun(id, entry);
      report("failed", { error });
      return;
    }
    // WR-172: the drill consumes the endpoint's attempt budget, so a
    // policy-assigned endpoint exhausts on its policy's maxAttempts.
    if (attempt >= this.maxAttemptsFor(logicalEndpoint)) {
      // Retries exhausted: settle terminally and audit
      // `dry_run_exhausted`. A drill must never enter the dead-letter
      // queue — the operator views stay clean for real dead letters.
      this.settleDryRun(id, entry);
      report("exhausted", { error });
      return;
    }
    const retryDelayMs = this.delayForAttempt(attempt, logicalEndpoint, tenant, id);
    report("retrying", {
      error,
      nextDelayMs: Math.max(0, Math.round(retryDelayMs)),
    });
    // WR-38: deliberately NO retry-budget gate here — a drill retry is
    // not real load and must never consume the budget (or be parked by
    // it). `schedule()` itself parks for paused endpoints, which is an
    // operational hold, not control-plane accounting.
    this.schedule(id, retryDelayMs);
  }

  /**
   * WR-145: terminal drill settle. Mirrors the real delivered settle's
   * *queue bookkeeping* (durable journal, queue removal, ordered-line
   * settle, pending count) WITHOUT any control-plane writes: no
   * breaker verdict, no quota/budget consumption, no real latency
   * samples, no completion receipts, no SSE events, no endpoint-idle
   * clock restart. A drilled delivery never happened — but the item is
   * still gone, exactly once.
   */
  private settleDryRun(id: string, entry: RetryItem): void {
    // WR-49: journal before the in-memory delete — a crash between the
    // two redelivers (at-least-once), never loses.
    if (this.durable !== undefined) {
      this.durable.appendDelivered(id);
      this.durablePendingRetry.delete(id);
      this.compactDurable();
    }
    this.queue.delete(id);
    // WR-143: the delivery settled — drop any phase-timeout attribution.
    this.phaseTimeoutByDelivery.delete(id);
    // WR-193: the retry sequence is over — drop its decorrelated-walk state.
    this.decorrelatedPrevSleep.delete(id);
    // WR-113: settle the ordered line — a settled head wakes the next head.
    this.orderedSettle(entry.targetUrl, id);
    this.bumpPending(entry.tenantId, entry.targetUrl, -1);
    this.armedNextAt.delete(id);
  }

  /** WR-145: count one drill outcome in the isolated metrics dimension. */
  private recordDryRun(
    tenant: string | undefined,
    endpoint: string,
    outcome: DryRunOutcome
  ): void {
    const tenantKey = tenant ?? "";
    let inner = this.dryRunCounters.get(tenantKey);
    if (inner === undefined) {
      inner = new Map();
      this.dryRunCounters.set(tenantKey, inner);
    }
    let counts = inner.get(endpoint);
    if (counts === undefined) {
      counts = new Map();
      inner.set(endpoint, counts);
    }
    counts.set(outcome, (counts.get(outcome) ?? 0) + 1);
  }

  /**
   * @param force bypass the `running` checks: used by `shutdown()` for the
   * one immediate attempt it grants flushed batches. A forced delivery that
   * needs to reschedule (retry, quota/circuit park) stays queued instead —
   * `schedule()` is a no-op once the queue is stopped.
   */
  private async deliver(id: string, force = false): Promise<void> {
    const entry = this.queue.get(id);
    if (!entry || (!this.running && !force)) return;
    // `enqueue()`/`enqueueNow()` guarantee every queued item carries a
    // trace ID, so it is safe to thread it through all downstream events.
    const traceId = entry.traceId as string;
    // WR-48: the tenant scopes the isolation primitives below (quota,
    // breaker, limiter, latency). `undefined` = the default tenant, which
    // keys plain endpoints exactly as before.
    const tenant = entry.tenantId;
    // WR-39: the logical endpoint (`entry.targetUrl`, the configured
    // primary) never changes on the queued item, so replays always
    // re-resolve against the *current* active target. `target` is the
    // physical target this attempt goes to; the sender gets a copy pinned
    // to it, so an in-flight delivery keeps its old target across a
    // mid-flight switch — switches never cancel or reroute in-flight work.
    // WR-66: weighted dispatch (opt-in per endpoint, mutually exclusive
    // with failover) resolves first; it returns undefined when the
    // endpoint has no weighted config, falling through to failover / the
    // endpoint itself.
    const logicalEndpoint = entry.targetUrl;
    // WR-113: the head-of-line gate runs before every other dispatch
    // gate (deadline, pause, window, quota, rate limit, circuit, lanes,
    // concurrency) — see `orderedGate` for the placement rationale. A
    // held follower returns here having consumed nothing; a
    // poison-parked head already advanced the line.
    if (this.orderedTracker !== undefined) {
      const gate = this.orderedGate(entry, traceId, tenant, logicalEndpoint);
      if (gate !== "dispatch") return;
    }
    // WR-202: consistent-hash sticky routing resolves before weighted —
    // the sticky key (tenant / endpoint / event per the endpoint's
    // `stickyKey`) owns the delivery while the ring is stable; it returns
    // undefined when the endpoint has no consistent-hash config, falling
    // through to weighted / failover / the endpoint itself.
    // Consistent-hash, weighted, and failover are mutually exclusive per
    // endpoint (construction-time RangeError), so at most one of the
    // three ever resolves here.
    const consistentHashTarget = this.consistentHash?.resolveTarget(logicalEndpoint, {
      tenant,
      eventId: entry.id,
    });
    const weightedTarget =
      consistentHashTarget === undefined
        ? this.weighted?.resolveTarget(logicalEndpoint)
        : undefined;
    // WR-214: canary rollout resolves before failover — the canary
    // manager returns undefined when the endpoint has no rollout
    // config, while the failover manager always returns a string, so
    // failover stays last. Mutual exclusion guarantees at most one
    // router ever claims an endpoint.
    const canaryTarget =
      consistentHashTarget === undefined && weightedTarget === undefined
        ? this.canary?.resolveTarget(logicalEndpoint)
        : undefined;
    const target =
      consistentHashTarget ??
      weightedTarget ??
      canaryTarget ??
      this.failover?.resolveTarget(logicalEndpoint) ??
      logicalEndpoint;
    // WR-76: the end-to-end delivery deadline is checked before every
    // dispatch — ahead of the pause/window/quota/circuit gates, because
    // time parked behind any of them still counts toward the SLO (the
    // deadline is an end-to-end SLO, not a retry budget). When it fires
    // the item is audited and dead-lettered immediately with its *actual*
    // attempt count — no further backoff is scheduled and the remaining
    // retry budget is untouched. Items predating the feature (a journal
    // restored from before WR-76) have no admission instant: stamp it now
    // rather than expiring a just-restored delivery.
    //
    // WR-99: the check also resolves the *remaining* budget. When it is
    // at or below `minAttemptBudgetMs` the dispatch is pointless — the
    // call could not usefully finish inside the budget — so the delivery
    // expires here, without issuing the outbound call (one wasted
    // downstream hit saved). Otherwise the remaining budget is stamped
    // on the wire copy below and the sender caps this attempt at it.
    if (entry.enqueuedAt === undefined) entry.enqueuedAt = this.deadlineNow();
    const deadlineMs = this.deliveryDeadlines?.get(logicalEndpoint);
    let dispatchBudgetMs: number | undefined;
    if (deadlineMs !== undefined) {
      const elapsedMs = this.deadlineNow() - entry.enqueuedAt;
      const { expired, remainingMs } = resolveDeadlineBudget(
        deadlineMs,
        elapsedMs,
        this.deadlineMinAttemptBudgetMs
      );
      if (expired) {
        this.expireDeliveryDeadline(entry, id, traceId, tenant, logicalEndpoint, target, elapsedMs, deadlineMs);
        return;
      }
      if (this.deadlinePropagateBudget) dispatchBudgetMs = remainingMs;
    }
    // WR-50: the pause lands before any gate is touched — a timer that
    // fired in the same tick as the pause parks instead of dispatching,
    // so a paused delivery consumes no quota token, no breaker verdict,
    // and no urgent-lane token. It was due now, so it resumes promptly.
    if (this.pausedEndpoints.has(logicalEndpoint)) {
      this.park(id, 0);
      return;
    }
    // WR-150: the auto-disable gate sits next to the pause — an explicit
    // operator hold (pause) still wins over the automatic health gate,
    // but a merely disabled endpoint never consumes a gate, a token, or
    // an attempt: the delivery dead-letters immediately.
    if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target)) return;
    // WR-52: delivery time window ("quiet hours") — second only to the
    // manual pause. Outside a configured window the delivery is parked
    // until the window opens: it stays queued with its attempt count
    // intact and consumes nothing — no quota token, no breaker verdict,
    // no retry-budget token, no dead-letter. The re-schedule targets the
    // window's opening instant (inclusive open edge), so boundary races
    // resolve as "flush at window open".
    if (this.deliveryWindow !== undefined && !this.deliveryWindow.isOpen(logicalEndpoint)) {
      this.recordDeliveryWindowStat(tenant, logicalEndpoint);
      this.deliveryWindow.noteDelayed(logicalEndpoint);
      this.schedule(id, this.deliveryWindow.msUntilOpen(logicalEndpoint));
      return;
    }
    // WR-127: one-shot maintenance windows — orthogonal to WR-52's
    // recurring quiet hours, so either gate parks the item. Inside a
    // maintenance window the delivery is parked until the window ends:
    // it stays queued with its attempt count intact and consumes
    // nothing — no quota token, no circuit-breaker verdict, no
    // retry-budget token, no dead-letter. The re-schedule targets the
    // window's end instant (exclusive edge), so boundary races resolve
    // as "flush at window close". The first parked delivery per window
    // announces the transition (`maintenance_window_opened` via the
    // module's onTransition).
    if (this.maintenanceWindow !== undefined && this.maintenanceWindow.isParked(logicalEndpoint)) {
      this.recordMaintenanceWindowStat(tenant, logicalEndpoint);
      this.maintenanceWindow.noteDelayed(logicalEndpoint);
      this.maintenanceWindow.announcePark(logicalEndpoint);
      this.schedule(id, this.maintenanceWindow.msUntilOpen(logicalEndpoint));
      return;
    }
    // WR-137: tenant monthly delivery budget — checked before the
    // quota gate, so an over-budget tenant consumes neither a quota
    // token, a retry-budget token, nor a circuit-breaker verdict. Like
    // quota, an over-budget attempt is rescheduled at the next budget
    // window (the next UTC month) — never dropped. The first
    // over-budget verdict per tenant per month fires the
    // `budget_exceeded` audit hook; tenants without a configured budget
    // are unlimited, so this is a no-op by default.
    const budgetVerdict = this.budget.checkOver(tenant);
    if (budgetVerdict.over) {
      this.recordBudgetDelayed(budgetVerdict.tenant);
      if (budgetVerdict.auditDue) {
        this.onBudgetExceeded?.({
          event: "budget_exceeded",
          tenant: budgetVerdict.tenant,
          deliveriesPerMonth: budgetVerdict.budget as number,
          used: budgetVerdict.used,
          month: budgetVerdict.month,
          at: budgetVerdict.at,
        });
      }
      this.schedule(id, budgetVerdict.retryAfterMs + this.random() * 50);
      return;
    }
    // WR-145: per-endpoint delivery dry-run drill mode. The drill
    // dispatches *here* — after every parking gate (ordered, deadline,
    // pause, window, maintenance, tenant budget) but before the quota
    // gate and everything control-plane below it. The drill answers
    // with a canned response instead of a physical outbound request and
    // never writes the breaker, the dead-letter queue, the retry
    // budget, quotas, or the urgent lane (control plane: read zero,
    // write zero). Operational parking above still applies: a drill for
    // a paused endpoint parks like a real delivery.
    const dryRunCfg = this.dryRunConfigs.get(logicalEndpoint);
    if (dryRunCfg !== undefined && dryRunCfg.enabled) {
      await this.deliverDryRun(id, entry, traceId, tenant, logicalEndpoint, target, dryRunCfg, force);
      return;
    }
    // Per-endpoint quota first: an exhausted budget delays the attempt
    // (rescheduled at the next token refill) instead of burning the retry
    // budget or tripping the circuit against a downstream we are
    // voluntarily throttling. A little jitter keeps many delayed items
    // from re-checking in lockstep. WR-48: the budget is per
    // (tenant, endpoint).
    const quota = this.quotaFor(tenant);
    if (quota && !quota.take(target)) {
      this.recordQuotaStat(tenant, target);
      this.schedule(id, quota.msUntilToken(target) + this.random() * 50);
      return;
    }
    // WR-97: per-(tenant, endpoint) outbound rate limiting, "queue" mode.
    // An over-limit attempt is rescheduled for the next token refill —
    // never dropped, never charged to the retry budget, and never shown
    // to the circuit breaker, the WR-59 adaptive backoff, or the WR-94
    // AIMD controller as an outcome: a throttled wait is not a delivery
    // outcome, exactly like the quota gate above. WR-91: the rescheduled
    // delivery keeps its full lifecycle — it still dispatches through
    // the coalescing sender and may merge with an in-flight identical
    // attempt. In "reject-429" mode the intake already answered 429 and
    // consumed the token, so this gate never denies there.
    const tenantLimiter = this.tenantRateLimiter;
    if (tenantLimiter !== undefined && tenantLimiter.mode() === "queue") {
      const rlVerdict = tenantLimiter.take(tenant, target);
      if (!rlVerdict.ok) {
        this.recordTenantRateLimitedEvent({
          eventId: id,
          traceId,
          ...(tenant === undefined ? {} : { tenant }),
          endpoint: target,
          retryAfterMs: rlVerdict.retryAfterMs,
        });
        // A little jitter keeps many delayed items from re-checking in lockstep.
        // The +1ms guard: `retryAfterMs` is computed against the
        // floored `Date.now()` the limiter refills by, while the
        // timer truncates its float delay — without the guard the
        // re-check can land 1ms before the refill instant, draw a
        // spurious second denial (tokens 0.99 at 10/s), and bump the
        // `limited` counter for a wait that was already served (the
        // 2026-12-19 CI flake: limited 2 !== 1).
        this.schedule(id, rlVerdict.retryAfterMs + 1 + this.random() * 50);
        return;
      }
    }
    // WR-154: per-endpoint outbound token-bucket rate limiting. An
    // over-limit attempt is rescheduled for the next token refill —
    // never dropped, never charged to the retry budget, and never shown
    // to the circuit breaker as an outcome: a throttled wait is not a
    // delivery outcome, exactly like the WR-97 gate above (tenant
    // agnostic here). Orthogonal to WR-150 auto-disable: throttling
    // only paces, only auto-disable stops delivery. WR-97's canonical
    // `rate_limited` OTLP event is reused for the throttled attempt.
    const outLimiter = this.outboundRateLimiter;
    if (outLimiter !== undefined) {
      const outVerdict = outLimiter.take(target);
      if (!outVerdict.ok) {
        this.recordTenantRateLimitedEvent({
          eventId: id,
          traceId,
          endpoint: target,
          retryAfterMs: outVerdict.retryAfterMs,
        });
        // A little jitter keeps many delayed items from re-checking in lockstep.
        // The +1ms guard is the WR-97 gate's: the timer truncates its
        // float delay while the limiter refills by floored
        // `Date.now()`, so an unguarded re-check can land 1ms before
        // the refill instant and draw a spurious second denial.
        this.schedule(id, outVerdict.retryAfterMs + 1 + this.random() * 50);
        return;
      }
    }
    let probe = false;
    const breaker = this.breakerFor(tenant);
    if (breaker) {
      const verdict = breaker.shouldAllow(target);
      if (!verdict.allowed) {
        // Circuit open (or its probe slot busy): park the attempt until the
        // cooldown elapses instead of burning the retry budget against a
        // known-down endpoint. A little jitter keeps many parked items from
        // re-checking in lockstep.
        this.circuitBlocked += 1;
        // WR-685: per-(tenant, endpoint) split of the same park.
        const blockedKey = tenantScopeKey(tenant, target);
        const blockedRow = this.circuitBlockedBy.get(blockedKey);
        if (blockedRow === undefined) {
          this.circuitBlockedBy.set(blockedKey, {
            endpoint: target,
            ...(tenant === undefined ? {} : { tenant }),
            blocked: 1,
          });
        } else {
          blockedRow.blocked += 1;
        }
        this.schedule(id, breaker.retryInMs(target) + this.random() * 100);
        return;
      }
      probe = verdict.probe;
    }
    // WR-199: endpoint dependency graph. While any (transitive)
    // dependency's circuit is not closed the dependent pauses: the
    // delivery is parked and re-checked, never dispatched — no
    // retry-budget token burned, no attempt consumed, no verdict
    // reported to the dependent's own circuit breaker. Blocked /
    // unblocked transitions are edge-triggered into
    // onEndpointDependencyBlocked / onEndpointDependencyUnblocked (the
    // server audits them as endpoint_dependency_blocked/unblocked).
    if (this.endpointDependencies !== undefined) {
      const blockedBy = this.dependencyBlocker(tenant, target);
      const scopeKey = tenantScopeKey(tenant, target);
      if (blockedBy !== undefined) {
        if (probe) breaker?.cancelProbe(target);
        this.dependencyParkedBy.set(scopeKey, (this.dependencyParkedBy.get(scopeKey) ?? 0) + 1);
        if (!this.dependencyBlockedBy.has(scopeKey)) {
          this.dependencyBlockedBy.set(scopeKey, blockedBy);
          this.dependencyTransitionsBy.set(
            scopeKey,
            (this.dependencyTransitionsBy.get(scopeKey) ?? 0) + 1
          );
          this.onEndpointDependencyBlocked?.({
            endpoint: target,
            dependency: blockedBy,
            ...(tenant === undefined ? {} : { tenant }),
          });
        }
        // Recheck at the dependency's own cooldown horizon when known —
        // the earliest honest moment it could have recovered — else the
        // configured fallback. A little jitter keeps many parked
        // dependents from re-checking in lockstep.
        const depBreaker = this.breakerFor(tenant);
        const depWaitMs = depBreaker !== undefined ? depBreaker.retryInMs(blockedBy) : 0;
        this.schedule(id, (depWaitMs > 0 ? depWaitMs : this.dependencyRecheckMs) + this.random() * 100);
        return;
      }
      const wasBlockedBy = this.dependencyBlockedBy.get(scopeKey);
      if (wasBlockedBy !== undefined) {
        this.dependencyBlockedBy.delete(scopeKey);
        this.dependencyTransitionsBy.set(
          scopeKey,
          (this.dependencyTransitionsBy.get(scopeKey) ?? 0) + 1
        );
        this.onEndpointDependencyUnblocked?.({
          endpoint: target,
          dependency: wasBlockedBy,
          ...(tenant === undefined ? {} : { tenant }),
        });
      }
    }
    // Fast-lane admission: every urgent attempt costs one token from the
    // endpoint's bucket. An empty bucket degrades the item to the normal
    // lane — the delivery still happens, just with exponential backoff —
    // so the lane can never be used to flood a downstream.
    //
    // WR-121: before the bucket, the consecutive-occupancy starvation
    // guard caps how long the fast lane may stay occupied in a row. After
    // `maxConsecutiveUrgent` consecutive urgent admissions, the next
    // urgent item is force-downgraded to the normal lane (audited as
    // `urgent_downgraded`, never consuming a token) — so a sustained
    // urgent flood cannot occupy the fast lane forever, and the normal
    // lane keeps at least 1/(N+1) of the admission slots under sustained
    // contention. Any normal admission — or any downgrade — resets the
    // streak, so genuinely interleaved demand never trips the guard.
    // Disabled (unset): the helper short-circuits and this behaves
    // exactly like the pre-WR-121 code above.
    if (entry.priority === "urgent") {
      const guard = this.checkUrgentConsecutiveGuard(target);
      if (guard.fired) {
        this.recordUrgentStat(target, "downgraded");
        // `fired` implies the guard is enabled, so the bound is set.
        const max = this.maxConsecutiveUrgent as number;
        this.onUrgentDowngraded?.({
          event: "urgent_downgraded",
          endpoint: target,
          id,
          traceId,
          consecutiveUrgent: guard.streak,
          maxConsecutiveUrgent: max,
        });
        entry.priority = "normal";
      } else if (!this.urgentLimiter.take(target)) {
        this.recordUrgentStat(target, "throttled");
        entry.priority = "normal";
        this.resetUrgentConsecutive(target);
      }
    } else {
      this.resetUrgentConsecutive(target);
    }
    const fastLane = entry.priority === "urgent";
    // WR-35 starvation guard: both lanes take a dispatch turn from the
    // deficit round-robin scheduler at the actual dispatch point, *before*
    // the concurrency limiter. Turn-first matters: the granted turn marks
    // the delivery as backlogged demand (see `undispatchedNormal`) from
    // grant time, so the scheduler never sees a transient "drained"
    // backlog while a normal delivery moves from the limiter queue to its
    // dispatch. The fast lane still bypasses the concurrency limiter below
    // (its bound stays the token bucket above — the gate adds no second
    // rate limit), but while normal deliveries are backlogged, urgent
    // turns are paced so normal keeps at least minNormalShare of dispatch
    // turns. Work-conserving: with no normal backlog an urgent turn is
    // granted immediately, and the normal lane is never delayed by the
    // gate at all.
    const releaseTurn = await this.laneScheduler.acquireTurn(
      target,
      fastLane ? "urgent" : "normal"
    );
    // WR-51 + WR-140 + WR-06: released by the finally below; undefined
    // until their gate is acquired. Declared outside the try on purpose:
    // besides early bail-outs, Node v24.20.0 has a scope bug where a
    // `const` declared inside a `try` block is invisible in its
    // `finally` (ReferenceError, not TDZ) — hoisting is the workaround.
    let releaseGlobalSlot: (() => void) | undefined;
    let releaseTenantSlot: (() => void) | undefined;
    let releaseLimiter: (() => void) | undefined;
    // WR-312: declared outside the try for the same V8 scope reason as
    // the releases above — the finally below must see it.
    let releaseBulkhead: (() => void) | undefined;
    try {
      // The queue may have stopped, or the item may have been settled, while
      // we waited for a turn or a concurrency slot. Bail out; the releases
      // cascade to the next waiters so nobody hangs.
      if ((!this.running && !force) || !this.queue.has(id)) {
        if (probe) breaker?.cancelProbe(target);
        return;
      }
      // WR-50: a pause that landed mid-wait parks the delivery instead of
      // dispatching it — no attempt is made, nothing is consumed, the
      // item stays queued for `resumeEndpoint`. (In-flight deliveries
      // are never cancelled; only future scheduling is held.)
      if (this.pausedEndpoints.has(logicalEndpoint)) {
        if (probe) breaker?.cancelProbe(target);
        this.park(id, 0);
        return;
      }
      // WR-150: a disable that landed before the global gate dead-letters
      // the delivery instead of dispatching it — terminal, not parked.
      if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target, probe, breaker)) return;
      // WR-167: relay-level global outbound rate gate — the outermost
      // dispatch gate, ahead of the WR-51 concurrency gate: waiting for
      // a token holds no concurrency slot, and a paused endpoint
      // (checked above) never waits on the gate. Waiting consumes
      // nothing — no retry budget, no breaker verdict, no quota token —
      // and the delivery is never dropped, only delayed. The urgent
      // lane does not bypass it: the rate is relay-level egress
      // capacity, not per-endpoint policy.
      if (this.globalRateLimiter !== undefined) {
        await this.globalRateLimiter.acquire();
        // The queue may have stopped, or the endpoint paused, while we
        // waited for a token: re-check liveness before taking a slot.
        // The gate holds no slot, so there is nothing to release here —
        // the waiters woken by releaseWaiters() bail out below.
        if ((!this.running && !force) || !this.queue.has(id)) {
          if (probe) breaker?.cancelProbe(target);
          return;
        }
      }
      // WR-51: relay-level global dispatch gate — the outermost of the
      // three dispatch gates, so quota/circuit/budget verdicts and lane
      // ordering are all settled before a global slot is taken, and a
      // paused endpoint (checked above) never holds a slot while parked.
      // The urgent lane bypasses the per-endpoint limiter and the WR-140
      // tenant gate (both are tenant policy) but NOT this gate: the cap
      // is relay-level capacity, not per-endpoint policy.
      releaseGlobalSlot = await this.globalGate.acquire();
      // The gate may have woken us via releaseWaiters() during
      // stop()/shutdown(), or the pause may have landed while we waited:
      // re-check liveness before touching the sender. The finally below
      // releases the slot on every path, exactly once.
      if ((!this.running && !force) || !this.queue.has(id)) {
        if (probe) breaker?.cancelProbe(target);
        return;
      }
      if (this.pausedEndpoints.has(logicalEndpoint)) {
        if (probe) breaker?.cancelProbe(target);
        this.park(id, 0);
        return;
      }
      // WR-150: a disable that landed while waiting for the global slot
      // dead-letters instead of dispatching — the slot is released by
      // the finally below, exactly once.
      if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target, probe, breaker)) return;
      // WR-140: per-tenant dispatch gate — inside the global gate,
      // outside the per-endpoint limiter: the last tenant-granularity
      // gate before the sender. Tenant-less deliveries skip it entirely
      // (zero behavior change vs pre-WR-140); the urgent lane bypasses it
      // like the per-endpoint limiter, so an urgent delivery never waits
      // behind queued normal deliveries of its tenant. Each tenant's
      // waiters queue against that tenant's own cap only.
      if (tenant !== undefined && !fastLane) {
        releaseTenantSlot = await this.tenantGates.acquire(tenant);
        // Same wake-up re-check as the global gate above.
        if ((!this.running && !force) || !this.queue.has(id)) {
          if (probe) breaker?.cancelProbe(target);
          return;
        }
        if (this.pausedEndpoints.has(logicalEndpoint)) {
          if (probe) breaker?.cancelProbe(target);
          this.park(id, 0);
          return;
        }
        // WR-150: a disable that landed while waiting for the tenant
        // slot dead-letters instead of dispatching.
        if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target, probe, breaker)) return;
      }
      // WR-06: per-endpoint concurrency limiter — the innermost gate
      // since WR-140 moved it inside the tenant gate. The fast lane
      // bypasses it entirely: an urgent delivery never waits behind
      // queued normal deliveries. Its own bound is the token bucket
      // above. WR-48: the limiter is per (tenant, endpoint).
      releaseLimiter = fastLane ? undefined : await this.limiterFor(tenant).acquire(target);
      // The limiter may have queued us while the queue stopped or the
      // endpoint paused: re-check liveness before touching the sender.
      if ((!this.running && !force) || !this.queue.has(id)) {
        if (probe) breaker?.cancelProbe(target);
        return;
      }
      if (this.pausedEndpoints.has(logicalEndpoint)) {
        if (probe) breaker?.cancelProbe(target);
        this.park(id, 0);
        return;
      }
      // WR-150: a disable that landed while queued for the per-endpoint
      // limiter dead-letters instead of dispatching.
      if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target, probe, breaker)) return;
      // WR-312: per-endpoint bulkhead — the innermost gate, after the
      // per-endpoint limiter and before the sender: the (tenant,
      // endpoint) bulkhead sheds excess load fail-fast instead of
      // queueing it unboundedly behind a slow downstream. The fast lane
      // bypasses it like the limiter (an urgent delivery never waits
      // behind queued normal deliveries). A rejection is backpressure,
      // not a failed attempt: it is caught below and rescheduled
      // without consuming an attempt, a breaker verdict, or the retry
      // budget — and it never dead-letters on its own.
      if (!fastLane) {
        const bulkheads = this.bulkheadsFor(tenant);
        if (bulkheads !== undefined) {
          try {
            releaseBulkhead = await bulkheads.acquire(target);
          } catch (err) {
            if (err instanceof BulkheadRejectedError) {
              // The endpoint was never contacted: cancel the probe
              // permit (no verdict — the attempt never ran) and take
              // the normal retryable scheduling tail without
              // incrementing the attempt count.
              if (probe) breaker?.cancelProbe(target);
              this.handleBulkheadRejection(entry, id, traceId, tenant, logicalEndpoint, target, err);
              return;
            }
            throw err;
          }
          // The bulkhead may have queued us while the queue stopped or
          // the endpoint paused: re-check liveness before touching the
          // sender, exactly like the limiter above.
          if ((!this.running && !force) || !this.queue.has(id)) {
            if (probe) breaker?.cancelProbe(target);
            return;
          }
          if (this.pausedEndpoints.has(logicalEndpoint)) {
            if (probe) breaker?.cancelProbe(target);
            this.park(id, 0);
            return;
          }
          // WR-150: a disable that landed while queued for the bulkhead
          // dead-letters instead of dispatching.
          if (this.deadLetterIfEndpointDisabled(entry, id, traceId, target, probe, breaker)) return;
        }
      }
      // A normal dispatch earns the urgent lane its proportional deficit
      // (only while urgent demand is backlogged) — the DRR earning event.
      // Runs after the innermost gate granted (the per-endpoint limiter
      // since WR-140 moved it inside the tenant gate): the turn stays
      // tracked as undispatched while the delivery waits on any gate, so
      // the scheduler never sees a transient "drained" backlog while a
      // normal delivery moves from a gate queue to its dispatch — the
      // same invariant the limiter-outermost order provided before.
      if (!fastLane) this.laneScheduler.recordNormalDispatch(target);
      // WR-85: the exact wire copy this attempt sends. Shadow targets
      // receive this same item (payload, headers, 0-based `attempt`
      // index) with only the `targetUrl` swapped, so an independent
      // sender copy rebuilds the identical wire request (signature,
      // idempotency key, compression). Captured before the attempt so
      // the failure path's `entry.attempt += 1` cannot leak into the
      // mirrored attempt number.
      const wireCopy: RetryItem = { ...entry, targetUrl: target };
      // WR-99: stamp this dispatch's remaining deadline budget on the
      // wire copy — the sender caps the per-attempt downstream call at
      // it, so queue wait and the call share one SLO pool.
      if (dispatchBudgetMs !== undefined) wireCopy.deadlineBudgetMs = dispatchBudgetMs;
      // WR-166: stamp the endpoint's p99-derived per-attempt cap. It is
      // undefined when the feature is off, so custom senders see no change.
      const adaptiveTimeoutMs = this.adaptiveTimeout?.timeoutFor(target);
      if (adaptiveTimeoutMs !== undefined) wireCopy.adaptiveTimeoutMs = adaptiveTimeoutMs;
      // WR-85: mirror-once guard — the success path mirrors right after
      // the sender settles, but a later throw in the same attempt (e.g.
      // a failed WR-37 response validation) lands in the catch below,
      // which mirrors failures: the flag keeps it exactly one mirror per
      // shadow target per attempt.
      let shadowMirrored = false;
      const mirrorShadow = (): void => {
        if (shadowMirrored) return;
        shadowMirrored = true;
        // Fire-and-forget: the main path never waits, and shadow
        // outcomes never touch retry / dead-letter / circuit / quota
        // bookkeeping or the main delivery counters.
        this.shadow?.mirror(logicalEndpoint, wireCopy, tenant, traceId, entry.attempt + 1);
      };
      // WR-91: whether this attempt led the physical outbound request
      // (true) or rode another delivery's in-flight attempt (false).
      // Declared outside the try on purpose: Node v24 (V8) has a scope
      // bug where a `const` declared inside a `try` block is invisible in
      // its `catch`/`finally` (ReferenceError, not TDZ) — the catch below
      // reads this flag, so it must be hoisted (same reason as
      // `releaseGlobalSlot` above).
      let attemptLeads = true;
      // WR-151: start the per-attempt `relay.delivery` span (and the
      // `relay.dispatch` span on the first attempt). Declared outside the
      // try for the same V8 scope reason as `attemptLeads` above — the
      // finally below must see it. A no-op returning `undefined` when
      // tracing is off or the delivery is unsampled.
      const otelAttempt = this.otelTracer?.startAttempt(entry, entry.attempt + 1);
      let otelAttemptOk = false;
      let otelAttemptError: string | undefined;
      try {
        // Pinned copy: the sender sees the physical target chosen above,
        // so a failover switch mid-flight cannot reroute this attempt.
        // WR-91: the coalescing wrapper (when enabled) decides
        // leader/follower synchronously inside the sender call and
        // records it on the wire copy before the promise is returned, so
        // the flag is already set when it is read below.
        // WR-678: a `srv+https://_service._proto.host/path` physical
        // target is resolved to its SRV-selected host:port for this
        // attempt only — the queued item keeps the logical target, so
        // retries re-resolve (TTL cache permitting). A discovery
        // failure throws here, before the sender runs: fail-closed,
        // classified retryable by the catch below, never a guessed
        // fallback host.
        if (this.srvDiscovery !== undefined && target.startsWith("srv+")) {
          wireCopy.targetUrl = await this.resolveSrvTargetUrl(target);
        }
        const sendPromise = this.sender(wireCopy);
        attemptLeads = this.coalescer?.wasLeader(wireCopy) ?? true;
        if (!attemptLeads && probe) {
          // A follower never records a breaker outcome — the leader owns
          // the physical attempt's verdict — so a granted half-open probe
          // permit would dangle unsettled: release it now. `cancelProbe`
          // is the breaker's exactly-once "the probe never ran"
          // settlement, keeping the settle-exactly-once contract intact.
          breaker?.cancelProbe(target);
          probe = false;
        }
        const response = await sendPromise;
        // WR-85: the main attempt completed — mirror the wire copy to
        // the shadow targets.
        mirrorShadow();
        // WR-54: summarize the downstream response for the audit trail. A
        // `void` sender (no response visibility) yields an honest
        // all-"unavailable" summary — never fabricated numbers.
        const responseSummary = summarizeDownstreamResponse(response);
        if (this.responseBodyCapture && response !== undefined) {
          // Opt-in full body capture: sealed with the WR-11 encryptor
          // before it ever touches the audit log. The constructor
          // guarantees an encryptor exists when this flag is on.
          // WR-72: masking runs before sealing — the raw values never
          // reach the ciphertext.
          const encryptor = this.payloadEncryptor as PayloadEncryptor;
          responseSummary.capturedBody = encryptor.encrypt(
            this.maskResponseBody(target, response.body)
          );
        }
        // WR-37: the transport succeeded (2xx); the validator decides
        // whether the body actually means success. A failing verdict
        // becomes a SemanticDeliveryError, which the catch below treats
        // like any retryable delivery failure — classified "retryable",
        // so consecutive semantic failures trip the circuit breaker and
        // the accepted→delivered latency clock keeps running.
        const validator =
          this.endpointResponseValidators.get(target) ??
          this.endpointResponseValidators.get(logicalEndpoint) ??
          this.globalResponseValidator;
        if (validator !== undefined && response !== undefined) {
          let verdict: boolean | string;
          try {
            verdict = validator(response);
          } catch (verr) {
            // Fail-closed: a throwing validator never accidentally
            // blesses a response it could not evaluate.
            throw new SemanticDeliveryError(verr instanceof Error ? verr.message : String(verr));
          }
          if (verdict !== true) {
            throw new SemanticDeliveryError(
              typeof verdict === "string" && verdict.length > 0 ? verdict : "validator returned false"
            );
          }
        }
        // WR-118: per-endpoint declarative response assertions — the
        // declarative sibling of the WR-37 validators above. They run on
        // responses that would otherwise be delivered. A status outside
        // the rule's whitelist (default: all 2xx) keeps the WR-30
        // classification — thrown as the default sender's own
        // `HttpDeliveryError`, so a custom sender that returns (instead
        // of throwing on) a non-whitelisted status is treated exactly
        // like the default sender's non-2xx. A whitelisted status whose
        // body fails the assertions becomes an `AssertionFailedError`:
        // classified "assertion_failed" (retryable), so it takes the
        // normal backoff lane, trips the WR-10 breaker like any
        // retryable failure, and honors the retry budget. Evaluation is
        // fail-closed — a non-JSON body or an evaluation error counts
        // as an assertion failure, never a silent pass.
        const assertionRule =
          this.responseAssertionRules.get(target) ??
          this.responseAssertionRules.get(logicalEndpoint);
        if (assertionRule !== undefined && response !== undefined) {
          if (!isResponseStatusWhitelisted(response.statusCode, assertionRule)) {
            throw new HttpDeliveryError(response.statusCode);
          }
          const assertionVerdict = evaluateResponseAssertionRule(assertionRule, response.body);
          if (!assertionVerdict.passed) {
            const reason = assertionVerdict.reason ?? "assertion failed";
            this.recordAssertionFailure(tenant, target);
            this.onAssertionFailure?.({
              id: entry.id,
              traceId,
              ...(tenant === undefined ? {} : { tenant }),
              endpoint: target,
              attempts: entry.attempt + 1,
              reason,
            });
            throw new AssertionFailedError(target, reason, response.statusCode);
          }
        }
        // WR-91: only the leader records the downstream-facing control
        // plane — one physical attempt, one breaker verdict. Followers
        // keep their own audit/counters/latency below, untouched.
        if (attemptLeads) {
          breaker?.recordSuccess(target);
          // WR-150: a delivered attempt resets the auto-disable streak —
          // same verdict rule as the breaker (one physical attempt, one
          // verdict), kept in a separate streak so the two gates stay
          // orthogonal.
          this.autoDisable?.recordSuccess(target);
          // WR-59: a delivered attempt cools the endpoint's adaptive base
          // toward the floor.
          this.adaptiveBackoffFor(tenant)?.recordOutcome(target, true);
          // WR-94: a delivered attempt cools the endpoint's adaptive
          // concurrency limit (additive increase on a healthy window).
          this.adaptiveConcurrencyFor(tenant)?.recordOutcome(target, true);
          // WR-148: a delivered attempt steps the slow-start ramp up the
          // curve (only while a recovery is ramping — a no-op otherwise).
          this.slowStartFor(tenant)?.recordOutcome(target, true);
          // WR-149: index the delivered (endpoint, payload) pair so a
          // later dead-letter replay of the same event can be suppressed
          // when the downstream already holds a newer copy (the
          // lost-response payment-callback case).
          this.replayIdempotencyFor(tenant)?.recordDelivered(target, entry.payload);
          this.failover?.recordOutcome(logicalEndpoint, target, true);
          this.canary?.recordOutcome(logicalEndpoint, target, true);
          // WR-66: an answering target is a healthy target — same rule as
          // failover; non_retryable delivery outcomes feed both routers so
          // their per-target health counters agree.
          this.weighted?.recordOutcome(logicalEndpoint, target, true);
          // WR-202: the same verdict rule feeds the consistent-hash
          // ring's per-target health counters.
          this.consistentHash?.recordOutcome(logicalEndpoint, target, true);
        }
        // WR-49: journal before the in-memory delete — a crash between the
        // two redelivers (at-least-once), never loses.
        if (this.durable !== undefined) {
          this.durable.appendDelivered(id);
          this.durablePendingRetry.delete(id);
          this.compactDurable();
        }
        this.queue.delete(id);
        // WR-143: the delivery settled — consume the phase-timeout
        // attribution for the slo_missed block below, then drop it.
        const phaseTimeout = this.phaseTimeoutByDelivery.get(id);
        // WR-193: the retry sequence is over — drop its decorrelated-walk state.
        this.decorrelatedPrevSleep.delete(id);
        this.phaseTimeoutByDelivery.delete(id);
        // WR-113: settle the ordered line — a settled head wakes the next head.
        this.orderedSettle(entry.targetUrl, id);
        this.bumpPending(entry.tenantId, entry.targetUrl, -1);
        // WR-100: a genuinely successful delivery restarts the endpoint's
        // idle clock. Semantic/validator rejections and non-retryable
        // outcomes land in the dead-letter path instead — never here — so
        // they correctly leave the baseline untouched (WR-30).
        this.recordEndpointSuccess(entry.targetUrl);
        this.armedNextAt.delete(id);
        this.recordDelivery(tenant, target, "delivered");
        // WR-151: the attempt succeeded — the span ends `ok` in the
        // finally below.
        otelAttemptOk = true;
        // WR-137: count the terminal delivery against the tenant's
        // monthly budget (the WR-78 billing vocabulary — retries and
        // dead letters never count).
        this.budget.recordDelivered(tenant);
        // WR-185: advance the endpoint's delivery watermark — the
        // consecutive-delivered prefix grows here, exactly once per
        // successfully delivered item (the ingress seq was stamped at
        // queue admission in `enqueueNow`; the logical endpoint is the
        // key, so failover/weighted physical-target resolution cannot
        // split one endpoint's watermark in two). Items predating the
        // feature carry no seq and are skipped; the call is idempotent,
        // so a duplicate report never moves the watermark twice.
        if (entry.ingressSeq !== undefined) {
          this.watermark?.markDelivered(entry.targetUrl, entry.ingressSeq);
        }
        if (fastLane) this.recordUrgentStat(target, "delivered");
        const latency = this.latencyFor(tenant);
        const latencyMs = latency?.recordDelivered(entry.id, target);
        // WR-166: same lifecycle event feeds the adaptive-timeout tracker.
        this.adaptiveTimeout?.recordDelivered(entry.id, target);
        // WR-196: same lifecycle event feeds the adaptive-max-delay
        // tracker — the success sample relaxes the endpoint's adapted
        // backoff cap toward its p99-derived target.
        this.adaptiveMaxDelay?.recordDelivered(entry.id, target);
        if (latencyMs !== undefined) {
          // The histogram samples the same delivery the JSON latency stats
          // do — accepted→delivered, dead letters excluded by `discard()`.
          // WR-48: the histogram is per (tenant, endpoint).
          this.recordLatencySample(tenant, target, latencyMs);
        }
        // WR-677: feed the changepoint detector the same
        // accepted→delivered sample (its own accepted clock supplies
        // the value when WR-13 latency tracking is off). Observe-only
        // and exception-swallowing — never affects this delivery.
        this.observeLatencyChangepoint(target, latencyMs, entry.id);
        // WR-179: leader-only, like the breaker verdict above — one
        // physical attempt, one health observation. The delivered
        // latency sample feeds the p95 term in the same evaluation.
        if (attemptLeads) this.recordHealthOutcome(tenant, target, true, latencyMs);
        // WR-95: record this delivery's measured phase breakdown.
        // Leader-only, like the other control-plane verdicts above — one
        // physical attempt, one phase sample.
        if (attemptLeads && response !== undefined && response.phases !== undefined) {
          this.latencyPhasesFor(tenant)?.recordPhases(target, response.phases);
        }
        if (latencyMs !== undefined && latency && latencyMs > latency.sloMs) {
          // WR-95: attribute the miss to the phase that dominated this
          // delivery's latency. Prefer this delivery's own measured
          // breakdown; fall back to the endpoint's recent phase
          // distribution (e.g. when this attempt rode a coalesced
          // leader's physical request).
          const phaseBreakdown =
            attemptLeads && response !== undefined ? response.phases : undefined;
          const phasesTracker = this.latencyPhasesFor(tenant);
          const dominantPhase =
            dominantPhaseOf(phaseBreakdown) ?? phasesTracker?.dominantPhase(target);
          // WR-143: attribute the miss to the phase whose budget fired
          // on this delivery's attempts, if any — the phase name only,
          // never fabricated durations (consumed at settle above).
          this.onSloMiss?.({
            id: entry.id,
            traceId,
            ...(tenant === undefined ? {} : { tenant }),
            endpoint: target,
            latencyMs,
            sloMs: latency.sloMs,
            ...(dominantPhase === undefined ? {} : { dominantPhase }),
            ...(phaseBreakdown === undefined ? {} : { phaseBreakdown }),
            ...(phaseTimeout === undefined ? {} : { phaseTimeout }),
          });
        }
        // WR-71: one sample landed and the backlog shrank — re-evaluate
        // the SLO risk for the logical endpoint.
        this.evaluateSloRisk(tenant, entry.targetUrl);
        // The hooks see the physical target the delivery actually went to.
        this.onDelivered?.({ ...entry, targetUrl: target }, entry.attempt + 1, responseSummary);
        // WR-155: terminal receipt — the business-semantic delivery
        // record. `latencyMs` prefers the WR-13 accepted→delivered
        // measure; the enqueuedAt fallback keeps it always present when
        // latency tracking is off.
        this.emitDeliveryReceipt({
          deliveryId: entry.id,
          endpoint: target,
          attempt: (entry.attempt ?? 0) + 1,
          latencyMs:
            latencyMs ??
            Math.max(0, this.receiptNow() - (entry.enqueuedAt ?? this.receiptNow())),
          ...(typeof responseSummary?.statusCode === "number"
            ? { statusCode: responseSummary.statusCode }
            : {}),
          outcome: "delivered",
          ...(entry.traceId === undefined ? {} : { traceId: entry.traceId }),
          ...(tenant === undefined ? {} : { tenant }),
        });
        // WR-106: count the member's ack toward its fan-out quorum.
        // Unknown ids (non-members) are ignored.
        this.quorum?.recordDelivered(entry.id, {
          targetUrl: target,
          traceId,
          ...(tenant === undefined ? {} : { tenant }),
        });
        const deliveredTraceSpan = this.traceSpanFor(entry, entry.attempt + 1);
        // WR-151: terminal — end the delivery's OTel trace (ending the
        // just-completed attempt span as ok) and hand it to the exporter.
        // A no-op when tracing is off or the delivery was unsampled.
        this.otelTracer?.terminal(entry, "delivered");
        this.emitDeliveryEvent({
          type: "delivered",
          id: entry.id,
          traceId,
          ...(tenant === undefined ? {} : { tenant }),
          targetUrl: target,
          attempts: entry.attempt + 1,
          bytesOut: entry.payload.length,
          at: new Date().toISOString(),
          // WR-146: a hedged delivery carries the marker the winning
          // response brought back.
          ...(response !== undefined && response.hedged === true ? { hedged: true as const } : {}),
          ...(deliveredTraceSpan === undefined ? {} : { traceSpan: deliveredTraceSpan }),
        });
        // WR-47: terminal state — fire the completion receipt (opt-in).
        this.callbacker?.notifyDelivered({
          id: entry.id,
          traceId,
          tenantId: tenant,
          targetUrl: target,
          attempts: entry.attempt + 1,
        });
      } catch (err) {
        // WR-85: the main attempt completed as a failure — mirror the
        // same wire copy before any classification, retry scheduling, or
        // dead-letter handling; the shadow copy must never influence
        // those paths. `mirrorShadow` is idempotent per attempt (see
        // above).
        mirrorShadow();
        if (err instanceof DeadlineBudgetTimeoutError) {
          // WR-99: the remaining deadline budget fired mid-call. The
          // physical attempt really happened, so the attempt count is
          // real — then the delivery expires exactly like the WR-76
          // queue-side path: audited, dead-lettered with its actual
          // attempt count, no backoff scheduled, no retry budget
          // consumed. No breaker verdict is recorded either: the
          // endpoint was cut off by our own SLO, not by a downstream
          // failure, so there is no failure signal to feed the breaker
          // (mirroring the WR-76 "never attempted" neutrality).
          entry.attempt += 1;
          // WR-341: deadlines are live-revisable, so a deadline deleted
          // after its budget was stamped leaves no entry here; the
          // `?? 0` covers that case — the stamped budget still fired,
          // so the delivery still expires with its actual attempt count.
          const dl = this.deliveryDeadlines?.get(logicalEndpoint) ?? 0;
          this.expireDeliveryDeadline(
            entry,
            id,
            traceId,
            tenant,
            logicalEndpoint,
            target,
            this.deadlineNow() - (entry.enqueuedAt ?? this.deadlineNow()),
            dl
          );
          return;
        }
        const classified = classifyFailure(err);
        const error = err instanceof Error ? err.message : String(err);
        // WR-151: the attempt failed — the span ends `error` in the
        // finally below, carrying the failure message.
        otelAttemptError = error;
        const at = new Date().toISOString();
        if (err instanceof PhaseTimeoutError) {
          // WR-143: remember the phase whose budget fired — a later SLO
          // miss on this delivery attributes to it ("firstByte blew the
          // budget"). Cleared when the delivery settles.
          this.phaseTimeoutByDelivery.set(id, err.phase);
        }
        if (err instanceof SemanticDeliveryError) {
          // WR-37: the downstream answered 2xx but the body said no.
          // Audited as `failed` with reason `semantic_failed`; the
          // failure then follows the normal retry / dead-letter /
          // circuit path below.
          this.onSemanticFailure?.({
            id: entry.id,
            traceId,
            ...(tenant === undefined ? {} : { tenant }),
            endpoint: target,
            attempts: entry.attempt + 1,
            reason: err.reason,
          });
        }
        if (classified.failureClass === "non_retryable") {
          // Poison payload (e.g. a 400 from the downstream): retrying can
          // never succeed, so dead-letter immediately instead of burning
          // the rest of the retry budget and the backoff clock. The
          // endpoint is *not* sick — it answered, it just said no — so the
          // circuit records a success rather than a failure (this also
          // settles a half-open probe exactly once, as the breaker
          // requires). Failover agrees: an answering target is a healthy
          // target.
          // WR-115: a PayloadTransformError is not a downstream verdict at
          // all — the wire request was never built, so the endpoint was
          // never contacted. The control plane (breaker, adaptive
          // backoff/concurrency, failover, weighted) must not learn
          // anything from it: recording a "success" would reset failure
          // streaks the endpoint actually earned.
          // WR-373: an OutboundSsrfBlockedError is the same shape — the
          // guard refused the lookup before connect, so the endpoint was
          // never contacted either. Recording a "success" would reset
          // failure streaks for an endpoint that was never even dialed.
          // WR-374: an EgressResidencyBlockedError is the same shape —
          // the gate refused the delivery before connect (a resolved
          // address outside the tenant's allowed countries), so the
          // endpoint was never contacted either.
          const reachedDownstream =
            !(err instanceof PayloadTransformError) &&
            !(err instanceof OutboundSsrfBlockedError) &&
            !(err instanceof EgressResidencyBlockedError);
          // WR-91: leader-only, like the success path above — a follower's
          // poison-payload verdict is logical (its own dead letter), not
          // a second physical observation of the endpoint.
          if (attemptLeads && reachedDownstream) {
            breaker?.recordSuccess(target);
            // WR-179: the downstream answered (a poison payload is not a
            // sick endpoint) — the health verdict agrees with the breaker.
            this.recordHealthOutcome(tenant, target, true);
            // WR-150: the downstream answered (poison payload, not a sick
            // endpoint) — resets the auto-disable streak like any success.
            this.autoDisable?.recordSuccess(target);
            // WR-59: the downstream answered (poison payload, not a sick
            // endpoint) — cools the adaptive base like any success.
            this.adaptiveBackoffFor(tenant)?.recordOutcome(target, true);
            // WR-94: a non-retryable downstream rejection is not a
            // congestion signal — the endpoint answered — so it feeds the
            // adaptive controller as a success, like the breaker verdict.
            this.adaptiveConcurrencyFor(tenant)?.recordOutcome(target, true);
            // WR-148: an answering endpoint steps the ramp too — it is not
            // a sick endpoint, even when the payload was rejected.
            this.slowStartFor(tenant)?.recordOutcome(target, true);
            this.failover?.recordOutcome(logicalEndpoint, target, true);
          this.canary?.recordOutcome(logicalEndpoint, target, true);
            this.weighted?.recordOutcome(logicalEndpoint, target, true);
            this.consistentHash?.recordOutcome(logicalEndpoint, target, true);
          }
          this.recordDelivery(tenant, target, "failed");
          entry.attempt += 1;
          this.moveToDeadLetter(entry, id, err, classified, at, traceId, target);
          return;
        }
        // WR-91: leader-only — one physical failure, one breaker event.
        // N followers recording the same failure would trip the circuit
        // N× faster than the downstream actually failed.
        if (attemptLeads) {
          // WR-101: an OCSP *query* failure (OcspError) is a local
          // telemetry outage, not a sick endpoint — it explicitly
          // bypasses the breaker verdict. A revoked certificate
          // (OcspRevokedError, a different class) is a real endpoint
          // failure and counts normally.
          if (!(err instanceof OcspError)) breaker?.recordFailure(target);
          // WR-179: the same WR-101 guard as the breaker — an OCSP query
          // failure is a local telemetry outage, not a sick endpoint, so
          // health and the breaker keep seeing the same events.
          if (!(err instanceof OcspError)) this.recordHealthOutcome(tenant, target, false);
          // WR-150: feed the auto-disable tracker the same leader-only
          // verdict the breaker gets — one physical failure, one streak
          // event. The WR-101 OCSP rule applies here too: a local
          // telemetry outage is not a sick endpoint, a revoked
          // certificate is. Edge-triggered: the first failure to reach
          // the threshold fires the transition hook exactly once.
          if (!(err instanceof OcspError)) {
            const outcome = this.autoDisable?.recordFailure(target);
            if (outcome?.disabled === true) {
              this.onEndpointAutoDisabled?.({
                endpoint: target,
                consecutiveFailures: outcome.consecutiveFailures,
                failureThreshold: outcome.failureThreshold,
              });
            }
          }
          // WR-59: a retryable failure heats the endpoint's adaptive base
          // toward the ceiling.
          this.adaptiveBackoffFor(tenant)?.recordOutcome(target, false);
          // WR-196: a retryable failure is the storm signal — it
          // tightens the endpoint's adaptive backoff cap toward the
          // floor (leader-only, one physical failure one tighten).
          this.adaptiveMaxDelay?.recordFailure(target);
          // WR-94: a retryable failure (429/5xx/timeout) is a congestion
          // signal — it feeds the adaptive concurrency controller, which
          // cuts the endpoint's limit multiplicatively once a full
          // outcome window looks congested.
          this.adaptiveConcurrencyFor(tenant)?.recordOutcome(target, false);
          // WR-148: a retryable failure mid-ramp drops the ramp back to
          // the floor instantly — the downstream flinched, so pacing
          // restarts. A no-op when no ramp is active.
          this.slowStartFor(tenant)?.recordOutcome(target, false);
          this.failover?.recordOutcome(logicalEndpoint, target, false);
          this.canary?.recordOutcome(logicalEndpoint, target, false);
          this.weighted?.recordOutcome(logicalEndpoint, target, false);
          this.consistentHash?.recordOutcome(logicalEndpoint, target, false);
        }
        this.recordDelivery(tenant, target, "failed");
        entry.attempt += 1;
        // WR-178: the per-status policy entry matched for this failure's
        // status code (exact selector beats class) governs the attempt
        // budget for this retry decision — a 429-answering payment hook
        // can keep a longer tail of attempts than the global budget
        // allows. The WR-172 named policy wins when no status selector
        // matched. The classification above is untouched: a
        // non-retryable 4xx (WR-30) never reaches this branch, so a
        // "4xx"/"400" policy entry can restate but never soften the
        // instant dead-letter — and non-HTTP failures (no status code)
        // fall straight through to the normal schedule.
        this.scheduleRetryAfterFailure(entry, id, traceId, tenant, logicalEndpoint, target, err, classified, at, fastLane);
      } finally {
        // WR-151: the attempt settled — end the per-attempt
        // `relay.delivery` span. When the delivery just reached a
        // terminal state, `terminal()` already ended and exported it,
        // so this is a no-op there; otherwise it closes this attempt's
        // span and the trace stays live for the next attempt.
        this.otelTracer?.endAttempt(entry, otelAttempt, otelAttemptOk, otelAttemptError);
      }
    } finally {
      // Released in reverse acquisition order: the bulkhead slot first
      // (innermost), then the limiter slot, then the tenant slot, then
      // the global slot, then the turn. Each release hands its slot to
      // that gate's oldest waiter, so the most-downstream waiter is
      // served first and every slot brackets its attempt exactly
      // (released once the attempt has settled: success,
      // failure-scheduled, or dead-lettered). The turn goes last: gate
      // waiters wake on microtasks, so at scheduler re-run time none has
      // dispatched yet and the scheduler still sees every queued
      // successor as backlogged — no transient dip that would
      // work-conservingly release parked urgent turns one dispatch early
      // (the WR-35 rationale, kept with the gates reordered).
      // Undefined when a gate was never acquired (early bail-out or a
      // bypassed lane): nothing to release.
      releaseBulkhead?.();
      releaseLimiter?.();
      releaseTenantSlot?.();
      releaseGlobalSlot?.();
      releaseTurn();
    }
  }

  /**
   * WR-312: the shared retryable-scheduling tail — the normal backoff
   * lane a failed attempt takes (after its attempt count and control-plane
   * verdicts), and the bulkhead-rejection path takes without either.
   * Judges `maxAttempts` against the attempt count as it stands: a
   * bulkhead rejection never increments it, so a rejection alone can
   * never exhaust the budget and dead-letter the item — the WR-38 retry
   * budget is the backstop instead. A live policy shrink that already
   * left `entry.attempt` at the cap still dead-letters, exactly as the
   * normal path would after a real attempt.
   */
  private scheduleRetryAfterFailure(
    entry: RetryItem & { attempt: number },
    id: string,
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string,
    target: string,
    err: unknown,
    classified: ClassifiedFailure,
    at: string,
    fastLane: boolean,
  ): void {
    const error = err instanceof Error ? err.message : String(err);
    const statusEntry = this.matchStatusRetryEntry(logicalEndpoint, classified.statusCode);
    const effectiveMaxAttempts = statusEntry?.maxAttempts ?? this.maxAttemptsFor(logicalEndpoint);
    if (entry.attempt >= effectiveMaxAttempts) {
      this.moveToDeadLetter(entry, id, err, classified, at, traceId, target);
    } else {
      // WR-178: a matched per-status entry prescribes this retry's
      // delay. A downstream-supplied `Retry-After` (429/503) is never
      // ignored — the two compose as a floor: the longer of the
      // policy's delay and the downstream's explicit request wins
      // (WR-30's "wins over every lane's own delay", as a max
      // instead of a pure override).
      const statusDelayMs =
        statusEntry !== undefined ? statusRetryDelayMs(statusEntry, entry.attempt) : undefined;
      let retryDelayMs = classified.retryAfterMs;
      if (retryDelayMs !== undefined && statusDelayMs !== undefined) {
        retryDelayMs = Math.max(statusDelayMs, retryDelayMs);
      }
      if (retryDelayMs === undefined) {
        if (fastLane && this.urgentLimiter.take(target)) {
          // Skip the exponential backoff: fixed fast-lane retry delay.
          this.recordUrgentStat(target, "retried");
          retryDelayMs = this.urgentRetryDelayMs;
        } else {
          if (fastLane) {
            // Fast-lane retry would exceed the endpoint's urgent rate:
            // degrade to normal backoff instead of dropping the delivery.
            this.recordUrgentStat(target, "throttled");
            entry.priority = "normal";
          }
          // WR-178: the status schedule replaces the normal backoff
          // (WR-172 policy or WR-02 global) for this failure's
          // status. The fast lane already took its fixed delay above
          // and keeps it — per-item priority outranks the
          // endpoint's status schedule, just as it outranks the
          // global backoff.
          retryDelayMs = statusDelayMs ?? this.delayForAttempt(entry.attempt, target, tenant, entry.id);
        }
      }
      this.recordDelivery(tenant, target, "retried");
      const retryingTraceSpan = this.traceSpanFor(entry, entry.attempt);
      this.emitDeliveryEvent({
        type: "retrying",
        id: entry.id,
        traceId,
        ...(tenant === undefined ? {} : { tenant }),
        targetUrl: target,
        attempts: entry.attempt,
        bytesOut: entry.payload.length,
        at,
        error,
        ...(retryingTraceSpan === undefined ? {} : { traceSpan: retryingTraceSpan }),
      });
      // WR-38/WR-125: gate every newly scheduled retry on the retry
      // budget. When the budget is exhausted the retry is parked
      // until the next token refill instead of joining a retry
      // storm: the failure above was already accounted (attempt +
      // circuit), and the parking itself is neutral — it consumes
      // neither another attempt, a budget token, nor a circuit
      // event. Retries resume automatically when the budget refills.
      // WR-125: an endpoint with a per-endpoint override gates on its
      // own bucket first, then on the global budget — a storm on one
      // endpoint parks only that endpoint's retries.
      let scheduledDelayMs = retryDelayMs;
      // WR-50: a retry for a paused endpoint parks without touching
      // the global budget — `schedule()` below parks it, and the
      // parking itself must consume neither a budget token, another
      // attempt, nor a circuit event.
      // WR-38/WR-125/WR-200: any configured budget gates the retry.
        const budgetConfigured =
          this.retryBudget !== undefined || this.tenantRetryBudget !== undefined;
        const budgetGate =
          budgetConfigured && !this.pausedEndpoints.has(logicalEndpoint)
            ? this.gateRetryBudget(logicalEndpoint, tenant)
            : { ok: true as const };
      if (!budgetGate.ok) {
        const waitMs = budgetGate.waitMs + this.random() * 50;
        this.retryBudgetDepleted += 1;
        // WR-125: the per-endpoint split is tracked only when
        // overrides are configured — without them the relay renders
        // byte-identical exposition to the pre-WR-125 shape.
        if (this.retryBudgetEndpoints.size > 0) {
          this.retryBudgetDepletedByEndpoint.set(
            logicalEndpoint,
            (this.retryBudgetDepletedByEndpoint.get(logicalEndpoint) ?? 0) + 1
          );
        }
        // WR-200: the per-tenant split feeds
        // relay_tenant_retry_budget_depleted_total{tenant} — one
        // series per tenant that actually had a retry parked.
        if (budgetGate.scope === "tenant") {
          const tenantKey = tenant ?? "";
          this.tenantRetryBudgetDepletedByTenant.set(
            tenantKey,
            (this.tenantRetryBudgetDepletedByTenant.get(tenantKey) ?? 0) + 1
          );
        }
        this.onRetryBudgetDepleted?.({
          id: entry.id,
          traceId,
          ...(tenant === undefined ? {} : { tenant }),
          endpoint: target,
          attempts: entry.attempt,
          waitMs: Math.max(0, Math.round(waitMs)),
          scope: budgetGate.scope,
        });
        scheduledDelayMs = waitMs;
      }
      // WR-43: report the failure after the final delay is known, so
      // the audited `retrying` line carries the true scheduled delay
      // (budget parking included).
      this.onAttemptFailed?.({
        id: entry.id,
        traceId,
        ...(tenant === undefined ? {} : { tenant }),
        endpoint: target,
        attempts: entry.attempt,
        error,
        nextDelayMs: Math.max(0, Math.round(scheduledDelayMs)),
      });
      this.schedule(id, scheduledDelayMs);
    }
  }

  /**
   * WR-312: a bulkhead rejection is backpressure, not a failed attempt.
   * The endpoint was never contacted, so nothing is recorded against it
   * — no breaker/health/adaptive/failover/canary/weighted/consistentHash
   * verdict, no attempt increment, no dead letter on its own — and the
   * delivery takes the normal retryable scheduling tail (backoff delay,
   * WR-38 retry-budget gate, `onAttemptFailed` audit, `schedule`).
   * `classifyFailure` maps the rejection to `retryable` via its default
   * (no `failureClass` branch needed in `failure.ts`).
   */
  private handleBulkheadRejection(
    entry: RetryItem & { attempt: number },
    id: string,
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string,
    target: string,
    err: BulkheadRejectedError,
  ): void {
    this.recordBulkheadRejection(target, err.reason);
    const classified = classifyFailure(err);
    this.scheduleRetryAfterFailure(
      entry,
      id,
      traceId,
      tenant,
      logicalEndpoint,
      target,
      err,
      classified,
      new Date().toISOString(),
      false,
    );
  }

  /**
   * WR-312: count one bulkhead rejection for `renderMetrics`
   * (`relay_bulkhead_rejected_total{endpoint,reason}`).
   */
  private recordBulkheadRejection(endpoint: string, reason: BulkheadRejectionReason): void {
    let inner = this.bulkheadRejected.get(endpoint);
    if (inner === undefined) {
      inner = new Map<BulkheadRejectionReason, number>();
      this.bulkheadRejected.set(endpoint, inner);
    }
    inner.set(reason, (inner.get(reason) ?? 0) + 1);
  }
  /**
   * WR-76: expire one delivery whose end-to-end deadline passed before
   * its next dispatch. The expiry is audited (`delivery_deadline_exceeded`
   * via the hook — the server writes the audit event), counted in
   * `relay_delivery_deadline_exceeded_total`, and the item moves straight
   * to the dead-letter list with its actual attempt count: no backoff is
   * scheduled, no retry budget is consumed, and no circuit verdict is
   * recorded (the endpoint was never attempted — there is no failure
   * signal to feed the breaker). The dead-letter entry carries a normal
   * `deadLetteredAt`, so it participates in the WR-64 retention sweep
   * like any other dead letter.
   */
  private expireDeliveryDeadline(
    entry: RetryItem & { attempt: number },
    id: string,
    traceId: string,
    tenant: string | undefined,
    logicalEndpoint: string,
    target: string,
    elapsedMs: number,
    deadlineMs: number
  ): void {
    const at = new Date().toISOString();
    const err = new DeliveryDeadlineExceededError(logicalEndpoint, elapsedMs, deadlineMs);
    const inner = innerFor(this.deliveryDeadlineExceeded, tenant);
    inner.set(logicalEndpoint, (inner.get(logicalEndpoint) ?? 0) + 1);
    this.onDeliveryDeadlineExceeded?.({
      id: entry.id,
      traceId,
      ...(tenant === undefined ? {} : { tenant }),
      endpoint: logicalEndpoint,
      attempts: entry.attempt,
      elapsedMs: Math.max(0, Math.round(elapsedMs)),
      deadlineMs,
    });
    // WR-99: attribute the budget exhaustion into the `slo_missed`
    // channel (WR-13) so it lands in audits/OTLP with the dominant
    // latency phase (WR-95), not just as a dead letter. The
    // `deadlineBudgetExhausted` marker distinguishes "ran out of SLO"
    // from "was slow but delivered". The phase is read from the
    // endpoint's recent distribution — the same honest fallback WR-95
    // uses when no per-attempt breakdown exists — never fabricated.
    // When latency tracking is not configured `onSloMiss` is undefined
    // and this degrades to a no-op.
    const dominantPhase = this.latencyPhasesFor(tenant)?.dominantPhase(target);
    // WR-143: the phase whose budget fired on this delivery's attempts,
    // if any — the delivery died on the deadline, but the phase that
    // blew a budget is still the actionable signal. Read-only here;
    // `moveToDeadLetter` below drops the entry.
    const phaseTimeout = this.phaseTimeoutByDelivery.get(id);
    this.onSloMiss?.({
      id: entry.id,
      traceId,
      ...(tenant === undefined ? {} : { tenant }),
      endpoint: target,
      latencyMs: Math.max(0, Math.round(elapsedMs)),
      sloMs: deadlineMs,
      deadlineBudgetExhausted: true,
      ...(dominantPhase === undefined ? {} : { dominantPhase }),
      ...(phaseTimeout === undefined ? {} : { phaseTimeout }),
    });
    // Classified "retryable": the payload was not poison — the relay
    // simply ran out of SLO — so the dead-letter record reads honestly.
    this.moveToDeadLetter(entry, id, err, { failureClass: "retryable" }, at, traceId, target);
  }

  /**
   * WR-150: dead-letter a delivery whose physical target is auto-disabled.
   * Returns `true` when the delivery was settled — the caller must return
   * immediately (the item is out of the queue; nothing else may run).
   *
   * The delivery is terminal, not parked: no attempt is made, no retry
   * budget is burned, no backoff is scheduled, and no breaker/adaptive
   * verdict is recorded (a gate refusal is not a downstream observation —
   * the same neutrality as the WR-76 "never attempted" path). A half-open
   * probe on a just-disabled endpoint is cancelled: the disable gate
   * supersedes the breaker's recovery probing.
   */
  private deadLetterIfEndpointDisabled(
    entry: RetryItem & { attempt: number },
    id: string,
    traceId: string,
    target: string,
    probe?: boolean,
    breaker?: EndpointCircuitBreaker
  ): boolean {
    const tracker = this.autoDisable;
    if (tracker === undefined || !tracker.isDisabled(target)) return false;
    if (probe === true) breaker?.cancelProbe(target);
    const consecutiveFailures = tracker.consecutiveFailures(target);
    this.moveToDeadLetter(
      entry,
      id,
      new Error(
        `endpoint ${target} is auto-disabled after ${consecutiveFailures} consecutive delivery failures; ` +
          "delivery dead-lettered without an attempt (operator re-enable required)"
      ),
      { failureClass: "endpoint_disabled" },
      new Date().toISOString(),
      traceId,
      target
    );
    return true;
  }

  /**
   * Move `entry` to the dead-letter list, recording the failure
   * classification so operators can tell poison payloads (`"non_retryable"`,
   * dead-lettered on the first attempt) from exhausted transient failures
   * (`"retryable"`). Shared by the poison fast path and the
   * budget-exhausted path above.
   */
  private moveToDeadLetter(
    entry: RetryItem & { attempt: number },
    id: string,
    err: unknown,
    classified: ClassifiedFailure,
    at: string,
    traceId: string,
    target: string
  ): void {
    const error = err instanceof Error ? err.message : String(err);
    const encryptedPayload = this.payloadEncryptor?.encrypt(entry.payload);
    // The dead letter records the physical target the final attempt went
    // to; `failoverEndpoint` remembers the logical endpoint so a replay
    // re-resolves against the *current* active target instead of pinning
    // to the standby.
    const logicalEndpoint = entry.targetUrl;
    const dlEntry: DeadLetterEntry = {
      id: entry.id,
      traceId,
      // Sealed at rest when an encryptor is configured; kept in the
      // clear otherwise (existing behavior).
      payload: encryptedPayload ? Buffer.alloc(0) : entry.payload,
      targetUrl: target,
      headers: entry.headers,
      // Kept so a replayed item re-enters the same delivery lane.
      priority: entry.priority,
      // WR-48: kept so a replay re-enters the same tenant's isolation
      // scope (breaker/quota/limiter instances).
      ...(entry.tenantId !== undefined ? { tenantId: entry.tenantId } : {}),
      // WR-107: kept so a replay re-enters the mesh at the same hop
      // count instead of restarting the loop-guard accounting at zero.
      ...(entry.meshHops !== undefined ? { meshHops: entry.meshHops } : {}),
      attempts: entry.attempt,
      lastError: error,
      failureClass: classified.failureClass,
      deadLetteredAt: new Date().toISOString(),
      payloadBytes: entry.payload.length,
      ...(encryptedPayload ? { encryptedPayload } : {}),
      ...(logicalEndpoint !== target ? { failoverEndpoint: logicalEndpoint } : {}),
    };
    // WR-49: journal before the in-memory mutation — a crash between the
    // two leaves the dead letter recoverable, never lost.
    if (this.durable !== undefined) {
      this.durable.appendDeadLetter(dlEntry);
      this.durablePendingRetry.delete(id);
      this.compactDurable();
    }
    this.queue.delete(id);
    // WR-143: the delivery settled — drop the phase-timeout attribution.
    this.phaseTimeoutByDelivery.delete(id);
    // WR-193: the retry sequence is over — drop its decorrelated-walk state.
    this.decorrelatedPrevSleep.delete(id);
    // WR-113: settle the ordered line — a settled head wakes the next head.
    this.orderedSettle(entry.targetUrl, id);
    this.bumpPending(entry.tenantId, entry.targetUrl, -1);
    this.armedNextAt.delete(id);
    this.recordDelivery(entry.tenantId, target, "deadLetter");
    // Never delivered: drop the pending clock without sampling.
    this.latencyFor(entry.tenantId)?.discard(entry.id);
    // WR-677: never delivered — drop the changepoint clock unsampled.
    this.latencyChangepointAcceptedAt.delete(entry.id);
    // WR-166: same lifecycle event feeds the adaptive-timeout tracker.
    this.adaptiveTimeout?.discard(entry.id);
    // WR-196: same lifecycle event feeds the adaptive-max-delay tracker.
    this.adaptiveMaxDelay?.discard(entry.id);
    this.deadLetter.push(dlEntry);
    // WR-54: the last attempt's response summary — only the status code
    // survives (from the failing HTTP response); a failed attempt has no
    // usable body and no meaningful TTFB, so those stay "unavailable".
    const responseSummary = summarizeDeadLetterFailure(err);
    this.onDeadLetter?.({ ...entry, targetUrl: target }, entry.attempt, err, classified.failureClass, responseSummary);
    // WR-155: terminal receipt for the failed delivery. The failure
    // path already incremented `entry.attempt`, so it is the 1-based
    // count of completed attempts here (matching the onDeadLetter
    // hook's convention); latency runs to the moment the delivery was
    // declared dead.
    this.emitDeliveryReceipt({
      deliveryId: entry.id,
      endpoint: target,
      attempt: entry.attempt ?? 1,
      latencyMs: Math.max(0, this.receiptNow() - (entry.enqueuedAt ?? this.receiptNow())),
      ...(typeof responseSummary?.statusCode === "number"
        ? { statusCode: responseSummary.statusCode }
        : {}),
      outcome: "dead_letter",
      ...(entry.traceId === undefined ? {} : { traceId: entry.traceId }),
      ...(entry.tenantId === undefined ? {} : { tenant: entry.tenantId }),
    });
    // WR-106: the WR-30 classification of the final failure rides into
    // the fan-out's loss record (audit + stats). The member's own
    // retry/backoff/dead-letter lifecycle already ran to completion
    // above; unknown ids (non-members) are ignored.
    this.quorum?.recordDeadLetter(entry.id, classified.failureClass, error);
    const deadLetterTraceSpan = this.traceSpanFor(entry, entry.attempt);
    this.emitDeliveryEvent({
      type: "dead_letter",
      id: entry.id,
      traceId,
      ...(entry.tenantId === undefined ? {} : { tenant: entry.tenantId }),
      targetUrl: target,
      attempts: entry.attempt,
      bytesOut: entry.payload.length,
      at,
      error,
      ...(deadLetterTraceSpan === undefined ? {} : { traceSpan: deadLetterTraceSpan }),
    });
    // WR-47: terminal state — fire the completion receipt (opt-in).
    this.callbacker?.notifyDeadLetter({
      id: entry.id,
      traceId,
      tenantId: entry.tenantId,
      targetUrl: target,
      attempts: entry.attempt,
      error,
    });
    // WR-93: feed the storm escalator (opt-in) — one record per dead
    // letter; the escalator decides whether the scope crossed its
    // threshold. Aggregate storm alert, not a per-delivery receipt.
    this.escalation?.recordDeadLetter({ tenant: entry.tenantId, endpoint: target });
    // WR-151: terminal — end the delivery's OTel trace (ending any still-
    // open attempt span with this failure) and hand it to the exporter.
    // A no-op when tracing is off or the delivery was unsampled.
    this.otelTracer?.terminal(entry, "dead_letter", error);
  }

  /** Per-(tenant, endpoint) concurrency snapshot: in-flight and queued deliveries. Rows carry `tenant` only when set. */
  getConcurrencyStats(): Array<{ endpoint: string; tenant?: string; inFlight: number; queued: number }> {
    const out: Array<{ endpoint: string; tenant?: string; inFlight: number; queued: number }> = [];
    for (const [key, limiter] of this.limiters) {
      const tenant = key === "" ? undefined : key;
      for (const row of limiter.stats()) {
        out.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return out;
  }

  /**
   * Relay-level global dispatch gate snapshot (WR-51): the configured
   * cap, current in-flight dispatches, FIFO waiters queued for a slot,
   * and the cumulative waiter count (also exported as
   * `relay_global_concurrency_wait_total` in the Prometheus exposition
   * when the cap is configured).
   */
  getGlobalConcurrencyStats(): GlobalConcurrencyStats {
    return this.globalGate.stats();
  }

  /**
   * WR-313: revise the relay-level global concurrency cap live. The
   * gate is always constructed, so there is no "not configured" branch
   * — the default `Infinity` cap revises like any other. An illegal
   * value throws `RangeError` and the live cap is untouched; the
   * current cap is a no-op. Widening wakes FIFO waiters at once;
   * tightening never revokes a held slot (new acquisitions queue until
   * in-flight drains back to the cap). Returns the live cap. The
   * mirrored `globalMaxConcurrent` field is kept in sync so the
   * `relay_global_concurrency_wait_total` series appears/disappears
   * with the live cap (`Infinity` = absent).
   */
  setGlobalConcurrency(maxConcurrent: number): number {
    const next = this.globalGate.retune(maxConcurrent);
    this.globalMaxConcurrent = next;
    return next;
  }

  /**
   * WR-321: live per-endpoint concurrency snapshot — the configured
   * (fixed) limit, the effective limit after WR-94 adaptive / WR-148
   * ramp folding, and the live in-flight / queued counts for that
   * (tenant, endpoint). An endpoint never revised reports the queue
   * default as its configured limit — there is no "unconfigured"
   * state. `tenant` scopes to that tenant's limiter; omitted means
   * the default tenant.
   */
  getEndpointConcurrency(endpoint: string, tenant?: string): EndpointConcurrencySnapshot {
    const limiter = this.limiterFor(tenant);
    return {
      configuredLimit: limiter.fixedMaxFor(endpoint),
      effectiveLimit: limiter.maxFor(endpoint),
      inFlight: limiter.inFlightCount(endpoint),
      queued: limiter.queuedCount(endpoint),
    };
  }

  /**
   * WR-321: revise one endpoint's live concurrency limit — a thin
   * queue wrapper over `EndpointConcurrencyLimiter.setEndpointMax`
   * (WR-06) so the server can reach the tenant-scoped limiter.
   * Validate-then-set: an illegal value throws `RangeError` and the
   * live limit is untouched. Raising it immediately grants slots to
   * queued waiters in FIFO order; lowering it never revokes running
   * deliveries — new acquisitions queue until the count drains.
   * `tenant` scopes to that tenant's limiter; omitted means the
   * default tenant.
   */
  setEndpointConcurrency(endpoint: string, maxConcurrentPerEndpoint: number, tenant?: string): void {
    this.limiterFor(tenant).setEndpointMax(endpoint, maxConcurrentPerEndpoint);
  }

  /**
   * WR-322: revise one endpoint's live per-minute delivery budget — a
   * thin queue wrapper over `EndpointQuota.setEndpointLimit` (WR-15)
   * so the server can reach the tenant-scoped quota instance.
   * Validate-then-set: an illegal value throws `RangeError` and the
   * live budget is untouched. Raising the limit lets lazy refills
   * accrue faster toward the new cap; lowering it clamps the bucket
   * on the next refill; queued/delayed attempts pick the new budget
   * up at their next re-check — nothing in flight is cancelled.
   * Returns `false` when endpoint quotas were never configured
   * (enabling them needs a restart); the server turns that into the
   * canonical "must restart" `Error`. `tenant` scopes to that
   * tenant's quota instance; omitted means the default tenant.
   */
  setEndpointQuota(endpoint: string, deliveriesPerMinute: number, tenant?: string): boolean {
    const quota = this.quotaFor(tenant);
    if (quota === undefined) return false;
    quota.setEndpointLimit(endpoint, deliveriesPerMinute);
    return true;
  }

  /**
   * WR-322: live per-endpoint delivery-quota snapshot — the live
   * per-minute budget, the count of attempts delayed (rescheduled)
   * because the budget was exhausted, and whether the endpoint
   * carries a runtime override. `undefined` when endpoint quotas
   * were never configured. `tenant` scopes to that tenant's quota
   * instance; omitted means the default tenant.
   */
  getEndpointQuota(endpoint: string, tenant?: string): EndpointQuotaSnapshot | undefined {
    const quota = this.quotaFor(tenant);
    if (quota === undefined) return undefined;
    const tenantKey = tenantInstanceKey(tenant);
    const delayed =
      this.getQuotaStats().find(
        (s) => s.endpoint === endpoint && (s.tenant ?? "") === tenantKey
      )?.delayed ?? 0;
    return {
      limit: quota.limit(endpoint),
      delayed,
      hasOverride: quota.hasEndpointOverride(endpoint),
    };
  }

  /**
   * WR-312: per-(tenant, endpoint) bulkhead snapshot — one row per
   * endpoint seen so far, in first-seen order (cap, queue bound,
   * in-flight, queued depth, waits, rejections). Rows carry `tenant`
   * only when set. Empty when the bulkhead is off or nothing has
   * acquired yet.
   */
  getBulkheadStats(): Array<BulkheadStats & { tenant?: string }> {
    const out: Array<BulkheadStats & { tenant?: string }> = [];
    for (const [key, bulkheads] of this.bulkheads) {
      const tenant = key === "" ? undefined : key;
      for (const row of bulkheads.stats()) {
        out.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return out;
  }

  /**
   * WR-312: the combined audited bulkhead-rejection trail across tenants
   * and endpoints, oldest first (a copy; each endpoint's trail is capped
   * at the 1000 most recent by the module). Rows carry `tenant` only
   * when set. Empty when the bulkhead is off or nothing has been
   * rejected yet.
   */
  getBulkheadRejections(): Array<BulkheadRejection & { tenant?: string }> {
    const out: Array<BulkheadRejection & { tenant?: string }> = [];
    for (const [key, bulkheads] of this.bulkheads) {
      const tenant = key === "" ? undefined : key;
      for (const row of bulkheads.rejections()) {
        out.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return out.sort((a, b) => a.atMs - b.atMs);
  }

  /**
   * WR-166: per-endpoint adaptive-timeout snapshots — the tracker's
   * current p99-derived timeout per endpoint. Empty when the feature is
   * off or no endpoint has delivered yet.
   */
  getAdaptiveTimeoutStats(): AdaptiveTimeoutEndpointStats[] {
    return this.adaptiveTimeout?.stats() ?? [];
  }

  /**
   * WR-334: revise the live adaptive timeout config (partial —
   * omitted fields keep their live values). The next dispatch stamps
   * its cap from the new values; deliveries already stamped keep
   * their original cap, and in-flight attempts are unaffected. An
   * illegal patch throws `RangeError` and the live values are
   * untouched; an empty patch is a `RangeError`; revising to the live
   * values is a no-op. The one config is shared by all endpoints.
   * Returns the live config.
   *
   * WR-452: when the timeout was never configured, the same call
   * *enables* it instead of throwing: `baseTimeoutMs` must be
   * present and finite > 0 (validated first, through the same
   * construction gate as `assertValidAdaptiveTimeoutOptions` — the
   * other five knobs fall back to the construction defaults
   * `marginRatio` 0.5 / `minTimeoutMs` 100 / `maxTimeoutMs` 4x the
   * base / `minSamples` 10 / `maxSamplesPerEndpoint` 1024), and a
   * fresh tracker is built with no samples — dispatches before the
   * enable were never capped and are not retroactively sampled, cold
   * endpoints fall back to the new `baseTimeoutMs`, and only
   * dispatches after the enable feed the p99 window. An empty,
   * non-object, or illegal patch throws `RangeError` and the queue
   * stays unconfigured. The new tracker runs on the default wall
   * clock — the queue has no injected clock to offer (exactly the
   * clock a construction-time tracker would have been handed when
   * no `now` was passed through the options). No persistence: a
   * restart returns to unconfigured — the enable is live-only. Once
   * enabled, later calls revise per WR-334/WR-354.
   */
  reviseAdaptiveTimeout(patch: AdaptiveTimeoutRevision): AdaptiveTimeoutConfig {
    const adaptive = this.adaptiveTimeout;
    if (adaptive === undefined) {
      // WR-452: enable — validate with the construction-time rules,
      // then install a fresh tracker. Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured. `assertValidAdaptiveTimeoutOptions` itself
      // rejects non-object patches and requires `baseTimeoutMs`
      // present and finite > 0, so an empty patch is a `RangeError`
      // here (there is nothing to enable with) — unlike the revise
      // path, where an empty patch is a `RangeError` against live
      // values for a different reason (nothing to revise).
      assertValidAdaptiveTimeoutOptions(patch);
      this.adaptiveTimeout = new AdaptiveTimeout({
        baseTimeoutMs: patch.baseTimeoutMs as number,
        marginRatio: patch.marginRatio,
        minTimeoutMs: patch.minTimeoutMs,
        maxTimeoutMs: patch.maxTimeoutMs,
        minSamples: patch.minSamples,
        maxSamplesPerEndpoint: patch.maxSamplesPerEndpoint,
      });
      return this.adaptiveTimeout.snapshot();
    }
    return adaptive.retune(patch);
  }

  /**
   * WR-334: live adaptive timeout config — the five formula inputs
   * plus the sample window, shared by all endpoints. `undefined` when
   * the feature was never configured. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getAdaptiveTimeoutConfig(): AdaptiveTimeoutConfig | undefined {
    return this.adaptiveTimeout?.snapshot();
  }

  /**
   * WR-714: manually clear one endpoint's adaptive-timeout
   * rolling samples so its per-attempt cap returns to the
   * cold-start `baseTimeoutMs` immediately — the queue-side
   * action behind `POST /adaptive-timeout/reset`. Returns the
   * cap before and after the reset plus how many samples were
   * cleared, or `undefined` when adaptive timeout is not
   * configured (the HTTP layer answers 404). The reset itself
   * is the controller's `reset(endpoint)`: the endpoint's
   * sample row is forgotten, so the next dispatch is capped at
   * `baseTimeoutMs` instead of the spike-polluted p99-derived
   * cap, and fresh deliveries re-sample from an empty window
   * until `minSamples` re-derives the cap. An unknown or cold
   * endpoint is a no-op returning
   * `previousTimeoutMs === timeoutMs === baseTimeoutMs` with
   * `clearedSamples: 0`: no stats row is created, so probing
   * the reset surface cannot conjure controller state or
   * enumerate endpoints. Only the named endpoint moves — no
   * all-endpoints clear, no operator-supplied target timeout,
   * and the adaptive-backoff base, adaptive max-delay cap,
   * circuit state and slow-start ramp are untouched; in-flight
   * attempts keep their stamped cap and their accepted clocks
   * still sample on delivery. The six knobs stay programmatic
   * via `reviseAdaptiveTimeout`. The one controller is shared
   * by all tenants, so there is no tenant parameter.
   */
  resetAdaptiveTimeout(
    endpoint: string
  ): { previousTimeoutMs: number; timeoutMs: number; clearedSamples: number } | undefined {
    const adaptive = this.adaptiveTimeout;
    if (adaptive === undefined) return undefined;
    return adaptive.reset(endpoint);
  }

  /**
   * WR-196: per-endpoint adaptive backoff-cap snapshots — the tracker's
   * current p99-derived cap per endpoint. Empty when the feature is off
   * or no endpoint has delivered yet.
   */
  getAdaptiveMaxDelayStats(): AdaptiveMaxDelayEndpointStats[] {
    return this.adaptiveMaxDelay?.stats() ?? [];
  }

  /**
   * WR-335: revise the live adaptive max-delay config (partial —
   * omitted fields keep their live values). The next retry wait is
   * bounded by the recomputed caps; waits already scheduled keep the
   * cap computed when they were armed. An illegal patch throws
   * `RangeError` and the live values are untouched; an empty patch is
   * a `RangeError`; revising to the live values is a no-op. The one
   * config is shared by all endpoints. Returns the live config.
   *
   * WR-456: when the cap was never configured, the same call
   * *enables* it instead of throwing: every knob has a construction
   * default (`marginRatio` 0.5 / `floorMs` 1000 / `ceilMs` 4x the
   * live `maxDelayMs`, snapshotted at enable time / `minSamples` 10
   * / `maxSamplesPerEndpoint` 1024 / `tightenFactor` 0.8), so an
   * empty patch enables with all defaults, and a fresh tracker is
   * built with no samples — dispatches before the enable were never
   * sampled and are not retroactively sampled, cold endpoints fall
   * back to the live `maxDelayMs`, and only dispatches after the
   * enable feed the p99 window. A non-object or illegal patch throws
   * `RangeError` and the queue stays unconfigured (validated first,
   * through the same construction gate as
   * `assertValidAdaptiveMaxDelayOptions`). The new tracker runs on
   * the default wall clock — the queue has no injected clock to
   * offer (exactly the clock a construction-time tracker would have
   * been handed when no `now` was passed through the options). No
   * persistence: a restart returns to unconfigured — the enable is
   * live-only. Once enabled, later calls revise per WR-335/WR-352.
   */
  reviseAdaptiveMaxDelay(patch: AdaptiveMaxDelayRevision): AdaptiveMaxDelayConfig {
    const adaptive = this.adaptiveMaxDelay;
    if (adaptive === undefined) {
      // WR-456: enable — validate with the construction-time rules,
      // then install a fresh tracker. Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured. `assertValidAdaptiveMaxDelayOptions` itself
      // rejects non-object patches, and every knob has a
      // construction default, so an empty patch enables with all
      // defaults — unlike the revise path, where an empty patch is
      // a `RangeError` because there is nothing to revise. The
      // ceiling defaults to 4x the live `maxDelayMs`, snapshotted at
      // enable time: a later WR-32 hot-reload of `maxDelayMs` moves
      // only the cold-endpoint resting cap, never the ceiling
      // (construction-time behavior, retry.ts:5332-5333).
      assertValidAdaptiveMaxDelayOptions(this.maxDelayMs, patch);
      this.adaptiveMaxDelay = new AdaptiveMaxDelay(() => this.maxDelayMs, patch);
      return this.adaptiveMaxDelay.snapshot();
    }
    return adaptive.retune(patch);
  }

  /**
   * WR-335: live adaptive max-delay config — the five formula inputs
   * plus the sample window, shared by all endpoints. `undefined` when
   * the feature was never configured. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getAdaptiveMaxDelayConfig(): AdaptiveMaxDelayConfig | undefined {
    return this.adaptiveMaxDelay?.snapshot();
  }

  /**
   * WR-712: manually undo one endpoint's failure-tightened
   * adaptive max-delay cap — the queue-side action behind
   * `POST /adaptive-max-delay/reset`. Returns the cap before and
   * after the reset plus whether it had actually been tightened
   * below its p99-derived target, or `undefined` when adaptive
   * max delay is not configured (the HTTP layer answers 404). The
   * reset itself is the controller's `reset(endpoint)`: the
   * adapted cap entry is forgotten, so `capFor` falls back to the
   * p99-derived target (warm endpoint) or the resting
   * `maxDelayMs` (cold endpoint) immediately instead of waiting
   * for the first successful delivery to relax it — backed-up
   * retries then pace at the normal cap rather than short
   * intervals against a just-recovered downstream. The rolling
   * sample window and p99 are untouched. An unknown or cold
   * endpoint is a no-op returning
   * `previousCapMs === capMs === maxDelayMs` with
   * `wasTightened: false`: no stats row is created, so probing
   * the reset surface cannot conjure controller state or
   * enumerate endpoints. Only the named endpoint moves — no
   * all-endpoints reset, and the adaptive-backoff base, circuit
   * state and slow-start ramp are untouched; the six knobs stay
   * programmatic via `reviseAdaptiveMaxDelay`. The one
   * controller is shared by all tenants, so there is no tenant
   * parameter.
   */
  resetAdaptiveMaxDelay(
    endpoint: string
  ): { previousCapMs: number; capMs: number; wasTightened: boolean } | undefined {
    const adaptive = this.adaptiveMaxDelay;
    if (adaptive === undefined) return undefined;
    const previousCapMs = adaptive.capFor(endpoint);
    adaptive.reset(endpoint);
    const capMs = adaptive.capFor(endpoint);
    return { previousCapMs, capMs, wasTightened: previousCapMs < capMs };
  }

  /**
   * WR-360: revise the live latency-phase sample window
   * (`maxSamplesPerEndpoint`, the per-(endpoint, phase) rolling window
   * bound). A narrowed window evicts the oldest samples from every
   * already-built per-tenant tracker in place (WR-352 precedent) — the
   * p50/p95 are recomputed from the surviving samples on the next read;
   * widening keeps every sample. Tenants born later are constructed
   * from the revised options, so they start at the new window at once.
   * `recordPhases` keeps rolling at the new bound from the next
   * sample. An illegal value throws `RangeError` and the live values
   * are untouched; revising to the live value is a no-op. Throws
   * `Error` when phase tracking was never configured — enabling it
   * needs a restart. Returns the live options.
   */
  reviseLatencyPhases(maxSamplesPerEndpoint: number): LatencyPhaseOptions {
    if (this.latencyPhasesOpts === undefined) {
      throw new Error(
        "reviseLatencyPhases: latency phase tracking is not configured — enabling it requires a restart: " +
          "the tracker is created at startup and a running relay cannot start sampling phases without one"
      );
    }
    if (!Number.isInteger(maxSamplesPerEndpoint) || maxSamplesPerEndpoint < 1) {
      throw new RangeError(
        `maxSamplesPerEndpoint must be an integer >= 1, got ${maxSamplesPerEndpoint}`
      );
    }
    const current = this.latencyPhasesOpts.maxSamplesPerEndpoint ?? 1024;
    if (maxSamplesPerEndpoint === current) {
      return { maxSamplesPerEndpoint: current };
    }
    // Validate-then-apply: the value is already validated above, so the
    // fan-out cannot fail partway — every built tracker is retuned.
    for (const tracker of this.latencyPhaseTrackers.values()) {
      tracker.resize(maxSamplesPerEndpoint);
    }
    this.latencyPhasesOpts = { ...this.latencyPhasesOpts, maxSamplesPerEndpoint };
    return { maxSamplesPerEndpoint };
  }

  /**
   * WR-360: live latency-phase options — the sample window bound.
   * `undefined` when phase tracking was never configured. Reads the
   * live values, so a runtime revision is visible immediately.
   */
  getLatencyPhaseOptions(): LatencyPhaseOptions | undefined {
    if (this.latencyPhasesOpts === undefined) return undefined;
    return { maxSamplesPerEndpoint: this.latencyPhasesOpts.maxSamplesPerEndpoint ?? 1024 };
  }

  /**
   * WR-337: revise the live adaptive concurrency config (partial —
   * omitted fields keep their live values). The next dispatch gates on
   * the retuned limits; a lowered ceiling (or raised floor) clamps
   * already-adapted limits at once. An illegal patch throws
   * `RangeError` and the live values are untouched; an empty patch is
   * a `RangeError`; revising to the live values is a no-op.
   *
   * WR-459: when adaptive concurrency was never configured, the same
   * call *enables* it instead of throwing: every knob has a
   * construction default (`minLimit` 1 / `maxLimit` the live fixed cap
   * / `initialLimit` the max limit / `increaseStep` 1 /
   * `decreaseFactor` 0.5 / `failureRateThreshold` 0.2 / `windowSize`
   * 20), so an empty patch enables with all defaults, and a fresh
   * controller is built with no outcomes — dispatches before the
   * enable were never recorded and are not retroactively recorded,
   * and endpoints with no outcomes keep using the initial limit. A
   * non-object or illegal patch throws `RangeError` and the queue
   * stays unconfigured (validated first, through the same
   * construction gate as `assertAdaptiveConcurrencyOptions`). No
   * persistence: a restart returns to unconfigured — the enable is
   * live-only. Once enabled, later calls revise per WR-337. The one
   * config is shared by all tenants: every per-tenant controller is
   * retuned in place, and tenants born later start from the revised
   * values. Returns the live config.
   */
  reviseAdaptiveConcurrency(patch: AdaptiveConcurrencyRevision): AdaptiveConcurrencyConfig {
    if (this.adaptiveConcurrencyOpts === undefined) {
      // WR-459: enable — validate with the construction-time rules,
      // then install the resolved config and build the default
      // tenant's controller eagerly (mirroring construction,
      // retry.ts:5899-5901). Validation throws before anything is
      // assigned, so an illegal patch leaves the queue unconfigured.
      // `assertAdaptiveConcurrencyOptions` resolves every omitted knob
      // to its construction default, so an empty patch enables with
      // all defaults — unlike the revise path, where an empty patch
      // is a `RangeError` because there is nothing to revise. The
      // fresh controller starts with no outcomes: dispatches before
      // the enable were never recorded and are not retroactively
      // recorded, and endpoints with no outcomes keep using the
      // initial limit (the live fixed cap by default).
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `adaptiveConcurrency revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      const next = assertAdaptiveConcurrencyOptions(patch, this.maxConcurrentPerEndpoint);
      this.adaptiveConcurrencyOpts = next;
      const primary = this.adaptiveConcurrencyFor(undefined)!;
      return primary.snapshot();
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `adaptiveConcurrency revision must be an object, got ${JSON.stringify(patch)}`
      );
    }
    // Validate-then-apply across every live per-tenant controller: an
    // illegal patch must leave all of them untouched, so the merged
    // config is checked against each controller's own live values
    // before any retune runs. The merged config always carries a
    // concrete maxLimit, so the default-ceiling argument is inert here
    // (each controller's own retune passes its construction default).
    for (const controller of this.adaptiveConcurrencies.values()) {
      const live = controller.snapshot();
      assertAdaptiveConcurrencyOptions(
        {
          minLimit: patch.minLimit ?? live.minLimit,
          maxLimit: patch.maxLimit ?? live.maxLimit,
          initialLimit: patch.initialLimit ?? live.initialLimit,
          increaseStep: patch.increaseStep ?? live.increaseStep,
          decreaseFactor: patch.decreaseFactor ?? live.decreaseFactor,
          failureRateThreshold: patch.failureRateThreshold ?? live.failureRateThreshold,
          windowSize: patch.windowSize ?? live.windowSize,
        },
        Infinity
      );
    }
    // The default controller always exists once the feature is on
    // (created eagerly at construction); retune it first so the
    // returned config is the live one.
    const primary = this.adaptiveConcurrencyFor(undefined)!;
    const next = primary.retune(patch);
    for (const controller of this.adaptiveConcurrencies.values()) {
      if (controller !== primary) controller.retune(patch);
    }
    // Tenants born later start from the revised values (explicit values
    // win; an unset maxLimit keeps defaulting to the fixed cap).
    this.adaptiveConcurrencyOpts = { ...this.adaptiveConcurrencyOpts, ...patch };
    return next;
  }

  /**
   * WR-337: live adaptive concurrency config — the seven AIMD inputs
   * shared by all tenants. `undefined` when the feature was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getAdaptiveConcurrencyConfig(): AdaptiveConcurrencyConfig | undefined {
    if (this.adaptiveConcurrencyOpts === undefined) return undefined;
    return this.adaptiveConcurrencyFor(undefined)!.snapshot();
  }

  /**
   * WR-338: revise the live slow-start config (partial — omitted
   * fields keep their live values). A raised `floor` lifts active
   * ramps sitting below it at once; a lowered `maxLimit` completes
   * active ramps already at or above it at once; a changed `curve`
   * only affects the next success step, and a new breaker-close event
   * starts its ramp at the new floor on the new curve. An illegal
   * patch throws `RangeError` and the live values are untouched; an
   * empty patch is a `RangeError`; revising to the live values is a
   * no-op.
   *
   * WR-476: when slow start was never configured, the same call
   * *enables* it instead of throwing — but only when a circuit
   * breaker is configured: without one no close event can ever fire,
   * so the ramp would be a silent no-op, and the call throws `Error`
   * instead (enable the breaker first, then enable slow start). Every
   * knob has a construction default (`curve` exponential / `floor` 1 /
   * `maxLimit` the live fixed cap), so an empty patch enables with all
   * defaults, and a fresh controller is built with no ramps —
   * deliveries before the enable were never paced and are not
   * retroactively paced; pacing starts at the next breaker-close
   * event. A non-object or illegal patch throws `RangeError` and the
   * queue stays unconfigured (validated first, through the same
   * construction gate as `assertSlowStartOptions`). No persistence: a
   * restart returns to unconfigured — the enable is live-only. Once
   * enabled, later calls revise per WR-338. The one config is shared
   * by all tenants: every per-tenant controller is retuned in place,
   * and tenants born later start from the revised values. Returns the
   * live config.
   */
  reviseSlowStart(patch: SlowStartRevision): SlowStartConfig {
    if (this.slowStartOpts === undefined) {
      // WR-476: enable — the breaker must already be configured: the
      // ramp only ever starts on a breaker-close event, so on a relay
      // without one the feature would be a silent no-op (slowstart.ts
      // says so at the top of the module). Validate with the
      // construction-time rules, then install the resolved config and
      // build the default tenant's controller eagerly (mirroring
      // construction, retry.ts:5518-5521). Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured. `assertSlowStartOptions` resolves every omitted
      // knob to its construction default, so an empty patch enables
      // with all defaults — unlike the revise path, where an empty
      // patch is a `RangeError` because there is nothing to revise.
      // The fresh controller starts with no ramps: deliveries before
      // the enable were never paced and are not retroactively paced.
      if (this.circuitBreakerOpts === undefined) {
        throw new Error(
          "reviseSlowStart: circuit breaker is not configured — slow start paces breaker recoveries and is a no-op without one; enable the circuit breaker first (reviseCircuitBreakerDefaults)"
        );
      }
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `slowStart revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      const next = assertSlowStartOptions({
        curve: patch.curve,
        floor: patch.floor,
        maxLimit: patch.maxLimit ?? this.maxConcurrentPerEndpoint,
      });
      this.slowStartOpts = next;
      const primary = this.slowStartFor(undefined)!;
      return primary.snapshot();
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(`slowStart revision must be an object, got ${JSON.stringify(patch)}`);
    }
    // Validate-then-apply across every live per-tenant controller: an
    // illegal patch must leave all of them untouched, so the merged
    // config is checked against each controller's own live values
    // before any retune runs.
    for (const controller of this.slowStarts.values()) {
      const live = controller.snapshot();
      assertSlowStartOptions({
        curve: patch.curve ?? live.curve,
        floor: patch.floor ?? live.floor,
        maxLimit: patch.maxLimit ?? live.maxLimit,
      });
    }
    // The default controller always exists once the feature is on
    // (created eagerly at construction); retune it first so the
    // returned config is the live one.
    const primary = this.slowStartFor(undefined)!;
    const next = primary.retune(patch);
    for (const controller of this.slowStarts.values()) {
      if (controller !== primary) controller.retune(patch);
    }
    // Tenants born later start from the revised values (explicit values
    // win; an unset maxLimit keeps defaulting to the fixed cap).
    this.slowStartOpts = { ...this.slowStartOpts, ...patch };
    return next;
  }

  /**
   * WR-338: live slow-start config — the three ramp inputs shared by
   * all tenants. `undefined` when the feature was never configured.
   * Reads the live values, so a runtime revision is visible
   * immediately.
   */
  getSlowStartConfig(): SlowStartConfig | undefined {
    if (this.slowStartOpts === undefined) return undefined;
    return this.slowStartFor(undefined)!.snapshot();
  }

  /**
   * WR-339: revise the live adaptive backoff config (partial —
   * omitted fields keep their live values). Retuning clamps every
   * endpoint's adapted base into the new `[minBaseMs, maxBaseMs]` at
   * once, so the next retry wait is computed from the new bounds; a
   * changed `upFactor`/`downFactor` only affects the next outcome's
   * step size. An illegal patch throws `RangeError` and the live
   * values are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op.
   *
   * WR-458: when adaptive backoff was never configured, the same call
   * *enables* it instead of throwing: every knob has a construction
   * default (`minBaseMs` 100 / `maxBaseMs` 30000 / `upFactor` 2 /
   * `downFactor` 0.5), so an empty patch enables with all defaults,
   * and a fresh controller is built with no outcomes — dispatches
   * before the enable were never recorded and are not retroactively
   * recorded, and the resting base is read live from `baseDelayMs`
   * (WR-32). A non-object or illegal patch throws `RangeError` and
   * the queue stays unconfigured (validated first, through the same
   * construction gate as `assertAdaptiveBackoffOptions`). No
   * persistence: a restart returns to unconfigured — the enable is
   * live-only. Once enabled, later calls revise per WR-339. The one
   * config is shared by all tenants: every per-tenant controller is
   * retuned in place, and tenants born later start from the revised
   * values. Returns the live config.
   */
  reviseAdaptiveBackoff(patch: AdaptiveBackoffRevision): AdaptiveBackoffConfig {
    if (this.adaptiveBackoffOpts === undefined) {
      // WR-458: enable — validate with the construction-time rules,
      // then install the resolved config and build the default
      // tenant's controller eagerly (mirroring construction,
      // retry.ts:5889-5891). Validation throws before anything is
      // assigned, so an illegal patch leaves the queue unconfigured.
      // `assertAdaptiveBackoffOptions` resolves every omitted knob
      // to its construction default, so an empty patch enables with
      // all defaults — unlike the revise path, where an empty patch
      // is a `RangeError` because there is nothing to revise. The
      // fresh controller starts with no outcomes: dispatches before
      // the enable were never recorded and are not retroactively
      // recorded, and endpoints with no outcomes keep using the
      // resting base (`baseDelayMs`, hot-reload aware).
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `adaptiveBackoff revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      const next = assertAdaptiveBackoffOptions(this.baseDelayMs, patch);
      this.adaptiveBackoffOpts = next;
      const primary = this.adaptiveBackoffFor(undefined)!;
      return primary.snapshot();
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `adaptiveBackoff revision must be an object, got ${JSON.stringify(patch)}`
      );
    }
    // Validate-then-apply across every live per-tenant controller: an
    // illegal patch must leave all of them untouched, so the merged
    // config is checked against each controller's own live values
    // before any retune runs.
    for (const controller of this.adaptiveBackoffs.values()) {
      const live = controller.snapshot();
      assertAdaptiveBackoffOptions(this.baseDelayMs, {
        minBaseMs: patch.minBaseMs ?? live.minBaseMs,
        maxBaseMs: patch.maxBaseMs ?? live.maxBaseMs,
        upFactor: patch.upFactor ?? live.upFactor,
        downFactor: patch.downFactor ?? live.downFactor,
      });
    }
    // The default controller always exists once the feature is on
    // (created eagerly at construction); retune it first so the
    // returned config is the live one.
    const primary = this.adaptiveBackoffFor(undefined)!;
    const next = primary.retune(patch);
    for (const controller of this.adaptiveBackoffs.values()) {
      if (controller !== primary) controller.retune(patch);
    }
    // Tenants born later start from the revised values.
    this.adaptiveBackoffOpts = { ...this.adaptiveBackoffOpts, ...patch };
    return next;
  }

  /**
   * WR-339: live adaptive backoff config — the four backoff inputs
   * shared by all tenants. `undefined` when the feature was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getAdaptiveBackoffConfig(): AdaptiveBackoffConfig | undefined {
    if (this.adaptiveBackoffOpts === undefined) return undefined;
    return this.adaptiveBackoffFor(undefined)!.snapshot();
  }

  /**
   * WR-340: revise the live adaptive weight-tuning parameters
   * (partial — omitted fields keep their live values). The five tuner
   * inputs only affect the next retune round — the EWMA-smoothed
   * scores, baselines, and score references are untouched, and a
   * manual weight change still re-baselines the tuner. A changed
   * `retuneIntervalMs` re-arms the sweeper timer when it is running,
   * so the next round follows the new rhythm; a round already fired
   * is unaffected. An illegal patch throws `RangeError` and the live
   * values are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op. Throws `Error` when weight tuning
   * was never configured — enabling it needs a restart. Returns the
   * live config.
   */
  reviseWeightTuning(patch: WeightTuningRevision): WeightTuningConfig {
    if (this.weightTuner === undefined || this.weightTuneSweeper === undefined) {
      throw new Error(
        "reviseWeightTuning: weight tuning is not configured — enabling it requires a restart: " +
          "the tuner and sweeper are created at startup and a running relay cannot start tuning weights without them"
      );
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(`weightTuning revision must be an object, got ${JSON.stringify(patch)}`);
    }
    if (
      patch.ewmaAlpha === undefined &&
      patch.maxStepRatio === undefined &&
      patch.hysteresisPoints === undefined &&
      patch.minWeightFloor === undefined &&
      patch.retuneEpsilon === undefined &&
      patch.retuneIntervalMs === undefined
    ) {
      throw new RangeError(
        "weightTuning revision must set at least one of ewmaAlpha, maxStepRatio, hysteresisPoints, minWeightFloor, retuneEpsilon, retuneIntervalMs"
      );
    }
    // Validate-then-apply: the interval is checked first so a bad
    // interval leaves the tuner untouched, and the tuner validates
    // the merged five fields before any live value moves.
    if (patch.retuneIntervalMs !== undefined) {
      const ms = patch.retuneIntervalMs;
      if (!Number.isFinite(ms) || ms <= 0) {
        throw new RangeError(`weightTuning: retuneIntervalMs must be a finite number > 0, got ${String(ms)}`);
      }
    }
    const tunerPatch: WeightTunerRevision = {
      ewmaAlpha: patch.ewmaAlpha,
      maxStepRatio: patch.maxStepRatio,
      hysteresisPoints: patch.hysteresisPoints,
      minWeightFloor: patch.minWeightFloor,
      retuneEpsilon: patch.retuneEpsilon,
    };
    const hasTunerField =
      tunerPatch.ewmaAlpha !== undefined ||
      tunerPatch.maxStepRatio !== undefined ||
      tunerPatch.hysteresisPoints !== undefined ||
      tunerPatch.minWeightFloor !== undefined ||
      tunerPatch.retuneEpsilon !== undefined;
    let next: WeightTuningConfig;
    if (hasTunerField) {
      // The tuner retune is itself validate-then-apply; it throws
      // before the sweeper interval moves.
      const tuned = this.weightTuner.retune(tunerPatch);
      next = { ...tuned, retuneIntervalMs: this.weightTuneSweeper.retuneIntervalMs() };
    } else {
      next = this.getWeightTuningConfig()!;
    }
    if (patch.retuneIntervalMs !== undefined) {
      this.weightTuneSweeper.setRetuneIntervalMs(patch.retuneIntervalMs);
      next = { ...next, retuneIntervalMs: this.weightTuneSweeper.retuneIntervalMs() };
    }
    return next;
  }

  /**
   * WR-340: live adaptive weight-tuning config — the five tuner inputs
   * plus the sweeper interval. `undefined` when the feature was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getWeightTuningConfig(): WeightTuningConfig | undefined {
    if (this.weightTuner === undefined || this.weightTuneSweeper === undefined) return undefined;
    return {
      ...this.weightTuner.snapshot(),
      retuneIntervalMs: this.weightTuneSweeper.retuneIntervalMs(),
    };
  }

  /**
   * WR-341: revise the live delivery-deadline config (partial —
   * omitted fields keep their live values; `deadlines` merges per
   * endpoint, a `null` value deletes that endpoint's deadline). The
   * merged config is validated with the same checks as construction
   * (per-endpoint finite > 0, `assertValidDeadlineBudgetOptions` for
   * the two knobs); an illegal patch throws `RangeError` and the live
   * values are untouched. An empty patch is a `RangeError`; revising
   * to the live values is a no-op.
   *
   * WR-444: when deadlines were never configured, the same call
   * *enables* them instead of throwing: the patch must carry at least
   * one deadline (a knobs-only patch cannot enable — with no deadline
   * there is no SLO to enforce, and construction-time `undefined`
   * means off), the deadlines are validated with the construction-time
   * rules, the knobs fall back to the construction defaults
   * (`propagateBudget` true, `minAttemptBudgetMs` 0), and a fresh map
   * is installed. The clock stays the construction clock (`Date.now`
   * by default when deadlines were never configured), so an item
   * admitted before the enable keeps its elapsed from admission — the
   * enable never resets it — and a budget already stamped on an
   * in-flight wire copy is unaffected. No persistence: a restart
   * returns to unconfigured — the enable is live-only. Returns the
   * live config.
   *
   * A new deadline governs the next dispatch (elapsed still counts
   * from queue admission — lengthening can revive a delivery about to
   * expire, shortening can expire it at the next dispatch). Deleting
   * the last endpoint leaves an empty map — the feature stays
   * configured. Returns the live config.
   */
  reviseDeliveryDeadline(patch: DeliveryDeadlineRevision): DeliveryDeadlineConfig {
    if (this.deliveryDeadlines === undefined) {
      // WR-444: enable — validate with the construction-time rules,
      // then install a fresh map. Validation throws before anything
      // is assigned, so an illegal patch leaves the queue unconfigured.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`deliveryDeadline revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (
        patch.deadlines === undefined ||
        patch.deadlines === null ||
        typeof patch.deadlines !== "object" ||
        Array.isArray(patch.deadlines) ||
        Object.keys(patch.deadlines).length === 0
      ) {
        throw new RangeError(
          "deliveryDeadline revision must set at least one deadline to enable delivery deadlines"
        );
      }
      const deadlines = new Map<string, number>();
      for (const [endpoint, ms] of Object.entries(patch.deadlines)) {
        if (endpoint.length === 0) {
          throw new RangeError("deliveryDeadline.deadlines keys must be non-empty endpoint URLs");
        }
        if (ms === null) {
          // Construction rejects a null value outright (only numbers
          // are valid there); on enable there is nothing to delete,
          // so a null entry is equally invalid.
          throw new RangeError(
            `deliveryDeadline.deadlines[${JSON.stringify(endpoint)}] must be a finite number > 0, got null`
          );
        }
        if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) {
          throw new RangeError(
            `deliveryDeadline.deadlines[${JSON.stringify(endpoint)}] must be a finite number > 0, got ${String(ms)}`
          );
        }
        deadlines.set(endpoint, ms);
      }
      const nextPropagateBudget = patch.propagateBudget ?? true;
      const nextMinAttemptBudgetMs = patch.minAttemptBudgetMs ?? DEFAULT_MIN_ATTEMPT_BUDGET_MS;
      assertValidDeadlineBudgetOptions({
        propagateBudget: nextPropagateBudget,
        minAttemptBudgetMs: nextMinAttemptBudgetMs,
      });
      this.deliveryDeadlines = deadlines;
      this.deadlinePropagateBudget = nextPropagateBudget;
      this.deadlineMinAttemptBudgetMs = nextMinAttemptBudgetMs;
      return this.getDeliveryDeadlineConfig()!;
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(`deliveryDeadline revision must be an object, got ${JSON.stringify(patch)}`);
    }
    if (patch.deadlines !== undefined) {
      const raw = patch.deadlines;
      if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
        throw new RangeError("deliveryDeadline.deadlines must be a record of targetUrl -> ms or null");
      }
    }
    const hasDeadlines = patch.deadlines !== undefined && Object.keys(patch.deadlines).length > 0;
    if (
      !hasDeadlines &&
      patch.propagateBudget === undefined &&
      patch.minAttemptBudgetMs === undefined
    ) {
      throw new RangeError(
        "deliveryDeadline revision must set at least one of deadlines, propagateBudget, minAttemptBudgetMs"
      );
    }
    // Validate-then-apply: build the merged deadlines first and check
    // the whole merged config with the construction-time rules, so an
    // illegal patch leaves the live map and both knobs untouched.
    const merged = new Map(this.deliveryDeadlines);
    if (patch.deadlines !== undefined) {
      for (const [endpoint, ms] of Object.entries(patch.deadlines)) {
        if (endpoint.length === 0) {
          throw new RangeError("deliveryDeadline.deadlines keys must be non-empty endpoint URLs");
        }
        if (ms === null) {
          merged.delete(endpoint);
          continue;
        }
        if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) {
          throw new RangeError(
            `deliveryDeadline.deadlines[${JSON.stringify(endpoint)}] must be a finite number > 0, got ${String(ms)}`
          );
        }
        merged.set(endpoint, ms);
      }
    }
    const nextPropagateBudget = patch.propagateBudget ?? this.deadlinePropagateBudget;
    const nextMinAttemptBudgetMs = patch.minAttemptBudgetMs ?? this.deadlineMinAttemptBudgetMs;
    assertValidDeadlineBudgetOptions({
      propagateBudget: nextPropagateBudget,
      minAttemptBudgetMs: nextMinAttemptBudgetMs,
    });
    // Apply in place: the map field stays readonly (clear + refill),
    // the two knobs are plain live fields.
    this.deliveryDeadlines.clear();
    for (const [endpoint, ms] of merged) this.deliveryDeadlines.set(endpoint, ms);
    this.deadlinePropagateBudget = nextPropagateBudget;
    this.deadlineMinAttemptBudgetMs = nextMinAttemptBudgetMs;
    return this.getDeliveryDeadlineConfig()!;
  }

  /**
   * WR-341: live delivery-deadline config — the per-endpoint deadlines
   * as a snapshot record (never the live Map), plus the two WR-99
   * knobs. `undefined` when the feature was never configured. Reads
   * the live values, so a runtime revision is visible immediately.
   */
  getDeliveryDeadlineConfig(): DeliveryDeadlineConfig | undefined {
    if (this.deliveryDeadlines === undefined) return undefined;
    return {
      deadlines: Object.fromEntries(this.deliveryDeadlines),
      propagateBudget: this.deadlinePropagateBudget,
      minAttemptBudgetMs: this.deadlineMinAttemptBudgetMs,
    };
  }

  /**
   * WR-677: latency changepoint counters — how many endpoints have a
   * live detector and how many regime changes have been detected
   * since construction. `undefined` when `latencyChangepoint` was
   * never configured (the unconfigured signal the operator route
   * maps to 404); a configured queue with no sample yet reads
   * `{ trackedEndpoints: 0, changepoints: 0 }`. Counts only — no
   * detector config, no payload; a pure read that triggers no
   * dispatch or callback.
   */
  getLatencyChangepointStats(): LatencyChangepointStats | undefined {
    if (this.latencyChangepointMonitor === undefined) return undefined;
    return {
      trackedEndpoints: this.latencyChangepointMonitor.endpoints().length,
      changepoints: this.latencyChangepointCount,
    };
  }

  /**
   * WR-678: resolve one `srv+http(s)://_service._proto.host/path`
   * target to the concrete URL this attempt goes to. The hostname's
   * first two labels are the SRV service/proto (underscore-prefixed);
   * the rest is the service name. Anything malformed throws
   * `SrvDiscoveryError` — fail-closed, exactly like an empty record
   * set or a resolver error, so the attempt fails retryable and no
   * target is ever guessed.
   */
  private async resolveSrvTargetUrl(target: string): Promise<string> {
    const discovery = this.srvDiscovery as SrvDiscovery;
    let url: URL;
    try {
      url = new URL(target);
    } catch {
      throw new SrvDiscoveryError(target, "target is not a valid srv+ URL");
    }
    const scheme = url.protocol.slice("srv+".length);
    if (scheme !== "http:" && scheme !== "https:") {
      throw new SrvDiscoveryError(
        url.hostname,
        `srv+ target must wrap http: or https: (got srv+${scheme})`
      );
    }
    const labels = url.hostname.split(".");
    if (labels.length < 3 || !labels[0].startsWith("_") || !labels[1].startsWith("_")) {
      throw new SrvDiscoveryError(
        url.hostname,
        "srv+ hostname must look like _service._proto.name"
      );
    }
    const concrete = new URL(target.slice("srv+".length));
    return discovery.resolveTargetUrl(concrete.toString(), {
      service: labels[0],
      proto: labels[1],
      name: labels.slice(2).join("."),
    });
  }

  /**
   * WR-678: SRV discovery counters — the `SrvDiscovery.getStats()`
   * object verbatim (cached names, lookups, cache hits, resolver
   * calls/failures). `undefined` when `srvDiscovery` was never
   * configured (the unconfigured signal the operator route maps to
   * 404); a configured queue with no lookup yet reads all zeros.
   * Counts only — no resolver config, no payload; a pure read that
   * triggers no dispatch or DNS lookup.
   */
  getSrvDiscoveryStats(): SrvDiscoveryStats | undefined {
    return this.srvDiscovery?.getStats();
  }

  /**
   * WR-711: manually drop every cached SRV record set — the action
   * counterpart of {@link getSrvDiscoveryStats} behind
   * `POST /srv-discovery/clear`, mirroring the WR-704 DNS cache
   * clear. `SrvDiscovery.clear()` was complete in-process but had
   * no caller, so after a downstream SRV record change (target
   * migration, weight/port adjustment, an old host decommissioned)
   * the cached record set kept being selected per attempt until
   * the TTL expired or the relay restarted. Returns
   * `{ clearedHosts, hosts: 0 }` — the cached-name count held just
   * before the clear (0 on an already-empty cache, a no-op) and
   * the post-clear count — or `undefined` when `srvDiscovery` was
   * never configured (the same unconfigured signal as
   * {@link getSrvDiscoveryStats}, which the operator route maps
   * to 404). The lookups / cacheHits / resolverCalls /
   * resolverFailures counters are retained (clear() semantics);
   * the next srv+ delivery attempt re-resolves on demand, so a
   * changed record set takes effect immediately. Per-service
   * eviction is {@link evictSrvDiscovery} (WR-715); the ttlMs /
   * resolve configuration is untouched.
   */
  clearSrvDiscovery(): { clearedHosts: number; hosts: number } | undefined {
    if (this.srvDiscovery === undefined) return undefined;
    const clearedHosts = this.srvDiscovery.getStats().hosts;
    this.srvDiscovery.clear();
    return { clearedHosts, hosts: 0 };
  }

  /**
   * WR-715: manually drop one service's cached SRV record set --
   * the per-service counterpart of {@link clearSrvDiscovery}
   * behind `POST /srv-discovery/evict`, so a single downstream
   * service's target migration no longer forces a flush of every
   * service's record set. Delegates to `SrvDiscovery.evict()`,
   * which normalizes through `buildSrvName` (underscore optional,
   * case folded, trailing dot stripped; an illegal label throws
   * `RangeError` with buildSrvName's wording). Returns
   * `{ srvName, evicted, hosts }` -- the normalized SRV name,
   * whether a cached entry was actually dropped (`false` for an
   * unknown service, a no-op that creates no row), and the
   * post-evict cached-name count -- or `undefined` when
   * `srvDiscovery` was never configured (the same unconfigured
   * signal as {@link getSrvDiscoveryStats}, which the operator
   * route maps to 404). The lookups / cacheHits / resolverCalls /
   * resolverFailures counters are retained; the next srv+
   * delivery attempt for the evicted service re-resolves on
   * demand, and every other service keeps its cached set. The
   * ttlMs / resolve configuration is untouched.
   */
  evictSrvDiscovery(
    service: string,
    proto: string,
    name: string
  ): { srvName: string; evicted: boolean; hosts: number } | undefined {
    if (this.srvDiscovery === undefined) return undefined;
    const { srvName, evicted } = this.srvDiscovery.evict(service, proto, name);
    return { srvName, evicted, hosts: this.srvDiscovery.getStats().hosts };
  }

  /**
   * WR-676: cumulative delivery-deadline expirations — one row per
   * (tenant, endpoint) that has actually expired a delivery, in
   * tenant-then-endpoint first-seen order (the tenant field is
   * omitted for tenant-less deliveries). `undefined` when delivery
   * deadlines were never configured — the same unconfigured signal
   * as {@link getDeliveryDeadlineConfig} — while a configured queue
   * with no expiry yet reads as `[]`. This is the row source
   * `renderMetrics()` renders as
   * `relay_delivery_deadline_exceeded_total{endpoint[,tenant]}`.
   * Endpoint, tenant, and count only — no deadlines config and no
   * payload; a pure read that triggers no dispatch, dead-letter, or
   * callback.
   */
  getDeliveryDeadlineStats(): DeliveryDeadlineExceededInput[] | undefined {
    if (this.deliveryDeadlines === undefined) return undefined;
    const rows: DeliveryDeadlineExceededInput[] = [];
    for (const [tenantKey, inner] of this.deliveryDeadlineExceeded) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, exceeded] of inner) {
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          exceeded,
        });
      }
    }
    return rows;
  }

  /**
   * WR-167: relay-level rate-limiter snapshot — the configured rate,
   * current bucket level, FIFO waiter depth, and cumulative delayed
   * dispatch count. Undefined when the feature is off.
   */
  getGlobalRateLimitStats(): GlobalRateLimitStats | undefined {
    return this.globalRateLimiter?.stats();
  }

  /**
   * WR-310: revise the relay-level global outbound rate limit at
   * runtime (`messagesPerSec` / `maxBurst`, partial — omitted fields
   * keep their live values). The next dispatch judges by the new
   * values; waiters parked on the gate are re-armed at the new rate.
   * An illegal patch throws `RangeError` and the live values are
   * untouched; an empty patch (or values equal to the live ones) is a
   * no-op. Returns the live values after the revision.
   *
   * WR-451: when the limit was never configured, the same call
   * *enables* it instead of throwing: `messagesPerSec` must be
   * present and finite > 0 (validated first, through the same
   * construction gate as `assertValidGlobalRateLimit`), `maxBurst`
   * defaults to `messagesPerSec`, and a fresh limiter is built whose
   * bucket starts full — dispatches before the enable were never
   * limited and are not retroactively capped, and only dispatches
   * after the enable are governed by the new bucket. An empty,
   * non-object, or illegal patch throws `RangeError` and the queue
   * stays unconfigured. The new limiter runs on the queue's injected
   * timers (exactly the timers a construction-time limiter would
   * have been handed through the options); the clock stays the
   * default wall clock — the queue has no injected clock to offer.
   * No persistence: a restart returns to unconfigured — the enable
   * is live-only. Once enabled, later calls revise per WR-310.
   */
  setGlobalRateLimit(patch: GlobalRateLimitRevision): { messagesPerSec: number; maxBurst: number } {
    if (this.globalRateLimiter === undefined) {
      // WR-451: enable — validate with the construction-time rules,
      // then install a fresh limiter. Validation throws before
      // anything is assigned, so an illegal patch leaves the queue
      // unconfigured. `assertValidGlobalRateLimit` itself rejects
      // non-object patches and requires `messagesPerSec` present and
      // finite > 0, so an empty patch is a `RangeError` here (there
      // is nothing to enable with) — unlike the revise path, where
      // an empty patch is a no-op against live values.
      assertValidGlobalRateLimit(patch);
      this.globalRateLimiter = new GlobalRateLimiter({
        messagesPerSec: patch.messagesPerSec as number,
        maxBurst: patch.maxBurst,
        setTimer: this.setTimer,
        clearTimer: (handle: unknown) => this.clearTimer(handle as { clear(): void }),
      });
      return this.globalRateLimiter.current();
    }
    return this.globalRateLimiter.retune(patch);
  }

  /**
   * WR-314: revise the relay-level global retry budget at runtime
   * (retries per minute). The next scheduled retry judges by the new
   * budget; a retry already parked re-arms at the new refill horizon
   * (never dropped, never burned against the item's attempt budget,
   * never touching the circuit breaker). Tightening clamps the token
   * bucket to the new cap at once; widening never tops the bucket up.
   * An illegal value throws `RangeError` and the live budget is
   * untouched; revising to the current value is a no-op. Endpoint
   * overrides (WR-125) and the per-tenant budget (WR-200) are
   * untouched: only the global bucket is revised.
   *
   * WR-453: when the budget was never configured, the same call
   * *enables* it instead of throwing: a fresh bucket is built on the
   * queue's shared retry-budget clock (`retryBudgetNow`, the same
   * clock a construction-time budget would have read) and starts
   * full, so the next scheduled retry is judged by the new bucket
   * at once. `undefined` enables with the construction default
   * (`DEFAULT_RETRY_BUDGET_PER_MINUTE`, 6000 — the same default the
   * `RetryBudget` constructor applies to a present-but-empty
   * `retryBudget` option, WR-38); an illegal value throws
   * `RangeError` and the queue stays unconfigured, so a later valid
   * call can still enable it. Retries scheduled before the enable
   * are not retroactively gated — they were never parked against a
   * bucket that did not exist — and no restart is involved: a
   * restart returns to unconfigured. Enabling also opens the
   * WR-387 depleted-callback gate (`anyRetryBudgetConfigured`
   * reads the live field). Once enabled, later calls revise per
   * WR-314.
   */
  setRetryBudget(retriesPerMinute?: number): number {
    if (this.retryBudget === undefined) {
      // WR-453: enable — validate-then-install through the same
      // construction gate. The constructor throws RangeError on an
      // illegal value before anything is assigned, so the queue stays
      // unconfigured; `undefined` takes the constructor default.
      this.retryBudget = new RetryBudget(retriesPerMinute, this.retryBudgetNow);
      return this.retryBudget.limit();
    }
    return this.retryBudget.retune(retriesPerMinute as number);
  }

  /**
   * WR-326: revise the per-tenant retry budget at runtime. With
   * `tenant` omitted the default domain moves — the rate every tenant
   * without an override gates on, retuning all their existing buckets
   * in place; with a tenant given, that tenant's override moves (or
   * is set), retuning its bucket in place when one exists. The next
   * scheduled retry judges by the new budget; a retry already parked
   * re-arms at the new refill horizon (never dropped, never burned
   * against the item's attempt budget, never touching the circuit
   * breaker). Tightening clamps the bucket to the new cap at once;
   * widening never tops the bucket up. Check order: tenant id, then
   * rate, then apply — an illegal tenant id (`TypeError`/`RangeError`)
   * or rate (`RangeError`) leaves the live budget completely
   * untouched; revising to the effective current rate is a no-op.
   * Other tenants, the global budget (WR-38/WR-314) and the endpoint
   * overrides (WR-125) are untouched. Returns the live revision
   * (previous = effective rate before).
   *
   * WR-454: when the budget was never configured, the same call
   * *enables* it instead of throwing: a fresh budget is built on the
   * construction defaults (`retriesPerMinute` when given, else the
   * 6000 construction default — the same default the `TenantRetryBudget`
   * constructor applies to a present-but-empty option, WR-200), and
   * a tenant given with a rate records that tenant's override on the
   * fresh budget (a tenant given without a rate just enables at the
   * default). The fresh buckets start full, so the next scheduled
   * retry is judged by the new budget at once. An illegal tenant id
   * or rate throws `TypeError`/`RangeError` and the queue stays
   * unconfigured, so a later valid call can still enable it. Retries
   * scheduled before the enable are not retroactively gated — they
   * were never parked against a budget that did not exist — and no
   * restart is involved: a restart returns to unconfigured. Enabling
   * also opens the WR-387 depleted-callback gate
   * (`anyRetryBudgetConfigured` reads the live field). Once enabled,
   * later calls revise per WR-326. The returned `previous` is the
   * construction default (6000): the rate the tenant (or the default
   * domain) would have gated on had the budget existed with defaults
   * — the same convention as a first override revision on a
   * configured budget, where `previous` is the default.
   */
  reviseTenantRetryBudget(
    tenant: string | undefined,
    retriesPerMinute?: number
  ): TenantRetryBudgetRevision {
    const budget = this.tenantRetryBudget;
    if (budget === undefined) {
      // WR-454: enable — validate-then-install through the same
      // construction gate. The tenant id is checked first (the WR-326
      // check order) so a non-string id throws `TypeError` instead of
      // being coerced into an object key; the constructor then throws
      // `RangeError` on an illegal rate before anything is assigned,
      // so the queue stays unconfigured. `undefined` takes the
      // constructor default.
      if (tenant !== undefined) assertValidTenantId(tenant);
      this.tenantRetryBudget = new TenantRetryBudget(
        tenant === undefined
          ? retriesPerMinute === undefined
            ? {}
            : { retriesPerMinute }
          : retriesPerMinute === undefined
            ? {}
            : { perTenantRetriesPerMinute: { [tenant]: retriesPerMinute } }
      );
      const enabled = this.tenantRetryBudget;
      if (tenant === undefined) {
        return {
          retriesPerMinute: enabled.defaultLimit(),
          previous: DEFAULT_TENANT_RETRY_BUDGET_PER_MINUTE,
          scope: "default",
          overridden: false,
        };
      }
      return {
        tenant,
        retriesPerMinute: enabled.limitFor(tenant),
        previous: DEFAULT_TENANT_RETRY_BUDGET_PER_MINUTE,
        scope: "tenant",
        overridden: enabled.hasOverride(tenant),
      };
    }
    if (tenant === undefined) {
      const previous = budget.defaultLimit();
      // WR-454: the rate is optional only on the enable path above; a
      // configured queue still needs a rate — `undefined` falls through
      // to `reviseDefault`'s own RangeError (as in WR-453's cast).
      const current = budget.reviseDefault(retriesPerMinute as number);
      return { retriesPerMinute: current, previous, scope: "default", overridden: false };
    }
    const previous = budget.limitFor(tenant);
    const current = budget.reviseTenant(tenant, retriesPerMinute as number);
    // A same-value revision is a no-op that records no override, so
    // read the flag live instead of assuming the revision set one.
    return { tenant, retriesPerMinute: current, previous, scope: "tenant", overridden: budget.hasOverride(tenant) };
  }

  /**
   * WR-326: live per-tenant retry-budget read — the effective rate for
   * `tenant` (or the default domain when omitted) and whether the
   * tenant carries an explicit override. Reads the live value without
   * creating a bucket. `undefined` when the per-tenant budget was
   * never configured.
   */
  getTenantRetryBudget(tenant?: string): TenantRetryBudgetRevision | undefined {
    const budget = this.tenantRetryBudget;
    if (budget === undefined) return undefined;
    if (tenant === undefined) {
      const current = budget.defaultLimit();
      return { retriesPerMinute: current, previous: current, scope: "default", overridden: false };
    }
    const current = budget.limitFor(tenant);
    return {
      tenant,
      retriesPerMinute: current,
      previous: current,
      scope: "tenant",
      overridden: budget.hasOverride(tenant),
    };
  }

  /**
   * WR-326: remove one tenant's retry-budget override at runtime —
   * the tenant falls back to the live default rate (its bucket, if
   * any, is retuned in place to the default, token state preserved).
   * Returns `false` when the per-tenant budget was never configured,
   * when no tenant was given (the default rate cannot be removed,
   * only revised), or when the tenant had no override; `true` when an
   * override was removed. A malformed tenant id throws
   * `TypeError`/`RangeError`.
   */
  removeTenantRetryBudget(tenant?: string): boolean {
    const budget = this.tenantRetryBudget;
    if (budget === undefined) return false;
    if (tenant === undefined || tenant === "") return false;
    return budget.removeTenant(tenant);
  }

  /**
   * WR-327: revise one endpoint's live retry-budget override at runtime
   * — the queue-side setter behind
   * `RelayServer.reviseEndpointRetryBudget`. The endpoint is the exact
   * `targetUrl` (WR-125). An existing bucket is retuned in place via
   * `RetryBudget.retune` (tightening clamps at once, widening never
   * tops the bucket up); an endpoint without an override gets a new
   * full-token bucket recorded in `retryBudgetEndpoints`, so its next
   * scheduled retry gates on its own bucket first. Check order:
   * configured, then endpoint, then rate, then apply — an unconfigured
   * budget throws `Error` (enabling it needs a restart), an empty
   * endpoint or an illegal rate throws `RangeError`, and either failure
   * leaves the live budget completely untouched. Revising to the
   * endpoint's effective current rate is a silent no-op that records
   * no override. The next scheduled retry judges by the new budget; a
   * retry already parked re-arms at the new refill horizon (never
   * dropped, never burned against the item's attempt budget, never
   * touching the circuit breaker). Other endpoints, the global budget
   * (WR-38/WR-314) and the per-tenant budget (WR-200/WR-326) are
   * untouched; the gate order endpoint → tenant → global is unchanged.
   * Returns the live snapshot.
   */
  reviseEndpointRetryBudget(
    endpoint: string,
    retriesPerMinute: number
  ): EndpointRetryBudgetSnapshot {
    const global = this.retryBudget;
    if (global === undefined) {
      throw new Error(
        "reviseEndpointRetryBudget: retry budget is not configured — enabling it requires a restart: " +
          "the budget is created at startup and a running relay cannot start budgeting without one"
      );
    }
    if (typeof endpoint !== "string" || endpoint.length === 0) {
      throw new RangeError(
        `endpoint must be a non-empty target URL, got ${JSON.stringify(endpoint)}`
      );
    }
    if (!Number.isFinite(retriesPerMinute) || retriesPerMinute <= 0) {
      throw new RangeError(
        `retriesPerMinute must be a finite number > 0, got ${retriesPerMinute}`
      );
    }
    const existing = this.retryBudgetEndpoints.get(endpoint);
    const effective = existing?.limit() ?? global.limit();
    if (retriesPerMinute === effective) {
      // Same effective value: a no-op that records no override.
      return { endpoint, retriesPerMinute: effective, overridden: existing !== undefined };
    }
    if (existing !== undefined) {
      existing.retune(retriesPerMinute);
      return { endpoint, retriesPerMinute: existing.limit(), overridden: true };
    }
    // A fresh override starts full, on the shared retry-budget clock.
    const budget = new RetryBudget(retriesPerMinute, this.retryBudgetNow);
    this.retryBudgetEndpoints.set(endpoint, budget);
    return { endpoint, retriesPerMinute: budget.limit(), overridden: true };
  }

  /**
   * WR-327: the live effective retry budget for one endpoint — the
   * endpoint's own override when one exists, otherwise the global
   * budget's rate — plus whether the endpoint carries an override.
   * `undefined` when the retry budget was never configured. Read-only:
   * unlike the setter it never creates a bucket, so a read cannot
   * conjure state. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getEndpointRetryBudget(endpoint: string): EndpointRetryBudgetSnapshot | undefined {
    const global = this.retryBudget;
    if (global === undefined) return undefined;
    const override = this.retryBudgetEndpoints.get(endpoint);
    if (override !== undefined) {
      return { endpoint, retriesPerMinute: override.limit(), overridden: true };
    }
    return { endpoint, retriesPerMinute: global.limit(), overridden: false };
  }

  /**
   * WR-327: drop one endpoint's retry-budget override so it falls back
   * to the global budget alone (its bucket, if any, is deleted — the
   * endpoint's stats row leaves `getRetryBudgetStats()` with it).
   * Returns `false` when the endpoint carried no override — including
   * when the budget was never configured.
   */
  removeEndpointRetryBudget(endpoint: string): boolean {
    return this.retryBudgetEndpoints.delete(endpoint);
  }

  /**
   * WR-324: revise the urgent fast-lane rate live (the per-second
   * token budget shared by every endpoint's bucket). The limiter is
   * always constructed (default 100/s), so there is no "not
   * configured" branch — a revision from the default works like any
   * other. The next `take()` judges by the new rate; an urgent
   * attempt already in flight is unaffected, and tokens already
   * granted are never revoked. Tightening clamps every endpoint
   * bucket to the new rate at once; widening never tops a bucket up.
   * An illegal value throws `RangeError` and the live rate is
   * untouched; revising to the current rate is a no-op. Returns the
   * live rate. The limiter is the single source of truth for the
   * rate — construction is the only reader of
   * `opts.urgent.maxUrgentPerSecond`, so there is no separate
   * constructor-default field to sync (unlike WR-313's
   * `globalMaxConcurrent` mirror).
   */
  setUrgentRate(ratePerSecond: number): number {
    return this.urgentLimiter.retune(ratePerSecond);
  }

  /**
   * Per-tenant dispatch gate snapshots (WR-140): one row per tenant that
   * has dispatched through the gate, in first-seen order — the
   * configured per-tenant cap, current in-flight dispatches, FIFO waiter
   * depth, and cumulative waiter count per tenant. Empty when no tenant
   * has dispatched yet (tenant-less deliveries never touch the gate).
   */
  getTenantConcurrencyStats(): TenantConcurrencyStats[] {
    return this.tenantGates.stats();
  }

  /**
   * WR-328: revise one tenant's live outbound concurrency cap — the
   * queue-side setter behind `RelayServer.reviseTenantConcurrency`.
   * The tenant gates are always constructed, so there is no "not
   * configured" branch — revising one tenant from the default
   * `Infinity` cap works like any other, and the other tenants stay
   * unlimited. Check order: tenant id, then cap, then apply — an
   * illegal tenant id or cap throws `RangeError` and the live caps
   * are completely untouched; revising to the tenant's effective
   * current cap is a silent no-op that records no override. The next
   * `acquire()` judges by the new cap; in-flight dispatches are
   * unaffected (tightening never revokes a held slot, widening pumps
   * out FIFO waiters at once). Other tenants and the global gate
   * (WR-51/WR-313) are untouched. Returns the live snapshot
   * (`previous` = the effective cap before the revision — the
   * construction default on a first revision).
   */
  reviseTenantConcurrency(tenant: string, maxConcurrent: number): TenantConcurrencySnapshot {
    const before = this.tenantGates.getTenant(tenant);
    const current = this.tenantGates.reviseTenant(tenant, maxConcurrent);
    // A same-value revision is a no-op that records no override, so
    // read the flag live instead of assuming the revision set one.
    return { tenant, maxConcurrent: current, previous: before.maxConcurrent, overridden: this.tenantGates.hasOverride(tenant) };
  }

  /**
   * WR-328: the live effective concurrency cap for one tenant — the
   * tenant's own override when one exists, otherwise the construction
   * default — plus whether the tenant carries an override. Read-only:
   * unlike the setter it never creates a gate, so a read cannot
   * conjure state. Reads the live values, so a runtime revision is
   * visible immediately. `""` is the default tenant.
   */
  getTenantConcurrency(tenant: string): TenantConcurrencySnapshot {
    const live = this.tenantGates.getTenant(tenant);
    return { tenant, maxConcurrent: live.maxConcurrent, previous: live.maxConcurrent, overridden: live.overridden };
  }

  /**
   * WR-328: drop one tenant's concurrency override so it falls back
   * to the construction default cap (its gate, if any, is retuned in
   * place to the default — in-flight dispatches and waiters are
   * preserved). Returns `false` when the tenant carried no override.
   * A malformed tenant id throws `RangeError`.
   */
  removeTenantConcurrency(tenant: string): boolean {
    return this.tenantGates.removeTenant(tenant);
  }

  /** WR-324: the live urgent fast-lane rate (per second). */
  getUrgentRate(): number {
    return this.urgentLimiter.rate();
  }

  /**
   * Per-endpoint urgent-lane counters (`delivered` / `retried` /
   * `throttled` / `downgraded`; WR-121 adds the downgraded count). Empty
   * when no urgent delivery has been attempted.
   */
  getUrgentStats(): UrgentStats[] {
    return [...this.urgentStats.entries()].map(([endpoint, s]) => ({ endpoint, ...s }));
  }

  /**
   * WR-118: per-endpoint delivery stats — the WR-30 delivery counters
   * (`delivered` / `failed` / `retried` / `deadLetter`) plus cumulative
   * response-assertion failures (`assertionFailures`). One row per
   * (tenant, endpoint) with recorded activity, in first-seen order;
   * empty when nothing has been delivered yet.
   */
  getDeliveryStats(): DeliveryStatsRow[] {
    const rows: DeliveryStatsRow[] = [];
    for (const [tenantKey, inner] of this.deliveryCounters) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      const assertions = this.assertionFailureCounts.get(tenantKey);
      for (const [endpoint, c] of inner) {
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          delivered: c.delivered,
          failed: c.failed,
          retried: c.retried,
          deadLetter: c.deadLetter,
          assertionFailures: assertions?.get(endpoint) ?? 0,
        });
      }
    }
    return rows;
  }

  /**
   * WR-91: coalescing counters (`physicalAttempts` / `mergedDeliveries` /
   * `inFlightKeys`). `undefined` when coalescing is disabled.
   */
  getCoalesceStats(): CoalesceStats | undefined {
    return this.coalescer?.getStats();
  }

  /**
   * WR-348: revise the live follower bound (see
   * `OutboundCoalescer.retuneMaxFollowers`). The new bound governs the
   * next join decision; deliveries already attached to an in-flight
   * attempt stay on it. An illegal value throws `RangeError` and the
   * live value is untouched. Returns the live bound.
   *
   * WR-475: calling this on a queue constructed without coalescing
   * *enables* it — a fresh `OutboundCoalescer` with the given bound is
   * installed and the live sender re-wrapped, exactly as the
   * constructor does. The fresh coalescer has no in-flight history, so
   * deliveries already underway are never retroactively merged, and
   * the re-wrap covers the main path and the shadow mirrors alike
   * (the shadow dispatcher reads the live sender through the stable
   * forwarder installed at construction). An illegal value throws
   * `RangeError` before anything is installed, so the queue stays
   * unconfigured and is still enable-able afterwards. `coalesce:
   * false` is the same as unconfigured. A restart restores the
   * unconfigured construction state — the enable is live-only, with
   * no persistence. The one bound is shared by the main path and the
   * shadow mirrors — both go through the same coalescer.
   */
  reviseMaxFollowers(maxFollowers: number): number {
    if (this.coalescer === undefined) {
      // Validate-then-install: the constructor throws RangeError on an
      // illegal value before anything is assigned, so the queue stays
      // unconfigured. The re-wrap is the constructor's own step.
      this.coalescer = new OutboundCoalescer({ maxFollowers });
      this.sender = this.coalescer.wrap(this.sender);
    }
    return this.coalescer.retuneMaxFollowers(maxFollowers);
  }

  /**
   * WR-486: install a hedged sender live, on a queue constructed
   * without hedging. The wrapped sender becomes the new base sender
   * and the live sender is re-pointed through the coalescer when one
   * is installed — the hedge sits *inside* the coalescer, so the
   * hedge's second attempt is a fresh physical attempt the coalescer
   * never sees as a duplicate logical request (wrapping outside the
   * coalescer would let the coalescer merge the hedge away and the
   * enable would silently do nothing). Deliveries already dispatched
   * keep the old sender and are never retroactively hedged; the
   * dispatcher reads the live sender through the stable forwarder
   * installed at construction (WR-475), so the swap reaches the main
   * path and the shadow mirrors alike. The caller owns validation:
   * the wrapper must already be constructed (an illegal delay throws
   * before this is called), and installing twice wraps twice — the
   * server guards that by only calling this from the unconfigured
   * branch of `reviseHedgeDelayMs`. A restart restores the
   * unconfigured construction state — the enable is live-only, with
   * no persistence.
   */
  installHedgedSender(wrapped: Sender): void {
    this.baseSender = wrapped;
    this.sender = this.coalescer === undefined ? this.baseSender : this.coalescer.wrap(this.baseSender);
  }

  /**
   * WR-348: the live follower bound. `undefined` when coalescing was
   * never configured. Reads the live value, so a runtime revision is
   * visible immediately.
   */
  getMaxFollowers(): number | undefined {
    return this.coalescer?.currentMaxFollowers();
  }

  /**
   * WR-85: per-(tenant, endpoint, shadow target) mirror counters
   * (`delivered` / `failed`). Empty when the feature is off or no shadow
   * copy has landed yet. Also rendered as `relay_shadow_total` in
   * `renderMetrics()`.
   */
  getShadowStats(): ShadowTargetStats[] {
    return this.shadow?.stats() ?? [];
  }

  /**
   * WR-106: per-fanout acknowledgement progress (`fanoutId`, `endpoint`,
   * `targets`, `acked`, `status`, lost targets), in dispatch order. Empty
   * when the feature is off or no fan-out has been dispatched yet. Also
   * rendered as `relay_quorum_*` in `renderMetrics()`.
   */
  getQuorumStats(): QuorumFanoutStats[] {
    return this.quorum?.stats() ?? [];
  }

  /**
   * WR-109: cumulative settled quorum fan-outs the retention sweep
   * archived and evicted from memory since construction (`retention_ttl`
   * + `lru_cap`). 0 when the feature is off. Monotonic.
   */
  getQuorumEvictedCount(): number {
    return this.quorum?.evictedCount() ?? 0;
  }

  /**
   * WR-350: revise the live quorum retention tuning (partial — omitted
   * fields keep their live values). The new values take effect at the
   * next lazy retention sweep (the next dispatch / record / stats
   * call): tightening `retentionMs` evicts verdicts older than the new
   * window; lowering `maxFanouts` evicts the oldest verdicts first
   * down to the new cap. The evicted cumulative count is never reset;
   * already-evicted fan-outs are never resurrected; in-progress
   * fan-outs are never evicted. An illegal patch throws `RangeError`
   * and the live values are untouched; an empty patch is a
   * `RangeError`; revising to the live values is a no-op. Throws
   * `Error` when quorum fan-out was never configured — enabling it
   * needs a restart. Returns the live retention snapshot.
   */
  reviseQuorumRetention(patch: QuorumRetentionRevision): QuorumRetention {
    if (this.quorum === undefined) {
      throw new Error(
        "reviseQuorumRetention: quorum fan-out is not configured — enabling it requires a restart"
      );
    }
    return this.quorum.retuneRetention(patch);
  }

  /**
   * WR-350: live quorum retention tuning. `undefined` when quorum
   * fan-out was never configured. Reads the live values, so a runtime
   * revision is visible immediately.
   */
  getQuorumRetention(): QuorumRetention | undefined {
    return this.quorum?.currentRetention();
  }

  /**
   * WR-505: revise one endpoint's live quorum fan-out config
   * (partial — omitted fields keep their live values). The merged
   * config is checked against the same gates as construction:
   * non-empty deduplicated absolute http(s) targets, never the
   * logical endpoint itself, quorum in `[1, targets.length]`. An
   * illegal patch throws `RangeError` and the live config is left
   * completely intact; an empty patch is a `RangeError`; a
   * same-value revision is a silent no-op. The new config governs
   * the next `dispatch()` for that endpoint — a fan-out already in
   * flight keeps the config it started with (its verdict is never
   * re-judged, its members never dropped), and retention, counters,
   * and callbacks are untouched. Throws `Error` when quorum fan-out
   * was never configured — enabling it needs a restart — or when
   * the endpoint has no quorum config. Returns the live config
   * snapshot.
   */
  reviseQuorum(endpoint: string, patch: QuorumRevision): QuorumFanoutConfig {
    if (this.quorum === undefined) {
      throw new Error(
        "reviseQuorum: quorum fan-out is not configured — enabling it requires a restart"
      );
    }
    return this.quorum.reviseConfig(endpoint, patch);
  }

  /**
   * WR-505: live quorum fan-out config for one endpoint.
   * `undefined` when quorum fan-out was never configured or the
   * endpoint has no quorum config. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getQuorum(endpoint: string): QuorumFanoutConfig | undefined {
    return this.quorum?.getConfig(endpoint);
  }

  /**
   * Install the runtime loop check for completion callbacks (WR-47). The
   * server derives the predicate from the actually bound listen address,
   * so a callback URL that resolves to this relay — even one not declared
   * in `selfOrigins` — is refused before every receipt POST. No-op when
   * completion callbacks are not configured.
   */
  setCompletionCallbackSelfCheck(fn: (url: string) => boolean): void {
    this.callbacker?.setSelfCheck(fn);
  }

  /**
   * Install the runtime loop check for dead-letter storm alerts (WR-93).
   * The server derives the predicate from the actually bound listen
   * address, so an operator URL that resolves to this relay — even one
   * not declared in `selfOrigins` — is refused before every POST: an
   * alert re-entering intake would amplify the storm it reports.
   * No-op when escalation is not configured.
   */
  setEscalationSelfCheck(fn: (url: string) => boolean): void {
    this.escalation?.setSelfCheck(fn);
  }

  /**
   * Dead-letter storm escalation observability (WR-93): one row per
   * (tenant, endpoint) scope that has seen at least one dead letter —
   * current in-window count, threshold, edge state, last alert, and
   * cumulative escalations. Empty when the feature is off. Rows carry
   * `tenant` only when set.
   */
  getEscalationStats(): DeadLetterEscalationStatsRow[] {
    return this.escalation?.stats() ?? [];
  }

  /**
   * Manually acknowledge a scope's dead-letter storm (WR-93): the scope
   * returns to quiet and the next threshold crossing dispatches a fresh
   * alert (subject to the cooldown). No-op when the feature is off or
   * the scope is unknown.
   */
  acknowledgeDeadLetterEscalation(tenant: string | undefined, endpoint: string): void {
    this.escalation?.acknowledge(tenant, endpoint);
  }

  /**
   * WR-377: revise the six dead-letter storm escalation knobs at
   * runtime — no restart. The patch must be a non-empty object; an
   * illegal value throws `RangeError` and the live values are left
   * completely intact; revising to the live values is a silent no-op.
   * Takes effect on the next `recordDeadLetter`: a tightened window
   * prunes older samples on the next record, a widened window never
   * resurrects pruned samples, and an already-alerted scope is
   * neither opened nor closed early — the next dead letter
   * re-evaluates the latch under the new threshold. Throws `Error`
   * when escalation was never configured — enable it live with
   * `enableEscalation` (WR-472). Returns the live config.
   */
  reviseEscalation(patch: EscalationRevision): EscalationConfig {
    if (this.escalation === undefined) {
      throw new Error(
        "reviseEscalation: escalation is not configured — enabling it requires a restart"
      );
    }
    return this.escalation.retune(patch);
  }

  /**
   * WR-472: enable dead-letter storm escalation live on a queue that
   * was constructed without it — the queue-side method behind
   * `RelayServer.enableEscalation`. No restart, no state lost: the
   * retry / dead-letter / dedup state keeps running and the escalator
   * starts with empty scopes — dead letters recorded before the
   * enable are never counted and never produce a retroactive alert;
   * the next dead letter after the enable is the first sample.
   *
   * Unlike WR-471's delivery receipts, `opts` is required — an
   * escalation with no operator `url` / `signingSecret` is
   * meaningless, so an omitted (or empty) options object throws
   * `RangeError`. Validate-before-assign: the options are resolved
   * through the same `resolveDeadLetterEscalationConfig` gate as
   * construction, so an illegal url (non-http(s), invalid, or
   * hitting `selfOrigins`), an empty `signingSecret` / `keyId`, an
   * illegal six-knob value, or a non-function `post` throws
   * `RangeError` (`TypeError` for `post`) and the queue stays
   * unconfigured — still enableable afterwards. On a queue that is
   * already configured this throws `Error`: enabling never revises,
   * use `reviseEscalation` / `reviseDeadLetterEscalationCallbacks`
   * to change a live escalator. The new escalator's hooks are the
   * same stable closures as construction, reading the live caller
   * fields — callbacks registered at construction start receiving
   * alerts with no rewiring, and `reviseDeadLetterEscalationCallbacks`
   * opens the moment the escalator exists. A restart restores the
   * unconfigured construction state (live-only). The queue itself
   * holds no audit log — the server audits a real enable as
   * `escalation_enabled` with `previous: null`.
   */
  enableEscalation(opts: DeadLetterEscalationOptions): void {
    if (this.escalation !== undefined) {
      throw new Error(
        "enableEscalation: escalation is already configured — use reviseEscalation / reviseDeadLetterEscalationCallbacks to change it"
      );
    }
    // Validate-before-assign: the resolver is the validation gate —
    // a RangeError here leaves the queue unconfigured. `undefined`
    // opts resolve to `undefined` (feature off), which is not an
    // enable: escalation needs an operator url and a signing secret.
    const resolved = resolveDeadLetterEscalationConfig(opts);
    if (resolved === undefined) {
      throw new RangeError(
        "enableEscalation: escalation options are required — url and signingSecret must be set"
      );
    }
    this.escalation = new DeadLetterStormEscalator(resolved, {
      onEscalated: (info) => this.callerOnDeadLetterEscalated?.(info),
      onFailed: (info) => this.callerOnDeadLetterEscalationFailed?.(info),
    });
  }

  /**
   * WR-377: the live six-knob escalation config, or `undefined` when
   * the feature is off. A snapshot — mutating the returned object
   * never moves the escalator.
   */
  getEscalationConfig(): EscalationConfig | undefined {
    return this.escalation?.getConfig();
  }

  /**
   * Per-endpoint lane-scheduler counters (WR-35 starvation guard):
   * effective `minNormalShare`, dispatch turns granted to each lane, and
   * guard activation episodes. Empty when no delivery has taken a turn yet.
   */
  getLaneStats(): LaneStats[] {
    return this.laneScheduler.stats();
  }

  /**
   * Override the starvation-guard minimum normal share for one endpoint at
   * runtime (WR-35). Invalid values throw `RangeError` and leave the
   * current share intact.
   */
  setEndpointMinNormalShare(endpoint: string, minNormalShare: number): void {
    this.laneScheduler.setEndpointMinNormalShare(endpoint, minNormalShare);
  }

  /**
   * WR-323: drop one endpoint's runtime share override — it falls back
   * to the constructor default. Returns `true` when an override was
   * actually removed, `false` when the endpoint carried none.
   * Deficit, parked waiters, and turn counters are untouched.
   */
  clearEndpointMinNormalShare(endpoint: string): boolean {
    return this.laneScheduler.clearEndpointMinNormalShare(endpoint);
  }

  /**
   * WR-323: live starvation-guard snapshot for one endpoint — the
   * effective minimum normal share and whether a runtime override is in
   * force. An endpoint never revised reports the queue default with
   * `overridden: false`; there is no "unconfigured" state.
   */
  getEndpointMinNormalShare(endpoint: string): MinNormalShareSnapshot {
    // Read-only peek: an unseen endpoint reports the default without
    // becoming "seen" (it stays unlisted by getMinNormalShares()).
    return this.laneScheduler.snapshotFor(endpoint);
  }

  /**
   * WR-323: live starvation-guard listing — every endpoint the lane
   * scheduler has seen (revised or merely observed, in first-seen
   * order), each with its effective share and override flag. An
   * endpoint that has never taken a turn has no row; the per-endpoint
   * getter above still reports the queue default for it.
   */
  getMinNormalShares(): Array<{ endpoint: string } & MinNormalShareSnapshot> {
    return this.laneScheduler.stats().map((row) => ({
      endpoint: row.endpoint,
      minNormalShare: row.minNormalShare,
      overridden: this.laneScheduler.hasEndpointMinNormalShareOverride(row.endpoint),
    }));
  }

  /**
   * Per-(tenant, endpoint) accepted→delivered latency distribution
   * (p50/p95/p99) plus SLO attainment. Empty when latency tracking is
   * disabled or no delivery has completed yet. With `endpoint` set, only
   * that endpoint is returned; with `tenant` set, only that tenant's
   * rows. Rows carry `tenant` only when set.
   */
  getLatencyStats(endpoint?: string, tenant?: string): EndpointLatencyStats[] {
    const out: EndpointLatencyStats[] = [];
    for (const [key, tracker] of this.latencies) {
      if (tenant !== undefined && key !== tenant) continue;
      const t = key === "" ? undefined : key;
      for (const row of tracker.stats(endpoint)) {
        out.push(t === undefined ? row : { ...row, tenant: t });
      }
    }
    return out;
  }

  /**
   * WR-682: per-(tenant, endpoint) accepted→delivered latency
   * histogram rows — the bucket-bound/cumulative-count/sum/count
   * shape `renderMetrics()` renders as
   * `relay_delivery_latency_seconds_{bucket,sum,count}`, in
   * tenant-then-endpoint first-seen order. `undefined` when latency
   * tracking was never configured, while a configured queue with no
   * sample yet reads as `[]`. Bounds and sum are in seconds and
   * `bucketCounts` is cumulative per bound (a sample above the last
   * bound lands only in `count`, the +Inf bucket) — exactly the
   * Prometheus semantics, so an operator can check where an alert
   * threshold falls without scraping the metrics text. Unlike
   * {@link getLatencyStats} (rolling-window percentiles and SLO
   * attainment), these counts are cumulative since construction.
   * Endpoint, tenant, and counts only — no payload and no SLO
   * knobs; a pure read that takes no sample and fires no callback.
   * Every row and array is freshly built, so mutating a returned
   * row moves nothing.
   */
  getLatencyHistogramStats(): LatencyHistogramInput[] | undefined {
    if (this.latencyOpts === undefined) return undefined;
    const rows: LatencyHistogramInput[] = [];
    for (const [tenantKey, inner] of this.latencyHist) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, h] of inner) {
        const bucketCounts: number[] = [];
        let cumulative = 0;
        for (const n of h.counts) {
          cumulative += n;
          bucketCounts.push(cumulative);
        }
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          bucketBounds: this.histBucketsMs.map((b) => b / 1000),
          bucketCounts,
          sum: h.sumMs / 1000,
          count: h.count,
        });
      }
    }
    return rows;
  }

  /**
   * WR-474: enable accepted→delivered latency SLO tracking live on a
   * queue constructed without it — the queue-side method behind
   * `RelayServer.enableLatency`. No restart, no state lost: the retry /
   * dead-letter / dedup state keeps running and the tracker starts
   * empty — deliveries enqueued before the enable never sampled (their
   * `recordAccepted` never happened), so they never produce a histogram
   * row, a `slo_missed`, or a slo-risk observation; the next enqueue
   * after the enable is the first clock.
   *
   * `opts` is optional: an omitted (or empty) options object enables
   * with the construction defaults (`sloMs` 5000 /
   * `maxSamplesPerEndpoint` 1024). Validate-before-assign: the resolved
   * options are probed through the same `LatencyTracker` constructor
   * gate as construction, so an illegal `sloMs` (0 / negative / NaN /
   * Infinity / non-number), an illegal `maxSamplesPerEndpoint` (0 /
   * fraction / NaN / non-number), or a non-object `opts` throws
   * `RangeError` and the queue stays unconfigured — still enableable
   * afterwards. On a queue that is already configured this throws
   * `Error`: enabling never revises — there is no `sloMs` /
   * `maxSamplesPerEndpoint` revision setter. The `onSloMiss` hook and
   * the slo-risk predictor are deliberately *not* installed here: the
   * miss observer still moves only through `reviseSloMissCallback`
   * (WR-388, whose gate this enable opens) and sloRisk only through
   * `reviseSloRisk` (WR-473, whose latency precondition this enable
   * satisfies live). A restart restores the unconfigured construction
   * state (live-only). The queue itself holds no audit log — the server
   * audits a real enable as `latency_enabled` with `previous: null`.
   */
  enableLatency(opts: LatencyTrackerOptions = {}): void {
    if (this.latencyOpts !== undefined) {
      throw new Error("enableLatency: latency tracking is already configured");
    }
    if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
      throw new RangeError(
        `enableLatency: latency options must be an object, got ${JSON.stringify(opts)}`
      );
    }
    const resolved: LatencyTrackerOptions = {
      sloMs: opts.sloMs ?? 5000,
      maxSamplesPerEndpoint: opts.maxSamplesPerEndpoint ?? 1024,
      ...(opts.now !== undefined ? { now: opts.now } : {}),
    };
    // Validate-before-assign: the probe runs the same constructor gate
    // as construction — a RangeError here leaves the queue unconfigured.
    new LatencyTracker(resolved);
    this.latencyOpts = resolved;
    // Eagerly build the default tenant's tracker, like construction.
    this.latencyFor(undefined);
  }

  /**
   * WR-474: the live latency SLO config — `sloMs` and
   * `maxSamplesPerEndpoint` — or `undefined` when tracking is off. A
   * snapshot: mutating the returned object never moves the tracker.
   */
  getLatencyConfig(): { sloMs: number; maxSamplesPerEndpoint: number } | undefined {
    if (this.latencyOpts === undefined) return undefined;
    return {
      sloMs: this.latencyOpts.sloMs ?? 5000,
      maxSamplesPerEndpoint: this.latencyOpts.maxSamplesPerEndpoint ?? 1024,
    };
  }

  /**
   * WR-71: per-(tenant, endpoint) SLO-risk snapshot — one row per endpoint
   * with at least one risk evaluation (endpoints still in cold start are
   * omitted). Rows carry `tenant` only when set. Empty when the predictor
   * is disabled or nothing has been evaluated yet.
   */
  getSloRiskStats(tenant?: string): SloRiskStatsRow[] {
    const out: SloRiskStatsRow[] = [];
    for (const [key, predictor] of this.sloRisks) {
      if (tenant !== undefined && key !== tenant) continue;
      const t = key === "" ? undefined : key;
      for (const row of predictor.snapshot()) {
        out.push(t === undefined ? row : { ...row, tenant: t });
      }
    }
    return out;
  }

  /**
   * WR-347: revise the live SLO-risk prediction knobs (partial —
   * omitted fields keep their live values). Takes effect on the next
   * `observe`: the EWMA update, the cold-start gate, the forward
   * projection, and the elevated/cleared gates all read the live
   * values. The accumulated EWMA state, the `atRisk` latch, the
   * score, and the prediction are never reset or recomputed — a
   * changed `ewmaAlpha` only affects the smoothing of subsequent
   * observations, and an already-elevated endpoint stays elevated
   * until the next observation re-evaluates it. An illegal patch
   * throws `RangeError` and the live values are untouched; an empty
   * patch is a `RangeError`; revising to the live values is a no-op.
   * The one config is shared by all tenants: every live per-tenant
   * predictor is retuned in place (they all share one live config,
   * so a single validation covers them all), and tenants born later
   * start from the revised values. Returns the live config.
   *
   * WR-473: when the predictor was never configured, the same call
   * *enables* it instead of throwing: the patch is validated with
   * the construction-time rules (an empty or non-object patch is a
   * `RangeError`, same as `retune`), missing knobs take the
   * construction defaults (0.8 / 0.2 / 3 / 0.7 / 3), and the
   * per-tenant predictors start empty — observations from before the
   * enable were never fed in and are never evaluated retroactively;
   * the cold-start gate counts from the enable. Enabling needs
   * latency tracking: the predictor nests under it (`evaluateSloRisk`
   * returns early without a latency tracker), so a queue without
   * latency throws `Error` and stays unconfigured — enabling a
   * predictor that could never observe would be a silent no-op.
   * Enabling also unlocks `reviseSloRiskCallback`. No persistence: a
   * restart returns to unconfigured — the enable is live-only.
   */
  reviseSloRisk(patch: SloRiskRevision): SloRiskConfig {
    if (this.sloRiskOpts === undefined) {
      // WR-473: enable — the same patch guards as `retune`, then the
      // construction resolver (missing fields take the defaults).
      // Validation throws before anything is assigned, so an illegal
      // patch leaves the queue unconfigured — still enableable
      // afterwards. The latency gate comes first: without latency
      // tracking there is no observation channel to enable.
      if (!this.latencyConfigured()) {
        throw new Error(
          "reviseSloRisk: latency tracking is not configured — enable latency tracking first"
        );
      }
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(`sloRisk revision must be an object, got ${JSON.stringify(patch)}`);
      }
      if (Object.keys(patch).length === 0) {
        throw new RangeError("sloRisk revision must not be empty");
      }
      const resolved = resolveSloRiskOptions(patch);
      this.sloRiskOpts = resolved;
      return {
        warnRatio: resolved.warnRatio,
        ewmaAlpha: resolved.ewmaAlpha,
        minSamples: resolved.minSamples,
        clearRatio: resolved.clearRatio,
        trendHorizon: resolved.trendHorizon,
      };
    }
    // Retune the default tenant's predictor first so the returned
    // config is the live one (sloRiskFor creates it lazily when
    // absent), then every other live tenant.
    const primary = this.sloRiskFor(undefined)!;
    const next = primary.retune(patch);
    for (const predictor of this.sloRisks.values()) {
      if (predictor !== primary) predictor.retune(patch);
    }
    // Tenants born later start from the revised values.
    this.sloRiskOpts = { ...this.sloRiskOpts, ...patch };
    return next;
  }

  /**
   * WR-407: live-redirect the SLO-risk observer — the queue-side setter
   * behind `RelayServer.reviseSloRiskCallback`. The new callback takes
   * effect from the next `observe` that flips a risk state; transitions
   * already reported are never re-delivered, and the five knobs, the
   * EWMA state, the `atRisk` latch, the score, and the prediction are
   * untouched — only the observation moves. `null` clears back to no
   * observer (risk is still predicted and audited as `slo_risk`
   * exactly as before, and the `relay_slo_risk_seconds` gauge still
   * tracks elevated endpoints — only the forwarding stops). A
   * non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when SLO-risk
   * prediction was never configured — enable it first with
   * `reviseSloRisk` (WR-473), which opens this gate the moment the
   * predictor exists.
   * Every live per-tenant predictor is swapped in place (each holds
   * a tenant-attaching closure built at construction), and
   * `sloRiskOpts` is updated so tenants born later start from the
   * new callback. Under `RelayServer` the field holds the server's
   * audit closure, so direct calls here would replace the audit
   * wrapper; server users must go through
   * `RelayServer.reviseSloRiskCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseSloRiskCallback(cb: ((info: SloRiskInfo) => void) | null): void {
    if (this.sloRiskOpts === undefined) {
      throw new Error(
        "reviseSloRiskCallback: SLO risk prediction is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseSloRiskCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onSloRisk) return;
    this.onSloRisk = next;
    // Every live predictor holds a tenant-attaching closure built at
    // construction around the old callback — swap each one in place.
    for (const [key, predictor] of this.sloRisks) {
      const tenant = key === "" ? undefined : key;
      predictor.reviseCallback(
        next === undefined
          ? null
          : (info) => next({ ...info, ...(tenant === undefined ? {} : { tenant }) })
      );
    }
    // Tenants born later start from the revised callback.
    this.sloRiskOpts = { ...this.sloRiskOpts, onSloRisk: next };
  }

  /**
   * WR-347: live SLO-risk prediction config — the five knobs shared
   * by all tenants. `undefined` when the feature was never
   * configured. Reads the live values, so a runtime revision is
   * visible immediately.
   */
  getSloRiskConfig(): SloRiskConfig | undefined {
    if (this.sloRiskOpts === undefined) return undefined;
    return this.sloRiskFor(undefined)!.config();
  }

  /**
   * WR-179: per-(tenant, endpoint) health snapshot — one row per endpoint
   * with at least one recorded delivery outcome (the current 0–100
   * score, degraded state, and consecutive low-score count). Rows carry
   * `tenant` only when set. Empty when health scoring is disabled or
   * nothing has been observed yet. Also served at `GET /endpoint-health`.
   */
  getEndpointHealthStats(tenant?: string): EndpointHealthStatsRow[] {
    const out: EndpointHealthStatsRow[] = [];
    for (const [key, tracker] of this.endpointHealths) {
      if (tenant !== undefined && key !== tenant) continue;
      const t = key === "" ? undefined : key;
      for (const row of tracker.snapshot()) {
        out.push(t === undefined ? row : { ...row, tenant: t });
      }
    }
    return out;
  }

  /**
   * Prometheus text exposition of the collected metrics (see
   * `src/metrics.ts`): per-endpoint delivery counters
   * (`relay_deliveries_total`), circuit gauges for endpoints that tripped
   * (`relay_endpoint_circuit_state`), the accepted→delivered latency
   * histogram (`relay_delivery_latency_seconds_*`) when latency tracking
   * is enabled, and the downstream health-probe series
   * (`relay_probe_total`, `relay_probe_consecutive_failures`) when
   * probing is enabled, and the starvation-guard activation counter
   * (`relay_starvation_guard_activations`) for endpoints where the WR-35
   * lane guard engaged, and the global retry-budget depletion counter
   * (`relay_retry_budget_depleted_total`) when the WR-38 budget is enabled,
   * plus one `{endpoint}`-labeled series per endpoint that actually had
   * a retry parked (WR-125),
   * and the global-concurrency wait counter
   * (`relay_global_concurrency_wait_total`) when the WR-51 cap is
   * configured, plus one `relay_tenant_concurrency_wait_total{tenant}`
   * series per tenant that actually waited (WR-140, activity-gated),
   * and the scheduled-delivery counters
   * (`relay_scheduled_total`, `relay_scheduled_due_total`,
   * `relay_scheduled_canceled_total`) once a delivery has actually been
   * parked for a future deliver_at (WR-57), and the SLO-risk headroom gauge
   * (`relay_slo_risk_seconds`) for endpoints currently elevated by the
   * WR-71 predictor, and the endpoint health score gauge
   * (`relay_endpoint_health_score`) for endpoints with a recorded
   * delivery outcome when health scoring is enabled (WR-179).
   */
  renderMetrics(): string {
    // WR-48: counters are keyed by (tenant, endpoint); the tenant becomes
    // a series label only when set, so the default tenant's exposition is
    // byte-identical to the pre-tenant relay.
    const deliveries: DeliveryCountersInput[] = [];
    for (const [tenantKey, inner] of this.deliveryCounters) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, c] of inner) {
        deliveries.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          delivered: c.delivered,
          failed: c.failed,
          retried: c.retried,
          deadLetter: c.deadLetter,
        });
      }
    }
    const circuits: CircuitStateInput[] = [];
    for (const [tenantKey, inner] of this.circuitStates) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, state] of inner) {
        circuits.push({ endpoint, ...(tenant === undefined ? {} : { tenant }), state });
      }
    }
    // WR-104: one gauge row per error-rate-mode endpoint with at least
    // one recorded outcome — activity-gated, so a relay that never
    // enables the mode exposes no `relay_endpoint_circuit_error_rate`
    // series at all. The breakers are the source; the queue keeps no
    // parallel counter.
    const circuitErrorRates: CircuitErrorRateInput[] = [];
    for (const [tenantKey, breaker] of this.breakers) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of breaker.stats()) {
        if (row.tripMode === "error-rate" && row.errorRateSamples > 0) {
          circuitErrorRates.push({
            endpoint: row.endpoint,
            ...(tenant === undefined ? {} : { tenant }),
            errorRate: row.errorRate,
          });
        }
      }
    }
    // WR-682: assembled by getLatencyHistogramStats() (undefined when
    // latency tracking is unconfigured, which also means no sample
    // can have been recorded) — byte-identical exposition.
    const latencyHistograms = this.getLatencyHistogramStats() ?? [];
    const probes: ProbeMetricsInput[] = (this.prober?.stats() ?? []).map((s) => ({
      endpoint: s.endpoint,
      success: s.success,
      failure: s.failure,
      consecutiveFailures: s.consecutiveFailures,
    }));
    // Only endpoints where the guard actually engaged get a series (the
    // same convention as the circuit-state gauge).
    const starvationGuard: StarvationGuardMetricsInput[] = this.laneScheduler
      .stats()
      .filter((s) => s.guardActivations > 0)
      .map((s) => ({ endpoint: s.endpoint, activations: s.guardActivations }));
    // WR-39: one series per (endpoint, from, to) triple that actually
    // switched; absent entirely when failover is unconfigured or never
    // fired. WR-684: assembled by getFailoverSwitchStats() (fresh row
    // copies, first-seen order) — byte-identical exposition.
    const failover: FailoverMetricsInput[] = this.getFailoverSwitchStats();
    // WR-214: one series per (endpoint, candidate, event) triple that
    // actually transitioned; absent entirely when canary rollout is
    // unconfigured or never fired. WR-683: assembled by
    // getCanaryEventStats() (fresh row copies, first-seen order) —
    // byte-identical exposition.
    const canary: CanaryRolloutMetricsInput[] = this.getCanaryEventStats();
    // WR-66: one series per (endpoint, target) pair that actually
    // received a dispatch; absent entirely when weighted mode is not in
    // use. The dispatcher's own cumulative counts are the source — the
    // queue does not keep a parallel counter.
    const weighted: WeightedMetricsInput[] = (this.weighted?.stats() ?? []).flatMap((s) =>
      s.targets
        .filter((t) => t.dispatched > 0)
        .map((t) => ({ endpoint: s.endpoint, target: t.targetUrl, dispatched: t.dispatched }))
    );
    // WR-202: one series per (endpoint, target) pair that actually
    // received a dispatch; absent entirely when consistent-hash mode is
    // not in use. The dispatcher's own cumulative counts are the source —
    // the queue does not keep a parallel counter.
    const consistentHash: ConsistentHashMetricsInput[] = (
      this.consistentHash?.getConsistentHashStats() ?? []
    ).flatMap((s) =>
      s.targets
        .filter((t) => t.dispatched > 0)
        .map((t) => ({ endpoint: s.endpoint, target: t.targetUrl, dispatched: t.dispatched }))
    );
    // WR-57: the scheduled-delivery counters appear once a delivery has
    // actually been parked — activity-gated, like the starvation-guard
    // series, so an untouched relay's exposition is unchanged. WR-405
    // widens the gate: a pure-cron relay never parks a deliver_at, so the
    // block also appears once a cron schedule has fired.
    const scheduledStats = this.scheduler.stats();
    // WR-71: one gauge series per currently elevated (tenant, endpoint) —
    // activity-gated the same way, so a relay that never predicted risk
    // exposes no `relay_slo_risk_seconds` series at all.
    const sloRisk: SloRiskMetricsInput[] = [];
    for (const [tenantKey, predictor] of this.sloRisks) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of predictor.atRisk()) {
        sloRisk.push({
          endpoint: row.endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          headroomSeconds: row.headroomSeconds,
        });
      }
    }
    // WR-179: one gauge row per (tenant, endpoint) with at least one
    // recorded delivery outcome — activity-gated, so the series stays
    // absent until the first outcome lands. The trackers are the source;
    // the queue keeps no parallel counter.
    const endpointHealth: EndpointHealthMetricsInput[] = [];
    for (const [tenantKey, tracker] of this.endpointHealths) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of tracker.snapshot()) {
        endpointHealth.push({
          endpoint: row.endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          score: row.score,
        });
      }
    }
    // WR-76: per-(tenant, endpoint) deadline expirations, in first-seen
    // order — activity-gated, so the series stays absent until a
    // deadline actually expires. WR-676: assembled by
    // getDeliveryDeadlineStats() (undefined when unconfigured, which
    // also means no expiry can have been recorded).
    const deliveryDeadlineExceeded = this.getDeliveryDeadlineStats() ?? [];
    // WR-85: one series per (tenant, endpoint, shadow target) that has
    // actually received a mirrored copy — activity-gated, so the series
    // stays absent until the first shadow delivery lands.
    const shadow: ShadowMetricsInput[] = (this.shadow?.stats() ?? []).map((s) => ({
      endpoint: s.endpoint,
      ...(s.tenant === undefined ? {} : { tenant: s.tenant }),
      shadowTarget: s.shadowTarget,
      delivered: s.delivered,
      failed: s.failed,
    }));
    // WR-106: one row per (tenant, endpoint) with a recorded
    // acknowledgement or loss — activity-gated, so the series stays
    // absent until the first ack or dead member.
    const quorum: QuorumMetricsInput[] = (this.quorum?.metricsRows() ?? []).map((s) => ({
      endpoint: s.endpoint,
      ...(s.tenant === undefined ? {} : { tenant: s.tenant }),
      satisfied: s.satisfied,
      failed: s.failed,
      acknowledged: s.acknowledged,
      targetDeadLetters: s.targetDeadLetters,
    }));
    // WR-109: cumulative retention evictions — activity-gated, so the
    // series stays absent until the first settled fan-out is actually
    // evicted (a relay with the feature off exposes no series at all).
    const quorumEvicted = this.quorum?.evictedCount() ?? 0;
    // WR-93: one series per (tenant, endpoint) scope that actually
    // dispatched a storm alert — activity-gated, so the series stays
    // absent until the first escalation fires. The escalator's
    // cumulative counts are the source; the queue keeps no parallel
    // counter.
    const escalation: DeadLetterEscalationMetricsInput[] = (this.escalation?.stats() ?? [])
      .filter((s) => s.escalations > 0)
      .map((s) => ({
        endpoint: s.endpoint,
        ...(s.tenant === undefined ? {} : { tenant: s.tenant }),
        escalations: s.escalations,
      }));
    // WR-100: one series per endpoint that has actually been auto-paused
    // — activity-gated, so a relay with the feature off (or never
    // triggered) exposes no `relay_endpoint_auto_pauses_total` series
    // at all. The queue's cumulative counts are the source.
    const stalePause: StalePauseMetricsInput[] = [...this.autoPauseCounts]
      .filter(([, pauses]) => pauses > 0)
      .map(([endpoint, pauses]) => ({ endpoint, pauses }));
    // WR-150: one counter row per endpoint that has actually been
    // auto-disabled, plus the currently-disabled set for the gauge —
    // all activity-gated, so a relay with the feature off (or never
    // triggered) exposes no `relay_endpoint_auto_disable*` series at
    // all. The tracker's cumulative counts are the source.
    const disableStats = this.autoDisable?.getStats() ?? [];
    const endpointDisable: EndpointDisableMetricsInput[] = disableStats
      .filter((s) => s.autoDisables > 0)
      .map((s) => ({ endpoint: s.endpoint, disables: s.autoDisables }));
    const endpointDisabledNow: string[] = disableStats
      .filter((s) => s.disabled)
      .map((s) => s.endpoint);
    // WR-153: one counter row per endpoint whose depth has actually
    // breached a configured threshold — activity-gated, so a relay
    // with the feature off (or never breached) exposes no
    // `relay_queue_depth_breach_total` series at all. WR-681:
    // assembled by getQueueDepthBreachStats() (undefined when
    // unconfigured, which also means no breach can have been
    // recorded).
    const queueDepthBreach = this.getQueueDepthBreachStats() ?? [];
    // WR-113: one counter row per ordered endpoint with recorded
    // activity — activity-gated, so a relay with the feature off (or
    // never exercised) exposes no `relay_ordered_*` series at all.
    const orderedMetricsRows: OrderedMetricsInput[] = this.getOrderedStats()
      .filter((s) => s.headBlockedCount > 0 || s.headOfLineParked > 0 || s.urgentBypassed > 0)
      .map((s) => ({
        endpoint: s.endpoint,
        headBlocked: s.headBlockedCount,
        headOfLineParked: s.headOfLineParked,
        urgentBypassed: s.urgentBypassed,
      }));
    // WR-118: one series per (tenant, endpoint) with at least one
    // recorded assertion failure — activity-gated, so a relay with the
    // feature off exposes no `relay_assertion_failures_total` series
    // at all.
    const assertionFailures: AssertionFailureMetricsInput[] = [];
    for (const [tenantKey, inner] of this.assertionFailureCounts) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, failures] of inner) {
        assertionFailures.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          failures,
        });
      }
    }
    // WR-145: activity-gated — drill series stay absent until a drill
    // outcome has actually been recorded, so a relay that never drills
    // renders byte-identical exposition to the pre-WR-145 shape.
    const dryRun: DryRunMetricsInput[] = [];
    for (const [tenantKey, inner] of this.dryRunCounters) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, counts] of inner) {
        for (const [outcome, count] of counts) {
          dryRun.push({
            endpoint,
            ...(tenant === undefined ? {} : { tenant }),
            outcome,
            count,
          });
        }
      }
    }
    return renderPrometheus({
      deliveries,
      circuits,
      // WR-104: activity-gated (see above) — the error-rate gauge stays
      // absent until an error-rate-mode endpoint records an outcome.
      ...(circuitErrorRates.length > 0 ? { circuitErrorRates } : {}),
      latencyHistograms,
      probes,
      starvationGuard,
      ...(dryRun.length > 0 ? { dryRun } : {}),
      failover,
      canary,
      // WR-66: activity-gated (see above) — weighted mode's series stay
      // absent until a dispatch has actually been weighted.
      ...(weighted.length > 0 ? { weighted } : {}),
      // WR-202: activity-gated like weighted — consistent-hash series
      // stay absent until a dispatch has actually been routed by the
      // ring.
      ...(consistentHash.length > 0 ? { consistentHash } : {}),
      ...(this.retryBudget !== undefined ? { retryBudgetDepleted: this.retryBudgetDepleted } : {}),
      // WR-125: activity-gated — the per-endpoint split stays absent
      // until a retry has actually been parked for an endpoint, so a
      // relay that never exhausts the budget renders byte-identical
      // exposition to the pre-WR-125 shape.
      ...(this.retryBudget !== undefined && this.retryBudgetDepletedByEndpoint.size > 0
        ? {
            retryBudgetDepletedByEndpoint: [...this.retryBudgetDepletedByEndpoint]
              .filter(([, depleted]) => depleted > 0)
              .map(([endpoint, depleted]) => ({ endpoint, depleted })),
          }
        : {}),
      // WR-200: activity-gated — the per-tenant series stay absent
      // until a tenant's budget has actually parked a retry, so a relay
      // that never exhausts the budget renders byte-identical
      // exposition to the pre-WR-200 shape.
      ...(this.tenantRetryBudget !== undefined && this.tenantRetryBudgetDepletedByTenant.size > 0
        ? {
            tenantRetryBudgetDepletedByTenant: [...this.tenantRetryBudgetDepletedByTenant]
              .filter(([, depleted]) => depleted > 0)
              .map(([tenantKey, depleted]) => ({
                ...(tenantKey === "" ? {} : { tenant: tenantKey }),
                depleted,
              })),
          }
        : {}),
      // WR-51: the wait counter is exposed only when the cap is
      // configured (finite) — the default unlimited gate never waits,
      // so the series stays absent exactly like the other opt-in
      // counters.
      ...(this.globalMaxConcurrent !== Infinity
        ? { globalConcurrencyWaits: this.globalGate.waitedTotal() }
        : {}),
      // WR-312: activity-gated — the series stays absent until a
      // bulkhead actually rejects, so a relay without the bulkhead (or
      // without rejections) renders byte-identical exposition to the
      // pre-WR-312 shape.
      ...(this.bulkheadOptions !== undefined && this.bulkheadRejected.size > 0
        ? {
            bulkheadRejected: [...this.bulkheadRejected].flatMap(([endpoint, byReason]) =>
              [...byReason]
                .filter(([, rejected]) => rejected > 0)
                .map(([reason, rejected]) => ({ endpoint, reason, rejected }))
            ),
          }
        : {}),
      // WR-167: the delayed-dispatch counter is exposed only when the
      // rate limit is configured — the default unlimited relay never
      // delays, so the series stays absent exactly like the other
      // opt-in counters.
      ...(this.globalRateLimiter !== undefined
        ? { globalRateDelayed: this.globalRateLimiter.stats().delayedTotal }
        : {}),
      // WR-140: one series per tenant that actually waited for a
      // tenant slot — activity-gated (tenants that never waited expose
      // nothing), and only when the per-tenant cap is configured
      // (finite), mirroring the WR-51 convention above.
      ...(this.tenantMaxConcurrent !== Infinity
        ? {
            tenantConcurrencyWaits: this.tenantGates
              .stats()
              .filter((s) => s.waitsTotal > 0)
              .map((s) => ({ tenant: s.tenant, waits: s.waitsTotal })),
          }
        : {}),
      // WR-57: activity-gated (see above). WR-405: the gate also opens on
      // a cron firing, so a relay that only runs recurring schedules still
      // exposes the block (and `relay_scheduled_fired_total`).
      ...(scheduledStats.scheduled > 0 || scheduledStats.fired > 0
        ? {
            scheduled: {
              scheduled: scheduledStats.scheduled,
              due: scheduledStats.due,
              canceled: scheduledStats.canceled,
              fired: scheduledStats.fired,
            },
          }
        : {}),
      // WR-71: activity-gated (see above) — the gauge appears only while
      // at least one endpoint is elevated.
      ...(sloRisk.length > 0 ? { sloRisk } : {}),
      // WR-179: activity-gated (see above) — the gauge appears only
      // once an endpoint has recorded at least one delivery outcome.
      ...(endpointHealth.length > 0 ? { endpointHealth } : {}),
      // WR-76: activity-gated (see above).
      ...(deliveryDeadlineExceeded.length > 0 ? { deliveryDeadlineExceeded } : {}),
      // WR-85: activity-gated (see above).
      ...(shadow.length > 0 ? { shadow } : {}),
      // WR-106: activity-gated (see above) — the quorum series stays
      // absent until the first acknowledgement or loss.
      ...(quorum.length > 0 ? { quorum } : {}),
      // WR-109: activity-gated (see above) — the eviction counter stays
      // absent until the first settled fan-out is actually evicted.
      ...(quorumEvicted > 0 ? { quorumEvicted } : {}),
      // WR-93: activity-gated (see above).
      ...(escalation.length > 0 ? { escalation } : {}),
      // WR-100: activity-gated (see above).
      ...(stalePause.length > 0 ? { stalePause } : {}),
      // WR-150: activity-gated (see above) — the counter appears once an
      // endpoint has actually been auto-disabled, and the gauge only
      // while at least one endpoint is disabled.
      ...(endpointDisable.length > 0 ? { endpointDisable } : {}),
      ...(endpointDisabledNow.length > 0 ? { endpointDisabledNow } : {}),
      // WR-153: activity-gated (see above) — the breach counter appears
      // once an endpoint's depth has actually reached its threshold.
      ...(queueDepthBreach.length > 0 ? { queueDepthBreach } : {}),
      // WR-94: activity-gated — the gauge appears only once an adaptive
      // outcome has been recorded for an endpoint. Non-finite limits are
      // skipped: a Prometheus gauge cannot hold Infinity.
      ...(this.adaptiveConcurrencyOpts !== undefined
        ? {
            adaptiveConcurrency: (this.getAdaptiveConcurrencyStats() ?? [])
              .filter((s) => Number.isFinite(s.limit))
              .map((s) => ({
                endpoint: s.endpoint,
                ...(s.tenant === undefined ? {} : { tenant: s.tenant }),
                limit: s.limit,
              })),
          }
        : {}),
      // WR-97: activity-gated — the series appears only once a (tenant,
      // endpoint) scope has actually denied, so an untouched relay's
      // exposition is byte-identical.
      ...(this.tenantRateLimiter !== undefined
        ? {
            tenantRateLimited: (this.getTenantRateLimitStats() ?? [])
              .filter((s) => s.limited > 0)
              .map((s) => ({
                endpoint: s.endpoint,
                ...(s.tenant === undefined ? {} : { tenant: s.tenant }),
                limited: s.limited,
              })),
          }
        : {}),
      // WR-154: activity-gated — the series appears only once an
      // endpoint has actually been throttled, so an untouched relay's
      // exposition is byte-identical.
      ...(this.outboundRateLimiter !== undefined
        ? {
            outboundRateLimited: (this.getOutboundRateLimitStats() ?? [])
              .filter((s) => s.throttled > 0)
              .map((s) => ({
                endpoint: s.endpoint,
                throttled: s.throttled,
              })),
          }
        : {}),
      // WR-113: activity-gated — the ordered series appear only for
      // ordered endpoints with recorded activity (a held follower, a
      // poison-parked head, or an urgent bypass), so a relay with the
      // feature off (or never exercised) exposes no `relay_ordered_*`
      // series at all.
      ...(orderedMetricsRows.length > 0 ? { ordered: orderedMetricsRows } : {}),
      // WR-118: activity-gated — the assertion-failure series appear
      // only for (tenant, endpoint) scopes with a recorded failure, so
      // a relay with the feature off exposes no
      // `relay_assertion_failures_total` series at all.
      ...(assertionFailures.length > 0 ? { assertionFailures } : {}),
      // WR-137: activity-gated — the budget gauges appear only once a
      // tenant budget is configured, so a relay without budgets renders
      // byte-identical exposition to the pre-WR-137 shape.
      ...(this.budget.hasBudgets()
        ? {
            tenantBudget: this.budget.snapshot().map((row) => ({
              tenant: row.tenant,
              used: row.used,
              budget: row.budget,
            })),
          }
        : {}),
      // WR-83: enabled-gated — the OTLP series appear only when OTLP
      // export is configured, exactly like the probe series.
      ...(this.otlpExporter !== undefined
        ? {
            otlp: {
              exports: this.otlpExporter.exportCounts().map((c) => ({
                eventType: c.eventType,
                status: c.status,
                count: c.count,
              })),
              buffered: this.otlpExporter.stats().buffered,
            },
          }
        : {}),
    });
  }

  /**
   * Per-(tenant, endpoint) circuit state (`state`, `consecutiveFailures`,
   * `trips`). Empty when the circuit breaker is disabled. Rows carry
   * `tenant` only when set.
   */
  getCircuitStats(): CircuitStats[] {
    const out: CircuitStats[] = [];
    for (const [key, breaker] of this.breakers) {
      const tenant = key === "" ? undefined : key;
      for (const row of breaker.stats()) {
        out.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return out;
  }

  /**
   * WR-705: manually reset one (tenant, endpoint) circuit to closed —
   * the queue-side action behind `POST /circuit-breaker/reset`.
   * Returns the state before the reset, or `undefined` when the
   * circuit breaker is not configured (the HTTP layer answers 404).
   * The reset itself is the breaker's `resetEndpoint`: streak,
   * window, probe slots and `openedAtMs` clear, cumulative `trips`
   * is retained, and a real move fires the usual state-change path
   * (the `circuit_closed` audit and the `circuitStates` mirror
   * follow automatically). A closed or never-seen endpoint is a
   * no-op returning `"closed"`.
   *
   * Slow start (WR-148): the breaker's `onStateChange` wrapper in
   * `breakerFor` starts the ramp only on half_open -> closed, so a
   * manual half_open reset already ramps through that path and must
   * not be supplemented here. A manual open -> closed reset bypasses
   * the probe, so this method starts the ramp itself — otherwise
   * full concurrency would return at once against a just-repaired
   * downstream. `SlowStartController.onCircuitClosed` is idempotent
   * (it sets the endpoint's ramp to the floor; a second call at the
   * same moment lands on the same value, never stacking), and the
   * previous-state gate means it still runs exactly once per reset.
   */
  resetCircuit(endpoint: string, tenant?: string): CircuitState | undefined {
    const breaker = this.breakerFor(tenant);
    if (breaker === undefined) return undefined;
    const previous = breaker.resetEndpoint(endpoint);
    if (previous === "open") {
      this.slowStartFor(tenant)?.onCircuitClosed(endpoint);
    }
    return previous;
  }

  /**
   * WR-325: revise one endpoint's live bulkhead limits at runtime —
   * the queue-side setter behind
   * `RelayServer.reviseEndpointBulkhead`. The patch merges over the
   * endpoint's live effective options and the merged result is
   * validated as a unit — an illegal patch throws `RangeError` and
   * the live options are left completely intact. A raise
   * immediately grants queued waiters FIFO up to the new cap; a cut
   * never revokes in-flight slots or evicts queued waiters. Returns
   * `false` when the bulkhead was never configured (enabling it
   * needs a restart); the server turns that into the canonical
   * "must restart" `Error`.
   */
  setEndpointBulkhead(
    endpoint: string,
    patch: BulkheadRevision,
    tenant?: string
  ): boolean {
    const bulkheads = this.bulkheadsFor(tenant);
    if (bulkheads === undefined) return false;
    bulkheads.revise(endpoint, patch);
    return true;
  }

  /**
   * WR-325: the live effective bulkhead options for one endpoint —
   * constructor defaults merged with any runtime override — plus
   * whether the endpoint carries an override. `undefined` when the
   * bulkhead was never configured. Read-only: unlike the setter it
   * never creates the tenant's bulkhead instance, so a read cannot
   * conjure state. Reads the live module values, so a runtime
   * revision is visible immediately.
   */
  getEndpointBulkhead(
    endpoint: string,
    tenant?: string
  ): BulkheadRevisionSnapshot | undefined {
    if (this.bulkheadOptions === undefined) return undefined;
    const bulkheads = this.bulkheads.get(tenantInstanceKey(tenant));
    if (bulkheads === undefined) {
      return { options: { ...this.bulkheadOptions }, overridden: false };
    }
    return bulkheads.optionsFor(endpoint);
  }

  /**
   * WR-325: drop one endpoint's bulkhead override so it falls back
   * to the constructor defaults (a live bulkhead is retuned in place
   * to the defaults). Returns `false` when the endpoint carried no
   * override — including when the bulkhead was never configured.
   */
  clearEndpointBulkheadOverride(endpoint: string, tenant?: string): boolean {
    const bulkheads = this.bulkheads.get(tenantInstanceKey(tenant));
    if (bulkheads === undefined) return false;
    return bulkheads.clearEndpointOverride(endpoint);
  }

  /**
   * WR-319: revise one endpoint's live circuit-breaker thresholds at
   * runtime — the queue-side setter behind
   * `RelayServer.reviseEndpointCircuitBreaker`. The patch merges over
   * the endpoint's live effective thresholds and the merged result is
   * validated as a unit by the module setter — an illegal patch throws
   * `RangeError` and the live thresholds are left completely intact.
   * Returns `false` when the circuit breaker was never configured
   * (enabling it needs a restart); the server turns that into the
   * canonical "must restart" `Error`.
   */
  setEndpointCircuitBreaker(
    endpoint: string,
    patch: CircuitThresholdPatch,
    tenant?: string
  ): boolean {
    const breaker = this.breakerFor(tenant);
    if (breaker === undefined) return false;
    breaker.setEndpointThresholds(endpoint, patch);
    return true;
  }

  /**
   * WR-319: the live effective circuit-breaker thresholds for one
   * endpoint — constructor defaults merged with any runtime override —
   * plus whether the endpoint carries an override. `undefined` when
   * the circuit breaker was never configured. Reads the live module
   * values, so a runtime revision is visible immediately.
   */
  getEndpointCircuitBreaker(
    endpoint: string,
    tenant?: string
  ): { thresholds: ResolvedCircuitThresholds; overridden: boolean } | undefined {
    const breaker = this.breakerFor(tenant);
    if (breaker === undefined) return undefined;
    return {
      thresholds: breaker.thresholdsFor(endpoint),
      overridden: breaker.hasEndpointOverride(endpoint),
    };
  }

  /**
   * WR-363: revise the fleet-wide circuit-breaker defaults at runtime
   * — the queue-side setter behind
   * `RelayServer.reviseCircuitBreakerDefaults`. The patch merges over
   * the live defaults and the merged result is validated as a unit by
   * `resolveCircuitThresholds` — an illegal patch throws `RangeError`
   * and the live defaults are left completely intact. The stored
   * options are updated first (so a tenant's breaker built later
   * starts from the new defaults), then every already-built breaker
   * is retuned in place via `EndpointCircuitBreaker.retuneDefaults`
   * (state, `openedAtMs` and trips kept; a shrunk window trims the
   * stored outcomes at once). Per-endpoint overrides keep winning:
   * `thresholdsFor` reads the override first, and an override stores
   * the resolved effective full set, so a covered endpoint is fully
   * unaffected by a defaults revision. A patch that lands on the
   * current defaults is a silent no-op. The next trip decision for
   * an uncovered endpoint judges by the new defaults; an already-open
   * endpoint keeps its state and wakes on its already-scheduled
   * recheck (the new cooldown applies from the next trip); in-flight
   * probes settle under the old half-open slot (probe knobs are not
   * in this revision's scope — WR-331 owns those). When the circuit
   * breaker was never configured the same call *enables* it
   * (WR-455): the patch is resolved over the built-in defaults and
   * installed as the live options — an illegal patch still throws
   * `RangeError` and the breaker stays unconfigured. No breaker
   * exists yet at enable time, so there is nothing to retune; the
   * next dispatch builds the first tenant breaker from the enabled
   * defaults. Returns the live resolved defaults.
   */
  reviseCircuitBreakerDefaults(patch: CircuitThresholdPatch): ResolvedCircuitThresholds {
    if (this.circuitBreakerOpts === undefined) {
      // WR-455: enable — resolve the patch over the built-in defaults
      // (validation first: an illegal patch throws RangeError and the
      // breaker stays unconfigured) and install the resolved set as
      // the live options. No breaker exists yet — `breakerFor`
      // returns undefined while unconfigured, so the `breakers` map
      // is empty and there is nothing to retune. The probe / callback
      // / per-endpoint gates (WR-364 / WR-365 / WR-319 / WR-331) read
      // this same live field, so enabling the breaker opens them too.
      const enabled = resolveCircuitThresholds(
        patch,
        "reviseCircuitBreakerDefaults",
        resolveCircuitBreakerOptions({})
      );
      this.circuitBreakerOpts = { ...enabled };
      return enabled;
    }
    const current = resolveCircuitBreakerOptions(this.circuitBreakerOpts);
    const next = resolveCircuitThresholds(patch, "reviseCircuitBreakerDefaults", current);
    if (
      next.failureThreshold === current.failureThreshold &&
      next.cooldownMs === current.cooldownMs &&
      next.tripMode === current.tripMode &&
      next.errorRateWindowSize === current.errorRateWindowSize &&
      next.errorRateThreshold === current.errorRateThreshold &&
      next.errorRateMinSamples === current.errorRateMinSamples
    ) {
      return current;
    }
    this.circuitBreakerOpts = { ...this.circuitBreakerOpts, ...next };
    for (const breaker of this.breakers.values()) {
      breaker.retuneDefaults(next);
    }
    return next;
  }

  /**
   * WR-363: the live fleet-wide circuit-breaker defaults — the
   * constructor options resolved against the built-in defaults, with
   * any runtime revision applied. `undefined` when the circuit
   * breaker was never configured. Read-only: unlike the setter it
   * never creates a breaker, so a read cannot conjure state. Reads
   * the live values, so a runtime revision is visible immediately.
   */
  getCircuitBreakerDefaults(): ResolvedCircuitThresholds | undefined {
    if (this.circuitBreakerOpts === undefined) return undefined;
    return resolveCircuitBreakerOptions(this.circuitBreakerOpts);
  }

  /**
   * WR-364: revise the fleet-wide half-open probe defaults at runtime
   * — the queue-side setter behind
   * `RelayServer.reviseCircuitProbeDefaults`. The patch merges over
   * the live probe defaults and the merged result is validated as a
   * unit by `resolveCircuitProbe` — an illegal patch (or an empty
   * patch, along `setEndpointProbe`) throws `RangeError` and the live
   * defaults are left completely intact. The stored options are
   * updated first (so a tenant's breaker built later starts from
   * the new defaults), then every already-built breaker is retuned
   * in place via `EndpointCircuitBreaker.retuneProbeDefaults`
   * (state, `openedAtMs` and trips kept; in-flight probes settle
   * under the old slot). Per-endpoint probe overrides keep winning:
   * `probeFor` reads the override first, and an override stores the
   * resolved effective full set, so a covered endpoint is fully
   * unaffected by a defaults revision. A patch that lands on the
   * current defaults is a silent no-op. The next parked attempt for
   * an uncovered endpoint waits the new `halfOpenRetryMs` and the
   * next half-open window grants up to the new
   * `halfOpenMaxInFlight` probes; the trip/cooldown thresholds are
   * untouched (WR-363 owns those). Throws `Error` when the circuit
   * breaker was never configured — enabling it needs a restart.
   * Returns the live resolved probe defaults.
   */
  reviseCircuitProbeDefaults(patch: CircuitProbeRevision): ResolvedCircuitProbe {
    if (this.circuitBreakerOpts === undefined) {
      throw new Error(
        "reviseCircuitProbeDefaults: circuit breaker is not configured — enabling it requires a restart: " +
          "the breaker is created at startup and a running relay cannot start breaking without one"
      );
    }
    if (patch.halfOpenMaxInFlight === undefined && patch.halfOpenRetryMs === undefined) {
      throw new RangeError(
        "reviseCircuitProbeDefaults: at least one of halfOpenMaxInFlight / halfOpenRetryMs must be provided"
      );
    }
    const current = resolveCircuitProbeOptions(this.circuitBreakerOpts);
    const next = resolveCircuitProbe(patch, "reviseCircuitProbeDefaults", current);
    if (
      next.halfOpenMaxInFlight === current.halfOpenMaxInFlight &&
      next.halfOpenRetryMs === current.halfOpenRetryMs
    ) {
      return current;
    }
    this.circuitBreakerOpts = { ...this.circuitBreakerOpts, ...next };
    for (const breaker of this.breakers.values()) {
      breaker.retuneProbeDefaults(next);
    }
    return next;
  }

  /**
   * WR-364: the live fleet-wide half-open probe defaults — the
   * constructor options resolved against the built-in defaults
   * (1 probe in flight, 1000ms retry), with any runtime revision
   * applied. `undefined` when the circuit breaker was never
   * configured. Read-only: unlike the setter it never creates a
   * breaker, so a read cannot conjure state. Reads the live values,
   * so a runtime revision is visible immediately.
   */
  getCircuitBreakerProbeDefaults(): ResolvedCircuitProbe | undefined {
    if (this.circuitBreakerOpts === undefined) return undefined;
    return resolveCircuitProbeOptions(this.circuitBreakerOpts);
  }

  /**
   * WR-365: live-redirect the circuit state-change observer — the
   * queue-side setter behind
   * `RelayServer.reviseCircuitStateChangeCallback`. The new callback
   * takes effect from the next state transition; transitions that
   * already fired are never re-delivered. `null` clears back to no
   * observer (the breaker keeps tripping and recovering exactly as
   * before — only the observation stops). A non-function value throws
   * `RangeError` and the live callback is untouched; replacing with
   * the same reference (or clearing when already unset) is a no-op.
   * Only the observer moves: thresholds, probe knobs, the clock, the
   * accumulated outcomes, and the open-episode latches are untouched,
   * and the half-open slow-start hook (WR-148) still runs on every
   * half-open close — it lives in the breaker's own `onStateChange`
   * closure ahead of this field, not in the observer. Throws `Error`
   * when the circuit breaker was never configured — enabling it needs
   * a restart. Under `RelayServer` the field holds the server's audit
   * closure, so direct calls here would replace the audit wrapper;
   * server users must go through
   * `RelayServer.reviseCircuitStateChangeCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseCircuitStateChangeCallback(cb: CircuitStateChangeCallback | null): void {
    if (this.circuitBreakerOpts === undefined) {
      throw new Error(
        "reviseCircuitStateChangeCallback: circuit breaker is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseCircuitStateChangeCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.circuitBreakerOnStateChange) return;
    this.circuitBreakerOnStateChange = next;
  }

  /**
   * WR-371: live-redirect the queue-depth breach observer — the
   * queue-side setter behind
   * `RelayServer.reviseQueueDepthBreachCallback`. The new callback
   * takes effect from the next breach episode; episodes that already
   * fired are never re-delivered, and the edge-triggered gate is
   * untouched — swapping the observer mid-episode does not re-fire
   * the current episode. `null` clears back to no observer (the
   * tracker keeps evaluating and `relay_queue_depth_breach_total`
   * keeps counting — only the observation stops). A non-function
   * value throws `RangeError` and the live callback is untouched;
   * replacing with the same reference (or clearing when already
   * unset) is a no-op. Only the observer moves: thresholds, edge
   * state, breach counts, and the dispatch path are untouched.
   * Throws `Error` when queue-depth alerting was never configured
   * — enabling it needs a restart. Under `RelayServer` the field
   * holds the server's audit closure, so direct calls here would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseQueueDepthBreachCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseQueueDepthBreachCallback(cb: ((info: QueueDepthBreachInfo) => void) | null): void {
    if (this.queueDepthAlert === undefined) {
      throw new Error(
        "reviseQueueDepthBreachCallback: queue-depth alerting is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseQueueDepthBreachCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onQueueDepthBreach) return;
    this.onQueueDepthBreach = next;
  }

  /**
   * WR-384: live-redirect the failed-attempt observer — the queue-side
   * setter behind `RelayServer.reviseAttemptFailedCallback`. The new
   * callback takes effect from the next scheduled failure; failures
   * already reported are never re-delivered, and in-flight / already
   * scheduled retries keep their delay and budget gates — only the
   * observation moves. `null` clears back to no observer (retry
   * scheduling and the `retrying` audit continue exactly as before —
   * only the forwarding stops). A non-function value throws
   * `RangeError` and the live callback is untouched; replacing with
   * the same reference (or clearing when already unset) is a no-op.
   * There is no must-restart gate: the hook defaults to absent and
   * the retry mechanism is always on (like WR-367's pause hooks,
   * unlike WR-365/WR-371's feature gates). Under `RelayServer` the
   * field holds the server's audit closure, so direct calls here
   * would replace the audit wrapper; server users must go through
   * `RelayServer.reviseAttemptFailedCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseAttemptFailedCallback(cb: ((info: AttemptFailedInfo) => void) | null): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseAttemptFailedCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onAttemptFailed) return;
    this.onAttemptFailed = next;
  }

  /**
   * WR-386: live-redirect the semantic-failure observer — the queue-side
   * setter behind `RelayServer.reviseSemanticFailureCallback`. The new
   * callback takes effect from the next semantic failure; failures
   * already reported are never re-delivered, and the retry / dead-letter
   * / circuit path of a semantic failure is untouched — only the
   * observation moves. `null` clears back to no observer (semantic
   * failures keep retrying and dead-lettering exactly as before — only
   * the forwarding stops). A non-function value throws `RangeError`
   * and the live callback is untouched; replacing with the same
   * reference (or clearing when already unset) is a no-op. Throws
   * `Error` when no response validator is configured — semantic
   * failures can only happen with a validator in place, so enabling
   * observation needs a restart. Under `RelayServer` the field holds
   * the server's audit closure, so direct calls here would replace
   * the audit wrapper; server users must go through
   * `RelayServer.reviseSemanticFailureCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseSemanticFailureCallback(cb: ((info: SemanticFailureInfo) => void) | null): void {
    if (!this.responseValidatorConfigured()) {
      throw new Error(
        "reviseSemanticFailureCallback: no response validator is configured — enabling semantic failure observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseSemanticFailureCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onSemanticFailure) return;
    this.onSemanticFailure = next;
  }

  /**
   * WR-387: live-redirect the retry-budget-depleted observer — the
   * queue-side setter behind
   * `RelayServer.reviseRetryBudgetDepletedCallback`. The new callback
   * takes effect from the next parked retry; parks already reported are
   * never re-delivered, and the park scheduling, the park counters, and
   * the refill rhythm are untouched — only the observation moves.
   * `null` clears back to no observer (parked retries keep parking and
   * resuming exactly as before — only the forwarding stops). A
   * non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when no retry budget is
   * configured at any of the three layers (global, per-endpoint,
   * per-tenant) — parks can only happen with a budget in place, so
   * enabling the global budget live via `setRetryBudget` (WR-453)
   * opens this gate without a restart. (A per-endpoint override
   * alone passes the gate — the bucket exists — even though the park
   * path only consults endpoint buckets when a global or tenant budget
   * is also present.) Under `RelayServer` the field holds the server's
   * audit closure, so direct calls here would replace the audit
   * wrapper; server users must go through
   * `RelayServer.reviseRetryBudgetDepletedCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseRetryBudgetDepletedCallback(
    cb: ((info: RetryBudgetDepletedInfo) => void) | null
  ): void {
    if (!this.anyRetryBudgetConfigured()) {
      throw new Error(
        "reviseRetryBudgetDepletedCallback: no retry budget is configured — enabling budget-depleted observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseRetryBudgetDepletedCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onRetryBudgetDepleted) return;
    this.onRetryBudgetDepleted = next;
  }

  /**
   * WR-388: live-redirect the SLO-miss observer — the queue-side setter
   * behind `RelayServer.reviseSloMissCallback`. The new callback takes
   * effect from the next SLO miss; misses already reported are never
   * re-delivered, and the SLO thresholds, the sampling windows, and
   * in-flight delivery timing are untouched — only the observation
   * moves. `null` clears back to no observer (misses keep being sampled
   * and audited as `slo_missed` exactly as before — only the forwarding
   * stops). A non-function value throws `RangeError` and the live
   * callback is untouched; replacing with the same reference (or
   * clearing when already unset) is a no-op. Throws `Error` when
   * latency tracking is not configured — misses can only happen with
   * `opts.latency` in place, so enable it first with `enableLatency`
   * (WR-474), which opens this gate the moment the tracker exists.
   * When OTLP export is configured the swap only moves the inner
   * caller field (`callerOnSloMiss`); the dispatch closure keeps
   * exporting every `slo_missed`, so a revision can never drop the
   * export. Under `RelayServer` the inner field holds the server's
   * audit closure, so direct calls here would replace the audit
   * wrapper; server users must go through
   * `RelayServer.reviseSloMissCallback`, which swaps only the operator
   * cell behind the audit closure.
   */
  reviseSloMissCallback(cb: ((info: SloMissInfo) => void) | null): void {
    if (!this.latencyConfigured()) {
      throw new Error(
        "reviseSloMissCallback: latency tracking is not configured — enabling SLO-miss observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseSloMissCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.callerOnSloMiss) return;
    this.callerOnSloMiss = next;
  }

  /**
   * WR-389: live-redirect the urgent-downgrade observer — the queue-side
   * setter behind `RelayServer.reviseUrgentDowngradedCallback`. The new
   * callback takes effect from the next guard-triggered downgrade;
   * downgrades already reported are never re-delivered, and the guard
   * threshold, the consecutive-urgent streak, and the lane assignment of
   * already-downgraded items are untouched — only the observation moves.
   * Swapping the callback never resets the streak: the next urgent
   * admission is still judged against the streak built so far. `null`
   * clears back to no observer (downgrades keep happening and are still
   * audited as `urgent_downgraded` and counted in
   * `getUrgentStats().downgraded` — only the forwarding stops). A
   * non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when the urgent guard is
   * not configured — downgrades can only happen with
   * `maxConsecutiveUrgent` in place, so enabling observation needs a
   * restart. Under `RelayServer` the field holds the server's audit
   * closure, so direct calls here would replace the audit wrapper;
   * server users must go through
   * `RelayServer.reviseUrgentDowngradedCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseUrgentDowngradedCallback(
    cb: ((event: UrgentDowngradedEvent) => void) | null
  ): void {
    if (!this.urgentGuardConfigured()) {
      throw new Error(
        "reviseUrgentDowngradedCallback: urgent starvation guard is not configured — enabling urgent-downgrade observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseUrgentDowngradedCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onUrgentDowngraded) return;
    this.onUrgentDowngraded = next;
  }

  /**
   * WR-390: live-redirect the assertion-failure observer — the queue-side
   * setter behind `RelayServer.reviseAssertionFailureCallback`. The new
   * callback takes effect from the next assertion failure; failures
   * already reported are never re-delivered, and the assertion rules,
   * the retry / backoff / circuit path, and the `assertionFailures`
   * counters are untouched — only the observation moves. `null` clears
   * back to no observer (assertion failures keep retrying and are still
   * audited as `failed` with reason `assertion_failed` and counted —
   * only the forwarding stops). A non-function value throws `RangeError`
   * and the live callback is untouched; replacing with the same
   * reference (or clearing when already unset) is a no-op. Throws
   * `Error` when no response assertion rule is configured — assertion
   * failures can only happen with a rule in place, so enabling
   * observation needs a restart. Under `RelayServer` the field holds
   * the server's audit closure, so direct calls here would replace the
   * audit wrapper; server users must go through
   * `RelayServer.reviseAssertionFailureCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseAssertionFailureCallback(
    cb: ((info: AssertionFailureInfo) => void) | null
  ): void {
    if (!this.responseAssertionsConfigured()) {
      throw new Error(
        "reviseAssertionFailureCallback: no response assertion rule is configured — enabling assertion-failure observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseAssertionFailureCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onAssertionFailure) return;
    this.onAssertionFailure = next;
  }

  /**
   * WR-434: live-revise the per-endpoint declarative response assertion
   * rules — the queue-side setter behind
   * `RelayServer.reviseResponseAssertions`. The new rules take effect
   * from the next attempt: an attempt already evaluating keeps the
   * rule object it read at evaluation start (the table is mutated in
   * place, never replaced), and already-reported assertion failures
   * are never re-emitted. `null` clears that endpoint's rule —
   * clearing the last rule restores plain 2xx semantics for that
   * endpoint, after which this method (and
   * `reviseAssertionFailureCallback`) throws the must-restart `Error`
   * again. The whole patch is validated first (an illegal rule throws
   * `RangeError` and the live rules are untouched — zero partial
   * application); an empty patch throws `RangeError`; a same-value
   * revision is a silent no-op returning `[]`. Returns the
   * per-endpoint changes; the server layer audits them as
   * `response_assertions_revised` and never touches the evaluation
   * path. Throws `Error` when no response assertion rule is
   * configured — enabling assertions requires a restart.
   */
  reviseResponseAssertions(patch: ResponseAssertionsRevision): ResponseAssertionChange[] {
    if (!this.responseAssertionsConfigured()) {
      throw new Error(
        "reviseResponseAssertions: response assertions are not configured — enabling them requires a restart"
      );
    }
    return reviseResponseAssertionsMap(this.responseAssertionRules, patch);
  }

  /**
   * WR-434: the live per-endpoint response assertion rules — a
   * defensive deep copy, so callers can neither mutate the live rules
   * nor observe a half-applied revision. `{}` when no rules are live.
   */
  getResponseAssertions(): Record<string, ResponseAssertionRule> {
    return Object.fromEntries(
      [...this.responseAssertionRules.entries()].map(([endpoint, rule]) => [
        endpoint,
        structuredClone(rule),
      ])
    );
  }

  /**
   * WR-391: live-redirect the delivery-deadline-exceeded observer — the
   * queue-side setter behind
   * `RelayServer.reviseDeliveryDeadlineExceededCallback`. The new
   * callback takes effect from the next deadline expiry; expirations
   * already reported are never re-delivered, and the deadline table,
   * the stamped budgets, the expire-and-dead-letter path, the WR-99
   * `slo_missed` attribution, and the `deliveryDeadlineExceeded`
   * counters are untouched — only the observation moves. `null` clears
   * back to no observer (expirations keep dead-lettering immediately
   * with their actual attempt count and are still audited as
   * `delivery_deadline_exceeded` and counted — only the forwarding
   * stops). A non-function value throws `RangeError` and the live
   * callback is untouched; replacing with the same reference (or
   * clearing when already unset) is a no-op. Throws `Error` when no
   * delivery deadline is configured — expirations can only happen with
   * the table in place, so enable deadlines first with
   * `reviseDeliveryDeadline` (WR-444). Under
   * `RelayServer` the field holds the server's audit closure, so direct
   * calls here would replace the audit wrapper; server users must go
   * through `RelayServer.reviseDeliveryDeadlineExceededCallback`, which
   * swaps only the operator cell behind the audit closure.
   */
  reviseDeliveryDeadlineExceededCallback(
    cb: ((info: DeliveryDeadlineExceededInfo) => void) | null
  ): void {
    if (!this.deliveryDeadlineConfigured()) {
      throw new Error(
        "reviseDeliveryDeadlineExceededCallback: no delivery deadline is configured — enabling deadline-exceeded observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseDeliveryDeadlineExceededCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onDeliveryDeadlineExceeded) return;
    this.onDeliveryDeadlineExceeded = next;
  }

  /**
   * WR-392: live-redirect the budget-exceeded observer — the queue-side
   * setter behind `RelayServer.reviseBudgetExceededCallback`. The new
   * callback takes effect from the next first-over-budget dispatch for
   * a tenant in a month; exceedances already reported are never
   * re-delivered, and the budget values, the enforcer, the month
   * rollover re-arm, `reviseTenantBudget`, and `getTenantBudgetStats()`
   * are untouched — only the observation moves. `null` clears back to
   * no observer (over-budget dispatches keep parking until the next
   * month and are still audited as `budget_exceeded` and counted in
   * `budgetDelayed` — only the forwarding stops). A non-function value
   * throws `RangeError` and the live callback is untouched; replacing
   * with the same reference (or clearing when already unset) is a
   * no-op. There is no must-restart gate: the budget enforcer is
   * always constructed — unlimited-by-default — so a revision is
   * always possible; it only produces an observable event once a
   * budget is configured and the month's first exceedance fires.
   * Under `RelayServer` the field holds the server's audit closure, so
   * direct calls here would replace the audit wrapper; server users
   * must go through `RelayServer.reviseBudgetExceededCallback`, which
   * swaps only the operator cell behind the audit closure.
   */
  reviseBudgetExceededCallback(cb: ((event: TenantBudgetAuditEvent) => void) | null): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseBudgetExceededCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onBudgetExceeded) return;
    this.onBudgetExceeded = next;
  }

  /**
   * WR-393: live-redirect the canary-rollout-event observer — the
   * queue-side setter behind
   * `RelayServer.reviseCanaryRolloutEventCallback`. The new callback
   * takes effect from the next rollout transition; transitions already
   * reported are never re-delivered, and the ramp steps, the dwell,
   * the rollback gates, the step budget counters, and
   * `reviseCanaryRollout` / `getCanaryStats()` are untouched — only the
   * observation moves. `null` clears back to no observer (the rollout
   * keeps advancing, rolling back, and promoting exactly as before and
   * is still audited as `canary_step_advanced` / `canary_rolled_back` /
   * `canary_promoted` and counted in
   * `relay_canary_rollout_events_total` — only the forwarding stops).
   * A non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when no canary rollout
   * is configured — transitions can only happen with `canaryRollouts`
   * in place, so enabling observation needs a restart. Under
   * `RelayServer` the field holds the server's audit closure, so direct
   * calls here would replace the audit wrapper; server users must go
   * through `RelayServer.reviseCanaryRolloutEventCallback`, which swaps
   * only the operator cell behind the audit closure.
   */
  reviseCanaryRolloutEventCallback(
    cb: ((event: CanaryRolloutEvent) => void) | null
  ): void {
    if (!this.canaryConfigured()) {
      throw new Error(
        "reviseCanaryRolloutEventCallback: canary rollout is not configured — enabling canary-rollout-event observation requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseCanaryRolloutEventCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onCanaryRolloutEvent) return;
    this.onCanaryRolloutEvent = next;
  }

  /**
   * WR-366: live-redirect the failover-switch observer — the
   * queue-side setter behind
   * `RelayServer.reviseFailoverSwitchCallback`. The new callback
   * takes effect from the next switch; switches that already fired
   * are never re-delivered. `null` clears back to no observer (the
   * manager keeps switching exactly as before — only the
   * observation stops). A non-function value throws `RangeError`
   * and the live callback is untouched; replacing with the same
   * reference (or clearing when already unset) is a no-op. Only
   * the observer moves: the switching thresholds, the failback
   * quiet period, the targets list, and the accumulated failure
   * counts are untouched. Throws `Error` when failover was never
   * configured — enabling it needs a restart. Under `RelayServer`
   * the field holds the server's audit closure, so direct calls
   * here would replace the audit wrapper; server users must go
   * through `RelayServer.reviseFailoverSwitchCallback`, which swaps
   * only the operator cell behind the audit closure.
   */
  reviseFailoverSwitchCallback(cb: ((event: FailoverSwitchEvent) => void) | null): void {
    if (this.failover === undefined) {
      throw new Error(
        "reviseFailoverSwitchCallback: failover is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseFailoverSwitchCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onFailoverSwitch) return;
    this.onFailoverSwitch = next;
  }

  /**
   * WR-367: live-redirect the endpoint pause/resume observers — the
   * queue-side setter behind
   * `RelayServer.reviseEndpointPauseCallbacks`. The new hooks take
   * effect from the next transition; transitions that already fired
   * are never re-delivered. `null` clears a hook back to no observer
   * (pausing and resuming keep working exactly as before — only the
   * observation stops). An omitted field keeps its live value, so one
   * hook can move without touching the other. An empty or non-object
   * patch throws `RangeError`; a non-function value for a provided
   * field throws `RangeError` and the live hooks are left completely
   * intact. A patch identical to the live values is a no-op. Only the
   * observers move: the pause set, parked items, and their remaining
   * delays are untouched. There is no must-restart gate — the pause
   * mechanism is always on and the hooks default to absent. Under
   * `RelayServer` the fields hold the server's audit closures, so
   * direct calls here would replace the audit wrappers; server users
   * must go through `RelayServer.reviseEndpointPauseCallbacks`,
   * which swaps only the operator cells behind the audit closures.
   * The queue itself holds no audit log — the server audits a real
   * revision as `endpoint_pause_callbacks_revised`.
   */
  reviseEndpointPauseCallbacks(patch: EndpointPauseCallbacksRevision): void {
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseEndpointPauseCallbacks: patch must be an object with at least one of onEndpointPaused / onEndpointResumed"
      );
    }
    const hasPaused = patch.onEndpointPaused !== undefined;
    const hasResumed = patch.onEndpointResumed !== undefined;
    if (!hasPaused && !hasResumed) {
      throw new RangeError(
        "reviseEndpointPauseCallbacks: patch must set at least one of onEndpointPaused / onEndpointResumed"
      );
    }
    if (
      hasPaused &&
      patch.onEndpointPaused !== null &&
      typeof patch.onEndpointPaused !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointPauseCallbacks: onEndpointPaused must be a function or null"
      );
    }
    if (
      hasResumed &&
      patch.onEndpointResumed !== null &&
      typeof patch.onEndpointResumed !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointPauseCallbacks: onEndpointResumed must be a function or null"
      );
    }
    const nextPaused = hasPaused ? patch.onEndpointPaused ?? undefined : this.onEndpointPaused;
    const nextResumed = hasResumed ? patch.onEndpointResumed ?? undefined : this.onEndpointResumed;
    if (nextPaused === this.onEndpointPaused && nextResumed === this.onEndpointResumed) return;
    this.onEndpointPaused = nextPaused;
    this.onEndpointResumed = nextResumed;
  }

  /**
   * WR-368: live-redirect the replay skip/force observers — the
   * queue-side setter behind `RelayServer.reviseReplayCallbacks`.
   * The new hooks take effect from the next guard decision; decisions
   * that already fired are never re-delivered. `null` clears a hook
   * back to no observer (the guard keeps skipping and forcing exactly
   * as before — only the observation stops). An omitted field keeps
   * its live value, so one hook can move without touching the other.
   * An empty or non-object patch throws `RangeError`; a non-function
   * value for a provided field throws `RangeError` and the live hooks
   * are left completely intact. A patch identical to the live values
   * is a no-op. Only the observers move: the guard index, the
   * dead-letter list, and the delivered records are untouched. Throws
   * `Error` when replay idempotency was never configured — enable it
   * first with `reviseReplayIdempotency` (WR-460), which opens this
   * gate the moment the guard exists. The skip/force events only ever
   * fire when the guard is set. Under `RelayServer` the fields hold
   * the server's audit closures, so direct calls here would replace
   * the audit wrappers; server users must go through
   * `RelayServer.reviseReplayCallbacks`, which swaps only the
   * operator cells behind the audit closures. The queue itself holds
   * no audit log — the server audits a real revision as
   * `replay_callbacks_revised`.
   */
  reviseReplayCallbacks(patch: ReplayCallbacksRevision): void {
    if (this.replayIdempotencyOpts === undefined) {
      throw new Error(
        "reviseReplayCallbacks: replay idempotency is not configured — enabling it requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseReplayCallbacks: patch must be an object with at least one of onReplaySkipped / onReplayForced"
      );
    }
    const hasSkipped = patch.onReplaySkipped !== undefined;
    const hasForced = patch.onReplayForced !== undefined;
    if (!hasSkipped && !hasForced) {
      throw new RangeError(
        "reviseReplayCallbacks: patch must set at least one of onReplaySkipped / onReplayForced"
      );
    }
    if (
      hasSkipped &&
      patch.onReplaySkipped !== null &&
      typeof patch.onReplaySkipped !== "function"
    ) {
      throw new RangeError(
        "reviseReplayCallbacks: onReplaySkipped must be a function or null"
      );
    }
    if (
      hasForced &&
      patch.onReplayForced !== null &&
      typeof patch.onReplayForced !== "function"
    ) {
      throw new RangeError(
        "reviseReplayCallbacks: onReplayForced must be a function or null"
      );
    }
    const nextSkipped = hasSkipped ? patch.onReplaySkipped ?? undefined : this.onReplaySkipped;
    const nextForced = hasForced ? patch.onReplayForced ?? undefined : this.onReplayForced;
    if (nextSkipped === this.onReplaySkipped && nextForced === this.onReplayForced) return;
    this.onReplaySkipped = nextSkipped;
    this.onReplayForced = nextForced;
  }

  /**
   * WR-441: revise the live replay-idempotency guard tuning (partial
   * — omitted fields keep their live values). Widening `windowMs`
   * revives delivered records that expired under the old window but
   * were never evicted, so the next replay of those pairs is
   * suppressed again; narrowing it drops old records from suppression
   * at once; lowering `maxEntries` evicts the oldest records
   * immediately; raising it never restores records already evicted.
   * An illegal patch throws `RangeError` and the live values and the
   * index are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op.
   *
   * WR-460: when replay idempotency was never configured, the same
   * call *enables* it instead of throwing: both knobs have
   * construction defaults (`windowMs` 86400000 / `maxEntries`
   * 10000), so an empty patch enables with all defaults, and a fresh
   * guard is built with an empty index — deliveries before the enable
   * were never recorded and are not retroactively recorded, so a
   * replay of a pair delivered before the enable is not suppressed
   * until that pair is delivered again after the enable; replays
   * already decided (suppressed or replayed) are never revisited. A
   * non-object or illegal patch throws `RangeError` and the queue
   * stays unconfigured (validated first, through the same
   * construction gate as `assertReplayIdempotencyValues`). Enabling
   * also unlocks `reviseReplayCallbacks`: the callback gate opens the
   * moment the guard exists. No persistence: a restart returns to
   * unconfigured — the enable is live-only. Once enabled, later calls
   * revise per WR-441. The one config is shared by all tenants:
   * every live per-tenant guard is retuned in place, and tenants born
   * later start from the revised values. Returns the live config.
   * Replays already decided (suppressed or replayed) are never
   * revisited — only later replay decisions see the new tuning. The
   * queue itself holds no audit log — the server audits a real
   * revision as `replay_idempotency_revised`.
   */
  reviseReplayIdempotency(patch: ReplayIdempotencyRevision): ReplayIdempotencyConfig {
    if (this.replayIdempotencyOpts === undefined) {
      // WR-460: enable — validate with the construction-time rules,
      // then install the resolved config and build the default
      // tenant's guard eagerly (mirroring construction,
      // retry.ts:5447-5450). Validation throws before anything is
      // assigned, so an illegal patch leaves the queue unconfigured.
      // Both knobs have construction defaults, so an empty patch
      // enables with all defaults — unlike the revise path, where an
      // empty patch is a `RangeError` because there is nothing to
      // revise. The fresh guard starts with an empty index: deliveries
      // before the enable were never recorded and are not
      // retroactively recorded.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `replayIdempotency revision must be an object, got ${JSON.stringify(patch)}`
        );
      }
      const nextWindow = patch.windowMs ?? DEFAULT_REPLAY_IDEMPOTENCY_WINDOW_MS;
      const nextEntries = patch.maxEntries ?? DEFAULT_REPLAY_IDEMPOTENCY_MAX_ENTRIES;
      assertReplayIdempotencyValues(nextWindow, nextEntries);
      this.replayIdempotencyOpts = { windowMs: nextWindow, maxEntries: nextEntries };
      const primary = this.replayIdempotencyFor(undefined)!;
      return primary.current();
    }
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        "reviseReplayIdempotency: patch must be an object with at least one of windowMs / maxEntries"
      );
    }
    const hasWindow = patch.windowMs !== undefined;
    const hasEntries = patch.maxEntries !== undefined;
    if (!hasWindow && !hasEntries) {
      throw new RangeError(
        "reviseReplayIdempotency: patch must set at least one of windowMs / maxEntries"
      );
    }
    // Validate-then-apply across every live per-tenant guard: an
    // illegal patch must leave all of them untouched, so the merged
    // values are checked against each guard's own live values before
    // any retune runs.
    for (const guard of this.replayIdempotencyGuards.values()) {
      const live = guard.current();
      assertReplayIdempotencyValues(
        patch.windowMs ?? live.windowMs,
        patch.maxEntries ?? live.maxEntries
      );
    }
    // The default guard always exists once the feature is on (created
    // eagerly at construction); retune it first so the returned config
    // is the live one.
    const primary = this.replayIdempotencyFor(undefined)!;
    const next = primary.retune(patch);
    for (const guard of this.replayIdempotencyGuards.values()) {
      if (guard !== primary) guard.retune(patch);
    }
    // Tenants born later start from the revised values.
    this.replayIdempotencyOpts = { ...this.replayIdempotencyOpts, ...patch };
    return next;
  }

  /**
   * WR-441: live replay-idempotency guard tuning — the suppression
   * window and the index cap shared by all tenants. `undefined` when
   * the guard was never configured. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getReplayIdempotencyConfig(): ReplayIdempotencyConfig | undefined {
    if (this.replayIdempotencyOpts === undefined) return undefined;
    return this.replayIdempotencyFor(undefined)!.current();
  }

  /**
   * WR-394: live-redirect the dead-letter storm escalation observers —
   * the queue-side setter behind
   * `RelayServer.reviseDeadLetterEscalationCallbacks`. The new hooks
   * take effect from the next alert dispatch / exhaustion; alerts that
   * already fired are never re-delivered. `null` clears a hook back to
   * no observer (the storm is still evaluated, the alert is still
   * POSTed and still audited as `dead_letter_escalated` /
   * `dead_letter_escalation_failed` and still counted in the
   * escalation statistics — only the forwarding stops). An omitted
   * field keeps its live value, so one hook can move without touching
   * the other. An empty or non-object patch throws `RangeError`; a
   * non-function value for a provided field throws `RangeError` and
   * the live hooks are left completely intact. A patch identical to
   * the live values is a no-op. Only the observers move: the storm
   * thresholds, the cooldown, the alert retry/backoff, and the
   * counters are untouched. Throws `Error` when dead-letter escalation
   * was never configured — the alerts only ever fire when the
   * escalator is set, so enable it live with `enableEscalation`
   * (WR-472). Under
   * `RelayServer` the fields hold the server's audit closures, so
   * direct calls here would replace the audit wrappers; server users
   * must go through
   * `RelayServer.reviseDeadLetterEscalationCallbacks`, which swaps
   * only the operator cells behind the audit closures. The queue
   * itself holds no audit log — the server audits a real revision as
   * `dead_letter_escalation_callbacks_revised`.
   */
  reviseDeadLetterEscalationCallbacks(patch: DeadLetterEscalationCallbacksRevision): void {
    if (this.escalation === undefined) {
      throw new Error(
        "reviseDeadLetterEscalationCallbacks: dead-letter escalation is not configured — enabling it requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseDeadLetterEscalationCallbacks: patch must be an object with at least one of onDeadLetterEscalated / onDeadLetterEscalationFailed"
      );
    }
    const hasEscalated = patch.onDeadLetterEscalated !== undefined;
    const hasFailed = patch.onDeadLetterEscalationFailed !== undefined;
    if (!hasEscalated && !hasFailed) {
      throw new RangeError(
        "reviseDeadLetterEscalationCallbacks: patch must set at least one of onDeadLetterEscalated / onDeadLetterEscalationFailed"
      );
    }
    if (
      hasEscalated &&
      patch.onDeadLetterEscalated !== null &&
      typeof patch.onDeadLetterEscalated !== "function"
    ) {
      throw new RangeError(
        "reviseDeadLetterEscalationCallbacks: onDeadLetterEscalated must be a function or null"
      );
    }
    if (
      hasFailed &&
      patch.onDeadLetterEscalationFailed !== null &&
      typeof patch.onDeadLetterEscalationFailed !== "function"
    ) {
      throw new RangeError(
        "reviseDeadLetterEscalationCallbacks: onDeadLetterEscalationFailed must be a function or null"
      );
    }
    const nextEscalated = hasEscalated
      ? patch.onDeadLetterEscalated ?? undefined
      : this.callerOnDeadLetterEscalated;
    const nextFailed = hasFailed
      ? patch.onDeadLetterEscalationFailed ?? undefined
      : this.callerOnDeadLetterEscalationFailed;
    if (
      nextEscalated === this.callerOnDeadLetterEscalated &&
      nextFailed === this.callerOnDeadLetterEscalationFailed
    ) {
      return;
    }
    this.callerOnDeadLetterEscalated = nextEscalated;
    this.callerOnDeadLetterEscalationFailed = nextFailed;
  }

  /**
   * WR-467: live-redirect the delivery-receipt observers — the
   * queue-side setter behind
   * `RelayServer.reviseDeliveryReceiptCallbacks`. The new hooks take
   * effect from the next terminal delivery; receipts that already
   * fired are never re-delivered. `null` clears a hook back to no
   * observer (the receipt is still recorded, still journaled, and
   * still queryable — only the forwarding stops). An omitted field
   * keeps its live value, so one hook can move without touching the
   * other. An empty or non-object patch throws `RangeError`; a
   * non-function value for a provided field throws `RangeError` and
   * the live hooks are left completely intact. A patch identical to
   * the live values is a no-op. Only the observers move: the ring,
   * the journal, `maxEntries`, the clock, and the receipt shape are
   * untouched, and a throwing callback is still isolated (record
   * first, callback after, along WR-155). Throws `Error` when
   * delivery receipts were never configured — the receipts only ever
   * exist when the store is set, so enable them live via
   * `enableDeliveryReceipts` (WR-471).
   * Unlike WR-394 there is no audit closure to protect — the receipt
   * callbacks pass straight through at construction — so the server
   * method delegates here directly and audits the revision itself;
   * direct calls on a standalone queue are equally valid. The queue
   * itself holds no audit log — the server audits a real revision as
   * `delivery_receipt_callbacks_revised`.
   */
  reviseDeliveryReceiptCallbacks(patch: DeliveryReceiptCallbacksRevision): void {
    if (this.deliveryReceipts === undefined) {
      throw new Error(
        "reviseDeliveryReceiptCallbacks: delivery receipts are not configured — enabling them requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseDeliveryReceiptCallbacks: patch must be an object with at least one of onDelivered / onFailed"
      );
    }
    const hasDelivered = patch.onDelivered !== undefined;
    const hasFailed = patch.onFailed !== undefined;
    if (!hasDelivered && !hasFailed) {
      throw new RangeError(
        "reviseDeliveryReceiptCallbacks: patch must set at least one of onDelivered / onFailed"
      );
    }
    if (
      hasDelivered &&
      patch.onDelivered !== null &&
      typeof patch.onDelivered !== "function"
    ) {
      throw new RangeError(
        "reviseDeliveryReceiptCallbacks: onDelivered must be a function or null"
      );
    }
    if (
      hasFailed &&
      patch.onFailed !== null &&
      typeof patch.onFailed !== "function"
    ) {
      throw new RangeError(
        "reviseDeliveryReceiptCallbacks: onFailed must be a function or null"
      );
    }
    const nextDelivered = hasDelivered
      ? patch.onDelivered ?? undefined
      : this.callerOnReceiptDelivered;
    const nextFailed = hasFailed
      ? patch.onFailed ?? undefined
      : this.callerOnReceiptFailed;
    if (
      nextDelivered === this.callerOnReceiptDelivered &&
      nextFailed === this.callerOnReceiptFailed
    ) {
      return;
    }
    this.callerOnReceiptDelivered = nextDelivered;
    this.callerOnReceiptFailed = nextFailed;
  }

  /**
   * WR-468: move the delivery-receipt ring bound live — the
   * queue-side setter behind
   * `RelayServer.reviseDeliveryReceiptMaxEntries`. A non-positive
   * integer throws `RangeError` and the live bound and ring are
   * untouched; the same value is a silent no-op. Tightening trims
   * the oldest receipts to the new bound on the spot (the trimmed
   * count joins the store's `dropped`, exactly as with over-capacity
   * eviction); widening only moves the bound, the ring stays whole.
   * The new bound takes effect from the next `record` — already
   * trimmed receipts are never restored and the journal file is
   * never rewritten — and a restart restores the construction bound
   * (live-only). Only the bound moves: the callbacks, the journal,
   * the clock, and the receipt shape are untouched. Throws `Error`
   * when delivery receipts were never configured — the receipts only
   * ever exist when the store is set, so enable them live via
   * `enableDeliveryReceipts` (WR-471). The queue itself holds no audit log — the server audits
   * a real revision as `delivery_receipt_max_entries_revised`.
   */
  reviseDeliveryReceiptMaxEntries(maxEntries: number): void {
    if (this.deliveryReceipts === undefined) {
      throw new Error(
        "reviseDeliveryReceiptMaxEntries: delivery receipts are not configured — enabling them requires a restart"
      );
    }
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError(
        `reviseDeliveryReceiptMaxEntries: maxEntries must be a positive integer, got ${maxEntries}`
      );
    }
    this.deliveryReceipts.setMaxEntries(maxEntries);
  }

  /**
   * WR-469: move the delivery-receipt journal directory live — the
   * queue-side setter behind
   * `RelayServer.reviseDeliveryReceiptJournalDir`. A non-string or
   * empty directory throws `RangeError` and the live path is left
   * completely untouched; revising to the same directory (compared
   * after `join`, so `./receipts` and `receipts` are the same
   * directory) is a silent no-op. The switch takes effect from the
   * next `record` — already-journaled receipts are never migrated
   * and never replayed, the old journal file is never rewritten and
   * never deleted (it stays on disk as the archive), and the ring
   * and `dropped` are untouched. A restart recovers only the current
   * directory's tail — receipts journaled to a previous directory
   * are not recovered — and restores the construction directory
   * (live-only). Throws `Error` when delivery receipts were never
   * configured.
   *
   * WR-470: when receipts are configured but no journal was, this
   * same setter now *enables* the journal instead of throwing: the
   * directory is validated before installing (a bad directory throws
   * `RangeError` and the store stays journal-less, still enableable
   * afterwards), created best-effort, adopted, and its existing
   * journal tail is recovered into the ring (bounded by
   * `maxEntries`, oldest evicted first, evicted count joining
   * `dropped`). The enable takes effect from the next `record`, and
   * a restart restores the journal-less construction state. Only the
   * journal directory moves: the callbacks, `maxEntries`, the clock,
   * and the receipt shape are untouched. The queue itself holds no
   * audit log — the server audits a real revision (and an enable, as
   * `previous: null`) as `delivery_receipt_journal_dir_revised`.
   */
  reviseDeliveryReceiptJournalDir(journalDir: string): void {
    if (this.deliveryReceipts === undefined) {
      throw new Error(
        "reviseDeliveryReceiptJournalDir: delivery receipts are not configured — enabling them requires a restart"
      );
    }
    if (typeof journalDir !== "string" || journalDir.length === 0) {
      throw new RangeError(
        "reviseDeliveryReceiptJournalDir: journalDir must be a non-empty string"
      );
    }
    this.deliveryReceipts.setJournalDir(journalDir);
  }

  /**
   * WR-471: enable the whole delivery-receipt store live on a queue
   * that was constructed without one — the queue-side method behind
   * `RelayServer.enableDeliveryReceipts`. No restart, no state lost:
   * the retry / dead-letter / dedup state keeps running and the
   * receipts start from the next terminal delivery. Receipts that
   * fired before the enable are never backfilled.
   *
   * `opts` is optional — an omitted (or empty) options object enables
   * with the construction defaults (`maxEntries` 1000, no journal,
   * no callbacks, `Date.now` clock), and the enable is still real:
   * the ring starts recording, is queryable, and exports. With a
   * `journalDir` the construction-time `recover()` pulls the
   * journal's existing tail into the new ring (bounded by the
   * enable-time `maxEntries`, corrupt lines skipped), so on-disk
   * evidence is not lost.
   *
   * Validate-before-assign: the store is constructed in a local
   * first, so an illegal `maxEntries` / `journalDir` throws
   * `RangeError` from the store constructor and the queue stays
   * unconfigured — still enableable afterwards. On a queue that is
   * already configured this throws `Error`: enabling never revises,
   * use `reviseDeliveryReceiptCallbacks` /
   * `reviseDeliveryReceiptMaxEntries` /
   * `reviseDeliveryReceiptJournalDir` to change a live store. A
   * restart restores the unconfigured construction state
   * (live-only). The queue itself holds no audit log — the server
   * audits a real enable as `delivery_receipts_enabled` with
   * `previous: null`.
   */
  enableDeliveryReceipts(opts?: DeliveryReceiptOptions): void {
    if (this.deliveryReceipts !== undefined) {
      throw new Error(
        "enableDeliveryReceipts: delivery receipts are already configured — use reviseDeliveryReceiptCallbacks / reviseDeliveryReceiptMaxEntries / reviseDeliveryReceiptJournalDir to change them"
      );
    }
    // Validate-before-assign: the constructor is the validation
    // gate — a RangeError here leaves the queue unconfigured.
    const store = new DeliveryReceiptStore(opts);
    this.deliveryReceipts = store;
    this.deliveryReceiptOpts = opts;
    this.callerOnReceiptDelivered = opts?.onDelivered;
    this.callerOnReceiptFailed = opts?.onFailed;
  }

  /**
   * WR-395: live-redirect the shadow-target mirror observers — the
   * queue-side setter behind `RelayServer.reviseShadowCallbacks`.
   * The new hooks take effect from the next mirrored copy's outcome;
   * outcomes that already fired are never re-delivered. `null` clears
   * a hook back to no observer (the mirror keeps running, the outcome
   * is still audited as `shadow_delivered` / `shadow_failed` by the
   * server and still counted in `getShadowStats()` /
   * `relay_shadow_total` — only the forwarding stops). An omitted
   * field keeps its live value, so one hook can move without touching
   * the other. An empty or non-object patch throws `RangeError`; a
   * non-function value for a provided field throws `RangeError` and
   * the live hooks are left completely intact. A patch identical to
   * the live values is a no-op. Only the observers move: the shadow
   * target lists, the sender copies, and the counters are untouched.
   * Throws `Error` when shadow targets were never configured — the
   * mirror only ever runs with `shadowTargets` in place, so enabling
   * observation needs a restart. Under `RelayServer` the dispatcher
   * fields hold the server's audit closures, so direct calls here
   * would replace the audit wrappers; server users must go through
   * `RelayServer.reviseShadowCallbacks`, which swaps only the
   * operator cells behind the audit closures. The queue itself holds
   * no audit log — the server audits a real revision as
   * `shadow_callbacks_revised`.
   */
  reviseShadowCallbacks(patch: ShadowCallbacksRevision): void {
    if (this.shadow === undefined) {
      throw new Error(
        "reviseShadowCallbacks: shadow targets are not configured — enabling shadow observation requires a restart"
      );
    }
    this.shadow.reviseCallbacks(patch);
  }

  /**
   * WR-369: live-redirect the endpoint auto-disable/enable observers —
   * the queue-side setter behind
   * `RelayServer.reviseEndpointAutoDisableCallbacks`. The new hooks take
   * effect from the next transition; transitions that already fired are
   * never re-delivered. `null` clears a hook back to no observer (the
   * gate keeps disabling and re-enabling exactly as before — only the
   * observation stops). An omitted field keeps its live value, so one
   * hook can move without touching the other. An empty or non-object
   * patch throws `RangeError`; a non-function value for a provided
   * field throws `RangeError` and the live hooks are left completely
   * intact. A patch identical to the live values is a no-op. Only the
   * observers move: the disable gate, the failure streaks, and the
   * disabled set are untouched. Throws `Error` when auto-disable was
   * never configured — enable it first with
   * `reviseEndpointAutoDisable` (WR-461), which opens this gate the
   * moment the tracker exists. The disable/enable events only ever
   * fire when the gate is set. Under
   * `RelayServer` the fields hold the server's audit closures, so
   * direct calls here would replace the audit wrappers; server users
   * must go through `RelayServer.reviseEndpointAutoDisableCallbacks`,
   * which swaps only the operator cells behind the audit closures.
   * The queue itself holds no audit log — the server audits a real
   * revision as `endpoint_auto_disable_callbacks_revised`.
   */
  reviseEndpointAutoDisableCallbacks(patch: EndpointAutoDisableCallbacksRevision): void {
    if (this.autoDisable === undefined) {
      throw new Error(
        "reviseEndpointAutoDisableCallbacks: endpoint auto-disable is not configured — enabling it requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseEndpointAutoDisableCallbacks: patch must be an object with at least one of onEndpointAutoDisabled / onEndpointEnabled"
      );
    }
    const hasDisabled = patch.onEndpointAutoDisabled !== undefined;
    const hasEnabled = patch.onEndpointEnabled !== undefined;
    if (!hasDisabled && !hasEnabled) {
      throw new RangeError(
        "reviseEndpointAutoDisableCallbacks: patch must set at least one of onEndpointAutoDisabled / onEndpointEnabled"
      );
    }
    if (
      hasDisabled &&
      patch.onEndpointAutoDisabled !== null &&
      typeof patch.onEndpointAutoDisabled !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointAutoDisableCallbacks: onEndpointAutoDisabled must be a function or null"
      );
    }
    if (
      hasEnabled &&
      patch.onEndpointEnabled !== null &&
      typeof patch.onEndpointEnabled !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointAutoDisableCallbacks: onEndpointEnabled must be a function or null"
      );
    }
    const nextDisabled = hasDisabled
      ? patch.onEndpointAutoDisabled ?? undefined
      : this.onEndpointAutoDisabled;
    const nextEnabled = hasEnabled
      ? patch.onEndpointEnabled ?? undefined
      : this.onEndpointEnabled;
    if (nextDisabled === this.onEndpointAutoDisabled && nextEnabled === this.onEndpointEnabled) return;
    this.onEndpointAutoDisabled = nextDisabled;
    this.onEndpointEnabled = nextEnabled;
  }

  /**
   * WR-415: live-revise the endpoint auto-disable threshold and/or
   * failure window — the queue-side setter behind
   * `RelayServer.reviseEndpointAutoDisable`. The patch is partial: an
   * omitted field keeps its live value. The merged values are
   * validated with the construction rules first — an illegal value
   * throws `RangeError` and the live configuration stays completely
   * unchanged. A patch identical to the live values — including an
   * empty patch — is a silent no-op. Returns the resolved live
   * configuration after the revision. The new threshold / window apply
   * from the next `recordFailure` evaluation (`prune` reads the live
   * window, the threshold comparison reads the live threshold); the
   * live streaks are untouched — a threshold lowered below a live
   * streak count does not retroactively disable that endpoint (it
   * disables on its next recorded failure), a raised threshold never
   * re-enables an already-disabled endpoint (re-enable still only
   * goes through `enableEndpoint`), and `getEndpointDisableStats()` /
   * `isEndpointDisabled()` semantics are unchanged.
   *
   * WR-461: when auto-disable was never configured, the same call
   * *enables* it instead of throwing: both knobs have construction
   * defaults (`failureThreshold` 5 / `windowMs` Infinity), so an empty
   * patch enables with all defaults, and a fresh tracker is built
   * with an empty streak table — failures before the enable were never
   * recorded and are not retroactively counted, so an endpoint that
   * failed four times before the enable counts its next failure as 1,
   * not 5; deliveries already dead-lettered are never revisited.
   * A non-object or illegal patch throws `RangeError` and the queue
   * stays unconfigured (validated first, through the same
   * construction gate as `new EndpointAutoDisable`). Enabling also
   * unlocks `reviseEndpointAutoDisableCallbacks`: the callback gate
   * opens the moment the tracker exists. No persistence: a restart
   * returns to unconfigured — the enable is live-only. Once enabled,
   * later calls revise per WR-415. The queue itself holds no audit
   * log — the server audits a real revision as
   * `endpoint_auto_disable_revised` (`previous` / `current`, both
   * `{ failureThreshold, windowMs }`). Direct queue users call this
   * method; server users must go through
   * `RelayServer.reviseEndpointAutoDisable`, which adds the audit.
   */
  reviseEndpointAutoDisable(patch: EndpointAutoDisableRevision): EndpointAutoDisableRevision {
    if (this.autoDisable === undefined) {
      // WR-461: enable — validate with the construction-time rules,
      // then install a fresh tracker with an empty streak table
      // (mirroring construction, retry.ts:5301-5305). Validation
      // throws before anything is assigned, so an illegal patch
      // leaves the queue unconfigured. Both knobs have construction
      // defaults, so an empty patch enables with all defaults —
      // unlike the revise path, where an empty patch is a no-op
      // because there is nothing to revise. The fresh tracker starts
      // with no streaks: failures before the enable were never
      // recorded and are not retroactively recorded.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `reviseEndpointAutoDisable: patch must be an object, got ${JSON.stringify(patch)}`
        );
      }
      this.autoDisable = new EndpointAutoDisable(patch);
      return this.autoDisable.config();
    }
    return this.autoDisable.revise(patch);
  }

  /**
   * WR-370: live-redirect the endpoint dependency-block/unblock
   * observers — the queue-side setter behind
   * `RelayServer.reviseEndpointDependencyCallbacks`. The new hooks take
   * effect from the next transition; transitions that already fired are
   * never re-delivered. `null` clears a hook back to no observer (the
   * graph keeps parking and resuming exactly as before — only the
   * observation stops). An omitted field keeps its live value, so one
   * hook can move without touching the other. An empty or non-object
   * patch throws `RangeError`; a non-function value for a provided
   * field throws `RangeError` and the live hooks are left completely
   * intact. A patch identical to the live values is a no-op. Only the
   * observers move: the dependency graph, the blocked set, the parked
   * items, and their recheck cadence are untouched. Throws `Error`
   * when the dependency graph was never configured — the block/unblock
   * events only ever fire when the graph is set, so enabling it needs
   * a restart. Under `RelayServer` the fields hold the server's audit
   * closures, so direct calls here would replace the audit wrappers;
   * server users must go through
   * `RelayServer.reviseEndpointDependencyCallbacks`, which swaps only
   * the operator cells behind the audit closures. The queue itself
   * holds no audit log — the server audits a real revision as
   * `endpoint_dependency_callbacks_revised`.
   */
  reviseEndpointDependencyCallbacks(patch: EndpointDependencyCallbacksRevision): void {
    if (this.endpointDependencies === undefined) {
      throw new Error(
        "reviseEndpointDependencyCallbacks: endpoint dependencies are not configured — enabling them requires a restart"
      );
    }
    if (patch === null || typeof patch !== "object") {
      throw new RangeError(
        "reviseEndpointDependencyCallbacks: patch must be an object with at least one of onEndpointDependencyBlocked / onEndpointDependencyUnblocked"
      );
    }
    const hasBlocked = patch.onEndpointDependencyBlocked !== undefined;
    const hasUnblocked = patch.onEndpointDependencyUnblocked !== undefined;
    if (!hasBlocked && !hasUnblocked) {
      throw new RangeError(
        "reviseEndpointDependencyCallbacks: patch must set at least one of onEndpointDependencyBlocked / onEndpointDependencyUnblocked"
      );
    }
    if (
      hasBlocked &&
      patch.onEndpointDependencyBlocked !== null &&
      typeof patch.onEndpointDependencyBlocked !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointDependencyCallbacks: onEndpointDependencyBlocked must be a function or null"
      );
    }
    if (
      hasUnblocked &&
      patch.onEndpointDependencyUnblocked !== null &&
      typeof patch.onEndpointDependencyUnblocked !== "function"
    ) {
      throw new RangeError(
        "reviseEndpointDependencyCallbacks: onEndpointDependencyUnblocked must be a function or null"
      );
    }
    const nextBlocked = hasBlocked
      ? patch.onEndpointDependencyBlocked ?? undefined
      : this.onEndpointDependencyBlocked;
    const nextUnblocked = hasUnblocked
      ? patch.onEndpointDependencyUnblocked ?? undefined
      : this.onEndpointDependencyUnblocked;
    if (nextBlocked === this.onEndpointDependencyBlocked && nextUnblocked === this.onEndpointDependencyUnblocked) return;
    this.onEndpointDependencyBlocked = nextBlocked;
    this.onEndpointDependencyUnblocked = nextUnblocked;
  }

  /**
   * WR-398: live-redirect the completion-callback-failed observer — the
   * queue-side setter behind
   * `RelayServer.reviseCompletionCallbackFailedCallback`. The new
   * callback takes effect from the next exhausted receipt; failures
   * already reported are never re-delivered, and the receipt POST,
   * the receipt retry/backoff, the self-check, and the receipt
   * statistics are untouched — only the observation moves. `null`
   * clears back to no observer (receipts still POST / retry / exhaust
   * and are still audited as `callback_failed` and counted — only the
   * forwarding stops). A non-function value throws `RangeError` and
   * the live callback is untouched; replacing with the same reference
   * (or clearing when already unset) is a no-op. Throws `Error` when
   * completion callbacks were never configured — the receipts only
   * ever fire with `completionCallback` in place, so enable them
   * first with `reviseCompletionCallback` (WR-478). Under `RelayServer` the field holds
   * the server's audit closure, so direct calls here would replace
   * the audit wrapper; server users must go through
   * `RelayServer.reviseCompletionCallbackFailedCallback`, which swaps
   * only the operator cell behind the audit closure. The queue itself
   * holds no audit log — the server audits a real revision as
   * `completion_callback_failed_callback_revised`.
   */
  reviseCompletionCallbackFailedCallback(
    cb: ((info: CompletionCallbackFailedInfo) => void) | null
  ): void {
    if (!this.completionCallbackConfigured()) {
      throw new Error(
        "reviseCompletionCallbackFailedCallback: completion callback is not configured — enable it first with reviseCompletionCallback (WR-478)"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseCompletionCallbackFailedCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.callerOnCompletionCallbackFailed) return;
    this.callerOnCompletionCallbackFailed = next;
  }

  /**
   * WR-412: live-revise the completion-callback target config — the
   * queue-side setter behind `RelayServer.reviseCompletionCallback`.
   * The patch is partial: an omitted field keeps its live value; a
   * `null` secret (`signingSecret` / `keyId` / `idempotencySecret`)
   * clears that field back to unsigned / unset, so a secret rotation
   * (or an unsigned fallback) needs no restart. The whole patch is
   * validated first by re-resolving the merged options with
   * `resolveCompletionCallbackConfig` — an illegal value throws
   * `RangeError` and the live config stays completely unchanged — and
   * a new `url` re-runs both loop guards: the construction-declared
   * `selfOrigins` (inside the resolver) and the runtime `selfCheck`
   * the server installs from the actually bound address; either hit
   * throws `RangeError` and the live config is untouched. The new
   * config applies from the next terminal event; receipts already
   * sent are never re-sent, and an in-flight receipt retry chain
   * finishes on the config it started with (the callbacker captures
   * the config at `send` time, so one receipt never splits across
   * two endpoints). A patch identical to the live values — including
   * an empty patch — is a silent no-op.
   *
   * WR-478: when completion callbacks were never configured, the same
   * call *enables* them instead of throwing — but unlike the revise
   * path, the patch must carry a `url`: there is no live config to
   * fall back on and no default target, so an empty patch, a patch
   * without `url`, or an illegal patch throws `RangeError` and the
   * queue stays unconfigured (and can still be enabled afterwards).
   * Omitted knobs take the construction defaults (`maxAttempts` 3,
   * `backoffMs` 500, `timeoutMs` 5000, `keyPrefix` `""`). The enable
   * mirrors construction (retry.ts:5733-5747): a fresh
   * `CompletionCallbacker` with the same-shaped `onFailed` closure
   * reading the live `callerOnCompletionCallbackFailed` cell, so the
   * failure observer (`reviseCompletionCallbackFailedCallback`,
   * WR-398) is unblocked by the same call — no separate FailedCallback
   * enable item. The runtime loop check cannot run here — the queue
   * holds no `selfCheck` until the server installs one (a no-op
   * while unconfigured) — but the declared-`selfOrigins` check already
   * ran inside the resolver, the server re-installs the runtime check
   * on the fresh callbacker immediately after enabling, and `send()`
   * re-checks before every POST regardless, so a self-target url can
   * never loop. The fresh callbacker starts with empty state:
   * receipts from before the enable were never sent (there was no
   * sender), and the first terminal delivery after the enable gets
   * the first receipt. Once enabled, later calls revise per WR-412.
   * No persistence: a restart returns to unconfigured — the enable
   * is live-only. The queue itself holds no audit log — the server
   * audits a real revision as `completion_callback_revised` (target
   * origin and changed knob names only, never secret material).
   */
  reviseCompletionCallback(patch: CompletionCallbackRevision): void {
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `reviseCompletionCallback: patch must be an object, got ${JSON.stringify(patch)}`
      );
    }
    // The shared resolver only range-checks, so mistyped patch fields
    // are rejected here first — before the merge — with RangeError.
    if (patch.url !== undefined && typeof patch.url !== "string") {
      throw new RangeError("reviseCompletionCallback: `url` must be a string when set");
    }
    if (
      patch.selfOrigins !== undefined &&
      (!Array.isArray(patch.selfOrigins) ||
        patch.selfOrigins.some((s) => typeof s !== "string"))
    ) {
      throw new RangeError(
        "reviseCompletionCallback: `selfOrigins` must be an array of strings when set"
      );
    }
    for (const field of ["signingSecret", "keyId", "idempotencySecret"] as const) {
      const value = patch[field];
      if (value !== undefined && value !== null && typeof value !== "string") {
        throw new RangeError(
          `reviseCompletionCallback: \`${field}\` must be a string or null when set`
        );
      }
    }
    if (patch.keyPrefix !== undefined && typeof patch.keyPrefix !== "string") {
      throw new RangeError("reviseCompletionCallback: `keyPrefix` must be a string when set");
    }
    for (const field of ["maxAttempts", "backoffMs", "timeoutMs"] as const) {
      if (patch[field] !== undefined && typeof patch[field] !== "number") {
        throw new RangeError(
          `reviseCompletionCallback: \`${field}\` must be a number when set`
        );
      }
    }
    if (!this.completionCallbackConfigured()) {
      // WR-478: enable — validate first, mirroring the construction
      // gates, so an illegal patch throws `RangeError` and the queue
      // stays unconfigured (and can still be enabled afterwards). The
      // patch must carry a `url`: a receipt needs a target, and the
      // resolver has no default for one.
      if (patch.url === undefined) {
        throw new RangeError(
          "reviseCompletionCallback: enabling completion callbacks requires a `url` — the patch must carry the receipt target; an empty patch cannot enable it"
        );
      }
      const merged: CompletionCallbackOptions = {
        url: patch.url,
        ...(patch.selfOrigins !== undefined ? { selfOrigins: patch.selfOrigins } : {}),
        ...(patch.signingSecret !== undefined
          ? { signingSecret: patch.signingSecret ?? undefined }
          : {}),
        ...(patch.keyId !== undefined ? { keyId: patch.keyId ?? undefined } : {}),
        ...(patch.idempotencySecret !== undefined
          ? { idempotencySecret: patch.idempotencySecret ?? undefined }
          : {}),
        ...(patch.keyPrefix !== undefined ? { keyPrefix: patch.keyPrefix } : {}),
        ...(patch.maxAttempts !== undefined ? { maxAttempts: patch.maxAttempts } : {}),
        ...(patch.backoffMs !== undefined ? { backoffMs: patch.backoffMs } : {}),
        ...(patch.timeoutMs !== undefined ? { timeoutMs: patch.timeoutMs } : {}),
      };
      // Validate-then-install: the merged config must pass the
      // construction gates (including the declared-`selfOrigins` loop
      // check) before anything is assigned. Omitted knobs take the
      // construction defaults inside the resolver.
      const next = resolveCompletionCallbackConfig(merged);
      if (next === undefined) {
        // Unreachable: `merged` is always defined, but the resolver's
        // `undefined`-when-off return keeps the guard explicit instead
        // of a non-null assertion.
        throw new Error(
          "reviseCompletionCallback: resolved completion callback config is undefined (unreachable)"
        );
      }
      // Mirror the construction wiring (retry.ts:5733-5747): the
      // callbacker's `onFailed` hook is a stable closure reading the
      // live caller cell, so the failure observer installed before or
      // after the enable is never dropped. The runtime loop check is
      // installed by the server on the fresh callbacker right after
      // this call (server.ts `installCompletionCallbackSelfCheck`).
      this.callbacker = new CompletionCallbacker(next, {
        onFailed: (info) => this.callerOnCompletionCallbackFailed?.(info),
      });
      this.completionCallbackOpts = { ...merged };
      this.completionCallbackVersion += 1;
      // The enable sets exactly the knobs the patch carried; the rest
      // are construction defaults, not changes.
      const changed: string[] = ["url"];
      if (patch.selfOrigins !== undefined) changed.push("selfOrigins");
      if (patch.signingSecret !== undefined) changed.push("signingSecret");
      if (patch.keyId !== undefined) changed.push("keyId");
      if (patch.idempotencySecret !== undefined) changed.push("idempotencySecret");
      if (patch.keyPrefix !== undefined) changed.push("keyPrefix");
      if (patch.maxAttempts !== undefined) changed.push("maxAttempts");
      if (patch.backoffMs !== undefined) changed.push("backoffMs");
      if (patch.timeoutMs !== undefined) changed.push("timeoutMs");
      this.completionCallbackLastChanged = changed;
      return;
    }
    const current = this.completionCallbackOpts;
    const merged: CompletionCallbackOptions = {
      ...current,
      ...(patch.url !== undefined ? { url: patch.url } : {}),
      ...(patch.selfOrigins !== undefined ? { selfOrigins: patch.selfOrigins } : {}),
      ...(patch.signingSecret !== undefined
        ? { signingSecret: patch.signingSecret ?? undefined }
        : {}),
      ...(patch.keyId !== undefined ? { keyId: patch.keyId ?? undefined } : {}),
      ...(patch.idempotencySecret !== undefined
        ? { idempotencySecret: patch.idempotencySecret ?? undefined }
        : {}),
      ...(patch.keyPrefix !== undefined ? { keyPrefix: patch.keyPrefix } : {}),
      ...(patch.maxAttempts !== undefined ? { maxAttempts: patch.maxAttempts } : {}),
      ...(patch.backoffMs !== undefined ? { backoffMs: patch.backoffMs } : {}),
      ...(patch.timeoutMs !== undefined ? { timeoutMs: patch.timeoutMs } : {}),
    };
    // Validate-then-apply: the merged config must pass the construction
    // gates (including the declared-`selfOrigins` loop check) before
    // the live config moves.
    const next = resolveCompletionCallbackConfig(merged);
    if (next === undefined) {
      // Unreachable: `merged` is always defined when configured, but
      // the resolver's `undefined`-when-off return keeps the guard
      // explicit instead of a non-null assertion.
      throw new Error(
        "reviseCompletionCallback: resolved completion callback config is undefined (unreachable)"
      );
    }
    // Runtime loop check on a new url, against the server-installed
    // selfCheck from the actually bound address. A patch that leaves
    // the url untouched skips it — the unchanged url is already
    // re-checked before every receipt POST.
    const prev = this.callbacker!.currentConfig();
    if (next.url !== prev.url && this.callbacker!.isSelfTarget(next.url)) {
      throw new RangeError(
        "reviseCompletionCallback: `url` targets this relay's own inbound origin — the receipt would re-enter intake and loop forever"
      );
    }
    const changed: string[] = [];
    if (next.url !== prev.url) changed.push("url");
    if (!completionCallbackOriginsEqual(merged.selfOrigins, current?.selfOrigins)) {
      changed.push("selfOrigins");
    }
    if (next.signingSecret !== prev.signingSecret) changed.push("signingSecret");
    if (next.keyId !== prev.keyId) changed.push("keyId");
    if (next.idempotencySecret !== prev.idempotencySecret) changed.push("idempotencySecret");
    if (next.keyPrefix !== prev.keyPrefix) changed.push("keyPrefix");
    if (next.maxAttempts !== prev.maxAttempts) changed.push("maxAttempts");
    if (next.backoffMs !== prev.backoffMs) changed.push("backoffMs");
    if (next.timeoutMs !== prev.timeoutMs) changed.push("timeoutMs");
    if (changed.length === 0) return; // Same-value revision: silent no-op.
    this.callbacker!.reviseConfig(next);
    this.completionCallbackOpts = { ...merged };
    this.completionCallbackVersion += 1;
    this.completionCallbackLastChanged = changed;
  }

  /**
   * WR-396: live-redirect the quorum fan-out observers — the
   * queue-side setter behind `RelayServer.reviseQuorumCallbacks`.
   * The new hooks take effect from the next fan-out event; events
   * that already fired are never re-delivered. In-progress fan-outs
   * pick the new hooks up for their subsequent events (a fan-out
   * dispatched before the revision reports its later acknowledgements
   * and verdict to the new callbacks). `null` clears a hook back to
   * no observer (the fan-out keeps dispatching / acknowledging /
   * settling exactly as before and is still audited and counted —
   * only the forwarding stops). An omitted field keeps its live
   * value, so one hook can move without touching the other five. An
   * empty or non-object patch throws `RangeError`; a non-function
   * value for a provided field throws `RangeError` and the live
   * hooks are left completely intact. A patch identical to the live
   * values is a no-op. Only the observers move: the M/N verdicts,
   * the member retry / dead-letter lifecycle, the retention sweep,
   * and the counters are untouched. Throws `Error` when quorum
   * fan-out was never configured — enabling it needs a restart.
   * Under `RelayServer` the set's fields hold the server's audit
   * closures, so direct calls here would replace the audit wrappers;
   * server users must go through
   * `RelayServer.reviseQuorumCallbacks`, which swaps only the
   * operator cells behind the audit closures. The queue itself holds
   * no audit log — the server audits a real revision as
   * `quorum_callbacks_revised`.
   */
  reviseQuorumCallbacks(patch: QuorumCallbacksRevision): void {
    if (this.quorum === undefined) {
      throw new Error(
        "reviseQuorumCallbacks: quorum fan-out is not configured — enabling it requires a restart"
      );
    }
    this.quorum.reviseCallbacks(patch);
  }

  /**
   * WR-397: live-redirect the dead-letter-purged observer — the
   * queue-side setter behind
   * `RelayServer.reviseDeadLetterPurgedCallback`. The new callback
   * takes effect from the next retention purge; purges already
   * reported are never re-delivered, and the TTL judgement, the
   * sweep interval, the replay-claim skip, and the WR-49 journal are
   * untouched — only the observation moves. `null` clears back to no
   * observer (the sweeper keeps purging and is still audited as
   * `dead_letter_purged` and counted in `deadLetterPurged` — only
   * the forwarding stops). A non-function value throws `RangeError`
   * and the live callback is untouched; replacing with the same
   * reference (or clearing when already unset) is a no-op. Throws
   * `Error` when dead-letter retention was never configured —
   * enable it first with `setDeadLetterRetention` (WR-449). Under `RelayServer` the
   * field holds the server's audit closure, so direct calls here
   * would replace the audit wrapper; server users must go through
   * `RelayServer.reviseDeadLetterPurgedCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseDeadLetterPurgedCallback(cb: ((event: DeadLetterPurgedEvent) => void) | null): void {
    if (!this.retentionConfigured()) {
      throw new Error(
        "reviseDeadLetterPurgedCallback: dead-letter retention is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseDeadLetterPurgedCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onDeadLetterPurged) return;
    this.onDeadLetterPurged = next;
  }

  /**
   * WR-399: live-redirect the scheduled-fired observer — the
   * queue-side setter behind
   * `RelayServer.reviseScheduledFiredCallback`. The new callback
   * takes effect from the next cron occurrence; occurrences already
   * reported are never re-delivered, and the cron parsing, the
   * firing rhythm, pause/resume, and `nextAt` computation are
   * untouched — only the observation moves. `null` clears back to no
   * observer (occurrences are still generated and still audited as
   * `scheduled_fired` and counted in `getScheduledStats().fired` —
   * only the forwarding stops). A non-function value throws
   * `RangeError` and the live callback is untouched; replacing with
   * the same reference (or clearing when already unset) is a no-op.
   * There is no must-restart gate: the scheduler is always built and
   * schedules are created, paused, and resumed at runtime, so a
   * revision succeeds even with zero schedules registered. Under
   * `RelayServer` the field holds the server's audit closure, so
   * direct calls here would replace the audit wrapper; server users
   * must go through `RelayServer.reviseScheduledFiredCallback`,
   * which swaps only the operator cell behind the audit closure.
   */
  reviseScheduledFiredCallback(cb: ((event: ScheduledFiredEvent) => void) | null): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseScheduledFiredCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onScheduledFired) return;
    this.onScheduledFired = next;
  }

  /**
   * WR-400: live-redirect the batch-flush observer — the queue-side
   * setter behind `RelayServer.reviseBatchCallback`. The new callback
   * takes effect from the next flush; batches already reported are
   * never re-delivered, and the window timer, `maxBatchSize`, retune,
   * and the merge envelope are untouched — only the observation moves.
   * `null` clears back to no observer (merging and flushing continue
   * and are still audited as `batch_flushed` and counted in
   * `getBatchStats()` — only the forwarding stops). A non-function
   * value throws `RangeError` and the live callback is untouched;
   * replacing with the same reference (or clearing when already
   * unset) is a no-op. WR-477: when batching was never configured,
   * the same call *enables* observation instead of throwing — the
   * callback is installed as-is and takes effect from the first flush
   * after batching is enabled (WR-450 `setBatchConfig`, or a restart
   * with `batch` configured); there is nothing to observe before
   * then, and installing the observer never starts merging on its
   * own. `null` while unconfigured is a silent no-op — there is no
   * installed observer to clear, and clearing here would drop the
   * constructor callback (under `RelayServer` that cell is the audit
   * wrapper). A non-function value throws `RangeError` and the queue
   * stays unconfigured, so the enable can still be retried
   * afterwards. Under `RelayServer` the field holds the server's
   * audit closure, so direct calls here would replace the audit
   * wrapper; server users must go through
   * `RelayServer.reviseBatchCallback`, which swaps only the operator
   * cell behind the audit closure.
   */
  reviseBatchCallback(cb: ((info: BatchInfo) => void) | null): void {
    if (!this.batchConfigured()) {
      // WR-477: enable — install the observer even though no batcher
      // exists yet. Validation throws before anything is assigned, so
      // an illegal value leaves the queue unconfigured.
      if (cb === null) return;
      if (typeof cb !== "function") {
        throw new RangeError(
          "reviseBatchCallback: handler must be a function or null"
        );
      }
      if (cb === this.onBatch) return;
      this.onBatch = cb;
      return;
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseBatchCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onBatch) return;
    this.onBatch = next;
  }

  /**
   * WR-401: live-redirect the ordered-delivery audit observer — the
   * queue-side setter behind
   * `RelayServer.reviseOrderedAuditCallback`. The new callback takes
   * effect from the next urgent bypass or head park; transitions
   * already reported are never re-delivered, and the ordered gate,
   * the head hold bound, the `maxHeadOfLineHoldMs` judgement, the
   * park behavior, the line positions, and `getOrderedStats` are
   * untouched — only the observation moves. `null` clears back to no
   * observer (the gate and the park carry on and are still audited as
   * `ordered_bypassed` / `head_of_line_parked` and counted in
   * `relay_ordered_*` — only the forwarding stops). A non-function
   * value throws `RangeError` and the live callback is untouched;
   * replacing with the same reference (or clearing when already
   * unset) is a no-op. Throws `Error` when ordered delivery was never
   * configured — enable it live first with `reviseOrdered` (WR-464),
   * or configure `ordered` at startup. Under
   * `RelayServer` the field holds the server's audit closure, so
   * direct calls here would replace the audit wrapper; server users
   * must go through `RelayServer.reviseOrderedAuditCallback`, which
   * swaps only the operator cell behind the audit closure.
   */
  reviseOrderedAuditCallback(cb: ((event: OrderedAuditEvent) => void) | null): void {
    if (!this.orderedConfigured()) {
      throw new Error(
        "reviseOrderedAuditCallback: ordered delivery is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseOrderedAuditCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onOrderedAudit) return;
    this.onOrderedAudit = next;
  }

  /**
   * WR-416: live-revise the ordered-delivery head-of-line hold bound(s)
   * — the queue-side setter behind `RelayServer.reviseOrdered`. The
   * patch is partial per scope: an omitted scope, or an omitted
   * `maxHeadOfLineHoldMs` inside a scope, keeps its live value. The
   * whole patch is validated first — an illegal bound, an unconfigured
   * scope (a global revision on a record-only config, or an endpoint
   * with no ordered config), or a patch that sets no bound at all
   * throws `RangeError` and the live configuration stays completely
   * unchanged. The resolved config objects are mutated in place, so
   * the new bound applies from the next park evaluation
   * (`orderedConfigFor` reads the live config on every dispatch): a
   * head already past a lowered bound parks on its next dispatch
   * evaluation, a head inside a raised bound keeps holding until the
   * new bound, and an already-parked head stays dead-lettered. The
   * hold clocks (`headSinceMs`), the line order, the urgent bypass,
   * and `getOrderedStats()` are untouched. A patch identical to the
   * live values is a silent no-op. Returns the resolved live
   * configuration after the revision.
   *
   * WR-464: when ordered delivery was never configured, the same call
   * *enables* it instead of throwing — but unlike the revise path, a
   * patch must set at least one bound: there is no live value to fall
   * back on, so an empty patch, a scope with no bound, or a non-object
   * patch throws `RangeError` and the queue stays unconfigured (and
   * can still be enabled afterwards). The values pass through the same
   * construction gates (`assertValidMaxHeadOfLineHoldMs`), so an
   * illegal value throws `RangeError` before anything is assigned —
   * no half-built config is left behind. The enable builds the config
   * and a fresh `OrderedTracker` together: a global enable is the
   * equivalent of constructing with `ordered: true` (bound `Infinity`)
   * or `ordered: { maxHeadOfLineHoldMs: n }`; an endpoint enable builds
   * that endpoint's scope only; a mixed patch builds global + endpoint
   * scopes at once. `now` is not part of the patch — the enabled
   * tracker keeps the default `Date.now` clock, unlike construction
   * where `now` can be injected. The fresh tracker starts with empty
   * lines: deliveries made before the enable are never retroactively
   * ordered — the next dispatch self-heals each item onto its line
   * tail (`orderedGate`), its `headSinceMs` starting at entry, and
   * the poison bound is measured from the enable onwards. Once
   * enabled, later calls revise per WR-416 (an unconfigured scope on
   * the now-configured queue still throws `RangeError`). Enabling
   * also unlocks `reviseOrderedAuditCallback` (WR-401), whose gate is
   * the same `orderedConfigured()`. No persistence: a restart returns
   * to unconfigured — the enable is live-only. The queue itself holds
   * no audit log — the server audits the enable as one
   * `ordered_revised` event per moved scope (`previous: null`).
   * Direct queue users call this method; server users must go through
   * `RelayServer.reviseOrdered`, which adds the audit.
   */
  reviseOrdered(patch: OrderedRevision): OrderedRevision {
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `reviseOrdered: patch must be an object, got ${JSON.stringify(patch)}`
      );
    }
    // Validate-then-apply: every scope and bound is checked before
    // any live value moves, so a bad patch leaves the config intact.
    // The unconfigured-scope guards only fire on an already-configured
    // queue — on an unconfigured queue the same patch enables instead
    // (WR-464), so the guards read `this.orderedConfig` live.
    const globalPatch = patch.global;
    let globalBound: number | undefined;
    if (globalPatch !== undefined) {
      if (globalPatch === null || typeof globalPatch !== "object" || Array.isArray(globalPatch)) {
        throw new RangeError(
          `reviseOrdered: global must be an object, got ${JSON.stringify(globalPatch)}`
        );
      }
      if (globalPatch.maxHeadOfLineHoldMs !== undefined) {
        if (this.orderedConfig !== undefined && this.orderedConfig.global === undefined) {
          throw new RangeError(
            "reviseOrdered: global ordered scope is not configured — enabling it requires a restart"
          );
        }
        assertValidMaxHeadOfLineHoldMs(globalPatch.maxHeadOfLineHoldMs, "reviseOrdered.global");
        globalBound = globalPatch.maxHeadOfLineHoldMs;
      }
    }
    const endpointPatches = patch.endpoints;
    const endpointBounds = new Map<string, number>();
    if (endpointPatches !== undefined) {
      if (
        endpointPatches === null ||
        typeof endpointPatches !== "object" ||
        Array.isArray(endpointPatches)
      ) {
        throw new RangeError(
          `reviseOrdered: endpoints must be an object, got ${JSON.stringify(endpointPatches)}`
        );
      }
      for (const [endpoint, epPatch] of Object.entries(endpointPatches)) {
        if (epPatch === null || typeof epPatch !== "object" || Array.isArray(epPatch)) {
          throw new RangeError(
            `reviseOrdered: endpoints[${JSON.stringify(endpoint)}] must be an object, got ${JSON.stringify(epPatch)}`
          );
        }
        if (epPatch.maxHeadOfLineHoldMs === undefined) continue;
        if (endpoint.length === 0) {
          throw new RangeError("reviseOrdered: endpoint keys must be non-empty target URLs");
        }
        if (this.orderedConfig !== undefined && !this.orderedConfig.endpoints.has(endpoint)) {
          throw new RangeError(
            `reviseOrdered: endpoint ${JSON.stringify(endpoint)} is not configured for ordered delivery — enabling it requires a restart`
          );
        }
        assertValidMaxHeadOfLineHoldMs(
          epPatch.maxHeadOfLineHoldMs,
          `reviseOrdered.endpoints[${JSON.stringify(endpoint)}]`
        );
        endpointBounds.set(endpoint, epPatch.maxHeadOfLineHoldMs);
      }
    }
    if (globalBound === undefined && endpointBounds.size === 0) {
      throw new RangeError(
        "reviseOrdered: patch must set at least one maxHeadOfLineHoldMs"
      );
    }
    if (this.orderedConfig === undefined) {
      // WR-464: enable — the config and the tracker are built together
      // and assigned together, after all validation above, so an
      // illegal patch can never leave a half-built pair behind. The
      // tracker starts with empty lines and the default `Date.now`
      // clock; deliveries made before the enable are never
      // retroactively ordered.
      const endpoints = new Map<string, ResolvedOrderedEndpointConfig>();
      for (const [endpoint, bound] of endpointBounds) {
        endpoints.set(endpoint, { enabled: true, maxHeadOfLineHoldMs: bound });
      }
      const config: ResolvedOrderedConfig = { endpoints };
      if (globalBound !== undefined) {
        config.global = { enabled: true, maxHeadOfLineHoldMs: globalBound };
      }
      this.orderedConfig = config;
      this.orderedTracker = new OrderedTracker();
      return this.getOrderedConfig()!;
    }
    // The resolved config objects are plain and unfrozen: mutate the
    // bound in place so the next dispatch reads the new value.
    if (globalBound !== undefined) {
      this.orderedConfig.global!.maxHeadOfLineHoldMs = globalBound;
    }
    for (const [endpoint, bound] of endpointBounds) {
      this.orderedConfig.endpoints.get(endpoint)!.maxHeadOfLineHoldMs = bound;
    }
    return this.getOrderedConfig()!;
  }

  /**
   * WR-402: live-redirect the stale-endpoint auto-pause audit observer — the
   * queue-side setter behind
   * `RelayServer.reviseStalePauseAuditCallback`. The new callback takes
   * effect from the next auto-pause; pauses already reported are never
   * re-delivered, and the sweep interval, the `staleAfterDays`
   * judgement, the idle baseline, and the manual pause/resume semantics
   * are untouched — only the observation moves. `null` clears back to no
   * observer (the sweep and the auto-pause carry on and are still audited
   * as `endpoint_auto_paused` and counted in
   * `relay_endpoint_auto_pauses_total` — only the forwarding stops). A
   * non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when stale-endpoint
   * auto-pause was never configured — the sweeper only ever exists with
   * `stalePause` in place, so enabling observation needs a restart.
   * Under `RelayServer` the field holds the server's audit closure, so
   * direct calls here would replace the audit wrapper; server users must
   * go through `RelayServer.reviseStalePauseAuditCallback`, which swaps
   * only the operator cell behind the audit closure.
   */
  reviseStalePauseAuditCallback(cb: ((event: StaleEndpointPausedEvent) => void) | null): void {
    if (!this.stalePauseConfigured()) {
      throw new Error(
        "reviseStalePauseAuditCallback: stalePause is not configured — enabling it requires a restart"
      );
    }
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseStalePauseAuditCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onStalePauseAudit) return;
    this.onStalePauseAudit = next;
  }

  /**
   * WR-403: live-redirect the dry-run delivery observer — the
   * queue-side setter behind
   * `RelayServer.reviseDryRunDeliveryCallback`. The new callback takes
   * effect from the next drill result; results already reported are
   * never re-delivered, and the canned status classification, the canned
   * delay, and the retry rhythm are untouched — only the observation
   * moves. `null` clears back to no observer (drills keep running and
   * are still audited with `dry_run: true` and counted in
   * `relay_dry_run_deliveries_total` — only the forwarding stops). A
   * non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. There is no must-restart gate: drill
   * configs are installed and removed at runtime
   * (`setEndpointDryRun` / `POST /endpoints/dry-run`), so a revision
   * succeeds even with zero drills configured. Under `RelayServer` the
   * field holds the server's audit closure, so direct calls here would
   * replace the audit wrapper; server users must go through
   * `RelayServer.reviseDryRunDeliveryCallback`, which swaps only the
   * operator cell behind the audit closure.
   */
  reviseDryRunDeliveryCallback(cb: ((event: DryRunDeliveryEvent) => void) | null): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseDryRunDeliveryCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onDryRunDelivery) return;
    this.onDryRunDelivery = next;
  }

  /**
   * WR-404: live-redirect the probe audit observer — the queue-side
   * setter behind `RelayServer.reviseProbeAuditCallback`. The new
   * callback takes effect from the next probe round; results already
   * reported are never re-delivered, and the probe cadence, the
   * endpoint list, the counters, and the circuit-breaker feed are
   * untouched — only the observation moves. `null` clears back to no
   * observer (rounds carry on and are still audited as `probe_failed`
   * / `probe_recovered` and counted in `relay_probe_total` /
   * `relay_probe_consecutive_failures` — only the forwarding stops).
   * A non-function value throws `RangeError` and the live callback is
   * untouched; replacing with the same reference (or clearing when
   * already unset) is a no-op. Throws `Error` when probing was never
   * configured — enable probing first via `reviseProbeEndpoints()`
   * (WR-466). The same channel also
   * carries `probe_endpoints_revised` (WR-356), so a list revision
   * after this one reports to the new callback too. Under
   * `RelayServer` the prober holds the server's audit closure, so
   * direct calls here would replace the audit wrapper; server users
   * must go through `RelayServer.reviseProbeAuditCallback`, which
   * swaps only the operator cell behind the audit closure.
   */
  reviseProbeAuditCallback(cb: ((event: ProbeAuditEvent) => void) | null): void {
    const prober = this.prober;
    if (prober === undefined) {
      throw new Error(
        "reviseProbeAuditCallback: downstream probing is not configured — enabling it requires a restart: " +
          "the prober is created at startup and a running relay cannot start probing new endpoints without one"
      );
    }
    prober.reviseAuditCallback(cb);
  }

  /**
   * WR-406: live-redirect the starvation-guard activation observer — the
   * queue-side setter behind
   * `RelayServer.reviseStarvationGuardAuditCallback`. The new callback
   * takes effect from the next activation episode; activations already
   * reported are never re-delivered, and the minNormalShare, the turn
   * allocation, and the `guardActive` flip logic are untouched — only
   * the observation moves. `null` clears back to no observer (the guard
   * keeps pacing and is still audited as `starvation_guard_activated`
   * and counted in `relay_starvation_guard_activations` — only the
   * forwarding stops). A non-function value throws `RangeError` and the
   * live callback is untouched; replacing with the same reference (or
   * clearing when already unset) is a no-op. There is no must-restart
   * gate: the LaneScheduler is built unconditionally (minNormalShare
   * defaults to 0.2), so a revision succeeds even with zero callbacks
   * configured. Under `RelayServer` the field holds the server's audit
   * closure, so direct calls here would replace the audit wrapper;
   * server users must go through
   * `RelayServer.reviseStarvationGuardAuditCallback`, which swaps only
   * the operator cell behind the audit closure.
   */
  reviseStarvationGuardAuditCallback(
    cb: ((event: StarvationGuardAuditEvent) => void) | null
  ): void {
    if (cb !== null && typeof cb !== "function") {
      throw new RangeError(
        "reviseStarvationGuardAuditCallback: handler must be a function or null"
      );
    }
    const next = cb ?? undefined;
    if (next === this.onStarvationGuardAudit) return;
    this.onStarvationGuardAudit = next;
  }

  /**
   * WR-319: the live effective circuit-breaker thresholds for every
   * endpoint the tenant's breaker knows about — endpoints carrying a
   * runtime override plus endpoints it has observed (tripped or not),
   * so an endpoint that was revised but never tripped still lists.
   * Unlike `getCircuitStats` (which only lists endpoints with an
   * observed record and carries state, not thresholds), this lists
   * every configured-breaker endpoint with its full live thresholds
   * and override flag. Empty when the feature is disabled or the
   * tenant's breaker has seen nothing yet. Read-only: unlike the
   * getter above it never creates the tenant's breaker instance.
   */
  getCircuitBreakers(
    tenant?: string
  ): Array<{ endpoint: string } & { thresholds: ResolvedCircuitThresholds; overridden: boolean }> {
    const breaker = this.breakers.get(tenantInstanceKey(tenant));
    if (breaker === undefined) return [];
    const seen = new Set<string>();
    const rows: Array<{ endpoint: string } & { thresholds: ResolvedCircuitThresholds; overridden: boolean }> = [];
    const add = (endpoint: string): void => {
      if (seen.has(endpoint)) return;
      seen.add(endpoint);
      rows.push({
        endpoint,
        thresholds: breaker.thresholdsFor(endpoint),
        overridden: breaker.hasEndpointOverride(endpoint),
      });
    };
    for (const endpoint of breaker.configuredEndpoints()) add(endpoint);
    for (const row of breaker.stats()) add(row.endpoint);
    return rows;
  }

  /**
   * WR-331: revise one endpoint's live half-open probe knobs at
   * runtime — the queue-side setter behind
   * `RelayServer.reviseEndpointCircuitProbe`. The patch merges over
   * the endpoint's live effective probe values and the merged result
   * is validated as a unit by the module setter — an illegal patch
   * (or an empty patch) throws `RangeError` and the live probe
   * values are left completely intact. Returns `false` when the
   * circuit breaker was never configured (enabling it needs a
   * restart); the server turns that into the canonical "must
   * restart" `Error`.
   */
  setEndpointCircuitProbe(
    endpoint: string,
    patch: CircuitProbeRevision,
    tenant?: string
  ): boolean {
    const breaker = this.breakerFor(tenant);
    if (breaker === undefined) return false;
    breaker.setEndpointProbe(endpoint, patch);
    return true;
  }

  /**
   * WR-331: the live effective half-open probe knobs for one
   * endpoint — constructor defaults merged with any runtime
   * override — plus whether the endpoint carries a probe override.
   * `undefined` when the circuit breaker was never configured.
   * Reads the live module values, so a runtime revision is visible
   * immediately. Never touches the threshold override.
   */
  getEndpointCircuitProbe(
    endpoint: string,
    tenant?: string
  ): { probe: ResolvedCircuitProbe; overridden: boolean } | undefined {
    const breaker = this.breakerFor(tenant);
    if (breaker === undefined) return undefined;
    return {
      probe: breaker.probeFor(endpoint),
      overridden: breaker.hasEndpointProbeOverride(endpoint),
    };
  }

  /**
   * WR-331: the live effective half-open probe knobs for every
   * endpoint the tenant's breaker knows about — endpoints carrying
   * a probe override plus endpoints it has observed (tripped or
   * not), so an endpoint revised but never tripped still lists.
   * Empty when the feature is disabled or the tenant's breaker has
   * seen nothing yet. Read-only: unlike the getter above it never
   * creates the tenant's breaker instance.
   */
  getCircuitProbes(
    tenant?: string
  ): Array<{ endpoint: string } & { probe: ResolvedCircuitProbe; overridden: boolean }> {
    const breaker = this.breakers.get(tenantInstanceKey(tenant));
    if (breaker === undefined) return [];
    const seen = new Set<string>();
    const rows: Array<{ endpoint: string } & { probe: ResolvedCircuitProbe; overridden: boolean }> = [];
    const add = (endpoint: string): void => {
      if (seen.has(endpoint)) return;
      seen.add(endpoint);
      rows.push({
        endpoint,
        probe: breaker.probeFor(endpoint),
        overridden: breaker.hasEndpointProbeOverride(endpoint),
      });
    };
    for (const endpoint of breaker.configuredProbeEndpoints()) add(endpoint);
    for (const row of breaker.stats()) add(row.endpoint);
    return rows;
  }

  /**
   * WR-199: currently dependency-blocked dependents. One row per
   * blocked (tenant, endpoint) with the dependency blocking it and
   * cumulative parked/transition counters. Empty when the dependency
   * graph is unconfigured or nothing is blocked.
   */
  getEndpointDependencyStats(): EndpointDependencyStats[] {
    const out: EndpointDependencyStats[] = [];
    for (const [scopeKey, blockedBy] of this.dependencyBlockedBy) {
      const { tenant, endpoint } = splitTenantScopeKey(scopeKey);
      out.push({
        endpoint,
        ...(tenant === undefined ? {} : { tenant }),
        blockedBy,
        parked: this.dependencyParkedBy.get(scopeKey) ?? 0,
        transitions: this.dependencyTransitionsBy.get(scopeKey) ?? 0,
      });
    }
    return out;
  }

  /**
   * WR-39: per-endpoint failover state (`activeTarget`, `targets`,
   * `switches`, `consecutiveFailures`). Empty when failover is not
   * configured.
   */
  getFailoverStats(): FailoverEndpointStats[] {
    return this.failover?.stats() ?? [];
  }

  /**
   * WR-684: cumulative failover switch counters — one row per
   * (endpoint, from, to) edge that has actually switched, in
   * first-seen order. This is the row source `renderMetrics()`
   * renders as `relay_failover_switches_total{endpoint,from,to}`.
   * Unlike {@link getFailoverStats} (the live activeTarget table with
   * its per-endpoint switch total), these rows keep the per-edge
   * split, so flapping between two targets — and which standby of
   * several actually takes traffic — stays visible after the fact.
   * The counts are cumulative since construction: a manual
   * `resetFailover` failback is its own (standby → primary) row, and
   * a `reviseFailover` threshold retune does not reset them. Empty
   * when failover is not configured or no switch has fired yet —
   * never `undefined`, so there is no unconfigured signal to 404 on
   * (the {@link getFailoverStats} convention). Endpoint, from, to,
   * and switches only — no failureThreshold/autoFailback/
   * failbackIntervalMs knobs and no payload; a pure read that fires
   * no switch or callback. Every row is a fresh copy, so mutating a
   * returned row moves nothing.
   */
  getFailoverSwitchStats(): FailoverMetricsInput[] {
    return [...this.failoverSwitchCounts.values()].map((row) => ({ ...row }));
  }

  /**
   * WR-214: per-endpoint canary rollout state (`candidate`, `state`,
   * `step`, `percent`, step budget counters, `candidateDispatched`).
   * Empty when canary rollout is not configured.
   */
  getCanaryStats(): CanaryRolloutEndpointStats[] {
    return this.canary?.stats() ?? [];
  }

  /**
   * WR-683: cumulative canary rollout transition counters — one row
   * per (endpoint, candidate, event) triple that has actually
   * transitioned, in first-seen order. This is the row source
   * `renderMetrics()` renders as
   * `relay_canary_rollout_events_total{endpoint,candidate,event}`.
   * Unlike {@link getCanaryStats} (the live state/step/percent table),
   * these counts are cumulative since construction: a
   * `reviseCanaryRollout` that restarts the experiment (fresh step
   * clock and budget) does not reset them. Empty when canary rollout
   * is not configured or no transition has fired yet — never
   * `undefined`, so there is no unconfigured signal to 404 on (the
   * {@link getCanaryStats} convention, unlike the per-endpoint
   * `getCanaryRollout` tuning read-back). Endpoint, candidate, event,
   * and count only — no steps/dwellMs/threshold knobs and no payload;
   * a pure read that fires no callback. Every row is a fresh copy, so
   * mutating a returned row moves nothing.
   */
  getCanaryEventStats(): CanaryRolloutMetricsInput[] {
    return [...this.canaryEventCounts.values()].map((row) => ({ ...row }));
  }

  /**
   * WR-351: revise one endpoint's live canary ramp tuning (partial —
   * omitted fields keep their live values). The new values govern the
   * next `resolveTarget()` (the new `steps[stepIndex]` coin flip) and
   * the next step advance (the new `dwellMs` and gates). A real change
   * is a new experiment: the step clock restarts and the step budget
   * counters are cleared, and `stepIndex` is clamped to the new ramp's
   * last step when the new `steps` is shorter. `candidateDispatched`
   * is cumulative and untouched; the candidate/primary targets never
   * change. An illegal patch throws `RangeError` and the live values
   * are untouched; an empty patch is a `RangeError`; revising to the
   * live values is a no-op that leaves the step clock and counters
   * alone. Throws `Error` when the endpoint has no canary rollout
   * config — enabling it needs a restart — or when the rollout is
   * already terminal (`promoted` / `rolled_back`). Returns the live
   * tuning snapshot.
   */
  reviseCanaryRollout(endpoint: string, patch: CanaryRolloutRevision): CanaryRolloutEndpointTuning {
    if (this.canary === undefined || this.canary.config(endpoint) === undefined) {
      throw new Error(
        `reviseCanaryRollout: canary rollout is not configured for endpoint ${JSON.stringify(endpoint)} — enabling it requires a restart`
      );
    }
    return this.canary.retune(endpoint, patch);
  }

  /**
   * WR-351: one endpoint's live canary ramp tuning. `undefined` when
   * the endpoint has no canary rollout config. Reads the live values,
   * so a runtime revision is visible immediately.
   */
  getCanaryRollout(endpoint: string): CanaryRolloutEndpointTuning | undefined {
    return this.canary?.config(endpoint);
  }

  /**
   * WR-39: manually return `endpoint` to its primary target (clears a
   * pending failback canary and the failure count). Returns false when
   * the endpoint has no failover config. A switch that actually moves
   * traffic is audited as `failover_switched` with reason `"manual"`.
   */
  resetFailover(endpoint: string): boolean {
    return this.failover?.resetFailover(endpoint) ?? false;
  }

  /**
   * WR-349: revise one endpoint's live failover thresholds (partial —
   * omitted fields keep their live values). The new values govern the
   * next `resolveTarget()` call; in-flight deliveries keep the target
   * they were dispatched with. An illegal patch throws `RangeError`
   * and the live values are untouched; an empty patch is a
   * `RangeError`. Throws `Error` when the endpoint has no failover
   * config — enabling it needs a restart. Returns the live config.
   * Thresholds are per logical endpoint: three targets on one endpoint
   * share the same three values, and revising one endpoint never
   * touches another.
   */
  reviseFailover(endpoint: string, patch: FailoverRevision): FailoverEndpointConfig {
    if (this.failover === undefined || this.failover.config(endpoint) === undefined) {
      throw new Error(
        `reviseFailover: failover is not configured for endpoint ${JSON.stringify(endpoint)} — enabling it requires a restart`
      );
    }
    return this.failover.retune(endpoint, patch);
  }

  /**
   * WR-349: one endpoint's live failover thresholds. `undefined` when
   * the endpoint has no failover config. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getFailoverConfig(endpoint: string): FailoverEndpointConfig | undefined {
    return this.failover?.config(endpoint);
  }

  /**
   * WR-66: per-endpoint weighted dispatch state — per-target
   * `{ weight, effectiveWeight, dispatched, consecutiveFailures,
   * healthy }` in config order. Empty when weighted dispatch is not
   * configured.
   */
  getWeightedStats(): WeightedEndpointStats[] {
    return this.weighted?.stats() ?? [];
  }

  /**
   * Per-(tenant, endpoint) delivery-window counters (WR-52): `delayed` —
   * deliveries parked outside the endpoint's window until it opened —
   * plus the configured window spec and whether the window is open at
   * the injected clock's current time. Empty when the feature is disabled
   * or no attempt has been parked yet. Rows carry `tenant` only when set.
   */
  getDeliveryWindowStats(): DeliveryWindowStats[] {
    const rows: DeliveryWindowStats[] = [];
    for (const [tenantKey, inner] of this.deliveryWindowStats) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, delayed] of inner) {
        const spec = this.deliveryWindow?.specFor(endpoint);
        const timezone = this.deliveryWindow?.timezoneFor(endpoint);
        const hol = this.deliveryWindow?.holidayInfo(endpoint);
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          window: spec?.raw ?? "",
          ...(timezone === undefined ? {} : { timezone }),
          ...(hol?.region === undefined ? {} : { holidayRegion: hol.region }),
          ...(hol === undefined ? {} : { holidayStrategy: hol.strategy }),
          delayed,
          open: this.deliveryWindow?.isOpen(endpoint) ?? true,
        });
      }
    }
    return rows;
  }

  /**
   * WR-317: the live delivery-window snapshot for one endpoint (the
   * configured spec, plus the IANA zone for timezone windows). Reads the
   * live module values, so a runtime revision is visible immediately.
   * `undefined` when the feature is disabled or the endpoint has no
   * window.
   */
  getEndpointDeliveryWindow(endpoint: string): DeliveryWindowSnapshot | undefined {
    if (this.deliveryWindow === undefined) return undefined;
    const spec = this.deliveryWindow.specFor(endpoint);
    if (spec === undefined) return undefined;
    const timezone = this.deliveryWindow.timezoneFor(endpoint);
    return {
      endpoint,
      window: spec.raw,
      ...(timezone === undefined ? {} : { timezone }),
    };
  }

  /**
   * WR-317: the live delivery window for every configured endpoint (UTC
   * and timezone alike, in first-configured order), each with whether it
   * is open at the injected clock's current time. Unlike
   * `getDeliveryWindowStats` (which only lists endpoints with a park
   * record), this lists every configured endpoint — including ones whose
   * window has never parked a delivery.
   */
  getDeliveryWindows(): DeliveryWindowListEntry[] {
    if (this.deliveryWindow === undefined) return [];
    return this.deliveryWindow.endpoints().map((endpoint) => {
      const spec = this.deliveryWindow!.specFor(endpoint)!;
      const timezone = this.deliveryWindow!.timezoneFor(endpoint);
      return {
        endpoint,
        window: spec.raw,
        ...(timezone === undefined ? {} : { timezone }),
        open: this.deliveryWindow!.isOpen(endpoint),
      };
    });
  }

  /**
   * WR-52: set (or replace) the delivery window for one endpoint at
   * runtime — the same hot-reload convention as the other per-endpoint
   * overrides. An invalid spec or a non-string/empty endpoint throws
   * `RangeError` and leaves the current window intact. Returns `false`
   * when the delivery-window feature is disabled.
   */
  setEndpointDeliveryWindow(endpoint: string, spec: string): boolean {
    if (this.deliveryWindow === undefined) return false;
    this.deliveryWindow.setEndpointWindow(endpoint, spec);
    return true;
  }

  /**
   * WR-126: set (or replace) the timezone-aware delivery window for one
   * endpoint at runtime — the same hot-reload convention as the UTC
   * window above. An invalid window/timezone throws `RangeError` and
   * leaves the current window intact; an endpoint with a UTC window
   * throws (mutual exclusion — delete it first). Returns `false` when
   * the delivery-window feature is disabled.
   */
  setEndpointTzDeliveryWindow(endpoint: string, window: string, timezone: string): boolean {
    if (this.deliveryWindow === undefined) return false;
    this.deliveryWindow.setEndpointTzWindow(endpoint, window, timezone);
    return true;
  }

  /**
   * WR-52: remove the delivery window for one endpoint at runtime — it
   * becomes always deliverable. Removes a UTC or a timezone window
   * alike. Returns `false` when the feature is disabled or no window was
   * configured.
   */
  deleteEndpointDeliveryWindow(endpoint: string): boolean {
    return this.deliveryWindow?.deleteEndpointWindow(endpoint) ?? false;
  }

  /**
   * WR-208: set (or replace) the holiday calendar for one endpoint at
   * runtime — the same hot-reload convention as the other per-endpoint
   * overrides. An invalid config or an endpoint with no window throws
   * `RangeError` and leaves the current calendar intact. Returns `false`
   * when the delivery-window feature is disabled.
   */
  setEndpointDeliveryHolidays(endpoint: string, cfg: HolidayCalendarConfig): boolean {
    if (this.deliveryWindow === undefined) return false;
    this.deliveryWindow.setEndpointHolidays(endpoint, cfg);
    return true;
  }

  /**
   * WR-208: remove the holiday calendar for one endpoint at runtime.
   * Returns `false` when the delivery-window feature is disabled or no
   * calendar was configured.
   */
  deleteEndpointDeliveryHolidays(endpoint: string): boolean {
    return this.deliveryWindow?.deleteEndpointHolidays(endpoint) ?? false;
  }

  /**
   * WR-318: the live holiday-calendar snapshot for one endpoint.
   * Reads the live module values, so a runtime revision is visible
   * immediately. `undefined` when the feature is disabled or the
   * endpoint has no calendar.
   */
  getEndpointDeliveryHolidays(endpoint: string): HolidayCalendarSnapshot | undefined {
    if (this.deliveryWindow === undefined) return undefined;
    return this.deliveryWindow.holidayInfo(endpoint);
  }

  /**
   * WR-318: the live holiday calendar for every endpoint that has one,
   * in first-configured order. Unlike `getDeliveryWindowStats` (which
   * only lists endpoints with a park record and only carries the
   * region/strategy), this lists every calendar-configured endpoint —
   * including ones whose window has never parked a delivery — with the
   * full snapshot (dates and explicit `holidayWindow` included).
   */
  getDeliveryHolidays(): Array<{ endpoint: string } & HolidayCalendarSnapshot> {
    if (this.deliveryWindow === undefined) return [];
    const rows: Array<{ endpoint: string } & HolidayCalendarSnapshot> = [];
    for (const endpoint of this.deliveryWindow.endpoints()) {
      const info = this.deliveryWindow.holidayInfo(endpoint);
      if (info !== undefined) rows.push({ endpoint, ...info });
    }
    return rows;
  }

  /**
   * WR-127: per-endpoint one-shot maintenance-window observability: each
   * endpoint with at least one parked attempt reports its live windows,
   * park count, and whether a window is parking it at the injected
   * clock's current time. Empty when the feature is disabled or no
   * attempt has been parked yet.
   */
  getMaintenanceWindows(): MaintenanceWindowStats[] {
    const rows: MaintenanceWindowStats[] = [];
    for (const [tenantKey, inner] of this.maintenanceWindowStats) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, delayed] of inner) {
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          windows: (this.maintenanceWindow?.windowsFor(endpoint) ?? []).map((w) => ({
            start: w.start,
            end: w.end,
          })),
          delayed,
          parked: this.maintenanceWindow?.isParked(endpoint) ?? false,
        });
      }
    }
    return rows;
  }

  /**
   * WR-127: add one one-shot maintenance window for an endpoint at
   * runtime (the queue-level twin of the operator
   * `POST /maintenance/windows`). Invalid input throws `RangeError` and
   * leaves the current table intact; overlapping windows merge. Returns
   * `null` when the maintenance-window feature is disabled.
   */
  addMaintenanceWindow(
    endpoint: string,
    start: string,
    end: string
  ): { start: string; end: string; startMs: number; endMs: number } | null {
    if (this.maintenanceWindow === undefined) return null;
    return this.maintenanceWindow.addWindow(endpoint, start, end);
  }

  /**
   * WR-127: remove every one-shot maintenance window for an endpoint at
   * runtime. Returns `false` when the feature is disabled or the
   * endpoint had no windows.
   */
  clearMaintenanceWindows(endpoint: string): boolean {
    return this.maintenanceWindow?.clearEndpoint(endpoint) ?? false;
  }

  /**
   * WR-696: counted twin of {@link clearMaintenanceWindows} (the
   * queue-level twin of the operator `POST /maintenance/windows/clear`).
   * The boolean form conflates "feature disabled" with "endpoint had no
   * windows"; this form keeps them apart — `null` when the
   * maintenance-window feature is disabled, otherwise the number of
   * live windows removed for the endpoint (0 when it had none).
   */
  clearMaintenanceWindowsCounted(endpoint: string): number | null {
    if (this.maintenanceWindow === undefined) return null;
    return this.maintenanceWindow.clearEndpointCounted(endpoint);
  }

  /**
   * WR-316: revise one one-shot maintenance window for an endpoint at
   * runtime (the queue-level twin of the operator `PATCH
   * /maintenance/windows`). The window is addressed by its stored
   * (start, end); at least one of `newStart`/`newEnd` must be given.
   * No match or an illegal patch throws `RangeError` and leaves the
   * live table intact; a revision that overlaps a neighbour merges.
   * Returns `null` when the maintenance-window feature is disabled.
   */
  reviseMaintenanceWindow(
    endpoint: string,
    key: { start: string; end: string },
    patch: { newStart?: string; newEnd?: string }
  ): { start: string; end: string; startMs: number; endMs: number } | null {
    if (this.maintenanceWindow === undefined) return null;
    return this.maintenanceWindow.reviseWindow(endpoint, key, patch);
  }

  /**
   * WR-316: delete exactly one one-shot maintenance window for an
   * endpoint at runtime (the queue-level twin of the operator `DELETE
   * /maintenance/windows`). Returns `false` when the endpoint had no
   * such window, and `null` when the maintenance-window feature is
   * disabled.
   */
  cancelMaintenanceWindow(
    endpoint: string,
    key: { start: string; end: string }
  ): boolean | null {
    if (this.maintenanceWindow === undefined) return null;
    return this.maintenanceWindow.cancelWindow(endpoint, key);
  }

  /** Attempts parked because the endpoint's circuit was open. */
  circuitBlockedCount(): number {
    return this.circuitBlocked;
  }

  /**
   * WR-685: cumulative circuit-parked attempts — one row per
   * (tenant, endpoint) pair that has actually parked, each
   * `{ endpoint, tenant?, blocked }` (`tenant` only when set, the
   * {@link getCircuitStats} row shape), in first-seen order. The
   * rows always sum to {@link circuitBlockedCount}: both counters
   * increment at the same site, when `shouldAllow` refuses an
   * attempt (circuit open, or half-open with its probe slot busy)
   * and the attempt parks without consuming retry budget. Unlike
   * {@link getCircuitStats} (the live breaker state table), these
   * rows keep the parked volume after the fact, so how much traffic
   * a downstream outage held back — and which tenant bore it — stays
   * visible once the circuit closes again. The counts are cumulative
   * since construction: recovery, re-trips, and threshold retunes
   * never reset them. Empty when the breaker is not configured or
   * nothing has parked yet — never `undefined`, so there is no
   * unconfigured signal to 404 on (the {@link getCircuitStats}
   * convention). Endpoint, tenant, and blocked only — no
   * failureThreshold/cooldownMs/half-open knobs and no payload; a
   * pure read that parks, probes, and fires nothing. Every row is a
   * fresh copy, so mutating a returned row moves nothing.
   */
  getCircuitBlockedStats(): CircuitBlockedStats[] {
    return [...this.circuitBlockedBy.values()].map((row) => ({ ...row }));
  }

  /**
   * Pause deliveries to `endpoint` (WR-50 operator switch).
   *
   * From this point on, deliveries to the endpoint are parked: queued
   * items stay queued (attempt counts untouched), no delivery attempt is
   * scheduled, no retry budget is consumed, the circuit breaker is not
   * touched, and nothing moves to dead-letter. Newly accepted events for
   * the endpoint park as well. Armed backoff timers are disarmed and
   * re-parked with their remaining delay; a delivery already in flight
   * is *not* cancelled — it settles normally.
   *
   * The endpoint does not need to be known: pausing a never-seen endpoint
   * is allowed and pre-emptive — any future delivery to it parks
   * immediately (useful to hold a downstream before a deploy). Pause is
   * keyed by the logical `targetUrl` and applies across tenants.
   *
   * Idempotent: pausing an already-paused endpoint is a no-op returning
   * `false` (no duplicate audit event). Returns `true` on a real
   * transition. An empty/non-string endpoint throws `RangeError`.
   *
   * `detail.cause` marks who initiated the pause: `"manual"` (default)
   * for operator/API/library calls, `"auto"` for the WR-100
   * stale-endpoint sweep. The mechanics are identical either way; the
   * cause only reaches `onEndpointPaused` so the audit event can
   * distinguish them (`endpoint_paused` vs `endpoint_auto_paused`).
   */
  pauseEndpoint(endpoint: string, detail?: { cause?: EndpointPauseCause }): boolean {
    assertValidPauseEndpoint(endpoint, "pauseEndpoint");
    if (this.pausedEndpoints.has(endpoint)) return false;
    this.pausedEndpoints.add(endpoint);
    // Disarm armed backoff timers and park them with their remaining
    // delay. Items without an armed timer are either inside `deliver()`
    // — they park themselves at the pause checks there — or the queue
    // is stopped, in which case `start()` parks everything pause-aware.
    // (A delivery already past the pause checks keeps its attempt: the
    // pause holds future scheduling, it never cancels in-flight work.)
    for (const [id, t] of this.timers) {
      const entry = this.queue.get(id);
      if (entry === undefined || entry.targetUrl !== endpoint) continue;
      this.clearTimer(t.handle);
      this.timers.delete(id);
      // A backoff interrupted mid-window resumes with its *remaining*
      // delay, not a restarted one.
      this.parked.set(id, this.armedNextAt.get(id) ?? Date.now());
      this.armedNextAt.delete(id);
    }
    this.onEndpointPaused?.({ endpoint, cause: detail?.cause ?? "manual" });
    return true;
  }

  /**
   * Resume deliveries to `endpoint` (WR-50 operator switch). Parked items
   * automatically resume scheduling with their remaining delays and
   * their original attempt counts — the pause froze their lifecycle, it
   * did not reset it.
   *
   * WR-100: a real resume transition also restarts the endpoint's idle
   * clock — the operator's attention means the endpoint is not stale.
   *
   * Idempotent: resuming a non-paused endpoint is a no-op returning
   * `false`. Returns `true` on a real transition. An empty/non-string
   * endpoint throws `RangeError`.
   */
  resumeEndpoint(endpoint: string): boolean {
    assertValidPauseEndpoint(endpoint, "resumeEndpoint");
    if (!this.pausedEndpoints.delete(endpoint)) return false;
    // WR-100: resume restarts the idle clock — firstSeen becomes now,
    // wiping any pre-pause staleness, so a just-resumed endpoint gets a
    // fresh full threshold window.
    this.resetEndpointIdleClock(endpoint);
    const now = Date.now();
    for (const [id, nextAt] of this.parked) {
      const entry = this.queue.get(id);
      if (entry === undefined || entry.targetUrl !== endpoint) {
        // Settled (or another endpoint's) while parked: drop the stale record.
        if (entry === undefined) this.parked.delete(id);
        continue;
      }
      this.parked.delete(id);
      if (this.running) {
        this.schedule(id, Math.max(0, nextAt - now));
      }
      // Stopped: `start()` schedules every queued item, so nothing to do.
    }
    this.onEndpointResumed?.({ endpoint });
    return true;
  }

  /** Currently paused endpoints, in pause order. Empty when nothing is paused. */
  getPausedEndpoints(): string[] {
    return [...this.pausedEndpoints];
  }

  /** True when `endpoint` is currently paused (WR-50). */
  isEndpointPaused(endpoint: string): boolean {
    return this.pausedEndpoints.has(endpoint);
  }

  /**
   * WR-150: operator re-enable for an auto-disabled endpoint. Clears the
   * disable gate and resets the endpoint's failure streak (the operator's
   * attention is a fresh start — like the WR-100 resume restarting the
   * idle clock). Queued deliveries dispatch normally again; the next
   * failure starts a new streak.
   *
   * Orthogonal to pause/resume: re-enabling does not touch the pause
   * set, and resuming a pause does not clear a disable. Idempotent:
   * enabling a non-disabled endpoint is a no-op returning `false`.
   * Returns `true` on a real transition. An empty/non-string endpoint
   * throws `RangeError`.
   */
  enableEndpoint(endpoint: string): boolean {
    assertValidPauseEndpoint(endpoint, "enableEndpoint");
    const tracker = this.autoDisable;
    if (tracker === undefined || !tracker.enable(endpoint)) return false;
    this.onEndpointEnabled?.({ endpoint });
    return true;
  }

  /** True when `endpoint` is currently auto-disabled (WR-150). */
  isEndpointDisabled(endpoint: string): boolean {
    return this.autoDisable?.isDisabled(endpoint) ?? false;
  }

  /**
   * WR-150: per-endpoint auto-disable observability snapshot (operator
   * metadata only — no payloads). Empty when the `endpointAutoDisable`
   * option was never configured.
   */
  getEndpointDisableStats(): EndpointDisableStatsRow[] {
    return this.autoDisable?.getStats() ?? [];
  }

  /**
   * WR-415: the live auto-disable configuration (`failureThreshold` /
   * `windowMs`), or `undefined` when the `endpointAutoDisable` option
   * was never configured. A snapshot — mutating the returned object
   * never moves the tracker — so the server can audit a revision with
   * the previous and current values.
   */
  getEndpointAutoDisableConfig(): EndpointAutoDisableRevision | undefined {
    return this.autoDisable?.config();
  }

  /**
   * WR-153: per-endpoint queue-depth snapshot (operator metadata only —
   * no payloads). One row per endpoint with at least one live queued
   * delivery, in first-seen order; endpoints with no alert configured
   * report their depth with no threshold. Empty when nothing is
   * queued — the health summary stays quiet for an idle relay.
   */
  getQueueDepthStats(): QueueDepthStatsRow[] {
    const seen = new Set<string>();
    const rows: QueueDepthStatsRow[] = [];
    for (const inner of this.pendingByEndpoint.values()) {
      for (const endpoint of inner.keys()) {
        if (seen.has(endpoint)) continue;
        seen.add(endpoint);
        const depth = this.queueDepthFor(endpoint);
        const threshold = this.queueDepthAlert?.thresholdFor(endpoint);
        rows.push({
          endpoint,
          depth,
          ...(threshold === undefined ? {} : { threshold }),
          breached: threshold !== undefined && depth >= threshold,
        });
      }
    }
    return rows;
  }

  /**
   * WR-681: cumulative queue-depth breach episodes — one row per
   * endpoint that has actually breached its configured threshold, in
   * first-seen order. `undefined` when queue-depth alerting was
   * never configured (the {@link queueDepthAlertConfigured} signal),
   * while a configured queue with no breach yet reads as `[]`.
   * Unlike {@link getQueueDepthStats}, which only carries endpoints
   * with a live queued delivery, these rows survive the backlog
   * draining, so an endpoint that breached and recovered stays
   * visible. This is the row source `renderMetrics()` renders as
   * `relay_queue_depth_breach_total{endpoint}`. Endpoint and count
   * only — no threshold config and no payload; a pure read that
   * triggers no depth evaluation or callback.
   */
  getQueueDepthBreachStats(): QueueDepthBreachMetricsInput[] | undefined {
    if (!this.queueDepthAlertConfigured()) return undefined;
    return [...this.queueDepthBreachCounts]
      .filter(([, breaches]) => breaches > 0)
      .map(([endpoint, breaches]) => ({ endpoint, breaches }));
  }

  /**
   * WR-151: OTel tracing stats. `{ enabled: false, ... }` when the
   * `otelTracing` option was never configured.
   */
  getOtelTracingStats(): OtelTracingStats {
    return (
      this.otelTracer?.stats() ?? {
        enabled: false,
        liveTraces: 0,
        buffered: 0,
        dropped: 0,
        exportedSpans: 0,
      }
    );
  }

  /**
   * WR-145: install or replace one endpoint's drill config at runtime
   * (the WR-32 convention — immediate effect, no restart). `undefined`
   * removes the config (drill off). Validates before applying — an
   * illegal config throws `RangeError` and the live config is left
   * intact. Returns the normalized config, or `undefined` when removed.
   */
  setEndpointDryRun(
    endpoint: string,
    config: EndpointDryRunConfig | undefined
  ): NormalizedDryRunConfig | undefined {
    if (typeof endpoint !== "string" || endpoint.length === 0) {
      throw new RangeError("setEndpointDryRun: endpoint must be a non-empty string");
    }
    if (config === undefined) {
      this.dryRunConfigs.delete(endpoint);
      return undefined;
    }
    assertValidEndpointDryRunConfig(endpoint, config);
    const normalized = normalizeEndpointDryRunConfig(config);
    this.dryRunConfigs.set(endpoint, normalized);
    return normalized;
  }

  /** The drill config for `endpoint`, or `undefined` when drills are off. */
  getEndpointDryRun(endpoint: string): NormalizedDryRunConfig | undefined {
    return this.dryRunConfigs.get(endpoint);
  }

  /** Every endpoint with a drill config installed. */
  dryRunEndpoints(): string[] {
    return [...this.dryRunConfigs.keys()];
  }

  /** Drill outcome counters per endpoint (operator introspection). */
  getDryRunStats(): Array<{
    endpoint: string;
    tenant?: string;
    delivered: number;
    retried: number;
    exhausted: number;
    failed: number;
  }> {
    const rows: Array<{
      endpoint: string;
      tenant?: string;
      delivered: number;
      retried: number;
      exhausted: number;
      failed: number;
    }> = [];
    for (const [tenantKey, inner] of this.dryRunCounters) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, counts] of inner) {
        rows.push({
          endpoint,
          ...(tenant === undefined ? {} : { tenant }),
          delivered: counts.get("delivered") ?? 0,
          retried: counts.get("retrying") ?? 0,
          exhausted: counts.get("exhausted") ?? 0,
          failed: counts.get("failed") ?? 0,
        });
      }
    }
    return rows;
  }

  /**
   * WR-64: the sweeper's owner contract — all state mutations stay in
   * this queue; the sweeper only decides *which* entries are expired
   * and calls back to remove/audit them. Shared by construction and
   * the WR-449 runtime enable so both paths wire the identical owner.
   */
  private retentionOwner(): DeadLetterRetentionOwner {
    return {
      listEntries: () => this.deadLetter,
      removeEntry: (id) => this.removeDeadLetterEntry(id),
      isClaimedByReplay: (id) => this.isClaimedByReplay(id),
      onPurged: (event) => this.onDeadLetterPurged?.(event),
    };
  }

  /**
   * WR-100: the sweeper's owner contract — all state mutations stay in
   * this queue; the sweeper only decides *which* endpoints are stale
   * and calls back to pause them. Shared by construction and the
   * WR-445 runtime enable so both paths wire the identical owner.
   */
  private stalePauseOwner(): StalePauseOwner {
    return {
      knownEndpoints: () => [...this.endpointActivity.keys()],
      idleBaselineMs: (endpoint) => {
        const a = this.endpointActivity.get(endpoint);
        return a === undefined ? undefined : (a.lastSuccessAt ?? a.firstSeenAt);
      },
      pendingCount: (endpoint) => this.pendingForEndpoint(endpoint),
      isPaused: (endpoint) => this.pausedEndpoints.has(endpoint),
      autoPauseStale: (endpoint, idleMs) => this.autoPauseStaleEndpoint(endpoint, idleMs),
    };
  }

  /**
   * WR-100: stamp an endpoint's first sighting (set-if-absent). Called
   * from `enqueueNow` — the single choke point where items enter the
   * queue — and from the durable-journal recovery path. No-op when
   * stale-endpoint auto-pause is disabled.
   */
  private recordEndpointSeen(endpoint: string): void {
    if (!this.stalePauseEnabled) return;
    if (!this.endpointActivity.has(endpoint)) {
      this.endpointActivity.set(endpoint, { firstSeenAt: this.stalePauseNow() });
    }
  }

  /**
   * WR-100: stamp a genuinely successful delivery (`delivered` only —
   * semantic/validator rejections and non-retryable 4xx outcomes are
   * not success, per WR-30, so they leave the baseline untouched).
   * No-op when the feature is disabled.
   */
  private recordEndpointSuccess(endpoint: string): void {
    if (!this.stalePauseEnabled) return;
    const at = this.stalePauseNow();
    const a = this.endpointActivity.get(endpoint);
    if (a === undefined) this.endpointActivity.set(endpoint, { firstSeenAt: at, lastSuccessAt: at });
    else a.lastSuccessAt = at;
  }

  /**
   * WR-100: restart an endpoint's idle clock (firstSeen becomes now).
   * Called on a real `resumeEndpoint` transition — the operator's
   * attention means the endpoint is not stale.
   */
  private resetEndpointIdleClock(endpoint: string): void {
    if (!this.stalePauseEnabled) return;
    this.endpointActivity.set(endpoint, { firstSeenAt: this.stalePauseNow() });
  }

  /**
   * WR-100: pending (not-yet-terminal) delivery count for one logical
   * endpoint, across all tenants: queued/retrying items
   * (`pendingByEndpoint`), batch-window-buffered items (WR-09), and
   * deliver_at-parked items (WR-57). A stale endpoint with any of these
   * outstanding is never auto-paused.
   */
  private pendingForEndpoint(endpoint: string): number {
    let n = 0;
    for (const inner of this.pendingByEndpoint.values()) {
      n += inner.get(endpoint) ?? 0;
    }
    n += this.batcher?.bufferedCount(endpoint) ?? 0;
    for (const s of this.scheduler.list()) {
      if (s.targetUrl === endpoint) n += 1;
    }
    return n;
  }

  /**
   * WR-100: the sweeper's transition for a stale endpoint. Rides the
   * exact WR-50 `pauseEndpoint` mechanics (cause `"auto"`), then counts
   * it and fires `onStalePauseAudit` with the composed
   * `endpoint_auto_paused` event. Returns the event on a real
   * transition, `undefined` when the endpoint was already paused (a
   * manual hold wins — never re-processed, never re-audited).
   */
  private autoPauseStaleEndpoint(endpoint: string, idleMs: number): StaleEndpointPausedEvent | undefined {
    if (!this.pauseEndpoint(endpoint, { cause: "auto" })) return undefined;
    this.autoPauseCounts.set(endpoint, (this.autoPauseCounts.get(endpoint) ?? 0) + 1);
    const activity = this.endpointActivity.get(endpoint);
    const event: StaleEndpointPausedEvent = {
      event: "endpoint_auto_paused",
      endpoint,
      idleDays: Math.floor(idleMs / MS_PER_DAY),
      staleAfterDays: this.stalePauser?.staleAfterDays() ?? 0,
      ...(activity?.lastSuccessAt !== undefined
        ? { lastSuccessfulDeliveryAt: new Date(activity.lastSuccessAt).toISOString() }
        : {}),
      at: new Date(this.stalePauseNow()).toISOString(),
    };
    this.onStalePauseAudit?.(event);
    return event;
  }

  /**
   * Park `id` instead of arming a retry timer: record its absolute
   * next-dispatch time so `resumeEndpoint` can continue the original
   * backoff window. Any armed timer must already be cleared by the
   * caller (`pauseEndpoint` disarms; `schedule()` clears-then-parks).
   */
  private park(id: string, delayMs: number): void {
    this.parked.set(id, Date.now() + Math.max(0, delayMs));
  }

  /**
   * Per-(tenant, endpoint) quota counters (`delayed`). Empty when the quota
   * is disabled or no attempt has been delayed yet. Rows carry `tenant`
   * only when set.
   */
  getQuotaStats(): QuotaStats[] {
    const rows: QuotaStats[] = [];
    for (const [tenantKey, inner] of this.quotaStats) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const [endpoint, delayed] of inner) {
        rows.push(tenant === undefined ? { endpoint, delayed } : { endpoint, tenant, delayed });
      }
    }
    return rows;
  }

  /**
   * WR-137: set (or replace) a tenant's monthly delivery budget. Takes
   * effect immediately — a tenant already past the new allowance parks
   * its next dispatch. See
   * {@link TenantBudgetEnforcer.setTenantBudget} for validation
   * (`RangeError` on non-positive budgets; the current budget stays
   * intact).
   */
  setTenantBudget(tenantId: string, config: TenantBudgetConfig): void {
    this.budget.setTenantBudget(tenantId, config);
  }

  /**
   * WR-137: drop a tenant's monthly delivery budget — the tenant falls
   * back to unlimited. Never throws for unknown tenants.
   */
  clearTenantBudget(tenantId: string): void {
    this.budget.clearTenantBudget(tenantId);
  }

  /**
   * WR-137: one row per tenant with a configured budget — the current
   * UTC month, counted deliveries, the allowance, the over flag, and
   * the cumulative budget-parked reschedules (`delayed`). Empty when no
   * tenant carries a budget.
   */
  getTenantBudgetStats(): TenantBudgetStats[] {
    return this.budget.snapshot().map((row) => ({
      ...row,
      delayed: this.budgetDelayed.get(row.tenant) ?? 0,
    }));
  }

  /**
   * WR-362: revise one tenant's live monthly delivery budget — the
   * queue-side setter behind `RelayServer.reviseTenantBudget`. The
   * enforcer is always constructed, so there is no "not configured"
   * branch (unlike `reviseTenantRetryBudget`): revising a tenant
   * from unlimited works like any other. Check order: tenant id,
   * then budget, then apply — an illegal tenant id
   * (`TypeError`/`RangeError`) or budget (`RangeError`) leaves the
   * live budget completely untouched. Revising to the tenant's
   * current allowance is a silent no-op. The next dispatch judges
   * by the new allowance — a tenant already past the tightened
   * allowance parks its next dispatch, a loosened tenant's next
   * dispatch goes out at once; a dispatch already parked keeps its
   * month-boundary re-arm (never released early), in-flight
   * attempts are unaffected, and the counted `used` is never
   * recomputed (the month rollover alone zeroes it, re-arming the
   * `budget_exceeded` audit under the new allowance). Other tenants
   * and the global / endpoint / tenant retry budgets (WR-38 /
   * WR-314 / WR-326 / WR-327) are untouched. `tenant` omitted
   * revises the default tenant (`"default"`). Returns the live
   * snapshot (`previous` = the allowance before the revision —
   * `undefined` on a first revision).
   */
  reviseTenantBudget(
    tenant: string | undefined,
    deliveriesPerMonth: number
  ): TenantBudgetSnapshot {
    const key = tenant ?? DEFAULT_TENANT;
    const previous = this.budget.budgetFor(key);
    if (previous === deliveriesPerMonth) {
      // Same-value revision: a no-op that does not even touch the
      // row's last-active stamp.
      return { tenant: key, deliveriesPerMonth: previous, previous, overridden: true };
    }
    // Validate-then-apply inside the enforcer: an illegal tenant id
    // or budget throws and the live budget is left completely intact.
    this.budget.setTenantBudget(key, { deliveriesPerMonth });
    return { tenant: key, deliveriesPerMonth, previous, overridden: true };
  }

  /**
   * WR-362: the live monthly delivery budget for one tenant — the
   * configured allowance, or `undefined` when the tenant is
   * unlimited. Read-only: unlike the setter it never creates a row,
   * so a read cannot conjure state. Reads the live value, so a
   * runtime revision is visible immediately. `tenant` omitted reads
   * the default tenant (`"default"`).
   */
  getTenantBudget(tenant?: string): TenantBudgetSnapshot | undefined {
    const key = tenant ?? DEFAULT_TENANT;
    const budget = this.budget.budgetFor(key);
    if (budget === undefined) return undefined;
    return { tenant: key, deliveriesPerMonth: budget, previous: budget, overridden: true };
  }

  /**
   * WR-362: drop one tenant's monthly delivery budget so it falls
   * back to unlimited. Returns `false` when the tenant carried no
   * budget (including a malformed tenant id, which never throws
   * here); `true` when a budget was removed.
   */
  removeTenantBudget(tenant: string): boolean {
    if (this.budget.budgetFor(tenant) === undefined) return false;
    this.budget.clearTenantBudget(tenant);
    return true;
  }

  /**
   * WR-97: intake-time admission check for `reject-429` mode. Returns
   * `undefined` when per-tenant rate limiting is disabled or in `queue`
   * mode — the caller then admits unconditionally. Otherwise consumes
   * one token for (`tenant`, `endpoint`) and returns the verdict; a
   * denial means the caller answers 429 with `retry-after`. The token is
   * consumed at admission, so the dispatch path never re-checks in this
   * mode: one delivery, one token.
   */
  admitTenantDelivery(
    tenant: string | undefined,
    endpoint: string
  ): TenantRateLimitVerdict | undefined {
    const limiter = this.tenantRateLimiter;
    if (limiter === undefined || limiter.mode() !== "reject-429") return undefined;
    return limiter.take(tenant, endpoint);
  }

  /**
   * WR-97: record one rate-limit decision in OTLP as a `rate_limited`
   * event (WR-83). No-op when OTLP export is off. Never throws — export
   * must never break the admission or delivery path.
   */
  recordTenantRateLimitedEvent(input: {
    eventId: string;
    traceId: string;
    tenant?: string;
    endpoint: string;
    retryAfterMs: number;
  }): void {
    const exporter = this.otlpExporter;
    if (exporter === undefined) return;
    try {
      exporter.record({
        eventType: "rate_limited",
        eventId: input.eventId,
        traceId: input.traceId,
        endpoint: input.endpoint,
        ...(input.tenant === undefined ? {} : { tenant: input.tenant }),
        retryAfterMs: input.retryAfterMs,
      });
    } catch {
      // Unreachable by contract (`record()` never throws) — the delivery
      // path must never see an export throw.
    }
  }

  /**
   * WR-97: per-(tenant, endpoint) outbound rate-limit state — one row
   * per scope that has taken at least once, in first-seen order, with
   * the cumulative denial count (`limited`) and the override-resolved
   * `burst` / `refillPerSecond`. `undefined` when the feature is
   * disabled. Rows carry `tenant` only when set.
   */
  getTenantRateLimitStats(): TenantRateLimitStats[] | undefined {
    return this.tenantRateLimiter?.stats();
  }

  /**
   * WR-329: revise the live tenant-level outbound rate-limit defaults
   * (`burst` / `refillPerSecond` / `mode`, partial — omitted fields
   * keep their live values). The next `take()` / `admitTenantDelivery()`
   * judges by the new values; deliveries already rescheduled keep
   * their original schedule, and in-flight attempts are unaffected.
   * Tightening clamps every live bucket's unspent balance to the new
   * burst at once; widening never tops a bucket up. An illegal patch
   * throws `RangeError` and the live values are untouched; an empty
   * patch is a `RangeError`; revising to the live values is a no-op.
   * Endpoint overrides are untouched by a defaults revision (they
   * still win per field); `mode` switches only affect calls after
   * the switch. Returns the live snapshot.
   *
   * WR-463: when the limit was never configured, the same call
   * *enables* it instead of throwing — but unlike the revise path,
   * both knobs are required: there is no construction default to
   * fall back on, so an empty patch, a single-field patch, or a
   * non-object patch throws `RangeError` and the queue stays
   * unconfigured (and can still be enabled afterwards). `mode`
   * defaults to `"queue"`; explicit `"reject-429"` is allowed. The
   * values pass through the same construction gates as
   * `new TenantRateLimiter`, so an illegal value throws `RangeError`
   * before anything is assigned — no half-built limiter is left
   * behind. The fresh limiter starts with an empty bucket table: a
   * new scope starts with a full bucket, so the first burst after
   * the enable is available immediately, and deliveries made before
   * the enable are never retroactively charged. Endpoints are always
   * empty at enable — overrides are added afterwards via
   * `reviseTenantRateLimitEndpoint`. The next `take()` /
   * `admitTenantDelivery()` judges by the new limiter; deliveries
   * already rescheduled keep their original schedule. No
   * persistence: a restart returns to unconfigured — the enable is
   * live-only. Once enabled, later calls revise per WR-329. The
   * queue itself holds no audit log — the server audits the enable
   * as `tenant_rate_limit_revised` (`previous: null`, `current` the
   * three values).
   */
  reviseTenantRateLimit(patch: TenantRateLimitRevision): TenantRateLimitSnapshot {
    const limiter = this.tenantRateLimiter;
    if (limiter === undefined) {
      // WR-463: enable — both knobs are required (no construction
      // default exists for either), validated before anything is
      // assigned so an illegal patch leaves the queue unconfigured.
      // The constructor re-validates the values through the same
      // gates and throws before the field is assigned, so a bad
      // patch can never leave a half-built limiter behind.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `reviseTenantRateLimit: patch must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (patch.burst === undefined || patch.refillPerSecond === undefined) {
        throw new RangeError(
          "reviseTenantRateLimit: enabling the tenant rate limit requires both burst and refillPerSecond — an empty or single-field patch cannot enable it"
        );
      }
      // WR-463: the live-created limiter follows the queue's injectable
      // clock (defaults to `Date.now`), so the enable path is
      // deterministic under test — mirroring `enableLatency`'s `now`
      // forwarding and `OutboundRateLimiter`'s. Without it the limiter
      // always ran on the real clock here, and a >1ms gap between two
      // back-to-back admissions under load reported retryAfterMs 999
      // instead of 1000 (CI 2026-12-05: 999 !== 1000).
      this.tenantRateLimiter = new TenantRateLimiter({
        burst: patch.burst,
        refillPerSecond: patch.refillPerSecond,
        mode: patch.mode,
        now: this.scheduledNow,
      });
      return this.tenantRateLimiter.current();
    }
    return limiter.retune(patch);
  }

  /**
   * WR-329: revise one endpoint's live rate-limit override
   * (partial — each set field wins over the tenant-level default for
   * that endpoint only; unset fields keep falling back to the *live*
   * defaults). An endpoint without an override gets one; the next
   * `take()` for that endpoint judges by the new effective values.
   * Other endpoints and the defaults are untouched. An illegal patch
   * or endpoint throws `RangeError` and the live values are untouched;
   * an empty patch is a `RangeError`; revising to the endpoint's
   * effective current values is a silent no-op that records no
   * override. Throws `Error` when the limit was never configured —
   * enabling it needs a restart. Returns the live snapshot.
   */
  reviseTenantRateLimitEndpoint(
    endpoint: string,
    patch: Partial<TenantRateLimitEndpointOverride>
  ): TenantRateLimitSnapshot {
    const limiter = this.tenantRateLimiter;
    if (limiter === undefined) {
      throw new Error(
        "reviseTenantRateLimitEndpoint: tenant rate limit is not configured — enabling it requires a restart: " +
          "the limiter is created at startup and a running relay cannot start capping without one"
      );
    }
    return limiter.retuneEndpoint(endpoint, patch);
  }

  /**
   * WR-329: drop one endpoint's rate-limit override so it falls back
   * to the live tenant-level defaults (its buckets, if any, are
   * settled and clamped in place). Returns `false` when the limit
   * was never configured or when the endpoint carried no override;
   * `true` when an override was removed. A malformed endpoint id
   * throws `RangeError` when the limit is configured.
   */
  removeTenantRateLimitEndpoint(endpoint: string): boolean {
    const limiter = this.tenantRateLimiter;
    if (limiter === undefined) return false;
    return limiter.removeEndpointOverride(endpoint);
  }

  /**
   * WR-329: live per-tenant outbound rate-limit snapshot — the
   * tenant-level defaults, mode, and endpoint overrides. `undefined`
   * when the limit was never configured. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getTenantRateLimit(): TenantRateLimitSnapshot | undefined {
    return this.tenantRateLimiter?.current();
  }

  /**
   * WR-154: per-endpoint outbound rate-limit state — one row per
   * endpoint that has taken at least once, in first-seen order, with
   * the cumulative denial count (`throttled`) and the configured
   * `refillRps` / `burst`. `undefined` when the feature is disabled.
   */
  getOutboundRateLimitStats(): OutboundRateLimitStats[] | undefined {
    return this.outboundRateLimiter?.stats();
  }

  /**
   * WR-330: revise the live per-endpoint outbound rate limit
   * (`refillRps` / `burst`, partial — omitted fields keep their live
   * values). The next `take()` judges by the new values; deliveries
   * already rescheduled keep their original schedule, and in-flight
   * attempts are unaffected. Tightening clamps every live bucket's
   * unspent balance to the new burst at once; widening never tops a
   * bucket up. An illegal patch throws `RangeError` and the live
   * values are untouched; an empty patch is a `RangeError`; revising
   * to the live values is a no-op. The one pair of values is shared
   * by all endpoints. Returns the live values.
   *
   * WR-462: when the limit was never configured, the same call
   * *enables* it instead of throwing — but unlike the revise path,
   * both knobs are required: there is no construction default to
   * fall back on, so an empty patch, a single-field patch, or a
   * non-object patch throws `RangeError` and the queue stays
   * unconfigured (and can still be enabled afterwards). The values
   * pass through the same construction gates as
   `new OutboundRateLimiter`, so an illegal value throws `RangeError`
   * before anything is assigned — no half-built limiter is left
   * behind. The fresh limiter starts with an empty bucket table: a
   * new endpoint starts with a full bucket, so the first burst after
   * the enable is available immediately, and deliveries made before
   * the enable are never retroactively charged — an endpoint hammered
   * before the enable is not back-charged. The next `take()` judges
   * by the new limiter; deliveries already rescheduled keep their
   * original schedule. No persistence: a restart returns to
   * unconfigured — the enable is live-only. Once enabled, later
   * calls revise per WR-330. The queue itself holds no audit log —
   * the server audits the enable as `outbound_rate_limit_revised`
   * (`previous: null`, `current` the two values).
   */
  reviseOutboundRateLimit(patch: OutboundRateLimitRevision): {
    refillRps: number;
    burst: number;
  } {
    const limiter = this.outboundRateLimiter;
    if (limiter === undefined) {
      // WR-462: enable — both knobs are required (no construction
      // default exists for either), validated before anything is
      // assigned so an illegal patch leaves the queue unconfigured.
      // The constructor re-validates the values through the same
      // gates and throws before the field is assigned, so a bad
      // patch can never leave a half-built limiter behind.
      if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
        throw new RangeError(
          `reviseOutboundRateLimit: patch must be an object, got ${JSON.stringify(patch)}`
        );
      }
      if (patch.refillRps === undefined || patch.burst === undefined) {
        throw new RangeError(
          "reviseOutboundRateLimit: enabling the outbound rate limit requires both refillRps and burst — an empty or single-field patch cannot enable it"
        );
      }
      this.outboundRateLimiter = new OutboundRateLimiter({
        refillRps: patch.refillRps,
        burst: patch.burst,
      });
      const installed = this.outboundRateLimiter;
      return { refillRps: installed.refillPerSecond(), burst: installed.burstSize() };
    }
    return limiter.retune(patch);
  }

  /**
   * WR-330: live per-endpoint outbound rate-limit values — the single
   * `refillRps` / `burst` pair shared by all endpoints. `undefined`
   * when the limit was never configured. Reads the live values, so a
   * runtime revision is visible immediately.
   */
  getOutboundRateLimit(): { refillRps: number; burst: number } | undefined {
    const limiter = this.outboundRateLimiter;
    if (limiter === undefined) return undefined;
    return { refillRps: limiter.refillPerSecond(), burst: limiter.burstSize() };
  }

  /**
   * WR-202: consistent-hash ring state — one row per endpoint with
   * consistent-hash routing configured, carrying the ring version and
   * cumulative migration count plus per-target dispatch / health
   * counters. Empty when consistent-hash routing is not configured.
   */
  getConsistentHashStats(): ConsistentHashEndpointStats[] {
    return this.consistentHash?.getConsistentHashStats() ?? [];
  }

  /**
   * WR-155: the receipt clock — the caller-supplied `now` when given,
   * otherwise the wall clock. The store stamps `at` with the same
   * source, so `at` and the `latencyMs` fallback always agree.
   */
  private receiptNow(): number {
    return this.deliveryReceiptOpts?.now?.() ?? Date.now();
  }

  /**
   * WR-155: record a terminal delivery's receipt, fire the matching
   * callback (error-isolated), and persist it. The single place receipts
   * are created, so the feature costs nothing when disabled.
   */
  private emitDeliveryReceipt(receipt: Omit<DeliveryReceipt, "at">): void {
    const store = this.deliveryReceipts;
    if (store === undefined) return;
    const stored = store.record(receipt);
    // WR-467: read the live observers — `reviseDeliveryReceiptCallbacks`
    // swaps these fields, never the record/journal path above.
    const cb =
      stored.outcome === "delivered" ? this.callerOnReceiptDelivered : this.callerOnReceiptFailed;
    if (cb === undefined) return;
    try {
      cb(stored);
    } catch {
      // A receipt callback must never break the delivery path.
    }
  }

  /**
   * WR-155: query the receipt log, newest first. `undefined` when
   * receipts are disabled.
   */
  getDeliveryReceipts(filter?: DeliveryReceiptFilter): DeliveryReceipt[] | undefined {
    return this.deliveryReceipts?.query(filter);
  }

  /**
   * WR-467: the live delivery-receipt observers, or `undefined` when
   * receipts are disabled. The server reads this before and after a
   * revision to audit presence (`set` / `cleared`) without ever
   * recording a function body. The returned object is a fresh
   * snapshot — mutating it never moves the live observers.
   */
  getDeliveryReceiptCallbacks(): DeliveryReceiptCallbacks | undefined {
    if (this.deliveryReceipts === undefined) return undefined;
    return {
      onDelivered: this.callerOnReceiptDelivered,
      onFailed: this.callerOnReceiptFailed,
    };
  }

  /**
   * WR-468: the live delivery-receipt ring bound, or `undefined`
   * when receipts are disabled. The server reads this before and
   * after a revision to audit the numeric `previous` / `current`
   * without ever touching the ring.
   */
  getDeliveryReceiptMaxEntries(): number | undefined {
    return this.deliveryReceipts?.getMaxEntries();
  }

  /**
   * WR-469: the live delivery-receipt journal directory, or
   * `undefined` when receipts are disabled or no journal was
   * configured. The server reads this before and after a revision
   * to audit the directory strings as `previous` / `current`.
   */
  getDeliveryReceiptJournalDir(): string | undefined {
    return this.deliveryReceipts?.getJournalDir();
  }

  /**
   * WR-653: the delivery-receipt store counters (`stored` ring size,
   * cumulative `dropped` evictions, `journalEnabled`), or `undefined`
   * when receipts are disabled. A fresh object per call — mutating it
   * never moves the store, and reading never resets `dropped`.
   */
  getDeliveryReceiptStats(): DeliveryReceiptStats | undefined {
    return this.deliveryReceipts?.stats();
  }

  /**
   * WR-155: export the receipt log as JSONL. `undefined` when receipts
   * are disabled.
   */
  exportDeliveryReceipts(): string | undefined {
    return this.deliveryReceipts?.exportJsonl();
  }

  /**
   * WR-38/WR-125/WR-200: take one retry-budget token for
   * `logicalEndpoint` / `tenant`. The per-endpoint override bucket
   * (WR-125), when configured, gates first; then the per-tenant bucket
   * (WR-200), when configured; the global budget (WR-38), when
   * configured, is always the final gate. A park at an earlier gate
   * never consumes a later gate's token — the retry is not scheduled,
   * so no downstream token may be consumed for it. The caller must have
   * checked that at least one budget is configured. Never throws.
   */
  private gateRetryBudget(
    logicalEndpoint: string,
    tenant: string | undefined
  ):
    | { ok: true }
    | { ok: false; scope: "endpoint" | "global" | "tenant"; waitMs: number } {
    const endpointBudget = this.retryBudgetEndpoints.get(logicalEndpoint);
    if (endpointBudget !== undefined && !endpointBudget.take()) {
      // The endpoint's own budget is exhausted: park on its refill
      // horizon without touching the tenant or global buckets.
      return { ok: false, scope: "endpoint", waitMs: endpointBudget.msUntilToken() };
    }
    const tenantBudget = this.tenantRetryBudget;
    if (tenantBudget !== undefined && !tenantBudget.take(tenant)) {
      // The tenant's own budget is exhausted: park on its refill
      // horizon without touching the global bucket — a storm in one
      // tenant parks only that tenant's retries.
      return { ok: false, scope: "tenant", waitMs: tenantBudget.msUntilToken(tenant) };
    }
    const global = this.retryBudget;
    if (global !== undefined && !global.take()) {
      return { ok: false, scope: "global", waitMs: global.msUntilToken() };
    }
    return { ok: true };
  }

  /**
   * Retry budget (WR-38/WR-125) snapshot. `undefined` when the budget is
   * disabled; otherwise the configured per-minute budget, the number of
   * retries parked because the budget was exhausted, and — when
   * per-endpoint overrides are configured — one row per overridden
   * endpoint with its own budget, park count, and remaining tokens.
   */
  getRetryBudgetStats(): RetryBudgetStats | undefined {
    if (this.retryBudget === undefined) return undefined;
    const rows: RetryBudgetEndpointStats[] = [];
    for (const [endpoint, budget] of this.retryBudgetEndpoints) {
      rows.push({
        endpoint,
        retriesPerMinute: budget.limit(),
        depleted: this.retryBudgetDepletedByEndpoint.get(endpoint) ?? 0,
        remainingTokens: budget.remaining(),
      });
    }
    return {
      retriesPerMinute: this.retryBudget.limit(),
      depleted: this.retryBudgetDepleted,
      ...(rows.length > 0 ? { endpoints: rows } : {}),
    };
  }

  /**
   * WR-200: per-tenant retry-budget snapshot. `undefined` when the
   * per-tenant budget is disabled; otherwise the configured default
   * per-minute budget and one row per tenant that actually had a retry
   * parked (activity-gated).
   */
  getTenantRetryBudgetStats(): TenantRetryBudgetStats | undefined {
    if (this.tenantRetryBudget === undefined) return undefined;
    const rows: TenantRetryBudgetTenantStats[] = [];
    for (const [tenantKey, depleted] of this.tenantRetryBudgetDepletedByTenant) {
      if (depleted <= 0) continue;
      const tenant = tenantKey === "" ? undefined : tenantKey;
      rows.push({
        ...(tenant === undefined ? {} : { tenant }),
        retriesPerMinute: this.tenantRetryBudget.limitFor(tenant),
        depleted,
      });
    }
    return {
      defaultRetriesPerMinute: this.tenantRetryBudget.defaultLimit(),
      tenants: rows,
    };
  }

  /**
   * WR-59: per-(tenant, endpoint) adaptive backoff state — the current
   * backoff base each endpoint's recent outcomes have earned. `undefined`
   * when adaptive backoff is disabled. Rows carry `tenant` only when set.
   * Endpoints with no recorded outcomes are absent: they use the resting
   * base (`baseDelayMs`, hot-reload aware).
   */
  getAdaptiveBackoffStats(): AdaptiveBackoffEndpointStats[] | undefined {
    if (this.adaptiveBackoffOpts === undefined) return undefined;
    const rows: AdaptiveBackoffEndpointStats[] = [];
    for (const [tenantKey, controller] of this.adaptiveBackoffs) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of controller.stats()) {
        rows.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return rows;
  }

  /**
   * WR-708: manually reset one (tenant, endpoint) adaptive backoff
   * base back to the resting base — the queue-side action behind
   * `POST /adaptive-backoff/reset`. Returns the base before and
   * after the reset, or `undefined` when adaptive backoff is not
   * configured (the HTTP layer answers 404). The reset itself is
   * the controller's `reset(endpoint)`: the adapted base and both
   * outcome streaks are forgotten, so the next retry wait is
   * computed from the resting base (`baseDelayMs`, read live)
   * immediately instead of after enough successful deliveries
   * halve a failure-heated base back down, and fresh outcomes
   * count from zero streaks. A never-seen endpoint is a no-op
   * returning `previousBaseMs === baseMs === resting base`: no
   * record is created (the stats table gains no row), so probing
   * the reset surface cannot conjure controller state or
   * enumerate endpoints. Only the named endpoint moves — no
   * all-endpoints reset, and the adaptive max-delay cap, circuit
   * state and cumulative counters are untouched; the four knobs
   * stay programmatic via `reviseAdaptiveBackoff`.
   */
  resetAdaptiveBackoff(
    endpoint: string,
    tenant?: string
  ): { previousBaseMs: number; baseMs: number } | undefined {
    const controller = this.adaptiveBackoffFor(tenant);
    if (controller === undefined) return undefined;
    const previousBaseMs = controller.baseFor(endpoint);
    controller.reset(endpoint);
    return { previousBaseMs, baseMs: controller.baseFor(endpoint) };
  }

  /**
   * WR-94: per-(tenant, endpoint) adaptive concurrency state — the
   * current AIMD limit each endpoint's recent outcomes have earned.
   * `undefined` when adaptive concurrency is disabled. Rows carry
   * `tenant` only when set. Endpoints with no recorded outcomes are
   * absent: they use the initial limit (default = the fixed cap).
   */
  getAdaptiveConcurrencyStats(): AdaptiveConcurrencyEndpointStats[] | undefined {
    if (this.adaptiveConcurrencyOpts === undefined) return undefined;
    const rows: AdaptiveConcurrencyEndpointStats[] = [];
    for (const [tenantKey, controller] of this.adaptiveConcurrencies) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of controller.stats()) {
        rows.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return rows;
  }

  /**
   * WR-707: manually reset one (tenant, endpoint) adaptive
   * concurrency limit back to `initialLimit` — the queue-side action
   * behind `POST /adaptive-concurrency/reset`. Returns the limit
   * before and after the reset, or `undefined` when adaptive
   * concurrency is not configured (the HTTP layer answers 404). The
   * reset itself is the controller's `reset(endpoint)`: the adapted
   * limit and the partial outcome window are forgotten, so the next
   * dispatch gates on `initialLimit` again and fresh outcomes count
   * from an empty window instead of immediately re-shrinking on
   * pre-repair failures. A never-seen endpoint is a no-op returning
   * `previousLimit === limit === initialLimit`: no record is created
   * (the stats table gains no row), so probing the reset surface
   * cannot conjure controller state or enumerate endpoints. Only
   * the named endpoint moves — no all-endpoints reset, and the
   * slow-start ramp, circuit state and cumulative counters are
   * untouched; the seven AIMD knobs stay programmatic via
   * `reviseAdaptiveConcurrency`.
   */
  resetAdaptiveConcurrency(
    endpoint: string,
    tenant?: string
  ): { previousLimit: number; limit: number } | undefined {
    const controller = this.adaptiveConcurrencyFor(tenant);
    if (controller === undefined) return undefined;
    const previousLimit = controller.limitFor(endpoint);
    controller.reset(endpoint);
    return { previousLimit, limit: controller.limitFor(endpoint) };
  }

  /**
   * WR-148: per-(tenant, endpoint) slow-start ramp state — which
   * endpoints are mid-ramp and their current limits. `undefined` when
   * slow start is disabled. Endpoints with no ramp in progress are
   * absent: they run at the full limit. Rows carry `tenant` only when
   * set.
   */
  getSlowStartStats(): SlowStartEndpointStats[] | undefined {
    if (this.slowStartOpts === undefined) return undefined;
    const rows: SlowStartEndpointStats[] = [];
    for (const [tenantKey, controller] of this.slowStarts) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of controller.stats()) {
        rows.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return rows;
  }

  /**
   * WR-710: manually end one (tenant, endpoint) slow-start ramp —
   * the queue-side action behind `POST /slow-start/reset`. Returns
   * the ramp limit before and after the reset plus whether a ramp
   * was actually in progress, or `undefined` when slow start is not
   * configured (the HTTP layer answers 404). The reset itself is
   * the controller's `reset(endpoint)`: the ramp entry is forgotten,
   * so the endpoint runs at the full limit (`maxLimit`, folded into
   * the limiter's `min(fixed, adaptive, ramp)` on the next dispatch)
   * immediately instead of after enough successful deliveries climb
   * the curve to the ceiling. An unknown or not-ramping endpoint is
   * a no-op returning `previousLimit === limit === maxLimit` with
   * `wasRamping: false`: no ramp row is created (the stats table
   * gains no row), so probing the reset surface cannot conjure
   * controller state or enumerate endpoints. Only the named
   * endpoint moves — no all-endpoints reset, no force-ramp, and
   * the circuit state, adaptive concurrency limit and cumulative
   * counters are untouched; the three ramp knobs stay programmatic
   * via `reviseSlowStart`.
   */
  resetSlowStart(
    endpoint: string,
    tenant?: string
  ): { previousLimit: number; limit: number; wasRamping: boolean } | undefined {
    const controller = this.slowStartFor(tenant);
    if (controller === undefined) return undefined;
    const previousLimit = controller.limitFor(endpoint);
    const wasRamping = controller.ramping(endpoint);
    controller.reset(endpoint);
    return { previousLimit, limit: controller.limitFor(endpoint), wasRamping };
  }

  /**
   * WR-149: per-tenant replay-idempotency guard state — how many
   * (endpoint, payload) pairs are currently indexed and the oldest
   * record's timestamp. `undefined` when the guard is disabled. Guards
   * that never indexed a delivery are absent (activity-gated). Rows
   * carry `tenant` only when set.
   */
  getReplayIdempotencyStats(): ReplayIdempotencyStats[] | undefined {
    if (this.replayIdempotencyOpts === undefined) return undefined;
    const rows: ReplayIdempotencyStats[] = [];
    for (const [tenantKey, guard] of this.replayIdempotencyGuards) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      const row = guard.stats();
      if (row.trackedPairs === 0) continue;
      rows.push(tenant === undefined ? row : { ...row, tenant });
    }
    return rows;
  }

  /**
   * WR-713: manually drop one (tenant, endpoint)'s delivered-pair
   * index from the replay-idempotency guard — the queue-side
   * action behind `POST /replay-idempotency/reset`. For the
   * downstream-rebuilt-and-lost-its-processed-state (or endpoint
   * identity migrated) moment: instead of forcing every backed-up
   * dead-letter replay one by one (`force: true`, a
   * `replay_forced` audit line each), waiting out `windowMs`, or
   * restarting and dropping every tenant's index, forget just
   * this endpoint's records now and its dead letters replay
   * normally again. Returns how many pairs were cleared and how
   * many the tenant's guard still tracks, or `undefined` when
   * the guard is not configured (the HTTP layer answers 404).
   * The guard is looked up directly, never built: a tenant with
   * no guard yet, or an endpoint with no records, is a no-op
   * returning `clearedPairs: 0` that creates no guard and no
   * stats row, so probing the reset surface cannot conjure
   * state or enumerate tenants/endpoints (the WR-705 no-op
   * precedent). Only the named (tenant, endpoint) moves — no
   * all-endpoints or all-tenants clear (that would dismantle
   * the duplicate-delivery suppression wholesale), no per-pair
   * eviction, and the `force` override plus the
   * `replay_skipped_delivered` / `replay_forced` audit shapes
   * are untouched; the two knobs stay programmatic via
   * `reviseReplayIdempotency`. New successful deliveries
   * re-index immediately — the guard itself is never disabled.
   */
  resetReplayIdempotency(
    endpoint: string,
    tenant?: string
  ): { clearedPairs: number; trackedPairs: number } | undefined {
    if (this.replayIdempotencyOpts === undefined) return undefined;
    const guard = this.replayIdempotencyGuards.get(tenantInstanceKey(tenant));
    if (guard === undefined) return { clearedPairs: 0, trackedPairs: 0 };
    const before = guard.stats().trackedPairs;
    guard.reset(endpoint);
    const trackedPairs = guard.stats().trackedPairs;
    return { clearedPairs: before - trackedPairs, trackedPairs };
  }

  /**
   * WR-95: per-(tenant, endpoint) latency phase distributions (p50/p95
   * per measurable phase over the rolling window). `undefined` when
   * phase tracking is disabled. Rows carry `tenant` only when set.
   */
  getLatencyPhaseStats(): EndpointLatencyPhaseStats[] | undefined {
    if (this.latencyPhasesOpts === undefined) return undefined;
    const rows: EndpointLatencyPhaseStats[] = [];
    for (const [tenantKey, tracker] of this.latencyPhaseTrackers) {
      const tenant = tenantKey === "" ? undefined : tenantKey;
      for (const row of tracker.stats()) {
        rows.push(tenant === undefined ? row : { ...row, tenant });
      }
    }
    return rows;
  }

  /** Durable delivery queue (WR-49) snapshot. */
  getDurableQueueStats(): DurableQueueStats {
    return {
      enabled: this.durable !== undefined,
      ...(this.durableDir !== undefined ? { dir: this.durableDir } : {}),
      liveItems: this.queue.size,
      deadLetters: this.deadLetter.length,
      journalAppends: this.durable?.appends ?? 0,
      journalWriteErrors: this.durable?.errors ?? 0,
      restoredItems: this.durableRestoredItems,
      restoredDeadLetters: this.durableRestoredDeadLetters,
      skippedLines: this.durableSkippedLines,
    };
  }

  /**
   * Rewrite the journal down to live state when superseded lines have
   * piled up (amortized), or unconditionally with `force`. Builds the
   * live set from the in-memory queue, so items journaled after the last
   * recovery are never dropped.
   */
  private compactDurable(force = false): void {
    const d = this.durable;
    if (d === undefined || (!force && !d.shouldCompact)) return;
    const items: CompactItem[] = [];
    for (const entry of this.queue.values()) {
      const nextAt = this.durablePendingRetry.get(entry.id);
      items.push({
        id: entry.id,
        payload: entry.payload,
        targetUrl: entry.targetUrl,
        headers: entry.headers,
        priority: entry.priority,
        traceId: entry.traceId,
        tenantId: entry.tenantId,
        attempt: entry.attempt,
        // WR-98: the caller-propagated W3C trace context survives
        // compaction restarts, so post-restart retries keep propagating
        // the same trace instead of generating a new one.
        ...(entry.traceContext !== undefined ? { traceContext: entry.traceContext } : {}),
        // WR-76: the deadline clock survives compaction restarts.
        ...(entry.enqueuedAt !== undefined ? { enqueuedAt: entry.enqueuedAt } : {}),
        ...(nextAt !== undefined ? { nextAt } : {}),
      });
    }
    d.compact(items, [...this.deadLetter], force);
  }
}

/** Durable delivery queue (WR-49) snapshot; see `getDurableQueueStats`. */
export interface DurableQueueStats {
  enabled: boolean;
  dir?: string;
  liveItems: number;
  deadLetters: number;
  journalAppends: number;
  journalWriteErrors: number;
  restoredItems: number;
  restoredDeadLetters: number;
  skippedLines: number;
}
