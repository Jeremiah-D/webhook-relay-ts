/**
 * Downstream failure classification (see the `deliver()` failure path in
 * `src/retry.ts`).
 *
 * Not every failed delivery deserves a retry. A `400 Bad Request` means the
 * payload itself is poison — retrying it five times with exponential backoff
 * only burns the retry budget and delays the operator from seeing the real
 * problem in the dead-letter queue. A `503` or a DNS timeout is transient:
 * the normal backoff lane is exactly right for it.
 *
 * Classification rules (deliberately conservative — when in doubt, retry):
 *
 * - HTTP `4xx` **except** `408` and `429` → `"non_retryable"`: the item is
 *   dead-lettered immediately, without consuming further attempts. The
 *   endpoint's circuit breaker is *not* tripped — the downstream answered,
 *   it just said no — and a half-open probe is settled as a success.
 * - `408` (Request Timeout), `429` (Too Many Requests), every `5xx`, and
 *   anything that is not an HTTP response at all (DNS failures, timeouts,
 *   TLS errors, proxy failures) → `"retryable"`: the normal backoff lane.
 *   A `429` additionally honors the downstream's `Retry-After` header when
 *   present.
 * - a WR-115 `PayloadTransformError` → `"non_retryable"`: the wire
 *   request was never built (non-JSON payload under a configured
 *   transform), so no downstream verdict exists and retrying is futile.
 *   The item is dead-lettered immediately and audited as
 *   `transform_failed`.
 * - a WR-117 `OutboundSchemaViolationError` → `"non_retryable"`: the
 *   post-transform payload failed the endpoint's outbound JSON schema
 *   before the wire request was built, so no downstream verdict exists
 *   and retrying is futile. The item is dead-lettered immediately and
 *   audited as `schema_violation`.
 * - a WR-373 `OutboundSsrfBlockedError` → `"non_retryable"`: the
 *   outbound SSRF guard refused the lookup before connect (a resolved
 *   address was private), so no downstream verdict exists and retrying
 *   is futile — the next attempt would resolve the same private
 *   address. The item is dead-lettered immediately and audited as
 *   `outbound_ssrf_blocked`.
 * - a WR-374 `EgressResidencyBlockedError` → `"non_retryable"`: the
 *   egress residency gate refused the delivery before connect (a
 *   resolved address is in a country outside the tenant's allowlist,
 *   or unmapped by the operator-curated GeoIP table), so no downstream
 *   verdict exists and retrying is futile — the next attempt would
 *   resolve the same foreign address. The item is dead-lettered
 *   immediately and audited as `egress_residency_blocked`.
 * - a WR-118 `AssertionFailedError` → `"assertion_failed"`: the
 *   downstream answered inside the rule's status whitelist, but the
 *   response body failed the endpoint's declarative assertions. The
 *   item follows the normal retryable path — backoff, circuit
 *   breaker, retry budget — exactly like a transient downstream
 *   failure.
 * - a WR-168 `IntegrityMismatchError` → `"retryable"`: the downstream
 *   answered 2xx but its `Content-Digest` did not match the received
 *   body. The tamper may be transient (a flapping middlebox), so the
 *   item follows the normal backoff / circuit / budget lane and is
 *   audited as `integrity_mismatch`.
 * - a WR-169 `ResponseTooLargeError` → `"retryable"`: the downstream
 *   answered 2xx but its body ran past the endpoint's
 *   `maxResponseBytes`. A recovering downstream deserves another
 *   attempt, so the item follows the normal backoff / circuit / budget
 *   lane and is audited as `response_too_large`.
 *
 * Zero dependencies (`node:` only where the caller's clock is needed).
 */

import { PayloadTransformError } from "./transform.ts";
import { OutboundSchemaViolationError } from "./outbound-schema.ts";
import { SigV4SigningError } from "./sigv4.ts";
import { Rfc9421SigningError } from "./rfc9421.ts";
import { SqsSinkConfigError } from "./sqs-sink.ts";
import { KinesisSinkConfigError } from "./kinesis-sink.ts";
import { KafkaSinkConfigError } from "./kafka-sink.ts";
import { MqttSinkConfigError } from "./mqtt-sink.ts";
import { AmqpSinkConfigError } from "./amqp-sink.ts";
import { JetStreamSinkConfigError } from "./jetstream-sink.ts";
import { RedisSinkConfigError } from "./redis-sink.ts";
import { PubSubSinkConfigError } from "./pubsub-sink.ts";
import { ServiceBusSinkConfigError } from "./servicebus-sink.ts";
import { EventBridgeSinkConfigError } from "./eventbridge-sink.ts";
import { PulsarSinkConfigError } from "./pulsar-sink.ts";
import { SnsSinkConfigError } from "./sns-sink.ts";
import { EventHubsSinkConfigError } from "./eventhubs-sink.ts";
import { SlackSinkConfigError } from "./slack-sink.ts";
import { DingTalkSinkConfigError } from "./dingtalk-sink.ts";
import { FeishuSinkConfigError } from "./feishu-sink.ts";
import { TelegramSinkConfigError } from "./telegram-sink.ts";
import { DiscordSinkConfigError } from "./discord-sink.ts";
import { TeamsSinkConfigError } from "./teams-sink.ts";
import { WeComSinkConfigError } from "./wecom-sink.ts";
import { GoogleChatSinkConfigError } from "./google-chat-sink.ts";
import { MattermostSinkConfigError } from "./mattermost-sink.ts";
import { RocketChatSinkConfigError } from "./rocketchat-sink.ts";
import { NtfySinkConfigError } from "./ntfy-sink.ts";
import { GotifySinkConfigError } from "./gotify-sink.ts";
import { BarkSinkConfigError } from "./bark-sink.ts";
import { PushoverSinkConfigError } from "./pushover-sink.ts";
import { PushbulletSinkConfigError } from "./pushbullet-sink.ts";
import { MatrixSinkConfigError } from "./matrix-sink.ts";
import { TwilioSinkConfigError } from "./twilio-sink.ts";
import { PagerDutySinkConfigError } from "./pagerduty-sink.ts";
import { ZulipSinkConfigError } from "./zulip-sink.ts";
import { WebexSinkConfigError } from "./webex-sink.ts";
import { WhatsAppSinkConfigError } from "./whatsapp-sink.ts";
import { VonageSinkConfigError } from "./vonage-sink.ts";
import { SendGridSinkConfigError } from "./sendgrid-sink.ts";
import { ResendSinkConfigError } from "./resend-sink.ts";
import { PlivoSinkConfigError } from "./plivo-sink.ts";
import { MailgunSinkConfigError } from "./mailgun-sink.ts";
import { MessageBirdSinkConfigError } from "./messagebird-sink.ts";
import { SinchSinkConfigError } from "./sinch-sink.ts";
import { BandwidthSinkConfigError } from "./bandwidth-sink.ts";
import { PostmarkSinkConfigError } from "./postmark-sink.ts";
import { SparkPostSinkConfigError } from "./sparkpost-sink.ts";
import { MailjetSinkConfigError } from "./mailjet-sink.ts";
import { BrevoSinkConfigError } from "./brevo-sink.ts";
import { TelnyxSinkConfigError } from "./telnyx-sink.ts";
import { MandrillSinkConfigError } from "./mandrill-sink.ts";
import { ElasticEmailSinkConfigError } from "./elasticemail-sink.ts";
import { InfobipSinkConfigError } from "./infobip-sink.ts";
import { ClickSendSinkConfigError } from "./clicksend-sink.ts";
import { MailerSendSinkConfigError } from "./mailersend-sink.ts";
import { ZeptoMailSinkConfigError } from "./zeptomail-sink.ts";
import { Smtp2goSinkConfigError } from "./smtp2go-sink.ts";
import { TextMagicSinkConfigError } from "./textmagic-sink.ts";
import { MailtrapSinkConfigError } from "./mailtrap-sink.ts";
import { ClickatellSinkConfigError } from "./clickatell-sink.ts";
import { OneSignalSinkConfigError } from "./onesignal-sink.ts";
import { FcmSinkConfigError } from "./fcm-sink.ts";
import { ElksSinkConfigError } from "./46elks-sink.ts";
import { BrazeSinkConfigError } from "./braze-sink.ts";
import { CourierSinkConfigError } from "./courier-sink.ts";
import { ExpoSinkConfigError } from "./expo-sink.ts";
import { PushwooshSinkConfigError } from "./pushwoosh-sink.ts";
import { WonderPushSinkConfigError } from "./wonderpush-sink.ts";
import { TelesignSinkConfigError } from "./telesign-sink.ts";
import { AirshipSinkConfigError } from "./airship-sink.ts";
import { CleverTapSinkConfigError } from "./clevertap-sink.ts";
import { MoEngageSinkConfigError } from "./moengage-sink.ts";
import { CustomerIoSinkConfigError } from "./customerio-sink.ts";
import { IterableSinkConfigError } from "./iterable-sink.ts";
import { PusherBeamsSinkConfigError } from "./pusher-beams-sink.ts";
import { BatchSinkConfigError } from "./batch-sink.ts";
import { NovuSinkConfigError } from "./novu-sink.ts";
import { KnockSinkConfigError } from "./knock-sink.ts";
import { SuprSendSinkConfigError } from "./suprsend-sink.ts";
import { MagicBellSinkConfigError } from "./magicbell-sink.ts";
import { IntercomSinkConfigError } from "./intercom-sink.ts";
import { PushySinkConfigError } from "./pushy-sink.ts";
import { OpsgenieSinkConfigError } from "./opsgenie-sink.ts";
import { IlertSinkConfigError } from "./ilert-sink.ts";
import { ZendutySinkConfigError } from "./zenduty-sink.ts";
import { SquadcastSinkConfigError } from "./squadcast-sink.ts";
import { Signl4SinkConfigError } from "./signl4-sink.ts";
import { GrafanaOnCallSinkConfigError } from "./grafana-oncall-sink.ts";
import { SpikeSinkConfigError } from "./spike-sink.ts";
import { SplunkOnCallSinkConfigError } from "./splunk-oncall-sink.ts";
import { PagerTreeSinkConfigError } from "./pagertree-sink.ts";
import { XMattersSinkConfigError } from "./xmatters-sink.ts";
import { AlertOpsSinkConfigError } from "./alertops-sink.ts";
import { EmailSinkConfigError } from "./email-sink.ts";
import { DigestAuthError } from "./digest-auth.ts";
import { CredentialSecretUnavailableError } from "./outbound-credentials.ts";
import { AssertionFailedError } from "./response-assertions.ts";
import { IntegrityMismatchError } from "./response-integrity.ts";
import { ResponseTooLargeError } from "./response-limit.ts";
import { OutboundSsrfBlockedError } from "./outbound-ssrf-guard.ts";
import { EgressResidencyBlockedError } from "./egress-residency.ts";

/**
 * How a delivery failure should be treated by the retry queue.
 *
 * - `"retryable"`: schedule another attempt (backoff, or the downstream's
 *   `Retry-After` when one was supplied).
 * - `"non_retryable"`: the payload is poison — dead-letter immediately,
 *   without burning more of the retry budget.
 * - `"head_of_line_timeout"`: not a downstream verdict at all — the item
 *   held the head of an ordered-delivery line (WR-113) longer than
 *   `maxHeadOfLineHoldMs` and was parked into the dead-letter list so the
 *   line could advance. Never silently dropped.
 * - `"assertion_failed"`: the downstream answered inside the endpoint's
 *   WR-118 status whitelist, but the response body failed the endpoint's
 *   declarative assertions. Retryable — follows the normal backoff lane,
 *   counts as a failure for the WR-10 breaker, and honors the retry
 *   budget.
 * - `"endpoint_disabled"`: the endpoint is auto-disabled (WR-150) — the
 *   delivery was dead-lettered *without an attempt*. Never a downstream
 *   verdict; only an operator re-enable clears the gate.
 */
export type FailureClass = "retryable" | "non_retryable" | "head_of_line_timeout" | "assertion_failed" | "endpoint_disabled";

/**
 * Structured delivery failure for a non-2xx downstream HTTP response.
 * Thrown by the default sender (`createDefaultSender` in `src/server.ts`)
 * so the retry queue can classify without parsing error message strings.
 * Custom senders may throw it too (or any error with a numeric
 * `statusCode` field — `classifyFailure` duck-types it).
 */
export class HttpDeliveryError extends Error {
  /** The downstream HTTP status code (e.g. 400, 429, 503). */
  readonly statusCode: number;
  /**
   * Milliseconds the downstream asked us to wait before the next attempt,
   * parsed from its `Retry-After` header. Present only when the header was
   * present and parseable.
   */
  readonly retryAfterMs?: number;
  /**
   * WR-484: the raw `Location` header of a 3xx response, when the
   * downstream sent one. Carried so the sender's redirect loop can
   * resolve the hop target without re-reading the response; ignored by
   * the failure classifier (only `statusCode` / `retryAfterMs` classify).
   * Absent on non-3xx responses and on responses without a `Location`.
   */
  readonly location?: string;
  /**
   * WR-680: the raw `WWW-Authenticate` header of a 401 response, when
   * the downstream sent one (multiple header lines joined with
   * `", "`). Carried so the sender's Digest-auth loop can answer the
   * challenge without re-reading the response; ignored by the failure
   * classifier (only `statusCode` / `retryAfterMs` classify). Absent
   * on responses without the header. A challenge carries no credential
   * material — realm/nonce/qop only — so it is safe to surface.
   */
  readonly wwwAuthenticate?: string;

  constructor(
    statusCode: number,
    retryAfterMs?: number,
    location?: string,
    wwwAuthenticate?: string
  ) {
    // Keep the historical message shape so existing log greps and
    // message-matching tests keep working.
    super(`Forward failed with status ${statusCode}`);
    this.name = "HttpDeliveryError";
    this.statusCode = statusCode;
    if (retryAfterMs !== undefined) {
      this.retryAfterMs = retryAfterMs;
    }
    if (location !== undefined) {
      this.location = location;
    }
    if (wwwAuthenticate !== undefined) {
      this.wwwAuthenticate = wwwAuthenticate;
    }
  }
}

/**
 * Parse a `Retry-After` header value into milliseconds.
 *
 * Accepts both RFC 9110 forms: delay-seconds (`"120"` → 120000) and an
 * HTTP-date (`"Wed, 21 Oct 2026 07:28:00 GMT"` → ms until that instant,
 * clamped at 0). Returns `undefined` when the value is missing,
 * unparseable, or already in the past — in which case the normal backoff
 * applies instead of a bogus wait.
 */
export function parseRetryAfterMs(
  value: string | string[] | undefined,
  nowMs: () => number = Date.now
): number | undefined {
  const raw = Array.isArray(value) ? value[0] : value;
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (trimmed === "") return undefined;
  // Delay-seconds: a non-negative integer. (Fractional values are not
  // valid per the RFC; parseInt would silently accept "1.5", so require
  // the whole token to be digits.)
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isSafeInteger(seconds)) return undefined;
    return seconds * 1000;
  }
  // HTTP-date.
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return undefined;
  const wait = at - nowMs();
  return wait > 0 ? wait : undefined;
}

/** A classified delivery failure. */
export interface ClassifiedFailure {
  /**
   * How the failure is treated: `"retryable"` (another attempt may be
   * scheduled, including `"assertion_failed"` assertion failures),
   * `"non_retryable"` (the payload is poison — dead-letter immediately),
   * `"head_of_line_timeout"` (WR-113 line parking — dead-letter, never
   * silently dropped), `"assertion_failed"` (WR-118: the downstream
   * answered inside the status whitelist but the body failed the
   * endpoint's declarative assertions; handled exactly like
   * `"retryable"` — normal backoff lane, breaker, budget), or
   * `"endpoint_disabled"` (WR-150: the endpoint is auto-disabled, so the
   * delivery was dead-lettered without an attempt — never a downstream
   * verdict).
   */
  failureClass: FailureClass;
  /** Downstream HTTP status, when the failure was an HTTP response. */
  statusCode?: number;
  /**
   * Downstream-requested wait before the next attempt (ms), when a
   * parseable `Retry-After` was present. Only meaningful for
   * `"retryable"` failures (practically: 429/503).
   */
  retryAfterMs?: number;
}

/**
 * Classify a sender failure per the rules documented above.
 *
 * Reads `statusCode` / `retryAfterMs` structurally (duck-typed), so custom
 * senders do not need to import `HttpDeliveryError` — throwing any error
 * with a numeric `statusCode` field is enough.
 */
export function classifyFailure(err: unknown): ClassifiedFailure {
  // WR-115: a payload-transform failure is a local config/payload
  // problem, not a downstream verdict — the wire request was never
  // built, let alone sent. Retrying can never succeed (same config,
  // same payload), so dead-letter immediately instead of burning the
  // retry budget and the backoff clock.
  if (err instanceof PayloadTransformError) {
    return { failureClass: "non_retryable" };
  }
  // WR-116: a SigV4 signing failure is a local config problem (missing
  // secret, absent signed header, unparsable URL) — the wire request was
  // never built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the retry
  // budget and the backoff clock.
  if (err instanceof SigV4SigningError) {
    return { failureClass: "non_retryable" };
  }
  // WR-679: an RFC 9421 signing failure is a local config problem
  // (missing key material, absent covered header, unparsable URL) —
  // the wire request was never built, let alone sent. Retrying can
  // never succeed for this item (the WR-116 rule, applied to the
  // RFC 9421 stamp).
  if (err instanceof Rfc9421SigningError) {
    return { failureClass: "non_retryable" };
  }
  // WR-210: an unresolvable SQS secret reference is a local config
  // problem — the wire request was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the SQS sink).
  if (err instanceof SqsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-213: an unresolvable Kinesis secret reference is a local config
  // problem — the wire request was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the Kinesis sink like the SQS
  // sink above).
  if (err instanceof KinesisSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-215: a Kafka sink with no injected producer is a local config
  // problem — the produce was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the Kafka sink like the SQS and Kinesis
  // sinks above).
  if (err instanceof KafkaSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-216: an MQTT sink with no injected client is a local config
  // problem — the publish was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the MQTT sink like the Kafka sink above).
  if (err instanceof MqttSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-217: an AMQP sink with no injected client is a local config
  // problem — the publish was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the AMQP sink like the MQTT sink above).
  if (err instanceof AmqpSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-218: a JetStream sink with no injected client is a local
  // config problem — the publish was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and the
  // backoff clock (the WR-116 rule, applied to the JetStream sink
  // like the AMQP sink above).
  if (err instanceof JetStreamSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-219: a Redis sink with no injected client is a local config
  // problem — the XADD was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock
  // (the WR-116 rule, applied to the Redis sink like the JetStream
  // sink above).
  if (err instanceof RedisSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-220: a Pub/Sub sink with no injected client or no configured
  // topic is a local config problem — the publish was never built,
  // let alone sent. Retrying can never succeed for this item, so
  // dead-letter immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the Pub/Sub sink
  // like the Redis sink above).
  if (err instanceof PubSubSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-221: a Service Bus sink with no injected client or no
  // configured entity is a local config problem — the send was
  // never built, let alone sent. Retrying can never succeed for
  // this item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule, applied
  // to the Service Bus sink like the Pub/Sub sink above).
  if (err instanceof ServiceBusSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-222: an EventBridge sink with no injected client or no
  // configured event bus is a local config problem — the PutEvents
  // entry was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately instead of
  // burning the retry budget and the backoff clock (the WR-116
  // rule, applied to the EventBridge sink like the Service Bus
  // sink above).
  if (err instanceof EventBridgeSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-223: a Pulsar sink with no injected client is a local config
  // problem — the produce was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the Pulsar sink like the EventBridge
  // sink above). A missing topic is not a config error: it selects
  // per-record topic resolution instead.
  if (err instanceof PulsarSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-224: an SNS sink with no injected client is a local config
  // problem — the Publish was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the SNS sink like the Pulsar sink
  // above). A missing topic ARN is not a config error: it selects
  // per-record topic resolution instead.
  if (err instanceof SnsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-225: an Event Hubs sink with no injected client is a local
  // config problem — the sendBatch was never built, let alone
  // sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and the
  // backoff clock (the WR-116 rule, applied to the Event Hubs
  // sink like the SNS sink above). A missing event hub name is
  // not a config error: it selects per-event hub resolution
  // instead.
  if (err instanceof EventHubsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-226: a Slack sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Slack sink like the Event Hubs sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof SlackSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-228: a DingTalk sink with no injected client, no valid
  // webhook URL, or no access token is a local config problem
  // — the POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock
  // (the WR-116 rule, applied to the DingTalk sink like the
  // Slack sink above). There is no per-record channel
  // fallback: a missing token has nowhere to deliver to.
  if (err instanceof DingTalkSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-229: a Feishu sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Feishu sink like the DingTalk sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof FeishuSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-231: a Telegram sink with no injected client or no chat
  // id is a local config problem — the POST was never built,
  // let alone sent. Retrying can never succeed for this item,
  // so dead-letter immediately instead of burning the retry
  // budget and the backoff clock (the WR-116 rule, applied to
  // the Telegram sink like the Feishu sink above). There is no
  // per-record channel fallback: a missing chat id has nowhere
  // to deliver to.
  if (err instanceof TelegramSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-232: a Discord sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Discord sink like the Telegram sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof DiscordSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-234: a Teams sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Teams sink like the Discord sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof TeamsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-235: a WeCom sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the WeCom sink like the Teams sink above).
  // There is no per-record group fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof WeComSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-236: a Google Chat sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Google Chat sink like the WeCom sink above).
  // There is no per-record space fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof GoogleChatSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-237: a Mattermost sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Mattermost sink like the Google Chat sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof MattermostSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-238: a Rocket.Chat sink with no injected client or no valid
  // webhook URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Rocket.Chat sink like the Mattermost sink above).
  // There is no per-record channel fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof RocketChatSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-241: an ntfy sink with no injected client or no valid
  // topic URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the ntfy sink like the Rocket.Chat sink above).
  // There is no per-record topic fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof NtfySinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-242: a Gotify sink with no injected client or no valid
  // message URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Gotify sink like the ntfy sink above).
  // There is no per-record target fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof GotifySinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-243: a Bark sink with no injected client or no valid
  // push URL is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Bark sink like the Gotify sink above).
  // There is no per-record target fallback: a missing URL has
  // nowhere to deliver to.
  if (err instanceof BarkSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-244: a Pushover sink with no injected client or no
  // credentials is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Pushover sink like the Bark sink above).
  // There is no per-record target fallback: missing
  // credentials have nowhere to deliver to.
  if (err instanceof PushoverSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-245: a Pushbullet sink with no injected client or no
  // access token is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Pushbullet sink like the Pushover sink
  // above). There is no per-record target fallback: a missing
  // token has nowhere to deliver to.
  if (err instanceof PushbulletSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-246: a Matrix sink with no injected client or no
  // homeserver or room id is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Matrix sink like the Pushbullet sink above).
  // There is no per-record target fallback: a missing room has
  // nowhere to deliver to.
  if (err instanceof MatrixSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-247: a Twilio sink with no injected client or no
  // account SID, sender, or recipient is a local config
  // problem — the POST was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and the
  // backoff clock (the WR-116 rule, applied to the Twilio
  // sink like the Matrix sink above). There is no per-record
  // target fallback: a missing recipient has nowhere to
  // deliver to.
  if (err instanceof TwilioSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-248: a PagerDuty sink with no injected client or no
  // routing key is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the PagerDuty sink like the Twilio sink above).
  // There is no per-record target fallback: a missing routing
  // key has nowhere to deliver to.
  if (err instanceof PagerDutySinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-249: a Zulip sink with no injected client or no
  // site, stream, or topic is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Zulip sink like the PagerDuty sink above).
  // There is no per-record target fallback: a missing stream
  // has nowhere to deliver to.
  if (err instanceof ZulipSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-250: a Webex sink with no injected client or no
  // room is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of
  // burning the retry budget and the backoff clock (the
  // WR-116 rule, applied to the Webex sink like the Zulip
  // sink above). There is no per-record room fallback: a
  // missing room has nowhere to deliver to.
  if (err instanceof WebexSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-251: a WhatsApp sink with no injected client or no
  // phone-number id or recipient is a local config problem
  // — the POST was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // WhatsApp sink like the Webex sink above). There is no
  // per-record recipient fallback: a missing recipient has
  // nowhere to deliver to.
  if (err instanceof WhatsAppSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-252: a Vonage sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Vonage sink like the WhatsApp sink above).
  // There is no per-record recipient fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof VonageSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-253: a SendGrid sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the SendGrid sink like the Vonage sink above).
  // There is no per-record recipient fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof SendGridSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-254: a Resend sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Resend sink like the SendGrid sink above).
  // There is no per-record recipient fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof ResendSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-255: a Plivo sink with no injected client or no
  // auth id, sender, or recipient is a local config problem —
  // the POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff clock
  // (the WR-116 rule, applied to the Plivo sink like the
  // Resend sink above). There is no per-record recipient
  // fallback: a missing recipient has nowhere to deliver to.
  if (err instanceof PlivoSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-256: a Mailgun sink with no injected client or no
  // domain, sender, or recipient is a local config problem
  // — the POST was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Mailgun sink like the Plivo sink above). There is no
  // per-record recipient fallback: a missing recipient has
  // nowhere to deliver to.
  if (err instanceof MailgunSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-257: a MessageBird sink with no injected client or
  // no originator or recipient is a local config problem
  // — the POST was never built, let alone sent. Retrying
  // can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // MessageBird sink like the Mailgun sink above). There is
  // no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof MessageBirdSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-260: a Sinch sink with no injected client or no
  // sender, recipient, or service plan id is a local config
  // problem — the POST was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Sinch sink like the MessageBird sink above). There is
  // no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof SinchSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-263: a Bandwidth sink with no injected client or no
  // account id, application id, sender, or recipient is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item,
  // so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the Bandwidth sink like the Sinch sink
  // above). There is no per-record recipient fallback: a
  // missing recipient has nowhere to deliver to.
  if (err instanceof BandwidthSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-258: a Postmark sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Postmark sink like the MessageBird sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof PostmarkSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-259: a SparkPost sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the SparkPost sink like the Postmark sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof SparkPostSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-261: a Mailjet sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Mailjet sink like the SparkPost sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof MailjetSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-262: a Brevo sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Brevo sink like the Mailjet sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof BrevoSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-264: a Telnyx sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Telnyx sink like the Brevo sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof TelnyxSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-265: a Mandrill sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Mandrill sink like the Telnyx sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof MandrillSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-266: an Elastic Email sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never succeed
  // for this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Elastic Email sink like the Mandrill sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof ElasticEmailSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-267: an Infobip sink with no injected client or no
  // sender, recipient, or base URL is a local config
  // problem — the POST was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Infobip sink like the Elastic Email sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof InfobipSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-268: a ClickSend sink with no injected client or no
  // sender or recipient is a local config problem — the
  // POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // ClickSend sink like the Infobip sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof ClickSendSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-269: a MailerSend sink with no injected client or no
  // sender or recipient is a local config problem — the
  // POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // MailerSend sink like the ClickSend sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof MailerSendSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-270: a ZeptoMail sink with no injected client or no
  // sender or recipient is a local config problem — the
  // POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // ZeptoMail sink like the MailerSend sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof ZeptoMailSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-271: a Smtp2go sink with no injected client or no
  // sender or recipient is a local config problem — the
  // POST was never built, let alone sent. Retrying can
  // never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Smtp2go sink like the ZeptoMail sink above).
  // There is no per-record recipient fallback: a missing recipient
  // has nowhere to deliver to.
  if (err instanceof Smtp2goSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-272: a TextMagic sink with no injected client or no
  // recipient set is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the TextMagic sink
  // like the Smtp2go sink above).
  // There is no per-record recipient fallback: a missing
  // recipient set has nowhere to deliver to.
  if (err instanceof TextMagicSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-273: a Mailtrap sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the Mailtrap sink
  // like the TextMagic sink above).
  // There is no per-record recipient fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof MailtrapSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-274: a Clickatell sink with no injected client or no
  // recipient set is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the Clickatell sink
  // like the Mailtrap sink above).
  // There is no per-record recipient fallback: a missing
  // recipient set has nowhere to deliver to.
  if (err instanceof ClickatellSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-275: a OneSignal sink with no injected client or no
  // app id or player set is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the OneSignal sink
  // like the Clickatell sink above).
  // There is no per-record target fallback: a missing
  // app id or player set has nowhere to deliver to.
  if (err instanceof OneSignalSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-276: an FCM sink with no injected client or no
  // project id or device token is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the FCM sink
  // like the OneSignal sink above).
  // There is no per-record target fallback: a missing
  // project id or device token has nowhere to deliver to.
  if (err instanceof FcmSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-277: a 46elks sink with no injected client or no
  // sender or recipient is a local config problem — the POST
  // was never built, let alone sent. Retrying can never
  // succeed for this item, so dead-letter immediately
  // instead of burning the retry budget and the backoff
  // clock (the WR-116 rule, applied to the 46elks sink
  // like the FCM sink above).
  // There is no per-record target fallback: a missing
  // sender or recipient has nowhere to deliver to.
  if (err instanceof ElksSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-278: a Braze sink with no injected client or no
  // app id, sender, or recipient set is a local config
  // problem — the POST was never built, let alone sent.
  // Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Braze sink like the 46elks sink above).
  // There is no per-record target fallback: a missing
  // app id or recipient set has nowhere to deliver to.
  if (err instanceof BrazeSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-279: a Courier sink with no injected client or no
  // recipient is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for
  // this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Courier sink like the Braze sink above).
  // There is no per-record target fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof CourierSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-280: an Expo sink with no injected client or no
  // push token is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for
  // this item, so dead-letter immediately instead of burning
  // the retry budget and the backoff clock (the WR-116 rule,
  // applied to the Expo sink like the Courier sink above).
  // There is no per-record target fallback: a missing
  // push token has nowhere to deliver to.
  if (err instanceof ExpoSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-281: a Pushwoosh sink with no injected client or no
  // application code or API token is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Pushwoosh sink like the Expo sink above).
  // There is no per-record target fallback: a missing
  // application code or token has nowhere to deliver to.
  if (err instanceof PushwooshSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-282: a WonderPush sink with no injected client or no
  // access token or targeting is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // WonderPush sink like the Pushwoosh sink above).
  // There is no per-record target fallback: a missing
  // access token or targeting has nowhere to deliver to.
  if (err instanceof WonderPushSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-283: a Telesign sink with no injected client or no
  // recipient is a local config problem — the POST was never
  // built, let alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Telesign sink like the WonderPush sink above).
  // There is no per-record target fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof TelesignSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-284: an Airship sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Airship sink like the Telesign sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing audience
  // is not a config error: it defaults to "all".)
  if (err instanceof AirshipSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-285: a CleverTap sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // CleverTap sink like the Airship sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing region
  // host or targeting is not a config error: they default
  // to the Europe host and the entire user base.)
  if (err instanceof CleverTapSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-286: a MoEngage sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // MoEngage sink like the CleverTap sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing region
  // host, platform list, or campaign name is not a config
  // error: they default to the DC-01 host, all three
  // platforms, and the derived name.)
  if (err instanceof MoEngageSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-287: a Customer.io sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Customer.io sink like the MoEngage sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing region
  // host or device selection is not a config error: they
  // default to the US host and the API's own `all`.)
  if (err instanceof CustomerIoSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-288: an Iterable sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Iterable sink like the Customer.io sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing region
  // host is not a config error: it defaults to the USDC
  // host.)
  if (err instanceof IterableSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-289: a Pusher Beams sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Pusher Beams sink like the Iterable sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing platforms
  // list is not a config error: it defaults to all three
  // platforms.)
  if (err instanceof PusherBeamsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-290: a Batch sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Batch sink like the Pusher Beams sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing group id
  // is not a config error: it defaults to "webhook-relay".)
  if (err instanceof BatchSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-291: a Novu sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Novu sink like the Batch sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing workflow
  // name or recipient is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof NovuSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-292: a Knock sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Knock sink like the Novu sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing workflow
  // key or recipient is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof KnockSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-293: a SuprSend sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // SuprSend sink like the Knock sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing workflow
  // slug or recipient is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof SuprSendSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-294: a MagicBell sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // MagicBell sink like the SuprSend sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing workflow
  // key is not a client error: it fails at construction
  // with a `RangeError`.)
  if (err instanceof MagicBellSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-295: an Intercom sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Intercom sink like the MagicBell sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing admin id
  // or contact id is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof IntercomSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-296: a Pushy sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Pushy sink like the Intercom sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A missing device
  // token, or a `/topics/<name>` topic value, is not a
  // client error: it fails at construction with a
  // `RangeError`.)
  if (err instanceof PushySinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-297: an Opsgenie sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Opsgenie sink like the Pushy sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad priority is
  // not a client error: it fails at construction with a
  // `RangeError`.)
  if (err instanceof OpsgenieSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-298: an ilert sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // ilert sink like the Opsgenie sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad priority or
  // event type is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof IlertSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-299: a Zenduty sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Zenduty sink like the ilert sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad alert type
  // is not a client error: it fails at construction with
  // a `RangeError`.)
  if (err instanceof ZendutySinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-300: a Squadcast sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Squadcast sink like the Zenduty sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status is
  // not a client error: it fails at construction with a
  // `RangeError`.)
  if (err instanceof SquadcastSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-301: a SIGNL4 sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // SIGNL4 sink like the Squadcast sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status is
  // not a client error: it fails at construction with a
  // `RangeError`.)
  if (err instanceof Signl4SinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-302: a Grafana OnCall sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Grafana OnCall sink like the SIGNL4 sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status is
  // not a client error: it fails at construction with a
  // `RangeError`.)
  if (err instanceof GrafanaOnCallSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-303: a Spike.sh sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Spike.sh sink like the Grafana OnCall sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status,
  // severity, or priority is not a client error: it fails
  // at construction with a `RangeError`.)
  if (err instanceof SpikeSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-304: a Splunk On-Call sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // Splunk On-Call sink like the Spike.sh sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status or
  // message type is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof SplunkOnCallSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-305: a PagerTree sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // PagerTree sink like the Splunk On-Call sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad event type
  // or urgency is not a client error: it fails at
  // construction with a `RangeError`.)
  if (err instanceof PagerTreeSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-306: an xMatters sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // xMatters sink like the PagerTree sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad priority or
  // a resolved record is not a client error: it fails at
  // construction or record validation with a `RangeError`.)
  if (err instanceof XMattersSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-307: an AlertOps sink with no injected client is a
  // local config problem — the POST was never built, let
  // alone sent. Retrying can never succeed for this item, so dead-letter
  // immediately instead of burning the retry budget and
  // the backoff clock (the WR-116 rule, applied to the
  // AlertOps sink like the xMatters sink above).
  // There is no per-record target fallback: a missing
  // client has nowhere to deliver to. (A bad status value
  // or a keyless resolve is not a client error: it fails
  // at construction or record validation with a `RangeError`.)
  if (err instanceof AlertOpsSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-233: an email sink with no injected client or no
  // recipient is a local config problem — the send was never
  // built, let alone sent. Retrying can never succeed for this
  // item, so dead-letter immediately instead of burning the
  // retry budget and the backoff clock (the WR-116 rule,
  // applied to the email sink like the Discord sink above).
  // There is no per-record channel fallback: a missing
  // recipient has nowhere to deliver to.
  if (err instanceof EmailSinkConfigError) {
    return { failureClass: "non_retryable" };
  }
  // WR-212: a Digest challenge this client cannot answer (unsupported
  // algorithm / qop, malformed challenge, unresolvable password
  // reference) is a local config problem — the wire request was
  // never authenticated, let alone delivered. Retrying can never
  // succeed for this item, so dead-letter immediately instead of
  // burning the retry budget and the backoff clock (the WR-116 rule).
  if (err instanceof DigestAuthError) {
    return { failureClass: "non_retryable" };
  }
  // WR-192: an unresolvable static-credential reference is a local
  // config problem (the relay refused to boot with a missing secret, so
  // this only fires when a resolver breaks mid-run) — the wire request
  // was never built, let alone sent. Retrying can never succeed for
  // this item, so dead-letter immediately instead of burning the retry
  // budget and the backoff clock.
  if (err instanceof CredentialSecretUnavailableError) {
    return { failureClass: "non_retryable" };
  }
  // WR-117: an outbound schema violation is a local config/payload
  // problem, not a downstream verdict — the post-transform payload
  // failed the endpoint's JSON schema before the wire request was
  // built, let alone sent. Retrying can never succeed (same config,
  // same payload), so dead-letter immediately instead of burning the
  // retry budget and the backoff clock. Audited as `schema_violation`.
  if (err instanceof OutboundSchemaViolationError) {
    return { failureClass: "non_retryable" };
  }
  // WR-373: an SSRF-guard refusal is a local resolution verdict, not a
  // downstream verdict — the lookup was refused before connect (a
  // resolved address was private), so the wire request was never
  // built, let alone sent. Retrying can never succeed for this item
  // (the next attempt resolves the same private address), so
  // dead-letter immediately instead of burning the retry budget and
  // the backoff clock. Audited as `outbound_ssrf_blocked`.
  if (err instanceof OutboundSsrfBlockedError) {
    return { failureClass: "non_retryable" };
  }
  // WR-374: an egress-residency refusal is a local resolution verdict,
  // not a downstream verdict — the gate refused the delivery before
  // connect (a resolved address is in a country outside the tenant's
  // allowlist, or unmapped by the operator-curated GeoIP table), so the
  // wire request was never built, let alone sent. Retrying can never
  // succeed for this item (the next attempt resolves the same foreign
  // address), so dead-letter immediately instead of burning the retry
  // budget and the backoff clock. Audited as `egress_residency_blocked`.
  if (err instanceof EgressResidencyBlockedError) {
    return { failureClass: "non_retryable" };
  }
  // WR-118: an assertion failure is a retryable delivery failure — the
  // downstream answered inside the rule's status whitelist, but the
  // body failed the endpoint's declarative assertions. It follows the
  // normal backoff lane and trips the circuit breaker like any other
  // retryable failure. The status code rides along so the WR-54
  // response summary on the dead-letter audit event stays honest.
  if (err instanceof AssertionFailedError) {
    return {
      failureClass: "assertion_failed",
      ...(err.statusCode !== undefined ? { statusCode: err.statusCode } : {}),
    };
  }
  // WR-168: a Content-Digest mismatch is retryable — the tamper may be
  // transient — and the numeric statusCode rides along so the
  // dead-letter `response_summary` stays honest (the downstream did
  // answer 2xx). Audited as `integrity_mismatch`.
  if (err instanceof IntegrityMismatchError) {
    return { failureClass: "retryable", statusCode: err.statusCode };
  }
  // WR-169: a response-body overrun is retryable — a recovering
  // downstream deserves another attempt — and the numeric statusCode
  // rides along for the same audit honesty. Audited as
  // `response_too_large`.
  if (err instanceof ResponseTooLargeError) {
    return { failureClass: "retryable", statusCode: err.statusCode };
  }
  let statusCode: number | undefined;
  let retryAfterMs: number | undefined;
  if (err !== null && typeof err === "object") {
    const sc = (err as { statusCode?: unknown }).statusCode;
    if (typeof sc === "number" && Number.isInteger(sc)) {
      statusCode = sc;
    }
    const ra = (err as { retryAfterMs?: unknown }).retryAfterMs;
    if (typeof ra === "number" && Number.isFinite(ra) && ra >= 0) {
      retryAfterMs = ra;
    }
  }
  if (
    statusCode !== undefined &&
    statusCode >= 400 &&
    statusCode <= 499 &&
    statusCode !== 408 &&
    statusCode !== 429
  ) {
    return { failureClass: "non_retryable", statusCode };
  }
  return { failureClass: "retryable", ...(statusCode !== undefined ? { statusCode } : {}), ...(retryAfterMs !== undefined ? { retryAfterMs } : {}) };
}
