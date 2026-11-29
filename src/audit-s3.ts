/**
 * Sealed audit-log segment S3-compatible offload (WR-190).
 *
 * The audit log's size/age rolling seal (WR-190, `src/audit.ts`) freezes
 * the live `audit.jsonl` into deterministic segment files —
 * `<yyyymmdd>-seq-<min>-<max>.jsonl` — under the log's `sealedDir`,
 * following the WR-188 archive sealing convention byte-for-byte. This
 * module uploads those sealed segments to S3-compatible storage
 * (AWS S3, MinIO, R2, …), giving the audit log a cold-storage tail for
 * compliance retention:
 *
 * - signing reuses the WR-116 SigV4 pipeline (`signAwsSigV4`): every
 *   PUT carries `Authorization` + `x-amz-date` (+ `x-amz-content-sha256`
 *   as a signed header); the endpoint config carries `secretRef` (a
 *   reference, never the raw secret), resolved per upload through an
 *   injected `SecretResolver` — the same reference/plumbing split as
 *   WR-116;
 * - object keys are deterministic — `<prefix><yyyymmdd>/audit-<min>-<max>.jsonl`
 *   derived from the segment file name — so re-uploading the same
 *   segment is an idempotent PUT to the same key, never a duplicate
 *   object;
 * - the transport is `node:http(s)` only — zero new dependencies;
 * - uploads never touch the audit or delivery paths: `AuditLog` fires
 *   `onAuditSegmentSealed` (error-isolated) and the offloader's
 *   `scanAndUpload()` runs fire-and-forget; every failure is counted
 *   in `stats().uploadFailures` and retried on the next scan —
 *   uploading can never fail an audit write;
 * - an uploaded segment is marked `<name>.jsonl.uploaded` by default
 *   (local bytes kept); `deleteLocalAfterUpload: true` opts into
 *   deleting the local copy instead;
 * - `dryRun: true` rehearses: intended keys are recorded in
 *   `dryRunKeys`, zero network I/O, no markers written, no local
 *   files touched (the EB-163 `DryRunS3Client` convention).
 *
 * Orthogonal to `src/archive-s3.ts` (WR-188, delivery-event archive
 * segments) and to EB-163 (durable-log segment offload in
 * realtime-event-bus, another repo): this module offloads the *audit*
 * log — the tamper-evident JSONL trail the auditors ask for.
 */

import { createHash } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { readFileSync, readdirSync, renameSync, rmSync } from "node:fs";
import { basename, join } from "node:path";
import {
  defaultSecretResolver,
  signAwsSigV4,
  type SecretResolver,
} from "./sigv4.ts";
import { parseAuditSealedSegmentName } from "./audit.ts";

/** Suffix marking a sealed audit segment as uploaded (local bytes kept). */
export const AUDIT_UPLOADED_SUFFIX = ".uploaded";

/** Default per-PUT timeout. */
export const AUDIT_S3_REQUEST_TIMEOUT_MS = 30_000;

/** Per-endpoint S3 offload configuration (WR-190). */
export interface AuditS3OffloadConfig {
  /**
   * Local directory holding sealed audit segments (the `AuditLog`'s
   * `sealedDir`). Must exist by the time `scanAndUpload()` runs —
   * the log creates it at construction; a missing directory reads as
   * "nothing pending", never an error.
   */
  sealedDir: string;
  /**
   * Store endpoint, e.g. `https://s3.us-east-1.amazonaws.com` or
   * `http://localhost:9000` for MinIO. No trailing slash. The scheme
   * selects the transport (`node:https` / `node:http`).
   */
  endpoint: string;
  /** Bucket holding the offloaded segments. Must already exist. */
  bucket: string;
  /** AWS region for the SigV4 credential scope, e.g. `us-east-1`. */
  region: string;
  /**
   * Key prefix inside the bucket, e.g. `audit-archives/`. Defaults to
   * `''` (bucket root). Normalized to slash-terminated internally.
   */
  keyPrefix?: string;
  /** AWS access key id. Not secret — safe to log/audit. */
  accessKeyId: string;
  /**
   * Secret-store reference naming where the secret access key lives
   * (WR-116 convention: an environment variable name with the
   * default resolver). Never the raw secret — config snapshots,
   * audit logs and stats can never leak key material.
   */
  secretRef: string;
  /**
   * Resolves `secretRef` to key material per upload attempt (so a
   * rotation takes effect without a restart). Defaults to
   * `defaultSecretResolver` (environment variable lookup).
   */
  secretResolver?: SecretResolver;
  /**
   * Opt-in: delete the local segment file after a successful upload.
   * Default `false` — the segment is renamed to
   * `<name>.jsonl.uploaded` and the local bytes are kept.
   */
  deleteLocalAfterUpload?: boolean;
  /**
   * Rehearsal mode: `scanAndUpload()` records the intended object keys
   * in `dryRunKeys` and performs zero network I/O — no markers, no
   * deletions, no stat changes to the uploaded/failed counters.
   */
  dryRun?: boolean;
  /** Per-request timeout in ms; default {@link AUDIT_S3_REQUEST_TIMEOUT_MS}. */
  requestTimeoutMs?: number;
}

/**
 * WR-491: partial live revision of the offload config, applied by
 * `AuditS3Offloader.reviseOptions`. Every field is optional: an omitted
 * field keeps its live value. `sealedDir` and `secretResolver` are
 * deliberately absent — a revision never moves the sealed directory
 * (it would scan the wrong directory) and never swaps the resolver
 * function (a function cannot be re-validated from a patch).
 */
export interface AuditS3Revision {
  /** New store endpoint (http(s) URL, no trailing slash). */
  endpoint?: string;
  /** New bucket. */
  bucket?: string;
  /** New AWS region. */
  region?: string;
  /** New key prefix inside the bucket (normalized to slash-terminated). */
  keyPrefix?: string;
  /** New AWS access key id. */
  accessKeyId?: string;
  /** New secret-store reference (a name, never the raw secret). */
  secretRef?: string;
  /** New delete-local-after-upload flag. */
  deleteLocalAfterUpload?: boolean;
  /** New dry-run flag. */
  dryRun?: boolean;
  /** New per-request timeout in ms (positive finite). */
  requestTimeoutMs?: number;
}

/**
 * WR-491: the live offload config — only the routing identity — plus
 * the revision counter, so the server can audit a real revision (and
 * recognise a same-value no-op). `secretRef` is a reference name and
 * is never recorded; the snapshot carries no secret material.
 */
export interface AuditS3ConfigSnapshot {
  endpoint: string;
  bucket: string;
  keyPrefix: string;
  version: number;
}

/** One upload attempt's outcome. */
export interface AuditUploadResult {
  /** The sealed segment's file name (not the full path). */
  segment: string;
  /** Deterministic object key the segment uploads to. */
  key: string;
  /** `true` when the bytes are durably stored (or rehearsed, in dry-run). */
  ok: boolean;
  /** `true` only in dry-run mode: no network I/O happened. */
  dryRun?: boolean;
  /** Present when `ok` is false: endpoint + status/transport detail, never key material. */
  error?: string;
}

/** Introspection counters (WR-190). */
export interface AuditS3Stats {
  /** Segments successfully uploaded (real, not dry-run). */
  uploaded: number;
  /** Upload attempts that failed (counted, retried on the next scan). */
  uploadFailures: number;
  /** Segments currently awaiting upload. */
  pending: number;
}

/** Thrown for hard offload failures on the explicit `uploadSegment()` path. */
export class AuditS3Error extends Error {
  readonly segment: string;
  constructor(segment: string, message: string) {
    super(`audit-s3[${segment}]: ${message}`);
    this.name = "AuditS3Error";
    this.segment = segment;
  }
}

const REGION_RE = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/;

/**
 * Validate an offload config. Throws `RangeError` on any bad shape —
 * called at startup so a typo fails fast, never mid-upload.
 */
export function assertValidAuditS3Config(
  cfg: unknown,
  label: string
): asserts cfg is AuditS3OffloadConfig {
  const at = (what: string) => `${label}: ${what}`;
  if (cfg === null || typeof cfg !== "object") {
    throw new RangeError(at("config must be an object"));
  }
  const c = cfg as Record<string, unknown>;
  if (typeof c.sealedDir !== "string" || c.sealedDir === "") {
    throw new RangeError(at("`sealedDir` must be a non-empty string"));
  }
  if (typeof c.endpoint !== "string" || c.endpoint === "") {
    throw new RangeError(at("`endpoint` must be a non-empty URL"));
  }
  let parsed: URL;
  try {
    parsed = new URL(c.endpoint);
  } catch {
    throw new RangeError(at("`endpoint` is not a valid URL"));
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new RangeError(at("`endpoint` must be an http(s) URL"));
  }
  if (c.endpoint.endsWith("/")) {
    throw new RangeError(at("`endpoint` must not end with a slash"));
  }
  if (typeof c.bucket !== "string" || c.bucket === "") {
    throw new RangeError(at("`bucket` must be a non-empty string"));
  }
  if (typeof c.region !== "string" || !REGION_RE.test(c.region)) {
    throw new RangeError(at("`region` must look like an AWS region (e.g. `us-east-1`)"));
  }
  if (c.keyPrefix !== undefined && typeof c.keyPrefix !== "string") {
    throw new RangeError(at("`keyPrefix` must be a string when set"));
  }
  if (typeof c.accessKeyId !== "string" || c.accessKeyId === "") {
    throw new RangeError(at("`accessKeyId` must be a non-empty string"));
  }
  if (typeof c.secretRef !== "string" || c.secretRef === "") {
    throw new RangeError(at("`secretRef` must be a non-empty string (a reference, never the raw secret)"));
  }
  if (c.secretResolver !== undefined && typeof c.secretResolver !== "function") {
    throw new RangeError(at("`secretResolver` must be a function when set"));
  }
  if (
    c.requestTimeoutMs !== undefined &&
    (!Number.isFinite(c.requestTimeoutMs) || c.requestTimeoutMs <= 0)
  ) {
    throw new RangeError(at("`requestTimeoutMs` must be a positive finite number"));
  }
}

function normalizeKeyPrefix(prefix: string): string {
  const trimmed = prefix.replace(/^\/+/, "");
  if (trimmed === "") return "";
  return trimmed.endsWith("/") ? trimmed : `${trimmed}/`;
}

function encodeS3Key(key: string): string {
  return key.split("/").map(encodeURIComponent).join("/");
}

/**
 * WR-491: the offload config with every default resolved — the
 * key prefix normalized, the resolver defaulted, the flags and the
 * timeout defaulted — so a revision can compare the live config
 * field by field and a merged patch can be validated whole.
 */
interface ResolvedAuditS3Config {
  sealedDir: string;
  endpoint: string;
  bucket: string;
  region: string;
  keyPrefix: string;
  accessKeyId: string;
  secretRef: string;
  secretResolver: SecretResolver;
  deleteLocalAfterUpload: boolean;
  dryRun: boolean;
  requestTimeoutMs: number;
}

/** WR-491: validate, then resolve every default — the same gates construction uses. */
function resolveAuditS3Config(config: AuditS3OffloadConfig): ResolvedAuditS3Config {
  assertValidAuditS3Config(config, "AuditS3Offloader");
  return {
    sealedDir: config.sealedDir,
    endpoint: config.endpoint,
    bucket: config.bucket,
    region: config.region,
    keyPrefix: normalizeKeyPrefix(config.keyPrefix ?? ""),
    accessKeyId: config.accessKeyId,
    secretRef: config.secretRef,
    secretResolver: config.secretResolver ?? defaultSecretResolver,
    deleteLocalAfterUpload: config.deleteLocalAfterUpload ?? false,
    dryRun: config.dryRun ?? false,
    requestTimeoutMs: config.requestTimeoutMs ?? AUDIT_S3_REQUEST_TIMEOUT_MS,
  };
}

/** WR-491: resolved configs equal field by field (`secretResolver` compares by identity — it is never revised). */
function auditS3ConfigsEqual(a: ResolvedAuditS3Config, b: ResolvedAuditS3Config): boolean {
  return (
    a.sealedDir === b.sealedDir &&
    a.endpoint === b.endpoint &&
    a.bucket === b.bucket &&
    a.region === b.region &&
    a.keyPrefix === b.keyPrefix &&
    a.accessKeyId === b.accessKeyId &&
    a.secretRef === b.secretRef &&
    a.secretResolver === b.secretResolver &&
    a.deleteLocalAfterUpload === b.deleteLocalAfterUpload &&
    a.dryRun === b.dryRun &&
    a.requestTimeoutMs === b.requestTimeoutMs
  );
}

/**
 * S3-compatible offloader for sealed audit-log segments (WR-190).
 *
 * The offloader is passive: the audit log seals segments, and someone —
 * the server's fire-and-forget `onAuditSegmentSealed` hook, an operator
 * cron, or an explicit call — runs `scanAndUpload()`. All per-segment
 * failures are counted in `uploadFailures` and retried on the next
 * scan; `scanAndUpload()` itself never throws, so upload bookkeeping
 * can never fail an audit write. Live-revisable via `reviseOptions`
 * (WR-491) — the endpoint, bucket, region, key prefix, access key id,
 * secret reference, flags, and timeout move at runtime; the sealed
 * directory and the secret resolver never move.
 */
export class AuditS3Offloader {
  // WR-491: deliberately *not* readonly — `reviseOptions` swaps the
  // whole resolved config atomically; `uploadSegment` captures the
  // config it starts with, so an in-flight upload finishes on its
  // own config.
  private cfg: ResolvedAuditS3Config;
  // WR-491: the live construction-time options, kept so
  // `reviseOptions` can merge a patch over the live values (notably
  // `sealedDir` and `secretResolver`, which a revision must never
  // move). Replaced wholesale on each real revision.
  private liveOpts: AuditS3OffloadConfig;
  /** WR-491: revision counter; bumps only on a real change. */
  private revisionVersion = 0;
  private uploaded = 0;
  private uploadFailures = 0;
  private readonly dryRunKeys: string[] = [];

  constructor(config: AuditS3OffloadConfig) {
    this.cfg = resolveAuditS3Config(config);
    this.liveOpts = { ...config };
  }

  /** Sealed segments awaiting upload, sorted by name (== chronological). */
  pendingSegments(): string[] {
    let names: string[];
    try {
      names = readdirSync(this.cfg.sealedDir);
    } catch {
      // A missing sealed dir reads as "nothing pending" — a fresh
      // deploy with no sealed segments yet must not error.
      return [];
    }
    return names
      .filter(
        (n) =>
          n.endsWith(".jsonl") &&
          !n.endsWith(".jsonl" + ".tmp") &&
          !n.endsWith(AUDIT_UPLOADED_SUFFIX)
      )
      .sort();
  }

  /**
   * Deterministic object key for a segment file name:
   * `<prefix><yyyymmdd>/audit-<min>-<max>.jsonl` (the dedupe suffix
   * survives when present). Names that do not parse as sealed audit
   * segments land under `<prefix>misc/` instead — they are still
   * uploaded, never silently skipped. The key always comes from the
   * config live at call time; `uploadSegment` captures its config up
   * front (WR-491) so a revision mid-upload cannot move the key
   * under a signing already done for another target.
   */
  segmentObjectKey(fileName: string): string {
    return this.objectKeyFor(this.cfg, fileName);
  }

  private objectKeyFor(cfg: ResolvedAuditS3Config, fileName: string): string {
    const parsed = parseAuditSealedSegmentName(fileName);
    if (parsed !== undefined) {
      const dup = parsed.dup === undefined ? "" : `-${parsed.dup}`;
      return `${cfg.keyPrefix}${parsed.date}/audit-${parsed.seqMin}-${parsed.seqMax}${dup}.jsonl`;
    }
    return `${cfg.keyPrefix}misc/${fileName}`;
  }

  /** Intended keys from dry-run scans, in scan order. */
  getDryRunKeys(): string[] {
    return [...this.dryRunKeys];
  }

  get stats(): AuditS3Stats {
    return {
      uploaded: this.uploaded,
      uploadFailures: this.uploadFailures,
      pending: this.pendingSegments().length,
    };
  }

  /**
   * WR-491: the live offload config — the endpoint, bucket, and key
   * prefix — plus the revision counter, so the server can audit a
   * real revision (and recognise a same-value no-op) without ever
   * seeing secret material (the `secretRef` is a reference name and
   * is not recorded).
   */
  configSnapshot(): AuditS3ConfigSnapshot {
    return {
      endpoint: this.cfg.endpoint,
      bucket: this.cfg.bucket,
      keyPrefix: this.cfg.keyPrefix,
      version: this.revisionVersion,
    };
  }

  /**
   * WR-491: live-revise the offload config — the endpoint, bucket,
   * region, key prefix, access key id, secret reference, flags, and
   * timeout — with no restart. The patch is partial: an omitted field
   * keeps its live value. The whole patch is validated first by
   * re-resolving the merged options with `resolveAuditS3Config` —
   * the same gates construction uses — so an illegal value throws
   * `RangeError` and the live config stays completely unchanged. The
   * new config applies from the next segment (a revision landing
   * between two segments of one scan sends the later segment to the
   * new target); an upload already in flight finishes on the config
   * it started with — `uploadSegment` captures its config up front,
   * so one segment's signing and PUT never split across two targets.
   * `sealedDir` and `secretResolver` are never revised: a patch
   * carrying them leaves the live values untouched. A patch identical
   * to the live values is a silent no-op. Stats counters are not
   * reset by a revision and dry-run keys only ever append — a
   * revision loses no segments and replays none: segments already
   * marked `.uploaded` are never re-scanned, and pending segments
   * upload on the next scan under the new target and key prefix
   * (deterministic keys, so the old bucket keeps no stray object).
   * The offloader itself holds no audit policy — the server audits a
   * real revision as `audit_sink_revised` (endpoint origin, bucket,
   * and key prefix only).
   */
  reviseOptions(patch: AuditS3Revision): void {
    if (patch === null || typeof patch !== "object" || Array.isArray(patch)) {
      throw new RangeError(
        `audit S3 offload: revision patch must be an object, got ${JSON.stringify(patch)}`
      );
    }
    // Only the revisable fields are picked up: `sealedDir` and
    // `secretResolver` can never ride along in a patch, by
    // construction.
    const merged: AuditS3OffloadConfig = {
      ...this.liveOpts,
      ...(patch.endpoint !== undefined ? { endpoint: patch.endpoint } : {}),
      ...(patch.bucket !== undefined ? { bucket: patch.bucket } : {}),
      ...(patch.region !== undefined ? { region: patch.region } : {}),
      ...(patch.keyPrefix !== undefined ? { keyPrefix: patch.keyPrefix } : {}),
      ...(patch.accessKeyId !== undefined ? { accessKeyId: patch.accessKeyId } : {}),
      ...(patch.secretRef !== undefined ? { secretRef: patch.secretRef } : {}),
      ...(patch.deleteLocalAfterUpload !== undefined
        ? { deleteLocalAfterUpload: patch.deleteLocalAfterUpload }
        : {}),
      ...(patch.dryRun !== undefined ? { dryRun: patch.dryRun } : {}),
      ...(patch.requestTimeoutMs !== undefined ? { requestTimeoutMs: patch.requestTimeoutMs } : {}),
    };
    // Validate-then-apply: the merged config must pass the
    // construction gates before the live config moves.
    const next = resolveAuditS3Config(merged);
    if (auditS3ConfigsEqual(this.cfg, next)) return; // Same-value revision: silent no-op.
    this.cfg = next;
    this.liveOpts = merged;
    this.revisionVersion += 1;
  }

  /**
   * Upload one sealed segment. Throws `AuditS3Error` on any failure
   * (missing secret, transport error, non-2xx status). Idempotent: the
   * object key is deterministic, so a retry of the same segment is a
   * PUT to the same key — no duplicate objects.
   */
  async uploadSegment(fileName: string): Promise<AuditUploadResult> {
    // WR-491: capture the config up front — a revision landing
    // mid-upload must not split one segment's key, signing, and PUT
    // across two targets; the segment finishes on the config it
    // started with.
    const cfg = this.cfg;
    const key = this.objectKeyFor(cfg, fileName);
    if (cfg.dryRun === true) {
      this.dryRunKeys.push(key);
      return { segment: fileName, key, ok: true, dryRun: true };
    }
    const localPath = join(cfg.sealedDir, fileName);
    let body: Buffer;
    try {
      body = readFileSync(localPath);
    } catch (err) {
      throw new AuditS3Error(fileName, `cannot read sealed segment: ${(err as Error).message}`);
    }
    const secret = cfg.secretResolver(cfg.secretRef);
    if (secret === undefined || secret === "") {
      throw new AuditS3Error(
        fileName,
        `secret unavailable (secretRef "${cfg.secretRef}" did not resolve)`
      );
    }
    const payloadHash = createHash("sha256").update(body).digest("hex");
    const signed = signAwsSigV4({
      method: "PUT",
      url: this.objectUrl(cfg, key),
      body,
      credentials: { accessKeyId: cfg.accessKeyId, secretAccessKey: secret },
      region: cfg.region,
      service: "s3",
      extraSignedHeaders: { "x-amz-content-sha256": payloadHash },
    });
    const status = await this.putObject(cfg, key, body, signed, payloadHash);
    if (status < 200 || status >= 300) {
      throw new AuditS3Error(fileName, `PUT ${cfg.endpoint}/${cfg.bucket}/${key} -> HTTP ${status}`);
    }
    this.markUploaded(localPath, cfg);
    this.uploaded += 1;
    return { segment: fileName, key, ok: true };
  }

  /**
   * Scan the sealed directory and upload every pending segment.
   * Never throws: each segment's failure is counted in
   * `uploadFailures` and returned in its result — the next scan
   * retries it.
   */
  async scanAndUpload(): Promise<AuditUploadResult[]> {
    const results: AuditUploadResult[] = [];
    for (const fileName of this.pendingSegments()) {
      try {
        results.push(await this.uploadSegment(fileName));
      } catch (err) {
        this.uploadFailures += 1;
        results.push({
          segment: fileName,
          key: this.segmentObjectKey(fileName),
          ok: false,
          error: (err as Error).message,
        });
      }
    }
    return results;
  }

  private objectUrl(cfg: ResolvedAuditS3Config, key: string): string {
    return `${cfg.endpoint}/${cfg.bucket}/${encodeS3Key(key)}`;
  }

  private putObject(
    cfg: ResolvedAuditS3Config,
    key: string,
    body: Buffer,
    signed: { authorization: string; amzDate: string },
    payloadHash: string
  ): Promise<number> {
    return new Promise((resolve, reject) => {
      const url = new URL(this.objectUrl(cfg, key));
      const requestFn = url.protocol === "https:" ? httpsRequest : httpRequest;
      const fail = (message: string): void => {
        reject(new AuditS3Error(basename(key), `PUT transport failed: ${message}`));
      };
      let req;
      try {
        req = requestFn(
          {
            protocol: url.protocol,
            hostname: url.hostname,
            port: url.port === "" ? undefined : Number(url.port),
            path: `${url.pathname}${url.search}`,
            method: "PUT",
            headers: {
              authorization: signed.authorization,
              "x-amz-date": signed.amzDate,
              "x-amz-content-sha256": payloadHash,
              "content-type": "application/json",
              "content-length": String(body.length),
            },
          },
          (res) => {
            // Drain the response body so the socket can be reused.
            res.on("data", () => undefined);
            res.on("end", () => resolve(res.statusCode ?? 0));
          }
        );
      } catch (err) {
        fail((err as Error).message);
        return;
      }
      req.on("error", (err) => fail(err.message));
      req.setTimeout(cfg.requestTimeoutMs, () => {
        req.destroy();
        fail(`timed out after ${cfg.requestTimeoutMs}ms`);
      });
      req.end(body);
    });
  }

  /**
   * Mark a segment as uploaded: keep the local bytes under
   * `<name>.jsonl.uploaded` (the default), or delete them when
   * `deleteLocalAfterUpload` is set. Failures are best-effort and
   * never thrown — the marker is bookkeeping, not the upload.
   */
  private markUploaded(localPath: string, cfg: ResolvedAuditS3Config): void {
    try {
      if (cfg.deleteLocalAfterUpload === true) {
        rmSync(localPath, { force: true });
      } else {
        renameSync(localPath, `${localPath}${AUDIT_UPLOADED_SUFFIX}`);
      }
    } catch {
      /* best effort: the segment will be re-uploaded (idempotent key) */
    }
  }
}
