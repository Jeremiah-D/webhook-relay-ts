import {
  createDeflateRaw,
  createInflateRaw,
  constants as zlibConstants,
} from "node:zlib";

/**
 * WebSocket permessage-deflate (RFC 7692) for the WebSocket downstream
 * path (WR-46, see `src/websocket.ts`). Zero new dependencies
 * (`node:zlib` only).
 *
 * Negotiation model (deliberately strict, documented in `websocket.ts`):
 * the relay *offers* `permessage-deflate` with both no-context-takeover
 * parameters required:
 *
 *   Sec-WebSocket-Extensions: permessage-deflate;
 *     client_no_context_takeover; server_no_context_takeover
 *
 * Requiring `server_no_context_takeover` keeps decompression to one
 * independent inflate per message — no persistent inflater state rides
 * pooled connections, so a poisoned or half-read stream can never leak
 * into the next delivery. If the downstream answers `permessage-deflate`
 * without both parameters, the handshake fails (plain `Error` →
 * retryable) instead of silently mis-negotiating: per RFC 7692 §7.1.2.2
 * a server must not select the extension while rejecting the client's
 * required parameters.
 *
 * Wire form (RFC 7692 §7.2.1): compress with raw DEFLATE ending in a
 * `Z_SYNC_FLUSH`, then strip the trailing empty stored block
 * (`00 00 ff ff`); set RSV1 on the frame. Decompression appends the
 * trailer back and inflates. Context is never reused across messages,
 * so every message compresses and decompresses independently.
 *
 * Compression is opportunistic: payloads below `thresholdBytes` go out
 * untouched, and a payload whose compressed form is not smaller than the
 * original also goes out untouched — deflate must never expand the wire.
 */

/** The exact offer the relay sends on the upgrade request. */
export const PERMESSAGE_DEFLATE_OFFER =
  "permessage-deflate; client_no_context_takeover; server_no_context_takeover";

/** The 4 trailer octets stripped after compression, re-appended before inflation. */
const DEFLATE_TRAILER = Buffer.from([0x00, 0x00, 0xff, 0xff]);

/**
 * A final empty stored block (`BFINAL=1, BTYPE=00`, LEN=0), appended
 * after the trailer at decompression time. The trailer's sync flush
 * leaves the inflater byte-aligned at a block boundary but the stream
 * unterminated (`BFINAL=0` everywhere), so the old write+flush form
 * had to guess completion from the flush callback — and under load a
 * corrupt frame's zlib error could be delivered after that callback
 * resolved the promise (CI runs 48344951322, 50622831248). Terminating
 * the stream with this block lets `end()` drive completion instead:
 * a good frame emits `end`, a corrupt frame emits `error` first, and
 * the ordering is the stream's own, not a callback race.
 */
const DEFLATE_FINAL_EMPTY_BLOCK = Buffer.from([0x01, 0x00, 0x00, 0xff, 0xff]);

/** Default payload size (bytes) at which permessage-deflate kicks in. */
export const DEFAULT_DEFLATE_THRESHOLD_BYTES = 1024;

/**
 * Default cap (bytes) on the inflated output of one decompressed
 * message (WR-161). 8MiB sits far above any legitimate event envelope
 * while keeping a decompression bomb cheap to reject — the output
 * accumulator short-circuits instead of building an unbounded Buffer.
 */
export const DEFAULT_MAX_INFLATED_BYTES = 8 * 1024 * 1024;

/** Tuning for permessage-deflate. Presence of the option object (or `true`) opts in. */
export interface PerMessageDeflateOptions {
  /**
   * Payloads smaller than this are sent as-is. Default: 1024. Must be a
   * positive integer.
   */
  thresholdBytes?: number;
  /**
   * Cap on the inflated bytes of one decompressed message
   * (decompression-bomb guard, WR-161). Default: 8MiB. Must be a
   * positive integer. The output accumulator checks every chunk and
   * aborts the inflate as soon as the running total passes the cap —
   * a small compressed frame that expands past it never materializes
   * as a full Buffer.
   */
  maxInflatedBytes?: number;
}

/** Validated deflate options, or `undefined` when the extension is off. */
export interface ResolvedPerMessageDeflate {
  thresholdBytes: number;
  maxInflatedBytes: number;
}

/**
 * Validate the `permessageDeflate` pool option once, at startup.
 * `true` enables with defaults; `false`/`undefined` disables.
 * Throws `RangeError` on bad values.
 */
export function resolvePerMessageDeflate(
  opt: boolean | PerMessageDeflateOptions | undefined
): ResolvedPerMessageDeflate | undefined {
  if (opt === undefined || opt === false) return undefined;
  if (opt === true)
    return {
      thresholdBytes: DEFAULT_DEFLATE_THRESHOLD_BYTES,
      maxInflatedBytes: DEFAULT_MAX_INFLATED_BYTES,
    };
  if (opt === null || typeof opt !== "object" || Array.isArray(opt)) {
    throw new RangeError("permessageDeflate must be a boolean or an options object");
  }
  // Note: `??` is not used here on purpose — an explicit null must fail
  // validation like any other non-integer, matching compressOutbound.
  const thresholdBytes =
    opt.thresholdBytes === undefined ? DEFAULT_DEFLATE_THRESHOLD_BYTES : opt.thresholdBytes;
  if (!Number.isInteger(thresholdBytes) || thresholdBytes <= 0) {
    throw new RangeError(
      `permessageDeflate.thresholdBytes must be a positive integer, got ${JSON.stringify(opt.thresholdBytes)}`
    );
  }
  const maxInflatedBytes =
    opt.maxInflatedBytes === undefined ? DEFAULT_MAX_INFLATED_BYTES : opt.maxInflatedBytes;
  if (!Number.isInteger(maxInflatedBytes) || maxInflatedBytes <= 0) {
    throw new RangeError(
      `permessageDeflate.maxInflatedBytes must be a positive integer, got ${JSON.stringify(opt.maxInflatedBytes)}`
    );
  }
  return { thresholdBytes, maxInflatedBytes };
}

/** Parameters the relay honors from the server's extension response. */
export interface NegotiatedDeflate {
  /**
   * LZ77 window bits for *our* compressor (from the server's
   * `client_max_window_bits`, default 15). `server_max_window_bits` is
   * accepted but ignored: a stream produced with a smaller window always
   * inflates under a 15-bit window.
   */
  windowBits: number;
}

/**
 * Parse the server's `Sec-WebSocket-Extensions` response header after we
 * offered {@link PERMESSAGE_DEFLATE_OFFER}.
 *
 * Returns `null` when the server did not select permessage-deflate (the
 * connection then works uncompressed). Returns the negotiated parameters
 * when it did. Throws when the server selected permessage-deflate but
 * violated the negotiation: missing either required no-context-takeover
 * parameter, an out-of-range `client_max_window_bits`, or an unknown
 * parameter — the handshake must fail rather than run on parameters we
 * cannot honor.
 */
export function negotiatePerMessageDeflate(
  responseHeader: string | undefined
): NegotiatedDeflate | null {
  if (responseHeader === undefined || responseHeader.trim() === "") return null;
  // Split extensions on commas; parameter values here are simple tokens
  // or quoted strings without commas, so a plain split is sound.
  for (const ext of responseHeader.split(",")) {
    const tokens = ext.split(";").map((t) => t.trim());
    if (tokens[0].toLowerCase() !== "permessage-deflate") continue;
    let clientNoTakeover = false;
    let serverNoTakeover = false;
    let windowBits = 15;
    for (const token of tokens.slice(1)) {
      const eq = token.indexOf("=");
      const name = (eq < 0 ? token : token.slice(0, eq)).trim().toLowerCase();
      const rawValue = eq < 0 ? "" : token.slice(eq + 1).trim();
      // Strip one layer of DQUOTE, per RFC 6455 quoted-string values.
      const value =
        rawValue.length >= 2 && rawValue.startsWith('"') && rawValue.endsWith('"')
          ? rawValue.slice(1, -1)
          : rawValue;
      if (name === "client_no_context_takeover") {
        clientNoTakeover = true;
      } else if (name === "server_no_context_takeover") {
        serverNoTakeover = true;
      } else if (name === "client_max_window_bits") {
        const bits = Number(value);
        if (!Number.isInteger(bits) || bits < 8 || bits > 15) {
          throw new Error(
            `websocket: bad permessage-deflate client_max_window_bits ${JSON.stringify(value)}`
          );
        }
        windowBits = bits;
      } else if (name === "server_max_window_bits") {
        // Accepted, ignored: safe for inflation (see NegotiatedDeflate).
      } else {
        throw new Error(`websocket: unsupported permessage-deflate parameter ${JSON.stringify(name)}`);
      }
    }
    if (!clientNoTakeover || !serverNoTakeover) {
      throw new Error(
        "websocket: permessage-deflate response lacks a required no_context_takeover parameter"
      );
    }
    return { windowBits };
  }
  return null;
}

/**
 * Compress one message per RFC 7692 §7.2.1: fresh raw-deflate context,
 * `Z_SYNC_FLUSH` terminator, trailing `00 00 ff ff` stripped. Never
 * reuses context across messages (we offered `client_no_context_takeover`
 * and must honor it). Resolves to the exact wire bytes for an RSV1 frame.
 */
export function compressMessage(payload: Buffer, windowBits = 15): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    if (!Number.isInteger(windowBits) || windowBits < 8 || windowBits > 15) {
      reject(new Error(`websocket: windowBits out of range: ${windowBits}`));
      return;
    }
    const deflate = createDeflateRaw({ windowBits });
    const chunks: Buffer[] = [];
    // Settle-once guard (same shape as gunzipCapped in gzip.ts): a zlib
    // error may arrive via the 'error' event or via a write/flush
    // callback, and whichever fires first must win — a callback that
    // carries an error must never fall through to resolve.
    let settled = false;
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      deflate.destroy();
      reject(err);
    };
    const succeed = (buf: Buffer): void => {
      if (settled) return;
      settled = true;
      deflate.destroy();
      resolve(buf);
    };
    deflate.on("error", fail);
    // The write callback fires once the payload reached the native
    // layer; only then is the flush guaranteed to cover all of it.
    deflate.write(payload, (err) => {
      if (err) return fail(err);
      deflate.flush(zlibConstants.Z_SYNC_FLUSH, (err) => {
        if (err) return fail(err);
        let chunk: Buffer | null;
        // Drain synchronously: at flush completion every output byte is
        // already in the readable buffer, so read() cannot miss any.
        while ((chunk = deflate.read()) !== null) chunks.push(chunk);
        const full = Buffer.concat(chunks);
        // The sync flush always ends the stream with the empty stored
        // block 00 00 ff ff; strip it per RFC 7692 §7.2.1.
        succeed(full.subarray(0, full.length - DEFLATE_TRAILER.length));
      });
    });
  });
}

/**
 * One inflate's output passed `maxInflatedBytes` (WR-161): the peer
 * sent a decompression bomb. The accumulator already destroyed the
 * stream, so the caller must fail the connection (1009) instead of
 * retrying the message.
 */
export class WsInflateBombError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WsInflateBombError";
  }
}

/**
 * Decompress one RSV1 message: append the `00 00 ff ff` trailer stripped
 * by the compressor, then inflate with a fresh context (the server
 * negotiated `server_no_context_takeover`, so messages are independent).
 * Rejects on corrupt input — a tampered compressed frame fails the
 * delivery instead of producing garbage bytes.
 *
 * WR-161 decompression-bomb guard: `maxInflatedBytes` (default 8MiB)
 * caps the inflated output. Every output chunk is accounted during the
 * accumulation drain and the inflate is destroyed the moment the
 * running total passes the cap, so a small compressed frame that
 * expands past it never materializes as a full Buffer. Rejects with
 * {@link WsInflateBombError} in that case, `RangeError` on an illegal
 * cap.
 */

export function decompressMessage(
  payload: Buffer,
  maxInflatedBytes: number = DEFAULT_MAX_INFLATED_BYTES
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    if (!Number.isInteger(maxInflatedBytes) || maxInflatedBytes <= 0) {
      reject(
        new RangeError(
          `websocket: maxInflatedBytes must be a positive integer, got ${JSON.stringify(maxInflatedBytes)}`
        )
      );
      return;
    }
    const inflate = createInflateRaw();
    const chunks: Buffer[] = [];
    let inflatedBytes = 0;
    // Settle-once guard (same shape as gunzipCapped in gzip.ts): the
    // bomb guard can settle from a `data` event while an `error` or
    // `end` is already queued behind it, and whichever settles first
    // wins.
    let settled = false;
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      inflate.destroy();
      reject(new Error(`websocket: permessage-deflate decompression failed: ${err.message}`));
    };
    const failBomb = (): void => {
      if (settled) return;
      settled = true;
      inflate.destroy();
      reject(
        new WsInflateBombError(
          `websocket: permessage-deflate output exceeds maxInflatedBytes ${maxInflatedBytes}`
        )
      );
    };
    inflate.on("error", fail);
    // Account each chunk as it lands — the WR-161 bomb guard fires
    // during accumulation, before the pieces are concatenated.
    inflate.on("data", (chunk: Buffer) => {
      inflatedBytes += chunk.length;
      if (inflatedBytes > maxInflatedBytes) return failBomb();
      chunks.push(chunk);
    });
    inflate.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    // Terminate the sync-flushed stream with a final empty stored
    // block (see DEFLATE_FINAL_EMPTY_BLOCK) so `end()` is well-defined:
    // without it the inflater is unterminated and ending it rejects
    // with Z_BUF_ERROR even for a good frame.
    inflate.end(Buffer.concat([payload, DEFLATE_TRAILER, DEFLATE_FINAL_EMPTY_BLOCK]));
  });
}

/**
 * Opportunistic compression for one outbound message: compress when the
 * payload reaches `thresholdBytes` *and* the compressed form is strictly
 * smaller — otherwise return the original bytes. Never expands the wire.
 */
export async function maybeCompressMessage(
  payload: Buffer,
  thresholdBytes: number,
  windowBits = 15
): Promise<{ bytes: Buffer; compressed: boolean }> {
  if (payload.length < thresholdBytes) return { bytes: payload, compressed: false };
  const compressed = await compressMessage(payload, windowBits);
  if (compressed.length >= payload.length) return { bytes: payload, compressed: false };
  return { bytes: compressed, compressed: true };
}
