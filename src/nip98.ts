/**
 * NIP-98 HTTP Auth, as SNP-06 (orders), SNP-07 (NSP calls) and SNP-09 (caller proof) use it: a signed
 * `kind:27235` event naming the URL and method, with `payload` over the request body.
 *
 * @module
 */
import { sha256Hex } from "./bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, readEvent, single, verifyEvent } from "./nostr.js";
import { parseJson } from "./json.js";

/** The NIP-98 event kind. */
export const KIND_HTTP_AUTH = 27235;

/** NIP-98's suggested time window, in seconds. */
export const DEFAULT_WINDOW = 60;

/** Inputs of a NIP-98 event. */
export interface HttpAuthInput {
  url: string;
  method: string;
  /** The request body; adds the `payload` tag (SHA-256 of the body, lowercase hex). */
  body?: Uint8Array | string;
  created_at: number;
  /** Extra tags, e.g. SNP-09's `["sharenote", <hex>]`. */
  tags?: Tag[];
}

/** The unsigned NIP-98 event for a request. */
export function httpAuthTemplate(input: HttpAuthInput): EventTemplate {
  const tags: Tag[] = [
    ["u", input.url],
    ["method", input.method],
  ];
  if (input.body !== undefined) tags.push(["payload", sha256Hex(input.body)]);
  for (const t of input.tags ?? []) tags.push([...t]);
  return { kind: KIND_HTTP_AUTH, created_at: input.created_at, tags, content: "" };
}

/** Padded base64 (RFC 4648 §4) of the event's JSON. */
export function encodeHttpAuth(event: NostrEvent): string {
  return base64Encode(new TextEncoder().encode(JSON.stringify(event)));
}

/** The `Authorization` header value: `Nostr <base64 event>`. */
export function authorizationHeader(event: NostrEvent): string {
  return `Nostr ${encodeHttpAuth(event)}`;
}

/**
 * Reads an event carried as base64 on a bytes path (SNP-01 §Reading JSON: the SNP-07 authorization value after its
 * scheme, the SNP-09 `Sharenote-Auth` value; P3F5-1): `enc`, at most `maxLen` characters, must be the canonical padded
 * standard base64 of its bytes (it decodes and re-encodes to itself: no line break, no other alphabet, padding
 * written, zero pad bits), and those bytes are read with {@link readEvent} — never a lenient decoder that skips line
 * breaks, folds key case, keeps the last of two keys or reads an invalid byte as U+FFFD. `undefined` for anything
 * else (a `created_at` past 2^53 − 1 included). The one reader both paths share.
 */
export function readBase64Event(enc: string, maxLen: number): NostrEvent | undefined {
  if (enc === "" || enc.length > maxLen) return undefined;
  const b = base64Decode(enc);
  if (b === undefined) return undefined;
  const r = readEvent(b);
  return r.ok ? { id: "", sig: "", ...r.event } : undefined;
}

/**
 * The event inside padded base64, or `undefined` when it does not decode to JSON. A number written with a fraction or
 * exponent (`27235.0`) is not a `number` in the result, so it is no NIP-01 integer to {@link checkHttpAuth}.
 */
export function decodeHttpAuth(token: string): unknown {
  const bytes = base64Decode(token);
  if (bytes === undefined) return undefined;
  try {
    return parseJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return undefined;
  }
}

/** Why a NIP-98 event does not authorize a request. */
export type HttpAuthFailure = "decode" | "signature" | "kind" | "time" | "url" | "method" | "payload";

/** What a request must match. */
export interface HttpAuthExpect {
  url: string;
  method: string;
  /** The request body, when it has one: `payload` must then be its SHA-256. */
  body?: Uint8Array | string;
  now: number;
  /** Accepted distance between `created_at` and `now`, in seconds; default {@link DEFAULT_WINDOW}. */
  window?: number;
}

/** Checks a decoded NIP-98 event against a request. Returns the signed event, or the first failure. */
export function checkHttpAuth(event: unknown, expect: HttpAuthExpect): { ok: true; event: NostrEvent } | { ok: false; reason: HttpAuthFailure } {
  if (!verifyEvent(event)) return { ok: false, reason: "signature" };
  if (event.kind !== KIND_HTTP_AUTH) return { ok: false, reason: "kind" };
  if (Math.abs(event.created_at - expect.now) > (expect.window ?? DEFAULT_WINDOW)) return { ok: false, reason: "time" };
  if (single(event.tags, "u") !== expect.url) return { ok: false, reason: "url" };
  if (single(event.tags, "method") !== expect.method) return { ok: false, reason: "method" };
  if (expect.body !== undefined && single(event.tags, "payload") !== sha256Hex(expect.body)) return { ok: false, reason: "payload" };
  return { ok: true, event };
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Padded base64 (RFC 4648 §4). */
export function base64Encode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]!;
    s += i + 1 < b.length ? B64[(n >> 6) & 63]! : "=";
    s += i + 2 < b.length ? B64[n & 63]! : "=";
  }
  return s;
}

/** Bytes of canonical padded base64 (RFC 4648 §4), or `undefined`. */
export function base64Decode(s: string): Uint8Array | undefined {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return undefined;
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const v = [0, 1, 2, 3].map((k) => (s[i + k] === "=" ? 0 : B64.indexOf(s[i + k]!)));
    const n = (v[0]! << 18) | (v[1]! << 12) | (v[2]! << 6) | v[3]!;
    for (const byte of [(n >> 16) & 255, (n >> 8) & 255, n & 255]) if (o < out.length) out[o++] = byte;
  }
  return base64Encode(out) === s ? out : undefined;
}
