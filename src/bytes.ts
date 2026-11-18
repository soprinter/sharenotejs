/**
 * Byte helpers shared by every module: strict lowercase hex, concatenation, fixed-width integers.
 *
 * @module
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

export { concatBytes, utf8ToBytes };

const HEX = /^(?:[0-9a-f]{2})*$/;

/** Whether `s` is lowercase hex of even length (the empty string included). */
export function isLowerHex(s: string): boolean {
  return HEX.test(s);
}

/** Whether `s` is exactly `2 * n` lowercase hex characters. */
export function isLowerHexOf(s: string, n: number): boolean {
  return s.length === 2 * n && HEX.test(s);
}

/** Lowercase hex of `b`. */
export function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Bytes of a lowercase, even-length hex string; throws on anything else. */
export function fromHex(s: string): Uint8Array {
  if (!isLowerHex(s)) throw new TypeError("not lowercase hex of even length");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Big-endian unsigned integer of `b`. */
export function bytesToBigInt(b: Uint8Array): bigint {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

/** `v` as exactly `n` big-endian bytes; throws if it does not fit. */
export function bigIntToBytes(v: bigint, n: number): Uint8Array {
  if (v < 0n || v >> BigInt(8 * n) !== 0n) throw new RangeError(`value does not fit in ${n} bytes`);
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** A reversed copy of `b`. */
export function reversed(b: Uint8Array): Uint8Array {
  return Uint8Array.from(b).reverse();
}

/** Whether two byte arrays are equal. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** `n` as 2 big-endian bytes. */
export function u16be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new RangeError("u16 out of range");
  return Uint8Array.of(n >> 8, n & 0xff);
}

/** `n` as 4 big-endian bytes. */
export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new RangeError("u32 out of range");
  return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

/** `n` as 4 little-endian bytes. */
export function u32le(n: number): Uint8Array {
  return u32be(n).reverse();
}

/** The 4 little-endian bytes of `b` at `i`, as an unsigned integer. */
export function readU32le(b: Uint8Array, i: number): number {
  return (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;
}

/** The 4 big-endian bytes of `b` at `i`, as an unsigned integer. */
export function readU32be(b: Uint8Array, i: number): number {
  return ((b[i]! << 24) | (b[i + 1]! << 16) | (b[i + 2]! << 8) | b[i + 3]!) >>> 0;
}

/** SHA-256. */
export function sha256Bytes(b: Uint8Array): Uint8Array {
  return sha256(b);
}

/** Lowercase hex SHA-256 of bytes, or of a string's UTF-8. */
export function sha256Hex(b: Uint8Array | string): string {
  return toHex(sha256(typeof b === "string" ? utf8ToBytes(b) : b));
}

/** Count of non-overlapping occurrences of `needle` in `hay`, and the index of the first (-1 if none). */
export function occurrences(hay: Uint8Array, needle: Uint8Array): { count: number; first: number } {
  let count = 0;
  let first = -1;
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    if (first < 0) first = i;
    count++;
    i += needle.length - 1;
  }
  return { count, first };
}

/**
 * SNP-01's decimal bound (§Decimals, P3F11-1): a decimal in any SNP tag, content or field is at most 20 digits unless
 * its SNP names another bound. Every reader checks the length of the text before it converts it.
 */
export const MAX_DIGITS = 20;

/**
 * The bound of the SNP-05 decimals that count weights: a `pay` tag's `<weight>` and a part's `cap_applied` (a weight
 * sum is below 2^401, a cap_applied below 2^448: 136 digits).
 */
export const MAX_WEIGHT_DIGITS = 160;

const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

/**
 * Whether `s` is a decimal integer without sign or leading zeros (`0` itself allowed) of at most `n` digits. The
 * length is checked first, so no longer text is scanned or converted.
 */
export function isDecimalN(s: string, n: number): boolean {
  return typeof s === "string" && s.length > 0 && s.length <= n && DECIMAL.test(s);
}

/** Whether `s` is a decimal integer without sign or leading zeros (`0` itself allowed), of at most {@link MAX_DIGITS} digits. */
export function isDecimal(s: string): boolean {
  return isDecimalN(s, MAX_DIGITS);
}

/** The bounded-decimal helper (P3F11-1): `s` read as a bigint when {@link isDecimalN}`(s, n)`, `undefined` otherwise. */
export function parseBig(s: string | undefined, n: number = MAX_DIGITS): bigint | undefined {
  return s !== undefined && isDecimalN(s, n) ? BigInt(s) : undefined;
}

/** {@link parseBig} for a value above 0. */
export function parsePositiveBig(s: string | undefined, n: number = MAX_DIGITS): bigint | undefined {
  return s === "0" ? undefined : parseBig(s, n);
}

/** The largest value of a field held in 64 bits. */
export const MAX_U64 = (1n << 64n) - 1n;

/** A field held in 64 bits (P3F11D-4): at most {@link MAX_DIGITS} digits and at most 2^64 − 1; `undefined` otherwise. */
export function parseU64(s: string | undefined): bigint | undefined {
  const v = parseBig(s);
  return v !== undefined && v <= MAX_U64 ? v : undefined;
}

/** The largest number that counts seconds or items in the SNPs: 2^53 − 1, which every common integer type holds exactly. */
export const MAX_NUMBER = Number.MAX_SAFE_INTEGER;

/**
 * An SNP number that counts seconds or items: a decimal without sign or leading zeros, from `min` to 2^53 − 1;
 * `undefined` otherwise (an amount, at most 20 digits, is read with {@link parseBig}).
 */
export function parseNumber(s: string | undefined, min = 0): number | undefined {
  if (s === undefined || !isDecimal(s) || s.length > 16) return undefined;
  const n = Number(s);
  return Number.isSafeInteger(n) && n >= min ? n : undefined;
}

/** Whether `s` is a positive decimal integer without sign or leading zeros, of at most {@link MAX_DIGITS} digits. */
export function isPositiveDecimal(s: string): boolean {
  return isDecimal(s) && s !== "0";
}

/** The UTF-8 length of `s` (a lone surrogate as U+FFFD, 3 bytes, as a JSON decoder reads it). */
export function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}
