/**
 * SNP-01 §The record, §Algorithms and §Verification (record checks 1–5): the SN4U binary record, its encoder and
 * parser, the algorithm registry and the verdicts.
 *
 * @module
 */
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToBigInt, concatBytes, toHex, u16be } from "../bytes.js";
import { isXOnly } from "../nostr.js";
import { type ZBit, isZBit, target } from "./arith.js";

/** The record tag `SN4U`. */
export const RECORD_TAG = Uint8Array.of(0x53, 0x4e, 0x34, 0x55);
/** The only record version this SDK knows. */
export const RECORD_VERSION = 1;
/** Largest length a `u16` length prefix can state. */
export const MAX_FIELD_LENGTH = 0xffff;

/** The fields of a version-1 record. */
export interface RecordFields {
  readonly algorithm: string;
  /** The credited identity: a BIP-340 x-only public key, 32 bytes. */
  readonly identity: Uint8Array;
  readonly zbit: ZBit;
  /** Optional scope; empty ⇒ unbound. */
  readonly binding: Uint8Array;
  /** The only field varied while mining. */
  readonly nonce: Uint8Array;
}

/** A verdict (SNP-01 §Verification). */
export type Verdict = "ATTRIBUTED" | "REJECT" | "SKIP";

/** The outcome of verifying a record or a note event. */
export interface Verification {
  readonly verdict: Verdict;
  /** The check that decided a `REJECT` or `SKIP`: 1–6 (record 1–5, event 6). */
  readonly check?: number;
  /** Why it failed, e.g. `"tag"`, `"version"`, `"work"`; an algorithm may add its own step (SNP-02: `"5.3"`). */
  readonly reason?: string;
  /** The parsed fields, once checks 1–4 passed. */
  readonly fields?: RecordFields;
  /** The proof hash `H`, once the work was computed (big-endian bytes). */
  readonly hash?: Uint8Array;
}

/** The outcome of an algorithm's work check (record check 5). */
export type WorkResult =
  | { readonly ok: true; readonly hash: Uint8Array }
  | { readonly ok: false; readonly reason: string; readonly hash?: Uint8Array };

/** A registry entry: an algorithm id and its work check. */
export interface Algorithm {
  readonly id: string;
  /** Record check 5 for this algorithm: computes `H` and compares it with the Z-bit's target. */
  work(record: Uint8Array, fields: RecordFields): WorkResult;
}

/** An algorithm registry, by id. */
export type Registry = ReadonlyMap<string, Algorithm>;

/** `SHA-256(SHA-256(b))`. */
export function sha256d(b: Uint8Array): Uint8Array {
  return sha256(sha256(b));
}

/** `scrypt(b, salt = b, N = 1024, r = 1, p = 1, 32 bytes)`. */
export function scrypt1024(b: Uint8Array): Uint8Array {
  return scrypt(b, b, { N: 1024, r: 1, p: 1, dkLen: 32 });
}

/** Check 5 for a hash read as a big-endian integer: `H ≤ T(z-bit)`. */
export function workAgainst(hash: Uint8Array, zbit: ZBit): WorkResult {
  return bytesToBigInt(hash) <= target(zbit) ? { ok: true, hash } : { ok: false, reason: "work", hash };
}

function wholeRecordAlgorithm(id: string, h: (b: Uint8Array) => Uint8Array): Algorithm {
  return Object.freeze({ id, work: (record: Uint8Array, f: RecordFields) => workAgainst(h(record), f.zbit) });
}

/** `sha256d`: `H = SHA-256(SHA-256(record))`. */
export const SHA256D: Algorithm = wholeRecordAlgorithm("sha256d", sha256d);
/** `scrypt`: `H = scrypt(record, salt = record, N = 1024, r = 1, p = 1, 32 bytes)`. */
export const SCRYPT: Algorithm = wholeRecordAlgorithm("scrypt", scrypt1024);

/** The SNP-01 version-1 registry: `sha256d` and `scrypt`. */
export const SNP01_REGISTRY: Registry = registry([SHA256D, SCRYPT]);

/** A registry of the given algorithms; ids must be unique and valid. */
export function registry(algorithms: Iterable<Algorithm>): Registry {
  const m = new Map<string, Algorithm>();
  for (const a of algorithms) {
    if (!isAlgorithmId(a.id)) throw new TypeError(`invalid algorithm id: ${a.id}`);
    if (m.has(a.id)) throw new TypeError(`duplicate algorithm id: ${a.id}`);
    m.set(a.id, a);
  }
  return m;
}

/**
 * Whether `s` is lowercase ASCII as check 3 reads it: visible ASCII (0x21–0x7E) with no uppercase letter. The empty
 * string passes (it then names no registry id: `SKIP`).
 */
export function isLowercaseAscii(s: string): boolean {
  return /^[\x21-\x40\x5b-\x7e]*$/.test(s);
}

/** Whether `s` can be an algorithm id: non-empty lowercase ASCII, at most 65,535 bytes. */
export function isAlgorithmId(s: string): boolean {
  return s.length > 0 && s.length <= MAX_FIELD_LENGTH && isLowercaseAscii(s);
}

/** Encodes a version-1 record. Throws on a field the record cannot carry. */
export function encodeRecord(f: RecordFields): Uint8Array {
  if (!isAlgorithmId(f.algorithm)) throw new TypeError("algorithm must be non-empty lowercase ASCII");
  if (f.identity.length !== 32) throw new TypeError("identity must be 32 bytes");
  if (!isZBit(f.zbit)) throw new RangeError("invalid Z-bit");
  if (f.binding.length > MAX_FIELD_LENGTH || f.nonce.length > MAX_FIELD_LENGTH) throw new RangeError("field longer than 65535 bytes");
  const a = new TextEncoder().encode(f.algorithm);
  return concatBytes(
    RECORD_TAG,
    Uint8Array.of(RECORD_VERSION),
    u16be(a.length),
    a,
    f.identity,
    Uint8Array.of(f.zbit.z, f.zbit.cc),
    u16be(f.binding.length),
    f.binding,
    u16be(f.nonce.length),
    f.nonce,
  );
}

/** Checks 1–4 passed: the fields. Otherwise the verdict and the failing check. */
export type ParseResult =
  | { readonly ok: true; readonly fields: RecordFields }
  | { readonly ok: false; readonly verdict: "REJECT" | "SKIP"; readonly check: number; readonly reason: string };

const fail = (verdict: "REJECT" | "SKIP", check: number, reason: string): ParseResult => ({ ok: false, verdict, check, reason });

/**
 * Record checks 1–4 (SNP-01 §Verification), in order; the first failure decides. A record cut short before its
 * version or algorithm can be read is `REJECT` (check 4: bytes missing).
 */
export function parseRecord(rec: Uint8Array, reg: Registry = SNP01_REGISTRY): ParseResult {
  return parseWith(rec, (id) => reg.has(id));
}

/** Checks 1–4 with every well-formed algorithm id taken as known: the record's structure alone. */
export function decodeRecord(rec: Uint8Array): ParseResult {
  return parseWith(rec, () => true);
}

function parseWith(rec: Uint8Array, known: (id: string) => boolean): ParseResult {
  for (let i = 0; i < 4; i++) if (rec[i] !== RECORD_TAG[i]) return fail("REJECT", 1, "tag");
  if (rec.length < 5) return fail("REJECT", 4, "truncated");
  if (rec[4] !== RECORD_VERSION) return fail("SKIP", 2, "version");
  let i = 5;
  const take = (): Uint8Array | undefined => {
    if (i + 2 > rec.length) return undefined;
    const n = (rec[i]! << 8) | rec[i + 1]!;
    if (i + 2 + n > rec.length) return undefined;
    const v = rec.subarray(i + 2, i + 2 + n);
    i += 2 + n;
    return v;
  };
  const algoBytes = take();
  if (algoBytes === undefined) return fail("REJECT", 4, "truncated");
  if (algoBytes.some((b) => b < 0x21 || b > 0x7e || (b >= 0x41 && b <= 0x5a))) return fail("REJECT", 3, "algorithm-case");
  const algorithm = String.fromCharCode(...algoBytes);
  if (!known(algorithm)) return fail("SKIP", 3, "algorithm");
  if (i + 34 > rec.length) return fail("REJECT", 4, "truncated");
  const identity = rec.slice(i, i + 32);
  const zbit = { z: rec[i + 32]!, cc: rec[i + 33]! };
  i += 34;
  const binding = take();
  if (binding === undefined) return fail("REJECT", 4, "truncated");
  const nonce = take();
  if (nonce === undefined) return fail("REJECT", 4, "truncated");
  if (i !== rec.length) return fail("REJECT", 4, "trailing");
  if (!isXOnly(identity)) return fail("REJECT", 4, "identity");
  if (zbit.z < 1) return fail("REJECT", 4, "z");
  if (zbit.cc > 99) return fail("REJECT", 4, "cc");
  return { ok: true, fields: { algorithm, identity, zbit, binding: binding.slice(), nonce: nonce.slice() } };
}

/** Record checks 1–5 (SNP-01 §Verification): the verdict, the fields and `H`. */
export function verifyRecord(rec: Uint8Array, reg: Registry = SNP01_REGISTRY): Verification {
  const p = parseRecord(rec, reg);
  if (!p.ok) return { verdict: p.verdict, check: p.check, reason: p.reason };
  const w = reg.get(p.fields.algorithm)!.work(rec, p.fields);
  if (!w.ok) return { verdict: "REJECT", check: 5, reason: w.reason, fields: p.fields, ...(w.hash ? { hash: w.hash } : {}) };
  return { verdict: "ATTRIBUTED", fields: p.fields, hash: w.hash };
}

/** A note's key `<algorithm>:<H>`, `H` in 64 lowercase hex: one note, however many events carry it. */
export function noteKey(algorithm: string, hash: Uint8Array): string {
  return `${algorithm}:${toHex(hash)}`;
}

/** Options for {@link mineRecord}. */
export interface MineOptions {
  /** First nonce tried; default 0. */
  start?: bigint;
  /** Nonce length in bytes, big-endian; default 4. */
  nonceLength?: number;
  /** Give up after this many attempts; default unbounded. */
  maxAttempts?: number;
  registry?: Registry;
}

/**
 * Searches nonces from `start` until the record clears its Z-bit. Only for algorithms whose work hashes the whole
 * record (`sha256d`, `scrypt`); a merged note is built from a parent header instead (SNP-02).
 */
export function mineRecord(f: Omit<RecordFields, "nonce">, opts: MineOptions = {}): Uint8Array {
  const reg = opts.registry ?? SNP01_REGISTRY;
  const algo = reg.get(f.algorithm);
  if (!algo) throw new TypeError(`unknown algorithm: ${f.algorithm}`);
  const len = opts.nonceLength ?? 4;
  const limit = 1n << BigInt(8 * len);
  let n = opts.start ?? 0n;
  for (let tries = 0; opts.maxAttempts === undefined || tries < opts.maxAttempts; tries++, n++) {
    if (n >= limit) break;
    const nonce = new Uint8Array(len);
    let v = n;
    for (let k = len - 1; k >= 0; k--, v >>= 8n) nonce[k] = Number(v & 0xffn);
    const fields = { ...f, nonce };
    const rec = encodeRecord(fields);
    if (algo.work(rec, fields).ok) return rec;
  }
  throw new RangeError("no nonce found");
}
