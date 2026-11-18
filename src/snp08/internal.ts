/**
 * Internal helpers of the SNP-08 module that the shared modules will hold once the P3 branches merge: the
 * `created_at` bound (nostr, JS-1), the ChainId grammar and the chain records a found event is checked against
 * (types), a coinbase read from the start of longer data and the compact target (snp02). Not exported from the
 * package.
 *
 * @module
 * @internal
 */
import { readU32le } from "../bytes.js";
import { readCompactSize } from "../snp02/index.js";

// ---------------------------------------------------------------------------------------------- created_at (JS-1)

/** The largest `created_at` a Sharenote event may carry: 2^53 − 1. */
export const MAX_CREATED_AT = Number.MAX_SAFE_INTEGER;
/** The stable name of the `created_at` bound. */
export const CREATED_AT_RANGE = "created-at-range";

/** Whether `e` carries a `created_at` past 2^53 − 1 (a number past the safe range, or a bigint above the bound). */
export function createdAtOutOfRange(e: unknown): boolean {
  const c = (e as { created_at?: unknown } | null)?.created_at;
  return (typeof c === "number" && Number.isInteger(c) && c > MAX_CREATED_AT) || (typeof c === "bigint" && c > BigInt(MAX_CREATED_AT));
}

// ---------------------------------------------------------------------------------------------- ChainId

/** The longest chain id, in bytes. */
export const MAX_CHAIN_ID_LEN = 32;

/**
 * Whether `s` follows the ChainId grammar (sharenote.types.v1): a lowercase ASCII letter, then lowercase letters and
 * digits in segments joined by single hyphens, at most 32 bytes.
 */
export function isChainId(s: unknown): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > MAX_CHAIN_ID_LEN) return false;
  const first = s.charCodeAt(0);
  if (first < 0x61 || first > 0x7a || s[s.length - 1] === "-") return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39)) continue;
    if (c === 0x2d && s.charCodeAt(i - 1) !== 0x2d) continue;
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------------------------- chains

/** sharenote.types.v1 enum values a found event's check reads (the same numbers as the types module). */
export const MERGE_AUXPOW = 1;
export const BLOCK_HASH_SHA256D = 1;
export const ROLE_PARENT = 1;
export const ROLE_AUX = 2;

/**
 * The attributes of a registry chain that a found event's check reads; a `types` Chain record has them all (the
 * same names), so the package's chain registry can stand in for {@link FoundRegistry}.
 */
export interface FoundChain {
  readonly id: string;
  /** Proof-of-work id of its headers in the SNP-01 registry; `""` for the z-chain. */
  readonly algorithm: string;
  readonly roles: readonly number[];
  readonly auxChainId?: number;
  readonly chainIdMask: number;
  readonly auxPowFlag: number;
  readonly mergeScheme: number;
  readonly blockHash: number;
}

/** A registry of chains by ChainId: `lookup` returns undefined for a chain it does not know. */
export interface FoundRegistry {
  lookup(id: string): FoundChain | undefined;
}

const DOGE_MASK = 0xffff0000;
const BELLS_MASK = 0x001f0000;
const FLOKI_MASK = 0x003f0000;
const AUXPOW_FLAG = 1 << 8;

function aux(id: string, auxChainId: number, mask: number, roles: number[] = [ROLE_AUX]): FoundChain {
  return { id, algorithm: "scrypt", roles, auxChainId, chainIdMask: mask, auxPowFlag: AUXPOW_FLAG, mergeScheme: MERGE_AUXPOW, blockHash: BLOCK_HASH_SHA256D };
}

/** The built-in registry's chains, as go-sharenote's types.Default() holds them (only what a found check reads). */
const BUILTIN: readonly FoundChain[] = [
  { id: "zchain", algorithm: "", roles: [ROLE_AUX], auxChainId: 0x534e, chainIdMask: 0, auxPowFlag: 0, mergeScheme: MERGE_AUXPOW, blockHash: BLOCK_HASH_SHA256D },
  aux("flokicoin", 0x21, FLOKI_MASK, [ROLE_PARENT, ROLE_AUX]),
  aux("flokicoin-regtest", 0x21, FLOKI_MASK, [ROLE_PARENT, ROLE_AUX]),
  aux("dogecoin", 0x62, DOGE_MASK),
  aux("dogecoin-regtest", 0x62, DOGE_MASK),
  aux("pepecoin", 0x3f, DOGE_MASK),
  aux("pepecoin-regtest", 0x3f, DOGE_MASK),
  aux("trumpow", 0xa8, DOGE_MASK),
  aux("trumpow-regtest", 0xa8, DOGE_MASK),
  aux("bellscoin", 0x10, BELLS_MASK),
  aux("bellscoin-regtest", 0x10, BELLS_MASK),
  { id: "litecoin", algorithm: "scrypt", roles: [ROLE_PARENT], chainIdMask: 0, auxPowFlag: 0, mergeScheme: 0, blockHash: BLOCK_HASH_SHA256D },
  { id: "litecoin-regtest", algorithm: "scrypt", roles: [ROLE_PARENT], chainIdMask: 0, auxPowFlag: 0, mergeScheme: 0, blockHash: BLOCK_HASH_SHA256D },
].map((c) => Object.freeze({ ...c, roles: Object.freeze([...c.roles]) }));

const BUILTIN_MAP = new Map(BUILTIN.map((c) => [c.id, c]));

/** The built-in registry (the z-chain and the six chains on main net and regtest). */
export const DEFAULT_FOUND_REGISTRY: FoundRegistry = Object.freeze({
  lookup: (id: string) => BUILTIN_MAP.get(id), // a Map: "__proto__" and other inherited names are no chain
});

const trailingZeros = (m: number): number => (m === 0 ? 32 : 31 - Math.clz32(m & -m));

/** The chain id `c`'s node reads from a block version (its mask bits shifted down); 0 when it reads none. */
export function readChainId(c: FoundChain, version: number): number {
  if (c.chainIdMask === 0) return 0;
  return ((version & c.chainIdMask) >>> 0) >>> trailingZeros(c.chainIdMask);
}

// ---------------------------------------------------------------------------------------------- snp02 pieces

/**
 * Reads a coinbase (as snp02.parseCoinbase, without witness data) from the start of `b`, where more data may follow
 * it — as in an AuxPoW proof — and returns its length; `undefined` when it does not parse (go-sharenote
 * snp02.SplitCoinbase).
 */
export function coinbaseLength(b: Uint8Array): number | undefined {
  let i = 0;
  const left = () => b.length - i;
  if (left() < 4) return undefined;
  i = 4;
  const script = (): boolean => {
    const n = readCompactSize(b, i);
    if (!n || BigInt(b.length - n.next) < n.value) return false;
    i = n.next + Number(n.value);
    return true;
  };
  const nin = readCompactSize(b, i);
  if (!nin || nin.value === 0n) return undefined;
  i = nin.next;
  for (let k = 0n; k < nin.value; k++) {
    if (left() < 36) return undefined;
    i += 36;
    if (!script() || left() < 4) return undefined;
    i += 4;
  }
  const nout = readCompactSize(b, i);
  if (!nout) return undefined;
  i = nout.next;
  for (let k = 0n; k < nout.value; k++) {
    if (left() < 8) return undefined;
    i += 8;
    if (!script()) return undefined;
  }
  if (left() < 4) return undefined;
  return i + 4;
}

/** The target a compact `bits` encodes; 0 for a negative or overflowing encoding. */
export function compactTarget(bits: number): bigint {
  const exp = bits >>> 24;
  const mant = BigInt(bits & 0x007fffff);
  if (bits & 0x00800000) return 0n;
  if (exp <= 3) return mant >> BigInt(8 * (3 - exp));
  const t = mant << BigInt(8 * (exp - 3));
  return t >= 1n << 256n ? 0n : t;
}

/** Whether a raw (little-endian) proof-of-work hash clears the target `bits` encode. */
export function clearsBits(raw: Uint8Array, bits: number): boolean {
  const t = compactTarget(bits);
  let h = 0n;
  for (let i = raw.length - 1; i >= 0; i--) h = (h << 8n) | BigInt(raw[i]!);
  return t > 0n && h <= t;
}

/** The 4-byte little-endian word at `i`. */
export const u32At = readU32le;

// ---------------------------------------------------------------------------------------------- sizes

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

/**
 * The byte length of `v` as go-sharenote's evt.RumorSize writes it (Go's encoding/json): JSON.stringify's text, with
 * `<`, `>`, `&`, U+2028 and U+2029 escaped as `\u00XX` / `\u20XX`.
 */
export function goJsonLength(v: unknown): number {
  const s = JSON.stringify(v);
  let n = utf8Length(s);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x3c || c === 0x3e || c === 0x26) n += 5;
    else if (c === 0x2028 || c === 0x2029) n += 3;
  }
  return n;
}
