/**
 * ChainId: a registry-assigned stable string naming a chain.
 *
 * @module
 */
import { TypesError } from "./errors.js";

/** A chain id: `"flokicoin"`, `"dogecoin-regtest"`. */
export type ChainId = string;

/** The longest chain id, in bytes. */
export const MAX_CHAIN_ID_LEN = 32;

/** The registry's chain ids. */
export const ZCHAIN = "zchain";
export const FLOKICOIN = "flokicoin";
export const DOGECOIN = "dogecoin";
export const LITECOIN = "litecoin";
export const PEPECOIN = "pepecoin";
export const BELLSCOIN = "bellscoin";
export const TRUMPOW = "trumpow";
export const FLOKICOIN_REGTEST = "flokicoin-regtest";
export const DOGECOIN_REGTEST = "dogecoin-regtest";
export const LITECOIN_REGTEST = "litecoin-regtest";
export const PEPECOIN_REGTEST = "pepecoin-regtest";
export const BELLSCOIN_REGTEST = "bellscoin-regtest";
export const TRUMPOW_REGTEST = "trumpow-regtest";

/**
 * Whether `s` follows the ChainId grammar: a lowercase ASCII letter, then lowercase letters and digits in segments
 * joined by single hyphens, at most {@link MAX_CHAIN_ID_LEN} bytes. It says nothing of whether a registry knows it.
 * Every character outside that ASCII set — a homoglyph, a full-width letter, an invisible or control character —
 * makes it no chain id.
 */
export function isChainId(s: unknown): s is ChainId {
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

/** `s` as a chain id; throws a {@link TypesError} `chain_id` when it is outside the grammar. */
export function parseChainId(s: string): ChainId {
  if (!isChainId(s)) throw new TypesError("chain_id", `not a chain id (lowercase letters and digits in hyphen-joined segments, at most 32 bytes, starting with a letter): ${JSON.stringify(s)}`);
  return s;
}
