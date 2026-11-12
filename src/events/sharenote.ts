/**
 * The core **Sharenote** — proof of energy (kind `1733`, NIP-SN §Sharenote).
 *
 * A Sharenote proves that **one identity did at least a declared amount of
 * work, in a stated algorithm.** The committed content is the §Preimage
 * Serialization record (`content` is its lowercase hex); the proof hash
 * `H = algorithm.hash(content_bytes)` is **recomputed** by every consumer and
 * never carried in a tag. Verification returns an A1 **verdict**, not a bare
 * boolean: one of `ATTRIBUTED` / `UNATTRIBUTED` / `REJECT` / `SKIP`.
 *
 * This module is the SNOT preimage codec + the verdict function; the advisory
 * `v` / `g` / `z` tags are built alongside for relay/client indexing.
 */
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

import { SharenoteError } from "../errors.js";
import { type Tags } from "../kinds.js";
import { TWO_256, labelFromTarget } from "../label.js";
import {
  type AlgorithmEntry,
  DEFAULT_REGISTRY,
  bigEndianToInt,
  getAlgorithm,
  sha256d,
} from "../registry.js";

/** `MAGIC` = constant `SNOT` (`53 4E 4F 54`), domain-separating the preimage. */
export const SNOT_MAGIC = "SNOT";
const SNOT_MAGIC_BYTES = new TextEncoder().encode(SNOT_MAGIC);

/** The A1 verdict set — the four outcomes of Sharenote verification. */
export type Verdict = "ATTRIBUTED" | "UNATTRIBUTED" | "REJECT" | "SKIP";

/** The decoded §Preimage Serialization record (`version = 1`). */
export interface SharenotePreimage {
  /** The schema version; `1` for the current layout. */
  version: number;
  /** The fully-specified PoW function, a lowercase registry id. */
  algorithm: string;
  /** The minter's x-only pubkey (32-byte lowercase hex). */
  identity: string;
  /** The declared 256-bit difficulty floor `T` (32-byte lowercase hex). */
  target: string;
  /** The opaque binding (lowercase hex; empty ⇒ free and reusable). */
  binding: string;
  /** The search field (lowercase hex; MUST be ≥ 1 byte). */
  nonce: string;
}

/** Fields accepted when encoding a preimage; `target` may be a `bigint` or hex. */
export interface SharenotePreimageInput {
  version?: number;
  algorithm: string;
  identity: string;
  target: bigint | string;
  binding?: string;
  nonce: string;
}

/** The result of {@link verifySharenote} — the A1 verdict and what it computed. */
export interface SharenoteVerdict {
  /** The A1 verdict. */
  verdict: Verdict;
  /** The algorithm id evaluated (when known). */
  algorithm?: string;
  /** The recomputed proof hash `H` (lowercase hex), when evaluable. */
  H?: string;
  /** The declared target as an integer, for a generic note. */
  target?: bigint;
  /** The realized value `D = 2²⁵⁶ / to_int(H)`, when `H` was computed. */
  difficulty?: bigint;
  /** Whether `to_int(H) ≤ to_int(target)` — checks 1–3 "valid energy". */
  validEnergy?: boolean;
}

/** Options for {@link verifySharenote} / {@link proofHash}. */
export interface VerifySharenoteOptions {
  /** A custom algorithm registry (defaults to the built-in one). */
  readonly registry?: ReadonlyMap<string, AlgorithmEntry>;
}

/** A signed-or-unsigned event shape {@link verifySharenote} inspects. */
export interface SharenoteEventLike {
  readonly pubkey: string;
  readonly content: string;
  readonly tags?: Tags;
}

function u16be(n: number): Uint8Array {
  if (n < 0 || n > 0xffff) {
    throw new SharenoteError("length-prefixed field exceeds u16 (65535 bytes)");
  }
  return Uint8Array.from([(n >> 8) & 0xff, n & 0xff]);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Normalize a 256-bit `target` (bigint or hex) to a 32-byte lowercase hex. */
export function targetToHex(target: bigint | string): string {
  if (typeof target === "bigint") {
    if (target < 0n || target >= TWO_256) {
      throw new SharenoteError("target must be in [0, 2²⁵⁶)");
    }
    return target.toString(16).padStart(64, "0");
  }
  const clean = target.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new SharenoteError("target hex must be 64 lowercase hex chars");
  }
  return clean;
}

/**
 * Encode a §Preimage Serialization record to lowercase hex — the Sharenote
 * `content`. All multi-byte integers are big-endian; `algorithm` is
 * lowercase-canonical; every variable-length field carries a `u16` big-endian
 * length prefix (the anti-ambiguity property). The `nonce` MUST be ≥ 1 byte.
 *
 * @throws a {@link SharenoteError} on a malformed field.
 */
export function encodeSharenotePreimage(input: SharenotePreimageInput): string {
  const version = input.version ?? 1;
  if (!Number.isInteger(version) || version < 0 || version > 0xff) {
    throw new SharenoteError("version must be a u8");
  }
  const algorithm = input.algorithm.toLowerCase();
  if (!algorithm) {
    throw new SharenoteError("algorithm is required");
  }
  const algorithmBytes = new TextEncoder().encode(algorithm);

  const identity = input.identity.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(identity)) {
    throw new SharenoteError("identity must be a 32-byte x-only pubkey (64 hex)");
  }

  const targetHex = targetToHex(input.target);

  const bindingHex = (input.binding ?? "").trim().toLowerCase();
  if (bindingHex.length % 2 !== 0 || (bindingHex && !/^[0-9a-f]+$/.test(bindingHex))) {
    throw new SharenoteError("binding must be an even-length hex string");
  }

  const nonceHex = input.nonce.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(nonceHex) || nonceHex.length < 2 || nonceHex.length % 2 !== 0) {
    throw new SharenoteError("nonce must be a non-empty even-length hex string");
  }

  const bindingBytes = hexToBytes(bindingHex);
  const nonceBytes = hexToBytes(nonceHex);

  return bytesToHex(
    concatBytes([
      SNOT_MAGIC_BYTES,
      Uint8Array.from([version]),
      u16be(algorithmBytes.length),
      algorithmBytes,
      hexToBytes(identity),
      hexToBytes(targetHex),
      u16be(bindingBytes.length),
      bindingBytes,
      u16be(nonceBytes.length),
      nonceBytes,
    ])
  );
}

/** Whether `contentBytes` begins with the `SNOT` magic (a generic preimage). */
function hasSnotMagic(contentBytes: Uint8Array): boolean {
  if (contentBytes.length < 4) return false;
  for (let i = 0; i < 4; i++) {
    if (contentBytes[i] !== SNOT_MAGIC_BYTES[i]) return false;
  }
  return true;
}

/**
 * Decode a §Preimage Serialization record from its lowercase hex `content`.
 * Strict: the `MAGIC` MUST be `SNOT`, every length prefix MUST be in bounds,
 * the `nonce` MUST be ≥ 1 byte, and there MUST be **no trailing bytes** — so
 * one logical proof maps to exactly one serialization.
 *
 * @throws a {@link SharenoteError} on any canonical violation.
 */
export function decodeSharenotePreimage(contentHex: string): SharenotePreimage {
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(contentHex.trim().toLowerCase());
  } catch {
    throw new SharenoteError("content is not valid hex");
  }
  if (!hasSnotMagic(bytes)) {
    throw new SharenoteError("preimage MAGIC is not SNOT");
  }
  let offset = 4;
  const need = (n: number): void => {
    if (offset + n > bytes.length) {
      throw new SharenoteError("preimage is truncated");
    }
  };
  need(1);
  const version = bytes[offset];
  offset += 1;

  need(2);
  const algoLen = (bytes[offset] << 8) | bytes[offset + 1];
  offset += 2;
  need(algoLen);
  const algorithm = new TextDecoder().decode(bytes.slice(offset, offset + algoLen));
  offset += algoLen;
  if (algorithm !== algorithm.toLowerCase()) {
    throw new SharenoteError("committed algorithm must be lowercase-canonical");
  }

  need(32);
  const identity = bytesToHex(bytes.slice(offset, offset + 32));
  offset += 32;

  need(32);
  const target = bytesToHex(bytes.slice(offset, offset + 32));
  offset += 32;

  need(2);
  const bindLen = (bytes[offset] << 8) | bytes[offset + 1];
  offset += 2;
  need(bindLen);
  const binding = bytesToHex(bytes.slice(offset, offset + bindLen));
  offset += bindLen;

  need(2);
  const nonceLen = (bytes[offset] << 8) | bytes[offset + 1];
  offset += 2;
  if (nonceLen < 1) {
    throw new SharenoteError("nonce must be at least one byte");
  }
  need(nonceLen);
  const nonce = bytesToHex(bytes.slice(offset, offset + nonceLen));
  offset += nonceLen;

  if (offset !== bytes.length) {
    throw new SharenoteError("preimage has trailing bytes (non-canonical)");
  }

  return { version, algorithm, identity, target, binding, nonce };
}

/**
 * Recompute a Sharenote's proof hash `H` from its `content` hex under a named
 * `algorithm` — `H = algorithm.hash(content_bytes)` (NIP-SN §Wire Conventions).
 * `H` is returned as lowercase hex in the digest's natural (big-endian) order.
 *
 * @throws a {@link SharenoteError} when `algorithm` is not in the registry.
 */
export function proofHash(
  contentHex: string,
  algorithm: string,
  opts?: VerifySharenoteOptions
): string {
  const algo = getAlgorithm(algorithm, opts?.registry ?? DEFAULT_REGISTRY);
  if (!algo) {
    throw new SharenoteError(`unknown algorithm "${algorithm}" (SKIP)`);
  }
  return bytesToHex(algo.hash(hexToBytes(contentHex.trim().toLowerCase())));
}

/** The realized value `D = 2²⁵⁶ / to_int(H)` of a proof hash (big-endian). */
export function difficultyFromHash(H: string): bigint {
  const value = BigInt(`0x${H.trim().toLowerCase()}`);
  if (value <= 0n) {
    throw new SharenoteError("proof hash must be positive");
  }
  return TWO_256 / value;
}

function firstTagValue(tags: Tags | undefined, key: string): string | undefined {
  if (!tags) return undefined;
  for (const tag of tags) {
    if (tag.length >= 2 && tag[0] === key) return tag[1];
  }
  return undefined;
}

/** The first whole tag named `key` (its full element array), or `undefined`. */
function firstTag(tags: Tags | undefined, key: string): readonly string[] | undefined {
  if (!tags) return undefined;
  for (const tag of tags) {
    if (tag.length >= 1 && tag[0] === key) return tag;
  }
  return undefined;
}

/**
 * The `SNID` marker (`53 4e 49 44`) a Tier-2 coinbase scriptSig carries before
 * `pubkey‖binding` (SNP-10 §The share). The committed pubkey is the 32 bytes
 * immediately after it.
 */
const SNID_MARKER_BYTES = new TextEncoder().encode("SNID");

/** Byte-wise `indexOf` — the offset of `needle` in `haystack`, or `-1`. */
function indexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  if (needle.length === 0 || haystack.length < needle.length) return -1;
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let hit = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        hit = false;
        break;
      }
    }
    if (hit) return i;
  }
  return -1;
}

/** Constant-length byte equality. */
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Run the SNP-10 **Tier-2 inclusion proof** for a header-class share that
 * commits identity (`sha256d-btcheader-id`). Three fail-closed steps mirror
 * NIP-SN §Sharenote check 4:
 *
 * 1. **work** — `to_int(H) ≤ to_int(target)` in the registry's (little-endian)
 *    orientation, where `H = sha256d(header)`;
 * 2. **inclusion** — fold `sha256d(coinbase)` up the merkle `branch`
 *    (`acc ← sha256d(acc ‖ sibling)`, coinbase at index 0) and check the result
 *    equals the header's merkle-root field `header[36:68]`;
 * 3. **identity** — read the `SNID‖pubkey‖binding` commitment from the coinbase
 *    scriptSig and check the committed pubkey equals the share signer.
 *
 * All three passing ⇒ `ATTRIBUTED`. A missing coinbase/target/commitment, a
 * non-folding branch, or a mismatched identity ⇒ `REJECT` (fail-closed).
 */
function verifyTier2InclusionProof(
  algo: AlgorithmEntry,
  headerBytes: Uint8Array,
  digest: Uint8Array,
  event: SharenoteEventLike
): "ATTRIBUTED" | "REJECT" {
  const targetHex = firstTagValue(event.tags, "target");
  const coinbaseHex = firstTagValue(event.tags, "coinbase");
  // A Tier-2 share without a target or coinbase cannot be attributed.
  if (!targetHex || !coinbaseHex) return "REJECT";
  if (headerBytes.length < 68) return "REJECT";

  let targetBytes: Uint8Array;
  let coinbase: Uint8Array;
  try {
    targetBytes = hexToBytes(targetHex.trim().toLowerCase());
    coinbase = hexToBytes(coinbaseHex.trim().toLowerCase());
  } catch {
    return "REJECT";
  }

  // Step 1 — work, in the entry's little-endian orientation.
  if (algo.toInt(digest) > algo.toInt(targetBytes)) return "REJECT";

  // Step 2 — fold the coinbase up the branch to the header merkle-root field.
  let acc = sha256d(coinbase);
  const branchTag = firstTag(event.tags, "branch");
  if (branchTag) {
    for (const sibHex of branchTag.slice(1)) {
      let sib: Uint8Array;
      try {
        sib = hexToBytes(sibHex.trim().toLowerCase());
      } catch {
        return "REJECT";
      }
      acc = sha256d(concatBytes([acc, sib]));
    }
  }
  if (!bytesEqual(acc, headerBytes.slice(36, 68))) return "REJECT";

  // Step 3 — SNID‖pubkey‖binding: committed pubkey equals the share signer.
  const markerIdx = indexOfBytes(coinbase, SNID_MARKER_BYTES);
  if (markerIdx < 0 || markerIdx + 4 + 32 > coinbase.length) return "REJECT";
  const committed = bytesToHex(coinbase.slice(markerIdx + 4, markerIdx + 4 + 32));
  return committed === event.pubkey.trim().toLowerCase() ? "ATTRIBUTED" : "REJECT";
}

/**
 * Verify a Sharenote and return its A1 **verdict** (NIP-SN §Verification). This
 * performs the canonical **re-hash** and **attribution** checks; the NIP-01
 * **signature** check (A4) is a separate concern — a per-identity consumer
 * combines this verdict with {@link verifyEvent}.
 *
 * - A **generic** note (`content` is an `SNOT` preimage): an unknown
 *   `version`/`algorithm` ⇒ `SKIP`; otherwise the committed `identity` must
 *   equal `pubkey` ⇒ `ATTRIBUTED`, else ⇒ `REJECT` (fail-closed).
 * - A **header-class** note (`content` is a raw header, algorithm from the `g`
 *   tag): Tier 1 (`sha256d-btcheader`, `commitsIdentity = false`) is bound only
 *   by the signature ⇒ `UNATTRIBUTED`. Tier 2 (`sha256d-btcheader-id`) runs the
 *   SNP-10 inclusion proof over the share's `target`/`coinbase`/`branch` tags —
 *   all three steps pass ⇒ `ATTRIBUTED`, else ⇒ `REJECT` (fail-closed).
 *
 * `validEnergy` reports `to_int(H) ≤ to_int(target)` for a generic note (checks
 * 1–3); the verdict reflects only attribution per the spec's verdict set.
 */
export function verifySharenote(
  event: SharenoteEventLike,
  opts?: VerifySharenoteOptions
): SharenoteVerdict {
  const registry = opts?.registry ?? DEFAULT_REGISTRY;
  let contentBytes: Uint8Array;
  try {
    contentBytes = hexToBytes(event.content.trim().toLowerCase());
  } catch {
    return { verdict: "SKIP" };
  }

  if (hasSnotMagic(contentBytes)) {
    let pre: SharenotePreimage;
    try {
      pre = decodeSharenotePreimage(event.content);
    } catch {
      // A non-canonical generic preimage cannot be evaluated deterministically.
      return { verdict: "SKIP" };
    }
    if (pre.version !== 1) {
      return { verdict: "SKIP", algorithm: pre.algorithm };
    }
    const algo = getAlgorithm(pre.algorithm, registry);
    if (!algo) {
      return { verdict: "SKIP", algorithm: pre.algorithm };
    }
    const digest = algo.hash(contentBytes);
    const hInt = algo.toInt(digest);
    const targetInt = BigInt(`0x${pre.target}`);
    const H = bytesToHex(digest);
    const difficulty = hInt > 0n ? TWO_256 / hInt : 0n;
    const validEnergy = hInt <= targetInt;
    const base = { algorithm: pre.algorithm, H, target: targetInt, difficulty, validEnergy };
    if (algo.commitsIdentity) {
      const attributed = pre.identity.toLowerCase() === event.pubkey.trim().toLowerCase();
      return { verdict: attributed ? "ATTRIBUTED" : "REJECT", ...base };
    }
    return { verdict: "UNATTRIBUTED", ...base };
  }

  // Header-class path: the algorithm id is advisory, read from the `g` tag.
  const gId = firstTagValue(event.tags, "g");
  if (!gId) {
    return { verdict: "SKIP" };
  }
  const algo = getAlgorithm(gId, registry);
  if (!algo) {
    return { verdict: "SKIP", algorithm: gId };
  }
  const digest = algo.hash(contentBytes);
  const hInt = algo.toInt(digest);
  const H = bytesToHex(digest);
  const difficulty = hInt > 0n ? TWO_256 / hInt : 0n;
  if (!algo.commitsIdentity) {
    // Tier 1 (`sha256d-btcheader`): identity bound only by the event signature;
    // no inclusion proof is run (SNP-10 §Attribution tiers).
    return { verdict: "UNATTRIBUTED", algorithm: gId, H, difficulty };
  }
  // Tier 2 (`sha256d-btcheader-id`): identity is committed through the chain
  // coinbase + merkle inclusion proof. Run the SNP-10 three-step verifier —
  // ATTRIBUTED iff all three pass, else REJECT (fail-closed).
  const verdict = verifyTier2InclusionProof(algo, contentBytes, digest, event);
  return { verdict, algorithm: gId, H, difficulty };
}

/** Options for {@link buildSharenoteTags}. */
export interface SharenoteTagsInput {
  /** The committed algorithm (advisory `g` mirror). */
  algorithm: string;
  /** The declared target, for the advisory `z` display label. */
  target: bigint | string;
  /** The schema version (default `1`). */
  version?: number;
  /** Advisory `r` attachments — targets a free note backs (discovery only). */
  refs?: readonly (readonly [target: string, relation?: string])[];
  /** An advisory `o` Work-Offer id to mirror for `#o` discovery (SNP-02). */
  offerId?: string;
}

/**
 * Build a Sharenote's **advisory** event tags: `["v","1"]`, `["g",<algorithm>]`,
 * `["z",<label>]`, plus any `["r",…]` attachments and an optional `["o",…]`
 * offer mirror. These are display/discovery only — the committed preimage in
 * `content` is authoritative and `H` carries no tag (NIP-SN §Wire Conventions).
 */
export function buildSharenoteTags(input: SharenoteTagsInput): Tags {
  const targetInt =
    typeof input.target === "bigint" ? input.target : BigInt(`0x${targetToHex(input.target)}`);
  const tags: string[][] = [
    ["v", String(input.version ?? 1)],
    ["g", input.algorithm.toLowerCase()],
    ["z", labelFromTarget(targetInt)],
  ];
  if (input.offerId) tags.push(["o", input.offerId]);
  for (const ref of input.refs ?? []) {
    tags.push(ref[1] ? ["r", ref[0], ref[1]] : ["r", ref[0]]);
  }
  return tags;
}

/** The display label `NNzcc` a proof hash `H` realizes (its achieved value). */
export function achievedLabel(H: string): string {
  return labelFromTarget(BigInt(`0x${H.trim().toLowerCase()}`));
}

// Re-export the default to_int for callers that want the generic orientation.
export { bigEndianToInt };
