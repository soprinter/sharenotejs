/**
 * The Sharenote Algorithm Registry (SNP-01 §Algorithm Registry).
 *
 * A Sharenote's `algorithm` names a fully-specified proof-of-work function. An
 * entry fixes everything a verifier needs to be deterministic and
 * self-describing: the digest over the preimage bytes, the digest→integer
 * orientation for the core `to_int(H) ≤ to_int(target)` compare, whether the
 * minter's identity is committed **inside** the hashed artifact
 * (`commitsIdentity`, defaults `true`), and whether the hashed artifact is a
 * foreign-chain block header (`headerClass`).
 *
 * `D` is comparable and summable **only within one `id`** (the algorithm is the
 * note's "currency", SNP-01 §Terminology). An **unknown `id`** ⇒ **SKIP**.
 *
 * Generic entries hash the §Preimage Serialization record, orient big-endian,
 * and are `commitsIdentity = true`. Registering `commitsIdentity = false` for a
 * non-header-class algorithm is **forbidden** (it would reopen proof theft on
 * the generic path); {@link registerAlgorithm} rejects it.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { scrypt } from "@noble/hashes/scrypt.js";

import { SharenoteError } from "./errors.js";

/** A fully-specified proof-of-work function from the Algorithm Registry. */
export interface AlgorithmEntry {
  /** The lowercase wire name (`sha256d`, `scrypt-1024`, …). */
  readonly id: string;
  /** The digest over the preimage bytes, returning a 32-byte value. */
  readonly hash: (bytes: Uint8Array) => Uint8Array;
  /**
   * The digest→integer orientation for the core compare. Defaults to big-endian
   * on the value `hash` returns; a little-endian PoW family overrides it so the
   * core needs no special case.
   */
  readonly toInt: (digest: Uint8Array) => bigint;
  /**
   * Whether the minter's identity is committed **inside** the hashed artifact.
   * Defaults `true`; `false` only for an explicitly header-class entry.
   */
  readonly commitsIdentity: boolean;
  /**
   * `true` iff the hashed artifact is a foreign-chain block header rather than
   * the §Preimage Serialization record (see SNP-10).
   */
  readonly headerClass: boolean;
}

/** Big-endian interpretation of a digest as a 256-bit integer (the default). */
export function bigEndianToInt(digest: Uint8Array): bigint {
  let value = 0n;
  for (const byte of digest) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

/** Little-endian interpretation of a digest as a 256-bit integer. */
export function littleEndianToInt(digest: Uint8Array): bigint {
  let value = 0n;
  for (let i = digest.length - 1; i >= 0; i--) {
    value = (value << 8n) | BigInt(digest[i]);
  }
  return value;
}

/** `sha256d` — double SHA-256, the canonical generic digest. */
export function sha256d(bytes: Uint8Array): Uint8Array {
  return sha256(sha256(bytes));
}

const DEFAULT_ENTRIES: readonly AlgorithmEntry[] = [
  {
    id: "sha256d",
    hash: sha256d,
    toInt: bigEndianToInt,
    commitsIdentity: true,
    headerClass: false,
  },
  {
    id: "scrypt-1024",
    hash: (bytes) => scrypt(bytes, bytes, { N: 1024, r: 1, p: 1, dkLen: 32 }),
    toInt: bigEndianToInt,
    commitsIdentity: true,
    headerClass: false,
  },
  {
    id: "scrypt-2048",
    hash: (bytes) => scrypt(bytes, bytes, { N: 2048, r: 1, p: 1, dkLen: 32 }),
    toInt: bigEndianToInt,
    commitsIdentity: true,
    headerClass: false,
  },
  {
    // A header-class entry: the hashed artifact is a raw chain block header, not
    // the SNOT preimage. Identity is bound only by the event signature ⇒ an
    // otherwise-valid proof is UNATTRIBUTED (SNP-10, Tier-1). The chain's own
    // little-endian orientation makes `to_int(H)` the chain's proof-of-work
    // value, so the exact-target compare *is* the chain's own.
    id: "sha256d-btcheader",
    hash: sha256d,
    toInt: littleEndianToInt,
    commitsIdentity: false,
    headerClass: true,
  },
  {
    // The attributed (Tier-2) sibling of `sha256d-btcheader`: same header hash
    // and little-endian orientation, but the coordinator commits
    // `SNID‖pubkey‖binding` in the coinbase scriptSig and the merkle root
    // commits it into `H`. A verifier runs the SNP-10 inclusion proof (coinbase
    // → branch → header merkle-root field, then SNID identity check); all three
    // steps passing ⇒ ATTRIBUTED. Required for per-miner payout audit (Mode B).
    id: "sha256d-btcheader-id",
    hash: sha256d,
    toInt: littleEndianToInt,
    commitsIdentity: true,
    headerClass: true,
  },
];

/** The default algorithm registry, keyed by lowercase `id`. */
export const DEFAULT_REGISTRY: ReadonlyMap<string, AlgorithmEntry> = new Map(
  DEFAULT_ENTRIES.map((entry) => [entry.id, entry])
);

/**
 * Resolve an algorithm `id` from a registry (defaulting to
 * {@link DEFAULT_REGISTRY}). Returns `undefined` for an unknown id — the caller
 * MUST treat that as **SKIP** (cannot evaluate), never reject-as-fraud.
 */
export function getAlgorithm(
  id: string,
  registry: ReadonlyMap<string, AlgorithmEntry> = DEFAULT_REGISTRY
): AlgorithmEntry | undefined {
  return registry.get(id);
}

/**
 * Build a registry extended with a custom {@link AlgorithmEntry}. A non-header
 * entry with `commitsIdentity = false` is **forbidden** (SNP-01 §Algorithm
 * Registry) and throws.
 *
 * @throws a {@link SharenoteError} for a forbidden entry.
 */
export function registerAlgorithm(
  entry: AlgorithmEntry,
  base: ReadonlyMap<string, AlgorithmEntry> = DEFAULT_REGISTRY
): ReadonlyMap<string, AlgorithmEntry> {
  if (!entry.headerClass && !entry.commitsIdentity) {
    throw new SharenoteError(
      `algorithm "${entry.id}": a non-header-class entry MUST commit identity (SNP-01 §Algorithm Registry)`
    );
  }
  if (entry.id !== entry.id.toLowerCase()) {
    throw new SharenoteError(`algorithm id "${entry.id}" must be lowercase`);
  }
  const next = new Map(base);
  next.set(entry.id, entry);
  return next;
}
