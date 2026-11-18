/**
 * SNP-08 §Found blocks: a rig's public, signed `kind:1732` event for a block it found that no note carries, and the
 * reader's check of it — the header hashes to the block and clears its own bits, directly or through its AuxPoW
 * proof (parsed and linked exactly as the chains' nodes check one).
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bytesEqual, concatBytes, fromHex, isLowerHex, isLowerHexOf, readU32le, reversed, toHex, u32le } from "../bytes.js";
import { type EventTemplate, type NostrEvent, eventId, isXOnlyHex, signEvent } from "../nostr.js";
import { scrypt1024, sha256d } from "../snp01/index.js";
import { HEADER_SIZE, MAX_BRANCH, MAX_PROOF, branchRoot, encodeCompactSize, parseCoinbase, readCommitment, readCompactSize, slot } from "../snp02/index.js";
import {
  BLOCK_HASH_SHA256D,
  CREATED_AT_RANGE,
  DEFAULT_FOUND_REGISTRY,
  type FoundChain,
  type FoundRegistry,
  MERGE_AUXPOW,
  ROLE_AUX,
  clearsBits,
  coinbaseLength,
  createdAtOutOfRange,
  isChainId,
  readChainId,
  utf8Length,
} from "./internal.js";

export type { FoundChain, FoundRegistry } from "./internal.js";
export { DEFAULT_FOUND_REGISTRY } from "./internal.js";

/** The found event kind. */
export const KIND_FOUND = 1732;

/** The largest serialized AuxPoW proof a reader takes, in bytes: SNP-02's proof bound, 65 535. */
export const MAX_AUXPOW = MAX_PROOF;

/** A `kind:1732` event's content: a block of `chain`, its hash in display order, its header and, for an aux chain, its AuxPoW proof. */
export interface Found {
  readonly rig: string;
  readonly createdAt: number;
  readonly chain: string;
  /** 64 lowercase hex, display order. */
  readonly block: string;
  readonly header: Uint8Array;
  /** Absent for a block whose own header carries the work. */
  readonly auxpow?: Uint8Array;
}

/**
 * Why a reader ignores a found event: `created-at-range`, `auxpow-size` (a proof past 65 535 bytes), `malformed`,
 * `signature`, `chain` (not one this reader can check), `hash` (the header does not hash to the block), `work` (it
 * does not clear the target its bits encode), `auxpow` (the proof does not link the block to its parent header).
 */
export type FoundError = "created-at-range" | "auxpow-size" | "malformed" | "signature" | "chain" | "hash" | "work" | "auxpow";

export type FoundResult = { ok: true; found: Found } | { ok: false; error: FoundError; reason: string };

/** The unsigned `kind:1732` event of `f`: tags c, block, header and, for an aux chain, auxpow. */
export function foundTemplate(f: Omit<Found, "rig">): EventTemplate {
  const tags = [["c", f.chain], ["block", f.block], ["header", toHex(f.header)]];
  if (f.auxpow !== undefined) tags.push(["auxpow", toHex(f.auxpow)]);
  return { kind: KIND_FOUND, created_at: f.createdAt, tags, content: "" };
}

/** `f`'s event signed with the rig's secret key; its pubkey becomes the key's. */
export function signFound(f: Omit<Found, "rig">, secretKey: Uint8Array, aux?: Uint8Array): NostrEvent {
  return signEvent(foundTemplate(f), secretKey, aux);
}

/** The filter of a rig's found events on `chain`. */
export function foundFilter(rig: string, chain: string): { kinds: number[]; authors: string[]; "#c": string[] } {
  return { kinds: [KIND_FOUND], authors: [rig], "#c": [chain] };
}

/** Whether `e` is signed by its pubkey: its id is its NIP-01 hash and its BIP-340 signature verifies. */
function signed(e: Record<string, unknown>): boolean {
  const { id, pubkey, sig, created_at, kind, tags, content } = e;
  if (typeof id !== "string" || !isLowerHexOf(id, 32) || typeof pubkey !== "string" || !isLowerHexOf(pubkey, 32) || !isXOnlyHex(pubkey)) return false;
  if (!Number.isSafeInteger(created_at) || (created_at as number) < 0 || !Number.isSafeInteger(kind) || typeof content !== "string") return false;
  if (!Array.isArray(tags) || !tags.every((t) => Array.isArray(t) && t.every((x) => typeof x === "string"))) return false;
  if (id !== eventId({ pubkey, created_at: created_at as number, kind: kind as number, tags: tags as string[][], content })) return false;
  // the signature's hex in either case, as a decoder reads hex
  if (typeof sig !== "string" || !/^[0-9a-fA-F]{128}$/.test(sig)) return false;
  try {
    return schnorr.verify(fromHex(sig.toLowerCase()), fromHex(id), fromHex(pubkey));
  } catch {
    return false;
  }
}

function lowerHex(s: string | undefined): Uint8Array | undefined {
  if (s === undefined || s === "" || s.length % 2 !== 0 || !isLowerHex(s)) return undefined;
  return fromHex(s);
}

const fail = (error: FoundError, reason: string): { ok: false; error: FoundError; reason: string } => ({ ok: false, error, reason });

/**
 * Reads a `kind:1732` event: `created_at` at most 2^53 − 1, signed by its pubkey (the rig's key), exactly one `c` (a
 * ChainId), one `block` (64 lowercase hex), one `header` (lowercase hex, not empty) and at most one `auxpow`
 * (lowercase hex, not empty, at most 65 535 bytes — else `auxpow-size`, checked before decoding). Unknown tags are
 * ignored. It does not check the block ({@link checkFound}). The bytes returned are copies.
 */
export function parseFound(ev: unknown): FoundResult {
  if (typeof ev !== "object" || ev === null) return fail("malformed", "not an event");
  const e = ev as Record<string, unknown>;
  if (e.kind !== KIND_FOUND) return fail("malformed", "kind");
  if (createdAtOutOfRange(e)) return fail(CREATED_AT_RANGE, "created_at past 2^53 - 1");
  if (!signed(e)) return fail("signature", "not signed by its rig key");
  const tags = e.tags as string[][];
  const one = (name: string): string | undefined => {
    const all = tags.filter((t) => t.length > 0 && t[0] === name);
    return all.length === 1 && all[0]!.length >= 2 ? all[0]![1] : undefined;
  };
  const chain = one("c");
  if (!isChainId(chain)) return fail("malformed", "c");
  const block = one("block");
  if (block === undefined || !isLowerHexOf(block, 32)) return fail("malformed", "block");
  const header = lowerHex(one("header"));
  if (!header) return fail("malformed", "header");
  const auxTags = tags.filter((t) => t.length > 0 && t[0] === "auxpow");
  let auxpow: Uint8Array | undefined;
  if (auxTags.length > 1) return fail("malformed", "auxpow repeated");
  if (auxTags.length === 1) {
    const a = auxTags[0]!.length >= 2 ? auxTags[0]![1]! : "";
    if (a.length > 2 * MAX_AUXPOW || utf8Length(a) > 2 * MAX_AUXPOW) return fail("auxpow-size", "AuxPoW larger than 65535 bytes");
    auxpow = lowerHex(a);
    if (!auxpow) return fail("malformed", "auxpow");
  }
  return { ok: true, found: { rig: e.pubkey as string, createdAt: e.created_at as number, chain, block, header, ...(auxpow ? { auxpow } : {}) } };
}

/** {@link parseFound}, then {@link checkFound} against `reg` (default: the built-in registry). */
export function verifyFound(ev: unknown, reg: FoundRegistry = DEFAULT_FOUND_REGISTRY): FoundResult {
  const p = parseFound(ev);
  if (!p.ok) return p;
  const c = checkFound(p.found, reg);
  return c ? fail(c.error, c.reason) : p;
}

const powHash = (alg: string, header: Uint8Array): Uint8Array => (alg === "scrypt" ? scrypt1024(header) : sha256d(header));

/**
 * The reader's check of SNP-08 §Found blocks, `undefined` when it passes: the chain is in `reg` with a block-hash
 * function and a proof-of-work algorithm this package computes (else `chain`); the header hashes to the block by the
 * chain's block-hash function (`hash`); and its work clears the target its own bits encode (`work`) — on the header
 * itself when there is no auxpow (the header's AuxPoW flag clear), or through the auxpow of a merge-mined chain: the
 * chain takes the AuxPoW scheme, the header carries the AuxPoW flag and the chain's own chain id, and the proof links
 * the block to its parent header ({@link linkAuxPoW}; `auxpow`), whose work clears the target.
 */
export function checkFound(f: Found, reg: FoundRegistry = DEFAULT_FOUND_REGISTRY): { error: FoundError; reason: string } | undefined {
  const chain = isChainId(f.chain) ? reg.lookup(f.chain) : undefined;
  if (!chain || (chain.algorithm !== "sha256d" && chain.algorithm !== "scrypt")) return { error: "chain", reason: `${JSON.stringify(f.chain)} is not a chain this reader can check` };
  if (chain.blockHash !== BLOCK_HASH_SHA256D) return { error: "chain", reason: "unknown block-hash function" };
  if (!(f.header instanceof Uint8Array) || f.header.length !== HEADER_SIZE) return { error: "hash", reason: "a header is 80 bytes" };
  const header = f.header.slice();
  const id = sha256d(header);
  if (toHex(reversed(id)) !== f.block) return { error: "hash", reason: "the header does not hash to its block" };
  const version = readU32le(header, 0);
  const bits = readU32le(header, 72);
  const flagged = chain.auxPowFlag !== 0 && ((version & chain.auxPowFlag) >>> 0) !== 0;
  let work: Uint8Array;
  if (f.auxpow === undefined) {
    if (flagged) return { error: "auxpow", reason: "the header's AuxPoW flag is set and no auxpow is given" };
    work = powHash(chain.algorithm, header);
  } else {
    if (chain.mergeScheme !== MERGE_AUXPOW || !chain.roles.includes(ROLE_AUX) || chain.auxChainId === undefined)
      return { error: "auxpow", reason: `${JSON.stringify(f.chain)} is not merge-mined` };
    if (!flagged || (chain.chainIdMask !== 0 && readChainId(chain, version) !== chain.auxChainId))
      return { error: "auxpow", reason: "the header's version lacks the AuxPoW flag or the chain's id" };
    const a = parseAuxPoW(f.auxpow);
    if (!a.ok) return { error: a.error, reason: a.reason };
    const why = linkAuxPoW(a.auxpow, id, chain);
    if (why) return { error: "auxpow", reason: why };
    work = powHash(chain.algorithm, a.auxpow.parent);
  }
  if (!clearsBits(work, bits)) return { error: "work", reason: "the work does not clear the target its bits encode" };
  return undefined;
}

// ---------------------------------------------------------------------------------------------- AuxPoW

/**
 * A block's proof in the AuxPoW merge scheme, serialized as its nodes do: the parent coinbase (without witness data),
 * the parent block's hash (carried, not checked — as by the nodes), the coinbase's merkle branch and index, the aux
 * branch and slot, and the parent header.
 */
export interface AuxPoW {
  readonly coinbase: Uint8Array;
  readonly parentHash: Uint8Array;
  readonly coinbaseBranch: readonly Uint8Array[];
  readonly coinbaseIndex: number;
  readonly auxBranch: readonly Uint8Array[];
  readonly auxIndex: number;
  /** The 80-byte parent header. */
  readonly parent: Uint8Array;
}

export type AuxPoWResult = { ok: true; auxpow: AuxPoW } | { ok: false; error: "auxpow-size" | "auxpow"; reason: string };

/**
 * Reads a serialized AuxPoW: at most 65 535 bytes (else `auxpow-size`), compact sizes minimally encoded, each
 * branch at most 30 hashes, nothing left over. Every part returned is a copy.
 */
export function parseAuxPoW(b: Uint8Array): AuxPoWResult {
  const bad = (reason: string): AuxPoWResult => ({ ok: false, error: "auxpow", reason });
  if (!(b instanceof Uint8Array)) return bad("not bytes");
  if (b.length > MAX_AUXPOW) return { ok: false, error: "auxpow-size", reason: "AuxPoW larger than 65535 bytes" };
  const n = coinbaseLength(b);
  if (n === undefined) return bad("coinbase");
  let i = n;
  if (b.length - i < 32) return bad("ends early");
  const parentHash = b.slice(i, i + 32);
  i += 32;
  const branch = (): { hashes: Uint8Array[]; index: number } | undefined => {
    const c = readCompactSize(b, i);
    if (!c || c.value > BigInt(MAX_BRANCH)) return undefined;
    const k = Number(c.value);
    i = c.next;
    if (b.length - i < 32 * k + 4) return undefined;
    const hashes = Array.from({ length: k }, (_, j) => b.slice(i + 32 * j, i + 32 * j + 32));
    i += 32 * k;
    const index = readU32le(b, i);
    i += 4;
    return { hashes, index };
  };
  const cb = branch();
  if (!cb) return bad("coinbase branch");
  const ab = branch();
  if (!ab) return bad("aux branch");
  if (b.length - i !== HEADER_SIZE) return bad("the parent header is not the last 80 bytes");
  return {
    ok: true,
    auxpow: { coinbase: b.slice(0, n), parentHash, coinbaseBranch: cb.hashes, coinbaseIndex: cb.index, auxBranch: ab.hashes, auxIndex: ab.index, parent: b.slice(i) },
  };
}

/** The serialized proof; throws a RangeError for a proof that cannot be serialized (a coinbase that is not one, a branch past 30 hashes, past 65 535 bytes). */
export function auxPowBytes(a: AuxPoW): Uint8Array {
  if (!(a.coinbase instanceof Uint8Array) || coinbaseLength(a.coinbase) !== a.coinbase.length) throw new RangeError("snp08: AuxPoW coinbase");
  for (const br of [a.coinbaseBranch, a.auxBranch])
    if (!Array.isArray(br) || br.length > MAX_BRANCH || !br.every((h) => h instanceof Uint8Array && h.length === 32)) throw new RangeError("snp08: AuxPoW branch");
  if (!(a.parentHash instanceof Uint8Array) || a.parentHash.length !== 32 || !(a.parent instanceof Uint8Array) || a.parent.length !== HEADER_SIZE) throw new RangeError("snp08: AuxPoW hashes");
  for (const x of [a.coinbaseIndex, a.auxIndex]) if (!Number.isInteger(x) || x < 0 || x > 0xffffffff) throw new RangeError("snp08: AuxPoW index");
  const out = concatBytes(
    a.coinbase,
    a.parentHash,
    encodeCompactSize(a.coinbaseBranch.length),
    ...a.coinbaseBranch,
    u32le(a.coinbaseIndex),
    encodeCompactSize(a.auxBranch.length),
    ...a.auxBranch,
    u32le(a.auxIndex),
    a.parent,
  );
  if (out.length > MAX_AUXPOW) throw new RangeError("snp08: AuxPoW larger than 65535 bytes (auxpow-size)");
  return out;
}

/**
 * Why the proof does not link the aux block whose hash (raw byte order) is `auxHash` to its parent header, as the
 * chain's nodes check an AuxPoW; `undefined` when it does: the coinbase is the parent block's first transaction
 * (index 0, its branch reaching the parent's merkle root); its first input script holds the commitment marker once,
 * followed by the root the aux branch climbs to from `auxHash` at the aux index; the tree size is 2^(branch length)
 * and the aux index the chain's slot for the commitment's merkle nonce; and the parent header does not carry the
 * aux chain's own chain id. The parent's work is the caller's to check.
 */
export function linkAuxPoW(a: AuxPoW, auxHash: Uint8Array, chain: FoundChain): string | undefined {
  if (a.coinbaseIndex !== 0) return "coinbase index is not 0";
  if (!bytesEqual(branchRoot(sha256d(a.coinbase), a.coinbaseBranch, 0), a.parent.subarray(36, 68))) return "coinbase branch does not reach the parent's merkle root";
  const cb = parseCoinbase(a.coinbase);
  if (!cb) return "coinbase";
  const c = readCommitment(cb.inputs[0]!.script);
  if (!c) return "the coinbase does not hold the commitment marker once, with room for the commitment";
  const h = a.auxBranch.length;
  if (!bytesEqual(branchRoot(auxHash, a.auxBranch, a.auxIndex), c.auxRoot)) return "aux branch from the block does not reach the committed root";
  if (c.treeSize !== 2 ** h) return "tree size is not 2^(aux branch length)";
  if (a.auxIndex !== slot(c.merkleNonce, h, chain.auxChainId ?? 0)) return "slot is not the chain's slot for the merkle nonce";
  if (chain.chainIdMask !== 0 && readChainId(chain, readU32le(a.parent, 0)) === chain.auxChainId) return "parent header carries the aux chain's own chain id";
  return undefined;
}
