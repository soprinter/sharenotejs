/**
 * SNP-02 Z-Chain: merged notes. The `-aux` algorithms, the z-chain header and hash, the commitment in the parent
 * coinbase, the slot, merkle branches, the proof layout, merged-note building and verification (check 5 becomes
 * 5.1–5.4), and the hashrate estimate from shares.
 *
 * @module
 */
import { bytesEqual, bytesToBigInt, concatBytes, occurrences, readU32be, readU32le, reversed, u16be, u32be, u32le } from "../bytes.js";
import {
  type Algorithm,
  type Registry,
  type RecordFields,
  type Verification,
  type WorkResult,
  SCRYPT,
  SHA256D,
  encodeRecord,
  noteKey,
  registry,
  scrypt1024,
  sha256d,
  target,
  weight,
} from "../snp01/index.js";

/** The z-chain's chain id, ASCII "SN". */
export const ZCHAIN_ID = 0x534e;
/** The commitment marker `FA BE 6D 6D`. */
export const MARKER = Uint8Array.of(0xfa, 0xbe, 0x6d, 0x6d);
/** Most hashes in either branch. */
export const MAX_BRANCH = 30;
/** Most bytes in a proof (the record's `nonce`). */
export const MAX_PROOF = 0xffff;
/** Bytes in a parent header. */
export const HEADER_SIZE = 80;
/** Bytes in a commitment: marker, root, tree size, merkle nonce. */
export const COMMITMENT_SIZE = 44;

// ---------------------------------------------------------------------------------------------- z-chain header

/** The z-chain header: the record with `nonce` length `0`. */
export function zchainHeader(f: Omit<RecordFields, "nonce">): Uint8Array {
  return encodeRecord({ ...f, nonce: new Uint8Array() });
}

/** The z-chain hash: `SHA-256(SHA-256(z-chain header))`, raw bytes — the z-chain's aux-tree leaf. */
export function zchainHash(f: Omit<RecordFields, "nonce">): Uint8Array {
  return sha256d(zchainHeader(f));
}

// ---------------------------------------------------------------------------------------------- slot and tree

/**
 * A chain's slot in an aux tree of height `h` from the merkle nonce (SNP-02 §Commitment), every step on unsigned
 * 32-bit integers: `r = n·1103515245 + 12345; r += chainId; r = r·1103515245 + 12345; slot = r mod 2^h`.
 */
export function slot(merkleNonce: number, h: number, chainId: number = ZCHAIN_ID): number {
  if (!Number.isInteger(h) || h < 0 || h > MAX_BRANCH) throw new RangeError("tree height out of range");
  let r = (Math.imul(merkleNonce >>> 0, 1103515245) + 12345) >>> 0;
  r = (r + (chainId >>> 0)) >>> 0;
  r = (Math.imul(r, 1103515245) + 12345) >>> 0;
  return r % 2 ** h;
}

/**
 * Climbs a merkle branch: at step `i` the running hash is on the right when `(mask >> i) & 1` is `1`; each step is
 * `SHA-256d(left ‖ right)`.
 */
export function branchRoot(leaf: Uint8Array, hashes: readonly Uint8Array[], mask: number): Uint8Array {
  let h = leaf;
  hashes.forEach((x, i) => {
    h = (mask >>> i) & 1 ? sha256d(concatBytes(x, h)) : sha256d(concatBytes(h, x));
  });
  return h;
}

/** The root of a full binary tree over `2^h` leaves. */
export function merkleRoot(leaves: readonly Uint8Array[]): Uint8Array {
  checkPow2(leaves.length);
  let level = [...leaves];
  while (level.length > 1) level = pairUp(level);
  return level[0]!;
}

/** The branch (siblings, leaf up) of leaf `index` in a full binary tree over `2^h` leaves; its side mask is `index`. */
export function merkleBranch(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  checkPow2(leaves.length);
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new RangeError("leaf index out of range");
  const out: Uint8Array[] = [];
  let level = [...leaves];
  let i = index;
  while (level.length > 1) {
    out.push(level[i ^ 1]!);
    level = pairUp(level);
    i >>= 1;
  }
  return out;
}

function pairUp(level: Uint8Array[]): Uint8Array[] {
  const next: Uint8Array[] = [];
  for (let i = 0; i < level.length; i += 2) next.push(sha256d(concatBytes(level[i]!, level[i + 1]!)));
  return next;
}

function checkPow2(n: number): void {
  if (n < 1 || (n & (n - 1)) !== 0 || n > 2 ** MAX_BRANCH) throw new RangeError("leaf count must be a power of two");
}

/** One chain merged into an aux tree: its chain id and its block hash (the leaf). */
export interface AuxChain {
  readonly chainId: number;
  readonly hash: Uint8Array;
}

/** An aux tree laid out for a set of chains. */
export interface AuxTree {
  /** Tree height `h`; the tree size is `2^h`. */
  readonly h: number;
  readonly treeSize: number;
  readonly merkleNonce: number;
  readonly root: Uint8Array;
  /** Each chain's slot, by chain id. */
  readonly slots: ReadonlyMap<number, number>;
  /** Each chain's branch (siblings, leaf up), by chain id; its side mask is the chain's slot. */
  readonly branches: ReadonlyMap<number, Uint8Array[]>;
}

/**
 * The highest aux tree a group of merged chains may need: 8 — at most 256 leaves and an aux branch of at most 256
 * bytes (N-14). A chain set no height up to 8 separates is refused when it is configured, never when a template is
 * built.
 */
export const MAX_AUX_HEIGHT = 8;

/**
 * Two chain ids no aux tree up to height `max` separates: a slot depends on the merkle nonce and the id's lowest `h`
 * bits only, and the nonce shifts every slot alike, so ids equal in their lowest `max` bits share a slot at every
 * height up to `max`. `a === b` for an id listed twice.
 */
export class CollisionError extends RangeError {
  constructor(
    readonly a: number,
    readonly b: number,
    readonly max: number,
  ) {
    super(
      a === b
        ? `snp02: chain id 0x${a.toString(16).toUpperCase()} is listed twice`
        : `snp02: chain ids 0x${a.toString(16).toUpperCase()} and 0x${b.toString(16).toUpperCase()} share their lowest ${max} bits: no aux tree up to height ${max} gives them separate slots`,
    );
    this.name = "CollisionError";
  }
}

/**
 * The smallest aux tree height, at most `maxHeight` (0 to 30), at which every id has its own slot (SNP-02 §Building
 * step 2). Slots differ at height `h` exactly when the ids differ in their lowest `h` bits, for every merkle nonce,
 * so the height depends on the ids alone. Throws a {@link CollisionError} naming the first colliding pair in sorted
 * order (or an id listed twice), a `RangeError` for no ids or a bad cap.
 */
export function heightFor(ids: readonly number[], maxHeight: number): number {
  if (!Number.isInteger(maxHeight) || maxHeight < 0 || maxHeight > MAX_BRANCH) throw new RangeError(`snp02: maximum aux tree height ${maxHeight} is outside 0 to ${MAX_BRANCH}`);
  if (ids.length === 0) throw new RangeError("snp02: an aux tree needs at least one chain");
  const sorted = ids.map((x) => x >>> 0).sort((x, y) => x - y);
  for (let i = 1; i < sorted.length; i++) if (sorted[i] === sorted[i - 1]) throw new CollisionError(sorted[i]!, sorted[i]!, maxHeight);
  const low = (id: number, h: number) => (h === 0 ? 0 : (id & (2 ** h - 1)) >>> 0);
  for (let h = 0; h <= maxHeight; h++) if (new Set(sorted.map((id) => low(id, h))).size === sorted.length) return h;
  const seen = new Map<number, number>();
  for (const id of sorted) {
    const first = seen.get(low(id, maxHeight));
    if (first !== undefined) throw new CollisionError(first, id, maxHeight);
    seen.set(low(id, maxHeight), id);
  }
  throw new Error("snp02: heightFor found no colliding pair");
}

/**
 * Lays out an aux tree (SNP-02 §Building, step 2): the smallest `h`, at most `maxHeight` ({@link MAX_AUX_HEIGHT} for
 * a group of merged chains), at which every chain's slot differs ({@link heightFor}), each chain's hash at its slot
 * and `filler` elsewhere. With the z-chain alone, `h = 0` and its hash is the root. Chains no height up to the cap
 * separates throw a {@link CollisionError}.
 */
export function buildAuxTree(chains: readonly AuxChain[], merkleNonce = 0, filler: Uint8Array = new Uint8Array(32), maxHeight = MAX_AUX_HEIGHT): AuxTree {
  const h = heightFor(
    chains.map((c) => c.chainId),
    maxHeight,
  );
  const slots = new Map(chains.map((c) => [c.chainId, slot(merkleNonce, h, c.chainId)] as const));
  const leaves = Array.from({ length: 2 ** h }, () => filler);
  for (const c of chains) leaves[slots.get(c.chainId)!] = c.hash;
  const branches = new Map(chains.map((c) => [c.chainId, merkleBranch(leaves, slots.get(c.chainId)!)] as const));
  return { h, treeSize: 2 ** h, merkleNonce, root: merkleRoot(leaves), slots, branches };
}

/** The 44-byte commitment: `FA BE 6D 6D`, the aux root byte-reversed, the tree size and the merkle nonce (LE). */
export function commitment(auxRoot: Uint8Array, treeSize: number, merkleNonce: number): Uint8Array {
  if (auxRoot.length !== 32) throw new TypeError("aux root must be 32 bytes");
  return concatBytes(MARKER, reversed(auxRoot), u32le(treeSize), u32le(merkleNonce));
}

// ---------------------------------------------------------------------------------------------- coinbase

/** A compact size, minimally encoded. */
export function encodeCompactSize(n: number | bigint): Uint8Array {
  const v = BigInt(n);
  if (v < 0n || v >= 1n << 64n) throw new RangeError("compact size out of range");
  if (v < 0xfdn) return Uint8Array.of(Number(v));
  const [prefix, len] = v <= 0xffffn ? [0xfd, 2] : v <= 0xffffffffn ? [0xfe, 4] : [0xff, 8];
  const out = new Uint8Array(1 + len);
  out[0] = prefix;
  for (let i = 0, x = v; i < len; i++, x >>= 8n) out[1 + i] = Number(x & 0xffn);
  return out;
}

/** Reads a minimally encoded compact size at `i`; `undefined` when cut short or not minimal. */
export function readCompactSize(b: Uint8Array, i: number): { value: bigint; next: number } | undefined {
  if (i >= b.length) return undefined;
  const first = b[i]!;
  if (first < 0xfd) return { value: BigInt(first), next: i + 1 };
  const len = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  if (i + 1 + len > b.length) return undefined;
  let v = 0n;
  for (let k = len - 1; k >= 0; k--) v = (v << 8n) | BigInt(b[i + 1 + k]!);
  const min = len === 2 ? 0xfdn : len === 4 ? 0x10000n : 0x100000000n;
  return v < min ? undefined : { value: v, next: i + 1 + len };
}

/** A transaction input. */
export interface TxInput {
  readonly prevout: Uint8Array;
  readonly script: Uint8Array;
  readonly sequence: number;
}

/** A transaction output; `value` is little-endian on the wire. */
export interface TxOutput {
  readonly value: bigint;
  readonly script: Uint8Array;
}

/** A coinbase transaction serialized without witness data (SNP-02 §Commitment). */
export interface Coinbase {
  readonly version: number;
  readonly inputs: readonly TxInput[];
  readonly outputs: readonly TxOutput[];
  readonly lockTime: number;
}

/**
 * Parses a coinbase as SNP-02 §Commitment lays it out: at least one input (a segwit marker reads as input count
 * `0`), minimal compact sizes, nothing missing or left over. `undefined` when it does not parse.
 */
export function parseCoinbase(cb: Uint8Array): Coinbase | undefined {
  const w = walkCoinbase(cb);
  return w !== undefined && w.end === cb.length ? w.coinbase : undefined;
}

/**
 * Reads a coinbase (as {@link parseCoinbase}, without witness data) from the start of `b`, where more data may follow
 * it — as in an AuxPoW proof — and returns it and the bytes after it, both views of `b`; `undefined` when it does not
 * parse (go-sharenote snp02.SplitCoinbase).
 */
export function splitCoinbase(b: Uint8Array): { coinbase: Uint8Array; rest: Uint8Array } | undefined {
  const w = walkCoinbase(b);
  return w === undefined ? undefined : { coinbase: b.subarray(0, w.end), rest: b.subarray(w.end) };
}

/** A coinbase read from the start of `cb`, and where it ends. */
function walkCoinbase(cb: Uint8Array): { coinbase: Coinbase; end: number } | undefined {
  let i = 0;
  const need = (n: number) => i + n <= cb.length;
  if (!need(4)) return undefined;
  const version = readU32le(cb, 0);
  i = 4;
  const nin = readCompactSize(cb, i);
  if (!nin || nin.value === 0n) return undefined;
  i = nin.next;
  const inputs: TxInput[] = [];
  for (let k = 0n; k < nin.value; k++) {
    if (!need(36)) return undefined;
    const prevout = cb.slice(i, i + 36);
    const sl = readCompactSize(cb, i + 36);
    if (!sl || BigInt(cb.length - sl.next) < sl.value + 4n) return undefined;
    i = sl.next;
    const script = cb.slice(i, i + Number(sl.value));
    i += Number(sl.value);
    inputs.push({ prevout, script, sequence: readU32le(cb, i) });
    i += 4;
  }
  const nout = readCompactSize(cb, i);
  if (!nout) return undefined;
  i = nout.next;
  const outputs: TxOutput[] = [];
  for (let k = 0n; k < nout.value; k++) {
    if (!need(8)) return undefined;
    let value = 0n;
    for (let b = 7; b >= 0; b--) value = (value << 8n) | BigInt(cb[i + b]!);
    const sl = readCompactSize(cb, i + 8);
    if (!sl || BigInt(cb.length - sl.next) < sl.value) return undefined;
    i = sl.next;
    outputs.push({ value, script: cb.slice(i, i + Number(sl.value)) });
    i += Number(sl.value);
  }
  if (i + 4 > cb.length) return undefined;
  return { coinbase: { version, inputs, outputs, lockTime: readU32le(cb, i) }, end: i + 4 };
}

/** The commitment read from a first-input script. */
export interface ScriptCommitment {
  /** The aux root, already byte-reversed back to raw order. */
  readonly auxRoot: Uint8Array;
  readonly treeSize: number;
  readonly merkleNonce: number;
}

/**
 * Reads the commitment from a first-input script: `FA BE 6D 6D` exactly once, followed within the script by the
 * root (byte-reversed), the tree size and the merkle nonce. `undefined` otherwise.
 */
export function readCommitment(script: Uint8Array): ScriptCommitment | undefined {
  const { count, first } = occurrences(script, MARKER);
  if (count !== 1 || first + COMMITMENT_SIZE > script.length) return undefined;
  return {
    auxRoot: reversed(script.subarray(first + 4, first + 36)),
    treeSize: readU32le(script, first + 36),
    merkleNonce: readU32le(script, first + 40),
  };
}

// ---------------------------------------------------------------------------------------------- proof

/** The proof a merged note carries in its `nonce` (SNP-02 §Proof). */
export interface Proof {
  /** The 80-byte parent header. */
  readonly header: Uint8Array;
  readonly coinbase: Uint8Array;
  /** From the coinbase id up to the header's merkle root; side mask `0`. */
  readonly coinbaseBranch: readonly Uint8Array[];
  /** From the z-chain hash up to the aux root. */
  readonly auxBranch: readonly Uint8Array[];
  /** The aux branch side mask: the z-chain's slot. */
  readonly auxMask: number;
}

/** Packs a proof: header, coinbase length (BE) and bytes, both branches (count + hashes), the side mask (BE). */
export function packProof(p: Proof): Uint8Array {
  if (p.header.length !== HEADER_SIZE) throw new TypeError("header must be 80 bytes");
  for (const b of [p.coinbaseBranch, p.auxBranch]) {
    if (b.length > MAX_BRANCH) throw new RangeError("branch longer than 30 hashes");
    if (b.some((x) => x.length !== 32)) throw new TypeError("branch hashes are 32 bytes");
  }
  const out = concatBytes(
    p.header,
    u16be(p.coinbase.length),
    p.coinbase,
    Uint8Array.of(p.coinbaseBranch.length),
    ...p.coinbaseBranch,
    Uint8Array.of(p.auxBranch.length),
    ...p.auxBranch,
    u32be(p.auxMask >>> 0),
  );
  if (out.length > MAX_PROOF) throw new RangeError("proof longer than 65535 bytes");
  return out;
}

/** Unpacks a proof: every length honoured, each branch at most 30 hashes, nothing left over. */
export function unpackProof(n: Uint8Array): Proof | undefined {
  if (n.length < HEADER_SIZE + 2) return undefined;
  const header = n.slice(0, HEADER_SIZE);
  let i = HEADER_SIZE;
  const cbLen = (n[i]! << 8) | n[i + 1]!;
  i += 2;
  if (i + cbLen > n.length) return undefined;
  const coinbase = n.slice(i, i + cbLen);
  i += cbLen;
  const branch = (): Uint8Array[] | undefined => {
    if (i >= n.length) return undefined;
    const k = n[i]!;
    i += 1;
    if (k > MAX_BRANCH || i + 32 * k > n.length) return undefined;
    const out = Array.from({ length: k }, (_, j) => n.slice(i + 32 * j, i + 32 * j + 32));
    i += 32 * k;
    return out;
  };
  const coinbaseBranch = branch();
  if (!coinbaseBranch) return undefined;
  const auxBranch = branch();
  if (!auxBranch) return undefined;
  if (i + 4 !== n.length) return undefined;
  return { header, coinbase, coinbaseBranch, auxBranch, auxMask: readU32be(n, i) };
}

// ---------------------------------------------------------------------------------------------- parent header

/** The fields of an 80-byte parent header; hashes in raw byte order. */
export interface ParentHeader {
  readonly version: number;
  readonly prevBlock: Uint8Array;
  readonly merkleRoot: Uint8Array;
  readonly time: number;
  readonly bits: number;
  readonly nonce: number;
}

/** Serializes a parent header (little-endian integers, raw-order hashes). */
export function encodeHeader(h: ParentHeader): Uint8Array {
  if (h.prevBlock.length !== 32 || h.merkleRoot.length !== 32) throw new TypeError("header hashes are 32 bytes");
  return concatBytes(u32le(h.version >>> 0), h.prevBlock, h.merkleRoot, u32le(h.time), u32le(h.bits), u32le(h.nonce));
}

/** Reads an 80-byte parent header. */
export function decodeHeader(b: Uint8Array): ParentHeader {
  if (b.length !== HEADER_SIZE) throw new TypeError("header must be 80 bytes");
  return {
    version: readU32le(b, 0) | 0,
    prevBlock: b.slice(4, 36),
    merkleRoot: b.slice(36, 68),
    time: readU32le(b, 68),
    bits: readU32le(b, 72),
    nonce: readU32le(b, 76),
  };
}

// ---------------------------------------------------------------------------------------------- algorithms

/** The parent proof of work over an 80-byte header. */
export type ParentPow = (header: Uint8Array) => Uint8Array;

/** `H` of a merged note: the parent proof-of-work hash, byte-reversed so it reads as a big-endian integer. */
export function parentHash(pow: ParentPow, header: Uint8Array): Uint8Array {
  return reversed(pow(header));
}

/**
 * The parent target of compact `bits`: `0n` for a negative encoding (bit 23 set) or one above 2^256 (as Bitcoin
 * Core's `SetCompact` with its overflow flag reads it as no target).
 */
export function compactTarget(bits: number): bigint {
  const exp = bits >>> 24;
  const mant = BigInt(bits & 0x007fffff);
  if (bits & 0x00800000) return 0n;
  if (exp <= 3) return mant >> BigInt(8 * (3 - exp));
  const t = mant << BigInt(8 * (exp - 3));
  return t >= 1n << 256n ? 0n : t;
}

/** Whether a proof hash `H` (big-endian, as a merged note's `H`) clears the parent target of `bits`. */
export function isBlock(hash: Uint8Array, bits: number): boolean {
  const t = compactTarget(bits);
  return t > 0n && bytesToBigInt(hash) <= t;
}

/**
 * SNP-02 §Verification: check 5 of a merged note. Each failure is `REJECT` with the step that failed:
 * `5.1` the proof and its coinbase parse, `5.2` the coinbase branch reaches the header's merkle root, `5.3` the
 * commitment and its three locks, `5.4` `H ≤ T`.
 */
export function verifyMergedWork(pow: ParentPow, f: RecordFields): WorkResult {
  const p = unpackProof(f.nonce);
  if (!p) return { ok: false, reason: "5.1" };
  const cb = parseCoinbase(p.coinbase);
  if (!cb) return { ok: false, reason: "5.1" };
  if (!bytesEqual(branchRoot(sha256d(p.coinbase), p.coinbaseBranch, 0), p.header.subarray(36, 68))) return { ok: false, reason: "5.2" };
  const c = readCommitment(cb.inputs[0]!.script);
  const h = p.auxBranch.length;
  if (
    !c ||
    !bytesEqual(c.auxRoot, branchRoot(zchainHash(f), p.auxBranch, p.auxMask)) ||
    c.treeSize !== 2 ** h ||
    p.auxMask !== slot(c.merkleNonce, h)
  )
    return { ok: false, reason: "5.3" };
  const H = parentHash(pow, p.header);
  return bytesToBigInt(H) <= target(f.zbit) ? { ok: true, hash: H } : { ok: false, reason: "5.4", hash: H };
}

function auxAlgorithm(id: string, pow: ParentPow): Algorithm {
  return Object.freeze({ id, work: (_record: Uint8Array, f: RecordFields) => verifyMergedWork(pow, f) });
}

/** `sha256d-aux`: parent proof of work `SHA-256(SHA-256(header))`. */
export const SHA256D_AUX: Algorithm = auxAlgorithm("sha256d-aux", sha256d);
/** `scrypt-aux`: parent proof of work `scrypt(header, salt = header, N = 1024, r = 1, p = 1, 32 bytes)`. */
export const SCRYPT_AUX: Algorithm = auxAlgorithm("scrypt-aux", scrypt1024);

/** The parent proof of work of each `-aux` algorithm. */
export const PARENT_POW: ReadonlyMap<string, ParentPow> = new Map([
  ["sha256d-aux", sha256d],
  ["scrypt-aux", scrypt1024],
]);

/** The SNP-02 algorithms alone. */
export const ZCHAIN_ALGORITHMS: readonly Algorithm[] = Object.freeze([SHA256D_AUX, SCRYPT_AUX]);

/** The SNP-01 registry with the SNP-02 algorithms added: `sha256d`, `scrypt`, `sha256d-aux`, `scrypt-aux`. */
export const REGISTRY: Registry = registry([SHA256D, SCRYPT, ...ZCHAIN_ALGORITHMS]);

/** Whether `id` is an SNP-02 algorithm. */
export function isAuxAlgorithm(id: string): boolean {
  return PARENT_POW.has(id);
}

// ---------------------------------------------------------------------------------------------- building

/** The pieces of a merged note (SNP-02 §Building, step 5). */
export interface MergedNoteInput {
  /** The z-chain header fields: `-aux` algorithm, identity, Z-bit, binding. */
  readonly fields: Omit<RecordFields, "nonce">;
  readonly proof: Proof;
}

/** The merged note: the record whose `nonce` is the packed proof. */
export function buildMergedNote(input: MergedNoteInput): Uint8Array {
  if (!isAuxAlgorithm(input.fields.algorithm)) throw new TypeError("a merged note needs an -aux algorithm");
  return encodeRecord({ ...input.fields, nonce: packProof(input.proof) });
}

// ---------------------------------------------------------------------------------------------- hashrate

/** Inputs of a hashrate estimate (SNP-02 §Hashrate from shares). */
export interface HashrateWindow {
  /** The parent chain's own `-aux` algorithm. */
  readonly algorithm: string;
  /** Whether a header's previous-block field (raw byte order) is the window's starting block or a descendant. */
  readonly inWindow: (prevBlock: Uint8Array) => boolean;
  /** Seconds from the starting block's arrival to now, `> 0`. */
  readonly seconds: number;
}

/**
 * A miner's estimated hashrate in hashes per second, `(1/t) · Σ 2^256 / T_i`, over its `ATTRIBUTED` merged notes
 * in the parent chain's algorithm whose header is in the window, each `H` once. The sum is exact; only the final
 * division by `t` and by `2^128` is a float.
 */
export function estimateHashrate(notes: Iterable<Verification>, w: HashrateWindow): number {
  if (!(w.seconds > 0)) throw new RangeError("the window needs t > 0");
  const seen = new Set<string>();
  let sum = 0n;
  for (const v of notes) {
    if (v.verdict !== "ATTRIBUTED" || v.fields!.algorithm !== w.algorithm) continue;
    const p = unpackProof(v.fields!.nonce);
    if (!p || !w.inWindow(p.header.subarray(4, 36))) continue;
    const k = noteKey(w.algorithm, v.hash!);
    if (seen.has(k)) continue;
    seen.add(k);
    sum += weight(v.fields!.zbit);
  }
  // sum / 2^128 / t, keeping 52 bits of the quotient
  const q = (sum << 52n) / (1n << 128n);
  return Number(q) / 2 ** 52 / w.seconds;
}
