/**
 * The client checks 1–7 of SNP-07 §Client checks, the outputs rule (§Outputs) and the aux root.
 *
 * @module
 */
import { bytesEqual, concatBytes, occurrences } from "../bytes.js";
import { sha256d } from "../snp01/index.js";
import { COMMITMENT_SIZE, type Coinbase, MARKER, type TxOutput, branchRoot, commitment, compactTarget, parseCoinbase, slot as slotOf } from "../snp02/index.js";
import { type ChainId, type ChainRegistry, blockHash, checkGroup, defaultChainRegistry, subsidy } from "../types/index.js";
import { CheckError, Snp07Error } from "./errors.js";
import { MergeScheme } from "./messages.js";
import { MAX_AUX_TREE_HEIGHT, type Template, type AuxTree, type AuxCommit, assembleCoinbase, commitAt, extraAt, reopens } from "./template.js";

/** A version's fee for one chain (SNP-03 ServiceTerms.fees): `ppm` parts per million of the coinbase's value to `script`; 0 is no_fee. */
export interface ChainFee {
  readonly ppm: number;
  readonly script: Uint8Array;
}

/**
 * What the client checks need of one version of the NSP's terms for the group it mines: its event id, the group's
 * parent, its usable aux chains and a fee per chain. The caller derives it from the SNP-03 terms.
 */
export interface VersionTerms {
  readonly id: string;
  readonly parent: ChainId;
  readonly aux: readonly ChainId[];
  readonly fees: ReadonlyMap<ChainId, ChainFee>;
}

/** The tip rule of SNP-07 §Chain events for one chain: whether a template whose prev_block is `prev` may be mined. */
export interface TipView {
  mineable(chain: ChainId, prev: Uint8Array): boolean;
  /**
   * The height a template whose prev_block for `chain` is `prev` must carry — the viewed tip's height + 1 — or
   * `undefined` when the view cannot tell (TipTracker implements it). A view that has it makes check 7 compare the
   * template's heights, which the subsidy floor of check 4 reads.
   */
  nextHeight?(chain: ChainId, prev: Uint8Array): bigint | undefined;
}

/**
 * How many bytes the NSP may add to the parent coinbase's first input script besides the height push, the
 * commitment and the extra-nonce (SNP-07 client check 1): too few to commit to another chain's block.
 */
export const MAX_COINBASE_FREE = 16;

/**
 * The BIP34 height push a coinbase's first input script starts with (SNP-07 client check 1), as a node builds it
 * (`CScript() << height`): OP_0 for 0, OP_1…OP_16 for 1…16, else one push of the height's minimal little-endian
 * script number (a 0x00 byte appended when the top bit is set), 1 to 8 bytes. A height of 2^63 or more has no push:
 * `undefined`.
 */
export function heightPush(height: bigint): Uint8Array | undefined {
  if (height < 0n || height >= 1n << 63n) return undefined;
  if (height === 0n) return Uint8Array.of(0x00);
  if (height <= 16n) return Uint8Array.of(0x50 + Number(height));
  const num: number[] = [];
  for (let h = height; h > 0n; h >>= 8n) num.push(Number(h & 0xffn));
  if (num[num.length - 1]! & 0x80) num.push(0x00);
  return Uint8Array.of(num.length, ...num);
}

/** The first lock time a node reads as a time, not a height (Bitcoin's LOCKTIME_THRESHOLD; Go `snp07.MaxHeightLock`). */
export const MAX_HEIGHT_LOCK = 500_000_000;

/**
 * Client check 1's fixed coinbase structure (P3F2-2, P3F8-6): exactly one input, its previous output null (32 zero
 * bytes, index ffffffff) and a lock time below `height` (the template's, or the AuxCommit's for an aux coinbase) and
 * below {@link MAX_HEIGHT_LOCK} — a coinbase as consensus has it, final in the block at `height` whatever its sequence
 * (BIP54's height − 1 and the usual 0 both), so no second input's script carries bytes past the 16-byte bound and no
 * parent block is invalid by its shape.
 */
function checkCoinbaseShape(p: Coinbase, height: bigint, chain?: string): void {
  const ok =
    p.inputs.length === 1 &&
    p.lockTime < MAX_HEIGHT_LOCK &&
    BigInt(p.lockTime) < height &&
    p.inputs[0]!.prevout.subarray(0, 32).every((b) => b === 0) &&
    p.inputs[0]!.prevout.subarray(32, 36).every((b) => b === 0xff);
  if (!ok) fail(1, "coinbase-shape", chain);
}

/**
 * That a coinbase's first input script starts with {@link heightPush}(height): the push a BIP34 node enforces, so the
 * subsidy floor of check 4 reads a height the NSP cannot change without invalidating the block. Returns its length.
 */
function checkHeightPush(script: Uint8Array, height: bigint, chain?: string): number {
  const push = heightPush(height);
  if (!push || script.length < push.length || !push.every((b, i) => script[i] === b)) return fail(1, "height-push", chain);
  return push.length;
}

/** What a client checks every template of a stream against. */
export interface Terms {
  /** The version the client accepted for the group. */
  readonly accepted: VersionTerms;
  /** The terms of `id` when it is a newer version auto-acceptable from `accepted` (SNP-03 §Auto-accept). */
  readonly autoAccept?: (id: string) => VersionTerms | undefined;
  /** The client's WorkRequest: a script per chain it mines, the parent included. */
  readonly payouts: ReadonlyMap<ChainId, Uint8Array>;
  /** The chain registry; the built-in one when absent. */
  readonly registry?: ChainRegistry;
  /** The client's view of each chain's tip; absent skips check 7 (only for a caller that checks it apart). */
  readonly tips?: TipView;
}

/** The client check an error failed: its number, 1 for a decoding shape error, 0 for none or a delivery error. */
export function checkOf(err: unknown): number {
  if (err === undefined || err === null || reopens(err)) return 0;
  if (err instanceof CheckError) return err.check;
  return 1;
}

const fail = (check: number, code: ConstructorParameters<typeof Snp07Error>[0], detail?: string): never => {
  throw new CheckError(check, new Snp07Error(code, detail));
};

/** The 44-byte commitment of a tree with a zero root: what check 1 assembles the coinbase with. */
const zeroCommitment = (tree: AuxTree) => commitment(new Uint8Array(32), tree.treeSize, tree.merkleNonce);

/**
 * Runs the client checks 1–7 on a template a Stream produced, in order, and returns the version it is served under —
 * `accepted` or a newer version auto-acceptable from it, which the client then takes as accepted — or throws the
 * first failure as a {@link CheckError}. A pure function.
 */
export function check(t: Template, terms: Terms): VersionTerms {
  const reg = terms.registry ?? defaultChainRegistry();
  // 1. Well-formed: the shapes held when the template decoded; here the targets and the coinbases.
  if (compactTarget(t.bits) <= 0n) fail(1, "no-target");
  for (const a of t.aux) if (compactTarget(headerBits(a.header)) <= 0n) fail(1, "no-target", a.chain);
  const cb = assembleCoinbase(t, zeroCommitment(t.tree), new Uint8Array(t.extranonceSize));
  const parsed = parseCoinbase(cb);
  if (!parsed) return fail(1, "coinbase");
  checkCoinbaseShape(parsed, t.height);
  const start = firstScriptOffset(cb);
  const end = start + parsed.inputs[0]!.script.length;
  const ca = commitAt(t);
  const ea = extraAt(t);
  if (ca < start || ca + COMMITMENT_SIZE > end) fail(1, "commit-place");
  if (ea < start || ea + t.extranonceSize > end) fail(1, "extranonce-place");
  const first = parsed.inputs[0]!.script;
  const pushLen = checkHeightPush(first, t.height);
  // the commitment and the extra-nonce sit after the push, so rolling neither changes the height (P3R3-COR-04)
  if (ca < start + pushLen) fail(1, "commit-place");
  if (ea < start + pushLen) fail(1, "extranonce-place");
  if (first.length - pushLen - COMMITMENT_SIZE - t.extranonceSize > MAX_COINBASE_FREE) fail(1, "script-sig");
  const auxOuts: (readonly TxOutput[])[] = [];
  for (const a of t.aux) {
    const p = parseCoinbase(a.coinbase);
    if (!p) return fail(1, "coinbase", a.chain);
    checkCoinbaseShape(p, a.height, a.chain);
    checkHeightPush(p.inputs[0]!.script, a.height, a.chain);
    auxOuts.push(p.outputs);
  }

  // 2. One tree.
  const h = t.tree.auxBranch.length;
  if (occurrences(cb, MARKER).count !== 1) fail(2, "marker");
  if (markerEdge(cb, ea, ea + t.extranonceSize)) fail(2, "marker-edge");
  if (h > MAX_AUX_TREE_HEIGHT || t.tree.treeSize !== 2 ** h) fail(2, "tree-size");
  if (t.tree.slot !== slotOf(t.tree.merkleNonce, h)) fail(2, "slot");
  const leaves: Uint8Array[] = Array.from({ length: 2 ** h }, () => new Uint8Array(32));
  const used = new Set<number>([t.tree.slot]);
  for (const a of t.aux) {
    const c = reg.lookup(a.chain);
    if (!c || c.auxChainId === undefined) fail(3, "aux-chain", a.chain);
    if (a.slot !== slotOf(t.tree.merkleNonce, h, c!.auxChainId!) || used.has(a.slot)) fail(2, "aux-slot", a.chain);
    used.add(a.slot);
    try {
      leaves[a.slot] = blockHash(c!, a.header);
    } catch (e) {
      throw new CheckError(2, e as Error);
    }
  }
  if (!branchesEqual(siblings(leaves, t.tree.slot), t.tree.auxBranch)) fail(2, "aux-branch");

  // 3. Version.
  let v = terms.accepted;
  if (t.announcement !== v.id) {
    const nv = terms.autoAccept?.(t.announcement);
    if (!nv || nv.id !== t.announcement) fail(3, "version");
    v = nv!;
  }
  if (t.chain !== v.parent) fail(3, "parent-chain");
  const payout = terms.payouts.get(t.chain);
  if (!payout) return fail(3, "no-payout");
  const parentFee = v.fees.get(t.chain);
  if (!parentFee || parentFee.ppm > 1_000_000) return fail(3, "fee-terms", t.chain);
  const fees: ChainFee[] = [];
  for (const a of t.aux) {
    if (!terms.payouts.has(a.chain) || !v.aux.includes(a.chain)) fail(3, "aux-chain", a.chain);
    const f = v.fees.get(a.chain);
    if (!f || f.ppm > 1_000_000) return fail(3, "fee-terms", a.chain);
    fees.push(f);
  }

  // 4. Outputs.
  const rule = (c: ChainId, height: bigint, payout: Uint8Array, fee: ChainFee, parent: boolean): OutputRule => {
    const rc = reg.lookup(c);
    return { payout, fee, parent, segwit: !!rc && rc.addresses.segwitHrp !== "", floor: (rc && subsidy(rc, height)) ?? 0n };
  };
  try {
    checkOutputs(parsed.outputs, rule(t.chain, t.height, payout, parentFee, true));
    t.aux.forEach((a, i) => checkOutputs(auxOuts[i]!, rule(a.chain, a.height, terms.payouts.get(a.chain)!, fees[i]!, false)));
  } catch (e) {
    throw new CheckError(4, e as Error);
  }

  // 5. Aux blocks.
  for (const a of t.aux) {
    if (a.scheme !== MergeScheme.AUXPOW) fail(5, "aux-scheme", a.chain);
    if (!bytesEqual(branchRoot(sha256d(a.coinbase), a.coinbaseBranch, 0), a.header.subarray(36, 68))) fail(5, "aux-merkle", a.chain);
  }

  // 6. Mask.
  let groupMask: number;
  try {
    groupMask = checkGroup(reg, v.parent, v.aux).versionMask;
  } catch (e) {
    throw new CheckError(6, e as Error);
  }
  if ((t.versionMask & ~groupMask) >>> 0 !== 0) fail(6, "mask");

  // 7. Tip, and the height on the viewed tip.
  const tips = terms.tips;
  if (tips) {
    const tipCheck = (c: ChainId, prev: Uint8Array, height: bigint) => {
      if (!tips.mineable(c, prev)) fail(7, "stale", c);
      const want = tips.nextHeight?.(c, prev);
      if (want !== undefined && want !== height) fail(7, "height", c);
    };
    tipCheck(t.chain, t.prevBlock, t.height);
    for (const a of t.aux) tipCheck(a.chain, a.header.subarray(4, 36), a.height);
  }
  return v;
}

const branchesEqual = (a: readonly Uint8Array[], b: readonly Uint8Array[]) => a.length === b.length && a.every((x, i) => bytesEqual(x, b[i]!));

/** The compact bits of an 80-byte header. */
export function headerBits(header: Uint8Array): number {
  return (header[72]! | (header[73]! << 8) | (header[74]! << 16) | (header[75]! << 24)) >>> 0;
}

/** The siblings, from the leaf up, of the leaf at `slot` in the tree over `leaves` (a power of two in count). */
function siblings(leaves: readonly Uint8Array[], slot: number): Uint8Array[] {
  let lvl = [...leaves];
  let idx = slot;
  const out: Uint8Array[] = [];
  while (lvl.length > 1) {
    out.push(lvl[idx ^ 1]!);
    const next: Uint8Array[] = [];
    for (let i = 0; i < lvl.length; i += 2) next.push(sha256d(concatBytes(lvl[i]!, lvl[i + 1]!)));
    lvl = next;
    idx >>>= 1;
  }
  return out;
}

/**
 * The aux tree's root with `zchainLeaf` at the z-chain's slot and each AuxCommit's block hash at its slot (zero
 * leaves elsewhere), as the commitment carries it. Throws `tree-size` or `aux-chain`.
 */
export function auxRoot(reg: ChainRegistry, tree: AuxTree, aux: readonly AuxCommit[], zchainLeaf: Uint8Array): Uint8Array {
  const h = tree.auxBranch.length;
  if (h > MAX_AUX_TREE_HEIGHT || tree.slot >= 2 ** h) throw new Snp07Error("tree-size");
  let leaves: Uint8Array[] = Array.from({ length: 2 ** h }, () => new Uint8Array(32));
  for (const a of aux) {
    const c = reg.lookup(a.chain);
    if (!c || a.slot >= leaves.length) throw new Snp07Error("aux-chain", a.chain);
    leaves[a.slot] = blockHash(c, a.header);
  }
  leaves[tree.slot] = zchainLeaf;
  while (leaves.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < leaves.length; i += 2) next.push(sha256d(concatBytes(leaves[i]!, leaves[i + 1]!)));
    leaves = next;
  }
  return leaves[0]!;
}

/**
 * Whether an extra-nonce at `cb[from:to]` could form a marker with the bytes beside it: `cb[:from]` ends with the
 * marker's first k bytes, or `cb[to:]` starts with its last k bytes, for some k of 1 to 3.
 */
export function markerEdge(cb: Uint8Array, from: number, to: number): boolean {
  for (let k = 1; k < MARKER.length; k++) {
    if (from >= k && bytesEqual(cb.subarray(from - k, from), MARKER.subarray(0, k))) return true;
    if (to + k <= cb.length && bytesEqual(cb.subarray(to, to + k), MARKER.subarray(MARKER.length - k))) return true;
  }
  return false;
}

/** Where the first input's script starts in a coinbase that parsed. */
function firstScriptOffset(cb: Uint8Array): number {
  let i = 4;
  i += compactLen(cb[i]!);
  i += 36;
  return i + compactLen(cb[i]!);
}

const compactLen = (p: number) => (p === 0xfd ? 3 : p === 0xfe ? 5 : p === 0xff ? 9 : 1);

const U64 = (1n << 64n) - 1n;

/** ⌊v × ppm / 10⁶⌋ (SNP-07 §Outputs) for a 64-bit `v` and `ppm` ≤ 10⁶. */
export function feeOf(v: bigint, ppm: number): bigint {
  if (v < 0n || v > U64) throw new RangeError("snp07: a value is a uint64");
  if (!Number.isInteger(ppm) || ppm < 0 || ppm > 1_000_000) throw new RangeError("snp07: ppm is 0 to 10^6");
  return (v * BigInt(ppm)) / 1_000_000n;
}

/**
 * What one coinbase's outputs are checked against (SNP-07 §Outputs): the client's payout script, the version's fee
 * for the chain, whether it is the parent (the one-unit shift allowed), whether the chain has segwit (one zero-value
 * witness commitment allowed) and the floor of V — the chain's block subsidy at the template's height when the
 * registry computes it there, else 0.
 */
export interface OutputRule {
  readonly payout: Uint8Array;
  readonly fee: ChainFee;
  readonly parent: boolean;
  readonly segwit?: boolean;
  readonly floor?: bigint;
}

/** Opens a segwit coinbase's witness commitment script (BIP141): OP_RETURN, a 36-byte push, the tag aa21a9ed. */
export const WITNESS_COMMITMENT_PREFIX = Uint8Array.of(0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed);

/** Whether `script` is a witness commitment: {@link WITNESS_COMMITMENT_PREFIX} and a 32-byte hash, 38 bytes in all. */
export function isWitnessCommitment(script: Uint8Array): boolean {
  return script.length === 38 && bytesEqual(script.subarray(0, 6), WITNESS_COMMITMENT_PREFIX);
}

/**
 * A coinbase's outputs against SNP-07 §Outputs: with V their sum (at least `r.floor`) and f = feeOf(V, ppm), the
 * first pays `r.payout` V − f′, the second pays the fee script f′ only when f′ > 0, and after them comes at most one
 * more output, worth zero: the witness commitment, on a segwit chain only; f′ = f, or on the parent f − 1 as well.
 * Throws an {@link Snp07Error}.
 */
export function checkOutputs(outs: readonly TxOutput[], r: OutputRule): void {
  const { payout, fee, parent } = r;
  if (fee.ppm > 1_000_000) throw new Snp07Error("fee-terms");
  if (outs.length === 0) throw new Snp07Error("no-outputs");
  let v = 0n;
  for (const o of outs) {
    v += o.value;
    if (v > U64) throw new Snp07Error("value");
  }
  if (v < (r.floor ?? 0n)) throw new Snp07Error("under-claimed");
  const f = feeOf(v, fee.ppm);
  let fp = 0n;
  let rest = 1;
  if (outs.length > 1 && outs[1]!.value > 0n) {
    fp = outs[1]!.value;
    rest = 2;
  }
  if (fp !== f && (!parent || f === 0n || fp !== f - 1n)) throw new Snp07Error("fee");
  if (fp > 0n && !bytesEqual(outs[1]!.script, fee.script)) throw new Snp07Error("fee-script");
  if (!bytesEqual(outs[0]!.script, payout) || outs[0]!.value !== v - fp) throw new Snp07Error("payee");
  const extra = outs.slice(rest);
  for (const o of extra) if (o.value !== 0n) throw new Snp07Error("extra-output");
  if (extra.length > 1 || (extra.length === 1 && (!r.segwit || !isWitnessCommitment(extra[0]!.script)))) throw new Snp07Error("zero-output");
}
