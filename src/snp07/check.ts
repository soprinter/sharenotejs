/**
 * The client checks 1–7 of SNP-07 §Client checks, the outputs rule (§Outputs) and the aux root.
 *
 * @module
 */
import { bytesEqual, concatBytes, occurrences } from "../bytes.js";
import { sha256d } from "../snp01/index.js";
import { COMMITMENT_SIZE, MARKER, type TxOutput, branchRoot, commitment, compactTarget, parseCoinbase, slot as slotOf } from "../snp02/index.js";
import { type ChainId, type ChainRegistry, blockHash, checkGroup, defaultChainRegistry } from "../types/index.js";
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
  const start = firstScriptOffset(cb);
  const end = start + parsed.inputs[0]!.script.length;
  const ca = commitAt(t);
  const ea = extraAt(t);
  if (ca < start || ca + COMMITMENT_SIZE > end) fail(1, "commit-place");
  if (ea < start || ea + t.extranonceSize > end) fail(1, "extranonce-place");
  const auxOuts: (readonly TxOutput[])[] = [];
  for (const a of t.aux) {
    const p = parseCoinbase(a.coinbase);
    if (!p) return fail(1, "coinbase", a.chain);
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
  try {
    checkOutputs(parsed.outputs, payout, parentFee, true);
    t.aux.forEach((a, i) => checkOutputs(auxOuts[i]!, terms.payouts.get(a.chain)!, fees[i]!, false));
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

  // 7. Tip.
  if (terms.tips) {
    if (!terms.tips.mineable(t.chain, t.prevBlock)) fail(7, "stale", t.chain);
    for (const a of t.aux) if (!terms.tips.mineable(a.chain, a.header.subarray(4, 36))) fail(7, "stale", a.chain);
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
 * A coinbase's outputs against SNP-07 §Outputs: with V their sum and f = feeOf(V, ppm), the first pays `payout`
 * V − f′, the second pays the fee script f′ only when f′ > 0, and every later one is worth zero; f′ = f, or on the
 * parent f − 1 as well. Throws an {@link Snp07Error}.
 */
export function checkOutputs(outs: readonly TxOutput[], payout: Uint8Array, fee: ChainFee, parent: boolean): void {
  if (fee.ppm > 1_000_000) throw new Snp07Error("fee-terms");
  if (outs.length === 0) throw new Snp07Error("no-outputs");
  let v = 0n;
  for (const o of outs) {
    v += o.value;
    if (v > U64) throw new Snp07Error("value");
  }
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
  for (const o of outs.slice(rest)) if (o.value !== 0n) throw new Snp07Error("extra-output");
}
