/**
 * Blocks (SNP-07 §Blocks): the chains a header clears, the client's submission, and the NSP's block check, separate
 * from the note check (B-5).
 *
 * @module
 */
import { bytesEqual, sha256Bytes } from "../bytes.js";
import { sha256d } from "../snp01/index.js";
import { COMMITMENT_SIZE, HEADER_SIZE, PARENT_POW, branchRoot, commitment, isBlock, parentHash } from "../snp02/index.js";
import { type ChainId, type ChainRegistry, blockHash, defaultChainRegistry } from "../types/index.js";
import { auxRoot, headerBits } from "./check.js";
import type { Job } from "./job.js";
import { type BlockSubmission, pb } from "./messages.js";
import { Refusal } from "./refusal.js";
import { UnknownFieldsError, WireError } from "./wire.js";
import { type AuxCommit, type Template, auxCommitMsg, auxEqual, auxOf, checkTime, coinbaseLen, commitAt, decodeAuxCommit, extraAt } from "./template.js";

/** The largest SubmitBlock request, in bytes (SNP-07 §Blocks step 1). */
export const MAX_SUBMISSION = 64 << 10;
/** The ChainResult reason of an aux chain whose part of a submission failed its check. */
export const REASON_AUX_ROOT_MISMATCH = "aux-root-mismatch";

/** One chain whose target a header cleared: its block hash (raw order), height and, when rejected, why. */
export interface ChainBlock {
  chain: ChainId;
  block: Uint8Array;
  height: bigint;
  /** "" or {@link REASON_AUX_ROOT_MISMATCH}. */
  reason: string;
}

/**
 * The proof of work `H` of `header` under the group's SNP-02 algorithm (big-endian) and the chains of `t` whose
 * target it clears — the parent's bits (and the header's bits the template's) and each aux header's bits — parent
 * first, then the aux chains in the template's order.
 */
export function cleared(t: Template, algorithm: string, header: Uint8Array, reg: ChainRegistry = defaultChainRegistry()): { pow: Uint8Array; chains: ChainBlock[] } {
  const p = PARENT_POW.get(algorithm);
  if (!p) throw new RangeError(`snp07: ${JSON.stringify(algorithm)} is not an -aux algorithm`);
  if (header.length !== HEADER_SIZE) throw new RangeError("snp07: a header is 80 bytes");
  const h = parentHash(p, header);
  const chains: ChainBlock[] = [];
  if (isBlock(h, t.bits) && headerBits(header) === t.bits) {
    const c = reg.lookup(t.chain);
    if (!c) throw new RangeError(`snp07: the parent ${t.chain} is not in the registry`);
    chains.push({ chain: t.chain, block: blockHash(c, header), height: t.height, reason: "" });
  }
  for (const a of t.aux) {
    if (!isBlock(h, headerBits(a.header))) continue;
    const c = reg.lookup(a.chain);
    if (!c) throw new RangeError(`snp07: the aux chain ${a.chain} is not in the registry`);
    chains.push({ chain: a.chain, block: blockHash(c, a.header), height: a.height, reason: "" });
  }
  return { pow: h, chains };
}

/** The BlockSubmission for a header found on `job` with `coinbase`: every field, the AuxCommits in full. */
export function submission(job: Job, group: string, coinbase: Uint8Array, header: Uint8Array): BlockSubmission {
  const t = job.template;
  return pb.BlockSubmission.create({
    templateId: t.id.slice(),
    group,
    token: t.token.slice(),
    announcement: t.announcement,
    header: header.slice(),
    coinbase: coinbase.slice(),
    coinbaseBranch: t.coinbaseBranch.map((b) => b.slice()),
    handle: t.handle.slice(),
    zchainLeaf: job.zchainHash.slice(),
    aux: t.aux.map(auxCommitMsg),
  });
}

/** The outcome of the NSP's check of a submission: the proof of work and every chain cleared. */
export interface BlockCheck {
  pow: Uint8Array;
  chains: ChainBlock[];
}

/** The chains to submit to their nodes: those cleared whose check passed. */
export function toSubmit(b: BlockCheck): ChainBlock[] {
  return b.chains.filter((c) => c.reason === "");
}

/** Step 1: a request of more than 64 KiB is refused (block-malformed) before it is parsed. */
export function checkSubmissionSize(n: number): Refusal | undefined {
  return n > MAX_SUBMISSION ? new Refusal("block-malformed", "submission larger than 64 KiB") : undefined;
}

/**
 * The NSP's block check (SNP-07 §Blocks steps 3–4, B-5) of a submission for the template it holds, under the
 * group's SNP-02 algorithm, after the size check and the template lookup. Pure. Returns the check (chains each to
 * submit unless their reason is set) and, when the submission is refused, the refusal: block-malformed or
 * template-unknown or target-not-met before the proof of work (never signable), then block-malformed or
 * coinbase-mismatch after it (signable).
 */
export function checkBlock(t: Template, algorithm: string, m: BlockSubmission, reg: ChainRegistry = defaultChainRegistry()): { check: BlockCheck; refusal?: Refusal } {
  const none: BlockCheck = { pow: new Uint8Array(32), chains: [] };
  if (m.header.length !== HEADER_SIZE || m.zchainLeaf.length !== 32) return { check: none, refusal: new Refusal("block-malformed", "header or zchain_leaf of the wrong size") };
  if (!bytesEqual(m.token, t.token) || m.announcement !== t.announcement || !bytesEqual(m.templateId, t.id))
    return { check: none, refusal: new Refusal("template-unknown", "token, announcement or id not the template's") };
  const hdr = m.header;
  if (headerBits(hdr) !== t.bits) return { check: none, refusal: new Refusal("target-not-met", "the header's bits are not the template's") };
  let c: { pow: Uint8Array; chains: ChainBlock[] };
  try {
    c = cleared(t, algorithm, hdr, reg);
  } catch (e) {
    return { check: none, refusal: new Refusal("block-malformed", (e as Error).message) };
  }
  if (c.chains.length === 0) return { check: none, refusal: new Refusal("target-not-met", "the header clears no chain's target") };
  const bc: BlockCheck = { pow: c.pow, chains: c.chains };
  const after = (code: string, msg: string) => {
    const r = new Refusal(code, msg);
    r.afterPoW = true;
    return { check: bc, refusal: r };
  };
  const cb = m.coinbase;
  const parent = checkParent(t, hdr, m.coinbaseBranch, cb);
  if (parent) return after(parent.code, parent.message);
  // Each aux chain.
  let rootOK: boolean;
  try {
    const root = auxRoot(reg, t.tree, t.aux, m.zchainLeaf);
    const ca = commitAt(t);
    const committed = cb.slice(ca + 4, ca + 36).reverse();
    rootOK = bytesEqual(root, committed);
  } catch {
    rootOK = false;
  }
  for (const ch of bc.chains) {
    if (ch.chain === t.chain) continue;
    if (!rootOK || !submittedAux(m, auxOf(t, ch.chain)!)) ch.reason = REASON_AUX_ROOT_MISMATCH;
  }
  return { check: bc };
}

/**
 * Step 4's parent part (SNP-07 §Blocks): the header's version within version_mask of t's, its time within the rolling
 * range, its prev_block t's, the coinbase and branch reaching the header's merkle root (block-malformed); the branch
 * t's and the coinbase t's byte for byte except the aux root and the extra-nonce (coinbase-mismatch). Returns the
 * refusal code and message, `undefined` when the parent part passes.
 */
export function checkParent(t: Template, hdr: Uint8Array, branch: readonly Uint8Array[], cb: Uint8Array): { code: "block-malformed" | "coinbase-mismatch"; message: string } | undefined {
  const malformed = (message: string) => ({ code: "block-malformed" as const, message });
  const version = (hdr[0]! | (hdr[1]! << 8) | (hdr[2]! << 16) | (hdr[3]! << 24)) | 0;
  const time = (hdr[68]! | (hdr[69]! << 8) | (hdr[70]! << 16) | (hdr[71]! << 24)) >>> 0;
  if (((version ^ t.version) & ~t.versionMask) >>> 0 !== 0) return malformed("header version outside version_mask");
  try {
    checkTime(t, time);
  } catch {
    return malformed("header time outside the rolling range");
  }
  if (!bytesEqual(hdr.subarray(4, 36), t.prevBlock)) return malformed("header prev_block is not the template's");
  if (branch.length > 30) return malformed("a branch holds more than 30 hashes");
  if (branch.some((b) => b.length !== 32)) return malformed("a branch hash is not 32 bytes");
  if (!bytesEqual(branchRoot(sha256d(cb), [...branch], 0), hdr.subarray(36, 68))) return malformed("coinbase and branch do not reach the header's merkle root");
  if (!branchesEqual(branch, t.coinbaseBranch) || !coinbaseMatches(t, cb)) return { code: "coinbase-mismatch", message: "coinbase differs from the template's" };
  return undefined;
}

const branchesEqual = (a: readonly Uint8Array[], b: readonly Uint8Array[]) => a.length === b.length && a.every((x, i) => bytesEqual(x, b[i]!));

/** Whether `cb` is t's coinbase byte for byte except the aux root inside the commitment and the extra-nonce. */
function coinbaseMatches(t: Template, cb: Uint8Array): boolean {
  if (cb.length !== coinbaseLen(t)) return false;
  const c = commitment(new Uint8Array(32), t.tree.treeSize, t.tree.merkleNonce);
  const ca = commitAt(t);
  const ea = extraAt(t);
  return (
    bytesEqual(cb.subarray(0, ca), t.coinbaseHead) &&
    bytesEqual(cb.subarray(ca, ca + 4), c.subarray(0, 4)) &&
    bytesEqual(cb.subarray(ca + 36, ca + COMMITMENT_SIZE), c.subarray(36)) &&
    bytesEqual(cb.subarray(ca + COMMITMENT_SIZE, ea), t.coinbaseMiddle) &&
    bytesEqual(cb.subarray(ea + t.extranonceSize), t.coinbaseTail)
  );
}

/** Whether the submission carries `want` exactly once, equal field for field. */
function submittedAux(m: BlockSubmission, want: AuxCommit): boolean {
  let n = 0;
  let ok = false;
  for (const a of m.aux) {
    if (a.chain !== want.chain) continue;
    n++;
    try {
      ok = auxEqual(decodeAuxCommit(a), want);
    } catch {
      ok = false;
    }
  }
  return n === 1 && ok;
}

/** A submission whose bytes are not the canonical protobuf of the BlockSubmission they decode to (P3F4-1). */
export class SubmissionFormError extends Error {
  constructor() {
    super("snp07: submission bytes are not a canonical BlockSubmission");
    this.name = "SubmissionFormError";
  }
}

/**
 * The one encoding of a submission an NSP takes (SNP-07 §Blocks step 1, P3F4-1): its canonical protobuf. A message
 * carrying an unknown field has none (throws {@link SubmissionFormError}).
 */
export function submissionBytes(m: BlockSubmission): Uint8Array {
  try {
    return pb.BlockSubmission.canonical(m);
  } catch (e) {
    if (e instanceof UnknownFieldsError) throw new SubmissionFormError();
    throw e;
  }
}

/**
 * SHA-256 of a submission's canonical protobuf ({@link submissionBytes}) — the bytes a client sends: with the block id,
 * the key an NSP dedupes submissions by; the receipt's submission_digest. A message carrying an unknown field has no
 * canonical bytes (throws {@link SubmissionFormError}).
 */
export function submissionDigest(m: BlockSubmission): Uint8Array {
  return sha256Bytes(submissionBytes(m));
}

/**
 * Whether `raw`, the bytes `m` was decoded from, are `m`'s canonical protobuf (step 1, P3F4-1): what a server that
 * already decoded the request checks, without parsing it again.
 */
export function isCanonicalSubmission(m: BlockSubmission, raw: Uint8Array): boolean {
  try {
    return bytesEqual(pb.BlockSubmission.canonical(m), raw);
  } catch {
    return false;
  }
}

/** The refusal of submission bytes that are not the canonical BlockSubmission: block-malformed, never signed. */
function notCanonical(): Refusal {
  return new Refusal("block-malformed", "submission is not a canonical BlockSubmission");
}

/** The BlockSubmission `raw` canonically encodes, or `undefined` (any decoding error, any other spelling). */
export function decodeCanonicalSubmission(raw: Uint8Array): BlockSubmission | undefined {
  let m: BlockSubmission;
  try {
    m = pb.BlockSubmission.decode(raw);
  } catch (e) {
    if (e instanceof WireError) return undefined;
    throw e;
  }
  return isCanonicalSubmission(m, raw) ? m : undefined;
}

/**
 * Step 1 of the NSP's block check on the bytes as received — the protobuf message inside the gRPC frame, uncompressed
 * (SNP-07 §Blocks, P3F4-1): at most {@link MAX_SUBMISSION} bytes, a BlockSubmission, and byte for byte that message's
 * canonical protobuf — every field once and in number order, minimal varints, no default value written, no unknown
 * field or group at any depth. Anything else — bytes no parser reads included (a varint past 64 bits, P3F4S7-2) — is
 * block-malformed, before the proof of work, so never signed: each submission has exactly one parse, the one every
 * reader of a report re-runs.
 */
export function readSubmission(raw: Uint8Array): { submission: BlockSubmission } | { refusal: Refusal } {
  const big = checkSubmissionSize(raw.length);
  if (big) return { refusal: big };
  const m = decodeCanonicalSubmission(raw);
  return m ? { submission: m } : { refusal: notCanonical() };
}
