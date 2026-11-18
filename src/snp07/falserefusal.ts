/**
 * False refusals (SNP-07 §Blocks, §Receipts, §Block report): every check of steps 3–4 is a function of the template
 * and the submission, both of which the client holds, so a client re-runs them on its own submission
 * ({@link ownCheck}). A refusal its own check does not reproduce is false: a fault — the resubmit rule — never "final
 * for that submission"; signed in a receipt, it backs a false-refusal claim in a block report, which a reader
 * re-checks from the receipt's template_digest, the template's parent part and the submitted coinbase (parent
 * refusals) or the AuxPoW (aux-root-mismatch).
 *
 * @module
 */
import { concatBytes, sha256Bytes } from "../bytes.js";
import { MAX_BRANCH } from "../snp02/index.js";
import { type ChainRegistry, defaultChainRegistry } from "../types/index.js";
import { type ChainBlock, checkBlock, checkParent, checkSubmissionSize } from "./block.js";
import { headerBits } from "./check.js";
import { Snp07Error } from "./errors.js";
import { type BlockSubmission, type TemplateParent, pb } from "./messages.js";
import { type RefusalReaction, reactionOf } from "./refusal.js";
import { MAX_EXTRANONCE, MIN_EXTRANONCE, type Template } from "./template.js";

/** The domain tag that opens a template digest's input. */
export const TEMPLATE_TAG = "snp07-template-v1";

/** The parent part of `t` that the NSP's step-4 check reads, as receipts digest it. */
export function templateParentOf(t: Template): TemplateParent {
  return pb.TemplateParent.create({
    chain: t.chain,
    height: t.height,
    version: t.version >>> 0,
    prevBlock: t.prevBlock.slice(),
    time: t.time,
    bits: t.bits,
    versionMask: t.versionMask,
    coinbaseHead: t.coinbaseHead.slice(),
    coinbaseMiddle: t.coinbaseMiddle.slice(),
    coinbaseTail: t.coinbaseTail.slice(),
    extranonceSize: t.extranonceSize,
    coinbaseBranch: t.coinbaseBranch.map((b) => b.slice()),
    treeSize: t.tree.treeSize,
    merkleNonce: t.tree.merkleNonce,
  });
}

const hasUnknown = (m: { $unknown?: Uint8Array }) => m.$unknown !== undefined && m.$unknown.length > 0;

/** The Template a step-4 re-check runs on: `tp`'s fields, no aux chain. Throws `receipt-shape` when `tp` has no digest. */
function templateOfParent(tp: TemplateParent | undefined): Template {
  const bad = (why: string): never => {
    throw new Snp07Error("receipt-shape", `template parent part: ${why}`);
  };
  if (!tp || hasUnknown(tp)) return bad("absent, or an unknown field");
  if (tp.prevBlock.length !== 32) bad("prev_block is not 32 bytes");
  if (tp.extranonceSize < MIN_EXTRANONCE || tp.extranonceSize > MAX_EXTRANONCE) bad("extranonce_size outside 4–16");
  if (tp.coinbaseBranch.length > MAX_BRANCH || tp.coinbaseBranch.some((b) => b.length !== 32)) bad("coinbase_branch");
  return {
    id: new Uint8Array(),
    token: new Uint8Array(),
    announcement: "",
    chain: tp.chain,
    handle: new Uint8Array(),
    height: tp.height,
    version: tp.version | 0,
    prevBlock: tp.prevBlock.slice(),
    time: tp.time,
    bits: tp.bits,
    versionMask: tp.versionMask,
    clean: false,
    coinbaseHead: tp.coinbaseHead.slice(),
    coinbaseMiddle: tp.coinbaseMiddle.slice(),
    coinbaseTail: tp.coinbaseTail.slice(),
    extranonceSize: tp.extranonceSize,
    coinbaseBranch: tp.coinbaseBranch.map((b) => b.slice()),
    tree: { treeSize: tp.treeSize, merkleNonce: tp.merkleNonce, slot: 0, auxBranch: [] },
    aux: [],
    omitted: [],
    features: [],
  };
}

/**
 * SHA-256 of `snp07-template-v1` ‖ the canonical protobuf of `tp` (SNP-07 §Receipts): the receipt's template_digest.
 * A part with a field of the wrong size (prev_block not 32 bytes, a branch hash not 32 bytes, more than 30 of them,
 * extranonce_size outside 4–16) or an unknown field has none: throws `receipt-shape`.
 */
export function templateDigest(tp: TemplateParent | undefined): Uint8Array {
  templateOfParent(tp);
  return sha256Bytes(concatBytes(new TextEncoder().encode(TEMPLATE_TAG), pb.TemplateParent.canonical(tp!)));
}

/** {@link templateDigest}({@link templateParentOf}(t)). */
export function templateDigestOf(t: Template): Uint8Array {
  return templateDigest(templateParentOf(t));
}

/**
 * Re-runs step 4's parent part (SNP-07 §Blocks) on the template part `tp`, the submitted parent header and coinbase
 * with the template's branch, and reports whether it passes: then no parent refusal (block-malformed,
 * coinbase-mismatch) the receipt signed holds. A header whose bits are not the template's never passes (a step-3
 * case). Throws `receipt-shape` for a part with no digest.
 */
export function parentPasses(tp: TemplateParent, header: Uint8Array, coinbase: Uint8Array): boolean {
  const t = templateOfParent(tp);
  if (header.length !== 80 || headerBits(header) !== t.bits) return false;
  return checkParent(t, header, t.coinbaseBranch, coinbase) === undefined;
}

/**
 * The client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission `m` it sends for
 * template `t`: every chain the header clears, each with its block hash, height and aux reason, and the refusal code
 * an honest NSP answers (`""` none). With {@link templateDigestOf}(t) it fills a `Submitted`.
 */
export function ownCheck(t: Template, algorithm: string, m: BlockSubmission, reg: ChainRegistry = defaultChainRegistry()): { blocks: ChainBlock[]; refusal: string } {
  const big = checkSubmissionSize(pb.BlockSubmission.encode(m).length);
  if (big) return { blocks: [], refusal: big.code };
  const r = checkBlock(t, algorithm, m, reg);
  return { blocks: r.check.chains, refusal: r.refusal ? r.refusal.code : "" };
}

/**
 * Whether a SubmitBlock refusal code is false for a submission whose own check ({@link ownCheck}) gave `own`: a
 * request-class refusal of the submission itself (block-malformed, coinbase-mismatch, target-not-met) the client's
 * own check does not reproduce.
 */
export function falseRefusal(code: string, own: string): boolean {
  return (code === "block-malformed" || code === "coinbase-mismatch" || code === "target-not-met") && code !== own;
}

/**
 * {@link reactionOf} for a SubmitBlock refusal given the client's own check of its submission: a false refusal
 * ({@link falseRefusal}) is a fault — the endpoint is unhealthy and the resubmit rule applies — never "final for that
 * submission".
 */
export function submitReactionOf(code: string, md: Readonly<Record<string, string>>, own: string): RefusalReaction {
  if (falseRefusal(code, own)) return { class: "fault", resubmit: true, retryAfter: 0n };
  return reactionOf("SubmitBlock", code, md);
}
