/**
 * False refusals (SNP-07 §Blocks, §Receipts, §Block report): every check of steps 3–4 is a function of the template
 * and the submission, both of which the client holds, so a client re-runs them on its own submission
 * ({@link ownCheck}). A refusal its own check does not reproduce is false: a fault — the resubmit rule — never "final
 * for that submission"; signed in a receipt, it backs a false-refusal claim in a block report. The receipt binds both
 * inputs of the check (P3F3-1): template_digest the template's {@link CheckedTemplate}, submission_digest the
 * submission bytes the NSP received, so a reader re-runs the NSP's whole check on the very bytes it refused
 * ({@link refusalDisproved}) — a client that earns an honest refusal with a broken submission and then sends the right
 * bytes holds no evidence.
 *
 * @module
 */
import { bytesEqual, concatBytes, sha256Bytes } from "../bytes.js";
import { MAX_BRANCH } from "../snp02/index.js";
import { type ChainRegistry, defaultChainRegistry, isChainId } from "../types/index.js";
import { type ChainBlock, MAX_SUBMISSION, SubmissionFormError, checkBlock, checkSubmissionSize, decodeCanonicalSubmission, submissionBytes } from "./block.js";
import { Snp07Error } from "./errors.js";
import { type BlockReportMsg, type BlockSubmission, type ChainResult, type CheckedTemplate, pb } from "./messages.js";
import { type RefusalReaction, reactionOf } from "./refusal.js";
import { type AuxCommit, MAX_AUX_ENTRIES, MAX_EXTRANONCE, MIN_EXTRANONCE, type Template, auxCommitMsg, decodeAuxCommit } from "./template.js";

/** The domain tag that opens a template digest's input. */
export const TEMPLATE_TAG = "snp07-template-v1";

/**
 * The part of `t` the NSP's block check reads (SNP-07 §Receipts), as receipts digest it: the parent fields, the
 * whole tree and every AuxCommit in full, in the template's order.
 */
export function checkedTemplateOf(t: Template): CheckedTemplate {
  return pb.CheckedTemplate.create({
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
    slot: t.tree.slot,
    auxBranch: t.tree.auxBranch.map((b) => b.slice()),
    aux: t.aux.map(auxCommitMsg),
  });
}

const hasUnknown = (m: { $unknown?: Uint8Array }) => m.$unknown !== undefined && m.$unknown.length > 0;

/**
 * The Template a re-run of the block check runs on: `ct`'s fields; id, token and announcement are left for the caller
 * (a report takes them from the submission the receipt binds). Throws `checked-template` when `ct` has no digest.
 */
function templateOfChecked(ct: CheckedTemplate | undefined): Template {
  const bad = (why: string): never => {
    throw new Snp07Error("checked-template", why);
  };
  if (!ct || hasUnknown(ct)) return bad("absent, or an unknown field");
  if (ct.prevBlock.length !== 32) bad("prev_block is not 32 bytes");
  if (ct.extranonceSize < MIN_EXTRANONCE || ct.extranonceSize > MAX_EXTRANONCE) bad("extranonce_size outside 4–16");
  if (ct.aux.length > MAX_AUX_ENTRIES) bad("more AuxCommits than a template holds");
  const branch = (name: string, hs: readonly Uint8Array[]) => {
    if (hs.length > MAX_BRANCH || hs.some((b) => b.length !== 32)) bad(name);
    return hs.map((b) => b.slice());
  };
  const coinbaseBranch = branch("coinbase_branch", ct.coinbaseBranch);
  const auxBranch = branch("aux_branch", ct.auxBranch);
  const aux: AuxCommit[] = [];
  const seen = new Set<string>();
  for (const m of ct.aux) {
    let a: AuxCommit;
    try {
      a = decodeAuxCommit(m);
    } catch {
      return bad(`aux ${JSON.stringify(m.chain)}`);
    }
    if (seen.has(a.chain)) bad(`aux ${JSON.stringify(m.chain)} twice`);
    seen.add(a.chain);
    aux.push(a);
  }
  return {
    id: new Uint8Array(),
    token: new Uint8Array(),
    announcement: "",
    chain: ct.chain,
    handle: new Uint8Array(),
    height: ct.height,
    version: ct.version | 0,
    prevBlock: ct.prevBlock.slice(),
    time: ct.time,
    bits: ct.bits,
    versionMask: ct.versionMask,
    clean: false,
    coinbaseHead: ct.coinbaseHead.slice(),
    coinbaseMiddle: ct.coinbaseMiddle.slice(),
    coinbaseTail: ct.coinbaseTail.slice(),
    extranonceSize: ct.extranonceSize,
    coinbaseBranch,
    tree: { treeSize: ct.treeSize, merkleNonce: ct.merkleNonce, slot: ct.slot, auxBranch },
    aux,
    omitted: [],
    features: [],
  };
}

/**
 * SHA-256 of `snp07-template-v1` ‖ the canonical protobuf of `ct` (SNP-07 §Receipts): the receipt's template_digest.
 * A CheckedTemplate with a field of the wrong size (prev_block or a branch hash not 32 bytes, more than 30 of them,
 * extranonce_size outside 4–16), an AuxCommit of the wrong shape, a chain twice, more than 255 AuxCommits or an
 * unknown field has none: throws `checked-template`.
 */
export function templateDigest(ct: CheckedTemplate | undefined): Uint8Array {
  templateOfChecked(ct);
  let c: Uint8Array;
  try {
    c = pb.CheckedTemplate.canonical(ct!);
  } catch (e) {
    throw new Snp07Error("checked-template", (e as Error).message);
  }
  return sha256Bytes(concatBytes(new TextEncoder().encode(TEMPLATE_TAG), c));
}

/** {@link templateDigest}({@link checkedTemplateOf}(t)). */
export function templateDigestOf(t: Template): Uint8Array {
  return templateDigest(checkedTemplateOf(t));
}

/** SHA-256 of the submission bytes as sent or received: a receipt's submission_digest. */
export function submissionDigestOf(received: Uint8Array): Uint8Array {
  return sha256Bytes(received);
}

/**
 * Whether a block report disproves the refusal its receipt signed for chain `c` (SNP-07 §Block report, P3F3-1): the
 * report carries the template and the submission bytes; SHA-256 of the submission is the receipt's
 * submission_digest and the template's digest its template_digest; the submission is the canonical protobuf of the
 * BlockSubmission it decodes to (P3F4-1: one parse for every reader), names the receipt's template_id and group, its
 * token hashes to the receipt's token_digest and its header is the report's parent header; and the NSP's check
 * ({@link checkBlock}, steps 3–4) re-run on them, under the group's algorithm, gives no refusal and clears `c` at the
 * receipt's block hash and height with no reason. The digests are hashes: a reader calls this after the signatures;
 * the submission is at most 64 KiB (a cheap check of the report reader). A reader judging several claims of one
 * report re-runs once ({@link rerun}).
 */
export function refusalDisproved(rep: BlockReportMsg, c: ChainResult, algorithm: string, reg: ChainRegistry = defaultChainRegistry()): boolean {
  const chains = rerun(rep, algorithm, reg);
  return chains !== undefined && disproves(chains, c);
}

/**
 * The NSP's block check re-run on a report's evidence, once per report: every chain the submission's header clears,
 * each with its block hash, height and reason, when the template and the submission are the ones the receipt binds
 * and the check gives no refusal; `undefined` otherwise (no evidence, other bytes, a non-canonical submission, a
 * template without a digest, or a refusal the re-run reproduces).
 */
export function rerun(rep: BlockReportMsg, algorithm: string, reg: ChainRegistry = defaultChainRegistry()): ChainBlock[] | undefined {
  const raw = rep.submission;
  const b = rep.receipt?.body;
  if (!b || raw.length === 0 || raw.length > MAX_SUBMISSION || !rep.template) return undefined;
  if (!bytesEqual(submissionDigestOf(raw), b.submissionDigest)) return undefined;
  let t: Template;
  try {
    if (!bytesEqual(templateDigest(rep.template), b.templateDigest)) return undefined;
    t = templateOfChecked(rep.template);
  } catch {
    return undefined;
  }
  const m = decodeCanonicalSubmission(raw);
  if (!m) return undefined;
  if (!bytesEqual(m.templateId, b.templateId) || m.group !== b.group || !bytesEqual(sha256Bytes(m.token), b.tokenDigest) || !bytesEqual(m.header, rep.parent?.header ?? new Uint8Array()))
    return undefined;
  if (!isChainId(t.chain)) return undefined;
  t.id = m.templateId.slice();
  t.token = m.token.slice();
  t.announcement = m.announcement;
  let r: ReturnType<typeof checkBlock>;
  try {
    r = checkBlock(t, algorithm, m, reg);
  } catch {
    return undefined;
  }
  return r.refusal ? undefined : r.check.chains;
}

/** Whether a re-run's chains ({@link rerun}) disprove the refusal signed for `c`: `c` cleared at the receipt's block hash and height, with no reason. */
export function disproves(chains: readonly ChainBlock[], c: ChainResult): boolean {
  const x = chains.find((x) => x.chain === c.chain);
  return x !== undefined && x.reason === "" && bytesEqual(x.block, c.block) && x.height === c.height;
}

/**
 * The client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission `m` it sends — as its
 * canonical protobuf, {@link submissionBytes}; a message with an unknown field has none and is block-malformed — for
 * template `t`: every chain the header clears, each with its block hash, height and aux reason, and the refusal code
 * an honest NSP answers (`""` none). With {@link templateDigestOf}(t) and the digest of the bytes sent
 * (`submissionDigest`) it fills a `Submitted`.
 */
export function ownCheck(t: Template, algorithm: string, m: BlockSubmission, reg: ChainRegistry = defaultChainRegistry()): { blocks: ChainBlock[]; refusal: string } {
  let raw: Uint8Array;
  try {
    raw = submissionBytes(m);
  } catch (e) {
    if (e instanceof SubmissionFormError) return { blocks: [], refusal: "block-malformed" }; // refused at step 1 (P3F4-1)
    throw e;
  }
  const big = checkSubmissionSize(raw.length);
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
