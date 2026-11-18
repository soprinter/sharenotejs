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
import { type FieldDef, type MessageDef, UnknownFieldsError, WireError } from "./wire.js";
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
 * submit unless their reason is set) and, when the submission is refused, the refusal: first step 2's part on `t`
 * ({@link templateAdmits}, P3F6-5, P3R7-COR-06) — template-unknown (token, announcement or id not `t`'s) or
 * block-malformed (more AuxCommits than `t` has) —, then step 3's block-malformed (header or zchain_leaf of the wrong
 * size) or target-not-met before the proof of work (never signable), then block-malformed or coinbase-mismatch after it (signable).
 */
export function checkBlock(t: Template, algorithm: string, m: BlockSubmission, reg: ChainRegistry = defaultChainRegistry()): { check: BlockCheck; refusal?: Refusal } {
  const none: BlockCheck = { pow: new Uint8Array(32), chains: [] };
  // step 2's part on t first, in the spec's order (P3R7-COR-06), as the wire path does; then step 3's sizes
  const admitted = admitted07(t, bytesEqual(m.templateId, t.id) && bytesEqual(m.token, t.token) && m.announcement === t.announcement, m.aux.length);
  if (admitted) return { check: none, refusal: admitted };
  if (m.header.length !== HEADER_SIZE || m.zchainLeaf.length !== 32) return { check: none, refusal: new Refusal("block-malformed", "header or zchain_leaf of the wrong size") };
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
  let sent: Map<string, typeof m.aux> | undefined; // the submission's AuxCommits by chain, indexed once (P3F5-6)
  for (const ch of bc.chains) {
    if (ch.chain === t.chain) continue;
    if (!sent) {
      sent = new Map();
      for (const a of m.aux) {
        const l = sent.get(a.chain);
        if (l) l.push(a);
        else sent.set(a.chain, [a]);
      }
    }
    if (!rootOK || !submittedAux(sent.get(ch.chain) ?? [], auxOf(t, ch.chain))) ch.reason = REASON_AUX_ROOT_MISMATCH;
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

/** Whether the submission's AuxCommits for `want`'s chain are exactly one, equal field for field. */
function submittedAux(sent: BlockSubmission["aux"], want: AuxCommit | undefined): boolean {
  if (!want || sent.length !== 1) return false;
  try {
    return auxEqual(decodeAuxCommit(sent[0]!), want);
  } catch {
    return false;
  }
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
 * Whether `raw`, the bytes `m` was decoded from, are `m`'s canonical protobuf, by re-encoding `m` (step 1, P3F4-1):
 * the reference {@link canonicalSubmissionWire} is tested against (it does not check the list bounds). Step 1 itself
 * uses {@link canonicalSubmissionWire}, which builds nothing.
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

/** The BlockSubmission `raw` canonically encodes within the step-1 list bounds ({@link canonicalSubmissionWire}, checked before any message is built), or `undefined` (any decoding error, any other spelling). */
export function decodeCanonicalSubmission(raw: Uint8Array): BlockSubmission | undefined {
  if (!canonicalSubmissionWire(raw)) return undefined;
  let m: BlockSubmission;
  try {
    m = pb.BlockSubmission.decode(raw);
  } catch (e) {
    if (e instanceof WireError) return undefined;
    throw e;
  }
  return m;
}

/**
 * Step 1 of the NSP's block check on the bytes as received — the protobuf message inside the gRPC frame, uncompressed
 * (SNP-07 §Blocks, P3F4-1): at most {@link MAX_SUBMISSION} bytes, a BlockSubmission, and byte for byte that message's
 * canonical protobuf — every field once and in number order, minimal varints, no default value written, no unknown
 * field or group at any depth — and its lists within {@link MAX_SUBMISSION_AUX} and {@link MAX_SUBMISSION_BRANCH}
 * (P3F5-6), checked on the wire before any message is built ({@link canonicalSubmissionWire}). Anything else — bytes
 * no parser reads included (a varint past 64 bits, P3F4S7-2) — is
 * block-malformed, before the proof of work, so never signed: each submission has exactly one parse, the one every
 * reader of a report re-runs.
 */
export function readSubmission(raw: Uint8Array, admit?: (head: SubmissionHead) => Refusal | undefined): { submission: BlockSubmission } | { refusal: Refusal } {
  const big = checkSubmissionSize(raw.length);
  if (big) return { refusal: big };
  const head = readSubmissionHead(raw);
  if (!head) return { refusal: notCanonical() };
  const r = admit?.(head);
  if (r) return { refusal: r };
  const m = decodeCanonicalSubmission(raw);
  return m ? { submission: m } : { refusal: notCanonical() };
}

/**
 * What §Blocks step 2 reads of a submission, taken from the wire by the step-1 pass before any message is built
 * (P3F6-5): the template id, group, token and announcement — views of the bytes received, not copies (the caller must
 * not modify them) — and how many AuxCommits it carries.
 */
export interface SubmissionHead {
  readonly templateId: Uint8Array;
  readonly group: Uint8Array;
  readonly token: Uint8Array;
  readonly announcement: Uint8Array;
  readonly aux: number;
}

/**
 * Step 1 ({@link canonicalSubmissionWire}) returning the fields step 2 reads: `undefined` unless `raw` is the canonical
 * bytes of a BlockSubmission within the list bounds. One pass, building no message: an NSP runs step 2 on the head
 * ({@link templateAdmits}, the `admit` of {@link readSubmission}) and parses only a submission its step 2 admits, so
 * keyless junk costs a scan and a template lookup, never a parse (SNP-07 §Blocks, P3R6-LAT-01).
 */
export function readSubmissionHead(raw: Uint8Array): SubmissionHead | undefined {
  const empty = new Uint8Array(0);
  const head = { templateId: empty, group: empty, token: empty, announcement: empty, aux: 0 };
  return canonicalWire(raw, 0, raw.length, pb.BlockSubmission.def, 0, head) ? head : undefined;
}

/**
 * Step 2's part on a template the NSP found for a submission's head (SNP-07 §Blocks step 2, P3F6-5): the submission's
 * template id, token and announcement must be `t`'s (else template-unknown), and it carries at most as many AuxCommits
 * as `t` (else block-malformed): an admitted parse is bounded by the template, not by the step-1 bounds. Both refusals
 * come before the proof of work, so neither is ever signed; {@link checkBlock} runs the same check on the message.
 */
export function templateAdmits(t: Template, h: SubmissionHead): Refusal | undefined {
  return admitted07(t, bytesEqual(h.templateId, t.id) && bytesEqual(h.token, t.token) && bytesEqual(h.announcement, new TextEncoder().encode(t.announcement)), h.aux);
}

function admitted07(t: Template, same: boolean, aux: number): Refusal | undefined {
  if (!same) return new Refusal("template-unknown", "token, announcement or id not the template's");
  if (aux > t.aux.length) return new Refusal("block-malformed", "more AuxCommits than the template's");
  return undefined;
}

/** The most AuxCommits a submission carries (SNP-07 §Blocks step 1, P3F5-6): the bound a CheckedTemplate already has. */
export const MAX_SUBMISSION_AUX = 255;
/** The most hashes in a submission's coinbase_branch and in each AuxCommit's (SNP-07 §Blocks step 1, P3F5-6). */
export const MAX_SUBMISSION_BRANCH = 30;

const MAX_WIRE_DEPTH = 4;

/**
 * Step 1's form check on the bytes as received (SNP-07 §Blocks, P3F4-1, P3F5-6), in one linear pass over the wire
 * that builds no message: every field known, in number order and once (a repeated field's entries together), each
 * tag, length and varint minimal, no default value written, every string valid UTF-8, each nested AuxCommit canonical
 * in turn, and the list bounds ({@link MAX_SUBMISSION_AUX}, {@link MAX_SUBMISSION_BRANCH}). It accepts exactly the
 * bytes that are the canonical protobuf of the BlockSubmission they decode to ({@link isCanonicalSubmission}, its
 * oracle) and are within the bounds.
 */
export function canonicalSubmissionWire(raw: Uint8Array): boolean {
  return readSubmissionHead(raw) !== undefined;
}

/** The BlockSubmission field numbers step 2 reads on the wire. */
const HEAD_FIELDS: Readonly<Record<number, "templateId" | "group" | "token" | "announcement">> = { 1: "templateId", 2: "group", 3: "token", 4: "announcement" };
const SUB_AUX = 10;

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function wireCap(def: MessageDef, f: FieldDef): number {
  if (def.name === "sharenote.snp07.v1.BlockSubmission" && f.proto === "aux") return MAX_SUBMISSION_AUX;
  if (f.proto === "coinbase_branch") return MAX_SUBMISSION_BRANCH;
  return 0;
}

/** A varint at b[i]: its value and length, or `undefined` (truncated, past 10 bytes, past 64 bits). */
function varintAt(b: Uint8Array, i: number, end: number): [bigint, number] | undefined {
  let v = 0n;
  for (let k = 0; k < 10; k++) {
    if (i + k >= end) return undefined;
    const c = b[i + k]!;
    if (k === 9 && c > 1) return undefined;
    v |= BigInt(c & 0x7f) << BigInt(7 * k);
    if (c < 0x80) return [v, k + 1];
  }
  return undefined;
}

function varintSize(v: bigint): number {
  let n = 1;
  while (v >= 0x80n) {
    v >>= 7n;
    n++;
  }
  return n;
}

function canonicalWire(b: Uint8Array, i: number, end: number, def: MessageDef, depth: number, head?: { -readonly [K in keyof SubmissionHead]: SubmissionHead[K] }): boolean {
  if (depth > MAX_WIRE_DEPTH) return false;
  let prev = 0;
  let count = 0;
  while (i < end) {
    const t = varintAt(b, i, end);
    if (!t || t[1] !== varintSize(t[0])) return false;
    const no = Number(t[0] >> 3n);
    const wt = Number(t[0] & 7n);
    const f = no >= 1 && t[0] >> 3n <= 0x1fffffffn ? def.fields.find((x) => x.no === no) : undefined;
    if (!f || no < prev) return false;
    if (no === prev) {
      if (!f.repeated) return false;
      count++;
    } else {
      prev = no;
      count = 1;
    }
    const cap = wireCap(def, f);
    if (cap > 0 && count > cap) return false;
    i += t[1];
    switch (f.kind) {
      case "bytes":
      case "string":
      case "message": {
        if (wt !== 2) return false;
        const l = varintAt(b, i, end);
        if (!l || l[1] !== varintSize(l[0]) || l[0] > BigInt(end - i - l[1])) return false;
        const start = i + l[1];
        const stop = start + Number(l[0]);
        if (head) {
          const k = HEAD_FIELDS[no];
          if (k) head[k] = b.subarray(start, stop);
          else if (no === SUB_AUX) head.aux = count;
        }
        if (f.kind === "message") {
          if (!canonicalWire(b, start, stop, f.msg!(), depth + 1)) return false;
        } else if (!f.repeated && stop === start) {
          return false; // a default written
        } else if (f.kind === "string") {
          try {
            strictUtf8.decode(b.subarray(start, stop));
          } catch {
            return false;
          }
        }
        i = stop;
        break;
      }
      case "uint64":
      case "uint32":
      case "int32":
      case "enum":
      case "bool": {
        if (wt !== 0 || f.repeated) return false;
        const v = varintAt(b, i, end);
        if (!v || v[1] !== varintSize(v[0]) || v[0] === 0n) return false;
        const x = BigInt.asIntN(64, v[0]);
        if (
          (f.kind === "uint32" && v[0] > 0xffffffffn) ||
          ((f.kind === "int32" || f.kind === "enum") && (x < -(1n << 31n) || x > (1n << 31n) - 1n)) ||
          (f.kind === "bool" && v[0] !== 1n)
        )
          return false; // a value the decoder reads as another, which re-encodes differently
        i += v[1];
        break;
      }
      default:
        return false;
    }
  }
  return true;
}
