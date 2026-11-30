/**
 * Submission receipts (SNP-07 §Receipts): the canonical encoding, BIP-340 signing and verification, the key rule,
 * and whether a receipt names a submission. Also the kind:1736 block report (§Block report).
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bytesEqual, concatBytes, sha256Bytes, toHex, u16be, utf8Length } from "../bytes.js";
import { type EventTemplate, type NostrEvent, verifyEvent } from "../nostr.js";
import { PARENT_POW, isBlock, parentHash } from "../snp02/index.js";
import { linkAuxPoW, parseAuxPoW } from "../snp08/found.js";
import { type ChainId, type ChainRegistry, blockHash, defaultChainRegistry } from "../types/index.js";
import { headerBits } from "./check.js";
import { ReportError, Snp07Error, codeOf } from "./errors.js";
import { type BlockReportMsg, type ChainHeader, type ChainResult, type ReceiptBody, type SubmitReceipt, State, pb } from "./messages.js";
import { ProtoJsonError, fromProtoJson, toProtoJson } from "./protojson.js";
import { disproves, rerun } from "./falserefusal.js";
import { MAX_SUBMISSION } from "./block.js";
import type { Msg } from "./wire.js";
import { MAX_AUX_ENTRIES, displayHex } from "./template.js";
import type { ChainBlock } from "./block.js";

/**
 * The v1 receipt reason list (SNP-07 §Receipts, P3F6-7): frozen and apart from the display list — a reason appended
 * to the display list never widens what a `snp07-receipt-v1` receipt may carry; a new one comes with a new receipt
 * tag.
 */
const RECEIPT_V1_REASONS: readonly string[] = Object.freeze(["aux-root-mismatch", "not-delivered", "untracked", "node-rejected", "block-malformed", "coinbase-mismatch"]);

/** Whether `r` may stand in a `snp07-receipt-v1` ChainResult (or a status receipt): "" or a v1 receipt reason. @internal */
export function receiptV1Reason(r: string): boolean {
  return r === "" || RECEIPT_V1_REASONS.includes(r);
}

/** The domain tag that opens a receipt's canonical encoding. */
export const RECEIPT_TAG = "snp07-receipt-v1";
/** The longest ReceiptBody.instance_id, in bytes. */
export const MAX_INSTANCE_ID = 64;

const utf8 = (s: string) => new TextEncoder().encode(s);
const U64 = (1n << 64n) - 1n;
const hasUnknown = (m: { $unknown?: Uint8Array }) => m.$unknown !== undefined && m.$unknown.length > 0;

function u64be(v: bigint): Uint8Array {
  if (v < 0n || v > U64) throw new Snp07Error("receipt-shape");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}

function str(b: Uint8Array): Uint8Array {
  if (b.length > 0xffff) throw new Snp07Error("receipt-shape");
  return concatBytes(u16be(b.length), b);
}

function fixed(b: Uint8Array): Uint8Array {
  if (b.length !== 32) throw new Snp07Error("receipt-shape");
  return b;
}

const cmpBytes = (a: Uint8Array, b: Uint8Array) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
};

/**
 * A receipt body's canonical encoding: the domain tag, then each field in number order — strings and template_id as
 * u16 length + bytes, keys and digests (template_digest and submission_digest included) as 32 bytes, integers as
 * big-endian u64, chains as
 * a u16 count then each chain, sorted by its chain bytes. A body without one (a field of the wrong size or too long, a chain twice)
 * throws `receipt-shape`.
 *
 * The body never gains a field under the tag: one carrying an unknown field, at any depth, has no v1 encoding and is
 * refused, and so is a chain whose state is not a v1 State (0–6) or whose reason is neither empty nor a v1 reason code
 * (P3F5-9). A chain's state is its enum number as an int32 sign-extended to 64 bits; its tip_height follows delivered.
 */
export function receiptBytes(b: ReceiptBody | undefined): Uint8Array {
  if (!b || hasUnknown(b)) throw new Snp07Error("receipt-shape");
  // a state not of v1 (the literal 0–6) or a reason neither empty nor a frozen v1 receipt reason has no v1 encoding
  // either (P3F5-9, P3F6-7): a value a feature adds comes under a new tag, never inside a v1 receipt
  for (const c of b.chains)
    if (!c || hasUnknown(c) || !Number.isInteger(c.state) || c.state < 0 || c.state > 6 || !receiptV1Reason(c.reason))
      throw new Snp07Error("receipt-shape");
  const inst = utf8(b.instanceId);
  if (inst.length > MAX_INSTANCE_ID) throw new Snp07Error("receipt-shape");
  const parts: Uint8Array[] = [utf8(RECEIPT_TAG), str(inst), fixed(b.receiptPubkey), fixed(b.announcer), str(utf8(b.group)), fixed(b.submitter), str(b.templateId), fixed(b.tokenDigest), u64be(b.receivedAt)];
  const chains = b.chains.map((c) => ({ c, key: utf8(c.chain) })).sort((x, y) => cmpBytes(x.key, y.key));
  if (chains.length > 0xffff) throw new Snp07Error("receipt-shape");
  parts.push(u16be(chains.length));
  chains.forEach(({ c, key }, i) => {
    if (i > 0 && bytesEqual(chains[i - 1]!.key, key)) throw new Snp07Error("receipt-shape");
    if (!Number.isInteger(c.state) || c.state < -0x80000000 || c.state > 0x7fffffff) throw new Snp07Error("receipt-shape");
    parts.push(str(key), fixed(c.block), u64be(c.height), u64be(BigInt.asUintN(64, BigInt(c.state))), str(utf8(c.reason)), u64be(c.delivered ? 1n : 0n), u64be(c.tipHeight));
  });
  parts.push(u64be(b.journalSeq), fixed(b.templateDigest), fixed(b.submissionDigest));
  return concatBytes(...parts);
}

/** SHA-256 of {@link receiptBytes}: what the signature signs. */
export function receiptDigest(b: ReceiptBody | undefined): Uint8Array {
  return sha256Bytes(receiptBytes(b));
}

/**
 * Signs receipts with one receipt key, its x-only public key derived once: the NSP's path signs many receipts with
 * one key. The reader verifies every receipt anyway.
 */
export class ReceiptSigner {
  readonly pubKey: Uint8Array;
  constructor(private readonly secretKey: Uint8Array) {
    this.pubKey = schnorr.getPublicKey(secretKey);
  }

  /** Signs `body` (BIP-340 over the digest); body.receiptPubkey must be the signer's key. */
  sign(body: ReceiptBody, aux?: Uint8Array): SubmitReceipt {
    if (!bytesEqual(body.receiptPubkey, this.pubKey)) throw new Snp07Error("receipt-shape", "receipt_pubkey is not the signing key's");
    const sig = schnorr.sign(receiptDigest(body), this.secretKey, aux);
    return pb.SubmitReceipt.create({ body, sig });
  }
}

/** Signs `body` with the receipt key (BIP-340 over the digest); body.receiptPubkey must be its x-only key. */
export function signReceipt(body: ReceiptBody, secretKey: Uint8Array, aux?: Uint8Array): SubmitReceipt {
  return new ReceiptSigner(secretKey).sign(body, aux);
}

/**
 * One kind:31725 version of an NSP's terms as a receipt reader needs it: its author (the announcer), its service
 * (d), its event id, its signed created_at (unix seconds), the ids of its groups and every Endpoint.receipt_pubkey it
 * lists. A reader lists the versions it holds, those of ChainInfo with_events, and relays.
 */
export interface AnnouncedVersion {
  readonly announcer: Uint8Array;
  readonly service: string;
  readonly id: string;
  readonly createdAt: bigint;
  readonly groups: readonly string[];
  readonly receiptKeys: readonly Uint8Array[];
}

/** Whether `a` is newer than `b` in the version order (created_at, then the lower event id). */
const newer = (a: AnnouncedVersion, b: AnnouncedVersion) => a.createdAt > b.createdAt || (a.createdAt === b.createdAt && a.id < b.id);

/**
 * Whether receipt key `k` counts for a receipt of `announcer`'s `group` at `receivedAt` (unix ms): for some service
 * of the announcer, the newest of its versions created at or before receivedAt (created_at × 1000 ≤ receivedAt) holds
 * the group and lists k. A key an announcer dropped in a later version stops counting for receipts dated after that
 * version — whatever its other services list.
 */
export function receiptKeyListed(versions: readonly AnnouncedVersion[], announcer: Uint8Array, group: string, k: Uint8Array, receivedAt: bigint): boolean {
  const newest = new Map<string, AnnouncedVersion>();
  for (const v of versions) {
    if (!bytesEqual(v.announcer, announcer) || v.createdAt > receivedAt / 1000n) continue;
    const n = newest.get(v.service);
    if (!n || newer(v, n)) newest.set(v.service, v);
  }
  for (const v of newest.values()) if (v.groups.includes(group) && v.receiptKeys.some((rk) => bytesEqual(rk, k))) return true;
  return false;
}

/**
 * Checks a receipt is valid: its tag `""` or `snp07-receipt-v1` (any other tag is a newer encoding this reader does
 * not know: `receipt-version`, checked first — neither valid nor forged to this reader), the body has its canonical
 * encoding, the key is listed ({@link receiptKeyListed} — checked first, it costs no signature check) and the
 * signature verifies under receipt_pubkey over the canonical encoding (a strict 64-byte BIP-340 signature). Throws
 * `receipt-version`, `receipt-shape`, `receipt-key` or `receipt-sig`.
 */
export function verifyReceipt(r: SubmitReceipt, versions: readonly AnnouncedVersion[]): void {
  if (r.tag !== "" && r.tag !== RECEIPT_TAG) throw new Snp07Error("receipt-version");
  const b = r.body;
  const d = receiptDigest(b);
  if (!receiptKeyListed(versions, fixed32(b!.announcer), b!.group, fixed32(b!.receiptPubkey), b!.receivedAt)) throw new Snp07Error("receipt-key");
  let ok = false;
  if (r.sig.length === 64 && b!.receiptPubkey.length === 32) {
    try {
      ok = schnorr.verify(r.sig, d, b!.receiptPubkey);
    } catch {
      ok = false;
    }
  }
  if (!ok) throw new Snp07Error("receipt-sig");
}

/** A key as a fixed 32-byte array reads it: a shorter one zero-padded, a longer one cut. */
function fixed32(b: Uint8Array): Uint8Array {
  if (b.length === 32) return b;
  const out = new Uint8Array(32);
  out.set(b.subarray(0, 32));
  return out;
}

/** How far a receipt's received_at may lie outside the client's own send-to-answer window, in ms. */
export const RECEIPT_SLACK = 2000n;

/**
 * What a client sent in one SubmitBlock and its own check of it ({@link ownCheck}): the client key that signed the
 * call, the announcer (the author of the version the submission names) and the group, the template id, its digest
 * ({@link templateDigestOf}) and token, every chain the header clears with its block hash, height and aux reason, the
 * refusal code its own check gives (`""` none), and when it sent the call and got the answer — unix ms on the NSP's
 * clock (local time + the endpoint's clock offset). `submissionDigest` is SHA-256 of the bytes the client sent
 * (`submissionDigestOf`; `submissionDigest` of the message for a client that sends its encoding): the client keeps
 * those bytes, a block report's false-refusal claim carries them.
 */
export interface Submitted {
  /**
   * The `receipt_pubkey` the version lists for the endpoint called (SNP-03 Endpoint.receipt_pubkey, P3F7-7): a receipt
   * signed with any other key — another endpoint's of the same version included — counts as missing.
   */
  readonly receiptPubkey: Uint8Array;
  readonly submitter: Uint8Array;
  readonly announcer: Uint8Array;
  readonly group: string;
  readonly templateId: Uint8Array;
  readonly templateDigest: Uint8Array;
  readonly submissionDigest: Uint8Array;
  readonly token: Uint8Array;
  readonly blocks: readonly Pick<ChainBlock, "chain" | "block" | "height" | "reason">[];
  readonly refusal: string;
  readonly sentAt: bigint;
  readonly answeredAt: bigint;
}

/**
 * Checks a receipt counts for a submission: its receipt_pubkey is the called endpoint's (P3F7-7, checked first), its
 * submitter is the client key that sent it, announcer and group are
 * the submission's, template_id, template_digest, token_digest and submission_digest match it, its chains are exactly the chains the
 * header clears, each with its block hash and the template's height for that chain and a tip_height of at least
 * that height − 1, and received_at lies in [sentAt − 2 s, answeredAt + 2 s]. Throws `receipt-other` or
 * `receipt-time` (a receipt for another submission counts as missing).
 *
 * Last, the signed reasons against the client's own check: a chain answered with a refusal reason (block-malformed,
 * coinbase-mismatch, aux-root-mismatch) the client's check does not give is a false refusal — `false-refusal`: the
 * receipt names the submission and is evidence (it backs a false-refusal claim), but the submission is unanswered
 * (the resubmit rule).
 */
export function receiptNames(r: SubmitReceipt, s: Submitted): void {
  const b = r.body;
  if (!b) throw new Snp07Error("receipt-other");
  if (
    !bytesEqual(b.receiptPubkey, s.receiptPubkey) ||
    !bytesEqual(b.submitter, s.submitter) ||
    !bytesEqual(b.announcer, s.announcer) ||
    b.group !== s.group ||
    !bytesEqual(b.templateId, s.templateId) ||
    !bytesEqual(b.templateDigest, s.templateDigest) ||
    !bytesEqual(b.submissionDigest, s.submissionDigest) ||
    !bytesEqual(b.tokenDigest, sha256Bytes(s.token)) ||
    b.chains.length !== s.blocks.length
  )
    throw new Snp07Error("receipt-other");
  const want = new Map<string, Submitted["blocks"][number]>();
  for (const w of s.blocks) want.set(w.chain, w);
  let falseRefusal = false;
  for (const c of b.chains) {
    const w = want.get(c.chain);
    if (!w || !bytesEqual(c.block, w.block) || c.height !== w.height || (w.height > 0n && c.tipHeight < w.height - 1n)) throw new Snp07Error("receipt-other");
    want.delete(c.chain);
    if (refusalReason(c.reason) && c.reason !== s.refusal && c.reason !== w.reason) falseRefusal = true;
  }
  const lo = s.sentAt > RECEIPT_SLACK ? s.sentAt - RECEIPT_SLACK : 0n;
  const hi = s.answeredAt + RECEIPT_SLACK > U64 ? U64 : s.answeredAt + RECEIPT_SLACK;
  if (b.receivedAt < lo || b.receivedAt > hi) throw new Snp07Error("receipt-time");
  if (falseRefusal) throw new Snp07Error("false-refusal");
}

/** Whether a SubmitBlock answer settles the submission for the resubmit rule: its receipt present, valid, naming it. */
export function answerCounts(r: SubmitReceipt | undefined, versions: readonly AnnouncedVersion[], s: Submitted): void {
  if (!r) throw new Snp07Error("receipt-other", "no receipt");
  verifyReceipt(r, versions);
  receiptNames(r, s);
}

// ---------------------------------------------------------------------------------------------- block report

/** The kind of a block report. */
export const KIND_BLOCK_REPORT = 1736;
/** Bounds a block report's content, in bytes, checked before it is parsed. */
export const MAX_REPORT_CONTENT = 1 << 20;
/** The claims of a block report this reader knows. */
export type Claim = "withheld" | "late" | "false-refusal";
const knownClaim = (c: unknown): c is Claim => c === "withheld" || c === "late" || c === "false-refusal";

/**
 * How much later, in ms, a report's `later_receipt` must have been received than its receipt (SNP-07 §Block report,
 * P3F5-3): the resubmit rule's 5 s, after which the server that held the block (the same `receipt_pubkey`, P3F7-7)
 * has delivered it.
 */
export const LATER_RECEIPT_GAP = 5000;

/**
 * One chain a block report accuses: its block (raw byte order), the claim, the receipt's answer for that chain
 * (P3F4-3), which a reader shows beside the claim, and whether the report's `later_receipt` — the same submission,
 * received at least 5 s later — answers the chain pending, not delivered, with no reason (P3F5-3). {@link standing}
 * judges it.
 */
export interface ReportClaim {
  readonly chain: ChainId;
  readonly block: Uint8Array;
  readonly claim: Claim;
  /** The receipt's answer for the chain (P3F4-3). */
  readonly state: number;
  readonly delivered: boolean;
  /** The later receipt answers the chain pending, not delivered, no reason. */
  readonly stillHeld: boolean;
}

/**
 * A reader's own main-chain view of a block (SNP-07 §Block report, Counting; P3F5-3): `yes` — the block is in its
 * main chain; `no` — another block holds its height; `unknown` — it cannot tell yet (its node lags, the height not
 * yet two blocks deep).
 */
export type Landed = "yes" | "no" | "unknown";

/** Go's `ChainView` (named apart from the `ChainView` message here): answers, from the reader's own nodes or headers, whether a chain's block landed. `undefined`: unknown for every block. */
export type MainChainView = (chain: ChainId, block: Uint8Array) => Landed;

/**
 * What a valid known claim is to a reader (SNP-07 §Block report, Counting): only an `accusation` counts; every other
 * standing is shown beside the report, never counted.
 */
export type Standing = "accusation" | "landed" | "handed-on" | "unconfirmed" | "unverified";

/**
 * The display texts of the standings: SNP-07 §Block report's one standing-text table (P3F6-3), the reference English
 * wording of each standing — the vectors carry them. The standing is what readers must agree on; a reader may show a
 * faithful translation of its text (P3R7-EXT-04). Each states only what the receipt proves (P3F7-9).
 */
export const STANDING_TEXT = Object.freeze({
  /** accusation, false-refusal */
  falseRefusal: "refused a valid block",
  /** accusation, withheld */
  withheld: "received it and never sent it",
  /** accusation, late */
  late: "sent it too late",
  /** landed */
  landed: "the block is in the main chain",
  /** handed-on over an accepted answer */
  accepted: "its node accepted the block",
  /** handed-on over a pending answer said delivered */
  saidDelivered: "said it delivered the block",
  /** unconfirmed */
  unconfirmed: "pending once, not confirmed by a second receipt",
  /** unverified */
  unverified: "not yet seen out of the main chain",
} as const);

/**
 * Judges a valid known claim under the reader's main-chain view (SNP-07 §Block report, Counting; P3F5-2, P3F5-3), the
 * first that applies: a false-refusal is an `accusation` (its evidence is the re-run, not the chain); a withheld or
 * late claim is `landed` when the view holds the block; `handed-on` (the receipt shows the block handed on to the
 * node; it says nothing of whether the block landed, P3F7-9) unless the receipt answered pending and not
 * delivered; `unconfirmed` unless the later receipt still answers so; `unverified` while the view cannot tell; else
 * an `accusation`.
 */
export function standing(c: Pick<ReportClaim, "chain" | "block" | "claim" | "state" | "delivered" | "stillHeld">, view?: MainChainView): Standing {
  if (c.claim === "false-refusal") return "accusation";
  const landed = view ? view(c.chain, c.block) : "unknown";
  if (landed === "yes") return "landed";
  if (c.state !== State.PENDING || c.delivered) return "handed-on";
  if (!c.stillHeld) return "unconfirmed";
  if (landed !== "no") return "unverified";
  return "accusation";
}

/**
 * The one text a reader displays for a claim's standing: the row of SNP-07's standing-text table ({@link STANDING_TEXT},
 * P3F6-3) — by the claim for an `accusation`, by the receipt's answer for `handed-on`.
 */
export function standingText(c: Pick<ReportClaim, "claim" | "state">, s: Standing): string {
  switch (s) {
    case "accusation":
      return c.claim === "false-refusal" ? STANDING_TEXT.falseRefusal : c.claim === "late" ? STANDING_TEXT.late : STANDING_TEXT.withheld;
    case "landed":
      return STANDING_TEXT.landed;
    case "handed-on":
      return c.state === State.ACCEPTED ? STANDING_TEXT.accepted : STANDING_TEXT.saidDelivered;
    case "unconfirmed":
      return STANDING_TEXT.unconfirmed;
    default:
      return STANDING_TEXT.unverified;
  }
}

/** The order of the standings of one block: {@link judge} keeps the strongest. */
const STANDING_RANK: Readonly<Record<Standing, number>> = { landed: 1, "handed-on": 2, unconfirmed: 3, unverified: 4, accusation: 5 };

/**
 * {@link judge} on the single report a client is about to publish (SNP-07 §Block report, Publish report; P3F6-3): the
 * report verified as every reader verifies it ({@link verifyBlockReport} — an invalid report throws its error, never
 * "will count"), then each claim's standing and text under the client's own view (`undefined`: unknown). A client
 * SHOULD tell the miner the standing and text of each claim that is not an accusation (unverified: one once the block
 * is two deep out of the main chain) — it is shown, never counted — and SHOULD NOT offer it as an accusation. The
 * client signs the report first (any key; the submitter's names the miner): judging it costs nothing to publish.
 */
export function willCount(ev: NostrEvent, versions: readonly AnnouncedVersion[], reg?: ChainRegistry, view?: MainChainView): Judgement {
  return judge([verifyBlockReport(ev, versions, reg)], view);
}

/** A claim of a newer version a valid report carries beside its known ones: shown, never counted, its backing not judged. */
export interface UnknownClaim {
  readonly chain: ChainId;
  readonly block: Uint8Array;
  /** The value as written. */
  readonly claim: string;
  /** The receipt's answer for the chain. */
  readonly state: number;
  readonly delivered: boolean;
}

/**
 * A block report the receipt does not back (`report`, why `report-claim`): withheld or late on an answer other than
 * pending or accepted with no reason at the NSP's tip + 1 (P3F6-3: late is backed exactly like withheld), a
 * false-refusal claim on a chain not refused or whose refusal the report's evidence does not disprove.
 */
export class ReportClaimError extends ReportError {
  constructor(detail: string) {
    super("report-claim", `the receipt does not back the claim: ${detail}`);
    this.name = "ReportClaimError";
  }
}

/** A block report every claim of which is of a newer version (P3F3-9): not valid here (`report`), why `claim-version`, and `unknown-version`. */
export class ClaimVersionReport extends ReportError {
  constructor() {
    super("claim-version", "every claim is of a newer version (unknown-version)");
    this.name = "ClaimVersionReport";
  }
}

/**
 * The unsigned kind:1736 block report for a receipt: tags p = the announcer, one x per chain of the receipt (its
 * block hash in display order) and one claim per accused chain (["claim", chain, withheld|late|false-refusal], sorted
 * by chain); content the BlockReport in compact protojson with the proto field names — the submitted parent header
 * and each aux chain's header and AuxPoW proof. The miner signs it — with the submitter key for the report to name
 * the miner. A false-refusal claim also needs the template the submission was checked against and the submission
 * bytes as sent: {@link newBlockReportOf}.
 */
export function newBlockReport(
  receipt: SubmitReceipt,
  parent: ChainHeader,
  aux: readonly ChainHeader[],
  claims: Readonly<Record<ChainId, Claim>> | ReadonlyMap<ChainId, Claim>,
  createdAt: number,
): EventTemplate {
  return newBlockReportOf(pb.BlockReport.create({ receipt, parent, aux: [...aux] }), claims, createdAt);
}

/**
 * {@link newBlockReport} over a whole BlockReport content: with `template` (`checkedTemplateOf`) and `submission`, the
 * bytes the client sent (those the receipt's submission_digest hashes), set for a false-refusal claim.
 */
export function newBlockReportOf(rep: BlockReportMsg, claims: Readonly<Record<ChainId, Claim>> | ReadonlyMap<ChainId, Claim>, createdAt: number): EventTemplate {
  const entries = claims instanceof Map ? [...claims.entries()] : Object.entries(claims as Record<string, Claim>);
  if (entries.length === 0) throw new Snp07Error("report", "no claim");
  const receipt = rep.receipt ?? pb.SubmitReceipt.create();
  const content = toProtoJson(pb.BlockReport.def, rep as unknown as Msg);
  const b = receipt.body;
  const tags: string[][] = [["p", toHex(b?.announcer ?? new Uint8Array())]];
  const inReceipt = new Set<string>();
  for (const c of b?.chains ?? []) {
    if (c.block.length !== 32) throw new Snp07Error("report", "a receipt block hash is not 32 bytes");
    tags.push(["x", c.chain, displayHex(c.block)]);
    inReceipt.add(c.chain);
  }
  entries.sort(([a], [z]) => cmpBytes(utf8(a), utf8(z)));
  for (const [chain, claim] of entries) {
    if (!inReceipt.has(chain) || !knownClaim(claim)) throw new Snp07Error("report", `claim ${JSON.stringify(claim)} on ${chain}`);
    tags.push(["claim", chain, claim]);
  }
  return { kind: KIND_BLOCK_REPORT, created_at: createdAt, tags, content };
}

/**
 * A valid block report: its claims (sorted by chain), the claims of a newer version it carries beside them (sorted
 * by chain; shown as unknown, never counted, their backing not judged), the digest of its receipt, the receipt's
 * announcer, and the event's author — the miner only when `authorIsSubmitter` (pubkey = the receipt's submitter).
 */
export interface VerifiedReport {
  readonly claims: readonly ReportClaim[];
  readonly unknown: readonly UnknownClaim[];
  readonly receiptDigest: Uint8Array;
  readonly announcer: Uint8Array;
  readonly author: string;
  readonly authorIsSubmitter: boolean;
}

/**
 * Whether a ChainResult reason is a refusal of the submission itself — block-malformed, coinbase-mismatch (the parent
 * part), aux-root-mismatch (one aux chain): the NSP's check found the block not submittable.
 */
export function refusalReason(r: string): boolean {
  return r === "block-malformed" || r === "coinbase-mismatch" || r === "aux-root-mismatch";
}

/**
 * Whether the receipt's answer for one chain backs a claim: withheld and late alike (P3F6-3) only on a chain answered
 * pending (delivered or not) or accepted, with no reason, at the NSP's tip + 1 (P3F3-2) — a stale, rejected, orphaned
 * or matured answer, a reason, or a block already behind the NSP's tip shows the block lost or too late on its own;
 * false-refusal only on a refused chain, whose disproof is checked after the signatures ({@link refusalDisproved}).
 * Exported for a client judging its own kept receipts before it builds a report (GO-SHARENOTE-0026), so it never
 * mirrors the rule.
 */
export function backs(c: ChainResult, claim: Claim): boolean {
  const onTip = c.tipHeight < c.height && c.height === c.tipHeight + 1n;
  if (claim === "withheld" || claim === "late") return (c.state === State.PENDING || c.state === State.ACCEPTED) && c.reason === "" && onTip;
  return refusalReason(c.reason);
}

/** The most aux headers, and receipt chains, a block report's content holds (SNP-07 §Block report, P3F4-8). */
export const MAX_REPORT_CHAINS = 255;
/** The most hashes in any branch of a block report's template (P3F4-8, P3R6-COR-06): a template's own bound. */
export const MAX_REPORT_BRANCH = 30;

const REPORT_LIMITS: ReadonlyMap<string, number> = new Map([
  ["sharenote.snp07.v1.BlockReport.aux", MAX_REPORT_CHAINS],
  ["sharenote.snp07.v1.ReceiptBody.chains", MAX_REPORT_CHAINS],
  ["sharenote.snp07.v1.CheckedTemplate.aux", MAX_AUX_ENTRIES],
  ["sharenote.snp07.v1.CheckedTemplate.coinbase_branch", MAX_REPORT_BRANCH],
  ["sharenote.snp07.v1.CheckedTemplate.aux_branch", MAX_REPORT_BRANCH],
  ["sharenote.snp07.v1.AuxCommit.coinbase_branch", MAX_REPORT_BRANCH],
]);

/**
 * Reads a block report's content the one way every SDK reads it: SNP-01 §Reading JSON (strict JSON, each key once
 * and compared exactly, nesting at most 64, every number an integer literal) and SNP-03 §Encoding's protojson form
 * (proto field names only, integers canonical, bytes canonical padded standard base64, enums by name). A key or enum
 * value the BlockReport descriptor lacks is ignored — except inside `receipt` and `later_receipt`, whose subtrees are
 * signed: a receipt whose tag this reader does not know is `receipt-version` (a newer version: its fields are not
 * this reader's to judge); under a known tag an unknown inside either (a lowerCamel spelling of a receipt field
 * included) makes the content invalid, so no unsigned value rides beside a valid signature. A key the CheckedTemplate lacks is
 * dropped before the template digest (P3R3-EXT-03). The lists are bounded as cheap checks, before any entry is read
 * (P3F4-8): `aux` and `receipt.body.chains` (and `later_receipt`'s) at most {@link MAX_REPORT_CHAINS} entries, `template.aux` at most
 * {@link MAX_AUX_ENTRIES}, every branch at most {@link MAX_REPORT_BRANCH} hashes. Throws {@link ReportError}
 * (`receipt-version` for an unknown tag).
 */
export function decodeReportContent(content: string): BlockReportMsg {
  let inReceipt = "";
  let rep: BlockReportMsg;
  try {
    rep = fromProtoJson(
      pb.BlockReport.def,
      content,
      (path) => {
        if (inReceipt === "" && signedPath(path)) inReceipt = path;
      },
      REPORT_LIMITS,
    ) as unknown as BlockReportMsg;
  } catch (e) {
    if (e instanceof ProtoJsonError) throw new ReportError("report", `content: ${e.message}`);
    throw e;
  }
  for (const r of [rep.receipt, rep.laterReceipt]) {
    const tag = r?.tag ?? "";
    if (tag !== "" && tag !== RECEIPT_TAG) throw new ReceiptVersionReport();
  }
  if (inReceipt !== "") throw new ReportError("report", `content: ${inReceipt} is not a field of the signed receipt`);
  return rep;
}

/** Whether a content path lies inside a signed receipt (`receipt` or `later_receipt`). */
function signedPath(path: string): boolean {
  return ["receipt", "later_receipt"].some((p) => path.startsWith(`${p}.`) || path.startsWith(`${p}[`));
}

/**
 * Whether `later` is the same server's receipt of the same submission as `first`, received at least
 * {@link LATER_RECEIPT_GAP} later (SNP-07 §Block report, P3F5-3, P3F7-7): the same `receipt_pubkey` — the key of
 * the endpoint called, which a client checks on every receipt ({@link Submitted}.receiptPubkey), so another endpoint's
 * receipt never counts — and the same announcer, group, submitter, template and submission digests. `instance_id` is
 * opaque and the server's to write: it is not matched, so a server writing a new one per answer cannot escape an
 * accusation. A cheap check, made before any key lookup.
 */
export function laterOf(first: ReceiptBody, later: ReceiptBody | undefined): boolean {
  return (
    later !== undefined &&
    bytesEqual(first.receiptPubkey, later.receiptPubkey) &&
    bytesEqual(first.announcer, later.announcer) &&
    first.group === later.group &&
    bytesEqual(first.submitter, later.submitter) &&
    bytesEqual(first.templateDigest, later.templateDigest) &&
    bytesEqual(first.submissionDigest, later.submissionDigest) &&
    later.receivedAt >= first.receivedAt &&
    later.receivedAt - first.receivedAt >= BigInt(LATER_RECEIPT_GAP)
  );
}

/**
 * Whether a `later_receipt`'s answer for one chain still holds the block: pending, not delivered, no reason
 * ({@link ReportClaim} `stillHeld`, P3F5-3). Exported with {@link backs} and {@link laterOf} (GO-SHARENOTE-0026).
 */
export function isStillHeld(c: ChainResult): boolean {
  return c.state === State.PENDING && !c.delivered && c.reason === "";
}

/** A block report whose receipt is signed under a tag this reader does not know: not valid here (`report`), and `unknown-version`. */
export class ReceiptVersionReport extends ReportError {
  constructor() {
    super("receipt-version", "the receipt's tag names a receipt version this reader does not know (unknown-version)");
    this.name = "ReceiptVersionReport";
  }
}

/**
 * Whether a {@link verifyBlockReport} error is of a version this reader does not know (`unknown-version`): a receipt
 * under an unknown tag, or claims all of a newer version.
 */
export function isUnknownVersion(err: unknown): boolean {
  return err instanceof ReceiptVersionReport || err instanceof ClaimVersionReport;
}

/**
 * Checks a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and the receipt key
 * before any signature, the signatures before any proof-of-work hash:
 *
 * - a kind:1736 with content of at most 1 MiB and a submission of at most 64 KiB, exactly one p (the receipt's
 *   announcer), x tags listing exactly the receipt's chains, and one or more claims of exactly three elements, at
 *   most one per chain, each on a chain of the receipt (every claim's chain checked before any backing); a claim value this reader does not know is of a newer version
 *   (P3F3-9): not counted, its backing not judged, listed in `unknown` — and a report with no known claim is
 *   {@link ClaimVersionReport} (`claim-version`, unknown-version);
 * - the content read by {@link decodeReportContent};
 * - the receipt valid ({@link verifyReceipt}) and its answer backing each known claim — {@link ReportClaimError}
 *   otherwise;
 * - the event signed;
 * - each false-refusal disproved ({@link refusalDisproved}: the submission and template the receipt binds, the NSP's
 *   check re-run on them — hashes, so after the signatures);
 * - each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
 *   work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
 *   header is the report's parent, linking the aux block to it, the parent's work meeting the aux header's bits.
 *
 * Readers count reports by distinct (announcer, chain, block) — {@link judge} — never by event or receipt: anyone
 * can re-sign a published report, and one block resubmitted earns many receipts. Throws {@link ReportError},
 * its `why` the stable code (`receipt-*`, `claim-version`, `report-claim`, `report`); {@link isUnknownVersion} tells
 * one of a newer version.
 */
export function verifyBlockReport(ev: NostrEvent, versions: readonly AnnouncedVersion[], reg: ChainRegistry = defaultChainRegistry()): VerifiedReport {
  const bad = (why: string): never => {
    throw new ReportError("report", why);
  };
  if (ev.kind !== KIND_BLOCK_REPORT) bad(`kind ${ev.kind}`);
  if (typeof ev.content !== "string" || !Array.isArray(ev.tags)) bad("event shape");
  if (utf8Length(ev.content) > MAX_REPORT_CONTENT) bad("content past 1 MiB");
  const p: string[] = [];
  const claims = new Map<string, Claim>();
  const unknown = new Map<string, string>();
  const xs = new Map<string, string>();
  for (const t of ev.tags) {
    if (t.length === 0) continue;
    if (t[0] === "p") {
      if (t.length !== 2) bad("p tag"); // exactly two, as claim is exactly three (P3F5S7-7)
      p.push(t[1]!);
    } else if (t[0] === "claim") {
      if (t.length !== 3) bad("claim tag"); // exactly three: a new meaning comes as a new claim value, never an element (P3F4-9)
      if (claims.has(t[1]!) || unknown.has(t[1]!)) bad(`two claims on ${t[1]}`);
      if (knownClaim(t[2])) claims.set(t[1]!, t[2]);
      else unknown.set(t[1]!, t[2]!);
    } else if (t[0] === "x") {
      if (t.length !== 3) bad("x tag");
      if (xs.has(t[1]!)) bad(`x tag twice for ${t[1]}`);
      xs.set(t[1]!, t[2]!);
    }
  }
  if (p.length !== 1 || claims.size + unknown.size === 0) bad("exactly one p and at least one claim");
  if (claims.size === 0) throw new ClaimVersionReport();
  const rep = decodeReportContent(ev.content);
  if (rep.submission.length > MAX_SUBMISSION) bad(`submission past ${MAX_SUBMISSION} bytes`);
  // the re-run's algorithm comes from the parent chain: it must be the template's, which the receipt binds
  if (rep.template && rep.template.chain !== (rep.parent?.chain ?? "")) bad("parent.chain is not the template's chain");
  const r = rep.receipt ?? pb.SubmitReceipt.create();
  const b = r.body ?? pb.ReceiptBody.create();
  if (p[0] !== toHex(b.announcer)) bad("p is not the receipt's announcer");
  if (xs.size !== b.chains.length) bad("x tags do not list exactly the receipt's chains");
  const results = new Map<string, ChainResult>();
  for (const c of b.chains) {
    if (c.block.length !== 32) bad("receipt block hash");
    if (xs.get(c.chain) !== displayHex(c.block)) bad(`x tag of ${c.chain}`);
    results.set(c.chain, c);
  }
  const sorted = [...claims.entries()].sort(([a], [z]) => cmpBytes(utf8(a), utf8(z)));
  const unknownSorted = [...unknown.entries()].sort(([a], [z]) => cmpBytes(utf8(a), utf8(z)));
  // every claim's chain first (known and newer), then each known claim's backing (COR-04, P3F4S7-6)
  for (const [chain] of [...sorted, ...unknownSorted]) if (!results.has(chain)) bad(`a claim on ${chain}, not a chain of the receipt`);
  for (const [chain, claim] of sorted) if (!backs(results.get(chain)!, claim)) throw new ReportClaimError(`${claim} ${chain}`);
  const later = rep.laterReceipt;
  if (later && !laterOf(b, later.body)) bad("later_receipt is not the same server's receipt of the submission at least 5 s later");
  // The receipts: each key listed, then each signature; then the event's.
  for (const x of later ? [r, later] : [r]) {
    try {
      verifyReceipt(x, versions);
    } catch (e) {
      const c = codeOf(e);
      if (c === undefined) throw e;
      throw new ReportError(c, `${x === r ? "" : "later_receipt: "}${(e as Error).message}`);
    }
  }
  if (!verifyEvent(ev)) bad("event signature");
  // The headers and the proofs of work.
  const parentChain: ChainId = rep.parent?.chain ?? "";
  const pc = reg.lookup(parentChain);
  const parent = rep.parent?.header ?? new Uint8Array();
  if (!pc || parent.length !== 80) return bad("parent header");
  // The false refusals: the NSP's check re-run on the bytes the receipt binds (hashes, after the signatures), once
  // per report.
  let ran = false;
  let chains: ChainBlock[] | undefined;
  for (const [chain, claim] of sorted) {
    if (claim !== "false-refusal") continue;
    if (!ran) {
      chains = rerun(rep, `${pc.algorithm}-aux`, reg);
      ran = true;
    }
    if (!chains || !disproves(chains, results.get(chain)!)) throw new ReportClaimError(`${claim} ${chain}`);
  }
  const aux = new Map<string, ChainHeader>();
  for (const a of rep.aux) {
    if (aux.has(a.chain) || a.chain === parentChain) bad(`aux header twice for ${a.chain}`);
    aux.set(a.chain, a);
  }
  let work: Uint8Array | undefined;
  const parentWork = (): Uint8Array => {
    if (!work) {
      const pow = PARENT_POW.get(`${pc.algorithm}-aux`);
      if (!pow) return bad("parent algorithm");
      work = parentHash(pow, parent);
    }
    return work;
  };
  for (const c of b.chains) {
    const cc = reg.lookup(c.chain);
    if (!cc) return bad(`chain ${c.chain} not in the registry`);
    let header = parent;
    if (c.chain !== parentChain) {
      const a = aux.get(c.chain);
      if (!a) return bad(`no header for ${c.chain}`);
      aux.delete(c.chain);
      header = a.header;
      const proof = parseAuxPoW(a.auxpow);
      if (!proof.ok) return bad(`${c.chain}'s AuxPoW: ${proof.reason}`);
      if (!bytesEqual(proof.auxpow.parent, parent)) bad(`${c.chain}'s AuxPoW is over another parent header`);
      const why = linkAuxPoW(proof.auxpow, c.block, cc);
      if (why !== undefined) bad(`${c.chain}: ${why}`);
    }
    let id: Uint8Array | undefined;
    try {
      id = blockHash(cc, header);
    } catch {
      id = undefined;
    }
    if (!id || !bytesEqual(id, c.block)) bad(`header of ${c.chain} does not hash to its block`);
    if (!isBlock(parentWork(), headerBits(header))) bad(`the parent proof of work does not meet ${c.chain}'s bits`);
  }
  if (aux.size !== 0) bad("an aux header for a chain not in the receipt");
  const answer = (chain: string) => {
    const c = results.get(chain)!;
    return { block: c.block.slice(), state: c.state, delivered: c.delivered };
  };
  const stillHeld = new Map<string, boolean>();
  for (const c of later?.body?.chains ?? []) {
    const x = results.get(c.chain);
    if (x && bytesEqual(c.block, x.block)) stillHeld.set(c.chain, isStillHeld(c));
  }
  return {
    claims: sorted.map(([chain, claim]) => ({ chain, claim, ...answer(chain), stillHeld: stillHeld.get(chain) ?? false })),
    unknown: unknownSorted.map(([chain, claim]) => ({ chain, claim, ...answer(chain) })),
    receiptDigest: receiptDigest(b),
    announcer: b.announcer.slice(),
    author: ev.pubkey,
    authorIsSubmitter: ev.pubkey === toHex(b.submitter),
  };
}

/**
 * One distinct reported block — (announcer, chain, block), what readers count by — with the strongest standing any
 * valid known claim on it has under the reader's view, the claim giving it (the evidence shown: among claims of that
 * standing the lowest receipt digest, then the lowest claim value) and that claim's text.
 */
export interface JudgedBlock {
  readonly announcer: Uint8Array;
  readonly claim: ReportClaim;
  readonly receiptDigest: Uint8Array;
  readonly standing: Standing;
  readonly text: string;
}

/**
 * What a reader shows of a set of valid block reports under one chain view: one {@link JudgedBlock} per distinct
 * (announcer, chain, block), sorted by announcer, chain and block.
 */
export type Judgement = readonly JudgedBlock[];

/**
 * Judges valid block reports under the reader's main-chain view (SNP-07 §Block report, Counting; P3F6-3): a pure
 * function of the reports and the view, so the order the reports were met never matters, and a reader whose view
 * changes — a block two deep, a reorg landing an accused block — calls it again with the new view: an accusation is
 * taken back as the view says landed, an unverified block becomes landed or an accusation. Counted by distinct
 * (announcer, chain, block), never by event or receipt: the same receipt re-published under other keys, and the many
 * receipts one block earns by resubmission, give one block. Only accusations count ({@link against}); the others are
 * tallied apart ({@link countStanding}) and shown, never counted (P3F4-3, P3F5-2, P3F5-3). Claims of a newer version
 * (`VerifiedReport.unknown`) are not judged.
 */
export function judge(reports: readonly VerifiedReport[], view?: MainChainView): Judgement {
  const best = new Map<string, JudgedBlock>();
  for (const r of reports) {
    for (const cl of r.claims) {
      const k = `${toHex(r.announcer)}|${cl.chain}|${toHex(cl.block)}`;
      const st = standing(cl, view);
      const j: JudgedBlock = { announcer: r.announcer, claim: cl, receiptDigest: r.receiptDigest, standing: st, text: standingText(cl, st) };
      const was = best.get(k);
      if (was !== undefined && !stronger(j, was)) continue;
      best.set(k, j);
    }
  }
  return [...best.values()].sort((x, y) => cmpBytes(x.announcer, y.announcer) || cmpBytes(utf8(x.claim.chain), utf8(y.claim.chain)) || cmpBytes(x.claim.block, y.claim.block));
}

/**
 * Whether `j` is the evidence shown over `was` for one block: the stronger standing, then the lower receipt digest,
 * then the lower claim value — one answer whatever the order (then the answer and the later receipt, kept total).
 */
function stronger(j: JudgedBlock, was: JudgedBlock): boolean {
  const a = STANDING_RANK[j.standing];
  const b = STANDING_RANK[was.standing];
  if (a !== b) return a > b;
  const c = cmpBytes(j.receiptDigest, was.receiptDigest);
  if (c !== 0) return c < 0;
  if (j.claim.claim !== was.claim.claim) return j.claim.claim < was.claim.claim;
  if (j.claim.state !== was.claim.state) return j.claim.state < was.claim.state;
  if (j.claim.delivered !== was.claim.delivered) return !j.claim.delivered;
  return j.claim.stillHeld && !was.claim.stillHeld;
}

/** The number of distinct accused blocks a judgement counts against `announcer`. */
export function against(j: Judgement, announcer: Uint8Array): number {
  return countStanding(j, announcer, "accusation");
}

/** The number of distinct blocks reported against `announcer` whose strongest standing is `st`. */
export function countStanding(j: Judgement, announcer: Uint8Array, st: Standing): number {
  return j.filter((b) => bytesEqual(b.announcer, announcer) && b.standing === st).length;
}
