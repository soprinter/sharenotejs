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
import { Snp07Error } from "./errors.js";
import { type BlockReportMsg, type ChainHeader, type ChainResult, type ReceiptBody, type SubmitReceipt, State, pb } from "./messages.js";
import { fromProtoJson, toProtoJson } from "./protojson.js";
import type { Msg } from "./wire.js";
import { displayHex } from "./template.js";
import type { ChainBlock } from "./block.js";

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
 * u16 length + bytes, keys and digests as 32 bytes, integers as big-endian u64, chains as a u16 count then each
 * chain, sorted by its chain bytes. A body without one (a field of the wrong size or too long, a chain twice)
 * throws `receipt-shape`.
 *
 * The body never gains a field under the tag: one carrying an unknown field, at any depth, has no v1 encoding and is
 * refused. A chain's state is its enum number as an int32 sign-extended to 64 bits; its tip_height follows delivered.
 */
export function receiptBytes(b: ReceiptBody | undefined): Uint8Array {
  if (!b || hasUnknown(b)) throw new Snp07Error("receipt-shape");
  for (const c of b.chains) if (!c || hasUnknown(c)) throw new Snp07Error("receipt-shape");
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
  parts.push(u64be(b.journalSeq));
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
 * (d), its event id, its signed created_at (unix seconds) and every Endpoint.receipt_pubkey it lists. A reader lists
 * the versions it holds, those of ChainInfo with_events, and relays.
 */
export interface AnnouncedVersion {
  readonly announcer: Uint8Array;
  readonly service: string;
  readonly id: string;
  readonly createdAt: bigint;
  readonly receiptKeys: readonly Uint8Array[];
}

/** Whether `a` is newer than `b` in the version order (created_at, then the lower event id). */
const newer = (a: AnnouncedVersion, b: AnnouncedVersion) => a.createdAt > b.createdAt || (a.createdAt === b.createdAt && a.id < b.id);

/**
 * Whether receipt key `k` counts for `announcer` at `receivedAt` (unix ms): for some service of the announcer, the
 * newest of its versions created at or before receivedAt (created_at × 1000 ≤ receivedAt) lists k. A key an
 * announcer dropped in a later version stops counting for receipts dated after that version.
 */
export function receiptKeyListed(versions: readonly AnnouncedVersion[], announcer: Uint8Array, k: Uint8Array, receivedAt: bigint): boolean {
  const newest = new Map<string, AnnouncedVersion>();
  for (const v of versions) {
    if (!bytesEqual(v.announcer, announcer) || v.createdAt > receivedAt / 1000n) continue;
    const n = newest.get(v.service);
    if (!n || newer(v, n)) newest.set(v.service, v);
  }
  for (const v of newest.values()) if (v.receiptKeys.some((rk) => bytesEqual(rk, k))) return true;
  return false;
}

/**
 * Checks a receipt is valid: the body has its canonical encoding, the key is listed ({@link receiptKeyListed} —
 * checked first, it costs no signature check) and the signature verifies under receipt_pubkey over the canonical
 * encoding (a strict 64-byte BIP-340 signature). Throws `receipt-shape`, `receipt-key` or `receipt-sig`.
 */
export function verifyReceipt(r: SubmitReceipt, versions: readonly AnnouncedVersion[]): void {
  const b = r.body;
  const d = receiptDigest(b);
  if (!receiptKeyListed(versions, fixed32(b!.announcer), fixed32(b!.receiptPubkey), b!.receivedAt)) throw new Snp07Error("receipt-key");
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
 * What a client sent in one SubmitBlock: the client key that signed the call, the announcer (the author of the
 * version the submission names) and the group, the template id and token, every chain the header clears, and when
 * it sent the call and got the answer — unix ms on the NSP's clock (local time + the endpoint's clock offset).
 */
export interface Submitted {
  readonly submitter: Uint8Array;
  readonly announcer: Uint8Array;
  readonly group: string;
  readonly templateId: Uint8Array;
  readonly token: Uint8Array;
  readonly blocks: readonly Pick<ChainBlock, "chain" | "block">[];
  readonly sentAt: bigint;
  readonly answeredAt: bigint;
}

/**
 * Checks a receipt counts for a submission: its submitter is the client key that sent it, announcer and group are
 * the submission's, template_id and token_digest match it, its chains are exactly the chains the header clears, each
 * with its block hash, and received_at lies in [sentAt − 2 s, answeredAt + 2 s]. Throws `receipt-other` or
 * `receipt-time` (a receipt for another submission counts as missing).
 */
export function receiptNames(r: SubmitReceipt, s: Submitted): void {
  const b = r.body;
  if (!b) throw new Snp07Error("receipt-other");
  if (
    !bytesEqual(b.submitter, s.submitter) ||
    !bytesEqual(b.announcer, s.announcer) ||
    b.group !== s.group ||
    !bytesEqual(b.templateId, s.templateId) ||
    !bytesEqual(b.tokenDigest, sha256Bytes(s.token)) ||
    b.chains.length !== s.blocks.length
  )
    throw new Snp07Error("receipt-other");
  const want = new Map<string, Uint8Array>();
  for (const w of s.blocks) want.set(w.chain, w.block);
  for (const c of b.chains) {
    const blk = want.get(c.chain);
    if (!blk || !bytesEqual(c.block, blk)) throw new Snp07Error("receipt-other");
    want.delete(c.chain);
  }
  const lo = s.sentAt > RECEIPT_SLACK ? s.sentAt - RECEIPT_SLACK : 0n;
  const hi = s.answeredAt + RECEIPT_SLACK > U64 ? U64 : s.answeredAt + RECEIPT_SLACK;
  if (b.receivedAt < lo || b.receivedAt > hi) throw new Snp07Error("receipt-time");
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
/** The claims of a block report. */
export type Claim = "withheld" | "late";

/** One chain a block report accuses: its block (raw byte order) and the claim. */
export interface ReportClaim {
  readonly chain: ChainId;
  readonly block: Uint8Array;
  readonly claim: Claim;
}

/** A block report the receipt does not back (a `report` error): a refused chain, withheld never delivered, late not at the tip. */
export class ReportClaimError extends Snp07Error {
  constructor(detail: string) {
    super("report", `the receipt does not back the claim: ${detail}`);
    this.name = "ReportClaimError";
  }
}

/**
 * The unsigned kind:1736 block report for a receipt: tags p = the announcer, one x per chain of the receipt (its
 * block hash in display order) and one claim per accused chain (["claim", chain, withheld|late], sorted by chain);
 * content the BlockReport in compact protojson with the proto field names — the submitted parent header and each aux
 * chain's header and AuxPoW proof. The miner signs it — with the submitter key for the report to name the miner.
 */
export function newBlockReport(
  receipt: SubmitReceipt,
  parent: ChainHeader,
  aux: readonly ChainHeader[],
  claims: Readonly<Record<ChainId, Claim>> | ReadonlyMap<ChainId, Claim>,
  createdAt: number,
): EventTemplate {
  const entries = claims instanceof Map ? [...claims.entries()] : Object.entries(claims as Record<string, Claim>);
  if (entries.length === 0) throw new Snp07Error("report", "no claim");
  const content = toProtoJson(pb.BlockReport.def, pb.BlockReport.create({ receipt, parent, aux: [...aux] }) as unknown as Msg);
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
    if (!inReceipt.has(chain) || (claim !== "withheld" && claim !== "late")) throw new Snp07Error("report", `claim ${JSON.stringify(claim)} on ${chain}`);
    tags.push(["claim", chain, claim]);
  }
  return { kind: KIND_BLOCK_REPORT, created_at: createdAt, tags, content };
}

/**
 * A valid block report: its claims (sorted by chain), the digest of its receipt, the receipt's announcer, and the
 * event's author — the miner only when `authorIsSubmitter` (pubkey = the receipt's submitter).
 */
export interface VerifiedReport {
  readonly claims: readonly ReportClaim[];
  readonly receiptDigest: Uint8Array;
  readonly announcer: Uint8Array;
  readonly author: string;
  readonly authorIsSubmitter: boolean;
}

/** Whether a ChainResult reason is a refusal of the submission itself: the receipt backs no claim on that chain. */
const refusalReason = (r: string) => r === "block-malformed" || r === "coinbase-mismatch" || r === "aux-root-mismatch";

/**
 * Whether the receipt's answer for one chain backs a claim: never a refused chain; withheld only on a chain answered
 * delivered or STATE_ACCEPTED; late only on a block at the NSP's tip + 1 when the request arrived.
 */
function backs(c: ChainResult, claim: Claim): boolean {
  if (refusalReason(c.reason)) return false;
  if (claim === "withheld") return c.delivered || c.state === State.ACCEPTED;
  return c.height === c.tipHeight + 1n;
}

/**
 * Checks a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and the receipt key
 * before any signature, the signatures before any proof-of-work hash:
 *
 * - a kind:1736 with content of at most 1 MiB, exactly one p (the receipt's announcer), x tags listing exactly the
 *   receipt's chains, and one or more claims, at most one per chain, each on a chain of the receipt;
 * - the receipt valid ({@link verifyReceipt}) and backing each claim (a refused chain backs none; withheld needs
 *   delivered or STATE_ACCEPTED; late needs the block at tip_height + 1) — {@link ReportClaimError} otherwise;
 * - the event signed;
 * - each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
 *   work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
 *   header is the report's parent, linking the aux block to it, the parent's work meeting the aux header's bits.
 *
 * Readers count reports by distinct (receipt digest, chain, block) — {@link ReportCounter} — never by event: anyone
 * can re-sign a published report. Throws `report`.
 */
export function verifyBlockReport(ev: NostrEvent, versions: readonly AnnouncedVersion[], reg: ChainRegistry = defaultChainRegistry()): VerifiedReport {
  const bad = (why: string): never => {
    throw new Snp07Error("report", why);
  };
  if (ev.kind !== KIND_BLOCK_REPORT) bad(`kind ${ev.kind}`);
  if (typeof ev.content !== "string" || !Array.isArray(ev.tags)) bad("event shape");
  if (utf8Length(ev.content) > MAX_REPORT_CONTENT) bad("content past 1 MiB");
  const p: string[] = [];
  const claims = new Map<string, Claim>();
  const xs = new Map<string, string>();
  for (const t of ev.tags) {
    if (t.length === 0) continue;
    if (t[0] === "p") {
      if (t.length < 2) bad("p tag");
      p.push(t[1]!);
    } else if (t[0] === "claim") {
      if (t.length < 3 || (t[2] !== "withheld" && t[2] !== "late")) bad("claim tag");
      if (claims.has(t[1]!)) bad(`two claims on ${t[1]}`);
      claims.set(t[1]!, t[2] as Claim);
    } else if (t[0] === "x") {
      if (t.length < 3) bad("x tag");
      if (xs.has(t[1]!)) bad(`x tag twice for ${t[1]}`);
      xs.set(t[1]!, t[2]!);
    }
  }
  if (p.length !== 1 || claims.size === 0) bad("exactly one p and at least one claim");
  let rep: BlockReportMsg;
  try {
    rep = fromProtoJson(pb.BlockReport.def, ev.content) as unknown as BlockReportMsg;
  } catch (e) {
    return bad(`content: ${(e as Error).message}`);
  }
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
  for (const [chain] of sorted) if (!results.has(chain)) bad(`a claim on ${chain}, not a chain of the receipt`);
  for (const [chain, claim] of sorted) if (!backs(results.get(chain)!, claim)) throw new ReportClaimError(`${claim} ${chain}`);
  // The receipt: its key listed, then its signature; then the event's.
  try {
    verifyReceipt(r, versions);
  } catch (e) {
    bad((e as Error).message);
  }
  if (!verifyEvent(ev)) bad("event signature");
  // The headers and the proofs of work.
  const parentChain: ChainId = rep.parent?.chain ?? "";
  const pc = reg.lookup(parentChain);
  const parent = rep.parent?.header ?? new Uint8Array();
  if (!pc || parent.length !== 80) return bad("parent header");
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
  return {
    claims: sorted.map(([chain, claim]) => ({ chain, block: results.get(chain)!.block.slice(), claim })),
    receiptDigest: receiptDigest(b),
    announcer: b.announcer.slice(),
    author: ev.pubkey,
    authorIsSubmitter: ev.pubkey === toHex(b.submitter),
  };
}

/**
 * Counts valid block reports against NSPs by distinct (receipt digest, chain, block), never by event (SNP-07 §Block
 * report): the same receipt re-published under other keys counts once.
 */
export class ReportCounter {
  private readonly seen = new Set<string>();
  private readonly by = new Map<string, number>();

  /** Counts `r`'s claims not counted before and returns how many were new. */
  add(r: VerifiedReport): number {
    let n = 0;
    for (const c of r.claims) {
      const k = `${toHex(r.receiptDigest)}|${toHex(c.block)}|${c.chain}`;
      if (this.seen.has(k)) continue;
      this.seen.add(k);
      const a = toHex(r.announcer);
      this.by.set(a, (this.by.get(a) ?? 0) + 1);
      n++;
    }
    return n;
  }

  /** The number of distinct accused blocks counted against `announcer`. */
  against(announcer: Uint8Array): number {
    return this.by.get(toHex(announcer)) ?? 0;
  }
}
