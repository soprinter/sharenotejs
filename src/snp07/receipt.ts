/**
 * Submission receipts (SNP-07 §Receipts): the canonical encoding, BIP-340 signing and verification, the key rule,
 * and whether a receipt names a submission. Also the kind:1736 block report (§Block report).
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bytesEqual, concatBytes, fromHex, isLowerHexOf, sha256Bytes, toHex, u16be } from "../bytes.js";
import { type EventTemplate, type NostrEvent, verifyEvent } from "../nostr.js";
import { PARENT_POW, isBlock, parentHash } from "../snp02/index.js";
import { type ChainId, type ChainRegistry, blockHash, defaultChainRegistry } from "../types/index.js";
import { headerBits } from "./check.js";
import { Snp07Error } from "./errors.js";
import { type BlockReportMsg, type ChainHeader, type ReceiptBody, type SubmitReceipt, pb } from "./messages.js";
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
 */
export function receiptBytes(b: ReceiptBody | undefined): Uint8Array {
  if (!b) throw new Snp07Error("receipt-shape");
  const inst = utf8(b.instanceId);
  if (inst.length > MAX_INSTANCE_ID) throw new Snp07Error("receipt-shape");
  const parts: Uint8Array[] = [utf8(RECEIPT_TAG), str(inst), fixed(b.receiptPubkey), fixed(b.announcer), str(utf8(b.group)), fixed(b.submitter), str(b.templateId), fixed(b.tokenDigest), u64be(b.receivedAt)];
  const chains = b.chains.map((c) => ({ c, key: utf8(c.chain) })).sort((x, y) => cmpBytes(x.key, y.key));
  if (chains.length > 0xffff) throw new Snp07Error("receipt-shape");
  parts.push(u16be(chains.length));
  chains.forEach(({ c, key }, i) => {
    if (i > 0 && bytesEqual(chains[i - 1]!.key, key)) throw new Snp07Error("receipt-shape");
    if (!Number.isInteger(c.state) || c.state < -0x80000000 || c.state > 0x7fffffff) throw new Snp07Error("receipt-shape");
    parts.push(str(key), fixed(c.block), u64be(c.height), u64be(BigInt.asUintN(64, BigInt(c.state))), str(utf8(c.reason)), u64be(c.delivered ? 1n : 0n));
  });
  parts.push(u64be(b.journalSeq));
  return concatBytes(...parts);
}

/** SHA-256 of {@link receiptBytes}: what the signature signs. */
export function receiptDigest(b: ReceiptBody | undefined): Uint8Array {
  return sha256Bytes(receiptBytes(b));
}

/** Signs `body` with the receipt key (BIP-340 over the digest); body.receiptPubkey must be its x-only key. */
export function signReceipt(body: ReceiptBody, secretKey: Uint8Array, aux?: Uint8Array): SubmitReceipt {
  if (!bytesEqual(body.receiptPubkey, schnorr.getPublicKey(secretKey))) throw new Snp07Error("receipt-shape", "receipt_pubkey is not the signing key's");
  const sig = schnorr.sign(receiptDigest(body), secretKey, aux);
  return pb.SubmitReceipt.create({ body, sig });
}

/** A receipt key a version of an NSP's terms lists: its announcer, the version's created_at (s), the key. */
export interface AnnouncedKey {
  readonly announcer: Uint8Array;
  readonly createdAt: bigint;
  readonly receiptPubkey: Uint8Array;
}

/**
 * Checks a receipt is valid: the signature verifies under receipt_pubkey over the canonical encoding (a strict
 * 64-byte BIP-340 signature), and some version signed by the body's announcer with created_at × 1000 ≤
 * received_at lists receipt_pubkey. Throws `receipt-shape`, `receipt-sig` or `receipt-key`.
 */
export function verifyReceipt(r: SubmitReceipt, keys: readonly AnnouncedKey[]): void {
  const b = r.body;
  const d = receiptDigest(b);
  let ok = false;
  if (r.sig.length === 64 && b!.receiptPubkey.length === 32) {
    try {
      ok = schnorr.verify(r.sig, d, b!.receiptPubkey);
    } catch {
      ok = false;
    }
  }
  if (!ok) throw new Snp07Error("receipt-sig");
  for (const k of keys) if (bytesEqual(k.announcer, b!.announcer) && bytesEqual(k.receiptPubkey, b!.receiptPubkey) && k.createdAt <= b!.receivedAt / 1000n) return;
  throw new Snp07Error("receipt-key");
}

/** What a client sent in one SubmitBlock: its key, the template id and token, every chain the header clears. */
export interface Submitted {
  readonly submitter: Uint8Array;
  readonly templateId: Uint8Array;
  readonly token: Uint8Array;
  readonly blocks: readonly Pick<ChainBlock, "chain" | "block">[];
}

/**
 * Checks a receipt counts for a submission: its submitter, template_id and token_digest are the submission's, and
 * its chains are exactly the chains the header clears, each with its block hash. Throws `receipt-other`.
 */
export function receiptNames(r: SubmitReceipt, s: Submitted): void {
  const b = r.body;
  if (!b) throw new Snp07Error("receipt-other");
  if (!bytesEqual(b.submitter, s.submitter) || !bytesEqual(b.templateId, s.templateId) || !bytesEqual(b.tokenDigest, sha256Bytes(s.token)) || b.chains.length !== s.blocks.length)
    throw new Snp07Error("receipt-other");
  for (const want of s.blocks) if (!b.chains.some((c) => c.chain === want.chain && bytesEqual(c.block, want.block))) throw new Snp07Error("receipt-other");
}

/** Whether a SubmitBlock answer settles the submission for the resubmit rule: its receipt present, valid, naming it. */
export function answerCounts(r: SubmitReceipt | undefined, keys: readonly AnnouncedKey[], s: Submitted): void {
  if (!r) throw new Snp07Error("receipt-other", "no receipt");
  verifyReceipt(r, keys);
  receiptNames(r, s);
}

// ---------------------------------------------------------------------------------------------- block report

/** The kind of a block report. */
export const KIND_BLOCK_REPORT = 1736;
/** The claims of a block report. */
export type Claim = "withheld" | "late";

/**
 * The unsigned kind:1736 block report for a receipt: tags p = the announcer, one x per chain of the receipt (its
 * block hash in display order) and the claim; content the BlockReport in compact protojson with the proto field
 * names. The miner's identity key signs it.
 */
export function newBlockReport(receipt: SubmitReceipt, parent: ChainHeader, aux: readonly ChainHeader[], claim: Claim, createdAt: number): EventTemplate {
  if (claim !== "withheld" && claim !== "late") throw new Snp07Error("report", `claim ${JSON.stringify(claim)}`);
  const content = toProtoJson(pb.BlockReport.def, pb.BlockReport.create({ receipt, parent, aux: [...aux] }) as unknown as Msg);
  const b = receipt.body;
  const tags: string[][] = [["p", toHex(b?.announcer ?? new Uint8Array())]];
  for (const c of b?.chains ?? []) {
    if (c.block.length !== 32) throw new Snp07Error("report", "a receipt block hash is not 32 bytes");
    tags.push(["x", c.chain, displayHex(c.block)]);
  }
  tags.push(["claim", claim]);
  return { kind: KIND_BLOCK_REPORT, created_at: createdAt, tags, content };
}

/**
 * Checks a block report and returns its claim: a signed kind:1736 with exactly one p, one claim (withheld or late)
 * and x tags listing exactly the receipt's chains; its receipt valid under `keys` and p its announcer; each header
 * hashing to its chain's block, and the parent header's proof of work under the parent's merged algorithm meeting
 * the bits of each header listed. Throws `report`.
 */
export function verifyBlockReport(ev: NostrEvent, keys: readonly AnnouncedKey[], reg: ChainRegistry = defaultChainRegistry()): Claim {
  const bad = (why: string): never => {
    throw new Snp07Error("report", why);
  };
  if (ev.kind !== KIND_BLOCK_REPORT) bad(`kind ${ev.kind}`);
  if (!verifyEvent(ev)) bad("event signature");
  const p: string[] = [];
  const claim: string[] = [];
  const xs = new Map<string, string>();
  for (const t of ev.tags) {
    if (t.length === 0) continue;
    if (t[0] === "p") {
      if (t.length < 2) bad("p tag");
      p.push(t[1]!);
    } else if (t[0] === "claim") {
      if (t.length < 2) bad("claim tag");
      claim.push(t[1]!);
    } else if (t[0] === "x") {
      if (t.length < 3) bad("x tag");
      if (xs.has(t[1]!)) bad(`x tag twice for ${t[1]}`);
      xs.set(t[1]!, t[2]!);
    }
  }
  if (p.length !== 1 || claim.length !== 1 || (claim[0] !== "withheld" && claim[0] !== "late")) bad("exactly one p and one claim (withheld or late)");
  let rep;
  try {
    rep = fromProtoJson(pb.BlockReport.def, ev.content) as unknown as BlockReportMsg;
  } catch (e) {
    return bad(`content: ${(e as Error).message}`);
  }
  const r = rep.receipt ?? pb.SubmitReceipt.create();
  try {
    verifyReceipt(r, keys);
  } catch (e) {
    bad((e as Error).message);
  }
  const b = r.body!;
  if (!isLowerHexOf(p[0]!, 32) || !bytesEqual(fromHex(p[0]!), b.announcer)) bad("p is not the receipt's announcer");
  if (xs.size !== b.chains.length) bad("x tags do not list exactly the receipt's chains");
  const parentChain: ChainId = rep.parent?.chain ?? "";
  const pc = reg.lookup(parentChain);
  const parentHeader = rep.parent?.header ?? new Uint8Array();
  if (!pc || parentHeader.length !== 80) return bad("parent header");
  const pow = PARENT_POW.get(`${pc.algorithm}-aux`);
  if (!pow) return bad("parent algorithm");
  const h = parentHash(pow, parentHeader);
  const aux = new Map<string, Uint8Array>();
  for (const a of rep.aux) {
    if (aux.has(a.chain) || a.chain === parentChain) bad(`aux header twice for ${a.chain}`);
    aux.set(a.chain, a.header);
  }
  for (const c of b.chains) {
    if (c.block.length !== 32) bad("receipt block hash");
    if (xs.get(c.chain) !== displayHex(c.block)) bad(`x tag of ${c.chain}`);
    let header = parentHeader;
    if (c.chain !== parentChain) {
      const ah = aux.get(c.chain);
      if (!ah) return bad(`no header for ${c.chain}`);
      header = ah;
      aux.delete(c.chain);
    }
    const cc = reg.lookup(c.chain);
    if (!cc) return bad(`chain ${c.chain} not in the registry`);
    if (header.length !== 80 || !bytesEqual(blockHash(cc, header), c.block)) bad(`header of ${c.chain} does not hash to its block`);
    if (!isBlock(h, headerBits(header))) bad(`the parent proof of work does not meet ${c.chain}'s bits`);
  }
  if (aux.size !== 0) bad("an aux header for a chain not in the receipt");
  return claim[0] as Claim;
}
