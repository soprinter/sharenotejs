/**
 * Status receipts and payment receipts (SNP-07 §Status receipts, §Payment receipts): the signed verdict on a block a
 * BlockState states, and the signed booking of a payment — canonical encoding, BIP-340 signing and validity in the
 * envelope of the submission receipt, and whether each counts for the state or order it comes with.
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bytesEqual, concatBytes, sha256Bytes, u16be } from "../bytes.js";
import type { CreditOutcome, Payment } from "./access.js";
import { ORDER_ID_SIZE } from "./access.js";
import { Snp07Error } from "./errors.js";
import { type BlockState, HeldReason, type PaymentBody, type PaymentReceipt, State, type StatusBody, type StatusReceipt, pb } from "./messages.js";
import { type AnnouncedVersion, RECEIPT_SLACK, receiptKeyListed, receiptV1Reason } from "./receipt.js";

/** The domain tag of a status receipt's canonical encoding. */
export const STATUS_TAG = "snp07-status-v1";
/** The domain tag of a payment receipt's canonical encoding. */
export const PAYMENT_TAG = "snp07-payment-v1";

const utf8 = (s: string) => new TextEncoder().encode(s);
const U64 = (1n << 64n) - 1n;
const hasUnknown = (m: { $unknown?: Uint8Array }) => m.$unknown !== undefined && m.$unknown.length > 0;

function u64be(v: bigint): Uint8Array {
  if (v < 0n || v > U64) throw new Snp07Error("receipt-shape");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}
const i64be = (v: number) => u64be(BigInt.asUintN(64, BigInt(v)));
function str(b: Uint8Array): Uint8Array {
  if (b.length > 0xffff) throw new Snp07Error("receipt-shape");
  return concatBytes(u16be(b.length), b);
}
function fixed(b: Uint8Array, n = 32): Uint8Array {
  if (b.length !== n) throw new Snp07Error("receipt-shape");
  return b;
}

/**
 * A status body's canonical encoding: the tag, the keys, submitter and block as 32 bytes, strings as u16 length +
 * bytes, integers big-endian u64, the state sign-extended. A body with an unknown field, a field of the wrong size,
 * a state outside PENDING … ORPHANED or a reason neither empty nor a v1 receipt reason throws `receipt-shape`.
 */
export function statusBytes(b: StatusBody | undefined): Uint8Array {
  if (!b || hasUnknown(b) || !Number.isInteger(b.state) || b.state < State.PENDING || b.state > State.ORPHANED || !receiptV1Reason(b.reason))
    throw new Snp07Error("receipt-shape");
  return concatBytes(utf8(STATUS_TAG), fixed(b.receiptPubkey), fixed(b.announcer), str(utf8(b.group)), fixed(b.submitter), str(utf8(b.chain)),
    fixed(b.block), u64be(b.height), i64be(b.state), str(utf8(b.reason)), u64be(b.recordedAt));
}

/** Whether a held reason fits its held msat: unset exactly when nothing is held, else version-superseded, over-cap or next-pending. */
function heldFits(r: number, msat: bigint): boolean {
  if (r === HeldReason.UNSPECIFIED) return msat === 0n;
  return (r === HeldReason.VERSION_SUPERSEDED || r === HeldReason.OVER_CAP || r === HeldReason.NEXT_PENDING) && msat > 0n;
}

/** A payment body's canonical encoding; one with an unknown field, a field of the wrong size or a held_reason that does not fit held_msat throws `receipt-shape`. */
export function paymentBytes(b: PaymentBody | undefined): Uint8Array {
  if (!b || hasUnknown(b) || !heldFits(b.heldReason, b.heldMsat)) throw new Snp07Error("receipt-shape");
  return concatBytes(utf8(PAYMENT_TAG), fixed(b.receiptPubkey), fixed(b.announcer), str(utf8(b.group)), fixed(b.key), fixed(b.orderId, ORDER_ID_SIZE),
    fixed(b.paymentHash), str(utf8(b.announcement)), u64be(b.msat), u64be(b.receivedMsat), u64be(b.settledAt), u64be(b.seconds), u64be(b.heldMsat),
    i64be(b.heldReason), u64be(b.overpaidMsat), u64be(b.surplus ? 1n : 0n), u64be(b.paidUntil), u64be(b.bookedAt));
}

/** SHA-256 of {@link statusBytes}. */
export const statusDigest = (b: StatusBody | undefined) => sha256Bytes(statusBytes(b));
/** SHA-256 of {@link paymentBytes}. */
export const paymentDigest = (b: PaymentBody | undefined) => sha256Bytes(paymentBytes(b));

function checkSigner(pub: Uint8Array, secretKey: Uint8Array): void {
  if (!bytesEqual(pub, schnorr.getPublicKey(secretKey))) throw new Snp07Error("receipt-shape", "receipt_pubkey is not the signing key's");
}

/** Signs a status body (once per verdict, at recorded_at); body.receiptPubkey must be the key's. */
export function signStatus(body: StatusBody, secretKey: Uint8Array, aux?: Uint8Array): StatusReceipt {
  checkSigner(body.receiptPubkey, secretKey);
  return pb.StatusReceipt.create({ body, sig: schnorr.sign(statusDigest(body), secretKey, aux) });
}

/** Signs a payment body (once, when the payment is booked); body.receiptPubkey must be the key's. */
export function signPayment(body: PaymentBody, secretKey: Uint8Array, aux?: Uint8Array): PaymentReceipt {
  checkSigner(body.receiptPubkey, secretKey);
  return pb.PaymentReceipt.create({ body, sig: schnorr.sign(paymentDigest(body), secretKey, aux) });
}

const fixed32 = (b: Uint8Array) => (b.length === 32 ? b : Uint8Array.from({ length: 32 }, (_, i) => b[i] ?? 0));

function verifySigned(versions: readonly AnnouncedVersion[], announcer: Uint8Array, pub: Uint8Array, group: string, at: bigint, d: Uint8Array, sig: Uint8Array): void {
  if (!receiptKeyListed(versions, fixed32(announcer), group, fixed32(pub), at)) throw new Snp07Error("receipt-key");
  let ok = false;
  if (sig.length === 64 && pub.length === 32) {
    try {
      ok = schnorr.verify(sig, d, pub);
    } catch {
      ok = false;
    }
  }
  if (!ok) throw new Snp07Error("receipt-sig");
}

/** A status receipt is valid: its tag "" or snp07-status-v1 (else `receipt-version`), its encoding, the key listed at recorded_at, the signature. */
export function verifyStatus(r: StatusReceipt, versions: readonly AnnouncedVersion[]): void {
  if (r.tag !== "" && r.tag !== STATUS_TAG) throw new Snp07Error("receipt-version");
  const b = r.body;
  const d = statusDigest(b);
  verifySigned(versions, b!.announcer, b!.receiptPubkey, b!.group, b!.recordedAt, d, r.sig);
}

/** A payment receipt is valid: its tag "" or snp07-payment-v1 (else `receipt-version`), its encoding, the key listed at booked_at, the signature. */
export function verifyPayment(r: PaymentReceipt, versions: readonly AnnouncedVersion[]): void {
  if (r.tag !== "" && r.tag !== PAYMENT_TAG) throw new Snp07Error("receipt-version");
  const b = r.body;
  const d = paymentDigest(b);
  verifySigned(versions, b!.announcer, b!.receiptPubkey, b!.group, b!.bookedAt, d, r.sig);
}

/**
 * What a client knows of a block it follows; times in unix ms on the NSP's clock. Any receipt key the version valid at
 * recorded_at lists for an endpoint of the group counts ({@link verifyStatus}): endpoint B after a failover, a
 * rotated key.
 */
export interface StatusAsked {
  submitter: Uint8Array;
  announcer: Uint8Array;
  group: string;
  /** The block's first submission. */
  sentAt: bigint;
  /** The answer. */
  answeredAt: bigint;
}

const inWindow = (t: bigint, sent: bigint, answered: bigint) => t >= (sent > RECEIPT_SLACK ? sent - RECEIPT_SLACK : 0n) && t <= answered + RECEIPT_SLACK;

/** A status receipt counts for its BlockState: else `status-other` (another key, block or state) or `status-time` (recorded outside the window). */
export function statusNames(r: StatusReceipt, st: Pick<BlockState, "chain" | "block" | "height" | "state" | "reason">, a: StatusAsked): void {
  const b = r.body!;
  if (!bytesEqual(b.submitter, a.submitter) || !bytesEqual(b.announcer, a.announcer) || b.group !== a.group ||
    b.chain !== st.chain || !bytesEqual(b.block, st.block) || b.height !== st.height || b.state !== st.state || b.reason !== st.reason)
    throw new Snp07Error("status-other");
  if (!inWindow(b.recordedAt, a.sentAt, a.answeredAt)) throw new Snp07Error("status-time");
}

/** A BlockState is the NSP's signed verdict: its receipt is present, valid and counts; else it is shown unsigned. */
export function stateSigned(st: BlockState, versions: readonly AnnouncedVersion[], a: StatusAsked): void {
  if (!st.receipt) throw new Snp07Error("status-other", "no status receipt");
  verifyStatus(st.receipt, versions);
  statusNames(st.receipt, st, a);
}

/** One invoice of an order: its payment hash, version and amount. */
export interface OrderInvoice {
  paymentHash: Uint8Array;
  announcement: string;
  msat: bigint;
}

/** A renewal a client paid for: its key, the announcer, the group, the order id and every invoice under it. */
export interface PaidOrder {
  key: Uint8Array;
  announcer: Uint8Array;
  group: string;
  orderId: Uint8Array;
  invoices: readonly OrderInvoice[];
}

/** A payment receipt counts for the order: key, announcer, group and order id its, the payment hash one of its invoices with that invoice's version and amount; else `payment-other`. */
export function paymentNames(r: PaymentReceipt, o: PaidOrder): void {
  const b = r.body!;
  if (!bytesEqual(b.key, o.key) || !bytesEqual(b.announcer, o.announcer) || b.group !== o.group || !bytesEqual(b.orderId, o.orderId)) throw new Snp07Error("payment-other");
  const v = o.invoices.find((x) => bytesEqual(x.paymentHash, b.paymentHash));
  if (!v || v.announcement !== b.announcement || v.msat !== b.msat) throw new Snp07Error("payment-other");
}

/** The body an NSP signs for a payment it booked (credit without a refusal), at bookedAt (unix ms). */
export function paymentBodyOf(receiptKey: Uint8Array, announcer: Uint8Array, key: Uint8Array, group: string, p: Payment, out: CreditOutcome, bookedAt: bigint): PaymentBody {
  return pb.PaymentBody.create({
    receiptPubkey: receiptKey, announcer, group, key, orderId: p.order ?? new Uint8Array(ORDER_ID_SIZE), paymentHash: p.hash, announcement: p.version,
    msat: p.msat, receivedMsat: p.receivedMsat || p.msat, settledAt: p.settledAt, seconds: out.seconds,
    heldMsat: out.held?.msat ?? 0n, heldReason: out.held?.reason ?? 0, overpaidMsat: out.excess?.msat ?? 0n, surplus: out.surplus,
    paidUntil: out.account.entitlement?.paidUntil ?? 0n, bookedAt,
  });
}
