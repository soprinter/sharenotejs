import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bigIntToBytes, fromHex, sha256Hex, utf8ToBytes } from "../src/bytes.js";
import { getPublicKey, signEvent } from "../src/nostr.js";
import { type PaidZap, type PayoutZap, descriptionHash, zapRequestTemplate } from "../src/snp05/index.js";
import type { OrderBook, ProviderMessage } from "../src/snp06/index.js";

/** test/fixtures/vectors: a byte-identical copy of the snps repository's vectors/ (all 14 files), SHA-256s in MANIFEST. */
export const FIXTURES = join(__dirname, "fixtures", "vectors");

/** A vector file from test/fixtures/vectors. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function vector(name: string): any {
  return JSON.parse(readFileSync(join(FIXTURES, name), "utf8"));
}

/**
 * test/fixtures/legacy: snps' SNP-06 vector file as it stood before the P3 specs (quotes with an invoice), frozen —
 * byte for byte go-sharenote internal/vectors/legacy/snp06.json, SHA-256 in MANIFEST, never synced. The unit tests
 * of snp06.test.ts take their announcement, order and delivered notes from it; the current rules are snp06.json.
 */
export const LEGACY = join(__dirname, "fixtures", "legacy");

/** A frozen pre-P3 file of test/fixtures/legacy. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function legacyVector(name: string): any {
  return JSON.parse(readFileSync(join(LEGACY, name), "utf8"));
}

/** The secret keys the snps vector builder uses. */
export const SK = {
  ALICE: 0xa11cen,
  BOB: 0xb0bn,
  CAROL: 0xca401n,
  MALLORY: 0xbadn,
  ISSUER: 0x155en,
  SERVICE: 0x5e4n,
  PROVIDER: 0x9a0n,
} as const;

export const sk = (n: bigint): Uint8Array => bigIntToBytes(n, 32);
export const pk = (n: bigint): string => getPublicKey(sk(n));
export const pkBytes = (n: bigint): Uint8Array => fromHex(pk(n));
export const NOW = 1731000000;

/**
 * A payout zap paid once (P3F7-4): its zap receipt at `receiptCreatedAt` with id `receiptId` — by default the request's
 * own created_at and id, so a test written in request order keeps its order under the payment order.
 */
export const paidZap = (zap: PayoutZap, receiptCreatedAt = zap.createdAt ?? 0, receiptId = zap.id ?? ""): PaidZap => ({ zap, receiptId, receiptCreatedAt });
/** Every zap paid once, each its own receipt ({@link paidZap}). */
export const paidZaps = (zaps: readonly PayoutZap[]): PaidZap[] => zaps.map((z) => paidZap(z));

/**
 * A provider script's "paid" step (as Go's and the vectors CLI's): a new payment of the order's quoted amount (1 msat
 * when none), hash sha256("<order>/<settled_at>/<now>"), its zap request signed by key 0x5c41 naming the order in
 * one e, applied through OrderBook.payment — the only way an order becomes paid (P3R3-MON-03).
 */
export function scriptPayment(book: OrderBook, order: string, settledAt: number, now: number): { messages: ProviderMessage[]; outcome: string } {
  const amountMsat = book.get(order)?.quote?.amountMsat ?? 1n;
  const zr = signEvent(zapRequestTemplate({ payee: book.pubkey, amountMsat, relays: ["wss://r.example"], tags: [["e", order]], content: "", createdAt: settledAt }), sk(0x5c41n));
  const paymentHash = sha256Hex(utf8ToBytes(`${order}/${settledAt}/${now}`));
  return book.payment(zr, { paymentHash, amountMsat, receivedMsat: amountMsat, descriptionHash: descriptionHash(zr)!, settledAt }, now);
}
