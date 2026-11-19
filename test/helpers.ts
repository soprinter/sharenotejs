import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bigIntToBytes, fromHex, sha256Hex, utf8ToBytes } from "../src/bytes.js";
import { getPublicKey, signEvent } from "../src/nostr.js";
import { type Due, type Ledger, type LnLedger, type PaidZap, type PayoutZap, descriptionHash, zapRequestTemplate } from "../src/snp05/index.js";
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

/** The LNURL server key the payout helpers sign zap receipts with (the zap request's `p` unless it names one). */
export const LNURL_SERVER = "5e" + "0".repeat(62);

/**
 * A payout zap paid once (P3F7-4, P3F8-2): its zap receipt at `receiptCreatedAt` with id `receiptId` — by default the
 * request's own created_at and id, so a test written in request order keeps its order under the payment order —
 * signed by the zap request's `p` (default {@link LNURL_SERVER}), its payment hash sha256("<receipt id>/<created_at>"
 * plus `/<salt>` when given): one per receipt, so one receipt held twice is a `receipt-duplicate`.
 */
export const paidZap = (zap: PayoutZap, receiptCreatedAt: number = zap.createdAt ?? 0, receiptId = zap.id ?? "", salt?: number): PaidZap => {
  const z = zap.payee === undefined ? { ...zap, payee: LNURL_SERVER } : zap;
  const seed = `${receiptId}/${receiptCreatedAt}${salt === undefined ? "" : `/${salt}`}`;
  return { zap: z, paymentHash: sha256Hex(utf8ToBytes(seed)), receiptId, receiptPubkey: z.payee!, receiptCreatedAt };
};
/** Every zap paid once, each its own payment ({@link paidZap}; the i-th hash salted with i, so two equal requests are two payments). */
export const paidZaps = (zaps: readonly PayoutZap[]): PaidZap[] => zaps.map((z, i) => paidZap(z, undefined, undefined, i));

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

/** A due period with the msat a test ledger owes for it ({@link dueLedger}; the planner reads the ledger's, P3F9-4). */
export type DueAt = Due & { readonly msat: bigint };

/**
 * A ledger holding `due` as final parts of one offer (receipt id → its period), owing each period its msat: the books
 * of an issuer that sent nothing, for {@link planSettles} over a due list alone (P3F8-1).
 */
export function dueLedger(due: readonly DueAt[], offer = "0f".repeat(32)): Ledger {
  const byId = new Map(due.map((d) => [d.receipt, d]));
  return {
    issuer: () => "a1".repeat(32), // 64 lowercase hex: splitSent refuses any other issuer (N2SF-38)
    serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
    payee: () => "b2".repeat(32), // 64 lowercase hex: planSettles refuses any other payee (N2SF-39)
    receipt: (id) => {
      const d = byId.get(id);
      return d && { offer, pot: false, period: d.period, final: true };
    },
    allFinal: () => true,
    owed: (s) => due.reduce((sum, d) => (d.period >= s.from && d.period <= s.to ? sum + d.msat : sum), 0n),
  };
}

/**
 * `l` where every period between the oldest and the newest of `listed` that is not listed has no final part yet: a gap
 * no run spans (N2SF-27 folds only across a gap that is final, owes nothing and is unpaid; go-sharenote `sparse`).
 */
export function gapsNotFinal(l: Ledger, listed: Iterable<number>): Ledger {
  const has = new Set(listed);
  const [lo, hi] = [Math.min(...has), Math.max(...has)];
  return {
    ...l,
    allFinal: (s) => {
      for (let q = Math.max(s.from, lo); q <= Math.min(s.to, hi); q++) if (!has.has(q)) return false;
      return l.allFinal(s);
    },
  };
}

/**
 * The `e` tags a zap receipt copies from its request (NIP-57 Appendix E; P3F11-3: a reader checks the copy) — each
 * `e` of 2 or more elements as `["e", value]`, as go-sharenote's snp05test.Receipt writes them.
 */
export const copiedE = (request: { readonly tags: readonly (readonly string[])[] }): string[][] =>
  request.tags.filter((t) => t.length > 1 && t[0] === "e").map((t) => ["e", t[1]!]);

/**
 * A test ledger's period answers (LnLedger `owed`, N2SF-17, and `periodEnd`, N2SF-25) from a per-period table:
 * `per(offer, start)` gives the ended period starting at `start`. `owed` walks the table — fine for a small test
 * ledger; a real ledger answers by grid arithmetic in one step (n2sf-r3-attacks gridLedger).
 */
export const lnTable = (
  per: (offer: string, start: number) => { readonly end: number; readonly msat: bigint } | undefined,
): Pick<LnLedger, "owed" | "periodEnd"> => ({
  owed: (offer, start, end) => {
    let sum = 0n;
    for (let s = start; ; ) {
      const o = per(offer, s);
      if (!o || !(o.end > s) || o.end > end) return undefined;
      sum += o.msat;
      if (o.end === end) return sum;
      s = o.end;
    }
  },
  periodEnd: (offer, start) => per(offer, start)?.end,
});

/**
 * An LnLedger as SNP-05 asks a reader to keep one (N2SF-17): the offer's period grid (created, length) up to its last
 * ended period (`ended`, settable), and the guest's pay in the few periods that owe something. `owed` answers by grid
 * arithmetic and a binary search over the periods with pay — never one step per period — and counts its calls;
 * `periodEnd` is grid arithmetic (N2SF-25).
 */
export function gridLnLedger(offer: string, issuer: string, created: number, length: number, pay: Map<number, bigint>) {
  const onGrid = (t: number) => t >= created && (t - created) % length === 0;
  const g = {
    ended: 0, // the end of the last ended period
    pay,
    calls: 0, // owed calls
    issuer: () => issuer,
    serverKey: () => true,
    owed(o: string, start: number, end: number): bigint | undefined {
      g.calls++;
      if (o !== offer || start >= end || end > g.ended || !onGrid(start) || !onGrid(end)) return undefined;
      const starts = [...g.pay.keys()].sort((a, b) => a - b);
      let [lo, hi] = [0, starts.length];
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (starts[mid]! >= start) hi = mid;
        else lo = mid + 1;
      }
      let s = 0n;
      for (let i = lo; i < starts.length && starts[i]! < end; i++) s += g.pay.get(starts[i]!)!;
      return s;
    },
    periodEnd(o: string, start: number): number | undefined {
      return o === offer && onGrid(start) && start + length <= g.ended ? start + length : undefined;
    },
  };
  return g;
}
