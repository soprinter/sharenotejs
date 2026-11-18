/**
 * SNP-05 §Settling: a payout zap names what it settles — `settles` tags, one receipt each, or one range of periods.
 * The issuer plans its next payout from its own wallet's payments, never from zap receipts ({@link Sent},
 * {@link planSettles}, {@link planLnPeriods}; P3F8-1); every reader judges a payee's payout payments as one pure
 * function of the payments and the receipts it holds ({@link judgePayouts}, {@link judgeLnPayouts}): in the payment
 * order, each by its one counting zap receipt ({@link paidBefore}, {@link ReceiptError}; P3F8-2), nothing settled
 * twice.
 *
 * @module
 */
import { MAX_NUMBER, isDecimal, isLowerHexOf, parseNumber } from "../bytes.js";
import type { Tag } from "../nostr.js";

/** The most `settles` tags one payout zap carries. */
export const MAX_SETTLES = 24;

/** A `settles` tag: one receipt with the msat it pays, or with `last`, a range of periods from `first`'s to `last`'s. */
export interface Settles {
  readonly first: string;
  readonly msat: bigint;
  readonly last?: string;
}

/** The tag. */
export function settlesTag(s: Settles): Tag {
  return ["settles", s.first, s.msat.toString(), ...(s.last ? [s.last] : [])];
}

/** A payout zap whose settles tags break SNP-05 §Settling. */
export class SettlesError extends Error {
  constructor(message: string) {
    super(`snp05: settles tags: ${message}`);
    this.name = "SettlesError";
  }
}

/**
 * The `settles` tags of a zap request's tags: 1 to {@link MAX_SETTLES}, each `["settles", <receipt id>, <msat>]` or
 * `["settles", <first id>, <msat>, <last id>]` with 64-hex ids and a decimal msat (a 4th element always makes a range;
 * elements after it are ignored), at most one a range, no receipt named twice, their msat adding up to `amount`. Throws {@link SettlesError}.
 */
export function parseSettles(tags: readonly Tag[], amount: bigint): Settles[] {
  const out: Settles[] = [];
  let sum = 0n;
  let ranges = 0;
  const named = new Set<string>();
  for (const t of tags) {
    if (t[0] !== "settles") continue;
    if (t.length < 3 || !isLowerHexOf(t[1]!, 32) || !isDecimal(t[2]!) || (t.length > 3 && !isLowerHexOf(t[3]!, 32))) throw new SettlesError(`${JSON.stringify(t)} not in form`);
    const s: Settles = { first: t[1]!, msat: BigInt(t[2]!), ...(t.length > 3 ? { last: t[3]! } : {}) };
    if (s.last) ranges++;
    for (const id of [s.first, s.last]) {
      if (id === undefined) continue;
      if (named.has(id)) throw new SettlesError(`receipt ${id} named twice`);
      named.add(id);
    }
    sum += s.msat;
    out.push(s);
  }
  if (out.length === 0 || out.length > MAX_SETTLES) throw new SettlesError(`${out.length} settles tags, want 1 to ${MAX_SETTLES}`);
  if (ranges > 1) throw new SettlesError(`${ranges} range tags, at most 1`);
  if (sum !== amount) throw new SettlesError(`settles add up to ${sum} msat, the zap's amount is ${amount}`);
  return out;
}

/** One settlement a payee is owed: a pot receipt, or a period (by index) whose final part is `receipt`. */
export interface Owed {
  readonly receipt: string;
  readonly period: number;
  readonly msat: bigint;
}

/**
 * The settles tags of one payout zap over `owed` — the payee's periods of one offer the issuer may pay, oldest first,
 * ascending — and the owed periods left for a later zap (`rest`) (SNP-05 §Settling). {@link planSettles} gives it the
 * periods its wallet-judged books leave open. A
 * period with nothing owed to the payee (0 msat) may be listed to join two runs; it is only ever named inside a range,
 * never by a single tag or as a range end, and never left over. With at most {@link MAX_SETTLES} periods owed
 * something, one tag each and nothing left. Past that, one range folds a contiguous run (periods k, k+1, …: a range
 * settles every period between its ends, so it never spans a gap): the run with the most periods owed something, the
 * oldest on a tie, trimmed to ends owed something — so one zap carries as much as one zap can and a payout never
 * stalls on the same isolated periods. The other periods owed something follow one tag each, oldest first, up to
 * {@link MAX_SETTLES} tags in all; the rest are left. A run of fewer than two periods owed something is no range: then
 * the {@link MAX_SETTLES} oldest get one tag each. Throws when nothing is owed, an msat is below 0, or the periods are
 * not ascending.
 */
function planOwed(owed: readonly Owed[]): { tags: Settles[]; rest: Owed[] } {
  for (let i = 1; i < owed.length; i++) if (owed[i]!.period <= owed[i - 1]!.period) throw new SettlesError("owed periods not in ascending order");
  for (const d of owed) if (typeof d.msat !== "bigint" || d.msat < 0n) throw new SettlesError(`period ${d.period}: no msat, or below 0`);
  const some = owed.flatMap((d, i) => (d.msat > 0n ? [i] : []));
  if (some.length === 0) throw new SettlesError("nothing owed");
  const single = (d: Owed): Settles => ({ first: d.receipt, msat: d.msat });
  if (some.length <= MAX_SETTLES) return { tags: some.map((i) => single(owed[i]!)), rest: [] };
  // the best run: [a, b] indices into owed, both owed something, contiguous periods between, most owed inside
  let bestA = -1;
  let bestB = -1;
  let bestN = 0;
  for (let start = 0; start < owed.length; ) {
    let end = start;
    while (end + 1 < owed.length && owed[end + 1]!.period === owed[end]!.period + 1) end++;
    let a = -1;
    let b = -1;
    let n = 0;
    for (let i = start; i <= end; i++) {
      if (owed[i]!.msat > 0n) {
        if (a < 0) a = i;
        b = i;
        n++;
      }
    }
    if (n >= 2 && n > bestN) [bestA, bestB, bestN] = [a, b, n];
    start = end + 1;
  }
  const tags: Settles[] = [];
  const rest: Owed[] = [];
  let left = MAX_SETTLES;
  if (bestN > 0) {
    tags.push({ first: owed[bestA]!.receipt, msat: owed.slice(bestA, bestB + 1).reduce((s, d) => s + d.msat, 0n), last: owed[bestB]!.receipt });
    left--;
  }
  for (const i of some) {
    if (bestN > 0 && i >= bestA && i <= bestB) continue;
    if (left > 0) {
      tags.push(single(owed[i]!));
      left--;
    } else rest.push(owed[i]!);
  }
  return { tags, rest };
}

/** What a receipt id names for a payout judgement. */
export interface ReceiptRef {
  readonly offer: string;
  readonly pot: boolean;
  readonly period: number;
  readonly final: boolean;
}

/** Settlements of one offer: its pot (`from` = `to` = 0), or its periods `from` to `to`, both included. */
export interface Span {
  readonly offer: string;
  readonly pot: boolean;
  readonly from: number;
  readonly to: number;
}

/**
 * What a payout judgement reads about one payee's receipts. It holds no payments: what is paid follows from the zaps
 * themselves ({@link judgePayouts}).
 */
export interface Ledger {
  /** The key of the receipts' issuer: only a zap request it signed is a payout. */
  issuer(): string;
  /** The identity the ledger is kept for: the one a payout's `payee` tag must name. */
  payee(): string;
  /**
   * Resolves a receipt id the zap names to what it is — the offer, its pot or the period, and whether it is the
   * period's final part. Ids of receipts with the same tags resolve to the same thing (a part re-signed unchanged is
   * the same part): paid-ness is per (offer, period, payee), never per id.
   */
  receipt(id: string): ReceiptRef | undefined;
  /** Whether every period of a span of periods has its final part published. */
  allFinal(s: Span): boolean;
  /**
   * The payee's msat over a span: the pot receipt's amount converted with `snp04.potMsat` (sat ×1000, msat ×1; another
   * unit is never settled by zap), or the sum of its amounts over the parts of the span's periods (0 for a period
   * without any).
   */
  owed(s: Span): bigint;
}

/** A payout zap without exactly one `payee` tag naming the ledger's payee. */
export class PayeeError extends SettlesError {
  constructor() {
    super("payee tag");
    this.name = "PayeeError";
  }
}

/** A payout zap whose zap request the receipts' issuer did not sign: a gift, which settles nothing and blocks nothing. */
export class PayoutSignerError extends SettlesError {
  constructor() {
    super("a payout zap request is signed by the issuer");
    this.name = "PayoutSignerError";
  }
}

/**
 * A zap request as a payout judgement reads it (`ParsedZapRequest.zap`): `signer` the key that signed it, `id` its
 * event id and `createdAt` its `created_at`. A payout's payments are ordered by their zap receipts, never by the
 * request ({@link PaidZap}, {@link paidBefore}, P3F7-4).
 */
export interface PayoutZap {
  readonly id?: string;
  readonly createdAt?: number;
  readonly signer?: string;
  /** The zap request's `p`: for a payout, the payee's LNURL server's `nostrPubkey`, the key its zap receipt is signed with. */
  readonly payee?: string;
  readonly amountMsat: bigint;
  readonly tags: readonly Tag[];
}

/** A payout zap's one `["payee", <identity>]` tag: a 64-hex key, or for an `ln:` guest `ln:<address>`. Throws {@link PayeeError}. */
export function parsePayee(tags: readonly Tag[]): string {
  const out: string[] = [];
  for (const t of tags) {
    if (t[0] !== "payee") continue;
    if (t.length < 2 || t[1] === "") throw new PayeeError();
    out.push(t[1]!);
  }
  if (out.length !== 1) throw new PayeeError();
  return out[0]!;
}

/**
 * Why a payout tag settles nothing while the other tags of its zap are judged on their own (SNP-05 §Settling,
 * P3F5-4), checked in this order — the first that applies is the tag's reason: `unknown` (names no receipt the reader
 * holds; for an `ln:` guest, no period of the offer by its bounds), `not-final` (names a period by a part that is not
 * its final part, or a range spans such a period), `range-end` (a range end is a period owing the payee nothing),
 * `already-paid` (settles a period or pot a good tag of a zap earlier in the judging order settled; P3R7-UX-L02),
 * `amount` (its msat is not what the payee is owed for what it names).
 */
export type TagReason = "unknown" | "not-final" | "range-end" | "already-paid" | "amount";

/**
 * One payout tag that settles nothing: `index` counts the zap's `settles` tags (for an `ln:` guest, its `period` tags)
 * from 0 in the order they are written.
 */
export interface TagRefusal {
  readonly index: number;
  readonly reason: TagReason;
}

/**
 * One payment of a payout zap as {@link judgePayouts} judged it (P3F5-4, P3F7-4). `error` is the refusal of the
 * payment as a whole (`spans` and `refused` empty): its receipt does not count (a {@link ReceiptError}, P3F8-2: the
 * payment is not judged) or the zap settles nothing (zap level, a {@link SettlesError}); otherwise `spans` are what its
 * good tags settle — single tags first, in tag order, then the range's spans — and `refused` the tags that settle
 * nothing. `paidMsat` is what it adds to the payee's SNP-08 `<paid>`: the good tags' msat, each tag once (a range's
 * msat once, never once per period; P3F4-7); 0 when `error` is set.
 */
export interface PayoutVerdict {
  readonly paid: PaidZap;
  readonly error?: SettlesError | ReceiptError;
  readonly spans: readonly Span[];
  readonly refused: readonly TagRefusal[];
  readonly paidMsat: bigint;
}

/**
 * One payment of a payout zap as a reader holds it (SNP-05 §Settling, P3F7-4, P3F8-2): the zap request, and the zap
 * receipt (kind:9735) published for that payment — the receipt whose `description` tag is the zap request — with its
 * id, its signer, its `created_at` and the payment hash of its bolt11 (the caller reads the bolt11). The receipt's
 * `created_at` and id place the payment in the judging order ({@link paidBefore}). The payee holds the payments its
 * wallet received, each with the receipt whose bolt11 carries that payment hash; anyone else the receipts it holds, as
 * claims. A payment whose receipt the reader has not seen yet is not judged (P3F7O-2). An issuer judges its own payouts
 * from its wallet instead ({@link Sent}, {@link planSettles}), never from receipts.
 */
export interface PaidZap {
  readonly zap: PayoutZap;
  /** The payment hash of the receipt's bolt11: 64 lowercase hex. */
  readonly paymentHash: string;
  /** The zap receipt's event id, lowercase hex. */
  readonly receiptId: string;
  /** The zap receipt's signer: the LNURL server's `nostrPubkey`, the zap request's `p`. */
  readonly receiptPubkey: string;
  /**
   * The zap receipt's `created_at`, Unix seconds: a safe integer to count (P3F8-2). A value past 2^53 − 1 — a
   * `bigint`, or a `number` that is not a safe integer (`JSON.parse` rounds such a value, never below 2^53) — is
   * {@link ReceiptError} `created-at-range`, never compared.
   */
  readonly receiptCreatedAt: number | bigint;
}

/** Why a zap receipt does not count, in the order checked (SNP-05 §Settling, P3F8-2). */
export type ReceiptReason = "created-at-range" | "payment-hash" | "receipt-signer" | "receipt-duplicate";

/**
 * A payment whose zap receipt does not count (SNP-05 §Settling, P3F8-2): the payment is not judged, settles nothing
 * and blocks nothing. `reason`, checked in this order: `created-at-range` (its `created_at` above 2^53 − 1 — no SNP
 * number, so no two SDKs could order it alike), `payment-hash` (its bolt11's payment hash not 64 lowercase hex),
 * `receipt-signer` (not signed by the LNURL server's `nostrPubkey`, the zap request's `p`), `receipt-duplicate`
 * (another counting receipt of the same payment hash comes first in (created_at, id)).
 */
export class ReceiptError extends Error {
  constructor(readonly reason: ReceiptReason) {
    super(`snp05: zap receipt: ${reason}`);
    this.name = "ReceiptError";
  }
}

/** Whether a receipt's `created_at` is past 2^53 − 1 (or not a whole number of seconds at all): never compared. */
function receiptOutOfRange(c: number | bigint): boolean {
  return typeof c === "bigint" ? c < 0n || c > BigInt(MAX_NUMBER) : !Number.isSafeInteger(c) || c < 0;
}

/** The reason `pz`'s receipt does not count on its own (`receipt-duplicate` is decided over all of them). */
function receiptReason(pz: PaidZap): ReceiptReason | undefined {
  if (receiptOutOfRange(pz.receiptCreatedAt)) return "created-at-range";
  if (!isLowerHexOf(pz.paymentHash, 32)) return "payment-hash";
  if (!pz.receiptPubkey || pz.receiptPubkey !== pz.zap.payee) return "receipt-signer";
  return undefined;
}

/**
 * Whether payment `a` comes before `b` in the judging order of SNP-05 §Settling (P3F7-4): the payment order — the lower
 * zap receipt `created_at`, then the lower receipt id (lowercase hex). The first zap actually paid settles a period,
 * and one zap request paid twice is two payments (two payment hashes), each with its own receipt. Both `created_at`
 * must be at most 2^53 − 1 (a receipt past it is not judged, {@link ReceiptError}).
 */
export function paidBefore(a: PaidZap, b: PaidZap): boolean {
  const ca = Number(a.receiptCreatedAt);
  const cb = Number(b.receiptCreatedAt);
  if (ca !== cb) return ca < cb;
  return a.receiptId < b.receiptId;
}

/**
 * The payments in the order a reader's verdicts come back (P3F8-2), each with the reason its receipt does not count
 * (`undefined`: it is judged): every payment whose receipt `created_at` is at most 2^53 − 1 in the judging order
 * ({@link paidBefore}; equal keys — one receipt held twice — keep their input order), then the others by receipt id.
 * Of the receipts that count on their own, only the first of each payment hash counts.
 */
function readerOrder(paid: readonly PaidZap[]): { pz: PaidZap; why: ReceiptReason | undefined }[] {
  const inRange = paid.filter((p) => !receiptOutOfRange(p.receiptCreatedAt)).sort((a, b) => (paidBefore(a, b) ? -1 : paidBefore(b, a) ? 1 : 0)); // stable
  const out = paid.filter((p) => receiptOutOfRange(p.receiptCreatedAt)).sort((a, b) => (a.receiptId < b.receiptId ? -1 : a.receiptId > b.receiptId ? 1 : 0));
  const seen = new Set<string>();
  return [...inRange, ...out].map((pz) => {
    let why = receiptReason(pz);
    if (why === undefined) {
      if (seen.has(pz.paymentHash)) why = "receipt-duplicate";
      seen.add(pz.paymentHash);
    }
    return { pz, why };
  });
}

/** The index of the first span of `xs` (sorted by `from`, disjoint) whose `to` is at least `from`. */
function at(xs: readonly Span[], from: number): number {
  let lo = 0;
  let hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid]!.to < from) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * What the good tags judged so far settled: per offer, its pot and its spans of periods. The spans of one offer are
 * disjoint — a span is added only once `has` found it free, and one zap's spans never overlap (its singles name
 * distinct periods, its range is cut around them) — so they are kept sorted by `from` and searched in O(log n)
 * (P3F7-8): judging n payments costs O(n log n) lookups, never O(n²).
 */
class Settled {
  readonly #pot = new Set<string>();
  readonly #spans = new Map<string, Span[]>();
  has(sp: Span): boolean {
    if (sp.pot) return this.#pot.has(sp.offer);
    const xs = this.#spans.get(sp.offer);
    if (!xs) return false;
    const i = at(xs, sp.from);
    return i < xs.length && xs[i]!.from <= sp.to;
  }
  add(sp: Span): void {
    if (sp.pot) {
      this.#pot.add(sp.offer);
      return;
    }
    let xs = this.#spans.get(sp.offer);
    if (!xs) this.#spans.set(sp.offer, (xs = []));
    xs.splice(at(xs, sp.from), 0, sp);
  }
}

/**
 * Judges every payment of a payout zap a reader holds for the ledger's payee, as one pure function of the payments
 * and the receipts the ledger holds (SNP-05 §Settling, P3F6-4). The payments are judged in the payment order
 * ({@link paidBefore}, P3F7-4), never in the order they arrived, and the verdicts come back in that order; a reader
 * that learns a payment or a receipt judges again, so every reader holding the same payments and receipts gives the
 * same verdicts and the same `<paid>`. A payment counts only through its zap receipt (P3F8-2): `created_at` at most
 * 2^53 − 1 (else `created-at-range`, and its verdict comes after the others, by receipt id), a payment hash
 * (`payment-hash`), signed by the zap request's `p` (`receipt-signer`), and the first receipt of its payment hash in
 * (created_at, id) (`receipt-duplicate`); a payment whose receipt does not count is not judged ({@link ReceiptError}).
 * Give it the payments that count: for the payee, the ones its wallet received, each with the receipt whose bolt11
 * carries its payment hash; for anyone else, the zap receipts it holds as claims. The issuer does not judge its own
 * books with it ({@link planSettles}, P3F8-1).
 *
 * Zap level — any failure is the verdict's `error` and the whole zap settles nothing: its zap request signed by the
 * receipts' issuer ({@link PayoutSignerError}); exactly one `payee` tag, the ledger's payee ({@link PayeeError}); the
 * settles tags in form for the zap's amount ({@link parseSettles}); every single tag a positive msat; the receipts the
 * ledger holds all of one offer; no pot or period named by two single tags; a range whose two ends the ledger both
 * holds being from an earlier period to a strictly later one, neither a pot; and no range end's period named by a
 * single tag of the zap, both through the period's final part (a range end that is not final is refused `not-final`,
 * P3F7-5).
 * A single tag names a period only through the period's final part (two ids of one re-signed final part are one
 * period); a single tag through a part that is not final names nothing — it is refused `not-final`, never counts as
 * naming its period twice and is never cut out of a range.
 *
 * Tag level — each tag on its own, the first {@link TagReason} that applies: a single tag names a receipt the ledger
 * holds, a pot or a period's final part, not settled by an earlier zap's good tag, for exactly the payee's amount; a
 * range's ends are held final parts, every period between them has its final part, its ends owe the payee something,
 * and the periods it settles — those between its ends that no single tag of the zap names — are none settled before
 * and owe the payee exactly its msat. A refused tag settles nothing.
 */
export function judgePayouts(payments: readonly PaidZap[], l: Ledger): PayoutVerdict[] {
  const done = new Settled();
  return readerOrder(payments).map(({ pz, why }) => {
    if (why) return { paid: pz, error: new ReceiptError(why), spans: [], refused: [], paidMsat: 0n };
    const { gifts: _, ...v } = judgeOne(pz.zap, l, done);
    return { paid: pz, ...v };
  });
}

/** What {@link judgeOne} makes of one zap: the verdict's fields, and the spans its tags refused `already-paid` name. */
interface Judged {
  readonly error?: SettlesError;
  readonly spans: readonly Span[];
  readonly refused: readonly TagRefusal[];
  readonly paidMsat: bigint;
  /** The spans the tags refused `already-paid` name: their msat reached the payee, and the issuer never pays them again (P3F8-1). */
  readonly gifts: readonly Span[];
}

/** One zap judged against `done`, its good spans then added to `done`. */
function judgeOne(z: PayoutZap, l: Ledger, done: Settled): Judged {
  let v: { spans: Span[]; refused: TagRefusal[]; gifts: Span[] };
  try {
    v = judgePayout(z, l, done);
  } catch (e) {
    if (e instanceof SettlesError) return { error: e, spans: [], refused: [], paidMsat: 0n, gifts: [] };
    throw e;
  }
  let paidMsat = 0n;
  for (const sp of v.spans) {
    done.add(sp);
    paidMsat += l.owed(sp);
  }
  return { ...v, paidMsat };
}

/** One zap against what the good tags of the zaps before it settled; throws {@link SettlesError} at zap level. */
function judgePayout(z: PayoutZap, l: Ledger, done: Settled): { spans: Span[]; refused: TagRefusal[]; gifts: Span[] } {
  if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
  if (parsePayee(z.tags) !== l.payee()) throw new PayeeError();
  const ss = parseSettles(z.tags, z.amountMsat);
  const refs = new Map<string, ReceiptRef | undefined>();
  let offer = "";
  for (const t of ss) {
    for (const id of [t.first, t.last]) {
      if (id === undefined || id === "") continue;
      const r = l.receipt(id);
      refs.set(id, r);
      if (!r) continue;
      if (offer !== "" && r.offer !== offer) throw new SettlesError("receipts of two offers");
      offer = r.offer;
    }
  }
  const singles = new Set<number>(); // periods named by a single tag through a held final part: cut out of the range
  let pot = false;
  let range: Settles | undefined;
  let rangeAt = 0;
  ss.forEach((t, i) => {
    if (t.last) {
      const f = refs.get(t.first);
      const la = refs.get(t.last);
      if (f && la && (f.pot || la.pot || la.period <= f.period)) throw new SettlesError(`range ${t.first}..${t.last} is not from an earlier period to a later one`);
      range = t;
      rangeAt = i;
      return;
    }
    if (t.msat === 0n) throw new SettlesError("a single tag of 0 msat names nothing owed to the payee");
    const h = refs.get(t.first);
    if (!h) return;
    if (h.pot) {
      if (pot) throw new SettlesError("the pot named twice");
      pot = true;
    } else if (h.final) {
      if (singles.has(h.period)) throw new SettlesError(`period ${h.period} named twice`);
      singles.add(h.period);
    }
  });
  if (range) {
    for (const id of [(range as Settles).first, (range as Settles).last!]) {
      const h = refs.get(id);
      if (h && h.final && singles.has(h.period)) throw new SettlesError(`range end period ${h.period} also named by a single tag`);
    }
  }
  const out = { spans: [] as Span[], refused: [] as TagRefusal[], gifts: [] as Span[] };
  ss.forEach((t, i) => {
    if (t.last) return;
    const h = refs.get(t.first);
    const sp: Span = h?.pot ? { offer, pot: true, from: 0, to: 0 } : { offer, pot: false, from: h?.period ?? 0, to: h?.period ?? 0 };
    let reason: TagReason | undefined;
    if (!h) reason = "unknown";
    else if (!h.pot && !h.final) reason = "not-final";
    else if (done.has(sp)) reason = "already-paid";
    else if (l.owed(sp) !== t.msat) reason = "amount";
    if (reason === "already-paid") out.gifts.push(sp);
    if (reason) out.refused.push({ index: i, reason });
    else out.spans.push(sp);
  });
  if (range) {
    const r: Settles = range;
    const v = checkRange(l, done, offer, refs.get(r.first), refs.get(r.last!), singles, r.msat);
    if (v.reason) {
      if (v.reason === "already-paid") out.gifts.push(...v.spans);
      out.refused.push({ index: rangeAt, reason: v.reason });
    } else out.spans.push(...v.spans);
  }
  return out;
}

/**
 * A range tag's tag-level verdict: the spans it settles, or the reason it settles nothing (with the spans it names
 * when that reason is `already-paid`) — in SNP-05's order: unknown, not-final (an end, then a period inside),
 * range-end, already-paid, amount.
 */
function checkRange(l: Ledger, done: Settled, offer: string, first: ReceiptRef | undefined, last: ReceiptRef | undefined, singles: ReadonlySet<number>, msat: bigint): { spans: Span[]; reason?: TagReason } {
  const no = (reason: TagReason, spans: Span[] = []) => ({ spans, reason });
  if (!first || !last) return no("unknown");
  if (!first.final || !last.final || !l.allFinal({ offer, pot: false, from: first.period, to: last.period })) return no("not-final");
  for (const p of [first.period, last.period]) if (l.owed({ offer, pot: false, from: p, to: p }) === 0n) return no("range-end");
  const inside = [...singles].filter((p) => p > first.period && p < last.period).sort((a, b) => a - b);
  const cut: Span[] = [];
  let from = first.period;
  for (const p of inside) {
    if (p > from) cut.push({ offer, pot: false, from, to: p - 1 });
    from = p + 1;
  }
  if (from <= last.period) cut.push({ offer, pot: false, from, to: last.period });
  let owed = 0n;
  for (const sp of cut) {
    if (done.has(sp)) return no("already-paid", cut);
    owed += l.owed(sp);
  }
  return owed === msat ? { spans: cut } : no("amount");
}

// ---------------------------------------------------------------------------------------------- ln: guests

/** One period an `ln:` guest's payout zap pays: the offer, the period's bounds [start, end) and the msat paid for it. */
export interface LnPeriod {
  readonly offer: string;
  readonly start: number;
  readonly end: number;
  readonly msat: bigint;
}

/** `["period", <offer id>, <start>, <end>, <msat>]`. */
export function lnPeriodTag(p: LnPeriod): Tag {
  return ["period", p.offer, String(p.start), String(p.end), p.msat.toString()];
}

/**
 * An `ln:` guest payout's `period` tags: each `["period", <offer id>, <start>, <end>, <msat>]`, a 64-hex offer, start <
 * end numbers of at most 2^53 − 1, msat a positive decimal; 1 to {@link MAX_SETTLES} of them, all of one offer (P3F5-5,
 * as `settles` tags name receipts of one offer), no (offer, start) twice, adding
 * up to `amount` (a positive zap amount), and no `settles` tag beside them. Throws {@link SettlesError}.
 */
export function parseLnPeriods(tags: readonly Tag[], amount: bigint): LnPeriod[] {
  const out: LnPeriod[] = [];
  let sum = 0n;
  const seen = new Set<string>();
  for (const t of tags) {
    if (t.length === 0) continue;
    if (t[0] === "settles") throw new SettlesError("an ln: payout carries no settles tag");
    if (t[0] !== "period") continue;
    if (t.length < 5 || !isLowerHexOf(t[1]!, 32) || !isDecimal(t[4]!) || t[4] === "0") throw new SettlesError(`${JSON.stringify(t)} not in form`);
    const start = parseNumber(t[2]);
    const end = parseNumber(t[3]);
    if (start === undefined || end === undefined || start >= end) throw new SettlesError(`${JSON.stringify(t)} not in form`);
    if (out.length > 0 && t[1] !== out[0]!.offer) throw new SettlesError("period tags of two offers (an ln: payout names one offer, P3F5-5)");
    const k = `${t[1]}:${t[2]}`;
    if (seen.has(k)) throw new SettlesError(`period ${k} named twice`);
    seen.add(k);
    const msat = BigInt(t[4]!);
    sum += msat;
    out.push({ offer: t[1]!, start, end, msat });
  }
  if (out.length === 0 || out.length > MAX_SETTLES) throw new SettlesError(`${out.length} period tags, want 1 to ${MAX_SETTLES}`);
  if (amount <= 0n || sum !== amount) throw new SettlesError(`periods add up to ${sum} msat, the zap's amount is ${amount}`);
  return out;
}

/**
 * The tags and amount of a payout zap to an `ln:` guest at Lightning address `guest` (SNP-04 §Lightning-address
 * guests): one `["payee", "ln:<guest>"]` and one `period` tag per period paid (each a positive msat), the amount
 * their sum. The offers' issuer signs the zap request: one any other key signs pays nothing. Throws
 * {@link SettlesError} when they would not parse.
 */
export function lnGuestPayout(guest: string, periods: readonly LnPeriod[]): { amountMsat: bigint; tags: Tag[] } {
  const tags: Tag[] = [["payee", `ln:${guest}`], ...periods.map(lnPeriodTag)];
  const amountMsat = periods.reduce((s, p) => s + p.msat, 0n);
  parseLnPeriods(tags, amountMsat);
  return { amountMsat, tags };
}

/**
 * What an `ln:` guest payout judgement reads about one guest's pay under one issuer's offers. It holds no payments:
 * what is paid follows from the zaps themselves ({@link judgeLnPayouts}).
 */
export interface LnLedger {
  /** The offers' issuer: only a zap request it signed is a payout. */
  issuer(): string;
  /**
   * For the issuer's offer and a period starting at `start`, the period's end (the offer's period grid) and the
   * guest's pay for it; `undefined` when the offer is not the issuer's or `start` is not one of its periods' starts.
   */
  owed(offer: string, start: number): { readonly end: number; readonly msat: bigint } | undefined;
}

/**
 * One payment of an `ln:` guest's payout zap as {@link judgeLnPayouts} judged it: `error` the refusal of the payment as
 * a whole (its receipt does not count, a {@link ReceiptError}, or the zap level); otherwise the periods its good tags
 * settle, in tag order, and the period tags that settle nothing. `paidMsat` is what it adds to the guest's SNP-08
 * `<paid>`: the good tags' msat, each once; 0 when `error` is set.
 */
export interface LnPayoutVerdict {
  readonly paid: PaidZap;
  readonly error?: SettlesError | ReceiptError;
  readonly periods: readonly LnPeriod[];
  readonly refused: readonly TagRefusal[];
  readonly paidMsat: bigint;
}

/**
 * Judges every payment of a payout zap a reader holds for an `ln:` guest, as one pure function of the payments and the
 * ledger (SNP-05 §Settling, P3F6-4): a payment counts only through its zap receipt, as for {@link judgePayouts}
 * (P3F8-2); the others in the payment order ({@link paidBefore}, P3F7-4), the verdicts in that order. Zap level — any
 * failure is the verdict's `error`: its zap request signed by the offers' issuer, its `payee` tag `ln:<guest>`, its
 * period tags in form for its amount, all of one offer ({@link parseLnPeriods}, P3F5-5). Tag level, each period tag on
 * its own, the first reason that applies: `unknown` when it is not one of the issuer's periods by its exact bounds (a
 * wrong end included), `already-paid` when a good tag of a zap earlier in the judging order paid it, `amount` when its
 * msat is not the guest's pay for it. The issuer does not judge its own books with it ({@link planLnPeriods}, P3F8-1).
 */
export function judgeLnPayouts(payments: readonly PaidZap[], guest: string, l: LnLedger): LnPayoutVerdict[] {
  const paid = new Set<string>(); // offer:start settled by a good tag
  return readerOrder(payments).map(({ pz, why }) => {
    if (why) return { paid: pz, error: new ReceiptError(why), periods: [], refused: [], paidMsat: 0n };
    return { paid: pz, ...judgeLnOne(pz.zap, guest, l, paid) };
  });
}

/** The key of an `ln:` guest's period: its offer and start. */
const lnKey = (offer: string, start: number): string => `${offer}:${start}`;

/** One `ln:` payout zap judged against `paid`, the periods its good tags settle then added to `paid`. */
function judgeLnOne(z: PayoutZap, guest: string, l: LnLedger, paid: Set<string>): Omit<LnPayoutVerdict, "paid"> {
  let ps: LnPeriod[];
  try {
    if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
    if (parsePayee(z.tags) !== `ln:${guest}`) throw new PayeeError();
    ps = parseLnPeriods(z.tags, z.amountMsat);
  } catch (e) {
    if (e instanceof SettlesError) return { error: e, periods: [], refused: [], paidMsat: 0n };
    throw e;
  }
  const periods: LnPeriod[] = [];
  const refused: TagRefusal[] = [];
  ps.forEach((p, i) => {
    const o = l.owed(p.offer, p.start);
    let reason: TagReason | undefined;
    if (o === undefined || o.end !== p.end) reason = "unknown";
    else if (paid.has(lnKey(p.offer, p.start))) reason = "already-paid";
    else if (o.msat !== p.msat) reason = "amount";
    if (reason) refused.push({ index: i, reason });
    else periods.push(p);
  });
  let paidMsat = 0n;
  for (const p of periods) {
    paid.add(lnKey(p.offer, p.start));
    paidMsat += p.msat;
  }
  return { periods, refused, paidMsat };
}

// ---------------------------------------------------------------------------------------------- the issuer's books

/**
 * What the issuer's own wallet shows of a payout payment it made (SNP-05 §Settling, P3F8-1): `pending` — its outcome
 * not seen (in flight, or not yet reconciled with the wallet after a crash): every period its zap request names is
 * treated as paid until the wallet shows the outcome; `settled` — the wallet saw it settle: it is judged, in the
 * wallet's settlement order; `failed` — the wallet saw it fail: it names nothing paid, whatever zap receipt later
 * names it.
 */
export type SentState = "pending" | "settled" | "failed";

/**
 * One payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1): the zap request it paid,
 * the payment hash (64 lowercase hex, one `Sent` per hash), what the wallet shows of it, and for a settled one
 * `settledAt`, which orders the wallet's settlements (its settle time, a safe integer: at most 2^53 − 1; equal times by
 * the lower payment hash). Zap receipts never enter the issuer's books: a receipt is the payee's server's claim, and
 * that server chooses its `created_at`.
 */
export interface Sent {
  readonly zap: PayoutZap;
  readonly paymentHash: string;
  readonly state: SentState;
  /** For a `settled` payment: the wallet's settle time (ignored otherwise). */
  readonly settledAt?: number | bigint;
}

/**
 * A list of the issuer's payments that is not a wallet's (Go `ErrSent`): a payment without a zap request, a payment
 * hash that is not 64 lowercase hex or listed twice, an unknown state, or a settle time above 2^53 − 1.
 */
export class SentError extends SettlesError {
  constructor(message: string) {
    super(`sent payments: ${message}`);
    this.name = "SentError";
  }
}

/** The settled payments of `sent`, checked, in the wallet's settlement order (`settledAt`, then the payment hash). */
function walletOrder(sent: readonly Sent[]): Sent[] {
  const seen = new Set<string>();
  const settled: { s: Sent; at: number }[] = [];
  sent.forEach((s, i) => {
    if (!s || !s.zap) throw new SentError(`payment ${i} has no zap request`);
    if (typeof s.paymentHash !== "string" || !isLowerHexOf(s.paymentHash, 32)) throw new SentError(`payment ${i}: payment hash not 64 lowercase hex`);
    if (seen.has(s.paymentHash)) throw new SentError(`payment hash ${s.paymentHash} listed twice (one hash is one payment)`);
    if (s.state !== "pending" && s.state !== "settled" && s.state !== "failed") throw new SentError(`payment ${i}: unknown state ${JSON.stringify(s.state)}`);
    seen.add(s.paymentHash);
    if (s.state !== "settled") return;
    const at = s.settledAt ?? 0;
    if (receiptOutOfRange(at)) throw new SentError(`payment ${i}: settle time above 2^53 - 1`);
    settled.push({ s, at: Number(at) });
  });
  settled.sort((a, b) => (a.at !== b.at ? a.at - b.at : a.s.paymentHash < b.s.paymentHash ? -1 : a.s.paymentHash > b.s.paymentHash ? 1 : 0));
  return settled.map((x) => x.s);
}

/**
 * Every span a pending payout zap names, for the issuer's books (P3F8P-4): a single tag's receipt (its pot or its
 * period), a range's periods from end to end. A zap that settles nothing whatever its outcome — not the issuer's, not
 * the payee's, or its settles tags not in form — names nothing.
 */
function named(z: PayoutZap, l: Ledger): Span[] {
  if (!z.signer || z.signer !== l.issuer()) return [];
  let ss: Settles[];
  try {
    if (parsePayee(z.tags) !== l.payee()) return [];
    ss = parseSettles(z.tags, z.amountMsat);
  } catch (e) {
    if (e instanceof SettlesError) return [];
    throw e;
  }
  const out: Span[] = [];
  for (const t of ss) {
    const f = l.receipt(t.first);
    if (!f) continue;
    if (!t.last) {
      out.push(f.pot ? { offer: f.offer, pot: true, from: 0, to: 0 } : { offer: f.offer, pot: false, from: f.period, to: f.period });
      continue;
    }
    const la = l.receipt(t.last);
    if (la && !f.pot && !la.pot && f.offer === la.offer && la.period > f.period) out.push({ offer: f.offer, pot: false, from: f.period, to: la.period });
  }
  return out;
}

/** What is paid in the issuer's books: per offer its pot, and its periods as spans (searched by {@link Settled}). */
function paidOf(spans: readonly Span[]): Settled {
  const s = new Settled();
  const byOffer = new Map<string, Span[]>();
  for (const sp of spans) {
    if (sp.pot) s.add(sp);
    else byOffer.set(sp.offer, [...(byOffer.get(sp.offer) ?? []), sp]);
  }
  for (const xs of byOffer.values()) {
    xs.sort((a, b) => a.from - b.from);
    const merged: Span[] = [];
    for (const x of xs) {
      const last = merged.at(-1);
      if (last && x.from <= last.to + 1) merged[merged.length - 1] = { ...last, to: Math.max(last.to, x.to) };
      else merged.push(x);
    }
    for (const m of merged) s.add(m); // disjoint and ascending: Settled keeps them sorted
  }
  return s;
}

/**
 * The settles tags of the issuer's next payout zap to the ledger's payee, and the periods left for a later zap
 * (`rest`) (SNP-05 §Settling, P3F8-1). `due` is what the issuer owes the payee under one offer: the pot receipt, or the
 * periods whose final part is published (each a final part the ledger holds), ascending. `sent` is every payout
 * payment to the payee its own wallet made — the issuer's books are its own wallet, never zap receipts. The periods the
 * issuer must treat as paid are left out of `due` before planning:
 *   - those the settled payments' good tags settle, judged as {@link judgePayouts} judges them but in the wallet's
 *     settlement order ({@link Sent} `settledAt`, then the payment hash);
 *   - those named by a tag of a settled payment refused `already-paid`: that msat reached the payee, so the period is
 *     not paid again (a range refused `already-paid` keeps all of its periods out). Reopen rule: a tag refused for an
 *     order-free reason (`unknown`, `not-final`, `range-end`, `amount`) or a zap refused whole names nothing paid, and
 *     its periods are owed again in full;
 *   - every period a pending payment's zap request names (in flight, or not reconciled after a crash), so a retry never
 *     folds a period that may be paid into a range, which would have the whole range refused.
 *
 * A failed payment names nothing, whatever receipt names it later. Then, of the open periods: with at most
 * {@link MAX_SETTLES} owed something, one tag each; past that one range folds the contiguous run with the most periods
 * owed something, the oldest on a tie, trimmed to ends owed something, and the other periods follow one tag each,
 * oldest first, up to {@link MAX_SETTLES} tags in all, the rest left. A period owing nothing (0 msat) is only ever
 * named inside the range and never left. Throws {@link SentError} for books that are not a wallet's, and
 * {@link SettlesError} for a due receipt that is not a held pot receipt or final part of its period, due receipts of
 * two offers, periods not ascending, or nothing open owed something.
 */
export function planSettles(due: readonly Owed[], sent: readonly Sent[], l: Ledger): { tags: Settles[]; rest: Owed[] } {
  const order = walletOrder(sent);
  const done = new Settled();
  const blocked: Span[] = [];
  for (const s of order) {
    const v = judgeOne(s.zap, l, done);
    blocked.push(...v.spans, ...v.gifts);
  }
  for (const s of sent) if (s.state === "pending") blocked.push(...named(s.zap, l));
  const paid = paidOf(blocked);
  const open: Owed[] = [];
  let offer = "";
  for (const d of due) {
    const r = l.receipt(d.receipt);
    if (!r || (!r.pot && (!r.final || r.period !== d.period))) throw new SettlesError(`due ${d.receipt} is not a held pot receipt or final part of period ${d.period}`);
    if (offer !== "" && r.offer !== offer) throw new SettlesError("due receipts of two offers");
    offer = r.offer;
    const sp: Span = r.pot ? { offer: r.offer, pot: true, from: 0, to: 0 } : { offer: r.offer, pot: false, from: d.period, to: d.period };
    if (!paid.has(sp)) open.push(d);
  }
  return planOwed(open);
}

/**
 * The periods of the issuer's next payout zap to an `ln:` guest (for {@link lnGuestPayout}), and the periods left for a
 * later zap (SNP-05 §Settling, P3F8-1). `due` is what the issuer owes the guest under one offer: periods of the ledger
 * by their exact bounds and pay, ascending by start, each once. `sent` is every payout payment to the guest its own
 * wallet made. Left out of `due`: the periods the settled payments' good tags pay, judged as {@link judgeLnPayouts}
 * judges them but in the wallet's settlement order, and every period a pending payment's zap request names; a period
 * tag refused for its amount or bounds names nothing paid and its period is owed again; a failed payment names
 * nothing. Of the open periods, the {@link MAX_SETTLES} oldest go in the zap and the rest wait. Throws
 * {@link SentError} for books that are not a wallet's, and {@link SettlesError} for a due period that is not one of the
 * issuer's at the guest's pay, due periods not of one offer ascending, or nothing open.
 */
export function planLnPeriods(due: readonly LnPeriod[], sent: readonly Sent[], guest: string, l: LnLedger): { periods: LnPeriod[]; rest: LnPeriod[] } {
  const order = walletOrder(sent);
  const paid = new Set<string>();
  for (const s of order) judgeLnOne(s.zap, guest, l, paid);
  for (const s of sent) {
    if (s.state !== "pending" || !s.zap.signer || s.zap.signer !== l.issuer()) continue;
    try {
      if (parsePayee(s.zap.tags) !== `ln:${guest}`) continue;
      for (const p of parseLnPeriods(s.zap.tags, s.zap.amountMsat)) paid.add(lnKey(p.offer, p.start));
    } catch (e) {
      if (!(e instanceof SettlesError)) throw e;
    }
  }
  const open: LnPeriod[] = [];
  due.forEach((d, i) => {
    const o = l.owed(d.offer, d.start);
    if (!o || o.end !== d.end || typeof d.msat !== "bigint" || o.msat !== d.msat || d.msat <= 0n) throw new SettlesError(`due period ${d.offer}:${d.start} is not one of the issuer's periods at the guest's pay`);
    if (i > 0 && (d.offer !== due[0]!.offer || d.start <= due[i - 1]!.start)) throw new SettlesError("due periods not of one offer, ascending");
    if (!paid.has(lnKey(d.offer, d.start))) open.push({ offer: d.offer, start: d.start, end: d.end, msat: d.msat });
  });
  if (open.length === 0) throw new SettlesError("nothing owed");
  return { periods: open.slice(0, MAX_SETTLES), rest: open.slice(MAX_SETTLES) };
}
