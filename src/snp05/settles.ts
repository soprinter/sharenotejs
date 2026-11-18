/**
 * SNP-05 §Settling: a payout zap names what it settles — `settles` tags, one receipt each, or one range of periods —
 * and a payee checks them against what it is owed ({@link checkPayout}): nothing settled twice.
 *
 * @module
 */
import { isDecimal, isLowerHexOf, parseNumber } from "../bytes.js";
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
 * The settles tags of one payout zap over `owed` — the payee's unpaid periods of one offer whose final part is
 * published, oldest first, ascending — and the owed periods left for a later zap (`rest`) (SNP-05 §Settling). A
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
export function planSettles(owed: readonly Owed[]): { tags: Settles[]; rest: Owed[] } {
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

/** What a receipt id names for a payout check. */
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

/** What a payout check reads about one payee's receipts and payments. */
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
  /**
   * Whether a good tag of a received zap signed by the issuer (one {@link checkPayout} settled) already settled any
   * period of the span, or the pot, for this payee (P3F5-4). A tag `checkPayout` refused, or a zap refused whole,
   * settled nothing and blocks nothing; a zap signed by any other key is a gift and is never counted here.
   */
  paid(s: Span): boolean;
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

/** A zap request as a payout check reads it: `signer` the key that signed it (`ParsedZapRequest.signer`). */
export interface PayoutZap {
  readonly signer?: string;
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
 * `paid` (settles a period or pot a good tag of an earlier received issuer zap settled), `amount` (its msat is not what
 * the payee is owed for what it names).
 */
export type TagReason = "unknown" | "not-final" | "range-end" | "paid" | "amount";

/**
 * One payout tag that settles nothing: `index` counts the zap's `settles` tags (for an `ln:` guest, its `period` tags)
 * from 0 in the order they are written.
 */
export interface TagRefusal {
  readonly index: number;
  readonly reason: TagReason;
}

/** A payout zap judged tag by tag (P3F5-4): the spans its good tags settle — single tags first, in tag order, then the range's — and the tags that settle nothing. */
export interface Payout {
  readonly spans: Span[];
  readonly refused: TagRefusal[];
}

/**
 * Judges a payout zap in two levels (SNP-05 §Settling, P3F5-4).
 *
 * Zap level — any failure throws and the whole zap settles nothing: its zap request signed by the receipts' issuer
 * (`z.signer`, else {@link PayoutSignerError}); exactly one `payee` tag, the ledger's payee ({@link PayeeError}); the
 * settles tags in form for the zap's amount ({@link parseSettles}); every single tag a positive msat; the receipts the
 * ledger holds all of one offer; no pot or period named by two single tags (two ids of one re-signed final part are
 * one period); a range whose ends the ledger holds from an earlier period to a strictly later one, neither a pot —
 * each {@link SettlesError}.
 *
 * Tag level — each tag on its own, the first {@link TagReason} that applies: a single tag names a receipt the ledger
 * holds, a pot or a period's final part, not settled before, for exactly the payee's amount; a range's ends are held
 * final parts of periods owing the payee something, every period between them has its final part, and the periods it
 * settles — those between its ends no single tag of the zap names — are none settled before and owe the payee exactly
 * its msat. A refused tag settles nothing and blocks nothing: its periods stay open for a later zap.
 */
export function checkPayout(z: PayoutZap, l: Ledger): Payout {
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
  for (const t of ss) {
    if (t.last) {
      const f = refs.get(t.first);
      const la = refs.get(t.last);
      if (f && la && (f.pot || la.pot || la.period <= f.period)) throw new SettlesError(`range ${t.first}..${t.last} is not from an earlier period to a later one`);
      continue;
    }
    if (t.msat === 0n) throw new SettlesError("a single tag of 0 msat names nothing owed to the payee");
    const h = refs.get(t.first);
    if (!h) continue;
    if (h.pot) {
      if (pot) throw new SettlesError("the pot named twice");
      pot = true;
    } else if (h.final) {
      if (singles.has(h.period)) throw new SettlesError(`period ${h.period} named twice`);
      singles.add(h.period);
    }
  }
  const out: Payout = { spans: [], refused: [] };
  let range: Settles | undefined;
  let rangeAt = 0;
  ss.forEach((t, i) => {
    if (t.last) {
      range = t;
      rangeAt = i;
      return;
    }
    const h = refs.get(t.first);
    const sp: Span = h?.pot ? { offer, pot: true, from: 0, to: 0 } : { offer, pot: false, from: h?.period ?? 0, to: h?.period ?? 0 };
    let reason: TagReason | undefined;
    if (!h) reason = "unknown";
    else if (!h.pot && !h.final) reason = "not-final";
    else if (l.paid(sp)) reason = "paid";
    else if (l.owed(sp) !== t.msat) reason = "amount";
    if (reason) out.refused.push({ index: i, reason });
    else out.spans.push(sp);
  });
  if (range) {
    const r: Settles = range;
    const v = checkRange(l, offer, refs.get(r.first), refs.get(r.last!), singles, r.msat);
    if (typeof v === "string") out.refused.push({ index: rangeAt, reason: v });
    else out.spans.push(...v);
  }
  return out;
}

/** A range tag's tag-level verdict: the spans it settles, or the reason it settles nothing. */
function checkRange(l: Ledger, offer: string, first: ReceiptRef | undefined, last: ReceiptRef | undefined, singles: ReadonlySet<number>, msat: bigint): Span[] | TagReason {
  if (!first || !last) return "unknown";
  if (!first.final || !last.final) return "not-final";
  for (const p of [first.period, last.period]) if (l.owed({ offer, pot: false, from: p, to: p }) === 0n) return "range-end";
  if (!l.allFinal({ offer, pot: false, from: first.period, to: last.period })) return "not-final";
  const inside = [...singles].filter((p) => p >= first.period && p <= last.period).sort((a, b) => a - b);
  const cut: Span[] = [];
  let from = first.period;
  for (const p of inside) {
    if (p > from) cut.push({ offer, pot: false, from, to: p - 1 });
    from = p + 1;
  }
  if (from <= last.period) cut.push({ offer, pot: false, from, to: last.period });
  let owed = 0n;
  for (const sp of cut) {
    if (l.paid(sp)) return "paid";
    owed += l.owed(sp);
  }
  return owed === msat ? cut : "amount";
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

/** What an `ln:` guest payout check reads about one guest's pay under one issuer's offers. */
export interface LnLedger {
  /** The offers' issuer: only a zap request it signed is a payout. */
  issuer(): string;
  /**
   * For the issuer's offer and a period starting at `start`, the period's end (the offer's period grid) and the
   * guest's pay for it; `undefined` when the offer is not the issuer's or `start` is not one of its periods' starts.
   */
  owed(offer: string, start: number): { readonly end: number; readonly msat: bigint } | undefined;
  /**
   * Whether a good period tag of a received zap signed by the issuer (one {@link checkLnGuestPayout} settled) already
   * paid the guest this (offer, start) (P3F5-4). A refused tag, a zap refused whole, or a zap any other key signed is
   * never counted.
   */
  paid(offer: string, start: number): boolean;
}

/** An `ln:` guest's payout zap judged tag by tag (P3F5-4): the periods its good tags settle, in tag order, and the period tags that settle nothing. */
export interface LnPayout {
  readonly periods: LnPeriod[];
  readonly refused: TagRefusal[];
}

/**
 * Judges an `ln:` guest's payout zap in two levels (SNP-05 §Settling, P3F5-4). Zap level — any failure throws and the
 * zap settles nothing: its zap request signed by the offers' issuer (`z.signer`), its `payee` tag `ln:<guest>`, its
 * period tags in form for its amount, all of one offer ({@link parseLnPeriods}, P3F5-5). Tag level, each period tag
 * on its own, the first reason that applies: `unknown` when it is not one of the issuer's periods by its exact bounds
 * (a wrong end included), `paid` when a good tag of an earlier received issuer zap paid it, `amount` when its msat is
 * not the guest's pay for it. So an issuer that crashed between paying and recording and retries pays the new periods
 * of the retry and never a period twice.
 */
export function checkLnGuestPayout(z: PayoutZap, guest: string, l: LnLedger): LnPayout {
  if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
  if (parsePayee(z.tags) !== `ln:${guest}`) throw new PayeeError();
  const ps = parseLnPeriods(z.tags, z.amountMsat);
  const out: LnPayout = { periods: [], refused: [] };
  ps.forEach((p, i) => {
    const o = l.owed(p.offer, p.start);
    let reason: TagReason | undefined;
    if (o === undefined || o.end !== p.end) reason = "unknown";
    else if (l.paid(p.offer, p.start)) reason = "paid";
    else if (o.msat !== p.msat) reason = "amount";
    if (reason) out.refused.push({ index: i, reason });
    else out.periods.push(p);
  });
  return out;
}

/**
 * What a payout zap adds to the guest's SNP-08 `<paid>` (P3F4-7, P3F5-4): the payee's amounts over the spans its good
 * tags settle ({@link Payout.spans}), each period and pot once — a range tag's msat once, never once per period it
 * covers. It is the sum of the good tags' msat; a refused tag, or a zap refused whole, adds nothing.
 */
export function paidMsat(l: Ledger, spans: readonly Span[]): bigint {
  return spans.reduce((sum, sp) => sum + l.owed(sp), 0n);
}

/** What an `ln:` guest's payout zap adds to its SNP-08 `<paid>`: the msat of the period tags {@link checkLnGuestPayout} settled ({@link LnPayout.periods}), each tag once (P3F4-7, P3F5-4). */
export function lnPaidMsat(periods: readonly LnPeriod[]): bigint {
  return periods.reduce((sum, p) => sum + p.msat, 0n);
}
