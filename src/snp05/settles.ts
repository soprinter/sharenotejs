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
   * Whether a received zap signed by the issuer already named any settlement of the span for this payee. A zap signed
   * by any other key is a gift: it settles nothing and blocks nothing, so it is never counted here.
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
 * Checks a payout zap's settles against what the payee is owed (SNP-05 §Settling): its zap request signed by the
 * receipts' issuer (`z.signer`, else {@link PayoutSignerError}); exactly one `payee` tag, the ledger's payee; parsed
 * for the zap's amount; every receipt of one offer; a pot receipt named alone, a period only by its final part; a
 * range from an earlier final part to a strictly later one, settling every period between its ends no other tag
 * names, both ends periods owed something; each single tag a positive msat; each tag's msat the payee's amount over
 * what it settles; nothing settled twice — by two tags, or by a zap already received (one (offer, period, payee) is
 * never paid twice); a range only over periods whose final parts are all published. Returns the spans the zap pays,
 * single tags first; throws {@link SettlesError}.
 */
export function checkPayout(z: PayoutZap, l: Ledger): Span[] {
  if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
  if (parsePayee(z.tags) !== l.payee()) throw new PayeeError();
  const ss = parseSettles(z.tags, z.amountMsat);
  let offer = "";
  const resolve = (id: string): ReceiptRef => {
    const r = l.receipt(id);
    if (!r) throw new SettlesError(`unknown receipt ${id}`);
    if (offer !== "" && r.offer !== offer) throw new SettlesError("receipts of two offers");
    if (!r.pot && !r.final) throw new SettlesError(`receipt ${id} is not a period's final part`);
    offer = r.offer;
    return r;
  };
  const spans: Span[] = [];
  const singles = new Set<number>();
  let pot = false;
  let range: Settles | undefined;
  for (const s of ss) {
    if (s.last) {
      range = s;
      continue;
    }
    if (s.msat === 0n) throw new SettlesError("a single tag of 0 msat names nothing owed to the payee");
    const r = resolve(s.first);
    const sp: Span = r.pot ? { offer: r.offer, pot: true, from: 0, to: 0 } : { offer: r.offer, pot: false, from: r.period, to: r.period };
    if (r.pot) {
      if (pot) throw new SettlesError("the pot settled twice");
      pot = true;
    } else {
      if (singles.has(r.period)) throw new SettlesError(`period ${r.period} settled twice`);
      singles.add(r.period);
    }
    if (l.paid(sp)) throw new SettlesError("already paid");
    if (l.owed(sp) !== s.msat) throw new SettlesError(`settles ${s.msat} msat, the payee is owed ${l.owed(sp)}`);
    spans.push(sp);
  }
  if (range) {
    const first = resolve(range.first);
    const last = resolve(range.last!);
    if (first.pot || last.pot || last.period <= first.period) throw new SettlesError("range is not from an earlier final part to a later one");
    for (const p of [first.period, last.period]) if (l.owed({ offer, pot: false, from: p, to: p }) === 0n) throw new SettlesError(`range end period ${p} owes the payee nothing`);
    const inside = [...singles].filter((p) => p >= first.period && p <= last.period).sort((a, b) => a - b);
    const cut: Span[] = [];
    let from = first.period;
    for (const p of inside) {
      if (p > from) cut.push({ offer, pot: false, from, to: p - 1 });
      from = p + 1;
    }
    if (from <= last.period) cut.push({ offer, pot: false, from, to: last.period });
    if (!l.allFinal({ offer, pot: false, from: first.period, to: last.period })) throw new SettlesError("range spans a period without its final part");
    let owed = 0n;
    for (const sp of cut) {
      if (l.paid(sp)) throw new SettlesError(`periods ${sp.from} to ${sp.to} already paid`);
      owed += l.owed(sp);
      spans.push(sp);
    }
    if (owed !== range.msat) throw new SettlesError(`range settles ${range.msat} msat, the payee is owed ${owed}`);
  }
  return spans;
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
 * end numbers of at most 2^53 − 1, msat a positive decimal; 1 to {@link MAX_SETTLES} of them, no (offer, start) twice, adding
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
  /** Whether a received zap signed by the issuer already paid the guest this (offer, start); any other key's never counts. */
  paid(offer: string, start: number): boolean;
}

/**
 * Checks an `ln:` guest's payout zap: its zap request signed by the offers' issuer (`z.signer`), its `payee` tag
 * `ln:<guest>`, its period tags ({@link parseLnPeriods}), each naming one of the issuer's periods by its exact bounds
 * with exactly the guest's pay for it — a short or long msat, or a wrong end, settles nothing —, and no period paid
 * before, so an issuer that crashed between paying and recording, or retries a timed-out payment, never pays a period
 * twice. Returns the periods the zap pays; throws {@link SettlesError}.
 */
export function checkLnGuestPayout(z: PayoutZap, guest: string, l: LnLedger): LnPeriod[] {
  if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
  if (parsePayee(z.tags) !== `ln:${guest}`) throw new PayeeError();
  const ps = parseLnPeriods(z.tags, z.amountMsat);
  for (const p of ps) {
    const o = l.owed(p.offer, p.start);
    if (o === undefined || o.end !== p.end) throw new SettlesError(`period ${p.offer}:${p.start}-${p.end} is not one of the issuer's periods`);
    if (o.msat !== p.msat) throw new SettlesError(`period ${p.offer}:${p.start} pays ${p.msat} msat, the guest is owed ${o.msat}`);
    if (l.paid(p.offer, p.start)) throw new SettlesError(`period ${p.offer}:${p.start} already paid to ${guest}`);
  }
  return ps;
}

/**
 * What a payout zap that {@link checkPayout} accepted adds to the guest's SNP-08 `<paid>` (P3F4-7): the payee's
 * amounts over the spans it settles, each period and pot once — a range tag's msat once, never once per period it
 * covers. It equals the zap's amount, the sum of its tags' msat; a zap `checkPayout` refuses adds nothing.
 */
export function paidMsat(l: Ledger, spans: readonly Span[]): bigint {
  return spans.reduce((sum, sp) => sum + l.owed(sp), 0n);
}

/** What an `ln:` guest's payout zap that {@link checkLnGuestPayout} accepted adds to its SNP-08 `<paid>`: its period tags' msat, each tag once (P3F4-7). */
export function lnPaidMsat(periods: readonly LnPeriod[]): bigint {
  return periods.reduce((sum, p) => sum + p.msat, 0n);
}
