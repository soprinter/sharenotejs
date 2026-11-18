/**
 * SNP-05 §Settling: a payout zap names what it settles — `settles` tags, one receipt each, or one range of periods —
 * and a payee checks them against what it is owed ({@link checkPayout}): nothing settled twice.
 *
 * @module
 */
import { isDecimal, isLowerHexOf } from "../bytes.js";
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
 * The `settles` tags of a zap request's tags: 1 to {@link MAX_SETTLES}, each 64-hex ids and a decimal msat, at most
 * one a range, no receipt named twice, their msat adding up to `amount`. Throws {@link SettlesError}.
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
 * The settles tags of one payout zap over `owed` (oldest first, one per period, ascending): one tag per period while
 * they number at most {@link MAX_SETTLES}; past that the 23 newest one each and the oldest folded into one range tag,
 * its msat their sum. Throws when nothing is owed or the periods are not ascending.
 */
export function planSettles(owed: readonly Owed[]): Settles[] {
  if (owed.length === 0) throw new SettlesError("nothing owed");
  for (let i = 1; i < owed.length; i++) if (owed[i]!.period <= owed[i - 1]!.period) throw new SettlesError("owed periods not in ascending order");
  const out: Settles[] = [];
  let singles = owed;
  if (owed.length > MAX_SETTLES) {
    const fold = owed.slice(0, owed.length - (MAX_SETTLES - 1));
    singles = owed.slice(fold.length);
    out.push({ first: fold[0]!.receipt, msat: fold.reduce((s, d) => s + d.msat, 0n), last: fold[fold.length - 1]!.receipt });
  }
  for (const d of singles) out.push({ first: d.receipt, msat: d.msat });
  return out;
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
  /** Resolves a receipt id the zap names. */
  receipt(id: string): ReceiptRef | undefined;
  /** The payee's msat over a span. */
  owed(s: Span): bigint;
  /** Whether a received zap already named any settlement of the span for this payee. */
  paid(s: Span): boolean;
}

/**
 * Checks a payout zap's settles against what the payee is owed (SNP-05 §Settling): parsed for the zap's amount; every
 * receipt of one offer; a pot receipt named alone, a period only by its final part; a range from an earlier final
 * part to a later one, settling every period between its ends no other tag names; each tag's msat the payee's amount
 * over what it settles; nothing settled twice. Returns the spans the zap pays, single tags first; throws
 * {@link SettlesError}.
 */
export function checkPayout(z: { readonly amountMsat: bigint; readonly tags: readonly Tag[] }, l: Ledger): Span[] {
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
      if (l.paid(sp)) throw new SettlesError(`periods ${sp.from} to ${sp.to} already paid`);
      owed += l.owed(sp);
      spans.push(sp);
    }
    if (owed !== range.msat) throw new SettlesError(`range settles ${range.msat} msat, the payee is owed ${owed}`);
  }
  return spans;
}
