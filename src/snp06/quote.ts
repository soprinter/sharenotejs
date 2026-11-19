/**
 * SNP-06 quotes: the `kind:1725` rumor — its price in millisatoshis, build and parse — and the customer's checks
 * before paying it by zap (§Paying). A quote carries no invoice.
 *
 * @module
 */
import { isLowerHexOf, isPositiveDecimal } from "../bytes.js";
import { type EventTemplate, type Tag, type UnsignedEvent, createdAtOutOfRange } from "../nostr.js";
import { MAX_ZAP_MSAT } from "../snp05/zap.js";
import { KIND_QUOTE, type Order, type Terms, TermsVersionError, oneValue, orderCap, orderProvider, rumorExpiration, termsForOrder } from "./order.js";

/** A quote: the provider's one price for an order, in msat, payable by zap until `expiration`. */
export interface Quote {
  /** The order's id (`e`). */
  readonly order: string;
  /** Positive, at most {@link MAX_ZAP_MSAT} (SNP-06 step 1: the most one zap carries). */
  readonly amountMsat: bigint;
  /** Unix seconds. */
  readonly expiration: number;
}

/** The quote rumor's template: tags `e`, `amount`, `expiration`. Throws when it would not pass {@link parseQuote}. */
export function quoteTemplate(q: Quote, createdAt: number): EventTemplate {
  const tags: Tag[] = [["e", q.order], ["amount", q.amountMsat.toString()], ["expiration", String(q.expiration)]];
  const t = { kind: KIND_QUOTE, created_at: createdAt, tags, content: "" };
  if (!parseQuote(t)) throw new TypeError("invalid quote");
  return t;
}

/** Reads a `kind:1725` rumor: exactly one `e` (64 lowercase hex), one `amount` (a positive decimal of msat without leading zeros, at most {@link MAX_ZAP_MSAT}: a quote no zap can pay is not valid, P3R14-COR-01) and one valid `expiration`; else `undefined`. */
export function parseQuote(r: { kind: number; tags: Tag[] }): Quote | undefined {
  if (r.kind !== KIND_QUOTE || createdAtOutOfRange(r)) return undefined;
  const e = oneValue(r.tags, "e");
  const amount = oneValue(r.tags, "amount");
  const expiration = rumorExpiration(r);
  if (e === undefined || !isLowerHexOf(e, 32) || amount === undefined || !isPositiveDecimal(amount) || expiration === undefined) return undefined;
  const amountMsat = BigInt(amount); // isPositiveDecimal: at most 20 digits
  return amountMsat > MAX_ZAP_MSAT ? undefined : { order: e, amountMsat, expiration };
}

/** Why a customer does not pay a quote, in the order it checks (SNP-06 §Paying, step 2). */
export type QuoteRefusal =
  /** Another author than the order's provider, another kind, or naming another order. */
  | "not-for-order"
  /** Not a valid quote rumor. */
  | "invalid"
  /** A quote was already paid for this order, or it is taken. */
  | "paid-before"
  /** Within the margin of, or past, its expiration. */
  | "expiring"
  /** Priced in a unit other than `sat` or `msat`. */
  | "unit"
  /** More than the announced cap. */
  | "over-cap"
  /** The terms price nothing and the customer set no limit: ask the user, showing the amount. */
  | "unpriced"
  /** More than the customer's own limit (a limit of 0: every quote is): ask the user. Named apart from the provider's order refusal `over-limit`. */
  | "over-own-limit";

/** What the customer checks a quote against. */
export interface QuoteCheck {
  /** The quote rumor (unwrapped, its seal author checked). */
  readonly quote: UnsignedEvent;
  /** The order it answers, and its id (the order rumor's id). */
  readonly order: Order;
  readonly orderId: string;
  /** The terms of the announcement version the order names (`e`). */
  readonly terms: Terms;
  /** Unix seconds. */
  readonly now: number;
  /** Seconds before its expiration from which a quote is not paid; default 60. */
  readonly margin?: number;
  /** Whether a quote was already paid for this order (or the order is taken). */
  readonly paidBefore: boolean;
  /** The most the customer pays for this quote, in msat, set before it ordered; absent: none set; 0: a limit no quote meets (never paid automatically). */
  readonly maxMsat?: bigint;
}

/**
 * Whether to pay a quote (SNP-06 §Paying, step 2): from the order's provider and naming the order; a valid quote; no
 * quote paid for the order before; not within `margin` seconds of its expiration or past it; and, when the terms
 * price the order's algorithm, a price in `sat` or `msat` and an amount of at most the cap; and at most `maxMsat`, the
 * limit the customer set before ordering. A quote whose terms price nothing is never paid without that limit
 * (`unpriced`): its amount is the provider's word alone, so the UI asks the user, showing the amount; one above the
 * limit is `over-own-limit` (a limit of 0 refuses every quote). A quote to pay is paid by
 * zap ({@link orderZap}). Throws {@link TermsVersionError} for
 * terms of another version than the order names ({@link termsForOrder}).
 */
export function checkQuote(c: QuoteCheck): { pay: true; quote: Quote } | { pay: false; reason: QuoteRefusal } {
  if (!termsForOrder(c.terms, c.order)) throw new TermsVersionError(c.terms, c.order);
  const no = (reason: QuoteRefusal) => ({ pay: false as const, reason });
  const r = c.quote;
  if (r.kind !== KIND_QUOTE || r.pubkey !== orderProvider(c.order) || oneValue(r.tags, "e") !== c.orderId) return no("not-for-order");
  const q = parseQuote(r);
  if (!q) return no("invalid");
  if (c.paidBefore) return no("paid-before");
  if (c.now + (c.margin ?? 60) >= q.expiration) return no("expiring");
  const msat = q.amountMsat;
  const cap = orderCap(c.terms, c.order);
  if (cap) {
    if (cap.unit !== "sat" && cap.unit !== "msat") return no("unit");
    if (msat > (cap.unit === "sat" ? cap.amount * 1000n : cap.amount)) return no("over-cap");
  }
  const limited = c.maxMsat !== undefined;
  if (!cap && !limited) return no("unpriced");
  if (limited && msat > c.maxMsat!) return no("over-own-limit");
  return { pay: true, quote: q };
}
