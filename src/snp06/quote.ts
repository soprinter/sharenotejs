/**
 * SNP-06 quotes: the `kind:1725` rumor — build and parse — and the customer's checks before paying it (§Paying).
 *
 * @module
 */
import { isLowerHexOf } from "../bytes.js";
import { type EventTemplate, type Tag, type UnsignedEvent } from "../nostr.js";
import { hrpAmountMsat, invoiceHrp } from "../snp05/index.js";
import { KIND_QUOTE, type Order, type Terms, oneValue, orderCap, orderProvider, rumorExpiration } from "./order.js";

/** A quote: the provider's one BOLT11 invoice for an order, payable until `expiration`. */
export interface Quote {
  /** The order's id (`e`). */
  readonly order: string;
  readonly invoice: string;
  /** Unix seconds; at most the invoice's own expiry. */
  readonly expiration: number;
}

/** The quote rumor's template: tags `e`, `invoice`, `expiration`. Throws when it would not pass {@link parseQuote}. */
export function quoteTemplate(q: Quote, createdAt: number): EventTemplate {
  const tags: Tag[] = [["e", q.order], ["invoice", q.invoice], ["expiration", String(q.expiration)]];
  const t = { kind: KIND_QUOTE, created_at: createdAt, tags, content: "" };
  if (!parseQuote(t)) throw new TypeError("invalid quote");
  return t;
}

/** Reads a `kind:1725` rumor: exactly one `e` (64 lowercase hex), one non-empty `invoice` and one valid `expiration`; else `undefined`. */
export function parseQuote(r: { kind: number; tags: Tag[] }): Quote | undefined {
  if (r.kind !== KIND_QUOTE) return undefined;
  const e = oneValue(r.tags, "e");
  const invoice = oneValue(r.tags, "invoice");
  const expiration = rumorExpiration(r);
  if (e === undefined || !isLowerHexOf(e, 32) || !invoice || expiration === undefined) return undefined;
  return { order: e, invoice, expiration };
}

/**
 * A BOLT11 invoice's amount in millisatoshi, read from its human-readable part, on `network` given as its BOLT11
 * prefix (`lnbc`, `lntb`, `lntbs`, `lnbcrt`); `undefined` with no amount, on another network, not a whole msat, or
 * mixed case.
 */
export function invoiceMsat(invoice: string, network: string): bigint | undefined {
  const hrp = invoiceHrp(invoice);
  if (hrp === undefined || !network.startsWith("ln")) return undefined;
  return hrpAmountMsat(hrp, network.slice(2));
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
  /** No amount, another network, or malformed. */
  | "invoice"
  /** Priced in a unit other than `sat` or `msat`. */
  | "unit"
  /** More than the announced cap. */
  | "over-cap";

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
  /** The network the customer pays on, as a BOLT11 prefix: `lnbc`, `lntb`, `lntbs`, `lnbcrt`. */
  readonly network: string;
  /** Seconds before its expiration from which a quote is not paid; default 60. */
  readonly margin?: number;
  /** Whether a quote was already paid for this order (or the order is taken). */
  readonly paidBefore: boolean;
}

/**
 * Whether to pay a quote (SNP-06 §Paying, step 2): from the order's provider and naming the order; a valid quote; no
 * quote paid for the order before; not within `margin` seconds of its expiration or past it; an invoice with an
 * amount on `network`; and, when the terms price the order's algorithm, a price in `sat` or `msat` and an amount of
 * at most the cap. The amount is read from the invoice's human-readable part.
 */
export function checkQuote(c: QuoteCheck): { pay: true; quote: Quote } | { pay: false; reason: QuoteRefusal } {
  const no = (reason: QuoteRefusal) => ({ pay: false as const, reason });
  const r = c.quote;
  if (r.kind !== KIND_QUOTE || r.pubkey !== orderProvider(c.order) || oneValue(r.tags, "e") !== c.orderId) return no("not-for-order");
  const q = parseQuote(r);
  if (!q) return no("invalid");
  if (c.paidBefore) return no("paid-before");
  if (c.now + (c.margin ?? 60) >= q.expiration) return no("expiring");
  const msat = invoiceMsat(q.invoice, c.network);
  if (msat === undefined) return no("invoice");
  const cap = orderCap(c.terms, c.order);
  if (cap) {
    if (cap.unit !== "sat" && cap.unit !== "msat") return no("unit");
    if (msat > (cap.unit === "sat" ? cap.amount * 1000n : cap.amount)) return no("over-cap");
  }
  return { pay: true, quote: q };
}
