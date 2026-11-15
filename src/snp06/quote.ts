/**
 * SNP-06 quotes: the `kind:1725` rumor — build and parse — and the customer's checks before paying it (§Paying).
 *
 * @module
 */
import { isLowerHexOf } from "../bytes.js";
import { type EventTemplate, type Tag, type UnsignedEvent } from "../nostr.js";
import { hrpAmountMsat, invoiceHrp } from "../snp05/index.js";
import { KIND_QUOTE, type Order, type Terms, TermsVersionError, oneValue, orderCap, orderProvider, rumorExpiration, termsForOrder } from "./order.js";

/** A quote: the provider's one BOLT11 invoice for an order, payable until `expiration`. */
export interface Quote {
  /** The order's id (`e`). */
  readonly order: string;
  readonly invoice: string;
  /** Unix seconds; the invoice's own expiry is at most this. */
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

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
/** BOLT11 words: a 7-word timestamp, tagged fields, a 104-word signature. */
const TIMESTAMP_WORDS = 7;
const SIGNATURE_WORDS = 104;
/** The `x` (expiry) field type, and the expiry without one, seconds. */
const FIELD_X = 6;
const DEFAULT_EXPIRY = 3600;

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ GEN[i]!) >>> 0;
  }
  return chk;
}

function wordsValue(ws: readonly number[]): bigint {
  let v = 0n;
  for (const w of ws) v = (v << 5n) | BigInt(w);
  return v;
}

/**
 * A BOLT11 invoice's own expiry, Unix seconds (SNP-06 §Paying, step 1): its `timestamp` plus its first `x` field,
 * 3600 seconds without one. `undefined` when it is not in form — mixed case, no separator, a bech32 checksum that
 * fails, a data part shorter than the timestamp and the 104-word signature, or a tagged field overrunning the
 * signature — or when the expiry is above 2^53 − 1. The signature itself is the wallet's and is not checked.
 */
export function invoiceExpiry(invoice: string): number | undefined {
  const s = invoice.toUpperCase() === invoice ? invoice.toLowerCase() : invoice;
  if (s.toLowerCase() !== s) return undefined;
  const sep = s.lastIndexOf("1");
  if (sep < 1) return undefined;
  const hrp = s.slice(0, sep);
  const words: number[] = [];
  for (const c of s.slice(sep + 1)) {
    const w = BECH32.indexOf(c);
    if (w < 0) return undefined;
    words.push(w);
  }
  if (words.length < TIMESTAMP_WORDS + SIGNATURE_WORDS + 6) return undefined;
  const expand = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  if (polymod([...expand, ...words]) !== 1) return undefined;
  const data = words.slice(0, -6);
  const end = data.length - SIGNATURE_WORDS;
  let x: bigint | undefined;
  for (let i = TIMESTAMP_WORDS; i < end; ) {
    if (i + 3 > end) return undefined;
    const n = data[i + 1]! * 32 + data[i + 2]!;
    if (i + 3 + n > end) return undefined;
    if (data[i] === FIELD_X && x === undefined) x = wordsValue(data.slice(i + 3, i + 3 + n));
    i += 3 + n;
  }
  const at = wordsValue(data.slice(0, TIMESTAMP_WORDS)) + (x ?? BigInt(DEFAULT_EXPIRY));
  return at <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(at) : undefined;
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
  /** No amount, another network, not BOLT11 in form, or expiring after the quote. */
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
 * amount on `network`, in form and expiring no later than the quote ({@link invoiceExpiry}); and, when the terms price the order's algorithm, a price in `sat` or `msat` and an amount of
 * at most the cap. The amount is read from the invoice's human-readable part. Throws {@link TermsVersionError} for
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
  const msat = invoiceMsat(q.invoice, c.network);
  if (msat === undefined) return no("invoice");
  const expiry = invoiceExpiry(q.invoice);
  if (expiry === undefined || expiry > q.expiration) return no("invoice");
  const cap = orderCap(c.terms, c.order);
  if (cap) {
    if (cap.unit !== "sat" && cap.unit !== "msat") return no("unit");
    if (msat > (cap.unit === "sat" ? cap.amount * 1000n : cap.amount)) return no("over-cap");
  }
  return { pay: true, quote: q };
}
