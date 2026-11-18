/**
 * SNP-05 §Zaps: every Sharenote payment is a NIP-57 zap. A zap request has one canonical serialization, whose SHA-256
 * is the description hash its invoice must carry; a payer pays only an invoice that matches the request exactly
 * ({@link checkInvoice}); a payee counts a payment only once its own wallet confirms it ({@link received}). A zap
 * receipt (`kind:9735`) is never proof.
 *
 * @module
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { isLowerHexOf, isPositiveDecimal, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, isWssUrl, verifyEvent } from "../nostr.js";
import { LIGHTNING, MAX_RELAYS, type Pay, validRelays } from "../snp03/index.js";

/** The NIP-57 zap request kind. */
export const KIND_ZAP_REQUEST = 9734;
/** The most relays a payer adds after the ones the payee announced. */
export const MAX_PAYER_RELAYS = 8;
/** The most values a zap request's `relays` tag carries: the payee's (at most 8) and the payer's. */
export const MAX_ZAP_RELAYS = MAX_RELAYS + MAX_PAYER_RELAYS;

/** Why a zap request is not counted, or an invoice not paid. */
export type ZapRefusal =
  | "not a validly signed kind:9734"
  | "created-at-range"
  | "not exactly one p, a 64 lowercase hex key"
  | "not exactly one amount, a positive number of msat"
  | "relays tag missing or out of bounds"
  | "no canonical serialization"
  | "invoice amount is not the zap request's amount"
  | "amount outside the server's minSendable and maxSendable"
  | "invoice description hash is not the SHA-256 of the canonical serialization"
  | "invoice on another network"
  | "the LNURL-pay server does not answer allowsNostr with a nostrPubkey"
  | "a settled payment without its payment hash"
  | "received amount missing or below the invoice amount";

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function escape(s: string): string {
  let out = "";
  for (const ch of s) {
    switch (ch) {
      case "\\":
        out += "\\\\";
        break;
      case '"':
        out += '\\"';
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      default:
        out += ch;
    }
  }
  return out;
}

/**
 * The one serialization of a zap request (SNP-05 §Zaps): one JSON object with its keys in the order id, pubkey,
 * created_at, kind, tags, content, sig; no whitespace; numbers in decimal; every string with exactly NIP-01's escapes
 * (\n \" \\ \r \t \b \f) and every other character as itself, in UTF-8. `undefined` for a request holding a character
 * below U+0020 other than those, or text that is not valid Unicode: it has none, and is never paid.
 */
export function canonicalZapRequest(e: Pick<NostrEvent, "id" | "pubkey" | "created_at" | "kind" | "tags" | "content" | "sig">): string | undefined {
  const strs = [e.id, e.pubkey, e.content, e.sig, ...e.tags.flat()];
  for (const s of strs) {
    if (typeof s !== "string" || LONE_SURROGATE.test(s)) return undefined;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c < 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09 && c !== 0x08 && c !== 0x0c) return undefined;
    }
  }
  const q = (s: string) => `"${escape(s)}"`;
  const tags = `[${e.tags.map((t) => `[${t.map(q).join(",")}]`).join(",")}]`;
  return `{"id":${q(e.id)},"pubkey":${q(e.pubkey)},"created_at":${e.created_at},"kind":${e.kind},"tags":${tags},"content":${q(e.content)},"sig":${q(e.sig)}}`;
}

/** The SHA-256 of the canonical serialization, 64 lowercase hex: the description hash the invoice must carry. */
export function descriptionHash(e: Parameters<typeof canonicalZapRequest>[0]): string | undefined {
  const c = canonicalZapRequest(e);
  return c === undefined ? undefined : toHex(sha256(new TextEncoder().encode(c)));
}

/** What a zap request carries for a Sharenote payment. */
export interface ZapRequest {
  /**
   * The key that signed the zap request (set by {@link parseZapRequest}; ignored when building one). Any key may sign
   * a zap request that pays an order or access; a payout's is the issuer's (SNP-05 §Settling).
   */
  readonly signer?: string;
  /**
   * The zap request's event id (set by {@link parseZapRequest}; ignored when building one): with `createdAt` it orders
   * a payee's payout zaps (`zapBefore`, P3F6-4).
   */
  readonly id?: string;
  /** The payee's key (for a bare Lightning address, its server's nostrPubkey). */
  readonly payee: string;
  readonly amountMsat: bigint;
  /** The payee's announced relays, then at most 8 of the payer's. */
  readonly relays: readonly string[];
  /** The tags of what it pays for (settles, an order's e, access). */
  readonly tags: readonly Tag[];
  readonly content: string;
  readonly createdAt: number;
}

/**
 * The `relays` values of a zap request: the payee's announced relays (at most 8, each wss), then at most 8 of the
 * payer's own not already listed. `undefined` when either list is out of bounds.
 */
export function zapRelays(payee: readonly string[], payer: readonly string[]): string[] | undefined {
  if (!validRelays(payee)) return undefined;
  const out = [...payee];
  let added = 0;
  for (const r of payer) {
    if (!isWssUrl(r)) return undefined;
    if (out.includes(r)) continue;
    if (added === MAX_PAYER_RELAYS) return undefined;
    out.push(r);
    added++;
  }
  return out;
}

/** The unsigned `kind:9734`: tags p, amount, relays, then `z.tags`. Any key may sign it. */
export function zapRequestTemplate(z: ZapRequest): EventTemplate {
  return {
    kind: KIND_ZAP_REQUEST,
    created_at: z.createdAt,
    tags: [["p", z.payee], ["amount", z.amountMsat.toString()], ["relays", ...z.relays], ...z.tags.map((t) => [...t])],
    content: z.content,
  };
}

/**
 * Reads a zap request as a Sharenote payee counts it: a `kind:9734` with a valid id and signature (any key may
 * sign), exactly one `p` (64 lowercase hex), exactly one `amount` (a positive decimal without leading zeros,
 * unbounded), one `relays` tag of 1 to {@link MAX_ZAP_RELAYS} wss values, and a canonical serialization.
 */
export function parseZapRequest(e: unknown): { ok: true; zap: ZapRequest } | { ok: false; reason: ZapRefusal } {
  const no = (reason: ZapRefusal) => ({ ok: false as const, reason });
  if ((e as { kind?: unknown } | null)?.kind === KIND_ZAP_REQUEST && createdAtOutOfRange(e)) return no("created-at-range");
  if (!verifyEvent(e) || e.kind !== KIND_ZAP_REQUEST) return no("not a validly signed kind:9734");
  const named = (n: string) => e.tags.filter((t) => t[0] === n);
  const ps = named("p");
  if (ps.length !== 1 || ps[0]!.length < 2 || !isLowerHexOf(ps[0]![1]!, 32)) return no("not exactly one p, a 64 lowercase hex key");
  const as = named("amount");
  if (as.length !== 1 || as[0]!.length < 2 || !isPositiveDecimal(as[0]![1]!)) return no("not exactly one amount, a positive number of msat");
  const rs = named("relays");
  if (rs.length !== 1 || rs[0]!.length < 2 || rs[0]!.length - 1 > MAX_ZAP_RELAYS || !rs[0]!.slice(1).every(isWssUrl)) return no("relays tag missing or out of bounds");
  if (canonicalZapRequest(e) === undefined) return no("no canonical serialization");
  return {
    ok: true,
    zap: {
      signer: e.pubkey,
      id: e.id,
      payee: ps[0]![1]!,
      amountMsat: BigInt(as[0]![1]!),
      relays: rs[0]!.slice(1),
      tags: e.tags.filter((t) => t[0] !== "p" && t[0] !== "amount" && t[0] !== "relays").map((t) => [...t]),
      content: e.content,
      createdAt: e.created_at,
    },
  };
}

/** What a payee's LNURL-pay server answered (LUD-06, NIP-57). */
export interface LnurlPay {
  readonly minSendable?: bigint;
  readonly maxSendable?: bigint;
  readonly allowsNostr: boolean;
  readonly nostrPubkey: string;
}

/** Whether a server may be paid by zap: it answers allowsNostr true and a nostrPubkey (64 lowercase hex). */
export function zappable(s: LnurlPay): boolean {
  return s.allowsNostr === true && isLowerHexOf(s.nostrPubkey, 32);
}

/** What a payer reads from the invoice the server returned. */
export interface InvoiceFacts {
  /** In msat; absent when the invoice has none. */
  readonly amountMsat?: bigint;
  /** 64 lowercase hex. */
  readonly descriptionHash: string;
  /** The BOLT11 prefix: lnbc, lntb, lnbcrt, … */
  readonly network: string;
}

/**
 * The payer's check before paying the invoice returned for zap request `zr` (SNP-05 §Zaps, Paying): the server
 * zappable, the invoice's amount exactly the request's and within minSendable and maxSendable, its description hash
 * the SHA-256 of the canonical serialization, its network the payer's. `undefined` means pay; anything else: the payer
 * MUST NOT pay.
 */
export function checkInvoice(zr: unknown, server: LnurlPay, inv: InvoiceFacts, network: string): ZapRefusal | undefined {
  const z = parseZapRequest(zr);
  if (!z.ok) return z.reason;
  if (!zappable(server)) return "the LNURL-pay server does not answer allowsNostr with a nostrPubkey";
  if (inv.amountMsat !== z.zap.amountMsat) return "invoice amount is not the zap request's amount";
  if (server.minSendable === undefined || server.maxSendable === undefined || z.zap.amountMsat < server.minSendable || z.zap.amountMsat > server.maxSendable)
    return "amount outside the server's minSendable and maxSendable";
  if (descriptionHash(zr as NostrEvent) !== inv.descriptionHash) return "invoice description hash is not the SHA-256 of the canonical serialization";
  if (inv.network === "" || inv.network !== network) return "invoice on another network";
  return undefined;
}

/**
 * What the payee's own wallet confirms of an incoming payment: `paymentHash` settled, for an invoice of `amountMsat`
 * with `descriptionHash`, at `settledAt`. The payment hash is the payment's identity everywhere: the same hash seen
 * again — a re-delivered notification, a lookup after a restart — is the same payment and changes nothing; a second
 * payment is one with another hash, even for the same zap request.
 */
export interface Settled {
  /** 64 lowercase hex, not all zero; anything else is a payment without its hash, which never counts. */
  readonly paymentHash: string;
  /** The invoice's amount. */
  readonly amountMsat: bigint;
  /** What the wallet received for it: at least `amountMsat` (a payer may overpay an invoice); less, or none, never counts. */
  readonly receivedMsat: bigint;
  /** 64 lowercase hex. */
  readonly descriptionHash: string;
  /** Unix seconds. */
  readonly settledAt: number;
}

/**
 * Whether a settled payment counts as received for zap request `zr` (SNP-05 §Zaps, Received): a payment hash, the
 * request validly signed with exactly one amount equal to the invoice's, at least that much received, and the
 * invoice's description hash the SHA-256 of its canonical serialization. A zap receipt (kind:9735) is never proof;
 * only the payee's wallet confirms a payment. Returns the parsed request and the excess — what the payer sent above
 * the request's amount: the payment counts at the amount, and the payee holds the excess for refund under the same
 * payment hash — or why not.
 */
export function received(zr: unknown, s: Settled): { ok: true; zap: ZapRequest; excessMsat: bigint } | { ok: false; reason: ZapRefusal } {
  if (!isPaymentHash(s.paymentHash)) return { ok: false, reason: "a settled payment without its payment hash" };
  const z = parseZapRequest(zr);
  if (!z.ok) return z;
  if (s.amountMsat !== z.zap.amountMsat) return { ok: false, reason: "invoice amount is not the zap request's amount" };
  if (typeof s.receivedMsat !== "bigint" || s.receivedMsat < s.amountMsat) return { ok: false, reason: "received amount missing or below the invoice amount" };
  if (descriptionHash(zr as NostrEvent) !== s.descriptionHash) return { ok: false, reason: "invoice description hash is not the SHA-256 of the canonical serialization" };
  return { ...z, excessMsat: s.receivedMsat - s.amountMsat };
}

/** Whether `h` is a payment hash a wallet reported: 64 lowercase hex, not all zero (the zero hash is none). */
export function isPaymentHash(h: unknown): h is string {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h) && /[^0]/.test(h);
}

/**
 * Where a payout to `payee` is paid (SNP-05 §Zaps, Paying): the first lightning destination of its lightning Pay
 * announcement (signed by the payee) whose server `isZappable` reports usable; `undefined` when none — the amount is
 * held, still owed.
 */
export function payoutDestination(payee: string, pay: (Pay & { readonly event: NostrEvent }) | undefined, isZappable: (destination: string) => boolean): string | undefined {
  if (!pay || pay.event.pubkey !== payee || pay.d !== LIGHTNING) return undefined;
  return pay.pay.find((d) => d.method === LIGHTNING && isZappable(d.destination))?.destination;
}
