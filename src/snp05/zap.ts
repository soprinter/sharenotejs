/**
 * SNP-05 §Zaps: every Sharenote payment is a NIP-57 zap. A zap request has one canonical serialization, whose SHA-256
 * is the description hash its invoice must carry; a payer pays only an invoice that matches the request exactly
 * ({@link checkInvoice}); a payee counts a payment only once its own wallet confirms it ({@link received}). A zap
 * receipt (`kind:9735`) is never proof.
 *
 * @module
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { isLowerHexOf, parsePositiveBig, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, isWssUrl, verifyEvent } from "../nostr.js";
import { LIGHTNING, MAX_RELAYS, type Pay, validRelays } from "../snp03/index.js";
import { payoutRead } from "./settles.js";

/** The NIP-57 zap request kind. */
export const KIND_ZAP_REQUEST = 9734;
/** The most relays a payer adds after the ones the payee announced. */
export const MAX_PAYER_RELAYS = 8;
/** The most values a zap request's `relays` tag carries: the payee's (at most 8) and the payer's. */
export const MAX_ZAP_RELAYS = MAX_RELAYS + MAX_PAYER_RELAYS;

/**
 * The largest zap amount, in msat: ⌊(2^63 − 1) / 10⌋, so a pico amount's digits fit a signed 64-bit integer. It is the
 * most a `bolt11` a reader reads carries (readBolt11), and the most a zap request may ask (P3F13-1).
 */
export const MAX_ZAP_MSAT = 922337203685477580n;

/** Why a zap request is not counted, or an invoice not paid. */
export type ZapRefusal =
  | "not a validly signed kind:9734"
  | "created-at-range"
  | "not exactly one p, a 64 lowercase hex key"
  | "not exactly one amount, a positive number of msat at most 922337203685477580"
  | "relays tag missing or out of bounds"
  | "no canonical serialization"
  | "invoice amount is not the zap request's amount"
  | "amount outside the server's minSendable and maxSendable"
  | "invoice description hash is not the SHA-256 of the canonical serialization"
  | "invoice on another network"
  | "the LNURL-pay server does not answer allowsNostr with a nostrPubkey"
  | "invoice payment hash missing, or already paid or tried"
  | "a settled payment without its payment hash"
  | "received amount missing or below the invoice amount"
  | typeof PAYOUT_UNREADABLE;

/**
 * A payout zap request no reader would read the receipt of (SNP-05 §Settling, P3F11-4): the payer MUST NOT pay it,
 * and the payout is held — still owed, paid by a request that reads.
 */
export const PAYOUT_UNREADABLE = "payout-unreadable" as const;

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
   * The zap request's event id (set by {@link parseZapRequest}; ignored when building one). A payout's payments are
   * ordered by their zap receipts, never by the request (`paidBefore`, P3F7-4).
   */
  readonly id?: string;
  /**
   * Its `p`: the recipient's key (NIP-57) — a payout's payee identity, or for a bare Lightning address (an `ln:`
   * guest) its LNURL-pay server's `nostrPubkey` (P3F10-4). A reader checks a receipt's signer against the server keys
   * it learned, never against `p`.
   */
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
 * sign), exactly one `p` (64 lowercase hex), exactly one `amount` (a positive decimal without leading zeros, at most
 * {@link MAX_ZAP_MSAT}, the most a `bolt11` a reader reads carries, P3F13-1: a request past it is one whose receipt no
 * reader reads, so it is never paid nor counted), one `relays` tag of 1 to {@link MAX_ZAP_RELAYS} wss values, and a canonical serialization.
 */
export function parseZapRequest(e: unknown): { ok: true; zap: ZapRequest } | { ok: false; reason: ZapRefusal } {
  const no = (reason: ZapRefusal) => ({ ok: false as const, reason });
  if ((e as { kind?: unknown } | null)?.kind === KIND_ZAP_REQUEST && createdAtOutOfRange(e)) return no("created-at-range");
  if (!verifyEvent(e) || e.kind !== KIND_ZAP_REQUEST) return no("not a validly signed kind:9734");
  const named = (n: string) => e.tags.filter((t) => t[0] === n);
  const ps = named("p");
  if (ps.length !== 1 || ps[0]!.length < 2 || !isLowerHexOf(ps[0]![1]!, 32)) return no("not exactly one p, a 64 lowercase hex key");
  const as = named("amount");
  const amountMsat = as.length === 1 ? parsePositiveBig(as[0]![1]) : undefined; // by length before converting (P3F11-1)
  if (amountMsat === undefined || amountMsat > MAX_ZAP_MSAT) return no("not exactly one amount, a positive number of msat at most 922337203685477580");
  const rs = named("relays");
  if (rs.length !== 1 || rs[0]!.length < 2 || rs[0]!.length - 1 > MAX_ZAP_RELAYS || !rs[0]!.slice(1).every(isWssUrl)) return no("relays tag missing or out of bounds");
  if (canonicalZapRequest(e) === undefined) return no("no canonical serialization");
  return {
    ok: true,
    zap: {
      signer: e.pubkey,
      id: e.id,
      payee: ps[0]![1]!,
      amountMsat,
      relays: rs[0]!.slice(1),
      tags: e.tags.filter((t) => t.length > 0 && t[0] !== "p" && t[0] !== "amount" && t[0] !== "relays").map((t) => [...t]), // an empty tag [] names nothing (P3R12-PAR-L01)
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

/**
 * Whether a server may be paid by zap: it answers allowsNostr true and a nostrPubkey (64 lowercase hex). A server that
 * does not is never paid; neither is one whose callback fails {@link isUsableCallback}.
 */
export function zappable(s: LnurlPay): boolean {
  return s.allowsNostr === true && isLowerHexOf(s.nostrPubkey, 32);
}

const CALLBACK_HOST = /^[A-Za-z0-9.-]+$/;
const CALLBACK_IPV6 = /^[0-9A-Fa-f:.]+$/;
const CALLBACK_PORT = /^[0-9]{1,5}$/;

/**
 * Whether the payer may call the callback an LNURL-pay server answered (LUD-06) (SNP-05 §Zaps, Paying, P3F7-2; Go
 * `CheckCallback`): `https://` in lower case, then an authority — a host of letters, digits, `.` and `-`, or a
 * bracketed IPv6 address of hex digits, `:` and `.`, and an optional `:` with 1 to 5 digits —, then nothing or a `/`
 * or `?` and the rest; every character visible ASCII, no backslash, no `#`. An exact grammar, never `new URL()` (which
 * would read user info, other schemes or a backslash apart). An IP literal passes the grammar and is refused when
 * dialling (P3F7O-8): every connection to the callback, and every redirect, goes through the dial guard
 * ({@link payerFetch} of SNP-03), which reaches only public addresses and follows a redirect only to https. A callback
 * that fails either is never called, and the payout is held.
 */
export function isUsableCallback(callback: string): boolean {
  if (!callback.startsWith("https://")) return false;
  for (let i = 0; i < callback.length; i++) {
    const c = callback.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f || c === 0x5c || c === 0x23) return false;
  }
  const rest = callback.slice("https://".length);
  const k = rest.search(/[/?]/);
  const auth = k >= 0 ? rest.slice(0, k) : rest;
  let host = auth;
  let port: string | undefined;
  if (auth.startsWith("[")) {
    const e = auth.indexOf("]");
    if (e < 0) return false;
    host = auth.slice(1, e);
    const after = auth.slice(e + 1);
    if (after !== "") {
      if (after[0] !== ":") return false;
      port = after.slice(1);
    }
    if (!CALLBACK_IPV6.test(host)) return false; // also refuses an empty []
  } else {
    const c = auth.lastIndexOf(":");
    if (c >= 0) [host, port] = [auth.slice(0, c), auth.slice(c + 1)];
    if (!CALLBACK_HOST.test(host)) return false; // also refuses an empty host
  }
  return port === undefined || CALLBACK_PORT.test(port);
}

/** What a payer reads from the invoice the server returned. */
export interface InvoiceFacts {
  /** In msat; absent when the invoice has none. */
  readonly amountMsat?: bigint;
  /** 64 lowercase hex. */
  readonly descriptionHash: string;
  /** The BOLT11 prefix: lnbc, lntb, lnbcrt, … */
  readonly network: string;
  /** The invoice's payment hash: 64 lowercase hex. */
  readonly paymentHash: string;
}

/**
 * The payer's check before paying the invoice returned for zap request `zr` (SNP-05 §Zaps, Paying): the server
 * zappable, the invoice's amount exactly the request's and within
 * minSendable and maxSendable, its description hash the SHA-256 of the canonical serialization, its network the
 * payer's, and its payment hash (64 lowercase hex) one the payer never paid nor tried — `tried` reports whether the
 * payer's books hold a hash, for any zap request and any outcome (absent: none; one hash is one payment, so the payout
 * is held and retried with a fresh invoice). `undefined` means pay; anything else: the payer MUST NOT pay. A payout
 * (SNP-05 §Settling) is checked with {@link checkPayoutInvoice} instead, which also holds a request no reader counts
 * (`payout-unreadable`, P3R12-UX-L03).
 */
export function checkInvoice(zr: unknown, server: LnurlPay, inv: InvoiceFacts, network: string, tried?: (paymentHash: string) => boolean): ZapRefusal | undefined {
  const z = parseZapRequest(zr);
  if (!z.ok) return z.reason;
  return invoiceChecks(zr, z.zap, server, inv, network, tried);
}

/**
 * The value of a payout zap request's one `["e", <offer id>]` tag (elements after the 2nd ignored), 64 lowercase hex;
 * `undefined` for none, more than one, or one not in that form (a 1-element `e` counts too).
 */
export function payoutOfferOf(tags: readonly (readonly string[])[]): string | undefined {
  let out: string | undefined;
  let n = 0;
  for (const t of tags) {
    if (t[0] !== "e") continue;
    if (t.length < 2 || !isLowerHexOf(t[1]!, 32)) return undefined;
    (out = t[1]!), n++;
  }
  return n === 1 ? out : undefined;
}

/**
 * Whether every reader would count payout zap request `zr` (SNP-05 §Settling, P3F11-4, P3F12-3): `zr` read as a payee
 * counts it ({@link parseZapRequest}, whose refusal it returns as is), then read as a reader reads it,
 * {@link PAYOUT_UNREADABLE} on any failure — its receipt one a reader reads (no `lnurl` and no `nonce` tag, at most
 * one `P` tag of 2 or more elements, 64 hex) and the zap level of `judgePayouts` / `judgeLnPayouts` as far as it needs
 * no ledger ({@link payoutRead}). `undefined` when it reads. It is the payout's rule only: {@link parseZapRequest},
 * which order and access payments share (SNP-06/07, whose payers may be generic NIP-57 wallets writing `lnurl`), never
 * applies it. `payoutZap` and `lnGuestPayout` always build a request that passes.
 */
export function checkPayoutRequest(zr: unknown): ZapRefusal | undefined {
  return payoutRequest(zr).reason;
}

function payoutRequest(zr: unknown): { zap: ZapRequest; reason?: undefined } | { reason: ZapRefusal } {
  const z = parseZapRequest(zr);
  if (!z.ok) return z;
  const tags = (zr as NostrEvent).tags;
  if (tags.some((t) => t[0] === "lnurl" || t[0] === "nonce") || payoutRead(z.zap) !== undefined) return { reason: PAYOUT_UNREADABLE };
  let ps = 0;
  for (const t of tags) {
    if (t.length < 2 || t[0] !== "P") continue;
    if (++ps > 1 || !/^[0-9a-fA-F]{64}$/.test(t[1]!)) return { reason: PAYOUT_UNREADABLE };
  }
  return { zap: z.zap };
}

/**
 * {@link checkInvoice} for a payout (SNP-05 §Zaps, Paying, and §Settling): a request every reader counts
 * ({@link checkPayoutRequest}: {@link parseZapRequest}'s refusal, then {@link PAYOUT_UNREADABLE}), then every check of
 * {@link checkInvoice}. Anything but `undefined`: the payer MUST NOT pay, and the payout is held. A refusal of
 * {@link checkInvoice}'s checks is a hold at the payee's destination, shown as SNP-08 `no-pay-address`; only a request
 * the payer itself refuses — not valid by SNP-05 §Zaps ({@link parseZapRequest}'s refusals) or
 * {@link PAYOUT_UNREADABLE} — carries no flag (P3F13-2, P3R14-COR-03).
 */
export function checkPayoutInvoice(zr: unknown, server: LnurlPay, inv: InvoiceFacts, network: string, tried?: (paymentHash: string) => boolean): ZapRefusal | undefined {
  const z = payoutRequest(zr);
  if (z.reason !== undefined) return z.reason;
  return invoiceChecks(zr, z.zap, server, inv, network, tried);
}

function invoiceChecks(zr: unknown, z: ZapRequest, server: LnurlPay, inv: InvoiceFacts, network: string, tried?: (paymentHash: string) => boolean): ZapRefusal | undefined {
  if (!zappable(server)) return "the LNURL-pay server does not answer allowsNostr with a nostrPubkey";
  if (inv.amountMsat !== z.amountMsat) return "invoice amount is not the zap request's amount";
  if (server.minSendable === undefined || server.maxSendable === undefined || z.amountMsat < server.minSendable || z.amountMsat > server.maxSendable)
    return "amount outside the server's minSendable and maxSendable";
  if (descriptionHash(zr as NostrEvent) !== inv.descriptionHash) return "invoice description hash is not the SHA-256 of the canonical serialization";
  if (inv.network === "" || inv.network !== network) return "invoice on another network";
  if (typeof inv.paymentHash !== "string" || !isLowerHexOf(inv.paymentHash, 32) || (tried !== undefined && tried(inv.paymentHash))) return "invoice payment hash missing, or already paid or tried";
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
 * Where a payout to `payee` is paid (SNP-05 §Zaps, Paying, P3F11-5): the first pay destination of method lightning of
 * its Pay announcement version (signed by the payee's key; its `d` is lightning, the only one snp03 `parsePay` reads,
 * P3F13-3), and only that one — never a later one when it does not answer, so a reader learns the one server key of
 * each version it holds, the one the payer used; a reader that never saw a version never learns its key, and counts
 * no payout paid by it (P3R13-MON-03). `undefined` when the payee has no such announcement or it has no lightning
 * destination. When that destination's server is not zappable, or its callback or the invoice it answers fails any
 * other check of Paying ({@link checkPayoutInvoice}), the payout is held as well (SNP-08 `no-pay-address`, P3F13-2):
 * still owed, paid once its destination answers a usable invoice — its announcement, its address or its server fixed
 * (P3R14-UX-L03). A Lightning-address destination is lower case as written (snp03 `parsePay` refuses upper case; a
 * mining `ln:` value is lowercased, a Pay destination never is, SNPS-0036). `pay` is the payee's current valid version, parsed by snp03
 * `parsePay` (SNP-03: the newest version at the address, not expired, not withdrawn — snp03 resolves it), which this
 * function does not check (P3R12-COR-03); an older, expired or withdrawn one is never paid by, so pass `undefined` and
 * the payout is held.
 */
export function payoutDestination(payee: string, pay: (Pay & { readonly event: NostrEvent }) | undefined): string | undefined {
  if (!pay || pay.event.pubkey !== payee) return undefined;
  return pay.pay.find((d) => d.method === LIGHTNING)?.destination;
}
