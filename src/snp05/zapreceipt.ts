/**
 * SNP-05 §Settling (P3F9-1, P3F10): a zap receipt (`kind:9735`) counts for a payout only once read in full
 * ({@link readZapReceipt}), and of its `bolt11` a reader takes only the amount and the payment hash, by SNP-05's own
 * grammar ({@link readBolt11}, P3F10-2). No path depends on a library's bolt11 decoder (P3F11-6): Go builds the same
 * reader on nmilat's `nip57.ParseZapReceipt` (which never decodes a bolt11) with its `snp05.ReadBolt11`; a differential fuzz (go-sharenote `scripts/parity/fuzz-receipts.sh`)
 * pins that both read every receipt alike.
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bech32Words } from "../bech32.js";
import { fromHex, isDecimalN, isLowerHexOf, toHex } from "../bytes.js";
import { type NostrEvent, eventId, isEventShape, isXOnlyHex, readEvent } from "../nostr.js";
import type { PaidZap } from "./settles.js";
import { canonicalZapRequest, parseZapRequest } from "./zap.js";

/** The NIP-57 zap receipt kind. */
export const KIND_ZAP_RECEIPT = 9735;

/** The most characters of a `bolt11` a reader reads (SNP-05 §Settling, Reading the `bolt11`). */
export const MAX_BOLT11 = 7089;

/** The largest invoice amount a reader reads: ⌊(2^63 − 1) / 10⌋ msat, so a pico amount's digits fit a signed 64-bit integer. */
export const MAX_ZAP_MSAT = 922337203685477580n;

/**
 * The most digits of a `bolt11` amount (SNP-05, P3F11-1): any longer amount without leading zeros is past
 * {@link MAX_ZAP_MSAT} under every multiplier.
 */
export const MAX_BOLT11_DIGITS = 19;

/** `ln`, a currency of one or more a–z, then nothing or digits and an optional multiplier. */
const HRP = /^ln[a-z]+(?:([0-9]+)([munp]?))?$/;
/** msat per unit of each multiplier, ×10 (so `p`, a tenth of a msat, is 1). */
const DECI_MSAT: Readonly<Record<string, bigint>> = { "": 10n ** 12n, m: 10n ** 9n, u: 10n ** 6n, n: 10n ** 3n, p: 1n };
const TIMESTAMP = 7; // words
const SIGNATURE = 104; // words
const HASH = 52; // words of a p field: 256 bits and 4 zero bits
const FIELD_P = 1; // the word of type "p"

/** What a reader takes from a receipt's `bolt11` (P3F10-2): its amount (absent for an invoice without one) and its one payment hash. */
export interface Bolt11 {
  /** In msat; absent for an invoice without an amount (which reads alone, but not in a receipt). */
  readonly amountMsat?: bigint;
  /** The payment hash, 64 lowercase hex. */
  readonly paymentHash: string;
}

/**
 * Reads a `bolt11` by SNP-05's grammar (§Settling, Reading the `bolt11`; P3F10-2), and nothing more: at most
 * {@link MAX_BOLT11} characters of lowercase bech32 — a bech32 checksum, never bech32m — split at the last `1`; the
 * human-readable part `ln`, a currency of one or more a–z, then nothing or an amount of 1 to
 * {@link MAX_BOLT11_DIGITS} digits without leading zeros (`0` alone allowed) with an optional multiplier `m`, `u`, `n` or `p` (× 10^11, 10^8, 10^5, 10^2 msat, or ÷ 10 for `p`,
 * whose digits end in 0), at most {@link MAX_ZAP_MSAT}; the data part a 7-character timestamp, tagged fields — a type
 * character, 2 length characters (big-endian) and that many data characters — ending exactly 104 characters (the
 * signature) before the checksum; exactly one field of type `p`, of 52 characters whose last 4 bits are 0: its first
 * 256 bits are the payment hash. The signature and every other field are not read. `undefined` for anything else.
 */
export function readBolt11(s: string): Bolt11 | undefined {
  if (typeof s !== "string" || /[A-Z]/.test(s)) return undefined;
  const r = bech32Words(s, MAX_BOLT11);
  if (!r) return undefined;
  const m = HRP.exec(r.hrp);
  if (!m) return undefined;
  let amountMsat: bigint | undefined;
  if (m[1] !== undefined) {
    const mult = m[2]!;
    // No leading zeros and at most 19 digits, by length before converting (P3F11-1).
    if (!isDecimalN(m[1], MAX_BOLT11_DIGITS)) return undefined;
    if (mult === "p" && !m[1].endsWith("0")) return undefined;
    amountMsat = (BigInt(m[1]) * DECI_MSAT[mult]!) / 10n;
    if (amountMsat > MAX_ZAP_MSAT) return undefined;
  }
  const w = r.words;
  if (w.length < TIMESTAMP + SIGNATURE) return undefined;
  const end = w.length - SIGNATURE;
  let p: number[] | undefined;
  for (let k = TIMESTAMP; k < end; ) {
    if (k + 3 > end) return undefined;
    const typ = w[k]!;
    const n = (w[k + 1]! << 5) | w[k + 2]!;
    k += 3;
    if (k + n > end) return undefined;
    if (typ === FIELD_P) {
      if (p !== undefined || n !== HASH) return undefined;
      p = w.slice(k, k + n);
    }
    k += n;
  }
  if (p === undefined || (p[HASH - 1]! & 0x0f) !== 0) return undefined;
  const h = new Uint8Array(32);
  let acc = 0;
  let bits = 0;
  let j = 0;
  for (const x of p) {
    acc = (acc << 5) | x;
    bits += 5;
    if (bits >= 8 && j < 32) {
      bits -= 8;
      h[j++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  return { ...(amountMsat === undefined ? {} : { amountMsat }), paymentHash: toHex(h) };
}

/**
 * The value of `e`'s one `e` tag of 2 or more elements; `undefined` for none or more than one (a shorter `e` carries
 * no value and is not counted, as NIP-57 readers skip it).
 */
function oneE(e: { tags: readonly (readonly string[])[] }): string | undefined {
  let v: string | undefined;
  let n = 0;
  for (const t of e.tags) if (t.length >= 2 && t[0] === "e") (v = t[1]), n++;
  return n === 1 ? v : undefined;
}

/** The tags of `e` named `name`. */
function named(e: { tags: readonly (readonly string[])[] }, name: string): (readonly string[])[] {
  return e.tags.filter((t) => t.length > 0 && t[0] === name);
}

/** Whether `e` is a well-shaped event, its `created_at` any whole number of seconds from 0, `id` and `pubkey` 64 and `sig` 128 lowercase hex (P3F10-3). */
function shaped(e: unknown): e is NostrEvent {
  if (typeof e !== "object" || e === null) return false;
  const ev = e as NostrEvent;
  if (!Number.isInteger(ev.created_at) || ev.created_at < 0 || !isEventShape({ ...ev, created_at: 0 })) return false;
  return typeof ev.sig === "string" && isLowerHexOf(ev.sig, 64) && isLowerHexOf(ev.id, 32) && isLowerHexOf(ev.pubkey, 32);
}

/**
 * Whether the shaped `e`'s id is its NIP-01 hash and its signature verifies. A `created_at` past 2^53 − 1 is what the
 * JSON reader made of it: an id over a rounded value does not match, and the receipt does not read.
 */
function signed(e: NostrEvent): boolean {
  try {
    return isXOnlyHex(e.pubkey) && e.id === eventId(e) && schnorr.verify(fromHex(e.sig), fromHex(e.id), fromHex(e.pubkey));
  } catch {
    return false;
  }
}

/**
 * Reads a `kind:9735` as a reader of payouts does (SNP-05 §Settling, P3F9-1, P3F10): `id` and `pubkey` 64 and `sig`
 * 128 lowercase hex (P3F10-3: `sig` is outside the id, so anyone could re-case it), a valid id and signature; exactly
 * one `p`, one `bolt11` and one `description` tag, and no `nonce` tag; the `bolt11` read by SNP-05's grammar
 * ({@link readBolt11}: its amount, which must be the request's, and its one payment hash — never its signature,
 * description hash or any other field); the description an event text the strict SNP-01 reader reads
 * ({@link readEvent}, P3F10-3) and a zap request a Sharenote payee counts ({@link parseZapRequest}), written in its
 * canonical serialization byte for byte ({@link canonicalZapRequest}), with no `nonce` and no `lnurl` tag (P3F10-1: no
 * Sharenote payer writes one), at most one `P` and exactly one `e` — of the tags of 2 or more elements, each 64 hex —
 * that the receipt copies: the receipt's own `e` tags of 2 or more elements are exactly one, its value byte-equal to
 * the request's (P3F11-3, NIP-57's copy rule, so every receipt that counts is one the `#e` filter of SNP-05/08
 * returns; an upper-case copy does not read); and the receipt's `p` the request's `p`.
 * Anything else is `receipt-invalid`, the only code. The cheap checks come first, the signatures last. The receipt's
 * `created_at` is not bounded here ({@link judgePayouts} places one past 2^53 − 1, `created-at-range`). Which key may
 * sign it, and whose zap request it carries, is the ledger's to say (`Ledger.serverKey`, `Ledger.issuer`). A
 * {@link PaidZap} comes from here: one built from the event's fields by hand checks none of this.
 */
export function readZapReceipt(ev: unknown): { ok: true; paid: PaidZap } | { ok: false; reason: "receipt-invalid" } {
  const no = { ok: false as const, reason: "receipt-invalid" as const };
  if (!shaped(ev) || ev.kind !== KIND_ZAP_RECEIPT) return no;
  const p = named(ev, "p");
  const b = named(ev, "bolt11");
  const d = named(ev, "description");
  if (p.length !== 1 || b.length !== 1 || d.length !== 1 || named(ev, "nonce").length !== 0) return no;
  if (p[0]!.length < 2 || b[0]!.length < 2 || d[0]!.length < 2) return no;
  const copied = oneE(ev);
  if (copied === undefined) return no;
  const inv = readBolt11(b[0]![1]!);
  if (!inv || inv.amountMsat === undefined) return no;
  const desc = d[0]![1]!;
  const read = readEvent(desc);
  if (!read.ok) return no;
  const r = read.event as NostrEvent;
  if (named(r, "nonce").length !== 0 || named(r, "lnurl").length !== 0) return no;
  let es = 0;
  let ps = 0;
  for (const t of r.tags) {
    if (t.length < 2 || (t[0] !== "e" && t[0] !== "P")) continue;
    if (!/^[0-9a-fA-F]{64}$/.test(t[1]!)) return no;
    if (t[0] === "e") es++;
    else ps++;
  }
  if (es !== 1 || ps > 1 || oneE(r) !== copied) return no;
  if (canonicalZapRequest(r) !== desc) return no;
  if (!signed(ev)) return no;
  const z = parseZapRequest(r);
  if (!z.ok || p[0]![1] !== z.zap.payee || inv.amountMsat !== z.zap.amountMsat) return no;
  return {
    ok: true,
    paid: {
      zap: { id: z.zap.id, createdAt: z.zap.createdAt, signer: z.zap.signer, payee: z.zap.payee, amountMsat: z.zap.amountMsat, tags: z.zap.tags },
      paymentHash: inv.paymentHash,
      receiptId: ev.id,
      receiptPubkey: ev.pubkey,
      receiptCreatedAt: ev.created_at,
    },
  };
}
