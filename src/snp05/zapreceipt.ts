/**
 * SNP-05 §Settling (P3F9-1): a zap receipt (`kind:9735`) counts for a payout only once read in full, as NIP-57 reads
 * it ({@link readZapReceipt}), and its BOLT 11 invoice read as a reader of a paid invoice reads it
 * ({@link readBolt11}). Go builds the same reader on nmilat's `nip57.ValidateZapReceipt` / `ParseZapReceipt` and
 * `nip57/bolt11.DecodeWith` with every feature bit accepted; this port follows it rule for rule.
 *
 * @module
 */
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bech32Words, wordsToBytes } from "../bech32.js";
import { bytesToBigInt, fromHex, isLowerHexOf, toHex } from "../bytes.js";
import { type NostrEvent, eventId, isEventShape, isXOnlyHex } from "../nostr.js";
import { decodeLnurl } from "../snp03/index.js";
import type { PaidZap } from "./settles.js";
import { canonicalZapRequest, parseZapRequest } from "./zap.js";

/** The NIP-57 zap receipt kind. */
export const KIND_ZAP_RECEIPT = 9735;

/** The longest BOLT 11 invoice {@link readBolt11} reads, in characters (nmilat `bolt11.MaxLength`). */
export const MAX_BOLT11 = 7089;

/** The largest amount a zap request or an invoice carries, in msat: 2^63 − 1 (nmilat reads both as int64, P3F9P-11). */
export const MAX_ZAP_MSAT = 2n ** 63n - 1n;

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const N = secp256k1.CURVE.n;
const HRP = /^ln([a-z]+?)([0-9]*)([munp]?)$/;
const PICO: Readonly<Record<string, bigint>> = { "": 10n ** 12n, m: 10n ** 9n, u: 10n ** 6n, n: 10n ** 3n, p: 1n };
const HEX64_ANY_CASE = /^[0-9a-fA-F]{64}$/;
const ONION_HTTP = /^http:\/\/[^/?#]*\.onion(?:[:/?#]|$)/;

/** What {@link readBolt11} reads of an invoice: its amount (0 without one), its `h` (absent with a `d`) and its `p`. */
export interface Bolt11Read {
  /** In msat; 0 for an invoice without an amount. */
  readonly amountMsat: bigint;
  /** The description hash, 64 lowercase hex; absent for an invoice with a `d` field instead. */
  readonly descriptionHash?: string;
  /** The payment hash, 64 lowercase hex. */
  readonly paymentHash: string;
}

/**
 * Reads a BOLT 11 invoice as a reader of an invoice already paid reads it (SNP-05 §Settling, P3F9-1, P3F9P-4; nmilat
 * `nip57/bolt11.DecodeWith` with every feature bit accepted): at most {@link MAX_BOLT11} characters and a bech32
 * checksum; `ln`, a currency and an optional amount (a whole msat, at most 2^63 − 1, no leading zero, a multiplier
 * only after digits); exactly one `p` and one `s` (52 words), a `d` (UTF-8) or an `h` but not both, at most one each
 * of p/s/h/d/n/x/c/9, `n` 53 words of a compressed public key, `x` and `c` minimal and at most 64 bits, `9` minimal,
 * `m`, `f` and `r` in form; and the 65-byte signature over the hrp and the data, verifying against `n` with a low S,
 * or recovering a key when there is no `n`. No feature bit is ever refused: two readers knowing different features
 * must not read one paid invoice differently. `undefined` for anything else.
 */
export function readBolt11(inv: string): Bolt11Read | undefined {
  if (typeof inv !== "string" || inv.length > MAX_BOLT11) return undefined;
  const r = bech32Words(inv, MAX_BOLT11);
  if (!r) return undefined;
  const m = HRP.exec(r.hrp);
  if (!m || !m[1]) return undefined;
  const digits = m[2]!;
  const mult = m[3]!;
  if (digits === "" && mult !== "") return undefined;
  let amountMsat = 0n;
  if (digits !== "") {
    if (digits[0] === "0") return undefined;
    const pico = BigInt(digits) * PICO[mult]!;
    if (pico % 10n !== 0n || pico / 10n > MAX_ZAP_MSAT) return undefined;
    amountMsat = pico / 10n;
  }
  const words = r.words;
  if (words.length < 7 + 104) return undefined;
  const data = words.slice(0, -104);
  const sigWords = words.slice(-104);
  const seen = new Map<string, number>();
  const hashes = new Map<string, string>();
  let payee: Uint8Array | undefined;
  for (let i = 7; i < data.length; ) {
    if (data.length - i < 3) return undefined;
    const letter = CHARSET[data[i]!]!;
    const n = (data[i + 1]! << 5) | data[i + 2]!;
    if (data.length - i - 3 < n) return undefined;
    const f = data.slice(i + 3, i + 3 + n);
    i += 3 + n;
    if ("pshdnxc9".includes(letter)) {
      const k = (seen.get(letter) ?? 0) + 1;
      if (k > 1) return undefined;
      seen.set(letter, k);
    }
    switch (letter) {
      case "p":
      case "s":
      case "h": {
        const b = f.length === 52 ? wordsToBytes(f) : undefined;
        if (!b || b.length !== 32) return undefined;
        hashes.set(letter, toHex(b));
        break;
      }
      case "d": {
        const b = wordsToBytes(f);
        if (!b) return undefined;
        try {
          new TextDecoder("utf-8", { fatal: true }).decode(b);
        } catch {
          return undefined;
        }
        break;
      }
      case "n": {
        const b = f.length === 53 ? wordsToBytes(f) : undefined;
        if (!b || b.length !== 33 || (b[0] !== 2 && b[0] !== 3)) return undefined;
        try {
          secp256k1.ProjectivePoint.fromHex(b).assertValidity();
        } catch {
          return undefined;
        }
        payee = b;
        break;
      }
      case "x":
      case "c":
        if (f.length > 13 || (f.length === 13 && f[0]! > 15) || (f.length > 0 && f[0] === 0)) return undefined;
        break;
      case "9":
        if (f.length > 0 && f[0] === 0) return undefined;
        break;
      case "m":
        if (!wordsToBytes(f)) return undefined;
        break;
      case "f":
        if (f.length === 0 || (f[0]! <= 18 && !wordsToBytes(f.slice(1)))) return undefined;
        break;
      case "r": {
        const b = wordsToBytes(f);
        if (!b || b.length === 0 || b.length % 51 !== 0) return undefined;
        break;
      }
    }
  }
  if (seen.get("p") !== 1 || seen.get("s") !== 1 || (seen.get("d") ?? 0) + (seen.get("h") ?? 0) !== 1) return undefined;
  const sig = wordsToBytes(sigWords);
  if (!sig || sig.length !== 65 || sig[64]! > 3) return undefined;
  const pre = wordsToBytes(data, true)!;
  const hrpBytes = new TextEncoder().encode(r.hrp);
  const msg = new Uint8Array(hrpBytes.length + pre.length);
  msg.set(hrpBytes);
  msg.set(pre, hrpBytes.length);
  const e = sha256(msg);
  const rr = bytesToBigInt(sig.subarray(0, 32));
  const ss = bytesToBigInt(sig.subarray(32, 64));
  if (!(rr > 0n && rr < N && ss > 0n && ss < N)) return undefined;
  try {
    if (payee) {
      if (ss > N / 2n) return undefined;
      if (!secp256k1.verify(sig.subarray(0, 64), e, payee, { lowS: true, prehash: false })) return undefined;
    } else {
      new secp256k1.Signature(rr, ss).addRecoveryBit(sig[64]!).recoverPublicKey(e).assertValidity();
    }
  } catch {
    return undefined;
  }
  const h = hashes.get("h");
  return { amountMsat, ...(h === undefined ? {} : { descriptionHash: h }), paymentHash: hashes.get("p")! };
}

/** The tags of `e` named `name`. */
function named(e: { tags: readonly (readonly string[])[] }, name: string): (readonly string[])[] {
  return e.tags.filter((t) => t.length > 0 && t[0] === name);
}

/**
 * Whether `e` is a well-shaped event whose id is its NIP-01 hash and whose signature verifies, its `created_at` any
 * whole number of seconds from 0: a receipt's `created_at` is not bounded here (JudgePayouts places one past
 * 2^53 − 1, `created-at-range`). A `number` past 2^53 − 1 is what the JSON reader made of it: an id over a rounded
 * value does not match, and the receipt does not read.
 */
function signedAnyTime(e: unknown): e is NostrEvent {
  try {
    if (typeof e !== "object" || e === null) return false;
    const ev = e as NostrEvent;
    if (!Number.isInteger(ev.created_at) || ev.created_at < 0 || !isEventShape({ ...ev, created_at: 0 })) return false;
    if (typeof ev.sig !== "string" || !isLowerHexOf(ev.sig, 64) || !isLowerHexOf(ev.id, 32) || !isLowerHexOf(ev.pubkey, 32)) return false;
    if (!isXOnlyHex(ev.pubkey) || ev.id !== eventId(ev)) return false;
    return schnorr.verify(fromHex(ev.sig), fromHex(ev.id), fromHex(ev.pubkey));
  } catch {
    return false;
  }
}

/**
 * Reads a `kind:9735` as a reader of payouts does (SNP-05 §Settling, P3F9-1), the full NIP-57 reading (Appendix E and
 * F): a valid id and signature; exactly one `p`, one `bolt11` and one `description` tag, and no `nonce` tag (NIP-13 is
 * never taken, P3F9P-3); the description a zap request a Sharenote payee counts ({@link parseZapRequest}) with no
 * `nonce` tag, written in its canonical serialization byte for byte ({@link canonicalZapRequest}, P3F9P-5: the same
 * request with its keys in another order does not read), and read as NIP-57 reads it — an `lnurl` tag, when present, a
 * bech32 LNURL to `https://` (or `http://` for an `.onion` host), at most one `e` and one `P`, each 64 hex, an amount of
 * at most 2^63 − 1 (P3F9P-11); the bolt11 an invoice {@link readBolt11} reads, its description hash the SHA-256 of the
 * description, its amount the request's; and the receipt's `p` the request's `p`. Anything else is `receipt-invalid`,
 * the only code (P3F9P-2). The receipt's `created_at` is not bounded here ({@link judgePayouts} places one past
 * 2^53 − 1, `created-at-range`). Which key may sign it, and whose zap request it carries, is the ledger's to say
 * (`Ledger.serverKey`, `Ledger.issuer`). A {@link PaidZap} comes from here: one built from the event's fields by hand
 * checks none of this.
 */
export function readZapReceipt(ev: unknown): { ok: true; paid: PaidZap } | { ok: false; reason: "receipt-invalid" } {
  const no = { ok: false as const, reason: "receipt-invalid" as const };
  if (!signedAnyTime(ev) || ev.kind !== KIND_ZAP_RECEIPT) return no;
  const p = named(ev, "p");
  const b = named(ev, "bolt11");
  const d = named(ev, "description");
  if (p.length !== 1 || b.length !== 1 || d.length !== 1 || named(ev, "nonce").length !== 0) return no;
  if (p[0]!.length < 2 || b[0]!.length < 2 || d[0]!.length < 2) return no;
  const desc = d[0]![1]!;
  let req: unknown;
  try {
    req = JSON.parse(desc);
  } catch {
    return no;
  }
  if (typeof req !== "object" || req === null || Array.isArray(req)) return no;
  const z = parseZapRequest(req);
  if (!z.ok) return no;
  const r = req as NostrEvent;
  if (named(r, "nonce").length !== 0 || canonicalZapRequest(r) !== desc) return no;
  let es = 0;
  let ps = 0;
  for (const t of r.tags) {
    if (t.length < 2) continue;
    if (t[0] === "lnurl") {
      const u = decodeLnurl(t[1]!.trim().toLowerCase());
      if (u === undefined || !(u.startsWith("https://") || ONION_HTTP.test(u))) return no;
    }
    if (t[0] === "e" || t[0] === "P") {
      if (!HEX64_ANY_CASE.test(t[1]!)) return no;
      if (t[0] === "e") es++;
      else ps++;
    }
  }
  if (es > 1 || ps > 1) return no;
  if (z.zap.amountMsat > MAX_ZAP_MSAT || p[0]![1] !== z.zap.payee) return no;
  const inv = readBolt11(b[0]![1]!);
  if (!inv || inv.descriptionHash !== toHex(sha256(new TextEncoder().encode(desc))) || inv.amountMsat !== z.zap.amountMsat) return no;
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
