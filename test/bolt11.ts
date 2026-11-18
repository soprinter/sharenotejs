// A BOLT 11 writer for the tests only (the SDK reads invoices, it never writes one): every field and the signature
// under the test's control, so each refusal of readBolt11 can be built on its own.
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { wordsToBytes } from "../src/bech32.js";
import { bigIntToBytes, fromHex } from "../src/bytes.js";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const N = secp256k1.CURVE.n;

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ GEN[i]!) >>> 0;
  }
  return chk;
}

/** Bytes as 5-bit words, zero-padded. */
export function toWords(b: Uint8Array): number[] {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const x of b) {
    acc = (acc << 8) | x;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & 31);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 31);
  return out;
}

/** bech32 of words under hrp. */
export function encodeWords(hrp: string, words: number[]): string {
  const ex: number[] = [];
  for (let i = 0; i < hrp.length; i++) ex.push(hrp.charCodeAt(i) >> 5);
  ex.push(0);
  for (let i = 0; i < hrp.length; i++) ex.push(hrp.charCodeAt(i) & 31);
  const chk = polymod([...ex, ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  let out = `${hrp}1`;
  for (const v of words) out += CHARSET[v];
  for (let i = 0; i < 6; i++) out += CHARSET[(chk >>> (5 * (5 - i))) & 31];
  return out;
}

/** One tagged field: its letter and its data words. */
export type Field = [letter: string, words: number[]];

/** A field of bytes (p, s, h, n, d, …). */
export const bytesField = (letter: string, b: Uint8Array): Field => [letter, toWords(b)];
/** A field of a number, its minimal big-endian words (x, c, 9). */
export const numField = (letter: string, n: number): Field => {
  const w: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 32)) w.unshift(v % 32);
  return [letter, w];
};

export const NODE_SK = bigIntToBytes(0x40de5n, 32);
export const NODE_PUB = secp256k1.getPublicKey(NODE_SK, true);

export interface InvoiceOptions {
  /** The hrp after "ln", the amount included; default `bc` and the amount in pico-btc. */
  readonly hrp?: string;
  readonly amountMsat?: bigint;
  readonly paymentHash: string;
  /** The `h` field (hex); absent when `description` is given instead. */
  readonly descriptionHash?: string;
  readonly description?: string;
  /** Put the node's key in an `n` field. */
  readonly withPayee?: boolean;
  /** The fields after the default ones (p, s, h|d, [n]); or `fields` replaces them all. */
  readonly extra?: Field[];
  readonly fields?: Field[];
  /** The signature as a high S (its recovery parity flipped, so it still recovers the same key). */
  readonly highS?: boolean;
  /** A recovery byte to write in place of the right one. */
  readonly recovery?: number;
  /** Sign with this key instead of the node's. */
  readonly signer?: Uint8Array;
}

/** A signed BOLT 11 invoice. */
export function invoice(o: InvoiceOptions): string {
  const hrp = `ln${o.hrp ?? `bc${o.amountMsat === undefined ? "" : `${o.amountMsat * 10n}p`}`}`;
  const fields: Field[] = o.fields ?? [
    bytesField("p", fromHex(o.paymentHash)),
    bytesField("s", new Uint8Array(32).fill(0x5e)),
    o.description !== undefined ? bytesField("d", new TextEncoder().encode(o.description)) : bytesField("h", fromHex(o.descriptionHash ?? "00".repeat(32))),
    ...(o.withPayee ? [bytesField("n", NODE_PUB)] : []),
    ...(o.extra ?? []),
  ];
  const ts = 1700000000;
  const data: number[] = [];
  for (let i = 6; i >= 0; i--) data.push(Math.floor(ts / 32 ** i) % 32);
  for (const [letter, w] of fields) data.push(CHARSET.indexOf(letter), w.length >> 5, w.length & 31, ...w);
  const hrpBytes = new TextEncoder().encode(hrp);
  const pre = wordsToBytes(data, true)!;
  const msg = new Uint8Array(hrpBytes.length + pre.length);
  msg.set(hrpBytes);
  msg.set(pre, hrpBytes.length);
  const sig = secp256k1.sign(sha256(msg), o.signer ?? NODE_SK, { lowS: true, prehash: false });
  let s = sig.s;
  let rec = sig.recovery!;
  if (o.highS) {
    s = N - s;
    rec ^= 1;
  }
  const sig65 = new Uint8Array(65);
  sig65.set(bigIntToBytes(sig.r, 32));
  sig65.set(bigIntToBytes(s, 32), 32);
  sig65[64] = o.recovery ?? rec;
  return encodeWords(hrp, [...data, ...toWords(sig65)]);
}
