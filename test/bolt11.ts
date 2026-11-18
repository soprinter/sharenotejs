// A bolt11 writer for the tests only (the SDK reads invoices, it never writes one): every field under the test's
// control, so each rule of SNP-05's grammar (readBolt11, P3F10-2) can be built on its own. The signature is 104 words
// of the test's choice: no reader reads it.

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
/** The bech32m checksum constant (BIP-350): a checksum under it does not read. */
export const BECH32M = 0x2bc830a3;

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

/** bech32 (or, with `constant`, bech32m) of words under hrp. */
export function encodeWords(hrp: string, words: number[], constant = 1): string {
  const ex: number[] = [];
  for (let i = 0; i < hrp.length; i++) ex.push(hrp.charCodeAt(i) >> 5);
  ex.push(0);
  for (let i = 0; i < hrp.length; i++) ex.push(hrp.charCodeAt(i) & 31);
  const chk = (polymod([...ex, ...words, 0, 0, 0, 0, 0, 0]) ^ constant) >>> 0;
  let out = `${hrp}1`;
  for (const v of words) out += CHARSET[v];
  for (let i = 0; i < 6; i++) out += CHARSET[(chk >>> (5 * (5 - i))) & 31];
  return out;
}

/** One tagged field: its type character and its data words. */
export type Field = [letter: string, words: number[]];

/** A field of bytes (p, s, h, n, d, …). */
export const bytesField = (letter: string, b: Uint8Array): Field => [letter, toWords(b)];

export interface InvoiceOptions {
  /** The hrp after "ln", the amount included; default `bc` and the amount in pico-btc. */
  readonly hrp?: string;
  readonly amountMsat?: bigint;
  readonly paymentHash: string;
  /** An `h` field (hex); a `d` field when `description` is given instead. */
  readonly descriptionHash?: string;
  readonly description?: string;
  /** The fields after the default ones (p, s, h|d); or `fields` replaces them all. */
  readonly extra?: Field[];
  readonly fields?: Field[];
  /** Words after the fields, before the signature (none by default). */
  readonly tail?: number[];
  /** The checksum constant: 1 (bech32, the default) or {@link BECH32M}. */
  readonly constant?: number;
}

/** A bolt11 invoice. */
export function invoice(o: InvoiceOptions): string {
  const hrp = `ln${o.hrp ?? `bc${o.amountMsat === undefined ? "" : `${o.amountMsat * 10n}p`}`}`;
  const fields: Field[] = o.fields ?? [
    bytesField("p", Buffer.from(o.paymentHash, "hex")),
    bytesField("s", new Uint8Array(32).fill(0x5e)),
    o.description !== undefined ? bytesField("d", new TextEncoder().encode(o.description)) : bytesField("h", Buffer.from(o.descriptionHash ?? "00".repeat(32), "hex")),
    ...(o.extra ?? []),
  ];
  const ts = 1700000000;
  const data: number[] = [];
  for (let i = 6; i >= 0; i--) data.push(Math.floor(ts / 32 ** i) % 32);
  for (const [letter, w] of fields) data.push(CHARSET.indexOf(letter), w.length >> 5, w.length & 31, ...w);
  return encodeWords(hrp, [...data, ...(o.tail ?? []), ...Array<number>(104).fill(7)], o.constant ?? 1);
}
