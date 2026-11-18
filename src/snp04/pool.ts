/**
 * SNP-04 §Username, `pool-username`: what a pool miner would type as its username — a `<user>.<worker>` or a coin
 * address of any chain — refused so the miner is pointed to its npub, NIP-05 name or `ln:` address.
 *
 * @module
 */
import { sha256d } from "../snp01/record.js";

/**
 * Whether a row-4 `<identity>` looks like a pool's username: any `.` (a `<user>.<worker>`), or a coin address —
 * base58check decoding to 25 bytes (a version byte, 20 bytes and a valid 4-byte checksum), or bech32 / bech32m with a
 * valid checksum (BIP173, BIP350; any human-readable part). The checksums make a rig name that matches by chance
 * practically impossible.
 */
export function looksLikePoolUsername(s: string): boolean {
  return s.includes(".") || isBase58Address(s) || isBech32(s);
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const utf8 = new TextEncoder();

/** 25 to 35 base58 characters decoding to exactly 25 bytes whose last 4 are the first 4 of the SHA-256d of the first 21. */
export function isBase58Address(s: string): boolean {
  const b = utf8.encode(s);
  if (b.length < 25 || b.length > 35) return false;
  let n = 0n;
  for (const c of b) {
    const d = BASE58.indexOf(String.fromCharCode(c));
    if (c > 0x7f || d < 0) return false;
    n = n * 58n + BigInt(d);
  }
  let zeros = 0;
  while (zeros < b.length && b[zeros] === 0x31) zeros++;
  const body: number[] = [];
  for (let x = n; x > 0n; x >>= 8n) body.unshift(Number(x & 0xffn));
  if (zeros + body.length !== 25) return false;
  const out = Uint8Array.from([...new Array<number>(zeros).fill(0), ...body]);
  const sum = sha256d(out.subarray(0, 21));
  return sum[0] === out[21] && sum[1] === out[22] && sum[2] === out[23] && sum[3] === out[24];
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/**
 * At most 90 bytes, ASCII only (checked before any case mapping), not mixed case, a human-readable part of 1 or more characters 33–126 before the last `1`, at least
 * 6 data characters of the bech32 alphabet after it, and a bech32 or bech32m checksum.
 */
export function isBech32(s: string): boolean {
  if (utf8.encode(s).length > 90) return false;
  // ASCII only, before any case mapping: toLowerCase maps U+212A KELVIN SIGN to "k" (P3R4-UX-L02)
  if (!/^[\x00-\x7f]*$/.test(s)) return false;
  if (s.toLowerCase() !== s && s.toUpperCase() !== s) return false;
  const b = utf8.encode(s.toLowerCase());
  const pos = b.lastIndexOf(0x31);
  if (pos < 1 || b.length - pos - 1 < 6) return false;
  const values: number[] = [];
  for (let i = 0; i < pos; i++) {
    if (b[i]! < 33 || b[i]! > 126) return false;
    values.push(b[i]! >> 5);
  }
  values.push(0);
  for (let i = 0; i < pos; i++) values.push(b[i]! & 31);
  for (let i = pos + 1; i < b.length; i++) {
    const d = b[i]! > 0x7f ? -1 : CHARSET.indexOf(String.fromCharCode(b[i]!));
    if (d < 0) return false;
    values.push(d);
  }
  const chk = polymod(values);
  return chk === 1 || chk === 0x2bc830a3;
}

function polymod(values: readonly number[]): number {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ gen[i]!) >>> 0;
  }
  return chk;
}
