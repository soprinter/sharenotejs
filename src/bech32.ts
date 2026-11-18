/**
 * BIP-173 bech32 of any length (LUD-01 LNURLs are longer than BIP-173's 90 characters). Internal.
 *
 * @module
 */

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ GEN[i]!) >>> 0;
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

/**
 * Reads `s` — ASCII, not mixed case, a human-readable part of 1 or more characters 33–126 before the last `1`, at
 * least 6 data characters after it and a bech32 (not bech32m) checksum — as its lowercase hrp and its data regrouped
 * from 5-bit groups into bytes (the padding at most 4 zero bits). `maxLen` bounds the length of `s`. `undefined` for
 * anything else.
 */
export function bech32Decode(s: string, maxLen: number): { hrp: string; data: Uint8Array } | undefined {
  if (s.length > maxLen || !/^[\x00-\x7f]*$/.test(s)) return undefined;
  if (s.toLowerCase() !== s && s.toUpperCase() !== s) return undefined;
  s = s.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || s.length - pos - 1 < 6) return undefined;
  for (let i = 0; i < pos; i++) {
    const c = s.charCodeAt(i);
    if (c < 33 || c > 126) return undefined;
  }
  const d: number[] = [];
  for (let i = pos + 1; i < s.length; i++) {
    const v = CHARSET.indexOf(s[i]!);
    if (v < 0) return undefined;
    d.push(v);
  }
  const hrp = s.slice(0, pos);
  if (polymod([...hrpExpand(hrp), ...d]) !== 1) return undefined;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const v of d.slice(0, -6)) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  if (bits >= 5 || acc !== 0) return undefined;
  return { hrp, data: Uint8Array.from(out) };
}

/** Writes `data` as lowercase bech32 (not bech32m) under `hrp`, zero-padded: the inverse of {@link bech32Decode}. */
export function bech32Encode(hrp: string, data: Uint8Array): string {
  const d: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      d.push((acc >> bits) & 31);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) d.push((acc << (5 - bits)) & 31);
  const chk = polymod([...hrpExpand(hrp), ...d, 0, 0, 0, 0, 0, 0]) ^ 1;
  let out = `${hrp}1`;
  for (const v of d) out += CHARSET[v];
  for (let i = 0; i < 6; i++) out += CHARSET[(chk >>> (5 * (5 - i))) & 31];
  return out;
}
