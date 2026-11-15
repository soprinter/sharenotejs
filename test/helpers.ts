import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bigIntToBytes, fromHex } from "../src/bytes.js";
import { getPublicKey } from "../src/nostr.js";

export const FIXTURES = join(__dirname, "fixtures", "vectors");

/** A vector file from test/fixtures/vectors (a byte-identical copy of the snps repository's vectors/). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function vector(name: string): any {
  return JSON.parse(readFileSync(join(FIXTURES, name), "utf8"));
}

/** The secret keys the snps vector builder uses. */
export const SK = {
  ALICE: 0xa11cen,
  BOB: 0xb0bn,
  CAROL: 0xca401n,
  MALLORY: 0xbadn,
  ISSUER: 0x155en,
  SERVICE: 0x5e4n,
  PROVIDER: 0x9a0n,
} as const;

export const sk = (n: bigint): Uint8Array => bigIntToBytes(n, 32);
export const pk = (n: bigint): string => getPublicKey(sk(n));
export const pkBytes = (n: bigint): Uint8Array => fromHex(pk(n));
export const NOW = 1731000000;

const B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const words = (n: number, k: number): number[] => Array.from({ length: k }, (_, i) => Math.floor(n / 32 ** (k - 1 - i)) % 32);
function polymod(values: number[]): number {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ gen[i]!) >>> 0;
  }
  return chk;
}

/**
 * A BOLT11 invoice in form, as the snps vector builder makes them: `hrp`, the timestamp `ts`, a payment hash told
 * apart by `tag`, a secret, an `x` expiry (none when `x` is null), a zero signature and the bech32 checksum.
 */
export function bolt11(hrp = "lnbc10n", ts = NOW, x: number | null = 600, tag = "q"): string {
  const data = [...words(ts, 7), 1, ...words(52, 2), B32.indexOf(tag), ...new Array(51).fill(0), 16, ...words(52, 2), ...new Array(52).fill(0)];
  if (x !== null) {
    const xw = words(x, Math.max(1, Math.ceil(x.toString(2).length / 5)));
    data.push(6, ...words(xw.length, 2), ...xw);
  }
  data.push(...new Array(104).fill(0));
  const exp = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  return hrp + "1" + [...data, ...Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31)].map((d) => B32[d]).join("");
}
