import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bigIntToBytes, fromHex } from "../src/bytes.js";
import { getPublicKey } from "../src/nostr.js";

export const FIXTURES = join(__dirname, "fixtures", "vectors");
/** The go-sharenote P3 vector files (types.json and testdata/vectors-p3), byte for byte, with MANIFEST. */
export const P3_FIXTURES = join(__dirname, "fixtures", "vectors-p3");

/** A file of test/fixtures/vectors-p3. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function p3Vector(name: string): any {
  return JSON.parse(readFileSync(join(P3_FIXTURES, name), "utf8"));
}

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
