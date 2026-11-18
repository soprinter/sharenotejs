import { readFileSync } from "node:fs";
import { join } from "node:path";
import { bigIntToBytes, fromHex } from "../src/bytes.js";
import { getPublicKey } from "../src/nostr.js";

/** test/fixtures/vectors: a byte-identical copy of the snps repository's vectors/ (all 12 files), SHA-256s in MANIFEST. */
export const FIXTURES = join(__dirname, "fixtures", "vectors");

/** A vector file from test/fixtures/vectors. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function vector(name: string): any {
  return JSON.parse(readFileSync(join(FIXTURES, name), "utf8"));
}

/**
 * test/fixtures/legacy: snps' SNP-06 vector file as it stood before the P3 specs (quotes with an invoice), frozen —
 * byte for byte go-sharenote internal/vectors/legacy/snp06.json, SHA-256 in MANIFEST, never synced. The unit tests
 * of snp06.test.ts take their announcement, order and delivered notes from it; the current rules are snp06.json.
 */
export const LEGACY = join(__dirname, "fixtures", "legacy");

/** A frozen pre-P3 file of test/fixtures/legacy. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function legacyVector(name: string): any {
  return JSON.parse(readFileSync(join(LEGACY, name), "utf8"));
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
