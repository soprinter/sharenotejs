/**
 * `@soprinter/sharenotejs` — the TypeScript SDK for the Sharenote Proposals (SNP-01 … SNP-09).
 *
 * One namespace per SNP, as in the other Sharenote SDKs:
 *
 * | Namespace | SNP |
 * |---|---|
 * | `snp01` | Proof of Energy — SN4U record, verdicts, Z-arithmetic, `kind:1723` |
 *
 * plus the shared `nostr` (NIP-01 events), `nip98` (HTTP Auth) and `bytes` helpers.
 *
 * @packageDocumentation
 */
export * as bytes from "./bytes.js";
export * as nostr from "./nostr.js";
export * as nip98 from "./nip98.js";
export * as snp01 from "./snp01/index.js";
