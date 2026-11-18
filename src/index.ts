/**
 * `@soprinter/sharenotejs` — the TypeScript SDK for the Sharenote Proposals (SNP-01 … SNP-09).
 *
 * One namespace per SNP, as in the other Sharenote SDKs:
 *
 * | Namespace | SNP |
 * |---|---|
 * | `snp01` | Proof of Energy — SN4U record, verdicts, Z-arithmetic, `kind:1723` |
 * | `snp02` | Z-Chain — `-aux` algorithms, commitment, slot, proofs, merged notes, hashrate |
 * | `snp03` | Announcement — provider, NSP and pay announcements |
 * | `snp04` | Work Offer — offers, answering checks, contributions, the reward split |
 * | `snp05` | Payout Receipts — receipts (pot and per_note parts), audits, zaps, settles |
 * | `snp06` | Mining Providers — order, quote and status rumors, the provider's order book, the customer, delivery checks |
 * | `snp07` | Node Service Providers — template types, jobs, client checks |
 * | `snp08` | Ask — ask/status/report rumors, the rig state machine, gift wraps |
 * | `snp09` | Access Paid in Work — price header, binding, caller proof, service checks, epochs |
 *
 * plus `types` (sharenote.types.v1 — the chain registry, payout addresses, group checks, chain-tagged amounts), the
 * shared `nostr` (NIP-01 events), `nip98` (HTTP Auth) and `bytes` helpers.
 *
 * @packageDocumentation
 */
export * as bytes from "./bytes.js";
export { descriptors } from "./descriptors.js";
export type { EnumDescriptor, FieldDescriptor, FileDescriptor, MessageDescriptor, MethodDescriptor, ServiceDescriptor } from "./descriptors.js";
export * as types from "./types/index.js";
export * as nostr from "./nostr.js";
export * as nip98 from "./nip98.js";
export * as snp01 from "./snp01/index.js";
export * as snp02 from "./snp02/index.js";
export * as snp03 from "./snp03/index.js";
export * as snp04 from "./snp04/index.js";
export * as snp05 from "./snp05/index.js";
export * as snp06 from "./snp06/index.js";
export * as snp07 from "./snp07/index.js";
export * as snp08 from "./snp08/index.js";
export * as snp09 from "./snp09/index.js";
