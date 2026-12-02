/**
 * SNP-07 Node Service Providers, v1 Template Service, for both sides of `sharenote.snp07.v1.Templates`:
 *
 * - the messages and their canonical protobuf (`pb`, every field in number order at every depth — D7-1), and the
 *   protojson of a block report;
 * - delivery: a stream's Full, AuxRef and AuxDelta resolved into templates (`Stream`) and written (`Encoder`);
 * - the client checks 1–7 (`check`) with the tip rule (`TipTracker`), the job (`Job`), the chains a header clears
 *   (`cleared`) and the submission (`submission`);
 * - the NSP's block check, separate from the note check (`checkBlock`, B-5);
 * - receipts: canonical encoding, BIP-340 signing and validity, naming its submission; the kind:1736 block report;
 * - block states: the move table (`canMove`), the signed state (`proven`) and the offline row check (`verifyBlockRow`,
 *   `firstReceived`); RFC 8785 canonical JSON for a signed export (`jcs`);
 * - access as pure functions: order fit, crediting (grace, budget, carry, cap, holds), fold, adjustments, the billing
 *   state digest; the access zap request;
 * - refusals (code table, classes, downgrade, gRPC status both ways), negotiation reactions, NIP-98 call auth over
 *   the exact request bytes.
 *
 * Every error names itself with a stable string shared with the Go and Python SDKs (`errName`).
 *
 * @module
 */
export * from "./errors.js";
export * from "./messages.js";
export { WireError, UnknownFieldsError } from "./wire.js";
export { ProtoJsonError, toProtoJson, fromProtoJson } from "./protojson.js";
export * from "./template.js";
export * from "./check.js";
export * from "./tip.js";
export * from "./job.js";
export * from "./block.js";
export * from "./refusal.js";
export * from "./receipt.js";
export * from "./falserefusal.js";
export * from "./auth.js";
export * from "./access.js";
export * from "./adjust.js";
export * from "./transfer.js";
export * from "./heartbeat.js";
export * from "./late.js";
export * from "./signed.js";
export * from "./proven.js";
export * from "./jcs.js";
