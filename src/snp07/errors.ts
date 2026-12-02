/**
 * SNP-07 errors, each with a stable name shared by every SDK (go-sharenote `snp07test.ErrName`).
 *
 * @module
 */
import { TypesError } from "../types/index.js";

const MESSAGES = {
  // shapes (client check 1, at decoding)
  id: "template id longer than 128 bytes",
  token: "template token not 1 to 64 bytes",
  "prev-block": "prev_block is not 32 bytes",
  "branch-hash": "a branch hash is not 32 bytes",
  "branch-length": "a branch holds more than 30 hashes",
  "extranonce-size": "extranonce_size is not between 4 and 16",
  "aux-header": "an aux header is not 80 bytes",
  "no-tree": "the template has no aux tree",
  "chain-name": "a chain is not a ChainId",
  "aux-duplicate": "a chain is listed twice in the template's aux entries",
  "too-many": "a template carries more aux entries, omitted chains or features than SNP-07 allows",
  // delivery (discard and reopen)
  "unknown-case": "a Template.body or AuxEntry case this reader does not know",
  "unknown-base": "AuxDelta.base_id is not the template last written on the stream",
  "unknown-ref": "AuxRef names a chain with no AuxCommit written on the stream",
  "first-not-full": "a stream's first template is not a Full with every AuxCommit in full",
  "delta-chain": "AuxDelta removes a chain the base template lacks, or upserts and removes one chain",
  "stream-chains": "a stream wrote AuxCommits for more than 255 chains",
  features: "Template.features not a subset of the requested features on the stream's first Full",
  repeat: "a template repeats the id of the template last written on the stream",
  heartbeat: "a heartbeat with an id or token, a tip not of 32 bytes, or another template_id than the last written",
  // stale streams (SNP-07 §Heartbeat)
  "stream-silent": "no Heartbeat, first Full nor Full on a new tip on the stream for 30 s",
  "stream-owed": "the stream has owed a template on a newer parent tip for 30 s",
  "tip-age": "the NSP's parent tip is older than the chain's normal bound",
  "stream-unproven": "no heartbeat within the tip-age bound since the stream opened",
  "template-late": "the source named a parent tip and has served no template on it for 30 s",
  // client checks
  "no-target": "bits encode no target above zero",
  coinbase: "the assembled coinbase does not parse",
  "commit-place": "the commitment is not inside the first input's script, after its height push",
  "extranonce-place": "the extra-nonce is not inside the first input's script, after its height push",
  marker: "FA BE 6D 6D occurs in the parent coinbase outside the commitment",
  "marker-edge": "the bytes beside the extra-nonce begin or end FA BE 6D 6D, so some extra-nonces form a second marker",
  "tree-size": "tree_size is not 2^len(aux_branch), or above 2^8",
  slot: "tree.slot is not the z-chain's slot for merkle_nonce",
  "aux-slot": "an AuxCommit's slot is not its chain's slot, or two slots coincide",
  "aux-branch": "aux_branch is not the z-chain leaf's siblings in the template's tree",
  version: "the template's announcement is neither the accepted version nor one auto-acceptable from it",
  "parent-chain": "the template's chain is not the group's parent",
  "aux-chain": "an AuxCommit is for a chain the group lacks, the client did not list, or the registry cannot place",
  "fee-terms": "the version has no usable fee for a chain of the template",
  "no-payout": "the client lists no payout for the parent",
  value: "a coinbase's output values sum past 2^64 - 1",
  "no-outputs": "a coinbase has no output",
  payee: "a coinbase's first output does not pay the client's script V - f'",
  fee: "a coinbase's fee is not the version's fee for its chain",
  "fee-script": "a coinbase's fee output does not pay the version's fee script",
  "extra-output": "a coinbase has a non-zero output beyond the client's and the fee",
  "aux-scheme": "an AuxCommit's merge scheme is not known",
  "aux-merkle": "an aux coinbase and its branch do not reach the aux header's merkle root",
  mask: "version_mask sets a bit the registry does not allow for every chain of the group",
  stale: "a prev_block is a block the client knows to be older than, or a sibling of, its viewed tip",
  height: "a height is not the viewed tip's height + 1",
  "under-claimed": "a coinbase's value is below the chain's block subsidy at its height",
  "zero-output": "a zero-value output other than one witness commitment on a segwit chain",
  "script-sig": "the parent coinbase's first input script carries more than 16 bytes besides the height push, the commitment and the extra-nonce",
  "coinbase-shape": "a coinbase has not exactly one input with a null prevout (32 zero bytes, index ffffffff) and a lock time below its height",
  "height-push": "a coinbase's first input script does not start with its template height as a minimal BIP34 push",
  // receipts
  "receipt-shape": "receipt body has no canonical encoding (a field of the wrong size, a chain twice, an unknown field, a state or reason not of v1)",
  "receipt-sig": "receipt signature does not verify under receipt_pubkey",
  "receipt-key": "the announcer's newest version at received_at (of any service) does not list receipt_pubkey",
  "receipt-other": "the receipt names another submission",
  "receipt-time": "the receipt's received_at lies outside the client's send-to-answer window",
  "receipt-version": "the receipt's tag names a receipt version this reader does not know",
  "false-refusal": "the receipt refuses a block the client's own check passes: a false refusal",
  "status-other": "the status receipt names another block, state, key, group or endpoint",
  "status-time": "the status receipt's recorded_at lies outside the client's window",
  "payment-other": "the payment receipt names another order, key, invoice or amount",
  // a block row's claim (verifyBlockRow)
  "row-claim": "the row claims a state its signed verdicts do not give",
  // JCS (signed exports)
  "jcs-number": "a number JCS does not write here (a fraction, an exponent, or an integer past ±2^53)",
  "checked-template": "checked template malformed (a field of the wrong size, an AuxCommit of the wrong shape, a chain twice or an unknown field)",
  // access
  "adjust-body": "adjustment body not canonical (unknown fields, or a Prepaid with more than announcement, paid_until and next)",
  "adjust-event": "adjustment event not a valid kind:27235 over the body",
  "adjust-signer": "adjustment signed by a key that is neither an operator key nor the announcer",
  "access-zap": "an access zap request has exactly one p (the announcer), e, group and order",
  // transfer requests (V1-XFER)
  "transfer-request": "transfer request not a valid kind:27235 (u snp07-transfer:<announcer>, method POST, one p = the new key, payload = SHA-256 of it)",
  "transfer-time": "transfer request created_at outside [now - 7 d, now + 10 min]",
  // crediting, in SNP-07 §Crediting's refusal order (P3F5-7)
  "cap-range": "the credit cap is outside 31 to 400 days",
  overflow: "a time or amount of the credit passes 2^64 - 1",
  duplicate: "a payment hash the account already took: the account is unchanged",
  "payment-horizon": "the payment settled a cap or more before crediting: left for the operator",
  unmappable: "the payment names no hourly version of the group",
  received: "less was received than the payment's amount",
  "claim-version": "block report not valid: every claim is of a newer version (unknown-version)",
  "report-claim": "block report not valid: the receipt does not back the claim",
  report: "block report not valid",
  "key-quota": "the key holds its quota of live auth ids",
  "nearly-full": "the auth replay memory is nearly full; only keys the NSP serves take a new id",
  // jobs and blocks
  "time-roll": "header time outside the template's rolling range (time to time + 600 s)",
  "version-mask": "version differs from the template's outside version_mask",
  "aux-root-marker": "the aux root puts a second FA BE 6D 6D in the coinbase",
  "extranonce-marker": "the extra-nonce puts a second FA BE 6D 6D in the coinbase",
  "bits-target": "bits encode no target a Z-bit's target can reach",
  "delta-parent": "a delta changes only aux commits, the tree and omitted chains",
  "event-shape": "a ChainEvent's block or prev_block is not 32 bytes",
  // no code in SNP-07 §Error codes: reported as "other"
  job: "the job cannot be built",
  "not-template": "a heartbeat is not a template (Stream.read reads it)",
} as const;

/** The stable name of an SNP-07 error: its code (SNP-07 §Error codes, append-only), go-sharenote's `snp07.ErrorCode`. */
export type ErrName = keyof typeof MESSAGES;

/** The names above with no code in SNP-07 §Error codes, reported as `other`. */
const NO_CODE: readonly string[] = ["job", "not-template"];

/**
 * The codes of SNP-07 §Error codes (P3F4S7-5): every name above but {@link NO_CODE}, and `group` (a group whose chains
 * have different proofs of work, a `types` error {@link errName} names).
 */
export const ERROR_CODES: readonly string[] = [...Object.keys(MESSAGES).filter((k) => !NO_CODE.includes(k)), "group"];
const VECTOR_NAMES = new Set<string>(ERROR_CODES);

/** An SNP-07 error: `code` is its stable name, `detail` what it names (a chain, a field). */
export class Snp07Error extends Error {
  constructor(
    readonly code: ErrName,
    readonly detail?: string,
  ) {
    super(`snp07: ${MESSAGES[code]}${detail ? `: ${detail}` : ""}`);
    this.name = "Snp07Error";
  }
}

/** A failed client check (SNP-07 §Client checks, 1–7). */
export class CheckError extends Error {
  constructor(
    readonly check: number,
    readonly err: Error,
  ) {
    super(`snp07: client check ${check}: ${err.message}`);
    this.name = "CheckError";
  }
}

/**
 * A block report that is not valid (SNP-07 §Block report): `code` is `report` for every one, `why` its stable code —
 * a receipt error's own code (`receipt-*`), else `claim-version`, `report-claim`, or `report` — in the reference's
 * order (`snp07.ErrorCode`).
 */
export class ReportError extends Snp07Error {
  constructor(
    readonly why: ErrName,
    detail?: string,
  ) {
    super("report", detail);
    this.name = "ReportError";
  }
}

/** The error's code when it is (or wraps) an {@link Snp07Error}. */
export function codeOf(err: unknown): ErrName | undefined {
  if (err instanceof CheckError) return codeOf(err.err);
  if (err instanceof Snp07Error) return err.code;
  return undefined;
}

/** Whether `err` is (or wraps) the SNP-07 error `code`. */
export function isCode(err: unknown, code: ErrName): boolean {
  return codeOf(err) === code;
}

/**
 * The vector name of an error, as every SDK reports it: `null` for none, the stable name, `group` for a group
 * whose chains have different proofs of work, `other` for any other error.
 */
export function errName(err: unknown): string | null {
  if (err === undefined || err === null) return null;
  const inner = err instanceof CheckError ? err.err : err;
  if (inner instanceof TypesError) return inner.code === "group_algorithm" ? "group" : "other";
  const c = inner instanceof ReportError ? inner.why : codeOf(inner);
  return c !== undefined && VECTOR_NAMES.has(c) ? c : "other";
}
