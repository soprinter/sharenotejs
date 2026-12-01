/**
 * The messages of `sharenote.snp07.v1` (go-sharenote `snp07/proto/sharenote/snp07/v1/snp07.proto`), the
 * `sharenote.types.v1.Amount` and enums they use, and the `google.rpc` messages of a refusal (`Status`, `Any`,
 * `ErrorInfo`), as TypeScript types and {@link MessageType} handles over the codec of `wire.ts`.
 *
 * Integers: `uint64`/`sint64` are `bigint`, `uint32`/`int32`/enums `number`. A oneof is `{ case, value }` under the
 * oneof's name. Bytes are `Uint8Array`, hashes in raw byte order.
 *
 * @module
 */
import { type FieldDef, type Kind, type MessageDef, messageType } from "./wire.js";

const camel = (s: string) => s.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());

function F(no: number, proto: string, kind: Kind, o: Partial<Pick<FieldDef, "repeated" | "msg" | "oneof" | "enumNames">> = {}): FieldDef {
  return { no, name: camel(proto), proto, kind, ...o };
}
const M = (no: number, proto: string, msg: () => MessageDef, o: Partial<Pick<FieldDef, "repeated" | "oneof">> = {}) => F(no, proto, "message", { msg, ...o });
const def = (name: string, fields: FieldDef[]): MessageDef => ({ name, fields });

/** Unknown fields, kept raw, on a decoded message. */
interface Unknown {
  $unknown?: Uint8Array;
}

// ---------------------------------------------------------------------------------------------- enums

/** `sharenote.types.v1.MergeScheme`. */
export const MergeScheme = { UNSPECIFIED: 0, AUXPOW: 1 } as const;
/** `sharenote.types.v1.Unit`. */
export const Unit = { UNSPECIFIED: 0, CHAIN_SAT: 1, CHAIN_MSAT: 2, LIGHTNING_MSAT: 3 } as const;
/** `sharenote.snp07.v1.State`. */
export const State = { UNSPECIFIED: 0, PENDING: 1, ACCEPTED: 2, STALE: 3, REJECTED: 4, MATURED: 5, ORPHANED: 6 } as const;
/** `sharenote.snp07.v1.ChainEvent.Kind`. */
export const EventKind = { UNSPECIFIED: 0, CONNECTED: 1, DISCONNECTED: 2 } as const;
/** `sharenote.snp07.v1.HeldReason`. */
export const HeldReason = { UNSPECIFIED: 0, VERSION_SUPERSEDED: 1, OVER_CAP: 2, NEXT_PENDING: 3, UNMAPPABLE: 4, OVERPAID: 5 } as const;

const names = (prefix: string, e: Record<string, number>) => Object.fromEntries(Object.entries(e).map(([k, v]) => [v, prefix + k]));
const STATE_NAMES = names("STATE_", State);
const MERGE_NAMES = names("MERGE_SCHEME_", MergeScheme);
const UNIT_NAMES = names("UNIT_", Unit);
const KIND_NAMES = names("KIND_", EventKind);
const HELD_NAMES = names("HELD_REASON_", HeldReason);

// ---------------------------------------------------------------------------------------------- google.rpc, types

/** `google.protobuf.Any`. */
export interface Any extends Unknown {
  typeUrl: string;
  value: Uint8Array;
}
/** `google.rpc.Status`. */
export interface Status extends Unknown {
  code: number;
  message: string;
  details: Any[];
}
/** `google.rpc.ErrorInfo`. */
export interface ErrorInfo extends Unknown {
  reason: string;
  domain: string;
  metadata: Record<string, string>;
}
/** `sharenote.types.v1.Amount`. */
export interface Amount extends Unknown {
  unit: number;
  chain: string;
  value: string;
}

const anyDef = def("google.protobuf.Any", [F(1, "type_url", "string"), F(2, "value", "bytes")]);
const statusDef = def("google.rpc.Status", [F(1, "code", "int32"), F(2, "message", "string"), M(3, "details", () => anyDef, { repeated: true })]);
const errorInfoDef = def("google.rpc.ErrorInfo", [F(1, "reason", "string"), F(2, "domain", "string"), F(3, "metadata", "map")]);
const amountDef = def("sharenote.types.v1.Amount", [F(1, "unit", "enum", { enumNames: UNIT_NAMES }), F(2, "chain", "string"), F(3, "value", "string")]);

// ---------------------------------------------------------------------------------------------- work streams

/** `WorkRequest`. */
export interface WorkRequest extends Unknown {
  group: string;
  announcement: string;
  payouts: ChainPayout[];
  features: string[];
}
/** `ChainPayout`. */
export interface ChainPayout extends Unknown {
  chain: string;
  script: Uint8Array;
}
/** `Template`: a Full, an AuxDelta, or a Heartbeat (no template: id and token empty, SNP-07 §Heartbeat). */
export interface TemplateMsg extends Unknown {
  id: Uint8Array;
  token: Uint8Array;
  body?: { case: "full"; value: Full } | { case: "auxDelta"; value: AuxDelta } | { case: "heartbeat"; value: HeartbeatMsg };
}
/** `Heartbeat` (SNP-07 §Heartbeat). */
export interface HeartbeatMsg extends Unknown {
  templateId: Uint8Array;
  height: bigint;
  tip: Uint8Array;
  tipAge: number;
}
/** `Full`. */
export interface Full extends Unknown {
  announcement: string;
  chain: string;
  handle: Uint8Array;
  height: bigint;
  version: number;
  prevBlock: Uint8Array;
  time: number;
  bits: number;
  versionMask: number;
  clean: boolean;
  coinbaseHead: Uint8Array;
  coinbaseMiddle: Uint8Array;
  coinbaseTail: Uint8Array;
  extranonceSize: number;
  coinbaseBranch: Uint8Array[];
  tree?: AuxTreeMsg;
  aux: AuxEntry[];
  omitted: OmittedMsg[];
  features: string[];
}
/** `AuxTree`. */
export interface AuxTreeMsg extends Unknown {
  treeSize: number;
  merkleNonce: number;
  slot: number;
  auxBranch: Uint8Array[];
}
/** `AuxEntry`: an AuxCommit in full or an AuxRef. */
export interface AuxEntry extends Unknown {
  entry?: { case: "commit"; value: AuxCommitMsg } | { case: "ref"; value: AuxRef };
}
/** `AuxCommit`. */
export interface AuxCommitMsg extends Unknown {
  chain: string;
  scheme: number;
  slot: number;
  height: bigint;
  header: Uint8Array;
  coinbase: Uint8Array;
  coinbaseBranch: Uint8Array[];
  handle: Uint8Array;
}
/** `AuxRef`. */
export interface AuxRef extends Unknown {
  chain: string;
}
/** `AuxDelta`. */
export interface AuxDelta extends Unknown {
  baseId: Uint8Array;
  upsert: AuxCommitMsg[];
  removed: string[];
  tree?: AuxTreeMsg;
  omitted: OmittedMsg[];
}
/** `Omitted`. */
export interface OmittedMsg extends Unknown {
  chain: string;
  code: string;
  reason: string;
  since: bigint;
}

const chainPayoutDef = def("sharenote.snp07.v1.ChainPayout", [F(1, "chain", "string"), F(2, "script", "bytes")]);
const workRequestDef = def("sharenote.snp07.v1.WorkRequest", [
  F(1, "group", "string"),
  F(2, "announcement", "string"),
  M(3, "payouts", () => chainPayoutDef, { repeated: true }),
  F(4, "features", "string", { repeated: true }),
]);
const auxTreeDef = def("sharenote.snp07.v1.AuxTree", [
  F(1, "tree_size", "uint32"),
  F(2, "merkle_nonce", "uint32"),
  F(3, "slot", "uint32"),
  F(4, "aux_branch", "bytes", { repeated: true }),
]);
const auxCommitDef = def("sharenote.snp07.v1.AuxCommit", [
  F(1, "chain", "string"),
  F(2, "scheme", "enum", { enumNames: MERGE_NAMES }),
  F(3, "slot", "uint32"),
  F(4, "height", "uint64"),
  F(5, "header", "bytes"),
  F(6, "coinbase", "bytes"),
  F(7, "coinbase_branch", "bytes", { repeated: true }),
  F(8, "handle", "bytes"),
]);
const auxRefDef = def("sharenote.snp07.v1.AuxRef", [F(1, "chain", "string")]);
const auxEntryDef = def("sharenote.snp07.v1.AuxEntry", [M(1, "commit", () => auxCommitDef, { oneof: "entry" }), M(2, "ref", () => auxRefDef, { oneof: "entry" })]);
const omittedDef = def("sharenote.snp07.v1.Omitted", [F(1, "chain", "string"), F(2, "code", "string"), F(3, "reason", "string"), F(4, "since", "uint64")]);
const fullDef = def("sharenote.snp07.v1.Full", [
  F(1, "announcement", "string"),
  F(2, "chain", "string"),
  F(3, "handle", "bytes"),
  F(4, "height", "uint64"),
  F(5, "version", "uint32"),
  F(6, "prev_block", "bytes"),
  F(7, "time", "uint32"),
  F(8, "bits", "uint32"),
  F(9, "version_mask", "uint32"),
  F(10, "clean", "bool"),
  F(11, "coinbase_head", "bytes"),
  F(12, "coinbase_middle", "bytes"),
  F(13, "coinbase_tail", "bytes"),
  F(14, "extranonce_size", "uint32"),
  F(15, "coinbase_branch", "bytes", { repeated: true }),
  M(16, "tree", () => auxTreeDef),
  M(17, "aux", () => auxEntryDef, { repeated: true }),
  M(18, "omitted", () => omittedDef, { repeated: true }),
  F(19, "features", "string", { repeated: true }),
]);
const auxDeltaDef = def("sharenote.snp07.v1.AuxDelta", [
  F(1, "base_id", "bytes"),
  M(2, "upsert", () => auxCommitDef, { repeated: true }),
  F(3, "removed", "string", { repeated: true }),
  M(4, "tree", () => auxTreeDef),
  M(5, "omitted", () => omittedDef, { repeated: true }),
]);
const heartbeatDef = def("sharenote.snp07.v1.Heartbeat", [
  F(1, "template_id", "bytes"),
  F(2, "height", "uint64"),
  F(3, "tip", "bytes"),
  F(4, "tip_age", "uint32"),
]);
const templateDef = def("sharenote.snp07.v1.Template", [
  F(1, "id", "bytes"),
  F(2, "token", "bytes"),
  M(3, "full", () => fullDef, { oneof: "body" }),
  M(4, "aux_delta", () => auxDeltaDef, { oneof: "body" }),
  M(5, "heartbeat", () => heartbeatDef, { oneof: "body" }),
]);

// ---------------------------------------------------------------------------------------------- chain events

/** `ChainEventsRequest`. */
export interface ChainEventsRequest extends Unknown {
  group: string;
  chains: string[];
}
/** `ChainEvent`. */
export interface ChainEvent extends Unknown {
  chain: string;
  kind: number;
  height: bigint;
  block: Uint8Array;
  prevBlock: Uint8Array;
  header: Uint8Array;
}
const chainEventsRequestDef = def("sharenote.snp07.v1.ChainEventsRequest", [F(1, "group", "string"), F(2, "chains", "string", { repeated: true })]);
const chainEventDef = def("sharenote.snp07.v1.ChainEvent", [
  F(1, "chain", "string"),
  F(2, "kind", "enum", { enumNames: KIND_NAMES }),
  F(3, "height", "uint64"),
  F(4, "block", "bytes"),
  F(5, "prev_block", "bytes"),
  F(6, "header", "bytes"),
]);

// ---------------------------------------------------------------------------------------------- blocks

/** `BlockSubmission`. */
export interface BlockSubmission extends Unknown {
  templateId: Uint8Array;
  group: string;
  token: Uint8Array;
  announcement: string;
  header: Uint8Array;
  coinbase: Uint8Array;
  coinbaseBranch: Uint8Array[];
  handle: Uint8Array;
  zchainLeaf: Uint8Array;
  aux: AuxCommitMsg[];
}
/** `BlockResult`. */
export interface BlockResult extends Unknown {
  chains: ChainResult[];
  authError?: ErrorInfo;
  receipt?: SubmitReceipt;
}
/** `ChainResult`. */
export interface ChainResult extends Unknown {
  chain: string;
  block: Uint8Array;
  height: bigint;
  state: number;
  /** A code of the reason list, never node text (BlockState.nodeText has it). */
  reason: string;
  delivered: boolean;
  /** The NSP's tip height of this chain when the request arrived. */
  tipHeight: bigint;
}
/** `BlockStatusRequest`. */
export interface BlockStatusRequest extends Unknown {
  blocks: BlockRef[];
  follow: boolean;
}
/** `BlockRef`. */
export interface BlockRef extends Unknown {
  chain: string;
  block: Uint8Array;
}
/** `BlockState`. */
export interface BlockState extends Unknown {
  chain: string;
  block: Uint8Array;
  height: bigint;
  state: number;
  confirmations: bigint;
  maturity: bigint;
  reason: string;
  nodeText: string;
  updatedAt: bigint;
  /** The signed verdict (SNP-07 §Status receipts). */
  receipt?: StatusReceipt;
}
/** `StatusReceipt` (SNP-07 §Status receipts). */
export interface StatusReceipt extends Unknown {
  body?: StatusBody;
  sig: Uint8Array;
  tag: string;
}
/** `StatusBody`: frozen under snp07-status-v1. */
export interface StatusBody extends Unknown {
  receiptPubkey: Uint8Array;
  announcer: Uint8Array;
  group: string;
  submitter: Uint8Array;
  chain: string;
  block: Uint8Array;
  height: bigint;
  state: number;
  reason: string;
  /** Unix ms on the NSP's clock, when it recorded this verdict. */
  recordedAt: bigint;
}
/** `SubmitReceipt`. */
export interface SubmitReceipt extends Unknown {
  body?: ReceiptBody;
  sig: Uint8Array;
  /** The encoding `sig` is over: `""` ≡ `snp07-receipt-v1`; any other tag is a receipt version this reader does not know. */
  tag: string;
}
/** `ReceiptBody`. */
export interface ReceiptBody extends Unknown {
  instanceId: string;
  receiptPubkey: Uint8Array;
  announcer: Uint8Array;
  group: string;
  submitter: Uint8Array;
  templateId: Uint8Array;
  tokenDigest: Uint8Array;
  receivedAt: bigint;
  chains: ChainResult[];
  journalSeq: bigint;
  /** 32 bytes: SHA-256 of the template's {@link CheckedTemplate} (§Receipts). */
  templateDigest: Uint8Array;
  /** 32 bytes: SHA-256 of the BlockSubmission bytes as received. */
  submissionDigest: Uint8Array;
}
/** `BlockReport`: the content of a kind:1736 block report, in protojson. */
export interface BlockReportMsg extends Unknown {
  receipt?: SubmitReceipt;
  parent?: ChainHeader;
  aux: ChainHeader[];
  /** A false-refusal claim: the template the submission was checked against. */
  template?: CheckedTemplate;
  /** A false-refusal claim: the BlockSubmission bytes as sent, at most 64 KiB. */
  submission: Uint8Array;
  /** A withheld or late claim: the same server's receipt (its receipt_pubkey; instance_id never matched) for the same submission, received at least 5 s later (P3F5-3, P3R8-EXT-03). */
  laterReceipt?: SubmitReceipt;
}
/** `CheckedTemplate`: the parts of a template the NSP's block check reads (§Blocks steps 3–4); its digest is signed in receipts. */
export interface CheckedTemplate extends Unknown {
  chain: string;
  height: bigint;
  version: number;
  prevBlock: Uint8Array;
  time: number;
  bits: number;
  versionMask: number;
  coinbaseHead: Uint8Array;
  coinbaseMiddle: Uint8Array;
  coinbaseTail: Uint8Array;
  extranonceSize: number;
  coinbaseBranch: Uint8Array[];
  treeSize: number;
  merkleNonce: number;
  /** The z-chain's slot. */
  slot: number;
  auxBranch: Uint8Array[];
  /** The template's AuxCommits in full, references resolved. */
  aux: AuxCommitMsg[];
}
/** `ChainHeader`. */
export interface ChainHeader extends Unknown {
  chain: string;
  /** 80 bytes. */
  header: Uint8Array;
  /** An aux chain: the block's AuxPoW proof over the report's parent header. */
  auxpow: Uint8Array;
}

const blockSubmissionDef = def("sharenote.snp07.v1.BlockSubmission", [
  F(1, "template_id", "bytes"),
  F(2, "group", "string"),
  F(3, "token", "bytes"),
  F(4, "announcement", "string"),
  F(5, "header", "bytes"),
  F(6, "coinbase", "bytes"),
  F(7, "coinbase_branch", "bytes", { repeated: true }),
  F(8, "handle", "bytes"),
  F(9, "zchain_leaf", "bytes"),
  M(10, "aux", () => auxCommitDef, { repeated: true }),
]);
const chainResultDef = def("sharenote.snp07.v1.ChainResult", [
  F(1, "chain", "string"),
  F(2, "block", "bytes"),
  F(3, "height", "uint64"),
  F(4, "state", "enum", { enumNames: STATE_NAMES }),
  F(5, "reason", "string"),
  F(6, "delivered", "bool"),
  F(7, "tip_height", "uint64"),
]);
const receiptBodyDef = def("sharenote.snp07.v1.ReceiptBody", [
  F(1, "instance_id", "string"),
  F(2, "receipt_pubkey", "bytes"),
  F(3, "announcer", "bytes"),
  F(4, "group", "string"),
  F(5, "submitter", "bytes"),
  F(6, "template_id", "bytes"),
  F(7, "token_digest", "bytes"),
  F(8, "received_at", "uint64"),
  M(9, "chains", () => chainResultDef, { repeated: true }),
  F(10, "journal_seq", "uint64"),
  F(11, "template_digest", "bytes"),
  F(12, "submission_digest", "bytes"),
]);
const submitReceiptDef = def("sharenote.snp07.v1.SubmitReceipt", [M(1, "body", () => receiptBodyDef), F(2, "sig", "bytes"), F(3, "tag", "string")]);
const blockResultDef = def("sharenote.snp07.v1.BlockResult", [
  M(1, "chains", () => chainResultDef, { repeated: true }),
  M(2, "auth_error", () => errorInfoDef),
  M(3, "receipt", () => submitReceiptDef),
]);
const blockRefDef = def("sharenote.snp07.v1.BlockRef", [F(1, "chain", "string"), F(2, "block", "bytes")]);
const blockStatusRequestDef = def("sharenote.snp07.v1.BlockStatusRequest", [M(1, "blocks", () => blockRefDef, { repeated: true }), F(2, "follow", "bool")]);
const blockStateDef = def("sharenote.snp07.v1.BlockState", [
  F(1, "chain", "string"),
  F(2, "block", "bytes"),
  F(3, "height", "uint64"),
  F(4, "state", "enum", { enumNames: STATE_NAMES }),
  F(5, "confirmations", "uint64"),
  F(6, "maturity", "uint64"),
  F(7, "reason", "string"),
  F(8, "node_text", "string"),
  F(9, "updated_at", "uint64"),
  M(10, "receipt", () => statusReceiptDef),
]);
const statusBodyDef = def("sharenote.snp07.v1.StatusBody", [
  F(1, "receipt_pubkey", "bytes"),
  F(2, "announcer", "bytes"),
  F(3, "group", "string"),
  F(4, "submitter", "bytes"),
  F(5, "chain", "string"),
  F(6, "block", "bytes"),
  F(7, "height", "uint64"),
  F(8, "state", "enum", { enumNames: STATE_NAMES }),
  F(9, "reason", "string"),
  F(10, "recorded_at", "uint64"),
]);
const statusReceiptDef = def("sharenote.snp07.v1.StatusReceipt", [M(1, "body", () => statusBodyDef), F(2, "sig", "bytes"), F(3, "tag", "string")]);
const chainHeaderDef = def("sharenote.snp07.v1.ChainHeader", [F(1, "chain", "string"), F(2, "header", "bytes"), F(3, "auxpow", "bytes")]);
const blockReportDef = def("sharenote.snp07.v1.BlockReport", [
  M(1, "receipt", () => submitReceiptDef),
  M(2, "parent", () => chainHeaderDef),
  M(3, "aux", () => chainHeaderDef, { repeated: true }),
  M(4, "template", () => checkedTemplateDef),
  F(5, "submission", "bytes"),
  M(6, "later_receipt", () => submitReceiptDef),
]);
const checkedTemplateDef = def("sharenote.snp07.v1.CheckedTemplate", [
  F(1, "chain", "string"),
  F(2, "height", "uint64"),
  F(3, "version", "uint32"),
  F(4, "prev_block", "bytes"),
  F(5, "time", "uint32"),
  F(6, "bits", "uint32"),
  F(7, "version_mask", "uint32"),
  F(8, "coinbase_head", "bytes"),
  F(9, "coinbase_middle", "bytes"),
  F(10, "coinbase_tail", "bytes"),
  F(11, "extranonce_size", "uint32"),
  F(12, "coinbase_branch", "bytes", { repeated: true }),
  F(13, "tree_size", "uint32"),
  F(14, "merkle_nonce", "uint32"),
  F(15, "slot", "uint32"),
  F(16, "aux_branch", "bytes", { repeated: true }),
  M(17, "aux", () => auxCommitDef, { repeated: true }),
]);

// ---------------------------------------------------------------------------------------------- chain info

/** `ChainInfoRequest`. */
export interface ChainInfoRequest extends Unknown {
  chains: string[];
  heights: bigint[];
  withEvents: boolean;
}
/** `ChainInfoResponse`. */
export interface ChainInfoResponse extends Unknown {
  announcers: Uint8Array[];
  versions: VersionInfo[];
  creditCapSeconds: bigint;
  acceptingSessions: boolean;
  chains: ChainView[];
  truncated: boolean;
}
/** `VersionInfo`. */
export interface VersionInfo extends Unknown {
  announcement: string;
  groups: VersionGroup[];
  event: string;
}
/** `VersionGroup`. */
export interface VersionGroup extends Unknown {
  id: string;
  newest: boolean;
  payable: boolean;
}
/** `ChainView`. */
export interface ChainView extends Unknown {
  chain: string;
  algorithm: string;
  tipHeight: bigint;
  tipHeader: Uint8Array;
  tipAuxpow: Uint8Array;
  blocks: HeaderAt[];
}
/** `HeaderAt`. */
export interface HeaderAt extends Unknown {
  height: bigint;
  header: Uint8Array;
  auxpow: Uint8Array;
}
const chainInfoRequestDef = def("sharenote.snp07.v1.ChainInfoRequest", [
  F(1, "chains", "string", { repeated: true }),
  F(2, "heights", "uint64", { repeated: true }),
  F(3, "with_events", "bool"),
]);
const versionGroupDef = def("sharenote.snp07.v1.VersionGroup", [F(1, "id", "string"), F(2, "newest", "bool"), F(3, "payable", "bool")]);
const versionInfoDef = def("sharenote.snp07.v1.VersionInfo", [F(1, "announcement", "string"), M(2, "groups", () => versionGroupDef, { repeated: true }), F(3, "event", "string")]);
const headerAtDef = def("sharenote.snp07.v1.HeaderAt", [F(1, "height", "uint64"), F(2, "header", "bytes"), F(3, "auxpow", "bytes")]);
const chainViewDef = def("sharenote.snp07.v1.ChainView", [
  F(1, "chain", "string"),
  F(2, "algorithm", "string"),
  F(3, "tip_height", "uint64"),
  F(4, "tip_header", "bytes"),
  F(5, "tip_auxpow", "bytes"),
  M(6, "blocks", () => headerAtDef, { repeated: true }),
]);
const chainInfoResponseDef = def("sharenote.snp07.v1.ChainInfoResponse", [
  F(1, "announcers", "bytes", { repeated: true }),
  M(2, "versions", () => versionInfoDef, { repeated: true }),
  F(3, "credit_cap_seconds", "uint64"),
  F(4, "accepting_sessions", "bool"),
  M(5, "chains", () => chainViewDef, { repeated: true }),
  F(6, "truncated", "bool"),
]);

// ---------------------------------------------------------------------------------------------- access

/** `AccountRequest`. */
export interface AccountRequest extends Unknown {
  groups: string[];
  follow: boolean;
}
/** `AccountInfo`. */
export interface AccountInfo extends Unknown {
  group: string;
  serverTime: bigint;
  sessionVersion?: SessionVersion;
  entitlement?: { case: "prepaid"; value: Prepaid } | { case: "feeOnly"; value: FeeOnlyAccess };
  /** The key's last 8 payments booked in the group, newest first (SNP-07 §Payment receipts). */
  receipts: PaymentReceipt[];
}
/** `PaymentReceipt` (SNP-07 §Payment receipts). */
export interface PaymentReceipt extends Unknown {
  body?: PaymentBody;
  sig: Uint8Array;
  tag: string;
}
/** `PaymentBody`: frozen under snp07-payment-v1. */
export interface PaymentBody extends Unknown {
  receiptPubkey: Uint8Array;
  announcer: Uint8Array;
  group: string;
  key: Uint8Array;
  /** 16 bytes. */
  orderId: Uint8Array;
  paymentHash: Uint8Array;
  announcement: string;
  msat: bigint;
  receivedMsat: bigint;
  settledAt: bigint;
  seconds: bigint;
  heldMsat: bigint;
  heldReason: number;
  overpaidMsat: bigint;
  surplus: boolean;
  paidUntil: bigint;
  /** Unix ms on the NSP's clock. */
  bookedAt: bigint;
}
/** `SessionVersion`. */
export interface SessionVersion extends Unknown {
  announcement: string;
  servableUntil: bigint;
}
/** `FeeOnlyAccess`. */
export type FeeOnlyAccess = Unknown;
/** `Prepaid`. */
export interface Prepaid extends Unknown {
  announcement: string;
  paidUntil: bigint;
  next?: NextVersion;
  graceUntil: bigint;
  creditSeq: bigint;
  credits: CreditEntry[];
  held: HeldPayment[];
  carry: bigint;
}
/** `NextVersion`. */
export interface NextVersion extends Unknown {
  announcement: string;
  from: bigint;
}
/** `CreditEntry`. */
export interface CreditEntry extends Unknown {
  creditSeq: bigint;
  source?: { case: "zap"; value: ZapCredit } | { case: "manual"; value: ManualCredit } | { case: "adjustment"; value: AdjustmentCredit };
  settledAt: bigint;
  seconds: bigint;
  uncreditedMsat: bigint;
}
/** `ZapCredit`. */
export interface ZapCredit extends Unknown {
  paymentHash: Uint8Array;
}
/** `ManualCredit`. */
export interface ManualCredit extends Unknown {
  reason: string;
  paymentHash: Uint8Array;
}
/** `AdjustmentCredit`. */
export interface AdjustmentCredit extends Unknown {
  adjustId: string;
  reason: string;
  event: string;
  body: Uint8Array;
}
/** `AdjustmentBody`. */
export interface AdjustmentBody extends Unknown {
  adjustId: string;
  key: Uint8Array;
  group: string;
  entitlement?: { case: "prepaid"; value: Prepaid };
  creditSeq: bigint;
  reason: string;
  createdAt: bigint;
  /** The entry's paid_until the adjustment was applied to. */
  previousPaidUntil: bigint;
  /** paid_until − previous_paid_until: negative for a decrease. */
  seconds: bigint;
  /** Transfer only: the other side's client key (32 bytes); empty for a decrease. */
  counterpart: Uint8Array;
}
/** `HeldPayment`. */
export interface HeldPayment extends Unknown {
  paymentHash: Uint8Array;
  amount?: Amount;
  reason: number;
  heldAt: bigint;
  settledAt: bigint;
  supersededBy: string;
  supersededEffectiveAt: bigint;
  capSeconds: bigint;
}

const accountRequestDef = def("sharenote.snp07.v1.AccountRequest", [F(1, "groups", "string", { repeated: true }), F(2, "follow", "bool")]);
const sessionVersionDef = def("sharenote.snp07.v1.SessionVersion", [F(1, "announcement", "string"), F(2, "servable_until", "uint64")]);
const feeOnlyDef = def("sharenote.snp07.v1.FeeOnlyAccess", []);
const nextVersionDef = def("sharenote.snp07.v1.NextVersion", [F(1, "announcement", "string"), F(2, "from", "uint64")]);
const zapCreditDef = def("sharenote.snp07.v1.ZapCredit", [F(1, "payment_hash", "bytes")]);
const manualCreditDef = def("sharenote.snp07.v1.ManualCredit", [F(1, "reason", "string"), F(2, "payment_hash", "bytes")]);
const adjustmentCreditDef = def("sharenote.snp07.v1.AdjustmentCredit", [
  F(1, "adjust_id", "string"),
  F(2, "reason", "string"),
  F(3, "event", "string"),
  F(4, "body", "bytes"),
]);
const creditEntryDef = def("sharenote.snp07.v1.CreditEntry", [
  F(1, "credit_seq", "uint64"),
  M(2, "zap", () => zapCreditDef, { oneof: "source" }),
  M(3, "manual", () => manualCreditDef, { oneof: "source" }),
  M(4, "adjustment", () => adjustmentCreditDef, { oneof: "source" }),
  F(5, "settled_at", "uint64"),
  F(6, "seconds", "sint64"),
  F(7, "uncredited_msat", "uint64"),
]);
const heldPaymentDef = def("sharenote.snp07.v1.HeldPayment", [
  F(1, "payment_hash", "bytes"),
  M(2, "amount", () => amountDef),
  F(3, "reason", "enum", { enumNames: HELD_NAMES }),
  F(4, "held_at", "uint64"),
  F(5, "settled_at", "uint64"),
  F(6, "superseded_by", "string"),
  F(7, "superseded_effective_at", "uint64"),
  F(8, "cap_seconds", "uint64"),
]);
const prepaidDef = def("sharenote.snp07.v1.Prepaid", [
  F(1, "announcement", "string"),
  F(2, "paid_until", "uint64"),
  M(3, "next", () => nextVersionDef),
  F(4, "grace_until", "uint64"),
  F(5, "credit_seq", "uint64"),
  M(6, "credits", () => creditEntryDef, { repeated: true }),
  M(7, "held", () => heldPaymentDef, { repeated: true }),
  F(8, "carry", "uint64"),
]);
const accountInfoDef = def("sharenote.snp07.v1.AccountInfo", [
  F(1, "group", "string"),
  F(2, "server_time", "uint64"),
  M(3, "session_version", () => sessionVersionDef),
  M(4, "prepaid", () => prepaidDef, { oneof: "entitlement" }),
  M(5, "fee_only", () => feeOnlyDef, { oneof: "entitlement" }),
  M(6, "receipts", () => paymentReceiptDef, { repeated: true }),
]);
const paymentBodyDef = def("sharenote.snp07.v1.PaymentBody", [
  F(1, "receipt_pubkey", "bytes"),
  F(2, "announcer", "bytes"),
  F(3, "group", "string"),
  F(4, "key", "bytes"),
  F(5, "order_id", "bytes"),
  F(6, "payment_hash", "bytes"),
  F(7, "announcement", "string"),
  F(8, "msat", "uint64"),
  F(9, "received_msat", "uint64"),
  F(10, "settled_at", "uint64"),
  F(11, "seconds", "uint64"),
  F(12, "held_msat", "uint64"),
  F(13, "held_reason", "enum", { enumNames: HELD_NAMES }),
  F(14, "overpaid_msat", "uint64"),
  F(15, "surplus", "bool"),
  F(16, "paid_until", "uint64"),
  F(17, "booked_at", "uint64"),
]);
const paymentReceiptDef = def("sharenote.snp07.v1.PaymentReceipt", [M(1, "body", () => paymentBodyDef), F(2, "sig", "bytes"), F(3, "tag", "string")]);
const adjustmentBodyDef = def("sharenote.snp07.v1.AdjustmentBody", [
  F(1, "adjust_id", "string"),
  F(2, "key", "bytes"),
  F(3, "group", "string"),
  M(4, "prepaid", () => prepaidDef, { oneof: "entitlement" }),
  F(5, "credit_seq", "uint64"),
  F(6, "reason", "string"),
  F(7, "created_at", "uint64"),
  F(8, "previous_paid_until", "uint64"),
  F(9, "seconds", "sint64"),
  F(10, "counterpart", "bytes"),
]);

// ---------------------------------------------------------------------------------------------- handles

/** Message handles: create, encode, decode, canonical. */
export const pb = {
  Any: messageType<Any>(anyDef),
  Status: messageType<Status>(statusDef),
  ErrorInfo: messageType<ErrorInfo>(errorInfoDef),
  Amount: messageType<Amount>(amountDef),
  WorkRequest: messageType<WorkRequest>(workRequestDef),
  ChainPayout: messageType<ChainPayout>(chainPayoutDef),
  Template: messageType<TemplateMsg>(templateDef),
  Heartbeat: messageType<HeartbeatMsg>(heartbeatDef),
  Full: messageType<Full>(fullDef),
  AuxTree: messageType<AuxTreeMsg>(auxTreeDef),
  AuxEntry: messageType<AuxEntry>(auxEntryDef),
  AuxCommit: messageType<AuxCommitMsg>(auxCommitDef),
  AuxRef: messageType<AuxRef>(auxRefDef),
  AuxDelta: messageType<AuxDelta>(auxDeltaDef),
  Omitted: messageType<OmittedMsg>(omittedDef),
  ChainEventsRequest: messageType<ChainEventsRequest>(chainEventsRequestDef),
  ChainEvent: messageType<ChainEvent>(chainEventDef),
  BlockSubmission: messageType<BlockSubmission>(blockSubmissionDef),
  BlockResult: messageType<BlockResult>(blockResultDef),
  ChainResult: messageType<ChainResult>(chainResultDef),
  BlockStatusRequest: messageType<BlockStatusRequest>(blockStatusRequestDef),
  BlockRef: messageType<BlockRef>(blockRefDef),
  BlockState: messageType<BlockState>(blockStateDef),
  StatusReceipt: messageType<StatusReceipt>(statusReceiptDef),
  StatusBody: messageType<StatusBody>(statusBodyDef),
  SubmitReceipt: messageType<SubmitReceipt>(submitReceiptDef),
  ReceiptBody: messageType<ReceiptBody>(receiptBodyDef),
  BlockReport: messageType<BlockReportMsg>(blockReportDef),
  CheckedTemplate: messageType<CheckedTemplate>(checkedTemplateDef),
  ChainHeader: messageType<ChainHeader>(chainHeaderDef),
  ChainInfoRequest: messageType<ChainInfoRequest>(chainInfoRequestDef),
  ChainInfoResponse: messageType<ChainInfoResponse>(chainInfoResponseDef),
  VersionInfo: messageType<VersionInfo>(versionInfoDef),
  VersionGroup: messageType<VersionGroup>(versionGroupDef),
  ChainView: messageType<ChainView>(chainViewDef),
  HeaderAt: messageType<HeaderAt>(headerAtDef),
  AccountRequest: messageType<AccountRequest>(accountRequestDef),
  AccountInfo: messageType<AccountInfo>(accountInfoDef),
  SessionVersion: messageType<SessionVersion>(sessionVersionDef),
  FeeOnlyAccess: messageType<FeeOnlyAccess>(feeOnlyDef),
  Prepaid: messageType<Prepaid>(prepaidDef),
  NextVersion: messageType<NextVersion>(nextVersionDef),
  CreditEntry: messageType<CreditEntry>(creditEntryDef),
  ZapCredit: messageType<ZapCredit>(zapCreditDef),
  ManualCredit: messageType<ManualCredit>(manualCreditDef),
  AdjustmentCredit: messageType<AdjustmentCredit>(adjustmentCreditDef),
  AdjustmentBody: messageType<AdjustmentBody>(adjustmentBodyDef),
  HeldPayment: messageType<HeldPayment>(heldPaymentDef),
  PaymentReceipt: messageType<PaymentReceipt>(paymentReceiptDef),
  PaymentBody: messageType<PaymentBody>(paymentBodyDef),
} as const;

/** The gRPC service name and its methods' full names (the NIP-98 `u` is the endpoint url followed by one). */
export const SERVICE = "sharenote.snp07.v1.Templates";
/** Full method names, `/sharenote.snp07.v1.Templates/<Method>`. */
export const METHODS = {
  WorkStream: `/${SERVICE}/WorkStream`,
  SubmitBlock: `/${SERVICE}/SubmitBlock`,
  BlockStatus: `/${SERVICE}/BlockStatus`,
  ChainEvents: `/${SERVICE}/ChainEvents`,
  ChainInfo: `/${SERVICE}/ChainInfo`,
  Account: `/${SERVICE}/Account`,
} as const;

/**
 * The enums of the tables above by their value-name table, with each enum's full name (for the descriptor,
 * snp07/descriptor.ts): an enum field's `enumNames` is one of these.
 *
 * @internal
 */
export const ENUM_TYPES: ReadonlyMap<Readonly<Record<number, string>>, { readonly name: string; readonly values: Readonly<Record<string, number>>; readonly prefix: string }> = new Map([
  [UNIT_NAMES, { name: "sharenote.types.v1.Unit", values: Unit, prefix: "UNIT_" }],
  [MERGE_NAMES, { name: "sharenote.types.v1.MergeScheme", values: MergeScheme, prefix: "MERGE_SCHEME_" }],
  [STATE_NAMES, { name: "sharenote.snp07.v1.State", values: State, prefix: "STATE_" }],
  [HELD_NAMES, { name: "sharenote.snp07.v1.HeldReason", values: HeldReason, prefix: "HELD_REASON_" }],
  [KIND_NAMES, { name: "sharenote.snp07.v1.ChainEvent.Kind", values: EventKind, prefix: "KIND_" }],
]);

/** Each method of {@link SERVICE}: its request and response messages and which side streams. */
export const METHOD_TYPES = {
  WorkStream: { input: "WorkRequest", output: "Template", clientStreaming: false, serverStreaming: true },
  SubmitBlock: { input: "BlockSubmission", output: "BlockResult", clientStreaming: false, serverStreaming: false },
  BlockStatus: { input: "BlockStatusRequest", output: "BlockState", clientStreaming: false, serverStreaming: true },
  ChainEvents: { input: "ChainEventsRequest", output: "ChainEvent", clientStreaming: false, serverStreaming: true },
  ChainInfo: { input: "ChainInfoRequest", output: "ChainInfoResponse", clientStreaming: false, serverStreaming: false },
  Account: { input: "AccountRequest", output: "AccountInfo", clientStreaming: false, serverStreaming: true },
} as const satisfies Record<keyof typeof METHODS, { input: keyof typeof pb; output: keyof typeof pb; clientStreaming: boolean; serverStreaming: boolean }>;
