/**
 * Refusals (SNP-07 §Refusals): the v1 code table with each code's gRPC status and class, the client's class rule,
 * the downgrade for a client without a code's feature, and the gRPC status (google.rpc.Status with an ErrorInfo
 * and, for a signed SubmitBlock refusal, the receipt) both ways. Also the negotiation reactions (§Negotiation).
 *
 * @module
 */
import { type AccountInfo, type CreditEntry, type ErrorInfo, type Status, type SubmitReceipt, State, EventKind, HeldReason, pb } from "./messages.js";
import { MAX_FEATURES, OMITTED_CODES, OMITTED_REASONS, type Omitted, featureName } from "./template.js";
import { WireError } from "./wire.js";
import { errName } from "./errors.js";

/** The google.rpc.ErrorInfo domain of every SNP-07 refusal. */
export const DOMAIN = "snp07";

/**
 * A client's reaction class. `request`: final for this request alone — no source change, no hold; the client shows
 * it (a submission refused for itself, a BlockStatus lookup of a block not the caller's or past retention).
 */
export type Class = "fault" | "ineligible" | "config" | "request";

/** gRPC status codes used by the table. */
export const GrpcCode = {
  OK: 0,
  CANCELLED: 1,
  INVALID_ARGUMENT: 3,
  NOT_FOUND: 5,
  PERMISSION_DENIED: 7,
  RESOURCE_EXHAUSTED: 8,
  FAILED_PRECONDITION: 9,
  UNAVAILABLE: 14,
  UNAUTHENTICATED: 16,
} as const;

const G = GrpcCode;
/** The append-only v1 table: each code's gRPC status and default class. */
const V1: ReadonlyMap<string, readonly [number, Class]> = new Map([
  ["subscription-ended", [G.PERMISSION_DENIED, "ineligible"]],
  ["version-not-accepted", [G.FAILED_PRECONDITION, "config"]],
  ["key-blocked", [G.PERMISSION_DENIED, "ineligible"]],
  ["group-unknown", [G.INVALID_ARGUMENT, "config"]],
  ["group-withdrawn", [G.FAILED_PRECONDITION, "ineligible"]],
  ["chain-not-offered", [G.INVALID_ARGUMENT, "config"]],
  ["address-invalid", [G.INVALID_ARGUMENT, "config"]],
  ["capacity-full", [G.RESOURCE_EXHAUSTED, "ineligible"]],
  ["rate-limited", [G.RESOURCE_EXHAUSTED, "fault"]],
  ["stream-replaced", [G.CANCELLED, "fault"]],
  ["degraded", [G.UNAVAILABLE, "ineligible"]],
  ["self-check-failed", [G.UNAVAILABLE, "fault"]],
  ["draining", [G.UNAVAILABLE, "fault"]],
  ["instance-unsynced", [G.UNAVAILABLE, "fault"]],
  ["unavailable-storage", [G.UNAVAILABLE, "fault"]],
  ["auth-invalid", [G.UNAUTHENTICATED, "config"]],
  ["auth-replayed", [G.UNAUTHENTICATED, "fault"]],
  ["template-unknown", [G.NOT_FOUND, "fault"]],
  ["block-malformed", [G.INVALID_ARGUMENT, "request"]],
  ["coinbase-mismatch", [G.INVALID_ARGUMENT, "request"]],
  ["target-not-met", [G.INVALID_ARGUMENT, "request"]],
  ["block-unknown", [G.NOT_FOUND, "request"]],
  ["block-expired", [G.NOT_FOUND, "request"]],
  ["refused-fault", [G.UNAVAILABLE, "fault"]],
  ["refused-ineligible", [G.FAILED_PRECONDITION, "ineligible"]],
  ["refused-config", [G.FAILED_PRECONDITION, "config"]],
  ["refused-request", [G.FAILED_PRECONDITION, "request"]],
]);

/** The v1 refusal codes, sorted. */
export function v1Codes(): string[] {
  return [...V1.keys()].sort();
}

/** Whether `code` is in the v1 table. */
export function isV1Code(code: string): boolean {
  return V1.has(code);
}

/** The feature table: a code added after v1, the feature that names it and its class. Empty in v1. */
const POST_V1: ReadonlyMap<string, { feature: string; class: Class }> = new Map();

/**
 * The class a client reacts by for `code`: an unknown code is a fault, metadata.class is never read, and
 * group-unknown with why = served-elsewhere is a fault.
 */
export function classOf(code: string, metadata: Readonly<Record<string, string>> = {}): Class {
  const info = V1.get(code);
  if (!info) return "fault";
  if (code === "group-unknown" && Object.hasOwn(metadata, "why") && metadata.why === "served-elsewhere") return "fault";
  return info[1];
}

/**
 * A client's whole reaction to one refusal of one method (SNP-07 §Refusals): the class, and for rate-limited and the
 * SubmitBlock codes the method's own rule. `resubmit`: the SubmitBlock resubmit rule applies (template-unknown, a
 * fault on SubmitBlock), retry_after ignored. `retryAfter`: seconds to wait before retrying this endpoint
 * (rate-limited, draining), capped at 60 s on WorkStream (and for draining); 0 when the class decides alone.
 */
export interface RefusalReaction {
  readonly class: Class;
  readonly resubmit: boolean;
  readonly retryAfter: bigint;
}

/** Caps rate-limited's retry_after on WorkStream, in seconds. */
export const MAX_STREAM_RETRY_AFTER = 60n;

/** A decimal uint64 as Go's strconv.ParseUint reads it (no sign, no space), or undefined. */
function parseU64(s: string | undefined): bigint | undefined {
  if (s === undefined || !/^[0-9]+$/.test(s)) return undefined;
  const n = BigInt(s);
  return n <= 0xffffffffffffffffn ? n : undefined;
}

/**
 * The reaction to `code` with metadata `md` on `method` — the full gRPC method name or the bare method
 * ("SubmitBlock") — by the class table and its per-method rules. An unknown code is a fault.
 */
export function reactionOf(method: string, code: string, md: Readonly<Record<string, string>> = {}): RefusalReaction {
  const m = method.slice(method.lastIndexOf("/") + 1);
  const cls = classOf(code, md);
  if (m === "SubmitBlock" && (cls === "fault" || code === "template-unknown")) return { class: cls, resubmit: true, retryAfter: 0n };
  let retryAfter = 0n;
  if (code === "rate-limited" || code === "draining") {
    let n = parseU64(Object.hasOwn(md, "retry_after") ? md.retry_after : undefined) ?? 1n;
    if ((m === "WorkStream" || code === "draining") && n > MAX_STREAM_RETRY_AFTER) n = MAX_STREAM_RETRY_AFTER;
    retryAfter = n;
  }
  return { class: cls, resubmit: false, retryAfter };
}

/** The code an NSP sends to a client with `features`: the code itself when v1 or its feature named, else refused-<class>. */
export function downgrade(code: string, features: readonly string[]): string {
  if (isV1Code(code)) return code;
  const p = POST_V1.get(code);
  if (p && features.includes(p.feature)) return code;
  return `refused-${p ? p.class : "fault"}`;
}

/** An SNP-07 refusal: a code, its parameters, a message and, on a signable SubmitBlock refusal, its receipt. */
export class Refusal extends Error {
  /** Set by the block check for a refusal after the proof-of-work check (signable). */
  afterPoW = false;
  receipt?: SubmitReceipt;

  constructor(
    readonly code: string,
    message: string,
    readonly metadata: Record<string, string> = {},
  ) {
    super(message);
    this.name = "Refusal";
  }

  /** Whether the refusal may carry a receipt: only coinbase-mismatch and block-malformed found after the PoW check. */
  signable(): boolean {
    return this.afterPoW && (this.code === "coinbase-mismatch" || this.code === "block-malformed");
  }

  /** The gRPC status code of the refusal (UNAVAILABLE for an unknown code). */
  grpcCode(): number {
    return V1.get(this.code)?.[0] ?? G.UNAVAILABLE;
  }

  /** The ErrorInfo it carries: domain snp07, reason the code, metadata with class (for display). */
  errorInfo(): ErrorInfo {
    return pb.ErrorInfo.create({ domain: DOMAIN, reason: this.code, metadata: { ...this.metadata, class: classOf(this.code, this.metadata) } });
  }

  /** The google.rpc.Status: code, message, the ErrorInfo and the receipt (when set) as details. */
  status(): Status {
    const details = [pb.Any.create({ typeUrl: "type.googleapis.com/google.rpc.ErrorInfo", value: pb.ErrorInfo.encode(this.errorInfo()) })];
    if (this.receipt) details.push(pb.Any.create({ typeUrl: "type.googleapis.com/sharenote.snp07.v1.SubmitReceipt", value: pb.SubmitReceipt.encode(this.receipt) }));
    return pb.Status.create({ code: this.grpcCode(), message: this.message, details });
  }

  /** The `grpc-status-details-bin` bytes: the encoded Status. */
  statusBytes(): Uint8Array {
    return pb.Status.encode(this.status());
  }
}

/**
 * Reads an SNP-07 refusal from a gRPC status (decoded, or its `grpc-status-details-bin` bytes): the first snp07
 * ErrorInfo's reason and metadata (class dropped: a client reacts by {@link classOf}), the message, and a
 * SubmitReceipt detail when one is attached. `undefined` when the status carries no snp07 ErrorInfo or does not
 * decode.
 */
export function parseRefusal(st: Status | Uint8Array): Refusal | undefined {
  let s: Status;
  try {
    s = st instanceof Uint8Array ? pb.Status.decode(st) : st;
  } catch (e) {
    if (e instanceof WireError) return undefined;
    throw e;
  }
  let r: Refusal | undefined;
  let receipt: SubmitReceipt | undefined;
  for (const d of s.details) {
    try {
      if (d.typeUrl === "type.googleapis.com/google.rpc.ErrorInfo") {
        const x = pb.ErrorInfo.decode(d.value);
        if (x.domain === DOMAIN && !r) {
          const md = { ...x.metadata };
          delete md.class;
          r = new Refusal(x.reason, s.message, md);
        }
      } else if (d.typeUrl === "type.googleapis.com/sharenote.snp07.v1.SubmitReceipt") receipt = pb.SubmitReceipt.decode(d.value);
    } catch (e) {
      if (!(e instanceof WireError)) throw e;
    }
  }
  if (r) r.receipt = receipt;
  return r;
}

/**
 * Reads a signed list of feature names (WorkRequest.features, SNP-07 §Negotiation): each element is one name, never
 * split or trimmed; an element outside the grammar ({@link featureName}) is skipped, a repeat counts once, and only
 * the first {@link MAX_FEATURES} elements are read (skipped ones count).
 */
export function parseFeatureList(list: readonly string[]): string[] {
  const out: string[] = [];
  for (const f of list.slice(0, MAX_FEATURES)) if (featureName(f) && !out.includes(f)) out.push(f);
  return out;
}

/**
 * Reads the snp-features metadata header (SNP-07 §Negotiation): names separated by ",", each with ASCII spaces and
 * tabs around it dropped (no other character is trimmed); absent ⇒ the v1 set (empty). A name outside the grammar
 * ({@link featureName}) is skipped and a repeat counts once; only the first {@link MAX_FEATURES} (32) comma-separated
 * elements are read — a skipped or repeated one counts among them (P3R4-EXT-06), as the signed list is read.
 */
export function parseFeatures(header: string): string[] {
  const out: string[] = [];
  // only the first MAX_FEATURES comma-separated elements: a skipped or repeated one counts among them (P3F3-9)
  for (const raw of header.split(",", MAX_FEATURES)) {
    const f = raw.replace(/^[ \t]+|[ \t]+$/g, "");
    if (featureName(f) && !out.includes(f)) out.push(f);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------- negotiation

/** What a reader does with a value outside the v1 set (SNP-07 §Negotiation). */
export type Reaction = "reopen" | "mine-on" | "show-unknown" | "ignore" | "fault" | "accept";

/** More than REOPEN_LIMIT reopens for unknown values within REOPEN_WINDOW_MS make the endpoint a fault. */
export const REOPEN_WINDOW_MS = 10 * 60_000;
export const REOPEN_LIMIT = 3;

/** Counts a stream's reopens for unknown values (times in ms). */
export class ReopenBudget {
  private at: number[] = [];
  /** Records a reopen at `nowMs` and reports whether the endpoint is now a fault. */
  reopen(nowMs: number): boolean {
    this.at = this.at.filter((t) => nowMs - t < REOPEN_WINDOW_MS);
    this.at.push(nowMs);
    return this.at.length > REOPEN_LIMIT;
  }
}

/** The reaction to an Omitted entry: every one is "mine on without that chain"; a v1 code and reason is `accept`. */
export function omittedReaction(o: Pick<Omitted, "code" | "reason">): Reaction {
  return OMITTED_CODES.includes(o.code) && OMITTED_REASONS.includes(o.reason) ? "accept" : "mine-on";
}

const STATE_NAMES = Object.fromEntries(Object.entries(State).map(([k, v]) => [v, k.toLowerCase()]));

/** A state's name in text and tags; "unknown" for a value outside the v1 set. */
export function stateName(s: number): string {
  return s > State.UNSPECIFIED && s <= State.ORPHANED ? STATE_NAMES[s]! : "unknown";
}

/** The reaction to a ChainEvent kind: an unknown one is ignored. */
export function eventKindReaction(k: number): Reaction {
  return k === EventKind.CONNECTED || k === EventKind.DISCONNECTED ? "accept" : "ignore";
}

/** The reaction to a refusal code: an unknown one is a fault. */
export function codeReaction(code: string): Reaction {
  return isV1Code(code) ? "accept" : "fault";
}

// ---------------------------------------------------------------------------------------------- reasons, account unknowns

/**
 * The reason codes of ChainResult.reason and BlockState.reason (SNP-07 §Verdicts): a closed, append-only list —
 * never node text, which BlockState.node_text carries. A reason outside it is shown as unknown.
 */
export const REASON_NOT_DELIVERED = "not-delivered";
export const REASON_UNTRACKED = "untracked";
export const REASON_NODE_REJECTED = "node-rejected";
/**
 * The reason list for display (SNP-07 §Verdicts): append-only — a reason a feature adds is appended here. It is NOT the
 * v1 receipt list (receipt.ts, unexported), which is frozen (P3F6-7).
 */
const DISPLAY_REASONS: readonly string[] = ["aux-root-mismatch", REASON_NOT_DELIVERED, REASON_UNTRACKED, REASON_NODE_REJECTED, "block-malformed", "coinbase-mismatch"];

/**
 * A copy of the reason list for display (SNP-07 §Verdicts): the four reasons and the two signed refusal codes. A copy,
 * so no importer changes what this package shows or accepts.
 */
export function reasonCodes(): string[] {
  return [...DISPLAY_REASONS];
}

/** Whether `r` is "" or a code of the reason list for display. A v1 receipt is checked against its own frozen list. */
export function reasonKnown(r: string): boolean {
  return r === "" || DISPLAY_REASONS.includes(r);
}


/** The reaction to a ChainResult or BlockState reason: a code outside {@link reasonCodes} is shown as unknown, never as node text. */
export function blockReasonReaction(reason: string): Reaction {
  return reasonKnown(reason) ? "accept" : "show-unknown";
}

/**
 * The reaction to AccountInfo.entitlement: prepaid and feeOnly are known; unset or another case is
 * `needs-newer-client` — no order, no auto-renew, no Renew for that group; mine only while WorkStream admits the key.
 */
export function entitlementReaction(info: Pick<AccountInfo, "entitlement">): AccountReaction {
  const c = info.entitlement?.case;
  return c === "prepaid" || c === "feeOnly" ? "accept" : "needs-newer-client";
}

/** The reaction to a CreditEntry's source: zap, manual and adjustment are known; another is shown unknown, never paid time. */
export function creditSourceReaction(c: Pick<CreditEntry, "source">): AccountReaction {
  const k = c.source?.case;
  return k === "zap" || k === "manual" || k === "adjustment" ? "accept" : "show-unknown-not-paid";
}

/** The reaction to a HeldPayment's reason: the v1 values but UNSPECIFIED and the reserved UNMAPPABLE (never sent) are known. */
export function heldReasonReaction(r: number): AccountReaction {
  return r === HeldReason.VERSION_SUPERSEDED || r === HeldReason.OVER_CAP || r === HeldReason.NEXT_PENDING || r === HeldReason.OVERPAID ? "accept" : "show-unknown-not-paid";
}

/** The credit reasons of ManualCredit and AdjustmentCredit a v1 reader knows. */
export const MANUAL_REASONS: readonly string[] = Object.freeze(["outage", "unassigned", "own", "correction"]);
export const ADJUSTMENT_REASONS: readonly string[] = Object.freeze(["decrease", "transfer"]);

/** The reaction to a manual or adjustment credit's reason: an unknown one is display only. */
export function creditReasonReaction(reason: string, adjustment: boolean): AccountReaction {
  return (adjustment ? ADJUSTMENT_REASONS : MANUAL_REASONS).includes(reason) ? "accept" : "display-only";
}

/** The reactions to the money-bearing unknowns of Account. */
export type AccountReaction = "accept" | "needs-newer-client" | "show-unknown-not-paid" | "display-only";

/**
 * The stable code of an error this package threw (SNP-07 §Error codes, P3F3-8): a UI keys its text by it. A
 * {@link Refusal} gives its wire code; a block report error its `why` (`receipt-*`, `claim-version`, `report-claim`,
 * `report`); `""` for none or an error this package did not throw. go-sharenote's `snp07.ErrorCode`.
 */
export function errorCode(err: unknown): string {
  if (err instanceof Refusal) return err.code;
  const n = errName(err);
  return n === null || n === "other" ? "" : n;
}
