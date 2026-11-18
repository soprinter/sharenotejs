/**
 * Refusals (SNP-07 §Refusals): the v1 code table with each code's gRPC status and class, the client's class rule,
 * the downgrade for a client without a code's feature, and the gRPC status (google.rpc.Status with an ErrorInfo
 * and, for a signed SubmitBlock refusal, the receipt) both ways. Also the negotiation reactions (§Negotiation).
 *
 * @module
 */
import { type ErrorInfo, type Status, type SubmitReceipt, State, EventKind, pb } from "./messages.js";
import { OMITTED_CODES, OMITTED_REASONS, type Omitted } from "./template.js";
import { WireError } from "./wire.js";

/** The google.rpc.ErrorInfo domain of every SNP-07 refusal. */
export const DOMAIN = "snp07";

/** A client's reaction class. */
export type Class = "fault" | "ineligible" | "config";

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
  ["block-malformed", [G.INVALID_ARGUMENT, "config"]],
  ["coinbase-mismatch", [G.INVALID_ARGUMENT, "config"]],
  ["target-not-met", [G.INVALID_ARGUMENT, "config"]],
  ["block-unknown", [G.NOT_FOUND, "config"]],
  ["block-expired", [G.NOT_FOUND, "config"]],
  ["refused-fault", [G.UNAVAILABLE, "fault"]],
  ["refused-ineligible", [G.FAILED_PRECONDITION, "ineligible"]],
  ["refused-config", [G.FAILED_PRECONDITION, "config"]],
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

/** A feature name "<snp>.<feature>". */
function featureName(s: string): boolean {
  const i = s.indexOf(".");
  return i > 0 && i < s.length - 1 && !/[, ]/.test(s);
}

/** Reads the snp-features metadata: comma-separated names, malformed ones and repeats skipped; absent ⇒ none. */
export function parseFeatures(header: string): string[] {
  const out: string[] = [];
  for (const raw of header.split(",")) {
    const f = raw.trim();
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
