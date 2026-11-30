/**
 * A block's signed states (SNP-07 §Verdicts, §Status receipts, §Block states, H5-EV-1): the move table, the one rule
 * that turns a block's signed verdicts into the state a client shows as the NSP's word, and the offline check of one
 * block row's receipts. A client's write path and a third-party verifier run the same functions.
 *
 * @module
 */
import { bytesEqual, MAX_U64 } from "../bytes.js";
import { Snp07Error } from "./errors.js";
import { type ChainResult, State, type StatusReceipt, type SubmitReceipt } from "./messages.js";
import { type AnnouncedVersion, RECEIPT_SLACK, refusalReason, verifyReceipt } from "./receipt.js";
import { verifyStatus } from "./signed.js";

/** Whether a verdict state never moves again: rejected (never flips), matured and orphaned (final at maturity). */
const final = (s: number) => s === State.REJECTED || s === State.MATURED || s === State.ORPHANED;
/** Whether s is a v1 verdict state (PENDING … ORPHANED). */
const validState = (s: number) => Number.isInteger(s) && s >= State.PENDING && s <= State.ORPHANED;

/**
 * Whether a block's verdict may go from one state to the next a later reading gives (SNP-07 §Verdicts): a state may
 * stay (a new reason, a fresh receipt of the same verdict); rejected, matured and orphaned never move; nothing goes
 * back to pending; pending, accepted and stale may reach any other state — a reading may miss the states in between.
 * Both must be v1 states.
 */
export function canMove(from: number, to: number): boolean {
  if (!validState(from) || !validState(to)) return false;
  if (from === to) return true;
  return !final(from) && to !== State.PENDING;
}

/**
 * One signed verdict of a block in the order the client received it: the state and reason a submit receipt's chain
 * result or a status receipt signs, and its signed time (received_at or recorded_at, unix ms on the NSP's clock).
 */
export interface Verdict {
  state: number;
  reason: string;
  at: bigint;
}

/**
 * A signed verdict the move table refuses, signed more than {@link RECEIPT_SLACK} after the state it would move:
 * evidence against the NSP (it signed both). `index` is the verdict's, `from` the state it would have moved.
 */
export interface Conflict {
  index: number;
  from: number;
  to: number;
}

/**
 * What a block's signed verdicts give ({@link proven}). `signed` is false when there is none: the state is then the
 * client's own word, never the NSP's. `state`, `reason` and `at` are the verdict that stands (`index` its position,
 * -1 none); `refused` lists the refusals of a submission ({@link refusalReason}) set aside while another verdict
 * exists; `ignored` the verdicts that moved nothing; `conflicts` the refused moves signed later than the slack.
 */
export interface ProvenState {
  signed: boolean;
  state: number;
  reason: string;
  at: bigint;
  index: number;
  refused: number[];
  ignored: number[];
  conflicts: Conflict[];
}

/**
 * The state a block's signed verdicts give, in the order the client received them (SNP-07 §Verdicts):
 *
 * - a refusal (a chain result whose reason is a {@link refusalReason}) is final for its submission, not a state of
 *   the block: while any other verdict exists it is set aside (`refused`); with only refusals, the first stands;
 * - the first other verdict stands; each next one v, after the standing state c: older than c by more than
 *   RECEIPT_SLACK (v.at + RECEIPT_SLACK < c.at) moves nothing (a late arrival); else a move {@link canMove} allows
 *   stands; else, signed more than RECEIPT_SLACK after c, it is a conflict, and within RECEIPT_SLACK it moves nothing
 *   (the endpoints' clocks may differ by that much: arrival order decides).
 *
 * It is pure: a client's write path and a verifier of its export give the same state from the same list. Times
 * saturate at 2^64 − 1 (every SDK reads the same times the same way).
 */
export function proven(vs: readonly Verdict[]): ProvenState {
  const p: ProvenState = { signed: false, state: State.UNSPECIFIED, reason: "", at: 0n, index: -1, refused: [], ignored: [], conflicts: [] };
  vs.forEach((v, i) => {
    if (refusalReason(v.reason)) p.refused.push(i);
  });
  vs.forEach((v, i) => {
    if (refusalReason(v.reason)) return;
    if (!p.signed) {
      Object.assign(p, { signed: true, state: v.state, reason: v.reason, at: v.at, index: i });
      return;
    }
    if (satAdd(v.at, RECEIPT_SLACK) < p.at) p.ignored.push(i);
    else if (canMove(p.state, v.state)) Object.assign(p, { state: v.state, reason: v.reason, at: v.at, index: i });
    else if (v.at > satAdd(p.at, RECEIPT_SLACK)) p.conflicts.push({ index: i, from: p.state, to: v.state });
    else p.ignored.push(i);
  });
  if (!p.signed && p.refused.length > 0) {
    const i = p.refused[0]!;
    const v = vs[i]!;
    Object.assign(p, { signed: true, state: v.state, reason: v.reason, at: v.at, index: i, refused: [] });
  }
  return p;
}

/** a + b, at most 2^64 − 1 (go-sharenote's satAdd: never past a uint64). */
const satAdd = (a: bigint, b: bigint): bigint => (a + b > MAX_U64 ? MAX_U64 : a + b);

/**
 * The earliest received_at of a block row's submit receipts (undefined when it holds none): the start of every status
 * receipt's window, recorded_at ≥ firstReceived − RECEIPT_SLACK (SNP-07 §Block states). A client's write path and a
 * verifier of its export take this one bound ({@link verifyBlockRow}; StatusAsked.sentAt).
 */
export function firstReceived(receipts: readonly RowReceipt[]): bigint | undefined {
  let lo: bigint | undefined;
  for (const r of receipts) {
    if (!r.submit) continue;
    const at = r.submit.body?.receivedAt ?? 0n;
    if (lo === undefined || at < lo) lo = at;
  }
  return lo;
}

/** One signed answer a client kept of a block: exactly one of `submit` (a SubmitBlock answer) or `status` (a BlockState's status receipt). */
export interface RowReceipt {
  submit?: SubmitReceipt;
  status?: StatusReceipt;
}

/**
 * One chain's block of a submission as a client records it: the block (raw byte order, 32 bytes) and height, the
 * submission's announcer — the author of the version the submission names, bound by the caller to the NSP the row
 * says it was sent to (never taken from a receipt or a version the receipts name: a client could pin a version of its
 * own) — group, submitter (the client key) and submissionDigest (SHA-256 of the bytes sent), the
 * signed answers kept, in the order received, and the state the row claims — `claimSigned` true: the NSP's signed
 * verdict `claimState` / `claimReason`; false: the client's own word (no signed verdict).
 */
export interface BlockRow {
  chain: string;
  block: Uint8Array;
  height: bigint;
  announcer: Uint8Array;
  group: string;
  submitter: Uint8Array;
  submissionDigest: Uint8Array;
  receipts: readonly RowReceipt[];
  claimSigned: boolean;
  claimState: number;
  claimReason: string;
}

/**
 * A problem of one receipt of a block row (`index`; -1: the row's claim, and `proven` is then what the signed
 * verdicts give). Its `code` is the SNP-07 error's, `err` that error.
 */
export class RowError extends Snp07Error {
  constructor(
    readonly index: number,
    readonly err: Snp07Error,
    readonly proven?: ProvenState,
  ) {
    super(err.code, err.detail);
    this.name = "RowError";
    this.message = index < 0 ? err.message : `receipt ${index}: ${err.message}`;
  }
}

/**
 * Checks one block row offline (H5-EV-1) and returns what its signed verdicts prove. Every receipt must hold, else a
 * {@link RowError} names the first that does not:
 *
 * - a submit receipt: {@link verifyReceipt} under versions; its submitter, announcer, group and submission_digest are
 *   the row's (`receipt-other`); it holds a chain result for the row's chain with the row's block and height
 *   (`receipt-other`); received_at ≤ exportedAt + RECEIPT_SLACK (`receipt-time`);
 * - a status receipt: {@link verifyStatus} under versions; it names the row's submitter, announcer, group, chain,
 *   block and height (`status-other`); recorded_at within [{@link firstReceived} − RECEIPT_SLACK (no lower bound
 *   without a submit receipt), exportedAt + RECEIPT_SLACK] (`status-time`).
 *
 * A row whose announcer is 32 zero bytes verifies no receipt (`receipt-key` at the first receipt): the caller binds
 * it. Times saturate at 2^64 − 1.
 *
 * Then {@link proven} over the verdicts in the row's order, and the claim (`row-claim`, index -1): with a signed
 * verdict the row must claim it signed, state and reason exactly; without one, it must not claim a signed state.
 * exportedAt is unix ms (the client's export time). versions are every announcement version the client pinned.
 */
export function verifyBlockRow(row: BlockRow, versions: readonly AnnouncedVersion[], exportedAt: bigint): ProvenState {
  const hi = satAdd(exportedAt, RECEIPT_SLACK);
  const first = firstReceived(row.receipts) ?? 0n;
  const lo = first > RECEIPT_SLACK ? first - RECEIPT_SLACK : 0n;
  const noAnnouncer = row.announcer.every((b) => b === 0);
  const vs: Verdict[] = [];
  row.receipts.forEach((r, i) => {
    if (noAnnouncer) throw new RowError(i, new Snp07Error("receipt-key", "the row names no announcer"));
    try {
      vs.push(rowVerdict(row, r, versions, lo, hi));
    } catch (e) {
      if (e instanceof Snp07Error) throw new RowError(i, e);
      throw e;
    }
  });
  const p = proven(vs);
  if (p.signed && (!row.claimSigned || row.claimState !== p.state || row.claimReason !== p.reason))
    throw new RowError(-1, new Snp07Error("row-claim", `claimed ${row.claimState} "${row.claimReason}" (signed ${row.claimSigned}), the signed verdicts give ${p.state} "${p.reason}"`), p);
  if (!p.signed && row.claimSigned) throw new RowError(-1, new Snp07Error("row-claim", `claimed signed ${row.claimState} with no signed verdict`), p);
  return p;
}

/** Checks one receipt of row and returns its verdict for the row's chain. */
function rowVerdict(row: BlockRow, r: RowReceipt, versions: readonly AnnouncedVersion[], lo: bigint, hi: bigint): Verdict {
  if (!r.submit === !r.status) throw new Snp07Error("receipt-shape", "a row receipt holds neither or both kinds");
  if (r.submit) {
    verifyReceipt(r.submit, versions);
    const b = r.submit.body!;
    if (!bytesEqual(b.submitter, row.submitter) || !bytesEqual(b.announcer, row.announcer) || b.group !== row.group || !bytesEqual(b.submissionDigest, row.submissionDigest))
      throw new Snp07Error("receipt-other");
    const c: ChainResult | undefined = b.chains.find((x) => x.chain === row.chain);
    if (!c || !bytesEqual(c.block, row.block) || c.height !== row.height) throw new Snp07Error("receipt-other");
    if (b.receivedAt > hi) throw new Snp07Error("receipt-time");
    return { state: c.state, reason: c.reason, at: b.receivedAt };
  }
  const s = r.status!;
  verifyStatus(s, versions);
  const b = s.body!;
  if (!bytesEqual(b.submitter, row.submitter) || !bytesEqual(b.announcer, row.announcer) || b.group !== row.group || b.chain !== row.chain ||
    !bytesEqual(b.block, row.block) || b.height !== row.height)
    throw new Snp07Error("status-other");
  if (b.recordedAt < lo || b.recordedAt > hi) throw new Snp07Error("status-time");
  return { state: b.state, reason: b.reason, at: b.recordedAt };
}
