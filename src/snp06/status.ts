/**
 * SNP-06 statuses: the `kind:1731` rumor — build, split for size, parse (§Statuses).
 *
 * @module
 */
import { isLowerHex, isLowerHexOf, utf8ToBytes } from "../bytes.js";
import { type EventTemplate, type Rumor, type Tag, makeRumor, tagsNamed, createdAtOutOfRange } from "../nostr.js";
import { KIND_STATUS, type Reason, isReason, oneValue, parseNumber } from "./order.js";

/** The states of an order (SNP-06 §Statuses); `done` and `failed` are final. */
export const STATES = ["queued", "mining", "done", "failed"] as const;

/** An order's state. */
export type OrderState = (typeof STATES)[number];

/** Whether a state never changes again. */
export function isFinal(s: OrderState): boolean {
  return s === "done" || s === "failed";
}

/**
 * A status: an order's state, its reason exactly when failed, and the order's notes from index `from` on (record hex,
 * in delivery order; `from` absent or 0: every note delivered so far — SNP-06 §Statuses). A final status, unsplit or
 * as its first part, has `from` 0.
 */
export interface Status {
  /** The order's id (`e`). */
  readonly order: string;
  readonly state: OrderState;
  /** Exactly when `failed`. */
  readonly reason?: Reason;
  readonly notes: readonly string[];
  /** The index of the first note listed; absent ⇒ 0. */
  readonly from?: number;
  /** One of several statuses split for size: part `i` of `n`, 1 ≤ i ≤ n; each part's `from` is that of its own first note. */
  readonly part?: { readonly i: number; readonly n: number };
}

/** The index after a status's last note: its `from` plus its notes. */
export function statusEnd(s: Status): number {
  return (s.from ?? 0) + s.notes.length;
}

/** Thrown by {@link mergeStatus} for statuses that cannot be one. */
export class StatusMergeError extends Error {
  constructor() {
    super("snp06: the statuses do not merge");
    this.name = "StatusMergeError";
  }
}

/**
 * The status that replaces `s`, not yet sent, and the `later` status of the same order in the same state (SNP-06
 * §Statuses): it lists every note either lists — from the smaller `from` to the larger end, a note listed by both
 * taken from `later` — so it lists every note `s` listed. It is unsplit. Throws {@link StatusMergeError} for another
 * order, state or reason, or notes that leave a gap between them.
 */
export function mergeStatus(s: Status, later: Status): Status {
  const [sf, lf] = [s.from ?? 0, later.from ?? 0];
  const [se, le] = [statusEnd(s), statusEnd(later)];
  if (s.order !== later.order || s.state !== later.state || s.reason !== later.reason || Math.max(sf, lf) > Math.min(se, le)) throw new StatusMergeError();
  const from = Math.min(sf, lf);
  const notes: string[] = [];
  for (let i = from; i < Math.max(se, le); i++) notes.push(i >= lf && i < le ? later.notes[i - lf]! : s.notes[i - sf]!);
  const { part: _part, from: _from, ...rest } = later;
  return { ...rest, notes, ...(from ? { from } : {}) };
}

/** The status rumor's template: tags `e`, `state`, `reason` (when failed), `note`…, `from` (when not 0), `part` (when split). Throws when it would not pass {@link parseStatus}. */
export function statusTemplate(s: Status, createdAt: number): EventTemplate {
  const tags: Tag[] = [["e", s.order], ["state", s.state]];
  if (s.reason !== undefined) tags.push(["reason", s.reason]);
  tags.push(...s.notes.map((n) => ["note", n]));
  if (s.from) tags.push(["from", String(s.from)]);
  if (s.part) tags.push(["part", String(s.part.i), String(s.part.n)]);
  const t = { kind: KIND_STATUS, created_at: createdAt, tags, content: "" };
  if (!parseStatus(t)) throw new TypeError("invalid status");
  return t;
}

/** The size of a rumor as sent: the UTF-8 bytes of its JSON. */
function size(r: Rumor): number {
  return utf8ToBytes(JSON.stringify(r)).length;
}

/**
 * The status as `kind:1731` rumors from `provider`: one when its JSON fits `maxBytes` (absent: no limit), else split
 * into parts with the same `e` and `state`, the notes in order across them, each with `["part", i, n]` and the `from`
 * of its own first note. Throws when one note alone does not fit.
 */
export function statusRumors(s: Status, provider: string, createdAt: number, maxBytes?: number): Rumor[] {
  const rumor = (x: Status) => makeRumor(statusTemplate(x, createdAt), provider);
  const { part: _part, from: _from, ...whole } = s;
  const at = (from: number) => (from ? { from } : {});
  const one = rumor({ ...whole, ...at(s.from ?? 0) });
  if (maxBytes === undefined || size(one) <= maxBytes) return [one];
  const groups: string[][] = [];
  let cur: string[] = [];
  let from = s.from ?? 0; // the from of the part being filled
  const widest = { i: s.notes.length, n: s.notes.length }; // the part tag at its widest
  for (const n of s.notes) {
    if (size(rumor({ ...whole, notes: [...cur, n], ...at(from), part: widest })) > maxBytes) {
      if (cur.length === 0) throw new RangeError(`one note does not fit ${maxBytes} bytes`);
      groups.push(cur);
      from += cur.length;
      cur = [n];
      continue;
    }
    cur.push(n);
  }
  groups.push(cur);
  from = s.from ?? 0;
  return groups.map((notes, i) => {
    const r = rumor({ ...whole, notes, ...at(from), part: { i: i + 1, n: groups.length } });
    from += notes.length;
    return r;
  });
}

/**
 * Reads a `kind:1731` rumor: exactly one `e` (64 lowercase hex) and one `state`; exactly one reason SNP-06 defines
 * when `failed` and none otherwise; `note` tags of non-empty lowercase hex of even length; at most one
 * `["from", i]`, a decimal (absent: 0), which is 0 on a final status unsplit or as its first part; at most one
 * `["part", i, n]`, decimals with 1 ≤ i ≤ n. Else `undefined`.
 */
export function parseStatus(r: { kind: number; tags: Tag[] }): Status | undefined {
  if (r.kind !== KIND_STATUS || createdAtOutOfRange(r)) return undefined;
  const e = oneValue(r.tags, "e");
  const state = oneValue(r.tags, "state");
  if (e === undefined || !isLowerHexOf(e, 32) || state === undefined || !(STATES as readonly string[]).includes(state)) return undefined;
  const reasons = tagsNamed(r.tags, "reason");
  let reason: Reason | undefined;
  if (state === "failed") {
    const v = reasons[0]?.[0];
    if (reasons.length !== 1 || v === undefined || !isReason(v)) return undefined;
    reason = v;
  } else if (reasons.length > 0) return undefined;
  const notes: string[] = [];
  for (const t of tagsNamed(r.tags, "note")) {
    const v = t[0];
    if (v === undefined || v === "" || !isLowerHex(v)) return undefined;
    notes.push(v);
  }
  const parts = tagsNamed(r.tags, "part");
  let part: Status["part"];
  if (parts.length > 1) return undefined;
  if (parts.length === 1) {
    const i = parseNumber(parts[0]![0]);
    const n = parseNumber(parts[0]![1]);
    if (i === undefined || n === undefined || i < 1 || i > n) return undefined;
    part = { i, n };
  }
  const froms = tagsNamed(r.tags, "from");
  if (froms.length > 1) return undefined;
  let from = 0;
  if (froms.length === 1) {
    const f = parseNumber(froms[0]![0]);
    if (f === undefined) return undefined;
    from = f;
  }
  if (isFinal(state as OrderState) && from !== 0 && (!part || part.i === 1)) return undefined; // a final status lists every note
  return { order: e, state: state as OrderState, ...(reason !== undefined ? { reason } : {}), notes, ...(from ? { from } : {}), ...(part ? { part } : {}) };
}
