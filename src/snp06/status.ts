/**
 * SNP-06 statuses: the `kind:1731` rumor — build, split for size, parse (§Statuses).
 *
 * @module
 */
import { isLowerHex, isLowerHexOf, utf8ToBytes } from "../bytes.js";
import { type EventTemplate, type Rumor, type Tag, makeRumor, tagsNamed } from "../nostr.js";
import { KIND_STATUS, type Reason, isReason, oneValue, parseNumber } from "./order.js";

/** The states of an order (SNP-06 §Statuses); `done` and `failed` are final. */
export const STATES = ["queued", "mining", "done", "failed"] as const;

/** An order's state. */
export type OrderState = (typeof STATES)[number];

/** Whether a state never changes again. */
export function isFinal(s: OrderState): boolean {
  return s === "done" || s === "failed";
}

/** A status: an order's state, its reason exactly when failed, and every note delivered so far (record hex, in delivery order). */
export interface Status {
  /** The order's id (`e`). */
  readonly order: string;
  readonly state: OrderState;
  /** Exactly when `failed`. */
  readonly reason?: Reason;
  readonly notes: readonly string[];
  /** One of several statuses split for size: part `i` of `n`, 1 ≤ i ≤ n. */
  readonly part?: { readonly i: number; readonly n: number };
}

/** The status rumor's template: tags `e`, `state`, `reason` (when failed), `note`…, `part` (when split). Throws when it would not pass {@link parseStatus}. */
export function statusTemplate(s: Status, createdAt: number): EventTemplate {
  const tags: Tag[] = [["e", s.order], ["state", s.state]];
  if (s.reason !== undefined) tags.push(["reason", s.reason]);
  tags.push(...s.notes.map((n) => ["note", n]));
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
 * into parts with the same `e` and `state`, the notes in order across them, each with `["part", i, n]`. Throws when
 * one note alone does not fit.
 */
export function statusRumors(s: Status, provider: string, createdAt: number, maxBytes?: number): Rumor[] {
  const rumor = (x: Status) => makeRumor(statusTemplate(x, createdAt), provider);
  const { part: _part, ...whole } = s;
  const one = rumor(whole);
  if (maxBytes === undefined || size(one) <= maxBytes) return [one];
  const groups: string[][] = [];
  let cur: string[] = [];
  const widest = { i: s.notes.length, n: s.notes.length }; // the part tag at its widest
  for (const n of s.notes) {
    if (size(rumor({ ...whole, notes: [...cur, n], part: widest })) > maxBytes) {
      if (cur.length === 0) throw new RangeError(`one note does not fit ${maxBytes} bytes`);
      groups.push(cur);
      cur = [n];
      continue;
    }
    cur.push(n);
  }
  groups.push(cur);
  return groups.map((notes, i) => rumor({ ...whole, notes, part: { i: i + 1, n: groups.length } }));
}

/**
 * Reads a `kind:1731` rumor: exactly one `e` (64 lowercase hex) and one `state`; exactly one reason SNP-06 defines
 * when `failed` and none otherwise; `note` tags of non-empty lowercase hex of even length; at most one
 * `["part", i, n]`, decimals with 1 ≤ i ≤ n. Else `undefined`.
 */
export function parseStatus(r: { kind: number; tags: Tag[] }): Status | undefined {
  if (r.kind !== KIND_STATUS) return undefined;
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
  return { order: e, state: state as OrderState, ...(reason !== undefined ? { reason } : {}), notes, ...(part ? { part } : {}) };
}
