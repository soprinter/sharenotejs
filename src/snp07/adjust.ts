/**
 * Adjustments, the fold check and the billing state digest (SNP-07 §Crediting, plan §6.10): the canonical
 * AdjustmentBody an operator signs (kind:27235, u = snp07-adjust:<announcer>), its check against the sync entry it
 * rides on, and the incremental, order-independent sum of entry hashes.
 *
 * @module
 */
import { concatBytes, sha256Bytes, sha256Hex, u16be } from "../bytes.js";
import { type EventTemplate, type NostrEvent, verifyEvent } from "../nostr.js";
import { CLOCK_MARGIN, ADJUSTMENT_HEADROOM } from "./access.js";
import { KIND_HTTP_AUTH } from "./auth.js";
import { Snp07Error } from "./errors.js";
import { type AdjustmentBody, type Prepaid, pb } from "./messages.js";
import { UnknownFieldsError, WireError } from "./wire.js";

/** An adjustment event's u: this prefix and the announcer's pubkey (64 hex). */
export const ADJUST_URL_PREFIX = "snp07-adjust:";

/**
 * The canonical AdjustmentBody an adjustment event signs: its Prepaid carries only announcement, paid_until and
 * next, and nothing anywhere is an unknown field; previous_paid_until is the paid_until the adjustment was computed
 * on and seconds the signed change, paid_until − previous_paid_until — negative for a decrease, non-zero for a
 * transfer (each side of it) — so the body proves by how much the time moved, not only where it ended
 * (`adjust-body` otherwise).
 */
export function adjustmentBytes(b: AdjustmentBody): Uint8Array {
  const p = b.entitlement?.case === "prepaid" ? b.entitlement.value : undefined;
  if (!p || p.graceUntil !== 0n || p.creditSeq !== 0n || p.credits.length !== 0 || p.held.length !== 0 || p.carry !== 0n) throw new Snp07Error("adjust-body");
  if (!deltaFits(p.paidUntil, b.previousPaidUntil, b.seconds, b.reason)) throw new Snp07Error("adjust-body", "seconds is not paid_until − previous_paid_until, or its sign does not fit the reason");
  if (!counterpartFits(b)) throw new Snp07Error("adjust-body", "the counterpart does not fit the reason (a transfer names the other key, a decrease none)");
  try {
    return pb.AdjustmentBody.canonical(b);
  } catch (e) {
    if (e instanceof UnknownFieldsError) throw new Snp07Error("adjust-body");
    throw e;
  }
}

/** Whether seconds = until − prev exactly (as int64, no wrap) and its sign fits reason, one of the closed set decrease | transfer. */
export function deltaFits(until: bigint, prev: bigint, seconds: bigint, reason: string): boolean {
  const d = until - prev;
  if (d > (1n << 63n) - 1n || d < -(1n << 63n) || d !== seconds) return false;
  if (reason === "decrease") return seconds < 0n;
  if (reason === "transfer") return seconds !== 0n;
  return false; // a reason outside the closed set {decrease, transfer} has no canonical form
}

/** Whether b's counterpart fits its reason: a transfer names the other side's key (32 bytes, not b's own), a decrease none. */
export function counterpartFits(b: AdjustmentBody): boolean {
  const c = b.counterpart ?? new Uint8Array();
  if (b.reason === "transfer") return c.length === 32 && !(b.key.length === 32 && c.every((x, i) => x === b.key[i]));
  return c.length === 0;
}

/** The unsigned kind:27235 event of an adjustment: u = snp07-adjust:<announcer>, POST, payload = SHA-256 of the body. */
export function newAdjustmentEvent(body: Uint8Array, announcer: string, createdAt: number): EventTemplate {
  return {
    kind: KIND_HTTP_AUTH,
    created_at: createdAt,
    tags: [
      ["u", ADJUST_URL_PREFIX + announcer],
      ["method", "POST"],
      ["payload", sha256Hex(body)],
    ],
    content: "",
  };
}

/**
 * Checks an adjustment event over `body` and returns the decoded body: a signed kind:27235 whose one u is
 * snp07-adjust:<announcer>, one method POST and one payload SHA-256 of body (`adjust-event`), signed by the
 * announcer or an operator key (`adjust-signer`), body its own canonical encoding (`adjust-body`). Its created_at
 * is not windowed: an adjustment is self-contained, not bound to a call.
 */
export function verifyAdjustment(ev: NostrEvent, body: Uint8Array, announcer: string, operators: readonly string[]): AdjustmentBody {
  if (ev.kind !== KIND_HTTP_AUTH || !verifyEvent(ev)) throw new Snp07Error("adjust-event");
  const u: string[] = [];
  const method: string[] = [];
  const payload: string[] = [];
  for (const t of ev.tags) {
    if (t.length < 2) continue;
    if (t[0] === "u") u.push(t[1]!);
    else if (t[0] === "method") method.push(t[1]!);
    else if (t[0] === "payload") payload.push(t[1]!);
  }
  if (u.length !== 1 || u[0] !== ADJUST_URL_PREFIX + announcer || method.length !== 1 || method[0] !== "POST" || payload.length !== 1 || payload[0] !== sha256Hex(body))
    throw new Snp07Error("adjust-event");
  if (ev.pubkey !== announcer && !operators.includes(ev.pubkey)) throw new Snp07Error("adjust-signer");
  let b: AdjustmentBody;
  try {
    b = pb.AdjustmentBody.decode(body);
  } catch (e) {
    if (e instanceof WireError) throw new Snp07Error("adjust-body", e.message);
    throw e;
  }
  let again: Uint8Array;
  try {
    again = adjustmentBytes(b);
  } catch {
    throw new Snp07Error("adjust-body");
  }
  if (again.length !== body.length || again.some((x, i) => x !== body[i])) throw new Snp07Error("adjust-body");
  return b;
}

/** What an NSP does with an adjustment carried in a sync entry. */
export type AdjustVerdict = "applies" | "ignored" | "mismatch";

/** The versions of p in folded form at now: a next with from ≤ now + 60 s counts as the announcement. */
function folded(p: Prepaid | undefined, now: bigint): [string, string] {
  const ann = p?.announcement ?? "";
  const n = p?.next;
  if (!n) return [ann, ann];
  return [n.from <= now + CLOCK_MARGIN ? n.announcement : ann, n.announcement];
}

/**
 * Decides an adjustment (already verified) carried by a sync entry: it applies only when its credit_seq is above
 * the one held for (key, group), else it is ignored; an entry below the body — paid_until lower, a version (folded
 * form) older, or credit_seq not above the body's — is a mismatch. `order` compares version ids (negative: a older).
 */
export function checkAdjustment(heldCreditSeq: bigint, entry: Prepaid, body: AdjustmentBody, now: bigint, order: (a: string, b: string) => number): AdjustVerdict {
  if (body.creditSeq <= heldCreditSeq) return "ignored";
  const bp = body.entitlement?.case === "prepaid" ? body.entitlement.value : undefined;
  const [eAnn, eLast] = folded(entry, now);
  const [bAnn, bLast] = folded(bp, now);
  if (entry.paidUntil < (bp?.paidUntil ?? 0n) || order(eAnn, bAnn) < 0 || order(eLast, bLast) < 0 || entry.creditSeq <= body.creditSeq) return "mismatch";
  return "applies";
}

/** The credit_seq an adjustment body takes: the held value + 2^16 (undefined past 2^64 − 1). */
export function adjustmentCreditSeq(held: bigint): bigint | undefined {
  const v = held + ADJUSTMENT_HEADROOM;
  return held >= 0n && v <= (1n << 64n) - 1n ? v : undefined;
}

/**
 * Whether `entry` is the fold of `held` at now: held's next (from ≤ now + 60 s) became the announcement, next
 * cleared, paid_until and credit_seq unchanged — accepted at equal credit_seq.
 */
export function isFold(held: Prepaid, entry: Prepaid, now: bigint): boolean {
  const n = held.next;
  return n !== undefined && n.from <= now + CLOCK_MARGIN && entry.next === undefined && entry.announcement === n.announcement && entry.paidUntil === held.paidUntil && entry.creditSeq === held.creditSeq;
}

// ---------------------------------------------------------------------------------------------- state digest

/** Opens the canonical encoding of a billing entry hashed into the state digest. */
export const ENTRY_TAG = "snp07-entry-v1";

/**
 * SHA-256 of a live billing entry's canonical encoding: the tag, the 32-byte client key, the group as u16 length +
 * bytes, then the entitlement's canonical protobuf (`adjust-body` for one with unknown fields).
 */
export function entryHash(key: Uint8Array, group: string, p: Prepaid): Uint8Array {
  if (key.length !== 32) throw new RangeError("snp07: a client key is 32 bytes");
  const g = new TextEncoder().encode(group);
  if (g.length > 0xffff) throw new Snp07Error("adjust-body");
  let body: Uint8Array;
  try {
    body = pb.Prepaid.canonical(p);
  } catch (e) {
    if (e instanceof UnknownFieldsError) throw new Snp07Error("adjust-body");
    throw e;
  }
  return sha256Bytes(concatBytes(new TextEncoder().encode(ENTRY_TAG), key, u16be(g.length), g, body));
}

const MOD = 1n << 256n;

/**
 * The billing state digest: the sum mod 2^256 of entryHash over every live entry, big-endian — incremental and
 * order-independent; a corruption check, not a security boundary.
 */
export class StateDigest {
  private v = 0n;
  /** Adds an entry's hash. */
  add(h: Uint8Array): void {
    this.v = (this.v + hashInt(h)) % MOD;
  }
  /** Removes an entry's hash. */
  remove(h: Uint8Array): void {
    this.v = (this.v - hashInt(h) + MOD) % MOD;
  }
  /** The 32-byte digest. */
  bytes(): Uint8Array {
    const out = new Uint8Array(32);
    let x = this.v;
    for (let i = 31; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
    return out;
  }
}

function hashInt(h: Uint8Array): bigint {
  if (h.length !== 32) throw new RangeError("snp07: an entry hash is 32 bytes");
  let v = 0n;
  for (const b of h) v = (v << 8n) | BigInt(b);
  return v;
}
