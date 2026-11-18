/**
 * SNP-04 §Pricing: what an offer pays (pot or per_note), its stratum endpoints, per_note periods, the cap spent in
 * list order in units of 1/W(z) of the method's unit, a part's amounts, and an `ln:` guest's pay with its carry.
 * Exact integers throughout (`bigint`).
 *
 * @module
 */
import { isLowerHexOf } from "../bytes.js";
import { isXOnlyHex } from "../nostr.js";
import { weight } from "../snp01/index.js";
import type { Offer, OfferEvent } from "./index.js";

/** The shortest per_note settlement period, in seconds. */
export const MIN_PERIOD = 3600;
/** The largest count of seconds or items: 2^53 − 1. */
export const MAX_NUMBER = Number.MAX_SAFE_INTEGER;

/**
 * Whether the offer promises this reader pay it can count on (SNP-04 §The offer, §Pricing): a pricing case it knows
 * and the lightning method — for a pot, a reward in `sat` or `msat`, the units a zap pays ({@link potMsat}). Any other
 * offer pays it nothing; its contributions still count.
 */
export function pays(o: Pick<Offer, "pricing" | "methods"> & Partial<Pick<Offer, "reward">>): boolean {
  if (!o.methods.includes("lightning")) return false;
  if (o.pricing?.case === "per_note") return true;
  return o.pricing?.case === "pot" && o.reward !== undefined && potMsat(o.reward.unit, o.reward.amount) !== undefined;
}

/**
 * An amount of a pot's reward unit as the msat a zap pays it in (SNP-04 §Pot, SNP-05 §Settling): ×1000 for `sat`, ×1
 * for `msat` (exactly those names). `undefined` for any other unit — a pot in it is not paid over Lightning — or a
 * negative amount. Every payout planner and checker converts with it.
 */
export function potMsat(unit: string, amount: bigint): bigint | undefined {
  if (amount < 0n) return undefined;
  if (unit === "sat") return amount * 1000n;
  if (unit === "msat") return amount;
  return undefined;
}

/** Whether the offer is a per_note offer this reader settles: per_note with its one method lightning (rate and cap in Lightning msat). */
export function perNote(o: Pick<Offer, "pricing" | "methods"> & Partial<Pick<Offer, "reward">>): boolean {
  return o.pricing?.case === "per_note" && pays(o);
}

/** The per_note terms of an offer, or `undefined`. */
export function perNoteTerms(o: Pick<Offer, "pricing">): { rate: bigint; cap: bigint; period: number } | undefined {
  return o.pricing?.case === "per_note" ? (o.pricing as { rate: bigint; cap: bigint; period: number }) : undefined;
}

/** W: the weight of a note of exactly the offer's z; a per_note unit is 1/W of the method's unit. */
export function unitWeight(o: Pick<Offer, "zbit">): bigint {
  return weight(o.zbit);
}

/**
 * The bounds [start, end) of the offer's period `k` (SNP-04 §Per note): start = created_at + k·period, end = start +
 * period, the last cut at closes. `undefined` for a non-per_note offer, an offer created after 2^53 − 1, or a
 * period starting at or after closes, or starting or ending past 2^53 − 1.
 */
export function period(o: OfferEvent, k: number): { start: number; end: number } | undefined {
  const t = perNoteTerms(o);
  if (!t || !Number.isSafeInteger(k) || k < 0) return undefined;
  const max = BigInt(MAX_NUMBER);
  const created = BigInt(o.event.created_at);
  const p = BigInt(t.period);
  if (created > max || BigInt(k) > (max - created) / p) return undefined;
  const start = created + BigInt(k) * p;
  let end = start + p;
  if (o.closes !== undefined) {
    if (start >= BigInt(o.closes)) return undefined;
    if (BigInt(o.closes) < end) end = BigInt(o.closes);
  }
  if (end > max) return undefined; // no period starts or ends past 2^53 − 1
  return { start: Number(start), end: Number(end) };
}

/** The index of the period holding a note created at `t`; `undefined` before created_at, at or after closes, or not per_note. */
export function periodOf(o: OfferEvent, t: number): number | undefined {
  const terms = perNoteTerms(o);
  if (!terms || t < o.event.created_at || o.event.created_at > MAX_NUMBER) return undefined;
  const k = Math.floor((t - o.event.created_at) / terms.period);
  const p = period(o, k);
  return p && t < p.end ? k : undefined;
}

/** The index of the period [start, end), or `undefined` when it is not one of the offer's. */
export function isPeriod(o: OfferEvent, start: number, end: number): number | undefined {
  const k = periodOf(o, start);
  if (k === undefined) return undefined;
  const p = period(o, k)!;
  return p.start === start && p.end === end ? k : undefined;
}

/** One note in a period's list order for the cap: whom it credits (64 lowercase hex) and its SNP-01 weight. */
export interface Due {
  readonly identity: string;
  readonly weight: bigint;
}

/**
 * SNP-04 §Per note over notes in list order, the period's earlier notes having spent `capApplied` units: note k gets
 * p_k = min(w_k·rate, max(0, cap·W − spent)), in units of 1/W of the method's unit. Returns each p_k and the units
 * this run spent.
 */
export function spendCap(rate: bigint, cap: bigint, w: bigint, capApplied: bigint, notes: readonly Due[]): { paid: bigint[]; spent: bigint } {
  const budget = cap * w;
  let used = capApplied;
  let spent = 0n;
  const paid = notes.map((n) => {
    let due = n.weight * rate;
    let left = budget - used;
    if (left < 0n) left = 0n;
    if (due > left) due = left;
    used += due;
    spent += due;
    return due;
  });
  return { paid, spent };
}

/** The units notes of total weight `sum` spend from `capApplied` on: min(rate·sum, max(0, cap·W − capApplied)). */
export function spent(rate: bigint, cap: bigint, w: bigint, capApplied: bigint, sum: bigint): bigint {
  let left = cap * w - capApplied;
  if (left < 0n) left = 0n;
  const due = rate * sum;
  return due < left ? due : left;
}

/**
 * Each identity's amount for its notes in one receipt part (SNP-04 §Per note): ⌊Σ p_k / W⌋ over its notes, in the
 * method's unit, the remainder dropped — in order of each identity's first note — and the units the part spent.
 */
export function partAmounts(rate: bigint, cap: bigint, w: bigint, capApplied: bigint, notes: readonly Due[]): { amounts: { identity: string; amount: bigint }[]; spent: bigint } {
  const r = spendCap(rate, cap, w, capApplied, notes);
  const sums = new Map<string, bigint>();
  notes.forEach((n, i) => sums.set(n.identity, (sums.get(n.identity) ?? 0n) + r.paid[i]!));
  return { amounts: [...sums].map(([identity, s]) => ({ identity, amount: s / w })), spent: r.spent };
}

/**
 * An `ln:` guest's pay for one period (SNP-04 §Lightning-address guests): ⌊(carry + Σ w_s·rate) / W⌋ over the
 * weights of the targets its accepted shares were sent for; the remainder, in units of 1/W, is carried. It draws on no cap.
 */
export function lnGuestPay(rate: bigint, w: bigint, carry: bigint, shares: readonly bigint[]): { pay: bigint; rest: bigint } {
  let sum = carry;
  for (const s of shares) sum += s * rate;
  return { pay: sum / w, rest: sum % w };
}

// ---------------------------------------------------------------------------------------------- stratum

/** Reads a `stratum` tag's values: a stratum URL and a valid x-only rig key. */
export function parseStratum(v: readonly string[]): { url: string; rigKey: string } | undefined {
  const [url, rigKey] = v;
  if (url === undefined || rigKey === undefined || !isStratumUrl(url) || !isLowerHexOf(rigKey, 32) || !isXOnlyHex(rigKey)) return undefined;
  return { url, rigKey };
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/;

function isIpv6(h: string): boolean {
  let s = h;
  const v4 = /:((?:[0-9]{1,3}\.){3}[0-9]{1,3})$/.exec(s);
  let extra = 0;
  if (v4) {
    if (!IPV4.test(v4[1]!)) return false;
    s = `${s.slice(0, v4.index)}:0:0`;
    extra = 0;
  }
  const dbl = s.split("::");
  if (dbl.length > 2) return false;
  const groups = (x: string) => (x === "" ? [] : x.split(":"));
  const parts = dbl.flatMap(groups);
  if (!parts.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return dbl.length === 2 ? parts.length + extra <= 7 : parts.length === 8;
}

function isHostname(h: string): boolean {
  return h.length <= 253 && h.split(".").every((l) => /^[A-Za-z0-9-]{1,63}$/.test(l) && !l.startsWith("-") && !l.endsWith("-"));
}

/**
 * Whether `s` is `stratum+tcp://<host>:<port>` or `stratum+ssl://<host>:<port>`: a host (a DNS name or an IP
 * address, IPv6 in brackets) and a port from 1 to 65535 without leading zeros, nothing else.
 */
export function isStratumUrl(s: string): boolean {
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)$/.exec(s);
  if (!m) return false;
  const scheme = m[1]!.toLowerCase();
  const authority = m[2]!;
  if ((scheme !== "stratum+tcp" && scheme !== "stratum+ssl") || authority.includes("@")) return false;
  let host: string;
  let port: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0 || authority[close + 1] !== ":") return false;
    host = authority.slice(1, close);
    port = authority.slice(close + 2);
    if (!isIpv6(host)) return false;
  } else {
    const parts = authority.split(":");
    if (parts.length !== 2) return false;
    [host, port] = parts as [string, string];
    if (host === "" || !(IPV4.test(host) || isHostname(host))) return false;
  }
  return /^[1-9][0-9]{0,4}$/.test(port) && Number(port) <= 65535;
}
