/**
 * SNP-05 per_note parts: building a period's part ({@link partTemplate}) and auditing the parts of one period
 * ({@link auditPeriod}).
 *
 * @module
 */
import { toHex } from "../bytes.js";
import type { EventTemplate, NostrEvent, Tag } from "../nostr.js";
import { type Registry, noteKey, verifyRecord, weight } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import { type Due, type OfferEvent, answers, partAmounts, perNote, perNoteTerms, period, spent, unitWeight } from "../snp04/index.js";
import { KIND_RECEIPT, MAX_NOTES, type Receipt } from "./index.js";

/** A note a part lists, with the created_at of the `kind:1723` event the issuer's stratum minted it in. */
export interface ListedNote {
  /** The note's key `<algorithm>:<H>`. */
  readonly key: string;
  readonly algorithm: string;
  /** 64 lowercase hex. */
  readonly identity: string;
  /** 64 lowercase hex. */
  readonly H: string;
  readonly weight: bigint;
  readonly createdAt: number;
}

/** Whether `a` is before `b` in list order: (created_at, H). */
export function before(a: Pick<ListedNote, "createdAt" | "H">, b: Pick<ListedNote, "createdAt" | "H">): boolean {
  return a.createdAt !== b.createdAt ? a.createdAt < b.createdAt : a.H < b.H;
}

/** A record read as a {@link ListedNote} (its work not checked: the auditor's own job); `undefined` when it has no H. */
export function listedNote(record: Uint8Array, createdAt: number, reg: Registry = REGISTRY): ListedNote | undefined {
  const v = verifyRecord(record, reg);
  if (!v.hash || !v.fields) return undefined;
  return { key: noteKey(v.fields.algorithm, v.hash), algorithm: v.fields.algorithm, identity: toHex(v.fields.identity), H: toHex(v.hash), weight: weight(v.fields.zbit), createdAt };
}

/**
 * The unsigned part number `part` of per_note offer `o`'s period `k`: notes sorted into (created_at, H) order, each
 * identity's amount for its notes spending the cap from `capApplied` on, its weight and smallest H; pay tags sorted by
 * identity. Returns the template and the units it spent (the next part's cap_applied is `capApplied` plus that).
 * Throws for an offer that is not per_note, a period that is not the offer's, more than {@link MAX_NOTES} notes, a
 * note outside the period or in another algorithm, or one listed twice.
 */
export function partTemplate(
  o: OfferEvent,
  k: number,
  part: number,
  final: boolean,
  capApplied: bigint,
  notes: readonly ListedNote[],
  createdAt: number,
): { template: EventTemplate; spent: bigint } {
  const t = perNoteTerms(o);
  if (!t || !perNote(o)) throw new TypeError("snp05: a part needs a per_note offer this reader settles");
  const p = period(o, k);
  if (!p || !Number.isSafeInteger(part) || part < 1 || notes.length > MAX_NOTES || capApplied < 0n) throw new RangeError("snp05: period, part or notes out of range");
  const ns = [...notes].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0));
  const seen = new Set<string>();
  for (const n of ns) {
    if (n.createdAt < p.start || n.createdAt >= p.end || n.algorithm !== o.algorithm || seen.has(n.key)) throw new RangeError(`snp05: note ${n.key} outside the period, in another algorithm or listed twice`);
    seen.add(n.key);
  }
  const r = partAmounts(t.rate, t.cap, unitWeight(o), capApplied, ns.map((n) => ({ identity: n.identity, weight: n.weight })));
  const pays = r.amounts.map((a) => {
    const mine = ns.filter((n) => n.identity === a.identity);
    return {
      identity: a.identity,
      amount: a.amount,
      weight: mine.reduce((s, n) => s + n.weight, 0n),
      minH: mine.reduce((m, n) => (n.H < m ? n.H : m), mine[0]!.H),
    };
  });
  pays.sort((a, b) => (a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0));
  const tags: Tag[] = [
    ["e", o.event.id],
    ["period", String(p.start), String(p.end)],
    ["part", String(part)],
    ...(final ? [["final"]] : []),
    ["cap_applied", capApplied.toString()],
    ...pays.map((x) => ["pay", x.identity, x.amount.toString(), x.weight.toString(), x.minH]),
    ...ns.map((n) => ["n", n.key]),
  ];
  return { template: { kind: KIND_RECEIPT, created_at: createdAt, tags, content: "" }, spent: r.spent };
}

/**
 * For part `r` of per_note offer `o`: whether the cap binds and, when it does not, whether every pay amount follows
 * from its weight alone (SNP-05 §Auditing). The cap does not bind when cap_applied + rate · Σ weights ≤ cap · W; each
 * amount is then ⌊rate · weight / W⌋. When it binds, the amounts need the notes in list order (`ok` true).
 */
export function amountsFollowWeights(o: OfferEvent, r: Receipt): { binds: boolean; ok: boolean } {
  const t = perNoteTerms(o)!;
  const w = unitWeight(o);
  const sum = r.pay.reduce((s, p) => s + p.weight, 0n);
  if (r.capApplied + t.rate * sum > t.cap * w) return { binds: true, ok: true };
  return { binds: false, ok: r.pay.every((p) => p.amount === (t.rate * p.weight) / w) };
}

/** The units part `r` spent, from its pay weights. */
export function partSpent(o: OfferEvent, r: Receipt): bigint {
  const t = perNoteTerms(o)!;
  return spent(t.rate, t.cap, unitWeight(o), r.capApplied, r.pay.reduce((s, p) => s + p.weight, 0n));
}

/** A note an auditor holds for a period audit: the record, the created_at of the event it was published in, and whether the auditor minted it on the issuer's stratum. */
export interface PeriodFound {
  readonly record: Uint8Array;
  readonly createdAt?: number;
  readonly minted?: boolean;
  /** For an offer with via, the event the note is bound to. */
  readonly event?: NostrEvent;
}

/** A period-audit finding kind (SNP-05 §Auditing). */
export const PERIOD_FINDING = Object.freeze({
  amounts: "provably false: amounts",
  cap: "provably false: cap_applied",
  order: "provably false: order",
  notes: "provably false: notes",
  pay: "provably false: pay",
  unverified: "unverified",
  omission: "omission",
} as const);

/** One part's report: its findings, each with the note key it names (`""` for none). */
export interface PartReport {
  readonly findings: readonly { readonly kind: string; readonly key: string }[];
}

/** The distinct kinds of a report, sorted; `["consistent"]` when none. */
export function reportKinds(r: PartReport): string[] {
  const k = [...new Set(r.findings.map((f) => f.kind))].sort();
  return k.length > 0 ? k : ["consistent"];
}

/**
 * Audits the parts an auditor holds of one period of per_note offer `o` (each well-formed) against the notes it found
 * and returns one report per part, in part order. Findings: amounts not following from the weights where the cap
 * does not bind; cap_applied not 0 on part 1, or not the previous part's plus what it spent; a key listed twice in the
 * period's parts, or a listed note found that does not answer; when every listed note of a part is found with its
 * created_at: a note outside the period, out of (created_at, H) order, or not after an earlier part's (order), weights
 * and tie-breakers differing (pay), amounts differing in list order (amounts); a listed note found nowhere or without
 * created_at (unverified); with a final part held, a note the auditor minted on the issuer's stratum, answering,
 * inside the period and listed by no part (omission).
 */
export function auditPeriod(o: OfferEvent, parts: readonly Receipt[], found: readonly PeriodFound[], reg: Registry = REGISTRY): PartReport[] {
  const ps = parts.map((r, i) => ({ r, i })).sort((a, b) => a.r.part - b.r.part || a.i - b.i).map((x) => x.r);
  type Pooled = { note?: ListedNote; identity: string; H: string; weight: bigint; answers: boolean; createdAt?: number; minted: boolean };
  const pool = new Map<string, Pooled>();
  for (const f of found) {
    const v = verifyRecord(f.record, reg);
    if (!v.hash || !v.fields) continue;
    const key = noteKey(v.fields.algorithm, v.hash);
    const prev = pool.get(key);
    if (prev?.answers) {
      if (prev.createdAt === undefined && f.createdAt !== undefined) prev.createdAt = f.createdAt;
      prev.minted ||= Boolean(f.minted);
      continue;
    }
    const a = answers(o, f.record, f.event, reg);
    pool.set(key, {
      identity: toHex(v.fields.identity),
      H: toHex(v.hash),
      weight: weight(v.fields.zbit),
      answers: a.ok,
      ...(f.createdAt === undefined ? {} : { createdAt: f.createdAt }),
      minted: Boolean(f.minted),
    });
  }
  const t = perNoteTerms(o)!;
  const w = unitWeight(o);
  const reports: { kind: string; key: string }[][] = [];
  const listedIn = new Map<string, number>();
  let prevLast: { createdAt: number; H: string } | undefined;
  let final = false;
  ps.forEach((r, i) => {
    const rep: { kind: string; key: string }[] = [];
    reports.push(rep);
    const add = (kind: string, key = "") => rep.push({ kind, key });
    final ||= r.final;
    if (!amountsFollowWeights(o, r).ok) add(PERIOD_FINDING.amounts);
    if (r.part === 1) {
      if (r.capApplied !== 0n) add(PERIOD_FINDING.cap);
    } else if (i > 0 && ps[i - 1]!.part === r.part - 1) {
      if (ps[i - 1]!.capApplied + partSpent(o, ps[i - 1]!) !== r.capApplied) add(PERIOD_FINDING.cap);
    }
    const listed = new Set<string>();
    const notes: { identity: string; H: string; weight: bigint; createdAt: number }[] = [];
    let complete = true;
    for (const k of r.notes) {
      const inPart = listedIn.get(k) ?? 0;
      if (listed.has(k) || (inPart !== 0 && inPart !== r.part)) add(PERIOD_FINDING.notes, k);
      listed.add(k);
      listedIn.set(k, r.part);
      const p = pool.get(k);
      if (!p || (p.answers && p.createdAt === undefined)) {
        complete = false;
        add(PERIOD_FINDING.unverified, k);
      } else if (!p.answers) {
        complete = false;
        add(PERIOD_FINDING.notes, k);
      } else notes.push({ identity: p.identity, H: p.H, weight: p.weight, createdAt: p.createdAt! });
    }
    if (complete && notes.length > 0) {
      const period = r.period!;
      const ordered = notes.every(
        (n, j) => n.createdAt >= period.start && n.createdAt < period.end && (j === 0 ? !prevLast || before(prevLast, n) : before(notes[j - 1]!, n)),
      );
      if (!ordered) add(PERIOD_FINDING.order);
      if (!paysMatch(r, notes)) add(PERIOD_FINDING.pay);
      else if (!amountsMatch(t.rate, t.cap, w, r, notes)) add(PERIOD_FINDING.amounts);
    }
    if (notes.length > 0) {
      const last = notes[notes.length - 1]!;
      if (!prevLast || before(prevLast, last)) prevLast = last;
    }
  });
  if (final && reports.length > 0) {
    const first = ps[0]!.period!;
    const last = reports[reports.length - 1]!;
    for (const k of [...pool.keys()].sort()) {
      const p = pool.get(k)!;
      if (p.answers && p.minted && !listedIn.has(k) && p.createdAt !== undefined && p.createdAt >= first.start && p.createdAt < first.end)
        last.push({ kind: PERIOD_FINDING.omission, key: k });
    }
  }
  return reports.map((findings) => ({ findings }));
}

function paysMatch(r: Receipt, notes: readonly { identity: string; H: string; weight: bigint }[]): boolean {
  const per = new Map<string, { w: bigint; minH: string }>();
  for (const n of notes) {
    const a = per.get(n.identity) ?? { w: 0n, minH: n.H };
    a.w += n.weight;
    if (n.H < a.minH) a.minH = n.H;
    per.set(n.identity, a);
  }
  return per.size === r.pay.length && r.pay.every((p) => per.get(p.identity)?.w === p.weight && per.get(p.identity)?.minH === p.minH);
}

function amountsMatch(rate: bigint, cap: bigint, w: bigint, r: Receipt, notes: readonly Due[]): boolean {
  const owed = partAmounts(rate, cap, w, r.capApplied, notes).amounts;
  return owed.every((x) => r.pay.find((p) => p.identity === x.identity)?.amount === x.amount);
}
