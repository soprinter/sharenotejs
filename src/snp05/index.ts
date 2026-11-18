/**
 * SNP-05 Payout Receipts: the issuer's `kind:1727` receipts of an offer — one pot receipt splitting the reward, or
 * for a per_note offer one series of parts per period (period, part, final, cap_applied) — their malformed rules,
 * the audits with every finding, equivocation, and the payments: every payment is a NIP-57 zap whose request has one
 * canonical serialization, paid only against an invoice that matches it exactly and counted only once the payee's
 * own wallet confirms it; a payout names what it settles (settles tags; judgePayouts, judgeLnPayouts). No message carries an invoice.
 *
 * @module
 */
import { MAX_DIGITS, MAX_WEIGHT_DIGITS, bytesToBigInt, fromHex, isDecimal, isLowerHexOf, parseBig, parseNumber, parsePositiveBig, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, isXOnlyHex, tagsNamed, verifyEvent } from "../nostr.js";
import { type Filter, type Registry, isAlgorithmId, noteKey, split, verifyRecord, weight } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import { type Contribution, type OfferEvent, answers, isPeriod, splitReward } from "../snp04/index.js";

/** The receipt kind. */
export const KIND_RECEIPT = 1727;
/** The largest time a receipt carries (`closed`, `period`): a decimal without leading zeros, at most 2^53 − 1. */
export const MAX_TIME = Number.MAX_SAFE_INTEGER;
/** The most `n` tags one receipt lists. */
export const MAX_NOTES = 700;

/** One `pay` tag: an identity's amount, its weight and its tie-breaker. */
export interface PayLine {
  readonly identity: string;
  readonly amount: bigint;
  readonly weight: bigint;
  /** 64 lowercase hex. */
  readonly minH: string;
}

/** A per_note part's `period`: one of the offer's periods, [start, end), with its index. */
export interface ReceiptPeriod {
  readonly start: number;
  readonly end: number;
  readonly index: number;
}

/** A well-formed receipt: a pot receipt (`reward` set) or a per_note part (`period` set). */
export interface Receipt {
  readonly event: NostrEvent;
  readonly offerId: string;
  /** The pot receipt's reward; absent for a part. */
  readonly reward?: { readonly amount: bigint; readonly unit: string };
  /** When the issuer stopped counting (`closed`), for a pot offer without `closes`; absent when none. */
  readonly closed?: number;
  /** The part's period; absent for a pot receipt. */
  readonly period?: ReceiptPeriod;
  /** The part's index, from 1 (0 for a pot receipt). */
  readonly part: number;
  /** The period's last part. */
  readonly final: boolean;
  /** The units of the cap the period's earlier parts spent (0 for a pot receipt). */
  readonly capApplied: bigint;
  readonly pay: readonly PayLine[];
  /** The `n` keys `<algorithm>:<H>`, in tag order, repeats kept. */
  readonly notes: readonly string[];
}

/**
 * When the issuer stopped counting for a receipt (SNP-05 §The receipt): the offer's `closes`, else the receipt's
 * `closed`, never later than its `created_at`, which is the cutoff when there is neither.
 */
export function cutoff(offer: OfferEvent, r: Receipt): number {
  const at = offer.closes ?? r.closed;
  return at === undefined ? r.event.created_at : Math.min(at, r.event.created_at);
}

/**
 * The cutoff an auditor holding several receipts for one offer audits each against (SNP-05 §Auditing): the latest of
 * their cutoffs, so an earlier cutoff republished turns no omission late. Throws for no receipt.
 */
export function latestCutoff(offer: OfferEvent, receipts: Iterable<Receipt>): number {
  let latest: number | undefined;
  for (const r of receipts) latest = Math.max(latest ?? 0, cutoff(offer, r));
  if (latest === undefined) throw new TypeError("latestCutoff needs at least one receipt");
  return latest;
}

/**
 * The unsigned receipt for an offer and the contributions the issuer counted: `reward` equal to the offer's, one
 * `pay` per identity with its share of the split, one `n` per counted note, and — for an offer without `closes`,
 * when given — `closed`, when counting stopped (the issuer SHOULD give it).
 */
export function receiptTemplate(offer: OfferEvent, counted: ReadonlyMap<string, Contribution>, createdAt: number, closed?: number): EventTemplate {
  const shares = offer.pricing?.case === "pot" ? splitReward(offer, counted) : undefined;
  if (!shares) throw new TypeError("a pot receipt needs an offer priced pot and at least one counted note");
  if (closed !== undefined && (offer.closes !== undefined || !Number.isSafeInteger(closed) || closed < 0)) {
    throw new TypeError("closed is a Unix time of at most 2^53 - 1, for an offer without closes only");
  }
  const tags: Tag[] = [
    ["e", offer.event.id],
    ["reward", offer.reward!.amount.toString(), offer.reward!.unit],
  ];
  if (closed !== undefined) tags.push(["closed", String(closed)]);
  for (const c of counted.values()) tags.push(["pay", c.identity, shares.get(c.identity)!.toString(), c.weight.toString(), c.minH]);
  for (const c of counted.values()) for (const k of c.keys) tags.push(["n", k]);
  return { kind: KIND_RECEIPT, created_at: createdAt, tags, content: "" };
}

/** Why a receipt is malformed (ignored by auditors). */
export type MalformedReason =
  | "signature"
  | "created-at-range"
  | "kind"
  | "issuer"
  | "content"
  | "offer"
  | "e"
  | "case"
  | "reward"
  | "closed"
  | "period"
  | "part"
  | "final"
  | "cap_applied"
  | "pay"
  | "n";

/** Whether `s` is a note key `<algorithm>:<H>`, `H` in 64 lowercase hex. */
export function isNoteKey(s: string): boolean {
  const i = s.lastIndexOf(":");
  return i > 0 && isAlgorithmId(s.slice(0, i)) && isLowerHexOf(s.slice(i + 1), 32);
}

const POT_TAGS = ["reward", "closed"];
const PART_TAGS = ["period", "part", "final", "cap_applied"];

/**
 * Parses a receipt of `offer` (SNP-05 §Malformed and false). Malformed: not a `kind:1727` signed by the offer's
 * issuer; non-empty content; the offer not priced pot or per_note; `e` not exactly one tag naming the offer; a tag of
 * the other case; for a pot, `reward` not exactly one positive decimal and a unit, `closed` repeated, malformed or
 * present while the offer has `closes`, or no pay or no n; for a part, `period` not exactly one of the offer's
 * periods, `part` not exactly one number from 1, `final` repeated, `cap_applied` not exactly one decimal, or pay
 * without n or n without pay; pay tags each a valid x-only identity, a decimal amount, a weight of at least 1 and a
 * 64-hex min H, no two sharing an identity or a min H; n tags each `<algorithm>:<64 hex H>`, at most
 * {@link MAX_NOTES}. Extra elements and unlisted tags are ignored.
 */
export function parseReceipt(e: unknown, offer: OfferEvent): { ok: true; receipt: Receipt } | { ok: false; reason: MalformedReason } {
  const bad = (reason: MalformedReason) => ({ ok: false as const, reason });
  if (createdAtOutOfRange(e)) return bad("created-at-range");
  if (!verifyEvent(e)) return bad("signature");
  if (e.kind !== KIND_RECEIPT) return bad("kind");
  const pc = offer.pricing?.case;
  if (pc !== "pot" && pc !== "per_note") return bad("offer");
  if (e.pubkey !== offer.event.pubkey) return bad("issuer");
  if (e.content !== "") return bad("content");
  const es = tagsNamed(e.tags, "e");
  if (es.length !== 1 || es[0]![0] !== offer.event.id) return bad("e");
  const pot = pc === "pot";
  for (const name of pot ? PART_TAGS : POT_TAGS) if (e.tags.some((t) => t[0] === name)) return bad("case");
  let head: Pick<Receipt, "reward" | "closed" | "period" | "part" | "final" | "capApplied">;
  if (pot) {
    if (!offer.reward) return bad("offer");
    const rw = tagsNamed(e.tags, "reward");
    if (rw.length !== 1) return bad("reward");
    const [ra, ru] = rw[0]!;
    const reward = parsePositiveBig(ra); // SNP-01 §Decimals: at most 20 digits, by length first (P3F11-1)
    if (reward === undefined || !ru) return bad("reward");
    let closed: number | undefined;
    const cl = tagsNamed(e.tags, "closed");
    if (cl.length > 0) {
      if (offer.closes !== undefined || cl.length > 1) return bad("closed");
      const v = cl[0]![0];
      if (v === undefined || !isDecimal(v) || v.length > 16 || Number(v) > MAX_TIME) return bad("closed");
      closed = Number(v);
    }
    head = { reward: { amount: reward, unit: ru }, ...(closed === undefined ? {} : { closed }), part: 0, final: false, capApplied: 0n };
  } else {
    const ps = tagsNamed(e.tags, "period");
    if (ps.length !== 1 || ps[0]!.length < 2) return bad("period");
    const start = parseNumber(ps[0]![0]);
    const end = parseNumber(ps[0]![1]);
    if (start === undefined || end === undefined) return bad("period");
    const index = isPeriod(offer, start, end);
    if (index === undefined) return bad("period");
    const pt = tagsNamed(e.tags, "part");
    if (pt.length !== 1) return bad("part");
    const part = parseNumber(pt[0]![0], 1);
    if (part === undefined) return bad("part");
    const finals = e.tags.filter((t) => t[0] === "final").length;
    if (finals > 1) return bad("final");
    const ca = tagsNamed(e.tags, "cap_applied");
    const capApplied = ca.length === 1 ? parseBig(ca[0]![0], MAX_WEIGHT_DIGITS) : undefined; // at most 160 digits
    if (capApplied === undefined) return bad("cap_applied");
    head = { period: { start, end, index }, part, final: finals === 1, capApplied };
  }
  const pay: PayLine[] = [];
  for (const [identity, amount, w, minH] of tagsNamed(e.tags, "pay")) {
    if (identity === undefined || amount === undefined || w === undefined || minH === undefined) return bad("pay");
    // SNP-01 §Decimals: an amount at most 20 digits, a weight at most 160, by length before converting (P3F11-1).
    const a = parseBig(amount, MAX_DIGITS);
    const wt = parsePositiveBig(w, MAX_WEIGHT_DIGITS);
    if (a === undefined || wt === undefined || !isLowerHexOf(identity, 32) || !isLowerHexOf(minH, 32) || !isXOnlyHex(identity)) return bad("pay");
    if (pay.some((p) => p.identity === identity || p.minH === minH)) return bad("pay");
    pay.push({ identity, amount: a, weight: wt, minH });
  }
  const ns = tagsNamed(e.tags, "n");
  if (ns.length > MAX_NOTES) return bad("n");
  const notes = ns.map((n) => n[0] ?? "");
  if (!notes.every(isNoteKey)) return bad("n");
  if (pot && (pay.length === 0 || notes.length === 0)) return bad(pay.length === 0 ? "pay" : "n");
  if (!pot && (pay.length === 0) !== (notes.length === 0)) return bad("pay");
  return { ok: true, receipt: { event: e, offerId: offer.event.id, ...head, pay, notes } };
}

/** The query for an issuer's receipts on an offer. */
export function receiptsFilter(issuer: string, offerId: string): Filter {
  return { kinds: [KIND_RECEIPT], authors: [issuer], "#e": [offerId] };
}

// ---------------------------------------------------------------------------------------------- audit

/** An audit finding (SNP-05 §Auditing). All but `unverified`, `omission` and `late` make the receipt provably false. */
export type Finding =
  /** `pay` amounts do not follow from the receipt's own weights (needs no notes) */
  | "amounts"
  /** `reward` differs from the offer's (needs no notes) */
  | "reward"
  /** a key is listed twice (needs no notes) */
  | "duplicate"
  /** a listed note does not answer the offer */
  | "not-answering"
  /** `pay` weights or tie-breakers differ from the listed notes (all found) */
  | "pay"
  /** a listed note is found nowhere: its weight cannot be checked */
  | "unverified"
  /** a note that answers the offer, on its relays before the cutoff, is not listed */
  | "omission"
  /** a note that answers the offer, not known on its relays before the cutoff, is not listed */
  | "late";

/** Each finding as the spec names its kind (SNP-05 §Auditing); a duplicate key and a non-answering note both make the notes false. */
export const FINDING_KIND: Readonly<Record<Finding, string>> = Object.freeze({
  amounts: "provably false: amounts",
  reward: "provably false: reward",
  duplicate: "provably false: notes",
  "not-answering": "provably false: notes",
  pay: "provably false: pay",
  unverified: "unverified",
  omission: "omission",
  late: "late",
});

/** The distinct finding kinds of an audit, sorted; `["consistent"]` when it has none. */
export function findingKinds(a: Pick<Audit, "findings">): string[] {
  const k = [...new Set([...a.findings].map((f) => FINDING_KIND[f]))].sort();
  return k.length > 0 ? k : ["consistent"];
}

/** Findings that prove the receipt false. */
export const PROVABLY_FALSE: ReadonlySet<Finding> = new Set(["amounts", "reward", "duplicate", "not-answering", "pay"]);

/** The outcome of an audit. */
export interface Audit {
  readonly findings: ReadonlySet<Finding>;
  /** Whether any finding proves the receipt false. */
  readonly provablyFalse: boolean;
  /** Keys of answering notes the receipt leaves out that were on the offer's relays before its cutoff. */
  readonly omitted: readonly string[];
  /** Keys of answering notes the receipt leaves out that are not known on the offer's relays before its cutoff. */
  readonly late: readonly string[];
  /** Listed keys found nowhere. */
  readonly missing: readonly string[];
  /** Listed keys whose note does not answer the offer. */
  readonly notAnswering: readonly string[];
}

/**
 * A note an auditor holds, with `shown`: the earliest time, Unix seconds, it knows the note was on one of the offer's
 * relays (a relay's `OK` when it was published there, or a fetch from there); absent when it does not know.
 */
export interface FoundNote {
  readonly record: Uint8Array;
  readonly shown?: number;
}

/**
 * What an auditor has: the notes from the offer's relays and those workers hold — a bare record is one shown at a
 * time the auditor does not know — and for `via` offers the events.
 */
export interface AuditInput {
  readonly offer: OfferEvent;
  readonly receipt: Receipt;
  readonly records: Iterable<Uint8Array | FoundNote>;
  readonly events?: Iterable<NostrEvent>;
  readonly registry?: Registry;
  /** The cutoff to audit against; absent ⇒ the receipt's own. With several receipts, {@link latestCutoff}. */
  readonly cutoff?: number;
}

/** Recomputes each `pay` amount from the receipt's own weights and tie-breakers (needs no notes). */
export function expectedAmounts(r: Receipt): bigint[] | undefined {
  if (!r.reward) return undefined;
  try {
    return split(r.reward.amount, r.pay.map((p) => ({ key: p.identity, weight: p.weight, minH: bytesToBigInt(fromHex(p.minH)) })));
  } catch {
    return undefined;
  }
}

/** Audits a well-formed receipt (SNP-05 §Auditing), returning every finding. */
export function audit(input: AuditInput): Audit {
  const { offer, receipt } = input;
  const reg = input.registry ?? REGISTRY;
  const findings = new Set<Finding>();
  if (!receipt.reward || !offer.reward || receipt.reward.amount !== offer.reward.amount || receipt.reward.unit !== offer.reward.unit) findings.add("reward");
  const want = expectedAmounts(receipt);
  if (!want || receipt.pay.some((p, i) => p.amount !== want[i])) findings.add("amounts");
  const listed = new Set(receipt.notes);
  if (listed.size !== receipt.notes.length) findings.add("duplicate");

  const byId = new Map<string, NostrEvent>();
  for (const e of input.events ?? []) byId.set(e.id, e);
  const pool = new Map<string, { answers: boolean; identity: string; weight: bigint; H: string; shown?: number }>();
  for (const found of input.records) {
    const { record: rec, shown } = found instanceof Uint8Array ? { record: found, shown: undefined } : found;
    const v = verifyRecord(rec, reg);
    if (!v.hash || !v.fields) continue;
    const key = noteKey(v.fields.algorithm, v.hash);
    const prev = pool.get(key);
    const earliest = prev?.shown === undefined || (shown !== undefined && shown < prev.shown) ? shown : prev.shown;
    if (prev?.answers) {
      prev.shown = earliest;
      continue;
    }
    const a = answers(offer, rec, byId.get(toHex(v.fields.binding)), reg);
    pool.set(key, {
      answers: a.ok,
      identity: toHex(v.fields.identity),
      weight: weight(v.fields.zbit),
      H: key.slice(key.lastIndexOf(":") + 1),
      shown: earliest,
    });
  }

  const missing = [...listed].filter((k) => !pool.has(k));
  const notAnswering = [...listed].filter((k) => pool.has(k) && !pool.get(k)!.answers);
  if (notAnswering.length > 0) findings.add("not-answering");
  if (missing.length > 0) findings.add("unverified");
  else {
    const per = new Map<string, { weight: bigint; minH: string }>();
    for (const k of listed) {
      const n = pool.get(k)!;
      const cur = per.get(n.identity) ?? { weight: 0n, minH: n.H };
      per.set(n.identity, { weight: cur.weight + n.weight, minH: n.H < cur.minH ? n.H : cur.minH });
    }
    const matches =
      per.size === receipt.pay.length &&
      receipt.pay.every((p) => {
        const got = per.get(p.identity);
        return got !== undefined && got.weight === p.weight && got.minH === p.minH;
      });
    if (!matches) findings.add("pay");
  }
  const cut = input.cutoff ?? cutoff(offer, receipt);
  const left = [...pool].filter(([k, n]) => n.answers && !listed.has(k));
  const omitted = left.filter(([, n]) => n.shown !== undefined && n.shown < cut).map(([k]) => k);
  const late = left.filter(([, n]) => n.shown === undefined || n.shown >= cut).map(([k]) => k);
  if (omitted.length > 0) findings.add("omission");
  if (late.length > 0) findings.add("late");
  return { findings, provablyFalse: [...findings].some((f) => PROVABLY_FALSE.has(f)), omitted, late, missing, notAnswering };
}

/**
 * Whether two well-formed receipts of `offer` by one issuer equivocate (SNP-05 §Auditing). Two pot receipts
 * equivocate when their `reward`, `pay` or `n` tags differ as sets on their listed elements, or their cutoffs differ.
 * Two parts of one period equivocate when they share an index and differ in their tags, or when both are final and
 * are not the same part. The same event twice never equivocates; receipts of different offers, issuers, cases or
 * periods are not compared.
 */
export function equivocates(a: Receipt, b: Receipt, offer: OfferEvent): boolean {
  if (a.offerId !== b.offerId || a.event.pubkey !== b.event.pubkey || a.event.id === b.event.id || (a.period === undefined) !== (b.period === undefined)) return false;
  const set = (r: Receipt, names: string[]) =>
    new Set([
      ...(names.includes("reward") && r.reward ? [`reward:${r.reward.amount}:${r.reward.unit}`] : []),
      ...(names.includes("cap_applied") ? [`cap:${r.capApplied}`] : []),
      ...r.pay.map((p) => `pay:${p.identity}:${p.amount}:${p.weight}:${p.minH}`),
      ...r.notes.map((n) => `n:${n}`),
    ]);
  const sameTags = (names: string[]) => {
    const x = set(a, names);
    const y = set(b, names);
    return x.size === y.size && [...x].every((v) => y.has(v));
  };
  if (!a.period) return cutoff(offer, a) !== cutoff(offer, b) || !sameTags(["reward"]);
  if (a.period.start !== b.period!.start || a.period.end !== b.period!.end) return false;
  if (a.part === b.part) return !(a.final === b.final && sameTags(["cap_applied"]));
  return a.final && b.final;
}

export * from "./parts.js";
export * from "./zap.js";
export * from "./settles.js";
export * from "./zapreceipt.js";
