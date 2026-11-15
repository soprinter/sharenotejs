/**
 * SNP-05 Payout Receipts: the `kind:1727` receipt (build, parse), its audit with every finding, equivocation, and
 * the destination request DM with the BOLT11 exact-amount rule.
 *
 * @module
 */
import { bytesToBigInt, fromHex, isDecimal, isLowerHexOf, isPositiveDecimal, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Rumor, type Tag, eventId, isXOnlyHex, tagsNamed, verifyEvent } from "../nostr.js";
import { type Filter, type Registry, isAlgorithmId, noteKey, split, verifyRecord, weight } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import { type Contribution, type OfferEvent, answers, splitReward } from "../snp04/index.js";

/** The receipt kind. */
export const KIND_RECEIPT = 1727;
/** The NIP-17 direct message kind a destination request and its answer use. */
export const KIND_DM = 14;
/** The largest `closed` value: a decimal without leading zeros, at most 2^53 − 1. */
export const MAX_CLOSED = Number.MAX_SAFE_INTEGER;

/** One `pay` tag: an identity's amount, its weight and its tie-breaker. */
export interface PayLine {
  readonly identity: string;
  readonly amount: bigint;
  readonly weight: bigint;
  /** 64 lowercase hex. */
  readonly minH: string;
}

/** A well-formed receipt. */
export interface Receipt {
  readonly event: NostrEvent;
  readonly offerId: string;
  readonly reward: { readonly amount: bigint; readonly unit: string };
  readonly pay: readonly PayLine[];
  /** The `n` keys `<algorithm>:<H>`, in tag order, repeats kept. */
  readonly notes: readonly string[];
  /** When the issuer stopped counting (`closed`), Unix seconds, for an offer without `closes`; absent when none. */
  readonly closed?: number;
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
  const shares = splitReward(offer, counted);
  if (!shares) throw new TypeError("a receipt needs an offer with a reward and at least one counted note");
  if (closed !== undefined && (offer.closes !== undefined || !Number.isSafeInteger(closed) || closed < 0)) {
    throw new TypeError("closed is a Unix time of at most 2^53 - 1, for an offer without closes only");
  }
  const tags: Tag[] = [
    ["e", offer.event.id],
    ["reward", offer.reward!.amount.toString(), offer.reward!.unit],
  ];
  for (const c of counted.values()) tags.push(["pay", c.identity, shares.get(c.identity)!.toString(), c.weight.toString(), c.minH]);
  for (const c of counted.values()) for (const k of c.keys) tags.push(["n", k]);
  if (closed !== undefined) tags.push(["closed", String(closed)]);
  return { kind: KIND_RECEIPT, created_at: createdAt, tags, content: "" };
}

/** Why a receipt is malformed (ignored by auditors). */
export type MalformedReason = "signature" | "kind" | "issuer" | "content" | "offer" | "e" | "reward" | "pay" | "n" | "closed";

/** Whether `s` is a note key `<algorithm>:<H>`, `H` in 64 lowercase hex. */
export function isNoteKey(s: string): boolean {
  const i = s.lastIndexOf(":");
  return i > 0 && isAlgorithmId(s.slice(0, i)) && isLowerHexOf(s.slice(i + 1), 32);
}

/**
 * Parses a receipt for an offer (SNP-05 §The receipt). Malformed: not signed by the offer's issuer, non-empty
 * `content`, `e` not this valid offer with a `reward`, a `closed` while the offer has `closes`, or a tag missing,
 * repeated where unique, or not in form (`closed`: at most one, a decimal without leading zeros of at most
 * {@link MAX_CLOSED}).
 */
export function parseReceipt(e: unknown, offer: OfferEvent): { ok: true; receipt: Receipt } | { ok: false; reason: MalformedReason } {
  const bad = (reason: MalformedReason) => ({ ok: false as const, reason });
  if (!verifyEvent(e)) return bad("signature");
  if (e.kind !== KIND_RECEIPT) return bad("kind");
  if (e.pubkey !== offer.event.pubkey) return bad("issuer");
  if (e.content !== "") return bad("content");
  if (!offer.reward) return bad("offer");
  const es = tagsNamed(e.tags, "e");
  if (es.length !== 1 || !isLowerHexOf(es[0]![0] ?? "", 32)) return bad("e");
  if (es[0]![0] !== offer.event.id) return bad("offer");
  const rw = tagsNamed(e.tags, "reward");
  if (rw.length !== 1) return bad("reward");
  const [ra, ru] = rw[0]!;
  if (ra === undefined || !isPositiveDecimal(ra) || !ru) return bad("reward");
  const pay: PayLine[] = [];
  for (const [identity, amount, w, minH] of tagsNamed(e.tags, "pay")) {
    if (identity === undefined || !isXOnlyHex(identity)) return bad("pay");
    if (amount === undefined || !isDecimal(amount) || w === undefined || !isPositiveDecimal(w)) return bad("pay");
    if (minH === undefined || !isLowerHexOf(minH, 32)) return bad("pay");
    if (pay.some((p) => p.identity === identity || p.minH === minH)) return bad("pay");
    pay.push({ identity, amount: BigInt(amount), weight: BigInt(w), minH });
  }
  if (pay.length === 0) return bad("pay");
  const notes = tagsNamed(e.tags, "n").map((n) => n[0] ?? "");
  if (notes.length === 0 || !notes.every(isNoteKey)) return bad("n");
  const cl = tagsNamed(e.tags, "closed");
  let closed: number | undefined;
  if (cl.length > 0) {
    const v = cl[0]![0];
    if (offer.closes !== undefined || cl.length > 1 || v === undefined || !isDecimal(v) || v.length > 16 || Number(v) > MAX_CLOSED) return bad("closed");
    closed = Number(v);
  }
  const receipt: Receipt = { event: e, offerId: offer.event.id, reward: { amount: BigInt(ra), unit: ru }, pay, notes };
  return { ok: true, receipt: closed === undefined ? receipt : { ...receipt, closed } };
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
export function expectedAmounts(r: Receipt): bigint[] {
  return split(r.reward.amount, r.pay.map((p) => ({ key: p.identity, weight: p.weight, minH: bytesToBigInt(fromHex(p.minH)) })));
}

/** Audits a well-formed receipt (SNP-05 §Auditing), returning every finding. */
export function audit(input: AuditInput): Audit {
  const { offer, receipt } = input;
  const reg = input.registry ?? REGISTRY;
  const findings = new Set<Finding>();
  if (receipt.reward.amount !== offer.reward!.amount || receipt.reward.unit !== offer.reward!.unit) findings.add("reward");
  const want = expectedAmounts(receipt);
  if (receipt.pay.some((p, i) => p.amount !== want[i])) findings.add("amounts");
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
    if (prev) {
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
 * Whether two well-formed receipts for one offer equivocate (SNP-05 §The receipt): their `reward`, `pay` or `n` tags
 * differ as sets, on their listed elements, or — given the offer — their cutoffs differ. Republishing identical tags
 * with the same cutoff is not equivocation. Pass the offer: without it only the tags are compared.
 */
export function equivocates(a: Receipt, b: Receipt, offer?: OfferEvent): boolean {
  if (a.offerId !== b.offerId || a.event.pubkey !== b.event.pubkey) return false;
  if (offer !== undefined && cutoff(offer, a) !== cutoff(offer, b)) return true;
  const set = (r: Receipt) => ({
    reward: `${r.reward.amount}:${r.reward.unit}`,
    pay: new Set(r.pay.map((p) => `${p.identity}:${p.amount}:${p.weight}:${p.minH}`)),
    n: new Set(r.notes),
  });
  const x = set(a);
  const y = set(b);
  const same = (p: Set<string>, q: Set<string>) => p.size === q.size && [...p].every((v) => q.has(v));
  return x.reward !== y.reward || !same(x.pay, y.pay) || !same(x.n, y.n);
}

// ---------------------------------------------------------------------------------------------- destination request

/** Units a destination request may be sent for. */
export const DM_UNITS = ["sat", "msat"] as const;

/** Inputs of a destination request. */
export interface DestinationRequest {
  readonly identity: string;
  readonly receiptId: string;
  /** The identity's amount in that receipt. */
  readonly amount: bigint;
  readonly unit: string;
  /** Text for people. */
  readonly content: string;
}

/** The `kind:14` request rumor's template (SNP-05 §Asking for a destination). Only for `sat` or `msat`. */
export function destinationRequestTemplate(r: DestinationRequest, createdAt: number): EventTemplate {
  if (!(DM_UNITS as readonly string[]).includes(r.unit)) throw new TypeError("a destination request is only for sat or msat");
  if (!isXOnlyHex(r.identity) || !isLowerHexOf(r.receiptId, 32) || r.amount < 1n) throw new TypeError("invalid destination request");
  return {
    kind: KIND_DM,
    created_at: createdAt,
    tags: [
      ["p", r.identity],
      ["e", r.receiptId],
      ["amount", r.amount.toString(), r.unit],
    ],
    content: r.content,
  };
}

/** A destination request as the identity reads it: the request with its rumor id and its issuer. */
export interface ReceivedDestinationRequest extends DestinationRequest {
  /** The request rumor's id: the answer's `e`. */
  readonly id: string;
  /** The issuer asking. */
  readonly issuer: string;
}

/**
 * Reads a request rumor (SNP-05 §Asking for a destination): `kind:14` with its NIP-01 id, exactly one `p` (the
 * identity), one `e` (the receipt) and one `amount` (a positive decimal in `sat` or `msat`).
 */
export function parseDestinationRequest(r: Rumor): ReceivedDestinationRequest | undefined {
  if (r.kind !== KIND_DM || !isLowerHexOf(r.pubkey, 32) || r.id !== eventId(r)) return undefined;
  const [p, e, a] = ["p", "e", "amount"].map((n) => tagsNamed(r.tags, n));
  if (p!.length !== 1 || e!.length !== 1 || a!.length !== 1) return undefined;
  const [identity] = p![0]!;
  const [receiptId] = e![0]!;
  const [amount, unit] = a![0]!;
  if (!identity || !isLowerHexOf(identity, 32) || !receiptId || !isLowerHexOf(receiptId, 32) || !amount || !isPositiveDecimal(amount)) return undefined;
  if (!(DM_UNITS as readonly string[]).includes(unit ?? "")) return undefined;
  return { id: r.id, issuer: r.pubkey, identity, receiptId, amount: BigInt(amount), unit: unit!, content: r.content };
}

/** The amount owed in millisatoshi. */
export function owedMsat(amount: bigint, unit: string): bigint {
  if (unit === "sat") return amount * 1000n;
  if (unit === "msat") return amount;
  throw new TypeError("unit must be sat or msat");
}

/** The human-readable part of a BOLT11 invoice: everything before its last `1`, lowercased. */
export function invoiceHrp(invoice: string): string | undefined {
  const lower = invoice.toLowerCase();
  if (lower !== invoice && invoice.toUpperCase() !== invoice) return undefined; // bech32: one case only
  const i = lower.lastIndexOf("1");
  return i > 0 ? lower.slice(0, i) : undefined;
}

const PICO_PER_UNIT: Record<string, bigint> = { m: 10n ** 9n, u: 10n ** 6n, n: 10n ** 3n, p: 1n };

/**
 * The amount of a BOLT11 human-readable part in millisatoshi, for the network prefix `ln<network>` (`bc` for
 * mainnet, `tb` testnet, `bcrt` regtest): a decimal without leading zeros and an optional multiplier. `undefined`
 * when it has no amount, is on another network (`lnbcrt…` is not on `lnbc`), or is not a whole msat.
 */
export function hrpAmountMsat(hrp: string, network = "bc"): bigint | undefined {
  const prefix = `ln${network}`;
  if (!hrp.startsWith(prefix)) return undefined;
  const m = /^([1-9][0-9]*)([munp]?)$/.exec(hrp.slice(prefix.length));
  if (!m) return undefined;
  const pico = BigInt(m[1]!) * (m[2] ? PICO_PER_UNIT[m[2]]! : 10n ** 12n);
  return pico % 10n === 0n ? pico / 10n : undefined;
}

/** Why an invoice answer is not paid. */
export type InvoiceRefusal = "kind" | "author" | "reference" | "invoice" | "amount" | "paid";

/** What the issuer checks before paying an invoice answer. */
export interface InvoiceAnswerCheck {
  /** The request rumor the issuer sent. */
  readonly request: Rumor;
  /** The identity's answer rumor (already unwrapped and its seal checked). */
  readonly answer: Rumor;
  /** BOLT11 network prefix after `ln`; default `bc`. */
  readonly network?: string;
  /** Whether an invoice was already paid for this request: at most one is. */
  readonly alreadyPaid: boolean;
}

/**
 * Whether to pay an invoice answer (SNP-05 §Asking for a destination): a `kind:14` from the requested identity,
 * tagged `["e", <request rumor id>]`, whose `content` is a BOLT11 invoice for exactly the requested amount on the
 * network the issuer pays on, when no invoice was paid for that request before.
 */
export function checkInvoiceAnswer(c: InvoiceAnswerCheck): { pay: true; invoice: string } | { pay: false; reason: InvoiceRefusal } {
  const no = (reason: InvoiceRefusal) => ({ pay: false as const, reason });
  if (c.answer.kind !== KIND_DM) return no("kind");
  const p = tagsNamed(c.request.tags, "p")[0]?.[0];
  if (c.answer.pubkey !== p) return no("author");
  if (!c.answer.tags.some((t) => t[0] === "e" && t[1] === c.request.id)) return no("reference");
  const amt = tagsNamed(c.request.tags, "amount")[0];
  const hrp = invoiceHrp(c.answer.content.trim());
  if (!amt || !hrp) return no("invoice");
  if (hrpAmountMsat(hrp, c.network) !== owedMsat(BigInt(amt[0]!), amt[1]!)) return no("amount");
  if (c.alreadyPaid) return no("paid");
  return { pay: true, invoice: c.answer.content.trim() };
}
