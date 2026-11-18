/**
 * SNP-04 Work Offer: the `kind:1726` offer (build, validate), the answering checks (offer id, target, or events of
 * a `via` kind), contributions per identity, the reward split and the queries.
 *
 * @module
 */
import { bytesToBigInt, fromHex, isLowerHexOf, isPositiveDecimal, isDecimal, parseNumber, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, isWssUrl, tagsNamed, verifyEvent } from "../nostr.js";
import {
  type Filter,
  type Registry,
  type Verification,
  type ZBit,
  KIND_NOTE,
  MixedAlgorithmsError,
  formatZBit,
  noteKey,
  parseZBit,
  split,
  target,
  verifyRecord,
  weight,
} from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import { MAX_RELAYS } from "../snp03/index.js";
import { MIN_PERIOD, parseStratum } from "./pricing.js";

export * from "./pricing.js";
export * from "./username.js";
export { isBase58Address, isBech32, looksLikePoolUsername } from "./pool.js";

/** The offer kind. */
export const KIND_OFFER = 1726;
/**
 * The one payment method SNP-04 defines: a zap (SNP-05 §Zaps) to each worker's SNP-03 lightning Pay announcement. Its
 * unit is the Lightning millisatoshi.
 */
export const METHOD_LIGHTNING = "lightning";
/** Largest `via` kind. */
export const MAX_VIA = 65535;
/** The most `stratum` tags an offer may carry. */
export const MAX_STRATUM = 8;

/** An offer's `pricing` tag: `pot`, `per_note` (rate and cap in the method's unit, period in seconds), or a case this reader does not know (its name and remaining elements; it pays this reader nothing). */
export type Pricing =
  | { readonly case: "pot" }
  | { readonly case: "per_note"; readonly rate: bigint; readonly cap: bigint; readonly period: number }
  | { readonly case: string; readonly rest: readonly string[] };

/** A `stratum` tag: an endpoint of the issuer's mining server and the x-only key (64 lowercase hex) of the rig behind it. */
export interface Stratum {
  readonly url: string;
  readonly rigKey: string;
}

/** An offer's terms. */
export interface Offer {
  /** `g`: the algorithm, a registry id. */
  readonly algorithm: string;
  /** `z`: the minimum denomination accepted. */
  readonly zbit: ZBit;
  /** `pricing`; absent ⇒ the offer promises no pay. */
  readonly pricing?: Pricing;
  /** With `pricing` pot only. */
  readonly reward?: { readonly amount: bigint; readonly unit: string };
  /** `method` tags: with `pricing` only, one or more. */
  readonly methods: readonly string[];
  /** Unix seconds; the issuer counts for the reward only notes received strictly before. */
  readonly closes?: number;
  /** The event id the offer rewards work bound to, instead of the offer itself. */
  readonly target?: string;
  /** With `target` only: kinds of events referencing the target whose ids the work is bound to. */
  readonly via: readonly number[];
  /** `stratum` tags, at most 8, only without `target` and `via`. */
  readonly stratum: readonly Stratum[];
  /** Relays supporting SNP-01, at least one. */
  readonly relays: readonly string[];
  /** `content`: the template the notes commit to through the offer id. */
  readonly template: string;
}

/** A valid, signed offer. */
export interface OfferEvent extends Offer {
  readonly event: NostrEvent;
}

/** The validity condition an offer breaks (SNP-04 §The offer). */
export type OfferRule =
  | "signed"
  | "created-at-range"
  | "g"
  | "z"
  | "relay"
  | "max-relays"
  | "pricing"
  | "reward"
  | "stratum"
  | "closes"
  | "target"
  | "well-formed"
  | "method-once"
  | "via-once"
  | "via"
  | "stratum-mode"
  | "method"
  | "reward-pricing"
  | "per-note";

/** Each validity condition in the spec's words, as the vectors name it. */
export const OFFER_RULE_TEXT: Readonly<Record<OfferRule, string>> = Object.freeze({
  signed: "a signed kind:1726 event",
  "created-at-range": "created-at-range",
  g: "exactly one g",
  z: "exactly one z",
  relay: "at least one relay",
  "max-relays": "at most 8 relays",
  pricing: "at most one pricing",
  reward: "at most one reward",
  stratum: "at most 8 stratum",
  closes: "at most one closes",
  target: "at most one target",
  "well-formed": "every listed tag well-formed",
  "method-once": "one method tag per method",
  "via-once": "one via tag per kind",
  via: "via with target only",
  "stratum-mode": "stratum only without target and via",
  method: "method with pricing only, one or more",
  "reward-pricing": "reward exactly once with pricing pot, never with per_note or without pricing",
  "per-note": "per_note with a stratum and exactly one method",
});

/** What an offer rewards (SNP-04 §Answering an offer): work bound to the offer, to its `target`, or to `via` events. */
export type RewardMode = "offer" | "target" | "via";

/** What an offer rewards: `via` with via kinds, else `target` with a target, else the offer itself. */
export function rewardMode(offer: Pick<Offer, "target" | "via">): RewardMode {
  return offer.via.length > 0 ? "via" : offer.target !== undefined ? "target" : "offer";
}

function pricingTag(p: Pricing): Tag {
  if (p.case === "pot") return ["pricing", "pot"];
  if (p.case === "per_note") {
    const x = p as Extract<Pricing, { case: "per_note" }>;
    return ["pricing", "per_note", x.rate.toString(), x.cap.toString(), String(x.period)];
  }
  return ["pricing", p.case, ...(p as { rest: readonly string[] }).rest];
}

/** The unsigned offer event: tags g, z, pricing, reward, method…, closes, target, via…, stratum…, relay…. Throws when it would not be valid. */
export function offerTemplate(o: Offer, createdAt: number): EventTemplate {
  const tags: Tag[] = [
    ["g", o.algorithm],
    ["z", formatZBit(o.zbit)],
  ];
  if (o.pricing) tags.push(pricingTag(o.pricing));
  if (o.reward) tags.push(["reward", o.reward.amount.toString(), o.reward.unit]);
  for (const m of o.methods) tags.push(["method", m]);
  if (o.closes !== undefined) tags.push(["closes", String(o.closes)]);
  if (o.target !== undefined) tags.push(["target", o.target]);
  for (const v of o.via) tags.push(["via", String(v)]);
  for (const st of o.stratum) tags.push(["stratum", st.url, st.rigKey]);
  for (const r of o.relays) tags.push(["relay", r]);
  const t = { kind: KIND_OFFER, created_at: createdAt, tags, content: o.template };
  const r = readOffer(t, REGISTRY);
  if (!r.ok) throw new TypeError(`invalid offer: ${r.rule}`);
  return t;
}

/**
 * Validates an offer (SNP-04 §The offer): a signed `kind:1726` event; exactly one g and one z; 1 to 8 relays; at
 * most one pricing, reward, closes and target, at most 8 stratum; every listed tag well-formed, read in tag order;
 * one method tag per method and one via tag per kind; via with target only; stratum only without target; method tags
 * with pricing only, one or more; a reward exactly with pricing pot; a per_note offer with a stratum and exactly one
 * method. The first broken rule is returned.
 */
export function validateOffer(e: unknown, reg: Registry = REGISTRY): { ok: true; offer: OfferEvent } | { ok: false; rule: OfferRule } {
  if ((e as { kind?: unknown } | null)?.kind === KIND_OFFER && createdAtOutOfRange(e)) return { ok: false, rule: "created-at-range" };
  if (!verifyEvent(e) || e.kind !== KIND_OFFER) return { ok: false, rule: "signed" };
  const r = readOffer(e, reg);
  return r.ok ? { ok: true, offer: { ...r.offer, event: e } } : r;
}

function parsePricing(t: string[]): Pricing | undefined {
  const [name, ...rest] = t;
  if (!name) return undefined;
  if (name === "pot") return { case: "pot" };
  if (name !== "per_note") return { case: name, rest };
  const [rate, cap, period] = rest;
  if (rate === undefined || cap === undefined || !isPositiveDecimal(rate) || !isPositiveDecimal(cap)) return undefined;
  const p = parseNumber(period, MIN_PERIOD);
  if (p === undefined) return undefined;
  return { case: "per_note", rate: BigInt(rate), cap: BigInt(cap), period: p };
}

function readOffer(e: EventTemplate, reg: Registry): { ok: true; offer: Offer } | { ok: false; rule: OfferRule } {
  const bad = (rule: OfferRule) => ({ ok: false as const, rule });
  if (e.kind !== KIND_OFFER) return bad("signed");
  const n = (name: string) => tagsNamed(e.tags, name).length;
  if (n("g") !== 1) return bad("g");
  if (n("z") !== 1) return bad("z");
  if (n("relay") < 1) return bad("relay");
  if (n("relay") > MAX_RELAYS) return bad("max-relays");
  if (n("pricing") > 1) return bad("pricing");
  if (n("reward") > 1) return bad("reward");
  if (n("stratum") > MAX_STRATUM) return bad("stratum");
  if (n("closes") > 1) return bad("closes");
  if (n("target") > 1) return bad("target");
  let algorithm = "";
  let zbit: ZBit | undefined;
  let pricing: Pricing | undefined;
  let reward: Offer["reward"];
  let closes: number | undefined;
  let target: string | undefined;
  const methods: string[] = [];
  const via: number[] = [];
  const stratum: Stratum[] = [];
  const relays: string[] = [];
  for (const [name, ...v] of e.tags) {
    switch (name) {
      case "g":
        if (v[0] === undefined || !reg.has(v[0])) return bad("well-formed");
        algorithm = v[0];
        break;
      case "z":
        zbit = parseZBit(v[0] ?? "");
        if (!zbit) return bad("well-formed");
        break;
      case "reward":
        if (v[0] === undefined || !isPositiveDecimal(v[0]) || !v[1]) return bad("well-formed");
        reward = { amount: BigInt(v[0]), unit: v[1] };
        break;
      case "pricing":
        pricing = parsePricing(v);
        if (!pricing) return bad("well-formed");
        break;
      case "stratum": {
        const st = parseStratum(v);
        if (!st) return bad("well-formed");
        stratum.push(st);
        break;
      }
      case "method":
        if (!v[0]) return bad("well-formed");
        if (methods.includes(v[0])) return bad("method-once");
        methods.push(v[0]);
        break;
      case "closes":
        closes = parseNumber(v[0]); // Unix seconds: at most 2^53 − 1
        if (closes === undefined) return bad("well-formed");
        break;
      case "target":
        if (v[0] === undefined || !isLowerHexOf(v[0], 32)) return bad("well-formed");
        target = v[0];
        break;
      case "via": {
        if (v[0] === undefined || !isDecimal(v[0]) || v[0].length > 5 || Number(v[0]) > MAX_VIA) return bad("well-formed");
        const k = Number(v[0]);
        if (via.includes(k)) return bad("via-once");
        via.push(k);
        break;
      }
      case "relay":
        if (v[0] === undefined || !isWssUrl(v[0])) return bad("well-formed");
        relays.push(v[0]);
        break;
    }
  }
  if (via.length > 0 && target === undefined) return bad("via");
  if (stratum.length > 0 && target !== undefined) return bad("stratum-mode");
  if ((pricing === undefined) !== (methods.length === 0)) return bad("method");
  if (pricing === undefined && reward) return bad("reward-pricing");
  if (pricing?.case === "pot" && !reward) return bad("reward-pricing");
  if (pricing?.case === "per_note") {
    if (reward) return bad("reward-pricing");
    if (stratum.length === 0 || methods.length !== 1) return bad("per-note");
  }
  return {
    ok: true,
    offer: {
      algorithm,
      zbit: zbit!,
      ...(pricing ? { pricing } : {}),
      ...(reward ? { reward } : {}),
      methods,
      ...(closes !== undefined ? { closes } : {}),
      ...(target !== undefined ? { target } : {}),
      via,
      stratum,
      relays,
      template: e.content,
    },
  };
}

/** The query that finds offers in an algorithm. */
export function offersFilter(algorithm: string): Filter {
  return { kinds: [KIND_OFFER], "#g": [algorithm] };
}

// ---------------------------------------------------------------------------------------------- answering

/** The answering check a note fails (SNP-04 §Answering an offer, and §Events of a `via` kind). */
export type AnswerFailure =
  /** it does not verify `ATTRIBUTED` */
  | "verifies"
  /** its algorithm is not the offer's `g` */
  | "algorithm"
  /** its binding is not the one the offer rewards (for `via`: the id of the event given) */
  | "binding"
  /** its target is above the offer's `z` target */
  | "denomination"
  /** the `via` event's id or signature does not verify */
  | "event-signed"
  /** the `via` event is not signed by the note's identity */
  | "event-identity"
  /** the `via` event's kind is not one of the offer's */
  | "event-kind"
  /** the `via` event has no `e` tag to the target */
  | "event-target";

/** The answering check a note fails, in the spec's words (the binding check named for the offer's mode). */
export function answerFailureText(offer: Pick<Offer, "target" | "via">, failure: AnswerFailure): string {
  switch (failure) {
    case "verifies":
      return "verifies ATTRIBUTED";
    case "algorithm":
      return "algorithm equals g";
    case "binding":
      return { offer: "binding is the offer id", target: "binding is the target id", via: "binding is an event of a via kind" }[rewardMode(offer)];
    case "denomination":
      return "target at most the z target";
    case "event-signed":
    case "event-identity":
      return "event signed by the note's identity";
    case "event-kind":
      return "event kind in via";
    case "event-target":
      return "event references the target";
  }
}

/** The result of the answering checks. */
export type Answer = { readonly ok: true; readonly note: Verification } | { readonly ok: false; readonly failure: AnswerFailure; readonly note: Verification };

/** The binding a note must carry for an offer without `via`: the target's id, or the offer's own. */
export function rewardedBinding(offer: OfferEvent): string {
  return offer.target ?? offer.event.id;
}

/**
 * Whether a note answers the offer: it verifies `ATTRIBUTED`, in the offer's algorithm, with the binding the offer
 * rewards, at least the offer's denomination. For an offer with `via`, `event` is the event the note is bound to,
 * which must verify, be signed by the note's identity, be of a `via` kind and reference the target (in that order).
 */
export function answers(offer: OfferEvent, record: Uint8Array, event?: NostrEvent, reg: Registry = REGISTRY): Answer {
  const note = verifyRecord(record, reg);
  const no = (failure: AnswerFailure): Answer => ({ ok: false, failure, note });
  if (note.verdict !== "ATTRIBUTED") return no("verifies");
  const f = note.fields!;
  if (f.algorithm !== offer.algorithm) return no("algorithm");
  const binding = toHex(f.binding);
  if (offer.via.length === 0) {
    if (binding !== rewardedBinding(offer)) return no("binding");
  } else if (!event || binding !== event.id) return no("binding");
  if (target(f.zbit) > target(offer.zbit)) return no("denomination");
  if (offer.via.length > 0) {
    if (!verifyEvent(event)) return no("event-signed");
    if (event.pubkey !== toHex(f.identity)) return no("event-identity");
    if (!offer.via.includes(event.kind)) return no("event-kind");
    if (!event.tags.some((t) => t[0] === "e" && t[1] === offer.target)) return no("event-target");
  }
  return { ok: true, note };
}

// ---------------------------------------------------------------------------------------------- contributions

/** One identity's contribution: the total weight of its answering notes, each once. */
export interface Contribution {
  readonly identity: string;
  readonly weight: bigint;
  /** The smallest `H` among its notes, 64 lowercase hex: the split's tie-breaker. */
  readonly minH: string;
  /** The keys `<algorithm>:<H>` of its notes, each once, in the order first seen. */
  readonly keys: readonly string[];
}

/**
 * A running count of the notes that answer one offer (SNP-04 §Contributions), grouped by identity, each (`algorithm`,
 * `H`) once. It does not know when the issuer first saw a note: for the reward, add only notes for which
 * {@link countsForReward} holds.
 */
export class Contributions {
  readonly #by = new Map<string, { identity: string; weight: bigint; minH: string; keys: string[] }>();
  readonly #seen = new Set<string>();

  constructor(
    readonly offer: OfferEvent,
    readonly registry: Registry = REGISTRY,
  ) {}

  /** Checks that `record` answers the offer ({@link answers}; `event` for `via`) and counts it: whether it was counted now (false when it does not answer or was counted already). */
  add(record: Uint8Array, event?: NostrEvent): boolean {
    const a = answers(this.offer, record, event, this.registry);
    return a.ok && this.addNote(a.note);
  }

  /**
   * Counts a note the caller has already checked answers the offer — the `note` of an `ok` {@link answers} — without
   * verifying it again: false when it was counted already. The caller guarantees that verification; `addNote` checks
   * only that the note is `ATTRIBUTED` (else a `TypeError`) and in the offer's algorithm (else
   * {@link MixedAlgorithmsError}, nothing counted).
   */
  addNote(note: Verification): boolean {
    if (note.verdict !== "ATTRIBUTED" || !note.fields || !note.hash) throw new TypeError("addNote takes an ATTRIBUTED note");
    const f = note.fields;
    if (f.algorithm !== this.offer.algorithm) throw new MixedAlgorithmsError(this.offer.algorithm, f.algorithm);
    const key = noteKey(f.algorithm, note.hash);
    if (this.#seen.has(key)) return false;
    this.#seen.add(key);
    const id = toHex(f.identity);
    const H = toHex(note.hash);
    const c = this.#by.get(id) ?? { identity: id, weight: 0n, minH: H, keys: [] };
    c.weight += weight(f.zbit);
    if (H < c.minH) c.minH = H;
    c.keys.push(key);
    this.#by.set(id, c);
    return true;
  }

  /** Whether the note with key `<algorithm>:<H>` is counted. */
  has(key: string): boolean {
    return this.#seen.has(key);
  }

  /** The number of distinct notes counted. */
  get size(): number {
    return this.#seen.size;
  }

  /** The contributions by identity (hex), in the order each identity was first counted. */
  workers(): Map<string, Contribution> {
    return new Map([...this.#by].map(([id, c]) => [id, { ...c, keys: [...c.keys] }]));
  }
}

/**
 * Contributions to an offer (SNP-04 §Contributions): of `records`, the notes that answer it — for `via`, through
 * the event among `events` whose id is the note's binding — grouped by identity, each (`algorithm`, `H`) once.
 */
export function contributions(offer: OfferEvent, records: Iterable<Uint8Array>, events: Iterable<NostrEvent> = [], reg: Registry = REGISTRY): Map<string, Contribution> {
  const byId = new Map<string, NostrEvent>();
  for (const e of events) byId.set(e.id, e);
  const c = new Contributions(offer, reg);
  for (const rec of records) {
    const pre = verifyRecord(rec, reg);
    c.add(rec, pre.fields ? byId.get(toHex(pre.fields.binding)) : undefined);
  }
  return c.workers();
}

/**
 * Splits the offer's reward among identities by their contributions (SNP-01 §Splitting a reward). `undefined` when
 * the offer has no reward or nothing was counted. Amounts are in the reward's unit, by identity.
 */
export function splitReward(offer: Offer, counted: ReadonlyMap<string, Contribution>): Map<string, bigint> | undefined {
  if (!offer.reward || counted.size === 0) return undefined;
  const rs = [...counted.values()].map((c) => ({ key: c.identity, weight: c.weight, minH: bytesToBigInt(fromHex(c.minH)) }));
  const shares = split(offer.reward.amount, rs);
  return new Map(rs.map((r, i) => [r.key, shares[i]!]));
}

/**
 * Whether a note counts for the reward (SNP-04 §Contributions): the issuer first saw it at or after it published
 * the offer, and strictly before `closes` when the offer has one. Times in Unix seconds, as the issuer observed them.
 */
export function countsForReward(offer: Pick<Offer, "closes">, firstSeen: number, offerPublished: number): boolean {
  return firstSeen >= offerPublished && (offer.closes === undefined || firstSeen < offer.closes);
}

/** The queries for the notes that may answer an offer (SNP-04 §Contributions): for `via`, first the events. */
export function contributionFilters(offer: OfferEvent): { events?: Filter; notes: (eventIds?: readonly string[]) => Filter } {
  if (offer.via.length === 0) return { notes: () => ({ kinds: [KIND_NOTE], "#b": [rewardedBinding(offer)] }) };
  return {
    events: { kinds: [...offer.via], "#e": [offer.target!] },
    notes: (ids = []) => ({ kinds: [KIND_NOTE], "#b": [...ids] }),
  };
}
