/**
 * SNP-04 Work Offer: the `kind:1726` offer (build, validate), the answering checks (offer id, target, or events of
 * a `via` kind), contributions per identity, the reward split and the queries.
 *
 * @module
 */
import { bytesToBigInt, fromHex, isLowerHexOf, isPositiveDecimal, isDecimal, parseNumber, toHex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, isWssUrl, tagsNamed, verifyEvent } from "../nostr.js";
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

/** The offer kind. */
export const KIND_OFFER = 1726;
/** Payment methods an offer may name. */
export const METHODS = ["lightning", "onchain"] as const;
/** Largest `via` kind. */
export const MAX_VIA = 65535;

/** An offer's terms. */
export interface Offer {
  /** `g`: the algorithm, a registry id. */
  readonly algorithm: string;
  /** `z`: the minimum denomination accepted. */
  readonly zbit: ZBit;
  readonly reward?: { readonly amount: bigint; readonly unit: string };
  /** `method` tags, with `reward` only. */
  readonly methods: readonly string[];
  /** Unix seconds; the issuer counts for the reward only notes received strictly before. */
  readonly closes?: number;
  /** The event id the offer rewards work bound to, instead of the offer itself. */
  readonly target?: string;
  /** With `target` only: kinds of events referencing the target whose ids the work is bound to. */
  readonly via: readonly number[];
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
  | "g"
  | "z"
  | "relay"
  | "max-relays"
  | "reward"
  | "closes"
  | "target"
  | "well-formed"
  | "method-once"
  | "via-once"
  | "method"
  | "via";

/** Each validity condition in the spec's words, as the vectors name it. */
export const OFFER_RULE_TEXT: Readonly<Record<OfferRule, string>> = Object.freeze({
  signed: "a signed kind:1726 event",
  g: "exactly one g",
  z: "exactly one z",
  relay: "at least one relay",
  "max-relays": "at most 8 relays",
  reward: "at most one reward",
  closes: "at most one closes",
  target: "at most one target",
  "well-formed": "every listed tag well-formed",
  "method-once": "one method tag per method",
  "via-once": "one via tag per kind",
  method: "method with reward only",
  via: "via with target only",
});

/** What an offer rewards (SNP-04 §Answering an offer): work bound to the offer, to its `target`, or to `via` events. */
export type RewardMode = "offer" | "target" | "via";

/** What an offer rewards: `via` with via kinds, else `target` with a target, else the offer itself. */
export function rewardMode(offer: Pick<Offer, "target" | "via">): RewardMode {
  return offer.via.length > 0 ? "via" : offer.target !== undefined ? "target" : "offer";
}

/** The unsigned offer event. Throws when it would not be valid. */
export function offerTemplate(o: Offer, createdAt: number): EventTemplate {
  const tags: Tag[] = [
    ["g", o.algorithm],
    ["z", formatZBit(o.zbit)],
  ];
  if (o.reward) tags.push(["reward", o.reward.amount.toString(), o.reward.unit]);
  for (const m of o.methods) tags.push(["method", m]);
  if (o.closes !== undefined) tags.push(["closes", String(o.closes)]);
  if (o.target !== undefined) tags.push(["target", o.target]);
  for (const v of o.via) tags.push(["via", String(v)]);
  for (const r of o.relays) tags.push(["relay", r]);
  const t = { kind: KIND_OFFER, created_at: createdAt, tags, content: o.template };
  const r = readOffer(t, REGISTRY);
  if (!r.ok) throw new TypeError(`invalid offer: ${r.rule}`);
  return t;
}

/**
 * Validates an offer: a signed `kind:1726` event whose tags each appear as many times as stated and are
 * well-formed. Conditions are checked in the order of {@link OfferRule}; the first broken one is returned.
 */
export function validateOffer(e: unknown, reg: Registry = REGISTRY): { ok: true; offer: OfferEvent } | { ok: false; rule: OfferRule } {
  if (!verifyEvent(e) || e.kind !== KIND_OFFER) return { ok: false, rule: "signed" };
  const r = readOffer(e, reg);
  return r.ok ? { ok: true, offer: { ...r.offer, event: e } } : r;
}

function readOffer(e: EventTemplate, reg: Registry): { ok: true; offer: Offer } | { ok: false; rule: OfferRule } {
  const t = (n: string) => tagsNamed(e.tags, n);
  const bad = (rule: OfferRule) => ({ ok: false as const, rule });
  if (e.kind !== KIND_OFFER) return bad("signed");
  const [g, z, rw, cl, tg, relays] = ["g", "z", "reward", "closes", "target", "relay"].map(t) as string[][][];
  if (g!.length !== 1) return bad("g");
  if (z!.length !== 1) return bad("z");
  if (relays!.length < 1) return bad("relay");
  if (relays!.length > MAX_RELAYS) return bad("max-relays");
  if (rw!.length > 1) return bad("reward");
  if (cl!.length > 1) return bad("closes");
  if (tg!.length > 1) return bad("target");
  // every listed tag well-formed
  const algorithm = g![0]![0] ?? "";
  const zbit = parseZBit(z![0]![0] ?? "");
  if (!reg.has(algorithm) || !zbit) return bad("well-formed");
  let reward: Offer["reward"];
  if (rw!.length === 1) {
    const [amount, unit] = rw![0]!;
    if (amount === undefined || !isPositiveDecimal(amount) || !unit) return bad("well-formed");
    reward = { amount: BigInt(amount), unit };
  }
  const methods = t("method").map((m) => m[0] ?? "");
  if (!methods.every((m) => (METHODS as readonly string[]).includes(m))) return bad("well-formed");
  if (new Set(methods).size !== methods.length) return bad("method-once");
  let closes: number | undefined;
  if (cl!.length === 1) {
    const c = cl![0]![0] ?? "";
    const v = parseNumber(c); // Unix seconds: at most 2^53 − 1
    if (v === undefined) return bad("well-formed");
    closes = v;
  }
  const target = tg!.length === 1 ? (tg![0]![0] ?? "") : undefined;
  if (target !== undefined && !isLowerHexOf(target, 32)) return bad("well-formed");
  const viaRaw = t("via").map((v) => v[0] ?? "");
  if (!viaRaw.every((v) => isDecimal(v) && Number(v) <= MAX_VIA)) return bad("well-formed");
  if (new Set(viaRaw).size !== viaRaw.length) return bad("via-once");
  const relayUrls = relays!.map((r) => r[0] ?? "");
  if (!relayUrls.every(isWssUrl)) return bad("well-formed");
  if (methods.length > 0 && !reward) return bad("method");
  if (viaRaw.length > 0 && target === undefined) return bad("via");
  return {
    ok: true,
    offer: {
      algorithm,
      zbit,
      ...(reward ? { reward } : {}),
      methods,
      ...(closes !== undefined ? { closes } : {}),
      ...(target !== undefined ? { target } : {}),
      via: viaRaw.map(Number),
      relays: relayUrls,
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
