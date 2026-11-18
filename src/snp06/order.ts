/**
 * SNP-06 orders: the `kind:1724` rumor — build, parse, validate (§The order, checks 1–8) — the provider's terms read
 * from its SNP-03 announcement, and an order's cost cap (§Pricing).
 *
 * @module
 */
import { isDecimal, isLowerHex, isLowerHexOf } from "../bytes.js";
import { type EventTemplate, type Rumor, type Tag, isWssUrl, isXOnlyHex, makeRumor, tagsNamed, createdAtOutOfRange } from "../nostr.js";
import { type ZBit, parseZBit, target, weight } from "../snp01/index.js";
import * as snp03 from "../snp03/index.js";
import { DEFAULT_HORIZON, KIND_PROVIDER, type Price, type ProviderAnnouncement } from "../snp03/index.js";

/** The order kind: customer → provider. Every SNP-06 rumor travels as a NIP-59 gift wrap to the recipient's `kind:10050` inbox relays. */
export const KIND_ORDER = 1724;
/** The quote kind: provider → customer. */
export const KIND_QUOTE = 1725;
/** The status kind: provider → customer. */
export const KIND_STATUS = 1731;

/** Largest binding an order may ask for, in bytes. */
export const MAX_BINDING = 1024;
/** The most `relay` tags an order may carry (SNP-06 §The order, check 8), as for an SNP-03 pay announcement and an SNP-04 offer. */
export const MAX_RELAYS = snp03.MAX_RELAYS;
/** The largest `count` or `expiration`: 2^53 − 1, exact in every common integer type. */
export const MAX_NUMBER = Number.MAX_SAFE_INTEGER;

/** The order refusals, in the order the provider checks them (SNP-06 §The order). */
export const REFUSALS = [
  "invalid-tag",
  "unknown-service",
  "unknown-algorithm",
  "z-too-large",
  "count-out-of-range",
  "invalid-identity",
  "invalid-binding",
  "invalid-relays",
  "over-limit",
  "busy",
] as const;

/** Every reason a `failed` status may carry: a refusal, `unpaid`, `stopped` or `unavailable` (SNP-06 §Statuses). */
export const REASONS = [...REFUSALS, "unpaid", "stopped", "unavailable"] as const;

/** An order refusal. */
export type Refusal = (typeof REFUSALS)[number];
/** The reason of a `failed` status. */
export type Reason = (typeof REASONS)[number];

/** Whether `s` is a reason SNP-06 defines. */
export function isReason(s: string): s is Reason {
  return (REASONS as readonly string[]).includes(s);
}

/** A `count` or `expiration` value: a decimal without leading zeros of at most 2^53 − 1; else `undefined`. */
export function parseNumber(s: string | undefined): number | undefined {
  if (s === undefined || !isDecimal(s)) return undefined;
  const n = Number(s);
  return n <= MAX_NUMBER ? n : undefined; // a decimal above 2^53 − 1 reads as at least 2^53
}

/** The value of the only tag named `name`, else `undefined` (none, several, or one without a value). */
export function oneValue(tags: Tag[], name: string): string | undefined {
  const t = tagsNamed(tags, name);
  return t.length === 1 ? t[0]![0] : undefined;
}

/** A rumor's `expiration`: exactly one tag, a decimal of at most 2^53 − 1; else `undefined`. */
export function rumorExpiration(r: { tags: Tag[] }): number | undefined {
  return parseNumber(oneValue(r.tags, "expiration"));
}

/** An order's tags (SNP-06 §The order). */
export interface Order {
  /** The provider service ordered from: the address `31724:<provider>:<d>` of its announcement. */
  readonly service: string;
  /** The id of the announcement version the customer relies on, 64 lowercase hex. */
  readonly version: string;
  /** An algorithm the provider announces. */
  readonly g: string;
  /** The Z-bit of each note, as written in the `z` tag. */
  readonly z: string;
  /** The key the notes credit: an x-only key, 64 lowercase hex. */
  readonly identity: string;
  /** The binding, lowercase hex of 1 to 1024 bytes; absent for unbound notes. A `b` tag read empty is `""`, refused `invalid-binding`. */
  readonly binding?: string;
  /** The number of notes. */
  readonly count: number;
  /** Where the provider publishes each note, `wss://` URLs. */
  readonly relays: readonly string[];
  /** Until when the provider may take the order, unix seconds. */
  readonly expiration: number;
}

/** The order rumor's template: tags `a`, `e`, `g`, `z`, `identity`, `b` (when bound), `count`, `relay`…, `expiration`. Throws when the tags would not pass {@link parseOrder}. */
export function orderTemplate(o: Order, createdAt: number): EventTemplate {
  const tags: Tag[] = [["a", o.service], ["e", o.version], ["g", o.g], ["z", o.z], ["identity", o.identity]];
  if (o.binding !== undefined) tags.push(["b", o.binding]);
  tags.push(["count", String(o.count)], ...o.relays.map((r) => ["relay", r]), ["expiration", String(o.expiration)]);
  const t = { kind: KIND_ORDER, created_at: createdAt, tags, content: "" };
  if (!parseOrder(t).ok) throw new TypeError("invalid order");
  return t;
}

/** The order rumor from the ordering key `customer`: its `id` names the order, its quote and statuses. */
export function orderRumor(o: Order, customer: string, createdAt: number): Rumor {
  return makeRumor(orderTemplate(o, createdAt), customer);
}

/** Why {@link parseOrder} read no order: another kind, or no valid expiration (both dropped without answer), or check 1. */
export type OrderParseError = "kind" | "created-at-range" | "expiration" | "invalid-tag";

/**
 * Reads a `kind:1724` rumor's tags (SNP-06 §The order, check 1, and §Expiration): `kind` for another kind,
 * `expiration` without exactly one valid expiration, `invalid-tag` unless it has exactly one each of `a`, `e`, `g`,
 * `z`, `identity` and `count`, at most one `b`, each with a value, `e` 64 lowercase hex, `z` a Z-bit and `count` a
 * decimal of at most 2^53 − 1. The other tags are read as given; {@link validateOrder} checks them.
 */
export function parseOrder(r: { kind: number; tags: Tag[] }): { ok: true; order: Order } | { ok: false; error: OrderParseError } {
  if (r.kind !== KIND_ORDER) return { ok: false, error: "kind" };
  if (createdAtOutOfRange(r)) return { ok: false, error: "created-at-range" };
  const expiration = rumorExpiration(r);
  if (expiration === undefined) return { ok: false, error: "expiration" };
  const bad = { ok: false as const, error: "invalid-tag" as const };
  const [service, version, g, z, identity, count] = ["a", "e", "g", "z", "identity", "count"].map((n) => oneValue(r.tags, n));
  if (service === undefined || version === undefined || g === undefined || z === undefined || identity === undefined || count === undefined) return bad;
  const bs = tagsNamed(r.tags, "b");
  if (bs.length > 1 || (bs.length === 1 && bs[0]![0] === undefined)) return bad;
  const n = parseNumber(count);
  if (!isLowerHexOf(version, 32) || !parseZBit(z) || n === undefined) return bad;
  const relays = tagsNamed(r.tags, "relay").map((t) => t[0] ?? "");
  return {
    ok: true,
    order: { service, version, g, z, identity, ...(bs.length === 1 ? { binding: bs[0]![0]! } : {}), count: n, relays, expiration },
  };
}

/** The provider key of an order's service, or `undefined` when it is not a provider address. */
export function orderProvider(o: Pick<Order, "service">): string | undefined {
  return parseService(o.service)?.provider;
}

/** A service address `31724:<provider>:<d>` split, or `undefined` for another kind or a malformed address. */
export function parseService(a: string): { provider: string; d: string } | undefined {
  const i = a.indexOf(":");
  const j = a.indexOf(":", i + 1);
  if (i < 0 || j < 0 || a.slice(0, i) !== String(KIND_PROVIDER)) return undefined;
  return { provider: a.slice(i + 1, j), d: a.slice(j + 1) };
}

// ---------------------------------------------------------------------------------------------- terms

/** What a provider announces for one service (SNP-03 `kind:31724`). */
export interface Terms {
  /**
   * The id of the announcement version the terms are read from, and its address `31724:<provider>:<d>`;
   * {@link termsOf} sets both. An order relies on one version, its `e` and `a`: a customer checks its quotes against
   * that version's terms only, so {@link Customer} and {@link checkQuote} refuse terms of another
   * ({@link termsForOrder}). A provider's own terms need neither.
   */
  readonly version?: string;
  readonly address?: string;
  /** The largest Z-bit per algorithm (`g`). */
  readonly largest: ReadonlyMap<string, ZBit>;
  /** The most notes per order. */
  readonly max: number;
  /** The price per algorithm, when priced. */
  readonly prices: ReadonlyMap<string, Price>;
  /** How far ahead of its receipt an order's `expiration` may be, seconds (SNP-03 `horizon`); absent ⇒ 86400. */
  readonly horizon?: number;
}

/** The terms of a parsed provider announcement ({@link snp03.parseProvider}), with its version and address. */
export function termsOf(p: Pick<ProviderAnnouncement, "d" | "algorithms" | "max" | "prices" | "horizon" | "event">): Terms {
  return {
    version: p.event.id,
    address: `${KIND_PROVIDER}:${p.event.pubkey}:${p.d}`,
    largest: new Map(p.algorithms.map((a) => [a.algorithm, a.max])),
    max: p.max,
    prices: new Map(p.prices.map((x) => [x.algorithm, x])),
    horizon: p.horizon ?? DEFAULT_HORIZON,
  };
}

/** Thrown for terms that are not those of the announcement version an order names (its `e` and `a`). */
export class TermsVersionError extends TypeError {
  constructor(t: Pick<Terms, "version" | "address">, o: Pick<Order, "version" | "service">) {
    super(`snp06: the terms are not those of the announcement version the order names: terms of ${t.version} at ${t.address}, the order names ${o.version} at ${o.service}`);
    this.name = "TermsVersionError";
  }
}

/** Whether the terms are those of the announcement version `o` names: `version` is its `e` and `address` its `a`. */
export function termsForOrder(t: Pick<Terms, "version" | "address">, o: Pick<Order, "version" | "service">): boolean {
  return t.version === o.version && t.address === o.service;
}

/** The cap on an order's cost (SNP-06 §Pricing): `⌈amount · count · w(z) / w(price Z-bit)⌉`, exactly. A provider must not ask more. */
export function orderCost(price: Pick<Price, "amount" | "zbit">, z: ZBit, count: number | bigint): bigint {
  const num = price.amount * BigInt(count) * weight(z);
  const den = weight(price.zbit);
  return (num + den - 1n) / den;
}

/** An order's cost cap under the terms, in the price's unit; `undefined` when the terms do not price its algorithm (the price is then whatever the quote asks) or `z` is not a Z-bit. */
export function orderCap(t: Terms, o: Pick<Order, "g" | "z" | "count">): { amount: bigint; unit: string } | undefined {
  const p = t.prices.get(o.g);
  const z = parseZBit(o.z);
  if (!p || !z) return undefined;
  return { amount: orderCost(p, z, o.count), unit: p.unit };
}

/**
 * Checks 2–8 of SNP-06 §The order (check 9, {@link isOverLimit}, needs the time; check 10, `busy`, the order book) for the provider key `provider` running `services` (its live ones, by `d`): the
 * order's service, algorithm, Z-bit, count, identity, binding and relays, in that order. Returns the first refusal,
 * or `undefined` when the order passes.
 */
export function validateOrder(o: Order, provider: string, services: ReadonlyMap<string, Terms>): Refusal | undefined {
  const a = parseService(o.service);
  const t = a && a.provider === provider ? services.get(a.d) : undefined;
  if (!t) return "unknown-service";
  return validateOrderTerms(o, t);
}

/** Checks 3–8 of SNP-06 §The order against one service's terms. */
export function validateOrderTerms(o: Order, t: Terms): Refusal | undefined {
  const largest = t.largest.get(o.g);
  if (!largest) return "unknown-algorithm";
  const z = parseZBit(o.z);
  if (!z) return "invalid-tag";
  if (target(z) < target(largest)) return "z-too-large";
  if (o.count < 1 || o.count > t.max) return "count-out-of-range";
  if (!isXOnlyHex(o.identity)) return "invalid-identity";
  if (o.binding !== undefined && !isBinding(o.binding)) return "invalid-binding";
  if (o.relays.length > MAX_RELAYS || !o.relays.every(isWssUrl)) return "invalid-relays";
  return undefined;
}

/** Check 9 of SNP-06 §The order: whether the order's `expiration` is more than `horizon` seconds after `now`, when the provider receives it. */
export function isOverLimit(o: Pick<Order, "expiration">, t: Pick<Terms, "horizon">, now: number): boolean {
  return o.expiration - now > (t.horizon ?? DEFAULT_HORIZON);
}

/** Whether `s` is a binding an order may ask for: lowercase hex of even length, 1 to 1024 bytes. */
export function isBinding(s: string): boolean {
  return s.length > 0 && s.length <= 2 * MAX_BINDING && isLowerHex(s);
}
