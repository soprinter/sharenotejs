/**
 * SNP-06 Mining Providers, the customer's side: order and response types, the order's validation and cost, the
 * quote checks, and the delivery checks with a received-set across orders.
 *
 * @module
 */
import { fromHex, isDecimal, isLowerHex, toHex } from "../bytes.js";
import { type EventTemplate, isWssUrl, isXOnlyHex } from "../nostr.js";
import { httpAuthTemplate } from "../nip98.js";
import { type Registry, type Verification, type ZBit, noteKey, parseZBit, target, verifyRecord, weight } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import type { Price, Provider } from "../snp03/index.js";
import { parseJson } from "../json.js";

/** Largest binding an order may ask for, in bytes. */
export const MAX_BINDING = 1024;

/** The body of `POST <url>/orders`. */
export interface Order {
  /** An algorithm the provider announces. */
  readonly g: string;
  /** The Z-bit of each note, at most the announced one for `g`. */
  readonly z: string;
  /** The key the notes credit: 64 lowercase hex. */
  readonly identity: string;
  /** Lowercase hex, even length, at most 1024 bytes; `""` for unbound notes. */
  readonly binding: string;
  /** From 1 to the provider's `max`. */
  readonly count: number;
  /** `wss://` URLs the provider publishes each note to. */
  readonly relays?: readonly string[];
  /** The `quote` of a `402`, after paying. */
  readonly quote?: string;
}

/** The `400` codes a provider may give. */
export type OrderErrorCode =
  | "unknown-algorithm"
  | "z-too-large"
  | "count-out-of-range"
  | "invalid-identity"
  | "invalid-binding"
  | "invalid-relays"
  | "quote-mismatch"
  | "unknown-quote";

/** Whether `s` is an order or quote id: 1 to 64 characters of `A–Z a–z 0–9 _ -`. */
export function isOrderId(s: unknown): s is string {
  return typeof s === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s);
}

/** JSON text read with numbers as written: a number with a fraction or exponent is not a `number` (see `parseJson`). */
function readJson(text: string): unknown {
  try {
    return parseJson(text);
  } catch {
    return undefined;
  }
}

/**
 * Validates an order body, as its JSON text, against a provider's announcement (SNP-06 §Ordering), as the provider
 * answers `400`. `count` is a JSON integer as written — `3`, never `3.0` or `3e0`. A failure with no matching code
 * (not a JSON object, a field of the wrong type, a `z` that is not a Z-bit) has `code` undefined. Quote checks are
 * the provider's own state and not part of this.
 */
export function validateOrder(body: string, provider: Provider): { ok: true; order: Order; zbit: ZBit } | { ok: false; error: string; code?: OrderErrorCode } {
  const o = readJson(body);
  if (typeof o !== "object" || o === null || Array.isArray(o)) return { ok: false, error: "the order is not a JSON object" };
  const x = o as Record<string, unknown>;
  const announced = provider.algorithms.find((a) => a.algorithm === x.g);
  if (typeof x.g !== "string" || !announced) return { ok: false, error: "algorithm not announced", code: "unknown-algorithm" };
  const zbit = typeof x.z === "string" ? parseZBit(x.z) : undefined;
  if (!zbit) return { ok: false, error: "z is not a Z-bit" };
  if (target(zbit) < target(announced.max)) return { ok: false, error: "z above the announced largest", code: "z-too-large" };
  if (typeof x.identity !== "string" || !isXOnlyHex(x.identity)) return { ok: false, error: "identity is not an x-only key", code: "invalid-identity" };
  if (typeof x.binding !== "string" || !isLowerHex(x.binding) || x.binding.length > 2 * MAX_BINDING)
    return { ok: false, error: "binding is not lowercase hex of at most 1024 bytes", code: "invalid-binding" };
  if (typeof x.count !== "number" || !Number.isInteger(x.count) || x.count < 1 || x.count > provider.max)
    return { ok: false, error: "count out of range", code: "count-out-of-range" };
  if (x.relays !== undefined && (!Array.isArray(x.relays) || !x.relays.every((r) => typeof r === "string" && isWssUrl(r))))
    return { ok: false, error: "relays must be wss:// URLs", code: "invalid-relays" };
  if (x.quote !== undefined && !isOrderId(x.quote)) return { ok: false, error: "quote is not a quote id", code: "unknown-quote" };
  const order: Order = {
    g: x.g,
    z: x.z as string,
    identity: x.identity,
    binding: x.binding,
    count: x.count,
    ...(x.relays !== undefined ? { relays: [...(x.relays as string[])] } : {}),
    ...(x.quote !== undefined ? { quote: x.quote as string } : {}),
  };
  return { ok: true, order, zbit };
}

/**
 * The cap on an order's cost (SNP-06 §Pricing): `ceil(amount · count · w(z) / w(price Z-bit))`. A provider must not
 * ask more.
 */
export function orderCost(price: Price, z: ZBit, count: number | bigint): bigint {
  const num = price.amount * BigInt(count) * weight(z);
  const den = weight(price.zbit);
  return (num + den - 1n) / den;
}

/** The URL orders are posted to. */
export function ordersUrl(providerUrl: string): string {
  return `${providerUrl}/orders`;
}

/** The URL an order is read at. */
export function orderUrl(providerUrl: string, orderId: string): string {
  if (!isOrderId(orderId)) throw new TypeError("not an order id");
  return `${providerUrl}/orders/${orderId}`;
}

/** The request for an order: its URL, JSON body and the NIP-98 event to sign (with `payload`). */
export function orderRequest(providerUrl: string, order: Order, createdAt: number): { url: string; body: string; auth: EventTemplate } {
  const url = ordersUrl(providerUrl);
  const body = JSON.stringify(order);
  return { url, body, auth: httpAuthTemplate({ url, method: "POST", body, created_at: createdAt }) };
}

/** The NIP-98 event to sign for reading an order. */
export function orderStatusAuth(providerUrl: string, orderId: string, createdAt: number): EventTemplate {
  return httpAuthTemplate({ url: orderUrl(providerUrl, orderId), method: "GET", created_at: createdAt });
}

// ---------------------------------------------------------------------------------------------- responses

/** A provider's answer to `POST /orders`. */
export type OrderResponse =
  | { readonly kind: "accepted"; readonly order: string }
  | { readonly kind: "refused"; readonly error: string; readonly code?: OrderErrorCode }
  | { readonly kind: "payment"; readonly amount: bigint; readonly unit: string; readonly quote: string; readonly expires?: number }
  | { readonly kind: "unauthorized" };

const CODES: readonly string[] = [
  "unknown-algorithm",
  "z-too-large",
  "count-out-of-range",
  "invalid-identity",
  "invalid-binding",
  "invalid-relays",
  "quote-mismatch",
  "unknown-quote",
];

/**
 * Reads a provider's answer to an order, its body as JSON text (`expires` a JSON integer as written); `undefined`
 * for a status or body this spec does not define.
 */
export function parseOrderResponse(status: number, body: string): OrderResponse | undefined {
  const v = readJson(body);
  const b = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  if (status === 401) return { kind: "unauthorized" };
  if (status === 202) return isOrderId(b.order) ? { kind: "accepted", order: b.order } : undefined;
  if (status === 400) {
    if (typeof b.error !== "string") return undefined;
    if (b.code !== undefined && !(typeof b.code === "string" && CODES.includes(b.code))) return undefined;
    return { kind: "refused", error: b.error, ...(b.code !== undefined ? { code: b.code as OrderErrorCode } : {}) };
  }
  if (status === 402) {
    if (typeof b.amount !== "string" || !isDecimal(b.amount) || typeof b.unit !== "string" || !b.unit || !isOrderId(b.quote)) return undefined;
    if (b.expires !== undefined && !Number.isSafeInteger(b.expires)) return undefined;
    return { kind: "payment", amount: BigInt(b.amount), unit: b.unit, quote: b.quote, ...(b.expires !== undefined ? { expires: b.expires as number } : {}) };
  }
  return undefined;
}

/** Why a customer should not pay a `402`. */
export type QuoteRefusal = "unit" | "over-cap" | "expiring";

/**
 * Whether to pay a quote (SNP-06 §Paying, rule 5): not in another unit than the announced price, not more than
 * the announced cap, and not within `margin` seconds of (or past) its `expires`. Without a `price` for the
 * algorithm there is no cap and no unit to compare.
 */
export function checkQuote(
  due: Extract<OrderResponse, { kind: "payment" }>,
  provider: Provider,
  order: Order,
  now: number,
  margin = 60,
): { ok: true } | { ok: false; reason: QuoteRefusal } {
  if (due.expires !== undefined && due.expires - now <= margin) return { ok: false, reason: "expiring" };
  const price = provider.prices.find((p) => p.algorithm === order.g);
  if (!price) return { ok: true };
  if (due.unit !== price.unit) return { ok: false, reason: "unit" };
  const z = parseZBit(order.z);
  if (!z || due.amount > orderCost(price, z, order.count)) return { ok: false, reason: "over-cap" };
  return { ok: true };
}

/** An order's status. */
export type OrderStatusName = "mining" | "done" | "failed";

/** The body of `GET <url>/orders/<id>`: the order's fields, its status and every note mined so far. */
export interface OrderStatus extends Order {
  readonly status: OrderStatusName;
  /** Lowercase record hex, in delivery order. */
  readonly notes: readonly string[];
  readonly error?: string;
}

/**
 * Reads an order status body, as JSON text (`count` a JSON integer as written); `undefined` when it is not one. The
 * result holds the fields of {@link OrderStatus} only.
 */
export function parseOrderStatus(body: string): OrderStatus | undefined {
  const v = readJson(body);
  if (typeof v !== "object" || v === null || Array.isArray(v)) return undefined;
  const b = v as Record<string, unknown>;
  if (b.status !== "mining" && b.status !== "done" && b.status !== "failed") return undefined;
  if (!Array.isArray(b.notes) || !b.notes.every((n) => typeof n === "string" && isLowerHex(n))) return undefined;
  if (b.error !== undefined && typeof b.error !== "string") return undefined;
  if (typeof b.g !== "string" || typeof b.z !== "string" || typeof b.identity !== "string" || typeof b.binding !== "string" || !Number.isSafeInteger(b.count))
    return undefined;
  if (b.relays !== undefined && !(Array.isArray(b.relays) && b.relays.every((r) => typeof r === "string"))) return undefined;
  if (b.quote !== undefined && typeof b.quote !== "string") return undefined;
  return {
    g: b.g,
    z: b.z,
    identity: b.identity,
    binding: b.binding,
    count: b.count as number,
    ...(b.relays !== undefined ? { relays: b.relays as string[] } : {}),
    ...(b.quote !== undefined ? { quote: b.quote as string } : {}),
    status: b.status,
    notes: b.notes as string[],
    ...(b.error !== undefined ? { error: b.error as string } : {}),
  };
}

// ---------------------------------------------------------------------------------------------- delivery

/** The delivery check a note fails (SNP-06 §Checking a delivery), numbered as the spec's table. */
export type DeliveryCheck = 1 | 2 | 3 | 4;

/** One delivered note's outcome. */
export interface DeliveredNote {
  readonly record: string;
  /** Passed every check and counted toward the order. */
  readonly counted: boolean;
  /** The check it failed, when it did. */
  readonly failed?: DeliveryCheck;
  /** Passed every check but the order already had `count` notes. */
  readonly surplus?: boolean;
  readonly key?: string;
  readonly note: Verification;
}

/** The note keys a customer has received (SNP-06 delivery check 4). A key names its note's identity through `H`. */
export interface ReceivedKeys {
  has(key: string): boolean;
}

/**
 * Checks one delivered note against an order, in order: (1) record checks 1–5 give `ATTRIBUTED`; (2) its algorithm,
 * identity and binding equal the order's; (3) its Z-bit is at least the order's; (4) its key is not in `received`.
 * `key` is set once the note passed check 1: from then on the note counts as received, whether or not it passes 2–4.
 */
export function checkDeliveredNote(order: Order, record: string, received: ReceivedKeys, reg: Registry = REGISTRY): { failed?: DeliveryCheck; key?: string; note: Verification } {
  const note = isLowerHex(record) ? verifyRecord(fromHex(record), reg) : ({ verdict: "REJECT" } as Verification);
  if (note.verdict !== "ATTRIBUTED") return { failed: 1, note };
  const f = note.fields!;
  const key = noteKey(f.algorithm, note.hash!);
  if (f.algorithm !== order.g || toHex(f.identity) !== order.identity || toHex(f.binding) !== order.binding) return { failed: 2, key, note };
  const z = parseZBit(order.z);
  if (!z || target(f.zbit) > target(z)) return { failed: 3, key, note };
  if (received.has(key)) return { failed: 4, key, note };
  return { key, note };
}

/**
 * A customer's delivery ledger: the note keys received, across orders and ordering keys, and per order the notes
 * already checked and the ones counted. A note is received once it passes check 1 (`ATTRIBUTED`), whether or not it
 * then passes checks 2–3 or counts. A note listed again by a later read of the same order is the same note, checked
 * once; at most `count` passing notes count.
 */
export class DeliveryLedger {
  /** Received note keys, each with its note's identity. */
  private readonly received = new Map<string, string>();
  private readonly orders = new Map<string, { counted: string[]; checked: Map<string, DeliveredNote> }>();

  constructor(private readonly registry: Registry = REGISTRY) {}

  /** Checks the notes of one read of an order (its `notes`, in delivery order); returns each note's outcome. */
  receive(orderId: string, order: Order, notes: readonly string[]): DeliveredNote[] {
    const o = this.orders.get(orderId) ?? { counted: [], checked: new Map<string, DeliveredNote>() };
    this.orders.set(orderId, o);
    return notes.map((record) => {
      const prior = o.checked.get(record);
      if (prior) return prior;
      const r = checkDeliveredNote(order, record, this.received, this.registry);
      if (r.key !== undefined && !this.received.has(r.key)) this.received.set(r.key, toHex(r.note.fields!.identity));
      let out: DeliveredNote;
      if (r.failed) out = { record, counted: false, failed: r.failed, ...(r.key ? { key: r.key } : {}), note: r.note };
      else if (o.counted.length >= order.count) out = { record, counted: false, surplus: true, key: r.key!, note: r.note };
      else {
        o.counted.push(r.key!);
        out = { record, counted: true, key: r.key!, note: r.note };
      }
      o.checked.set(record, out);
      return out;
    });
  }

  /** The keys counted toward an order so far. */
  counted(orderId: string): readonly string[] {
    return this.orders.get(orderId)?.counted ?? [];
  }

  /** Whether a note of this identity with this key was received. */
  hasReceived(identity: string, key: string): boolean {
    return this.received.get(key) === identity;
  }
}
