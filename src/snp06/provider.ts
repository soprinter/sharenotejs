/**
 * The SNP-06 provider: its pure decision on one received order rumor ({@link decide}) and its order book
 * ({@link OrderBook}) — quotes, payments, mining, statuses and answers to resends (§The order, §Paying, §Statuses,
 * §Answers).
 *
 * @module
 */
import { toHex } from "../bytes.js";
import { type EventTemplate, type UnsignedEvent, eventId, createdAtOutOfRange } from "../nostr.js";
import { KIND_ORDER, type Order, type Reason, type Terms, isOverLimit, orderCap, parseOrder, parseService, rumorExpiration, validateOrder } from "./order.js";
import { type Quote, quoteTemplate } from "./quote.js";
import { type Settled, received } from "../snp05/zap.js";
import { type OrderState, type Status, isFinal, statusTemplate } from "./status.js";

/** How long a provider keeps a quoted or queued order after it is done or failed, at least: 30 days, in seconds. */
export const KEEP = 30 * 24 * 60 * 60;
/** How long a provider keeps an order it refused, at most (or until its expiration, if sooner): 10 minutes, in seconds. */
export const KEEP_REFUSED = 600;

/** A provider's settings. */
export interface ProviderConfig {
  /** The provider key: the author of its announcements, whose `kind:10050` inbox receives orders. */
  readonly pubkey: string;
  /** The terms of its live provider announcements, by `d`. */
  readonly services: ReadonlyMap<string, Terms> | Readonly<Record<string, Terms>>;
  /** At most this many orders quoted or queued and not ended; one more is refused `busy`. Absent or 0: no bound. */
  readonly maxOpen?: number;
  /** How long a quote stays payable, in seconds, at least 1: its expiration is `now + quoteTtl`. */
  readonly quoteTtl: number;
  /** Where the order book keeps its entries; absent ⇒ a fresh {@link MemoryProviderStore}. */
  readonly store?: ProviderStore;
}

/** What {@link decide} does with one received order rumor. */
export type Action =
  /** No answer: another kind, no valid expiration, or received expired and not held. */
  | "drop"
  /** The order is held: answer with its latest message. */
  | "repeat"
  /** Answer a `failed` status with the reason. */
  | "refuse"
  /** Taken, a payment due: price it and answer with the quote. */
  | "quote"
  /** Taken, nothing due: answer `queued`. */
  | "take";

/** {@link decide}'s result: `order` set past check 1 of a refusal, and for `quote` and `take`; `cap` when the service prices the order's algorithm. */
export interface Decision {
  readonly action: Action;
  readonly reason?: Reason;
  readonly order?: Order;
  readonly cap?: { readonly amount: bigint; readonly unit: string };
  /** For `quote`: the quote's expiration, `now + quoteTtl`. */
  readonly quoteExpiration?: number;
}

function servicesMap(s: ProviderConfig["services"]): ReadonlyMap<string, Terms> {
  return s instanceof Map ? s : new Map(Object.entries(s as Record<string, Terms>));
}

/**
 * What one received `kind:1724` rumor does (SNP-06 §The order, §Expiration, §Answers): `held` whether the provider
 * holds an order with the rumor's id, `open` how many orders it has quoted or queued and not ended. It is pure.
 */
export function decide(cfg: ProviderConfig, held: boolean, r: { kind: number; tags: string[][] }, now: number, open: number): Decision {
  if (r.kind !== KIND_ORDER || createdAtOutOfRange(r)) return { action: "drop" }; // created_at past 2^53 − 1: no answer
  if (held) return { action: "repeat" };
  const exp = rumorExpiration(r);
  if (exp === undefined || exp <= now) return { action: "drop" };
  const p = parseOrder(r);
  if (!p.ok) return { action: "refuse", reason: "invalid-tag" };
  const services = servicesMap(cfg.services);
  const reason = validateOrder(p.order, cfg.pubkey, services);
  if (reason) return { action: "refuse", reason, order: p.order };
  const terms = services.get(parseService(p.order.service)!.d)!; // validated: a service of this provider
  if (isOverLimit(p.order, terms, now)) return { action: "refuse", reason: "over-limit", order: p.order };
  if (cfg.maxOpen && open >= cfg.maxOpen) return { action: "refuse", reason: "busy", order: p.order };
  const cap = orderCap(terms, p.order);
  const quoteExpiration = now + cfg.quoteTtl;
  if (!cap) return { action: "quote", order: p.order, quoteExpiration };
  return cap.amount === 0n ? { action: "take", order: p.order, cap } : { action: "quote", order: p.order, cap, quoteExpiration };
}

/** One message a provider sends a customer, gift-wrapped to the order's customer: a quote or a status, created at `createdAt`. */
export type ProviderMessage =
  | { readonly type: "quote"; readonly quote: Quote; readonly createdAt: number }
  | { readonly type: "status"; readonly status: Status; readonly createdAt: number };

/** The message's rumor template (a status unsplit; split one with `statusRumors`). */
export function messageTemplate(m: ProviderMessage): EventTemplate {
  return m.type === "quote" ? quoteTemplate(m.quote, m.createdAt) : statusTemplate(m.status, m.createdAt);
}

/** The provider's record of one order. */
export interface Entry {
  readonly id: string;
  /** The ordering key. */
  readonly customer: string;
  readonly expiration: number;
  /** The order taken; absent for a refused one. */
  readonly order?: Order;
  /** False for a refused order. */
  readonly taken: boolean;
  /** Absent while quoted and unpaid. */
  readonly state?: OrderState;
  readonly reason?: Reason;
  readonly quote?: Quote;
  /** When the quote was issued. */
  readonly quotedAt?: number;
  readonly paid: boolean;
  /** The payment hash of the payment that took the order: the same payment seen again changes nothing. */
  readonly paidHash?: string;
  /**
   * Payments received for the order that do not take it — settled after its quote expired, a second one, or another
   * amount — kept for the operator to refund, never silently (SNP-06 §Paying, step 5). An entry holding one is not
   * forgotten until {@link OrderBook.refunded}.
   */
  readonly held?: readonly HeldPayment[];
  readonly notes: readonly string[];
  /** When it became done or failed. */
  readonly ended?: number;
}

/** An entry as the order book keeps it in its store: with its arrival, which orders quotes expiring together. */
export interface ProviderEntry extends Entry {
  /** 1 for the first order the book took in, then one more for each. */
  readonly arrival: number;
}

/**
 * Where an order book keeps its entries: everything it needs to resume — a new book over the same store answers
 * exactly as the old one would. It is synchronous; `save` is called after every change of an entry, `delete` when
 * it is forgotten.
 */
export interface ProviderStore {
  /** Every entry, read once when the order book is made. */
  load(): Iterable<ProviderEntry>;
  save(e: ProviderEntry): void;
  delete(id: string): void;
}

/** An in-memory {@link ProviderStore}, the default. */
export class MemoryProviderStore implements ProviderStore {
  private readonly entries = new Map<string, ProviderEntry>();
  load(): ProviderEntry[] {
    return [...this.entries.values()].map(copyEntry);
  }
  save(e: ProviderEntry): void {
    this.entries.set(e.id, copyEntry(e));
  }
  delete(id: string): void {
    this.entries.delete(id);
  }
}

function copyEntry<T extends Entry>(e: T): T {
  return { ...e, notes: [...e.notes], ...(e.held ? { held: e.held.map((h) => ({ ...h })) } : {}) };
}

/** What a received payment does to the order book (SNP-06 §Paying). */
export type PaymentOutcome =
  /** Not a payment the provider counts (not received by SNP-05 §Zaps, or naming no order in exactly one `e`): nothing changes. */
  | "none"
  /** The quote is paid — settled at or before its expiration — and the order queued. */
  | "taken"
  /** Settled after the quote's expiration: held for refund, the order not taken. */
  | "late"
  /** A payment for an order already paid, ended or never quoted: held for refund. */
  | "second"
  /** Naming the order with an amount other than its quote's: held for refund. */
  | "amount"
  /** Naming an order the provider does not hold: the caller holds it for refund. */
  | "unknown";

/** A payment kept for the operator to refund: one per payment hash, so exactly that payment is refunded. */
export interface HeldPayment {
  readonly paymentHash: string;
  readonly outcome: PaymentOutcome;
  readonly amountMsat: bigint;
  readonly settledAt: number;
  /** The event id of the zap request it paid. */
  readonly zapRequest: string;
}

type Held = { -readonly [K in keyof ProviderEntry]: ProviderEntry[K] } & { notes: string[] };

/**
 * Prices a quote due for `d.order`, in msat: positive, and at most the cap (`d.cap` in its unit) when the service
 * prices the order's algorithm in sat or msat. `undefined` when none can be given: the order is then not held, and the
 * customer's resend tries again.
 */
export type QuotePricer = (d: Decision) => bigint | undefined | Promise<bigint | undefined>;

/** The cap of a decision in msat, when the service prices the order's algorithm in sat or msat. */
function capMsat(d: Decision): bigint | undefined {
  if (!d.cap) return undefined;
  if (d.cap.unit === "sat") return d.cap.amount * 1000n;
  if (d.cap.unit === "msat") return d.cap.amount;
  return undefined;
}

/** An order quoted and not paid or ended. */
const quoted = (e: Held): boolean => Boolean(e.quote) && !e.paid && e.state === undefined;

/** A pricer that threw, or a price that is not positive or above the announced cap (a provider MUST NOT ask more): nothing is sent and the order is not held. */
export class PriceError extends Error {
  constructor(readonly cause: unknown) {
    super(`snp06: price the quote: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = "PriceError";
  }
}

/**
 * A provider's order book (SNP-06 §The order, §Paying, §Statuses, §Answers): it applies received orders through
 * {@link decide}, issues quotes, matches payments by their settle time, lists the expired quotes whose payment to look
 * up ({@link expired}), records notes and answers resends with the latest message. Each method returns the messages to
 * send, each gift-wrapped to its order's customer; no method ends an order `unpaid` but {@link unpaid}. Rumors arrive
 * already unwrapped (NIP-59) with their seal author checked.
 */
export class OrderBook {
  private readonly orders = new Map<string, Held>();
  private readonly services: ReadonlyMap<string, Terms>;
  private readonly store: ProviderStore;
  private arrivals = 0;

  /** An order book for `cfg`, resuming from `cfg.store` when given. */
  constructor(private readonly cfg: ProviderConfig) {
    if (!/^[0-9a-f]{64}$/.test(cfg.pubkey) || !Number.isSafeInteger(cfg.quoteTtl) || cfg.quoteTtl < 1 || (cfg.maxOpen !== undefined && !(cfg.maxOpen >= 0)))
      throw new TypeError("snp06: provider config: pubkey, quote TTL (at least 1 s) and max open");
    this.services = servicesMap(cfg.services);
    this.store = cfg.store ?? new MemoryProviderStore();
    for (const e of this.store.load()) {
      this.orders.set(e.id, copyEntry(e) as Held);
      this.arrivals = Math.max(this.arrivals, e.arrival);
    }
  }

  private save(e: Held): void {
    this.store.save(copyEntry(e));
  }

  /** How many orders are quoted or queued and not ended. */
  open(): number {
    let n = 0;
    for (const e of this.orders.values()) if (e.taken && !(e.state && isFinal(e.state))) n++;
    return n;
  }

  /** The provider's record of an order. */
  get(id: string): Entry | undefined {
    const e = this.orders.get(id);
    if (!e) return undefined;
    const { arrival: _a, ...entry } = e;
    return { ...entry, notes: [...e.notes] };
  }

  /** Every entry the book holds, with its arrival, in arrival order. */
  entries(): ProviderEntry[] {
    return [...this.orders.values()].sort((a, b) => a.arrival - b.arrival).map(copyEntry);
  }

  private status(e: Held, now: number): ProviderMessage {
    const s: Status = { order: e.id, state: e.state!, ...(e.reason ? { reason: e.reason } : {}), notes: [...e.notes] };
    return { type: "status", status: s, createdAt: now };
  }

  /** The order's latest message: its quote while unpaid, else its status. */
  private latest(e: Held, now: number): ProviderMessage {
    if (e.quote && !e.paid && e.state === undefined) return { type: "quote", quote: e.quote, createdAt: e.quotedAt! };
    return this.status(e, now);
  }

  private end(e: Held, state: OrderState, now: number, reason?: Reason): ProviderMessage {
    e.state = state;
    e.ended = now;
    if (reason) e.reason = reason;
    this.save(e);
    return this.status(e, now);
  }

  private add(e: Omit<Held, "arrival">): Held {
    const h = { ...e, arrival: ++this.arrivals } as Held;
    this.orders.set(h.id, h);
    this.save(h);
    return h;
  }

  /**
   * The orders whose quote has expired unpaid at `now`, in arrival order. Nothing ends them: look up each one's payment
   * (in the wallet and among the zap receipts naming the order), then call {@link payment} with its settle time if one was found, else {@link unpaid}
   * (SNP-06 §Paying, step 4). Until then each stays quoted, counts as open and is answered with its quote.
   */
  expired(now: number): string[] {
    const due = [...this.orders.values()].filter((e) => quoted(e) && e.quote!.expiration <= now);
    return due.sort((a, b) => a.arrival - b.arrival).map((e) => e.id);
  }

  /** Ends an order whose quote has expired unpaid at `now` — its lookup found no payment settled by the quote's expiration: `failed`, `unpaid`, which is final. Any other order changes nothing. */
  unpaid(id: string, now: number): ProviderMessage[] {
    const e = this.orders.get(id);
    if (!e || !quoted(e) || e.quote!.expiration > now) return [];
    return [this.end(e, "failed", now, "unpaid")];
  }

  /**
   * A received `kind:1724` rumor at `now`. When a quote is due, `price` sets its amount in msat; the decision is
   * taken again once it is priced, so concurrent calls never make a second order. A pricer that throws, or a price
   * not positive or above the cap, rejects with a {@link PriceError}: nothing is sent and the order is not held.
   */
  async receive(r: UnsignedEvent, now: number, price: QuotePricer): Promise<ProviderMessage[]> {
    const id = eventId(r);
    let d = decide(this.cfg, this.orders.has(id), r, now, this.open());
    let amount: bigint | undefined;
    if (d.action === "quote") {
      try {
        amount = await price(d);
      } catch (cause) {
        throw new PriceError(cause);
      }
      if (amount === undefined) return [];
      const ceiling = capMsat(d);
      if (typeof amount !== "bigint" || amount <= 0n || (ceiling !== undefined && amount > ceiling))
        throw new PriceError(new Error("the price is not positive, or above the announced cap"));
      d = decide(this.cfg, this.orders.has(id), r, now, this.open()); // the book may have changed meanwhile
    }
    const fresh = { id, customer: r.pubkey, expiration: rumorExpiration(r) ?? 0, taken: false, paid: false, notes: [] as string[] };
    switch (d.action) {
      case "drop":
        return [];
      case "repeat":
        return [this.latest(this.orders.get(id)!, now)];
      case "refuse":
        return [this.end(this.add(fresh), "failed", now, d.reason)];
      case "take":
        return [this.status(this.add({ ...fresh, order: d.order!, taken: true, state: "queued" }), now)];
      case "quote": {
        const quote: Quote = { order: id, amountMsat: amount!, expiration: d.quoteExpiration! };
        return [this.latest(this.add({ ...fresh, order: d.order!, taken: true, quote, quotedAt: now }), now)];
      }
    }
  }

  /**
   * A payment matched, at `now`, to the order's quote (a received zap naming it, {@link payment}), settled at `settledAt`: one settled at
   * or before the quote's expiration makes the order `queued`, even when `now` is past it (a restart, a lookup in
   * flight). A payment settled later, or for an order not quoted, already paid or ended, changes nothing (SNP-06
   * §Paying, step 3).
   */
  paid(id: string, settledAt: number, now: number): ProviderMessage[] {
    const e = this.orders.get(id);
    if (!e || !quoted(e) || settledAt > e.quote!.expiration) return [];
    e.paid = true;
    e.state = "queued";
    this.save(e);
    return [this.status(e, now)];
  }

  /**
   * Applies, at `now`, a payment the provider's own wallet confirmed settled for zap request `zr` (SNP-06 §Paying,
   * steps 3 and 5): it counts only when SNP-05 `received` holds and the request names one order in exactly one `e`. A
   * payment of the quote's amount settled at or before the quote's expiration takes the order — even when matched
   * after it — and queues it. A payment settled later, a second one, or one of another amount is held on the order
   * for refund, never silently kept; one naming an order the provider does not hold is `unknown`, for the caller to
   * hold. A zap receipt alone credits nothing.
   *
   * A payment is its payment hash: the same hash matched again — a wallet re-delivering a notification, a lookup
   * after a restart — returns the outcome it got the first time and changes nothing (no message, no second held
   * entry); a payment with another hash is another payment, even for the same zap request. The hashes are kept on the
   * entry (`paidHash`, `held[].paymentHash`), so this holds across a restart.
   */
  payment(zr: unknown, s: Settled, now: number): { messages: ProviderMessage[]; outcome: PaymentOutcome } {
    const z = received(zr, s);
    const none = { messages: [], outcome: "none" as const };
    if (!z.ok) return none;
    const es = z.zap.tags.filter((t) => t[0] === "e");
    const orderId = es.length === 1 ? (es[0]![1] ?? "") : "";
    if (orderId === "") return none;
    const e = this.orders.get(orderId);
    if (!e) return { messages: [], outcome: "unknown" };
    if (e.paidHash === s.paymentHash) return { messages: [], outcome: "taken" };
    const seen = e.held?.find((h) => h.paymentHash === s.paymentHash);
    if (seen) return { messages: [], outcome: seen.outcome };
    const hold = (outcome: PaymentOutcome) => {
      e.held = [...(e.held ?? []), { paymentHash: s.paymentHash, outcome, amountMsat: z.zap.amountMsat, settledAt: s.settledAt, zapRequest: (zr as { id: string }).id }];
      this.save(e);
      return { messages: [], outcome };
    };
    if (!quoted(e)) return hold("second");
    if (z.zap.amountMsat !== e.quote!.amountMsat) return hold("amount");
    if (s.settledAt > e.quote!.expiration) return hold("late");
    e.paidHash = s.paymentHash;
    return { messages: this.paid(orderId, s.settledAt, now), outcome: "taken" };
  }

  /** Clears the payments held on an order once its operator refunded them; the order may then be forgotten. */
  refunded(id: string): void {
    const e = this.orders.get(id);
    if (!e?.held?.length) return;
    delete e.held;
    this.save(e);
  }

  /** A queued order starts being mined: `mining`. */
  start(id: string, now: number): ProviderMessage[] {
    const e = this.orders.get(id);
    if (!e || e.state !== "queued") return [];
    e.state = "mining";
    this.save(e);
    return [this.status(e, now)];
  }

  /**
   * One note mined for an order being mined (its record, bytes or lowercase hex): its status lists only that note,
   * `from` its index; with `count` notes it is `done`, and the done status lists every note (SNP-06 §Statuses).
   * Publish each note to the order's relays as `kind:1723` too. A status not yet sent may be replaced by a later one
   * in the same state with `mergeStatus`.
   */
  mined(id: string, record: Uint8Array | string, now: number): ProviderMessage[] {
    const e = this.orders.get(id);
    if (!e || e.state !== "mining") return [];
    e.notes.push(typeof record === "string" ? record : toHex(record));
    if (e.notes.length >= e.order!.count) return [this.end(e, "done", now)];
    this.save(e);
    const from = e.notes.length - 1;
    const s: Status = { order: e.id, state: e.state, notes: e.notes.slice(from), ...(from ? { from } : {}) };
    return [{ type: "status", status: s, createdAt: now }];
  }

  /** Ends a taken order that is not ended: `failed` with `stopped` (its operator stopped it) or `unavailable` (it can no longer mine it). */
  stop(id: string, reason: "stopped" | "unavailable", now: number): ProviderMessage[] {
    const e = this.orders.get(id);
    if (!e || !e.taken || (e.state && isFinal(e.state)) || (reason !== "stopped" && reason !== "unavailable")) return [];
    return [this.end(e, "failed", now, reason)];
  }

  /**
   * Forgets every refused order once its expiration has come or {@link KEEP_REFUSED} passed since its refusal,
   * whichever is first, and every taken order once its expiration has come and it ended at least {@link KEEP} ago.
   */
  forget(now: number): void {
    for (const [id, e] of this.orders) {
      const refusedGone = !e.taken && Math.min(e.expiration, e.ended! + KEEP_REFUSED) <= now;
      const takenGone = e.taken && e.expiration <= now && e.state !== undefined && isFinal(e.state) && e.ended! + KEEP <= now;
      if ((refusedGone || takenGone) && !(e.held && e.held.length > 0)) {
        this.orders.delete(id);
        this.store.delete(id);
      }
    }
  }
}
