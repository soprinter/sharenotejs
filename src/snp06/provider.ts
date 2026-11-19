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
import { MAX_ZAP_MSAT, type Settled, received } from "../snp05/zap.js";
import { type OrderState, type Status, isFinal, statusTemplate } from "./status.js";

/** How long a provider keeps a quoted or queued order after it is done or failed, at least: 30 days, in seconds. */
export const KEEP = 30 * 24 * 60 * 60;
/** How long a provider keeps an order it refused, at most (or until its expiration, if sooner): 10 minutes, in seconds. */
export const KEEP_REFUSED = 600;
/**
 * How long a provider keeps a payment hash after its last change, and after forgetting its order: the order retention
 * ({@link KEEP}) plus 30 days, in all at least as long as a wallet reports a payment again, in seconds.
 */
export const HASH_KEEP = 30 * 24 * 60 * 60;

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
 * Where an order book keeps its entries and its payment records: everything it needs to resume — a new book over the
 * same store answers exactly as the old one would. It is synchronous; `save` is called after every change of an
 * entry, `delete` when it is forgotten; `savePayment`, `deletePayment` and `loadPayments` do the same for the payment
 * records, which outlive their orders (SNP-06 §Paying, step 6).
 */
export interface ProviderStore {
  /** Every entry, read once when the order book is made. */
  load(): Iterable<ProviderEntry>;
  save(e: ProviderEntry): void;
  delete(id: string): void;
  /** Every payment record, read once when the order book is made. */
  loadPayments(): Iterable<PaymentRecord>;
  savePayment(r: PaymentRecord): void;
  deletePayment(paymentHash: string): void;
}

/** An in-memory {@link ProviderStore}, the default. */
export class MemoryProviderStore implements ProviderStore {
  private readonly entries = new Map<string, ProviderEntry>();
  private readonly payments = new Map<string, PaymentRecord>();
  load(): ProviderEntry[] {
    return [...this.entries.values()].map(copyEntry);
  }
  save(e: ProviderEntry): void {
    this.entries.set(e.id, copyEntry(e));
  }
  delete(id: string): void {
    this.entries.delete(id);
  }
  loadPayments(): PaymentRecord[] {
    return [...this.payments.values()].map((r) => ({ ...r }));
  }
  savePayment(r: PaymentRecord): void {
    this.payments.set(r.paymentHash, { ...r });
  }
  deletePayment(paymentHash: string): void {
    this.payments.delete(paymentHash);
  }
}

function copyEntry<T extends Entry>(e: T): T {
  return { ...e, notes: [...e.notes] };
}

/** What a received payment does to the order book (SNP-06 §Paying). */
export type PaymentOutcome =
  /**
   * Not a payment the provider received (SNP-05 `received` fails: a forged or invalid zap request, an invoice amount or
   * description hash that does not match, no payment hash, less received than the invoice): nothing changes and nothing
   * is recorded.
   */
  | "none"
  /** The quote is paid — settled at or before its expiration — and the order queued. */
  | "taken"
  /** Settled after the quote's expiration: held for refund, the order not taken. */
  | "late"
  /** A payment for an order already paid, ended or never quoted: held for refund. */
  | "second"
  /** Naming the order with an amount other than its quote's: held for refund. */
  | "amount"
  /** Naming an order the provider does not hold: held whole by the provider for refund. */
  | "unknown"
  /**
   * Received, but its zap request names no single order — no `e` tag, an empty one, or more than one: held whole for
   * refund, its record's `order` "" (P3R3-MON-04, P3F3-6).
   */
  | "no-order";

/**
 * The provider's memory of one payment, by its payment hash (SNP-06 §Paying, step 6): what it did, and what of it is
 * held for the operator to refund. A provider keeps every record it made — taken, held or refunded — while it holds
 * the record's order and for at least {@link HASH_KEEP} after the later of the record's last change and the order
 * being forgotten, so the same payment reported again (a wallet re-delivering it, a step-4 lookup, a reconciliation
 * after a restart) changes nothing, even once it was refunded or its order forgotten.
 */
export interface PaymentRecord {
  /** 64 lowercase hex. */
  readonly paymentHash: string;
  /** The order the zap request named in its one `e` tag; "" for `no-order`. */
  readonly order: string;
  readonly outcome: PaymentOutcome;
  /** The zap request's amount: what the invoice was for. */
  readonly amountMsat: bigint;
  /** What is held for refund: all received for a payment that took no order, the excess above the quote for one that took it (0n: nothing). */
  readonly heldMsat: bigint;
  /** The operator refunded `heldMsat` ({@link OrderBook.refunded}). */
  readonly refunded: boolean;
  readonly settledAt: number;
  /** The event id of the zap request it paid. */
  readonly zapRequest: string;
  /** The earliest time the record may be forgotten, once its order is forgotten and nothing of it is held unrefunded. */
  readonly until: number;
}

/** Whether a record holds money not yet refunded. */
export const isHeld = (r: PaymentRecord): boolean => r.heldMsat > 0n && !r.refunded;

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

function sortRecords(rs: PaymentRecord[]): PaymentRecord[] {
  return rs
    .sort((a, b) => a.settledAt - b.settledAt || (a.paymentHash < b.paymentHash ? -1 : a.paymentHash > b.paymentHash ? 1 : 0))
    .map((r) => ({ ...r }));
}

/** An order quoted and not paid or ended. */
const quoted = (e: Held): boolean => Boolean(e.quote) && !e.paid && e.state === undefined;

/** A pricer that threw, or a price that is not positive, above the announced cap (a provider MUST NOT ask more) or past
 * {@link MAX_ZAP_MSAT} (no zap can pay it, so the quote would not be valid, N2SF-2): nothing is sent and the order is
 * not held. */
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
  private readonly payments = new Map<string, PaymentRecord>();
  /** Payment hashes by the order their zap request named (LAT-02: {@link forget} touches only a forgotten order's records). */
  private readonly byOrder = new Map<string, Set<string>>();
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
    for (const r of this.store.loadPayments()) this.index({ ...r });
  }

  private savePayment(r: PaymentRecord): void {
    this.store.savePayment({ ...r });
    this.index(r);
  }

  /** Puts `r` in the payment records and the per-order index. A record's order never changes. */
  private index(r: PaymentRecord): void {
    this.payments.set(r.paymentHash, r);
    let set = this.byOrder.get(r.order);
    if (!set) this.byOrder.set(r.order, (set = new Set()));
    set.add(r.paymentHash);
  }

  private unindex(r: PaymentRecord): void {
    this.payments.delete(r.paymentHash);
    const set = this.byOrder.get(r.order);
    if (set) {
      set.delete(r.paymentHash);
      if (set.size === 0) this.byOrder.delete(r.order);
    }
  }

  /** The provider key: the payee its quotes' zap requests name. */
  get pubkey(): string {
    return this.cfg.pubkey;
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
   * not positive, above the cap or past {@link MAX_ZAP_MSAT}, rejects with a {@link PriceError}: nothing is sent and the order is not held.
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
      if (typeof amount !== "bigint" || amount <= 0n || amount > MAX_ZAP_MSAT || (ceiling !== undefined && amount > ceiling))
        throw new PriceError(new Error("the price is not positive, above the announced cap, or past the most one zap carries"));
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
   * Queues, at `now`, the order a payment just took ({@link payment}, after its record is saved). Private: an order
   * queued without its payment's record would hold that payment, matched later, as a second one (P3R3-MON-03).
   */
  #paid(id: string, now: number): ProviderMessage[] {
    const e = this.orders.get(id)!;
    e.paid = true;
    e.state = "queued";
    this.save(e);
    return [this.status(e, now)];
  }

  /**
   * Applies, at `now`, a payment the provider's own wallet confirmed settled for zap request `zr` (SNP-06 §Paying,
   * steps 3, 5 and 6): it counts only when SNP-05 `received` holds. A payment whose request names one order in
   * exactly one `e`, of the quote's amount, settled at or before the quote's expiration takes the order — even when
   * matched after it — and queues it; anything received above the quote is held for refund. A payment settled later,
   * a second one, one of another amount, one naming an order the provider does not hold, and one naming no single
   * order (no `e`, an empty one, or two: `no-order`) is held whole for refund, never silently kept. A zap receipt
   * alone credits nothing.
   *
   * A payment is its payment hash: it is looked up among the provider's payment records before anything else of it,
   * so the same hash matched again returns the outcome it got the first time and changes nothing (no message, nothing
   * held twice) — after a restart, after it was refunded, and after its order was forgotten; a payment with another
   * hash is another payment, even for the same zap request. This is the only way an order becomes paid.
   */
  payment(zr: unknown, s: Settled, now: number): { messages: ProviderMessage[]; outcome: PaymentOutcome } {
    const z = received(zr, s);
    const none = { messages: [], outcome: "none" as const };
    if (!z.ok) return none;
    const known = this.payments.get(s.paymentHash);
    if (known) return { messages: [], outcome: known.outcome };
    const es = z.zap.tags.filter((t) => t[0] === "e");
    const orderId = es.length === 1 ? (es[0]![1] ?? "") : "";
    const base = { paymentHash: s.paymentHash, order: orderId, amountMsat: z.zap.amountMsat, refunded: false, settledAt: s.settledAt, zapRequest: (zr as { id: string }).id, until: now + HASH_KEEP };
    const hold = (outcome: PaymentOutcome) => {
      this.savePayment({ ...base, outcome, heldMsat: z.zap.amountMsat + z.excessMsat });
      return { messages: [], outcome };
    };
    if (orderId === "") return hold("no-order");
    const e = this.orders.get(orderId);
    if (!e) return hold("unknown");
    if (!quoted(e)) return hold("second");
    if (z.zap.amountMsat !== e.quote!.amountMsat) return hold("amount");
    if (s.settledAt > e.quote!.expiration) return hold("late");
    this.savePayment({ ...base, outcome: "taken", heldMsat: z.excessMsat });
    return { messages: this.#paid(orderId, now), outcome: "taken" };
  }

  /**
   * Records, at `now`, that the operator refunded the payment with payment hash `paymentHash` — one payment, never
   * every payment of an order (SNP-06 §Paying, step 6): a payment held after the operator listed the others stays
   * held. The record is kept ({@link HASH_KEEP} from now), so the same payment reported again is not held a second
   * time. Refunding a payment already refunded changes nothing (`refunded`); one the provider holds nothing for is
   * `not-held`.
   */
  refunded(paymentHash: string, now: number): "refunded" | "not-held" {
    const r = this.payments.get(paymentHash);
    if (r?.refunded) return "refunded";
    if (!r || !isHeld(r)) return "not-held";
    this.savePayment({ ...r, refunded: true, until: Math.max(r.until, now + HASH_KEEP) });
    return "refunded";
  }

  /** The payments held for refund and not yet refunded, oldest settled first (then by hash): what the operator refunds, each by its hash. */
  held(): PaymentRecord[] {
    return sortRecords([...this.payments.values()].filter(isHeld));
  }

  /** The payments held for an order and not yet refunded ({@link held}, of that order; "" the payments naming no single order). */
  heldFor(order: string): PaymentRecord[] {
    const out: PaymentRecord[] = [];
    for (const h of this.byOrder.get(order) ?? []) {
      const r = this.payments.get(h)!;
      if (isHeld(r)) out.push(r);
    }
    return sortRecords(out);
  }

  /** Whether an order has a payment held and not refunded. */
  private hasHeld(order: string): boolean {
    for (const h of this.byOrder.get(order) ?? []) if (isHeld(this.payments.get(h)!)) return true;
    return false;
  }

  /** The provider's record of a payment hash. */
  paymentOf(paymentHash: string): PaymentRecord | undefined {
    const r = this.payments.get(paymentHash);
    return r && { ...r };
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
   * whichever is first, and every taken order once its expiration has come and it ended at least {@link KEEP} ago;
   * never one with a payment held for it and not refunded. The payment records of a forgotten order are kept
   * {@link HASH_KEEP} longer; a record whose order is gone, with nothing held unrefunded, is dropped once its `until`
   * has come.
   */
  forget(now: number): void {
    for (const e of [...this.orders.values()].sort((a, b) => a.arrival - b.arrival)) {
      const refusedGone = !e.taken && Math.min(e.expiration, e.ended! + KEEP_REFUSED) <= now;
      const takenGone = e.taken && e.expiration <= now && e.state !== undefined && isFinal(e.state) && e.ended! + KEEP <= now;
      if (!(refusedGone || takenGone) || this.hasHeld(e.id)) continue;
      for (const h of [...(this.byOrder.get(e.id) ?? [])]) {
        const r = this.payments.get(h)!;
        if (r.until < now + HASH_KEEP) this.savePayment({ ...r, until: now + HASH_KEEP });
      }
      this.store.delete(e.id);
      this.orders.delete(e.id);
    }
    for (const [h, r] of [...this.payments]) {
      if (this.orders.has(r.order) || isHeld(r) || r.until > now) continue;
      this.store.deletePayment(h);
      this.unindex(r);
    }
  }
}
