/**
 * The SNP-06 provider: its pure decision on one received order rumor ({@link decide}) and its order book
 * ({@link OrderBook}) — quotes, payments, mining, statuses and answers to resends (§The order, §Paying, §Statuses,
 * §Answers).
 *
 * @module
 */
import { toHex } from "../bytes.js";
import { type EventTemplate, type UnsignedEvent, eventId } from "../nostr.js";
import { KIND_ORDER, type Order, type Reason, type Terms, orderCap, parseOrder, parseService, rumorExpiration, validateOrder } from "./order.js";
import { type Quote, quoteTemplate } from "./quote.js";
import { type OrderState, type Status, isFinal, statusTemplate } from "./status.js";

/** How long a provider keeps a quoted or queued order after it is done or failed, at least: 30 days, in seconds. */
export const KEEP = 30 * 24 * 60 * 60;

/** A provider's settings. */
export interface ProviderConfig {
  /** The provider key: the author of its announcements, whose `kind:10050` inbox receives orders. */
  readonly pubkey: string;
  /** The terms of its live provider announcements, by `d`. */
  readonly services: ReadonlyMap<string, Terms> | Readonly<Record<string, Terms>>;
  /** At most this many orders quoted or queued and not ended; one more is refused `busy`. Absent or 0: no bound. */
  readonly maxOpen?: number;
  /** How long a quote stays payable, in seconds: its expiration is `now + quoteTtl` (at most the invoice's own expiry). */
  readonly quoteTtl: number;
}

/** What {@link decide} does with one received order rumor. */
export type Action =
  /** No answer: another kind, no valid expiration, or received expired and not held. */
  | "drop"
  /** The order is held: answer with its latest message. */
  | "repeat"
  /** Answer a `failed` status with the reason. */
  | "refuse"
  /** Taken, a payment due: issue an invoice and answer with the quote. */
  | "quote"
  /** Taken, nothing due: answer `queued`. */
  | "take";

/** {@link decide}'s result: `order` set past check 1 of a refusal, and for `quote` and `take`; `cap` when the service prices the order's algorithm. */
export interface Decision {
  readonly action: Action;
  readonly reason?: Reason;
  readonly order?: Order;
  readonly cap?: { readonly amount: bigint; readonly unit: string };
}

function servicesMap(s: ProviderConfig["services"]): ReadonlyMap<string, Terms> {
  return s instanceof Map ? s : new Map(Object.entries(s as Record<string, Terms>));
}

/**
 * What one received `kind:1724` rumor does (SNP-06 §The order, §Expiration, §Answers): `held` whether the provider
 * holds an order with the rumor's id, `open` how many orders it has quoted or queued and not ended. It is pure.
 */
export function decide(cfg: ProviderConfig, held: boolean, r: { kind: number; tags: string[][] }, now: number, open: number): Decision {
  if (r.kind !== KIND_ORDER) return { action: "drop" };
  if (held) return { action: "repeat" };
  const exp = rumorExpiration(r);
  if (exp === undefined || exp <= now) return { action: "drop" };
  const p = parseOrder(r);
  if (!p.ok) return { action: "refuse", reason: "invalid-tag" };
  const services = servicesMap(cfg.services);
  const reason = validateOrder(p.order, cfg.pubkey, services);
  if (reason) return { action: "refuse", reason, order: p.order };
  if (cfg.maxOpen && open >= cfg.maxOpen) return { action: "refuse", reason: "busy", order: p.order };
  const cap = orderCap(services.get(parseService(p.order.service)!.d)!, p.order); // validated: a service of this provider
  if (!cap) return { action: "quote", order: p.order };
  return { action: cap.amount === 0n ? "take" : "quote", order: p.order, cap };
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

type Held = { -readonly [K in keyof Entry]: Entry[K] } & { notes: string[]; arrival: number };

/** Makes the invoice of a quote due for `d.order` (`d.cap` when the service prices it); `undefined` when none can be issued: the order is then not held, and the customer's resend tries again. */
export type InvoiceIssuer = (d: Decision) => string | undefined | Promise<string | undefined>;

/** An invoice issuer that threw: `messages` are those the call produced before it (orders ended unpaid), still to be sent. */
export class IssueError extends Error {
  constructor(
    readonly messages: ProviderMessage[],
    readonly cause: unknown,
  ) {
    super(`snp06: issue an invoice: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = "IssueError";
  }
}

/**
 * A provider's order book (SNP-06 §The order, §Paying, §Statuses, §Answers): it applies received orders through
 * {@link decide}, issues quotes, matches payments, records notes and answers resends with the latest message. Each
 * method returns the messages to send, each gift-wrapped to its order's customer; before handling any input at `now`
 * it ends the orders whose quote expired unpaid (`failed`, `unpaid`). Rumors arrive already unwrapped (NIP-59) with
 * their seal author checked.
 */
export class OrderBook {
  private readonly orders = new Map<string, Held>();
  private readonly services: ReadonlyMap<string, Terms>;
  private arrivals = 0;

  constructor(private readonly cfg: ProviderConfig) {
    if (!/^[0-9a-f]{64}$/.test(cfg.pubkey) || !(cfg.quoteTtl >= 0) || (cfg.maxOpen !== undefined && !(cfg.maxOpen >= 0)))
      throw new TypeError("snp06: provider config: pubkey, quote TTL and max open");
    this.services = servicesMap(cfg.services);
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
    return this.status(e, now);
  }

  private add(e: Omit<Held, "arrival">): Held {
    const h = { ...e, arrival: ++this.arrivals } as Held;
    this.orders.set(h.id, h);
    return h;
  }

  /** Ends, at `now`, every order whose quote expired unpaid: `failed`, `unpaid`. Every other method runs it first. */
  expire(now: number): ProviderMessage[] {
    const due = [...this.orders.values()].filter((e) => e.quote && !e.paid && e.state === undefined && e.quote.expiration <= now);
    return due.sort((a, b) => a.arrival - b.arrival).map((e) => this.end(e, "failed", now, "unpaid"));
  }

  /**
   * A received `kind:1724` rumor at `now`. When a quote is due, `issue` makes its invoice; the decision is taken again
   * once it is issued, so concurrent calls never make a second order. An issuer that throws rejects with an
   * {@link IssueError} carrying the messages produced so far.
   */
  async receive(r: UnsignedEvent, now: number, issue: InvoiceIssuer): Promise<ProviderMessage[]> {
    const out = this.expire(now);
    const id = eventId(r);
    let d = decide(this.cfg, this.orders.has(id), r, now, this.open());
    let invoice: string | undefined;
    if (d.action === "quote") {
      try {
        invoice = await issue(d);
      } catch (cause) {
        throw new IssueError(out, cause);
      }
      if (invoice === undefined) return out;
      out.push(...this.expire(now));
      d = decide(this.cfg, this.orders.has(id), r, now, this.open()); // the book may have changed meanwhile
    }
    const fresh = { id, customer: r.pubkey, expiration: rumorExpiration(r) ?? 0, taken: false, paid: false, notes: [] as string[] };
    switch (d.action) {
      case "drop":
        return out;
      case "repeat":
        return [...out, this.latest(this.orders.get(id)!, now)];
      case "refuse":
        return [...out, this.end(this.add(fresh), "failed", now, d.reason)];
      case "take":
        return [...out, this.status(this.add({ ...fresh, order: d.order!, taken: true, state: "queued" }), now)];
      case "quote": {
        const quote: Quote = { order: id, invoice: invoice!, expiration: now + this.cfg.quoteTtl };
        return [...out, this.latest(this.add({ ...fresh, order: d.order!, taken: true, quote, quotedAt: now }), now)];
      }
    }
  }

  /** A payment matched to the order's invoice (by its payment hash): `queued`. A payment for an order not quoted, already paid or ended changes nothing. */
  paid(id: string, now: number): ProviderMessage[] {
    const out = this.expire(now);
    const e = this.orders.get(id);
    if (!e || !e.quote || e.paid || e.state !== undefined) return out;
    e.paid = true;
    e.state = "queued";
    return [...out, this.status(e, now)];
  }

  /** A queued order starts being mined: `mining`. */
  start(id: string, now: number): ProviderMessage[] {
    const out = this.expire(now);
    const e = this.orders.get(id);
    if (!e || e.state !== "queued") return out;
    e.state = "mining";
    return [...out, this.status(e, now)];
  }

  /** One note mined for an order being mined (its record, bytes or lowercase hex); with `count` notes it is `done`. Publish each note to the order's relays as `kind:1723` too. */
  mined(id: string, record: Uint8Array | string, now: number): ProviderMessage[] {
    const out = this.expire(now);
    const e = this.orders.get(id);
    if (!e || e.state !== "mining") return out;
    e.notes.push(typeof record === "string" ? record : toHex(record));
    if (e.notes.length >= e.order!.count) return [...out, this.end(e, "done", now)];
    return [...out, this.status(e, now)];
  }

  /** Ends a taken order that is not ended: `failed` with `stopped` (its operator stopped it) or `unavailable` (it can no longer mine it). */
  stop(id: string, reason: "stopped" | "unavailable", now: number): ProviderMessage[] {
    const out = this.expire(now);
    const e = this.orders.get(id);
    if (!e || !e.taken || (e.state && isFinal(e.state)) || (reason !== "stopped" && reason !== "unavailable")) return out;
    return [...out, this.end(e, "failed", now, reason)];
  }

  /** Forgets every order whose expiration has come (at or before `now`), unless it was taken and is not ended, or ended less than {@link KEEP} ago. */
  forget(now: number): void {
    for (const [id, e] of this.orders)
      if (e.expiration <= now && (!e.taken || (e.state !== undefined && isFinal(e.state) && e.ended! + KEEP <= now))) this.orders.delete(id);
  }
}
