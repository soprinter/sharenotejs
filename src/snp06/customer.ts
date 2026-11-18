/**
 * The SNP-06 customer's view of one order it placed (§Paying, §Statuses, §Checking a delivery).
 *
 * @module
 */
import type { UnsignedEvent } from "../nostr.js";
import { type DeliveredNote, DeliveryLedger } from "./delivery.js";
import { type Order, type Reason, type Terms, TermsVersionError, orderProvider, termsForOrder } from "./order.js";
import { type Quote, type QuoteRefusal, checkQuote } from "./quote.js";
import { type OrderState, parseStatus, statusEnd } from "./status.js";

/**
 * Where one order stands for its customer: before any status `placed`, `quoted` (a quote it decided to pay), `paid`
 * (paid, the payment not yet matched); then the provider's state.
 */
export type Phase = "placed" | "quoted" | "paid" | OrderState;

/** A status never moves an order back: placed/quoted/paid 0, queued 1, mining 2, done and failed 3. */
function rank(p: Phase): number {
  return p === "queued" ? 1 : p === "mining" ? 2 : p === "done" || p === "failed" ? 3 : 0;
}

/**
 * What a status did to an order: its phase after it, the reason when failed, and each listed note's outcome (a note
 * listed again keeps its first). `resend` is set for a gap — the status's `from` is past the notes held (SNP-06
 * §Statuses): nothing of it was applied (no notes, the phase unchanged), and the order should be resent, whose answer
 * lists every note.
 */
export interface StatusResult {
  readonly phase: Phase;
  readonly reason?: Reason;
  readonly notes: readonly DeliveredNote[];
  readonly resend?: true;
}

/** A customer's order. */
export interface CustomerConfig {
  /** The order placed, and its id (the order rumor's id). */
  readonly order: Order;
  readonly orderId: string;
  /** The terms of the announcement version the order names (`e`), else the constructor throws {@link TermsVersionError}. */
  readonly terms: Terms;
  /** The ledger of received notes, shared across the customer's orders and ordering keys. */
  readonly ledger: DeliveryLedger;
  /** Quotes within this many seconds of their expiration are not paid; default 60. */
  readonly margin?: number;
  /**
   * The most the customer pays for this order's quote, in msat, set before it orders (`checkQuote`'s `maxMsat`):
   * required to pay a provider whose terms price nothing, never above the announced cap otherwise. Absent: none set;
   * 0: a limit no quote meets (every quote `over-own-limit`, nothing paid automatically; P3F3-3); negative: the
   * constructor throws {@link NegativeLimitError}.
   */
  readonly maxMsat?: bigint;
  /** Where the order's phase is kept; absent ⇒ a fresh {@link MemoryPhases}. The ledger keeps the checked notes. */
  readonly store?: PhaseStore;
}

/** A customer limit below 0: refused, never read as "no limit" (P3R3-COR-01). */
export class NegativeLimitError extends RangeError {
  constructor(readonly maxMsat: bigint) {
    super(`snp06: a negative auto-pay limit (${maxMsat} msat)`);
    this.name = "NegativeLimitError";
  }
}

/** An order's phase as a {@link PhaseStore} keeps it. */
export interface StoredPhase {
  readonly phase: Phase;
  readonly reason?: Reason;
}

/** Where customers keep each order's phase and how many of its notes they hold, so a new {@link Customer} over the same store resumes the order. */
export interface PhaseStore {
  /** The order's phase; `undefined` before any is set (`placed`). */
  phase(orderId: string): StoredPhase | undefined;
  setPhase(orderId: string, phase: Phase, reason?: Reason): void;
  /** How many of the order's notes the customer holds by index (every index below it listed by an applied status); 0 before any is set. */
  held(orderId: string): number;
  setHeld(orderId: string, n: number): void;
}

/** An in-memory {@link PhaseStore}, the default. */
export class MemoryPhases implements PhaseStore {
  private readonly phases = new Map<string, StoredPhase>();
  private readonly helds = new Map<string, number>();
  phase(orderId: string): StoredPhase | undefined {
    return this.phases.get(orderId);
  }
  setPhase(orderId: string, phase: Phase, reason?: Reason): void {
    this.phases.set(orderId, { phase, ...(reason ? { reason } : {}) });
  }
  held(orderId: string): number {
    return this.helds.get(orderId) ?? 0;
  }
  setHeld(orderId: string, n: number): void {
    this.helds.set(orderId, n);
  }
}

/**
 * The customer's view of one order: it decides whether to pay a quote (at most one per order), records the payment,
 * and applies statuses — from the order's provider only, naming the order, never moving it back, accumulating the
 * notes by index and applying nothing of a status past them (a gap) — checking every listed note once through the
 * shared ledger. Rumors arrive already unwrapped (NIP-59) with their seal author checked.
 */
export class Customer {
  private current: Phase = "placed";
  private why?: Reason;
  private holding = 0;
  private readonly store: PhaseStore;

  /** The customer's view of `cfg.order`, resuming its phase from `cfg.store` when given. */
  constructor(private readonly cfg: CustomerConfig) {
    if (!/^[0-9a-f]{64}$/.test(cfg.orderId) || orderProvider(cfg.order) === undefined) throw new TypeError("snp06: an order with its id and a provider service");
    if (!termsForOrder(cfg.terms, cfg.order)) throw new TermsVersionError(cfg.terms, cfg.order);
    if (cfg.maxMsat !== undefined && cfg.maxMsat < 0n) throw new NegativeLimitError(cfg.maxMsat);
    this.store = cfg.store ?? new MemoryPhases();
    const p = this.store.phase(cfg.orderId);
    if (p) {
      this.current = p.phase;
      if (p.reason) this.why = p.reason;
    }
    this.holding = this.store.held(cfg.orderId);
  }

  private set(phase: Phase, reason?: Reason): void {
    this.current = phase;
    this.why = reason;
    this.store.setPhase(this.cfg.orderId, phase, reason);
  }

  /** Where the order stands. */
  get phase(): Phase {
    return this.current;
  }

  /** The reason of a failed order. */
  get reason(): Reason | undefined {
    return this.why;
  }

  /**
   * A quote rumor at `now`: `pay` means pay it by zap (`orderZap`), and the order is `quoted`. Only one quote is ever paid per
   * order: once one is accepted, every later quote, the same one resent included, is `paid-before`.
   */
  quote(r: UnsignedEvent, now: number): { pay: true; quote: Quote } | { pay: false; reason: QuoteRefusal } {
    const c = this.cfg;
    const res = checkQuote({ quote: r, order: c.order, orderId: c.orderId, terms: c.terms, now, margin: c.margin ?? 60, paidBefore: this.current !== "placed", ...(c.maxMsat === undefined ? {} : { maxMsat: c.maxMsat }) });
    if (res.pay) this.set("quoted");
    return res;
  }

  /** The wallet paid the accepted quote: `paid`, until a status shows the payment matched. */
  paid(): void {
    if (this.current === "quoted") this.set("paid");
  }

  /** How many of the order's notes the customer holds by index. */
  get held(): number {
    return this.holding;
  }

  /**
   * A status rumor; `undefined` when dropped: not a valid status, not from the order's provider, or naming another
   * order. A status whose `from` is past the notes held is a gap: `resend` is set and nothing is applied — resend the
   * order (SNP-06 §Statuses). Else its state is applied, its notes checked, and the notes held grow to its end.
   */
  status(r: UnsignedEvent): StatusResult | undefined {
    const s = parseStatus(r);
    if (!s || r.pubkey !== orderProvider(this.cfg.order) || s.order !== this.cfg.orderId) return undefined;
    if ((s.from ?? 0) > this.holding) return { phase: this.current, ...(this.why ? { reason: this.why } : {}), notes: [], resend: true };
    if (rank(this.current) < 3 && rank(s.state) >= rank(this.current)) this.set(s.state, s.reason);
    const notes = this.cfg.ledger.receive(this.cfg.orderId, this.cfg.order, s.notes);
    const end = statusEnd(s);
    if (end > this.holding) {
      this.store.setHeld(this.cfg.orderId, end);
      this.holding = end;
    }
    return { phase: this.current, ...(this.why ? { reason: this.why } : {}), notes };
  }

  /** The keys of the notes counted toward the order, at most `count`, in the order they passed. */
  counted(): readonly string[] {
    return this.cfg.ledger.counted(this.cfg.orderId);
  }
}
