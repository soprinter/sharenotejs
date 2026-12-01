/**
 * The late rule (SNP-07 §Late): a source that named a parent tip and has served no template on it.
 *
 * @module
 */
import { type ChainId, type ChainRegistry, defaultChainRegistry } from "../types/index.js";
import { STALE_AFTER_MS } from "./heartbeat.js";
import { type ChainEvent, EventKind } from "./messages.js";
import { TipTracker } from "./tip.js";

/** How long a source may be late before the client may leave it (ms), doubling per flap up to LATE_GRACE_CAP_MS ({@link lateGrace}). */
export const LATE_GRACE_MS = 1_000;
export const LATE_GRACE_CAP_MS = 30_000;

/** The late grace (ms) of a source with `flaps` flaps in the client's memory. */
export function lateGrace(flaps: number): number {
  let d = LATE_GRACE_MS;
  for (; flaps > 0 && d < LATE_GRACE_CAP_MS; flaps--) d *= 2;
  return Math.min(d, LATE_GRACE_CAP_MS);
}

/** What a source has to mine, as its present streams say: its viewed tip, that tip's parent, its newest template's prev_block. */
export interface LateWork {
  tip: Uint8Array;
  tipPrev: Uint8Array;
  prevBlock: Uint8Array;
}

/**
 * SNP-07 §Late for one source (an endpoint), kept across its reopens. A source is late from the moment its own
 * ChainEvents make the newest template it served unmineable (the tip rule) until it serves a template the tip rule lets
 * be mined. Only its own parent events and templates are read; a template ahead of its event is not late. Feed it every
 * parent ChainEvent and every Full taken, in arrival order. Times are Unix milliseconds. Memory: the tip rule's.
 */
export class Lateness {
  private readonly tips: TipTracker;
  private viewed: { block: Uint8Array; prev: Uint8Array } | undefined;
  private prev: Uint8Array | undefined; // the session's newest template
  private due = false; // a template mineable, or not judged yet, came since the debt began
  private since: number | undefined;
  private graceMs = 0;
  private lateTip: Uint8Array | undefined;

  constructor(
    private readonly parent: ChainId,
    private readonly registry: ChainRegistry = defaultChainRegistry(),
  ) {
    this.tips = new TipTracker(parent, "", registry);
  }

  /** A new session of the source (both streams): the debt is kept, a template on the new session's own view ends it. */
  reopen(): void {
    this.resync();
    this.prev = undefined;
    this.due = false;
  }

  /** ChainEvents alone was reopened: the view is forgotten, the debt kept. */
  resync(): void {
    this.tips.reset();
    this.viewed = undefined;
  }

  /** One ChainEvent at `at`, the source's `flaps` then; another chain's, or an unknown kind, is ignored; a bad block size throws `event-shape`. */
  event(ev: ChainEvent, flaps: number, at: number): void {
    if (ev.chain !== this.parent || (ev.kind !== EventKind.CONNECTED && ev.kind !== EventKind.DISCONNECTED)) return;
    if (!this.registry.lookup(ev.chain)) return;
    this.tips.apply(ev, at);
    this.viewed = ev.kind === EventKind.CONNECTED ? { block: ev.block.slice(), prev: ev.prevBlock.slice() } : { block: ev.prevBlock.slice(), prev: new Uint8Array(32) };
    this.update(flaps, at);
  }

  /** A Full on `prev` at `at` (an AuxDelta keeps its base's parent: no call). */
  template(prev: Uint8Array, flaps: number, at: number): void {
    this.prev = prev.slice();
    this.due = !this.viewed || this.tips.mineable(this.parent, prev);
    this.update(flaps, at);
  }

  private update(flaps: number, at: number): void {
    if (!this.viewed || !this.prev) return;
    if (!this.tips.mineable(this.parent, this.prev)) {
      if (this.since === undefined) {
        this.since = at;
        this.graceMs = lateGrace(flaps);
      }
      this.due = false; // a later return of the view to it brings no work back: the client dropped it
      this.lateTip = this.viewed.block;
    } else if (this.since !== undefined && this.due) {
      this.since = undefined;
      this.graceMs = 0;
      this.lateTip = undefined;
    } else if (this.since !== undefined) this.lateTip = this.viewed.block;
  }

  /** Since when the source is late and the tip it named without a template on it, or null. */
  late(): { since: number; tip: Uint8Array } | null {
    return this.since === undefined ? null : { since: this.since, tip: this.lateTip!.slice() };
  }

  /** The running debt's grace (ms), fixed when it began; 0: none runs. */
  grace(): number {
    return this.graceMs;
  }

  /** Whether the source is late past its grace: the client may leave it for a source on the tip it named, or on a child of it. */
  overdue(now: number): boolean {
    return this.since !== undefined && now - this.since >= this.graceMs;
  }

  /** `template-late` once the source has been late for 30 s, else null. */
  stale(now: number): "template-late" | null {
    return this.since !== undefined && now - this.since >= STALE_AFTER_MS ? "template-late" : null;
  }

  /** What the source has to mine; null while it is late or its streams have not both said theirs. */
  work(): LateWork | null {
    if (!this.viewed || !this.prev || this.since !== undefined) return null;
    return { tip: this.viewed.block.slice(), tipPrev: this.viewed.prev.slice(), prevBlock: this.prev.slice() };
  }
}
