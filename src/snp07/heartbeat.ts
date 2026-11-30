/**
 * The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): {@link appendHeartbeat} writes one,
 * `Stream.read` reads one, {@link Freshness} applies the rules.
 *
 * @module
 */
import { bytesEqual } from "../bytes.js";
import type { Chain } from "../types/index.js";
import { Snp07Error } from "./errors.js";

/** When an NSP sends a heartbeat: this long after the stream's last Heartbeat, its first Full or a Full on a new tip (ms), never sooner; a fee refresh does not count. */
export const HEARTBEAT_EVERY_MS = 10_000;
/** How long a stream may go without a Heartbeat or a Full on a new tip, or owe a template, before it is stale (ms). */
export const STALE_AFTER_MS = 30_000;
/** A chain's normal tip-age bound: max(TIP_AGE_INTERVALS × its target interval, TIP_AGE_FLOOR_S) seconds. */
export const TIP_AGE_INTERVALS = 12;
export const TIP_AGE_FLOOR_S = 600;
/** The least failback hold: a source that was stream-owed is returned to only after max(its target interval, this) owing nothing. */
export const FAILBACK_FLOOR_MS = 60_000;
/** After this many reopens of a source with no proof since, the client backs off ({@link Freshness.reopenBackoff}). */
export const BLIND_REOPENS = 3;
/** The first reopen backoff (ms), doubling per reopen up to REOPEN_BACKOFF_CAP_MS. */
export const REOPEN_BACKOFF_FLOOR_MS = 30_000;
export const REOPEN_BACKOFF_CAP_MS = 600_000;

/** A decoded heartbeat: the template the stream serves and the NSP's parent tip, its age on the NSP's node (s). */
export interface Heartbeat {
  templateId: Uint8Array;
  height: bigint;
  tip: Uint8Array;
  tipAge: number;
}

function varint(out: number[], v: bigint): void {
  while (v >= 0x80n) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
}

/**
 * The stream message of `h` — a Template whose only field is the heartbeat — in its canonical protobuf (field order,
 * no default written): the bytes `pb.Template.encode` writes for it. `tip` must be 32 bytes.
 */
export function appendHeartbeat(h: Heartbeat): Uint8Array {
  if (h.tip.length !== 32) throw new Snp07Error("heartbeat", "tip is not 32 bytes");
  const inner: number[] = [];
  if (h.templateId.length > 0) {
    inner.push(0x0a);
    varint(inner, BigInt(h.templateId.length));
    for (const b of h.templateId) inner.push(b);
  }
  if (h.height !== 0n) {
    inner.push(0x10);
    varint(inner, h.height);
  }
  inner.push(0x1a, 32);
  for (const b of h.tip) inner.push(b);
  if (h.tipAge !== 0) {
    inner.push(0x20);
    varint(inner, BigInt(h.tipAge));
  }
  const out: number[] = [0x2a];
  varint(out, BigInt(inner.length));
  return Uint8Array.from([...out, ...inner]);
}

/** A chain's normal tip-age bound in seconds, for its target interval in seconds. */
export function tipAgeBound(intervalSeconds: number): number {
  return Math.max(TIP_AGE_INTERVALS * intervalSeconds, TIP_AGE_FLOOR_S);
}

/**
 * How long (ms) a source that was stream-owed must owe nothing before the client returns to it: max(one target
 * interval, FAILBACK_FLOOR_MS). A builder late on every block owes again before it ends, so the group stays put.
 */
export function failbackHold(intervalSeconds: number): number {
  return Math.max(intervalSeconds * 1000, FAILBACK_FLOOR_MS);
}

/** The stale verdicts, in the order they are checked. */
export type StaleCode = "stream-silent" | "stream-owed" | "tip-age" | "stream-unproven";

/**
 * SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across the source's reopens
 * ({@link reopen}). Feed every Full ({@link template}) and heartbeat in arrival order; ask {@link stale} (leave),
 * {@link unproven} (failover rank: fresh > unproven > stale) and {@link clean} (return). Pure: every time (unix ms) is
 * the caller's. An AuxDelta needs no call. v1 checks the source's own stream only: a source whose heartbeats and
 * templates lie consistently is not caught (one sending only Fulls on one tip, never a heartbeat, is stream-unproven);
 * the independent tip check is SPEC-2's header follower in the family drivers.
 */
export class Freshness {
  private since: number | undefined; // the unproven clock: the first Full while unproven, kept across an unproven reopen
  private live: number;
  private served = 0n;
  private prev = new Uint8Array(32);
  private own: { height: bigint; tip: Uint8Array } | undefined; // the latest heartbeat speaking for the served tip
  private proven = false;
  private aged: bigint | undefined;
  private owedSince: number | undefined;
  private held: number | undefined; // the end of a debt that reached stream-owed
  private opening = true; // a new stream: its first Full is life even on the served tip
  private blind = 0; // reopens since the last proof

  /** The parent chain `chain` (its target interval); the source's stream opened at `openedMs`. */
  constructor(
    private readonly chain: Chain,
    openedMs: number,
  ) {
    this.live = openedMs;
  }

  /**
   * Every new stream to the same source at `at` (after stream-silent, or after the stream ended): unproven and silent
   * from `at`, its first Full is life even on the served tip; every debt, tip age and failback hold kept. The unproven
   * clock restarts (at the next Full) only when the stream was proven.
   */
  reopen(at: number): void {
    if (this.proven) this.since = undefined;
    this.live = at;
    this.proven = false;
    this.opening = true;
    this.blind++;
  }

  /** How long (ms) the client waits, once the source is stream-silent, before it reopens: none for the first BLIND_REOPENS reopens with no proof since, then REOPEN_BACKOFF_FLOOR_MS doubling up to REOPEN_BACKOFF_CAP_MS; a proof resets it. */
  reopenBackoff(): number {
    if (this.blind < BLIND_REOPENS) return 0;
    let d = REOPEN_BACKOFF_FLOOR_MS;
    for (let i = BLIND_REOPENS; i < this.blind && d < REOPEN_BACKOFF_CAP_MS; i++) d *= 2;
    return Math.min(d, REOPEN_BACKOFF_CAP_MS);
  }

  private owes(): boolean {
    const h = this.own;
    return this.served !== 0n && h !== undefined && (h.height + 1n !== this.served || !bytesEqual(h.tip, this.prev));
  }

  private update(at: number): void {
    if (!this.owes()) {
      if (this.owedSince !== undefined && at - this.owedSince >= STALE_AFTER_MS) this.held = at;
      this.owedSince = undefined;
    }
    else if (this.owedSince === undefined) this.owedSince = at;
  }

  /** A Full of height `height` (its parent's + 1) on `prev`, at `at`: one on another tip proves the stream and leaves the old heartbeat; a fee refresh keeps it and its debt. */
  template(height: bigint, prev: Uint8Array, at: number): void {
    if (height !== this.served || !bytesEqual(prev, this.prev)) {
      if (this.served !== 0n) {
        this.proven = true;
        this.blind = 0;
      }
      this.own = undefined;
      this.live = at; // a fee refresh is no sign of life: the NSP's heartbeats run through it
    }
    if (this.opening) {
      this.live = at; // a new stream's first Full is life even on the served tip
      this.opening = false;
    }
    if (!this.proven && this.since === undefined) this.since = at;
    this.served = height;
    this.prev = prev.slice();
    if (this.aged !== undefined && height > this.aged + 1n) this.aged = undefined;
    this.update(at);
  }

  /** The stream's heartbeat at `at`: compared with the served template's parent; a tip age within the bound proves the stream. */
  heartbeat(h: Pick<Heartbeat, "height" | "tip" | "tipAge">, at: number): void {
    this.live = at;
    this.own = { height: h.height, tip: h.tip.slice() };
    this.aged = h.tipAge > tipAgeBound(this.chain.targetInterval) ? h.height : undefined;
    if (this.aged === undefined) {
      this.proven = true;
      this.blind = 0;
    }
    this.update(at);
  }

  /** Why the client leaves the source at `now`, the first rule that holds, or null. */
  stale(now: number): StaleCode | null {
    if (now - this.live >= STALE_AFTER_MS) return "stream-silent";
    if (this.owedSince !== undefined && now - this.owedSince >= STALE_AFTER_MS) return "stream-owed";
    if (this.aged !== undefined) return "tip-age";
    return !this.proven && this.since !== undefined && now - this.since >= STALE_AFTER_MS ? "stream-unproven" : null;
  }

  /** `stream-unproven` while the stream has no proof since it (re)opened, else null; stale 30 s after its first Full. */
  unproven(): "stream-unproven" | null {
    return this.proven ? null : "stream-unproven";
  }

  /** Whether the client may return to the source at `now` (failback): not stale, proven, owing nothing, past the failback hold. */
  clean(now: number): boolean {
    return (
      this.stale(now) === null &&
      this.proven &&
      this.owedSince === undefined &&
      (this.held === undefined || now - this.held >= failbackHold(this.chain.targetInterval))
    );
  }
}
