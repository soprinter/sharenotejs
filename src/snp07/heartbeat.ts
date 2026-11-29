/**
 * The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): {@link appendHeartbeat} writes one,
 * `Stream.read` reads one, {@link Freshness} applies the rules.
 *
 * @module
 */
import { Snp07Error } from "./errors.js";

/** When an NSP sends a heartbeat: this long after the stream's last Full or Heartbeat (ms), never sooner. */
export const HEARTBEAT_EVERY_MS = 10_000;
/** How long a stream may go without a Full or Heartbeat, or owe a template, before it is stale (ms). */
export const STALE_AFTER_MS = 30_000;
/** A chain's normal tip-age bound: max(TIP_AGE_INTERVALS × its target interval, TIP_AGE_FLOOR_S) seconds. */
export const TIP_AGE_INTERVALS = 12;
export const TIP_AGE_FLOOR_S = 600;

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

/** The stale verdicts, in the order they are checked. */
export type StaleCode = "stream-silent" | "stream-owed" | "tip-age";

/**
 * SNP-07 §Heartbeat's stale rules for one stream: feed every Full ({@link template}), heartbeat and confirmed parent
 * tip learned from another source ({@link tip}) in arrival order, then ask {@link stale}. Pure: every time (unix ms)
 * is the caller's. An AuxDelta needs no call.
 */
export class Freshness {
  private live: number;
  private served = 0n;
  private known = 0n;
  private owedSince: number | undefined;
  private aged: bigint | undefined;

  /** `intervalSeconds`: the parent's target interval (the registry); `openedMs`: the stream's open. */
  constructor(
    private readonly intervalSeconds: number,
    openedMs: number,
  ) {
    this.live = openedMs;
  }

  private owe(at: number): void {
    if (this.served > 0n && this.known >= this.served && this.owedSince === undefined) this.owedSince = at;
  }

  /** A Full of height `height` (its parent tip + 1): one on every known tip or newer settles the debt; one on a tip newer than an aged heartbeat's clears the tip age. */
  template(height: bigint, at: number): void {
    this.live = at;
    this.served = height;
    if (height > this.known) this.owedSince = undefined;
    if (this.aged !== undefined && height > this.aged + 1n) this.aged = undefined;
    this.owe(at);
  }

  /** A heartbeat at `at`. */
  heartbeat(h: Pick<Heartbeat, "height" | "tipAge">, at: number): void {
    this.live = at;
    if (h.height > this.known) this.known = h.height;
    this.aged = h.tipAge > tipAgeBound(this.intervalSeconds) ? h.height : undefined;
    this.owe(at);
  }

  /** A confirmed parent tip at `height` the client learned at `at` from another source (another endpoint or NSP, its own node). */
  tip(height: bigint, at: number): void {
    if (height > this.known) this.known = height;
    this.owe(at);
  }

  /** Why the stream is stale at `now`, the first rule that holds, or null while it is fresh. */
  stale(now: number): StaleCode | null {
    if (now - this.live >= STALE_AFTER_MS) return "stream-silent";
    if (this.owedSince !== undefined && now - this.owedSince >= STALE_AFTER_MS) return "stream-owed";
    return this.aged !== undefined ? "tip-age" : null;
  }
}
