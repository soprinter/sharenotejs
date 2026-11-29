/**
 * The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): {@link appendHeartbeat} writes one,
 * `Stream.read` reads one, {@link Freshness} applies the rules.
 *
 * @module
 */
import { bytesEqual } from "../bytes.js";
import { HEADER_SIZE, PARENT_POW, isBlock, parentHash } from "../snp02/index.js";
import { type Chain, blockHash } from "../types/index.js";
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
export type StaleCode = "stream-silent" | "stream-owed" | "tip-age" | "stream-unproven";

/** How many blocks Freshness keeps to link another source's tip to (served parents, counted tips), oldest first out. */
export const MAX_KNOWN_BLOCKS = 16;

interface KnownBlock {
  hash: Uint8Array;
  height: bigint;
}

/**
 * SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across the source's reopens
 * ({@link reopen}). Feed every Full ({@link template}), heartbeat, tip of another source ({@link tip}, checked here)
 * and disconnected block in arrival order, then ask {@link stale} (leave the source) and {@link clean} (return to it).
 * Pure: every time (unix ms) is the caller's. An AuxDelta needs no call.
 */
export class Freshness {
  private live: number;
  private served = 0n;
  private prev = new Uint8Array(32);
  private bits = 0;
  private own: { height: bigint; tip: Uint8Array } | undefined;
  private proven = false;
  private aged: bigint | undefined;
  private known: KnownBlock[] = [];
  private tips: KnownBlock[] = [];
  private owedSince: number | undefined;

  /** The parent chain `chain` (its target interval and block hash) of a group mined under the -aux algorithm `algorithm`; the source's stream opened at `openedMs`. */
  constructor(
    private readonly chain: Chain,
    private readonly algorithm: string,
    openedMs: number,
  ) {
    this.live = openedMs;
  }

  /** A new stream to the same source at `at`: unproven and silent from `at`; every debt, tip and tip age kept. */
  reopen(at: number): void {
    this.live = at;
    this.proven = false;
  }

  private know(b: KnownBlock): void {
    if (this.known.some((k) => bytesEqual(k.hash, b.hash))) return;
    if (this.known.length === MAX_KNOWN_BLOCKS) this.known.shift();
    this.known.push(b);
  }

  private owes(): boolean {
    if (this.served === 0n) return false;
    const h = this.own;
    if (h && (h.height >= this.served || (h.height + 1n === this.served && !bytesEqual(h.tip, this.prev)))) return true;
    return this.tips.some((t) => t.height >= this.served);
  }

  private update(at: number): void {
    if (!this.owes()) this.owedSince = undefined;
    else if (this.owedSince === undefined) this.owedSince = at;
  }

  /** A Full of height `height` (its parent's + 1) on `prev` with `bits`, at `at`. */
  template(height: bigint, prev: Uint8Array, bits: number, at: number): void {
    this.live = at;
    this.served = height;
    this.prev = prev.slice();
    this.bits = bits;
    if (height > 0n) this.know({ hash: prev.slice(), height: height - 1n });
    if (this.aged !== undefined && height > this.aged + 1n) this.aged = undefined;
    this.update(at);
  }

  /** The stream's heartbeat at `at`: its tip replaces the last one; a tip age within the bound proves the stream. */
  heartbeat(h: Pick<Heartbeat, "height" | "tip" | "tipAge">, at: number): void {
    this.live = at;
    this.own = { height: h.height, tip: h.tip.slice() };
    this.aged = h.tipAge > tipAgeBound(this.chain.targetInterval) ? h.height : undefined;
    if (this.aged === undefined) this.proven = true;
    this.update(at);
  }

  /**
   * A parent tip of another source at `at`, by its 80-byte header: it counts only with the served template's bits
   * and their work (else `tip-work`) on a block the client knows (else `tip-unlinked`); null when counted.
   */
  tip(header: Uint8Array, at: number): "tip-work" | "tip-unlinked" | null {
    if (header.length !== HEADER_SIZE || this.served === 0n) return "tip-work";
    if (new DataView(header.buffer, header.byteOffset).getUint32(72, true) !== this.bits) return "tip-work";
    const pow = PARENT_POW.get(this.algorithm);
    if (!pow || !isBlock(parentHash(pow, header), this.bits)) return "tip-work";
    const prev = header.subarray(4, 36);
    let parent: KnownBlock | undefined;
    for (const k of this.known) if (bytesEqual(k.hash, prev)) parent = k;
    if (!parent) return "tip-unlinked";
    const t = { hash: blockHash(this.chain, header), height: parent.height + 1n };
    this.know(t);
    if (this.tips.some((x) => bytesEqual(x.hash, t.hash))) return null;
    if (this.tips.length === MAX_KNOWN_BLOCKS) this.tips.shift();
    this.tips.push(t);
    this.update(at);
    return null;
  }

  /** `block` was disconnected at `at`: a tip of it counts no more. */
  disconnect(block: Uint8Array, at: number): void {
    const i = this.tips.findIndex((t) => bytesEqual(t.hash, block));
    if (i >= 0) this.tips.splice(i, 1);
    const k = this.known.findIndex((t) => bytesEqual(t.hash, block));
    if (k >= 0) this.known.splice(k, 1);
    this.update(at);
  }

  /** Why the client leaves the source at `now`, the first rule that holds, or null. */
  stale(now: number): StaleCode | null {
    if (now - this.live >= STALE_AFTER_MS) return "stream-silent";
    if (this.owedSince !== undefined && now - this.owedSince >= STALE_AFTER_MS) return "stream-owed";
    if (this.aged !== undefined) return "tip-age";
    return this.proven ? null : "stream-unproven";
  }

  /** Whether the client may return to the source at `now` (failback): not stale and owing nothing at all. */
  clean(now: number): boolean {
    return this.stale(now) === null && this.owedSince === undefined;
  }
}
