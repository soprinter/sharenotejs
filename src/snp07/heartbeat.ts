/**
 * The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): {@link appendHeartbeat} writes one,
 * `Stream.read` reads one, {@link Freshness} applies the rules.
 *
 * @module
 */
import { bytesEqual, toHex } from "../bytes.js";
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

/** The stale verdicts, in the order they are checked (unproven is no stale verdict). */
export type StaleCode = "stream-silent" | "stream-owed" | "tip-age";

/** How many of each NSP's latest headers a Tips view keeps. */
export const TIP_WINDOW = 16;
/** How many of each chain's last blocks an NSP sends, oldest first, when a ChainEvents stream opens or resyncs. */
export const CHAIN_EVENTS_BACKFILL = 6;
/** How many distinct NSPs' latest tips must pass through one block before it counts against a source. */
export const TIP_QUORUM = 2;

/**
 * The client's view of the parent headers other NSPs report (their ChainEvents), shared by every source's Freshness on
 * one parent chain (SNP-07 §Heartbeat, rule 2): one entry per NSP (by announcer), its last {@link TIP_WINDOW} headers,
 * the latest its tip — a flood overwrites only its own entry. Heights are derived by linking, never read: a block B on
 * the served prev_block counts when the latest tips of {@link TIP_QUORUM} distinct NSPs are B or descend from it, and
 * B carries the served bits (first) and meets them (hashed once, cached).
 */
export class Tips {
  private readonly nsps = new Map<string, { hashes: string[]; headers: Uint8Array[] }>();
  private readonly pool = new Map<string, { header: Uint8Array; refs: number }>();
  private readonly work = new Map<string, boolean>();
  private checks = 0;

  constructor(
    private readonly chain: Chain,
    private readonly algorithm: string,
  ) {}

  private hold(k: string, h: Uint8Array): void {
    const p = this.pool.get(k);
    if (p) p.refs++;
    else this.pool.set(k, { header: h, refs: 1 });
  }

  private drop(k: string): void {
    const p = this.pool.get(k);
    if (p && --p.refs === 0) this.pool.delete(k);
  }

  /** A KIND_CONNECTED header of the NSP `nsp` (a backfilled block or a new tip); `tip-work` for another size. */
  report(nsp: string, header: Uint8Array): "tip-work" | null {
    if (header.length !== HEADER_SIZE) return "tip-work";
    const k = toHex(blockHash(this.chain, header));
    let n = this.nsps.get(nsp);
    if (!n) {
      n = { hashes: [], headers: [] };
      this.nsps.set(nsp, n);
    }
    const i = n.hashes.indexOf(k);
    if (i >= 0) {
      n.hashes.splice(i, 1);
      n.headers.splice(i, 1);
      this.drop(k);
    }
    if (n.hashes.length === TIP_WINDOW) {
      this.drop(n.hashes.shift()!);
      n.headers.shift();
    }
    const h = header.slice();
    n.hashes.push(k);
    n.headers.push(h);
    this.hold(k, h);
    return null;
  }

  /** `nsp` disconnected `block`: the header leaves its entry. */
  disconnect(nsp: string, block: Uint8Array): void {
    const n = this.nsps.get(nsp);
    if (!n) return;
    const k = toHex(block);
    const i = n.hashes.indexOf(k);
    if (i < 0) return;
    n.hashes.splice(i, 1);
    n.headers.splice(i, 1);
    this.drop(k);
  }

  /** How many proofs of work the view hashed (each block at most once). */
  powChecks(): number {
    return this.checks;
  }

  /** @internal Whether a child of `prev` with `bits` and their work has its quorum. */
  ahead(prev: Uint8Array, bits: number): boolean {
    const p = toHex(prev);
    const children: { k: string; n: number }[] = [];
    for (const n of this.nsps.values()) {
      if (n.hashes.length === 0) continue;
      let cur = n.hashes[n.hashes.length - 1]!;
      let hd = n.headers[n.headers.length - 1]!;
      for (let steps = 0; steps <= this.pool.size; steps++) {
        const hp = toHex(hd.subarray(4, 36));
        if (hp === p) {
          const c = children.find((x) => x.k === cur);
          if (c) c.n++;
          else children.push({ k: cur, n: 1 });
          break;
        }
        const next = this.pool.get(hp);
        if (!next) break;
        cur = hp;
        hd = next.header;
      }
    }
    for (const c of children) {
      if (c.n < TIP_QUORUM) continue;
      const hd = this.pool.get(c.k)!.header;
      if (new DataView(hd.buffer, hd.byteOffset).getUint32(72, true) !== bits) continue;
      let met = this.work.get(c.k);
      if (met === undefined) {
        this.checks++;
        const pow = PARENT_POW.get(this.algorithm);
        met = pow !== undefined && isBlock(parentHash(pow, hd), bits);
        this.work.set(c.k, met);
      }
      if (met) return true;
    }
    return false;
  }
}

/**
 * SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across the source's reopens
 * ({@link reopen}). Feed every Full ({@link template}) and heartbeat in arrival order, and {@link refresh} after the
 * shared {@link Tips} view changed; ask {@link stale} (leave), {@link unproven} (failover rank: fresh > unproven >
 * stale) and {@link clean} (return). Pure: every time (unix ms) is the caller's. An AuxDelta needs no call.
 */
export class Freshness {
  private live: number;
  private served = 0n;
  private prev = new Uint8Array(32);
  private bits = 0;
  private own: { height: bigint; tip: Uint8Array } | undefined; // the latest heartbeat after the served template
  private proven = false;
  private aged: bigint | undefined;
  private tips: Tips | undefined;
  private owedSince: number | undefined;

  /** The parent chain `chain` (its target interval) of a group mined under the -aux algorithm `algorithm`; the source's stream opened at `openedMs`. */
  constructor(
    private readonly chain: Chain,
    private readonly algorithm: string,
    openedMs: number,
  ) {
    this.live = openedMs;
  }

  /** Shares the view of other NSPs' tips with this source's rules, at `at`. */
  watch(t: Tips, at: number): void {
    this.tips = t;
    this.update(at);
  }

  /** A new stream to the same source at `at`: unproven and silent from `at`; every debt and tip age kept. */
  reopen(at: number): void {
    this.live = at;
    this.proven = false;
  }

  private owes(): boolean {
    if (this.served === 0n) return false;
    const h = this.own;
    if (h && (h.height + 1n !== this.served || !bytesEqual(h.tip, this.prev))) return true;
    return this.tips !== undefined && this.tips.ahead(this.prev, this.bits);
  }

  private update(at: number): void {
    if (!this.owes()) this.owedSince = undefined;
    else if (this.owedSince === undefined) this.owedSince = at;
  }

  /** A Full of height `height` (its parent's + 1) on `prev` with `bits`, at `at`. */
  template(height: bigint, prev: Uint8Array, bits: number, at: number): void {
    // a template on another tip: the old heartbeat no longer speaks for it; a fee refresh keeps it and its debt
    if (height !== this.served || !bytesEqual(prev, this.prev)) this.own = undefined;
    this.live = at;
    this.served = height;
    this.prev = prev.slice();
    this.bits = bits;
    if (this.aged !== undefined && height > this.aged + 1n) this.aged = undefined;
    this.update(at);
  }

  /** The stream's heartbeat at `at`: compared with the served template's parent; a tip age within the bound proves the stream. */
  heartbeat(h: Pick<Heartbeat, "height" | "tip" | "tipAge">, at: number): void {
    this.live = at;
    this.own = { height: h.height, tip: h.tip.slice() };
    this.aged = h.tipAge > tipAgeBound(this.chain.targetInterval) ? h.height : undefined;
    if (this.aged === undefined) this.proven = true;
    this.update(at);
  }

  /** Re-reads the shared Tips view at `at` (after a report or disconnect). */
  refresh(at: number): void {
    this.update(at);
  }

  /** Why the client leaves the source at `now`, the first rule that holds, or null. */
  stale(now: number): StaleCode | null {
    if (now - this.live >= STALE_AFTER_MS) return "stream-silent";
    if (this.owedSince !== undefined && now - this.owedSince >= STALE_AFTER_MS) return "stream-owed";
    return this.aged !== undefined ? "tip-age" : null;
  }

  /** `stream-unproven` while no heartbeat within the bound came since the stream opened, else null: not stale. */
  unproven(): "stream-unproven" | null {
    return this.proven ? null : "stream-unproven";
  }

  /** Whether the client may return to the source at `now` (failback): not stale, proven, owing nothing. */
  clean(now: number): boolean {
    return this.stale(now) === null && this.proven && this.owedSince === undefined;
  }
}
