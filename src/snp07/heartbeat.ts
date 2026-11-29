/**
 * The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): {@link appendHeartbeat} writes one,
 * `Stream.read` reads one, {@link Freshness} applies the rules.
 *
 * @module
 */
import { bytesEqual, toHex } from "../bytes.js";
import { HEADER_SIZE, PARENT_POW, compactTarget, isBlock, parentHash } from "../snp02/index.js";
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
/** The per-block retarget factor a tip's target may differ from the served one by where the registry gives none. */
export const DEFAULT_RETARGET_STEP = 4;
/** How many distinct other NSPs' latest tips must be one block before it counts against a source. */
export const TIP_QUORUM = 2;

interface Pooled {
  header: Uint8Array;
  refs: number;
  met?: boolean; // the work, hashed once while held
}

/**
 * The client's view of the parent headers the NSPs it follows report (their ChainEvents), shared by every source's
 * Freshness on one parent chain (SNP-07 §Heartbeat, rule 2): one entry per NSP (by announcer), its last
 * {@link TIP_WINDOW} headers, the latest its tip — a flood overwrites only its own entry. No height is read. A source
 * on prev_block P owes when the latest tips of {@link TIP_QUORUM} distinct other NSPs are one block B ≠ P outside the
 * source's known ancestry (P and the ancestors its own NSP's entry links), with the served bits (first) and their
 * work (hashed once per held header, the verdict kept with it). An NSP whose tip has the served bits and no work lies
 * and never counts again (until {@link forget}).
 */
export class Tips {
  private readonly nsps = new Map<string, { hashes: string[]; headers: Uint8Array[] }>();
  private readonly pool = new Map<string, Pooled>();
  private readonly liars = new Set<string>();
  private checks = 0;
  private step = DEFAULT_RETARGET_STEP;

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

  private remove(n: { hashes: string[]; headers: Uint8Array[] }, k: string): void {
    const i = n.hashes.indexOf(k);
    if (i < 0) return;
    n.hashes.splice(i, 1);
    n.headers.splice(i, 1);
    this.drop(k);
  }

  /** Sets the chain's per-block retarget factor (at least 1): a tip's target may be at most the served target × step. */
  setRetargetStep(step: number): void {
    this.step = Math.max(1, step);
  }

  /** A KIND_CONNECTED header of the NSP `nsp` (a backfilled block or a new tip; a block reported again moves to the top); `tip-work` for another size. */
  report(nsp: string, header: Uint8Array): "tip-work" | null {
    if (header.length !== HEADER_SIZE) return "tip-work";
    const k = toHex(blockHash(this.chain, header));
    let n = this.nsps.get(nsp);
    if (!n) {
      n = { hashes: [], headers: [] };
      this.nsps.set(nsp, n);
    }
    this.remove(n, k);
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
    if (n) this.remove(n, toHex(block));
  }

  /** Drops `nsp`'s entry: its ChainEvents stream closed or the NSP is no longer followed. */
  forget(nsp: string): void {
    const n = this.nsps.get(nsp);
    if (!n) return;
    for (const k of n.hashes) this.drop(k);
    this.nsps.delete(nsp);
    this.liars.delete(nsp);
  }

  /** How many proofs of work the view hashed (each header at most once while held). */
  powChecks(): number {
    return this.checks;
  }

  /** How many distinct headers the view holds (at most {@link TIP_WINDOW} per NSP). */
  pooled(): number {
    return this.pool.size;
  }

  private auxPow(hd: Uint8Array): boolean {
    return this.chain.auxPowFlag !== 0 && (new DataView(hd.buffer, hd.byteOffset).getUint32(0, true) & this.chain.auxPowFlag) !== 0;
  }

  /** Whether the pooled header meets its own bits and is no AuxPoW header: hashed once while held. */
  private worked(k: string): boolean {
    const p = this.pool.get(k);
    if (!p || this.auxPow(p.header)) return false;
    if (p.met === undefined) {
      this.checks++;
      const pow = PARENT_POW.get(this.algorithm);
      p.met = pow !== undefined && isBlock(parentHash(pow, p.header), new DataView(p.header.buffer, p.header.byteOffset).getUint32(72, true));
    }
    return p.met;
  }

  private inAncestry(self: string, prev: string, b: string): boolean {
    if (b === prev) return true;
    const n = this.nsps.get(self);
    if (!n) return false;
    let cur = prev;
    for (let steps = 0; steps < n.hashes.length; steps++) {
      const i = n.hashes.indexOf(cur);
      if (i < 0 || !this.worked(cur)) return false;
      cur = toHex(n.headers[i]!.subarray(4, 36));
      if (cur === b) return true;
    }
    return false;
  }

  /** @internal Whether nsp has an entry. */
  has(nsp: string): boolean {
    return this.nsps.has(nsp);
  }

  /** @internal Whether no NSP reported anything. */
  empty(): boolean {
    return this.nsps.size === 0;
  }

  /** @internal Whether two other NSPs' latest tips are one block outside the source's ancestry with plausible bits and their own work. */
  ahead(self: string, prevBytes: Uint8Array, bits: number): boolean {
    if (!this.nsps.has(self)) return false;
    const prev = toHex(prevBytes);
    const cands: { k: string; who: string[] }[] = [];
    for (const [name, n] of this.nsps) {
      if (name === self || this.liars.has(name) || n.hashes.length === 0) continue;
      const tip = n.hashes[n.hashes.length - 1]!;
      const c = cands.find((x) => x.k === tip);
      if (c) c.who.push(name);
      else cands.push({ k: tip, who: [name] });
    }
    let owed = false;
    const st = compactTarget(bits);
    for (const c of cands) {
      if (c.who.length < TIP_QUORUM || this.inAncestry(self, prev, c.k)) continue;
      const hd = this.pool.get(c.k)!.header;
      if (this.auxPow(hd)) continue;
      const t = compactTarget(new DataView(hd.buffer, hd.byteOffset).getUint32(72, true));
      if (t === 0n || st === 0n || t > st * BigInt(this.step)) continue;
      if (this.worked(c.k)) owed = true;
      else for (const w of c.who) this.liars.add(w); // a tip without the work of its own bits: its NSPs lie
    }
    return owed;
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
  private me = ""; // the source's own NSP in tips
  private owedSince: number | undefined;

  /** The parent chain `chain` (its target interval) of a group mined under the -aux algorithm `algorithm`; the source's stream opened at `openedMs`. */
  constructor(
    private readonly chain: Chain,
    private readonly algorithm: string,
    openedMs: number,
  ) {
    this.live = openedMs;
  }

  /** Names the source's own NSP (its announcer) in the watched Tips: its entry gives the served prev_block's ancestry, its tip never counts against it. */
  self(nsp: string): void {
    this.me = nsp;
  }

  /** Shares the view of the NSPs' tips with this source's rules, at `at`. */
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
    return this.tips !== undefined && this.tips.ahead(this.me, this.prev, this.bits);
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

  /** `stream-unproven` while no heartbeat within the bound came since the stream opened, or no own ChainEvents entry while others report; else null: not stale. */
  unproven(): "stream-unproven" | null {
    return this.proven && (this.tips === undefined || this.tips.empty() || this.tips.has(this.me)) ? null : "stream-unproven";
  }

  /** Whether the client may return to the source at `now` (failback): not stale, proven, owing nothing. */
  clean(now: number): boolean {
    return this.stale(now) === null && this.unproven() === null && this.owedSince === undefined;
  }
}
