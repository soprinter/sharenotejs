/**
 * The tip rule of SNP-07 §Chain events: a client's viewed tip per chain from a ChainEvents stream.
 *
 * @module
 */
import { bytesEqual, toHex } from "../bytes.js";
import { PARENT_POW, isBlock, parentHash } from "../snp02/index.js";
import { type Chain, type ChainId, type ChainRegistry, blockHash, defaultChainRegistry } from "../types/index.js";
import { Snp07Error } from "./errors.js";
import type { TipView } from "./check.js";
import { type ChainEvent, EventKind } from "./messages.js";
import { headerBits } from "./check.js";

/** How long a tip may stay unconfirmed before a client reopens ChainEvents, in ms. */
export const UNCONFIRMED_REOPEN_MS = 10_000;

interface Tip {
  block: string;
  confirmed: boolean;
  since: number;
  known: Set<string>;
}

/**
 * Keeps a client's viewed tip per chain and answers the tip rule: a template is mined at once when its prev_block
 * for a chain is the viewed tip or a block the tracker does not know, and never on a known block that is not the
 * viewed tip. Times are Unix milliseconds.
 */
export class TipTracker implements TipView {
  private readonly chains = new Map<ChainId, Tip>();

  /** A tracker for a group with `parent` mined under the SNP-02 algorithm `algorithm` ("scrypt-aux"). */
  constructor(
    private readonly parent: ChainId,
    private readonly algorithm: string,
    private readonly registry: ChainRegistry = defaultChainRegistry(),
  ) {}

  /** Takes one event. An unknown kind, or a chain the registry lacks, is ignored; a bad block size throws `event-shape`. */
  apply(ev: ChainEvent, nowMs: number): void {
    const c = this.registry.lookup(ev.chain);
    if (!c) return;
    if (ev.kind !== EventKind.CONNECTED && ev.kind !== EventKind.DISCONNECTED) return;
    if (ev.block.length !== 32 || ev.prevBlock.length !== 32) throw new Snp07Error("event-shape");
    const block = toHex(ev.block);
    const prev = toHex(ev.prevBlock);
    let t = this.chains.get(c.id);
    if (!t) {
      t = { block: "", confirmed: false, since: nowMs, known: new Set() };
      this.chains.set(c.id, t);
    }
    t.known.add(block);
    t.known.add(prev);
    if (ev.kind === EventKind.DISCONNECTED) {
      Object.assign(t, { block: prev, confirmed: true, since: nowMs });
      return;
    }
    Object.assign(t, { block, since: nowMs, confirmed: this.confirms(c, ev.header, ev.block, ev.prevBlock) });
  }

  private confirms(c: Chain, header: Uint8Array, block: Uint8Array, prev: Uint8Array): boolean {
    if (header.length !== 80) return false;
    if (!bytesEqual(blockHash(c, header), block) || !bytesEqual(header.subarray(4, 36), prev)) return false;
    if (c.id === this.parent) {
      const pow = PARENT_POW.get(this.algorithm);
      return pow !== undefined && isBlock(parentHash(pow, header), headerBits(header));
    }
    return true;
  }

  /** The tip rule. */
  mineable(chain: ChainId, prev: Uint8Array): boolean {
    const t = this.chains.get(chain);
    if (!t) return true;
    const p = toHex(prev);
    return p === t.block || !t.known.has(p);
  }

  /** Whether some tip has stayed unconfirmed for 10 s: the client reopens ChainEvents once (0–2 s jitter). */
  needsReopen(nowMs: number): boolean {
    for (const t of this.chains.values()) if (!t.confirmed && nowMs - t.since >= UNCONFIRMED_REOPEN_MS) return true;
    return false;
  }

  /** Forgets the view, for a reopened stream. */
  reset(): void {
    this.chains.clear();
  }
}
