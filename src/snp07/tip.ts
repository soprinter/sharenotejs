/**
 * The tip rule of SNP-07 §Chain events: a client's viewed tip per chain from a ChainEvents stream.
 *
 * @module
 */
import { bytesEqual, fromHex, toHex } from "../bytes.js";

import { PARENT_POW, isBlock, parentHash } from "../snp02/index.js";
import { type Chain, type ChainId, type ChainRegistry, blockHash, defaultChainRegistry } from "../types/index.js";
import { Snp07Error } from "./errors.js";
import type { TipView } from "./check.js";
import { type ChainEvent, EventKind } from "./messages.js";
import { headerBits } from "./check.js";

const fromHexBlock = (h: string) => (h === "" ? new Uint8Array(32) : fromHex(h));

/** How long a tip may stay unconfirmed before a client reopens ChainEvents, in ms. */
export const UNCONFIRMED_REOPEN_MS = 10_000;

/**
 * How many blocks a client remembers per chain for the tip rule (SNP-07 §Chain events): the last ones it learned from
 * events, oldest forgotten first. A forgotten block counts as one it does not know.
 */
export const KNOWN_BLOCKS = 1024;

interface Tip {
  block: string;
  height: bigint;
  hasHeight: boolean;
  prev: Uint8Array;
  /** The tip's header, checked when first asked (`checked` set). */
  header: Uint8Array | undefined;
  checked: boolean;
  confirmed: boolean;
  since: number;
  /** block (hex) → height, in the order learned: the first key is the oldest. */
  known: Map<string, bigint>;
}

function learn(t: Tip, block: string, height: bigint): void {
  if (!t.known.has(block) && t.known.size >= KNOWN_BLOCKS) t.known.delete(t.known.keys().next().value!);
  t.known.set(block, height);
}

/**
 * Keeps a client's viewed tip per chain and answers the tip rule: a template is mined at once when its prev_block
 * for a chain is the viewed tip or a block the tracker does not know, and never on a known block that is not the
 * viewed tip. Its memory is bounded ({@link KNOWN_BLOCKS} per chain, chains the registry holds), and a tip's header is
 * checked lazily — once, when needsReopen first asks — so a flood of events costs no proof-of-work hash each. Times
 * are Unix milliseconds.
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
      t = { block: "", height: 0n, hasHeight: false, prev: new Uint8Array(32), header: undefined, checked: false, confirmed: false, since: nowMs, known: new Map() };
      this.chains.set(c.id, t);
    }
    const h = ev.height;
    if (h > 0n) learn(t, prev, h - 1n);
    learn(t, block, h);
    if (ev.kind === EventKind.DISCONNECTED) {
      Object.assign(t, { block: prev, prev: new Uint8Array(32), header: undefined, checked: true, confirmed: true, since: nowMs, height: h > 0n ? h - 1n : 0n, hasHeight: h > 0n });
      return;
    }
    // since: when the chain's view became unchecked — set when a tip replaces a checked one (or is the first), never
    // moved by later unchecked tips, so a churning stream of fabricated tips still ages into the lazy check: at most
    // one proof-of-work hash per chain per UNCONFIRMED_REOPEN_MS
    const since = t.checked ? nowMs : t.since;
    Object.assign(t, { block, prev: ev.prevBlock.slice(), since, height: h, hasHeight: true, header: ev.header.slice(), checked: false, confirmed: false });
  }

  /** Whether `header` hashes to `block` and links to `prev` — and, for the parent, meets its own bits. */
  private confirms(id: ChainId, header: Uint8Array | undefined, block: Uint8Array, prev: Uint8Array): boolean {
    if (!header || header.length !== 80) return false;
    const c: Chain | undefined = this.registry.lookup(id);
    if (!c) return false;
    if (!bytesEqual(blockHash(c, header), block) || !bytesEqual(header.subarray(4, 36), prev)) return false;
    if (c.id === this.parent) {
      const pow = PARENT_POW.get(this.algorithm);
      return pow !== undefined && isBlock(parentHash(pow, header), headerBits(header));
    }
    return true;
  }

  /**
   * The height a template on `prev` must carry for `chain`: the viewed tip's height + 1 when `prev` is the viewed
   * tip; `undefined` when the tracker cannot tell.
   */
  nextHeight(chain: ChainId, prev: Uint8Array): bigint | undefined {
    const t = this.chains.get(chain);
    if (!t || toHex(prev) !== t.block || !t.hasHeight) return undefined;
    return t.height + 1n;
  }

  /** The tip rule. */
  mineable(chain: ChainId, prev: Uint8Array): boolean {
    const t = this.chains.get(chain);
    if (!t) return true;
    const p = toHex(prev);
    return p === t.block || !t.known.has(p);
  }

  /**
   * Whether some tip has stayed unconfirmed for 10 s: the client reopens ChainEvents once (0–2 s jitter). A tip's
   * header is checked here, once per tip, and only when the tip is old enough to matter.
   */
  needsReopen(nowMs: number): boolean {
    for (const [id, t] of this.chains) {
      if (nowMs - t.since < UNCONFIRMED_REOPEN_MS) continue;
      if (!t.checked) {
        t.confirmed = this.confirms(id, t.header, fromHexBlock(t.block), t.prev);
        t.checked = true;
        t.header = undefined;
      }
      if (!t.confirmed) return true;
    }
    return false;
  }

  /** Forgets the view, for a reopened stream. */
  reset(): void {
    this.chains.clear();
  }
}
