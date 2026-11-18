/**
 * SNP-05 §Settling, P3F10-6: one offer's settled spans as a chunked sorted list. Internal (not re-exported by the
 * package).
 *
 * @module
 */
import type { Span } from "./settles.js";

/** The index of the first span of `xs` (sorted by `from`, disjoint) whose `to` is at least `from`. */
function at(xs: readonly Span[], from: number): number {
  let lo = 0;
  let hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid]!.to < from) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** The most spans a {@link SpanSet} block holds; a full block splits in two. */
export const SPAN_BLOCK = 512;

/**
 * One offer's disjoint spans, sorted by `from` (and so by `to`), in blocks of at most {@link SPAN_BLOCK} spans, every
 * block non-empty (P3F10-6): a lookup is a bisect over the blocks by their last `to`, then one inside the block; an
 * insert moves at most one block, and a full block splits in two. So judging n payments never costs O(n²), whatever
 * order they settle the periods in (newest first included).
 */
export class SpanSet {
  readonly blocks: Span[][] = [];
  /** The block holding the first span whose `to` is at least `from`, and its index in it; `b` is `blocks.length` when there is none. */
  #find(from: number): { b: number; i: number } {
    let lo = 0;
    let hi = this.blocks.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const blk = this.blocks[mid]!;
      if (blk[blk.length - 1]!.to < from) lo = mid + 1;
      else hi = mid;
    }
    return { b: lo, i: lo === this.blocks.length ? 0 : at(this.blocks[lo]!, from) };
  }
  /** Whether a span of the set shares a period with `sp`. */
  overlaps(sp: Span): boolean {
    const { b, i } = this.#find(sp.from);
    return b < this.blocks.length && this.blocks[b]![i]!.from <= sp.to;
  }
  /** Adds `sp`, which overlaps no span of the set, at its sorted place. */
  insert(sp: Span): void {
    let { b, i } = this.#find(sp.from);
    if (b === this.blocks.length) {
      if (b === 0 || this.blocks[b - 1]!.length === SPAN_BLOCK) this.blocks.push([]);
      b = this.blocks.length - 1;
      i = this.blocks[b]!.length;
    }
    const blk = this.blocks[b]!;
    blk.splice(i, 0, sp);
    if (blk.length <= SPAN_BLOCK) return;
    this.blocks.splice(b + 1, 0, blk.splice(blk.length >>> 1));
  }
  /** The spans in order. */
  all(): Span[] {
    return this.blocks.flat();
  }
}
