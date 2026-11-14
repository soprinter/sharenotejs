/**
 * SNP-01 §Adding notes, the three rules: one algorithm only, each proof once, no floats.
 *
 * @module
 */
import { weight } from "./arith.js";
import { type Verification, noteKey } from "./record.js";

/** The exact work of a set of notes in one algorithm. */
export interface Tally {
  readonly algorithm: string;
  /** Sum of the weights of the distinct `ATTRIBUTED` notes. */
  readonly weight: bigint;
  /** The keys counted, each once. */
  readonly keys: ReadonlySet<string>;
}

/**
 * Adds the weights of the `ATTRIBUTED` notes in `algorithm`, each (`algorithm`, `H`) once. Notes in another
 * algorithm and notes not `ATTRIBUTED` are left out.
 */
export function tally(algorithm: string, notes: Iterable<Verification>): Tally {
  const keys = new Set<string>();
  let w = 0n;
  for (const v of notes) {
    if (v.verdict !== "ATTRIBUTED" || v.fields!.algorithm !== algorithm) continue;
    const k = noteKey(algorithm, v.hash!);
    if (keys.has(k)) continue;
    keys.add(k);
    w += weight(v.fields!.zbit);
  }
  return { algorithm, weight: w, keys };
}
