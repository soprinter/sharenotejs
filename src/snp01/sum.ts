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

/** Thrown when a note in another algorithm is added to a sum: notes in different algorithms must not be summed. */
export class MixedAlgorithmsError extends Error {
  constructor(readonly algorithm: string, readonly other: string) {
    super(`snp01: notes in different algorithms must not be summed (${other} in a ${algorithm} sum)`);
    this.name = "MixedAlgorithmsError";
  }
}

/**
 * Adds the weights of the `ATTRIBUTED` notes, each (`algorithm`, `H`) once; notes not `ATTRIBUTED` are left out.
 * Throws {@link MixedAlgorithmsError} for an `ATTRIBUTED` note in another algorithm than `algorithm`, never leaving
 * it out silently (as go-sharenote and sharenotelib).
 */
export function tally(algorithm: string, notes: Iterable<Verification>): Tally {
  const keys = new Set<string>();
  let w = 0n;
  for (const v of notes) {
    if (v.verdict !== "ATTRIBUTED") continue;
    if (v.fields!.algorithm !== algorithm) throw new MixedAlgorithmsError(algorithm, v.fields!.algorithm);
    const k = noteKey(algorithm, v.hash!);
    if (keys.has(k)) continue;
    keys.add(k);
    w += weight(v.fields!.zbit);
  }
  return { algorithm, weight: w, keys };
}
