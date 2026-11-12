/**
 * Exact integer `label ↔ target` arithmetic (SNP-01 §Z-Arithmetic).
 *
 * A denomination label `NNzcc` (lowercase `z`, e.g. `34z10`) is a **display
 * floor** derived from the exact 256-bit `target`/`H` by a **canonical integer
 * map**, so every implementation resolves a label to the identical target with
 * no floating-point divergence. These functions are the exact spec maps —
 * `bigint` throughout, no `exp2`, no epsilon — used by the event layer for a
 * Sharenote's achieved label, computed standing, and accounting totals, where
 * byte-exact reproduction of the conformance vectors is required.
 *
 * The scale table `S[cc] = round_half_away(2^(48 - cc/100))` is authored once
 * and published as the normative `vectors/scale-table.json`; it is embedded here
 * verbatim (runtime `Math.pow` rounds some entries off by one, so the published
 * integers are the source of truth).
 *
 * @see {@link https://github.com/soprinter/nips/blob/master/SNP-01.md | SNP-01 §Z-Arithmetic}
 */
import { SharenoteError } from "../errors.js";

/** `2²⁵⁶`, the numerator of every difficulty `D = 2²⁵⁶ / to_int(H)`. */
export const TWO_256 = 1n << 256n;

/** The number of fractional scale bits in the scale table (`S` is `2⁴⁸`-scaled). */
const SCALE_BITS = 48n;

/**
 * The normative scale table: `S[cc] = round_half_away(2^(48 − cc/100))` for
 * `cc ∈ [0, 99]` (so `S[0] = 2⁴⁸ = 281474976710656`, `S[99] = 141716395000440`).
 * Embedded verbatim from `vectors/scale-table.json`.
 */
export const SCALE_TABLE: readonly bigint[] = [
  281474976710656n, 279530687024667n, 277599827528556n, 275682305453224n, 273778028670377n,
  271886905688097n, 270008845646447n, 268143758313103n, 266291554079025n, 264452143954145n,
  262625439563097n, 260811353140964n, 259009797529070n, 257220686170786n, 255443933107372n,
  253679452973851n, 251927160994904n, 250186972980797n, 248458805323338n, 246742574991859n,
  245038199529225n, 243345597047876n, 241664686225891n, 239995386303078n, 238337617077099n,
  236691298899613n, 235056352672450n, 233432699843812n, 231820262404496n, 230218962884149n,
  228628724347546n, 227049470390891n, 225481125138147n, 223923613237393n, 222376859857200n,
  220840790683039n, 219315331913707n, 217800410257785n, 216295952930114n, 214801887648299n,
  213318142629235n, 211844646585660n, 210381328722730n, 208928118734616n, 207484946801125n,
  206051743584350n, 204628440225334n, 203214968340765n, 201811260019689n, 200417247820245n,
  199032864766430n, 197658044344876n, 196292720501658n, 194936827639116n, 193590300612709n,
  192253074727881n, 190925085736954n, 189606269836042n, 188296563661983n, 186995904289297n,
  185704229227163n, 184421476416415n, 183147584226560n, 181882491452819n, 180626137313186n,
  179378461445504n, 178139403904572n, 176908905159257n, 175686906089641n, 174473347984174n,
  173268172536857n, 172071321844442n, 170882738403647n, 169702365108392n, 168530145247060n,
  167366022499769n, 166209940935666n, 165061845010243n, 163921679562664n, 162789389813116n,
  161664921360180n, 160548220178213n, 159439232614756n, 158337905387954n, 157244185583997n,
  156158020654576n, 155079358414361n, 154008147038492n, 152944335060090n, 151887871367783n,
  150838705203251n, 149796786158788n, 148762064174879n, 147734489537795n, 146714012877205n,
  145700585163805n, 144694157706960n, 143694682152365n, 142702110479724n, 141716395000440n,
];

/** The number of bits in a non-negative `bigint` (`bitLength(0) === 0`). */
function bitLength(x: bigint): number {
  if (x <= 0n) return 0;
  return x.toString(2).length;
}

/**
 * The canonical integer target for a label `(z, cc)`:
 * `target(z, cc) = (2^(256 − z) · S[cc]) >> 48`. Requires `z ≥ 1`,
 * `cc ∈ [0, 99]`; `z = 0` is not representable (it would overflow 32 bytes).
 */
export function targetForLabelComponents(z: number, cc: number): bigint {
  if (!Number.isInteger(z) || z < 1) {
    throw new SharenoteError("label z must be an integer ≥ 1");
  }
  if (!Number.isInteger(cc) || cc < 0 || cc > 99) {
    throw new SharenoteError("label cc must be an integer in [0, 99]");
  }
  return (SCALE_TABLE[cc] << BigInt(256 - z)) >> SCALE_BITS;
}

const LABEL_RE = /^(\d+)z(\d{1,2})$/;

/**
 * Resolve a label `NNzcc` to its canonical 256-bit `target` (exact, identical
 * on every platform). Accepts **any case** on the separator (SNP-01 §Wire
 * Conventions); `cc` may be one or two digits.
 *
 * @throws a {@link SharenoteError} on a malformed label or `z < 1`.
 */
export function targetFromLabel(label: string): bigint {
  const m = label.trim().toLowerCase().match(LABEL_RE);
  if (!m) {
    throw new SharenoteError(`invalid denomination label: "${label}" (expected NNzcc)`);
  }
  const z = Number.parseInt(m[1], 10);
  const cc = Number.parseInt(m[2].padEnd(2, "0").slice(0, 2), 10);
  return targetForLabelComponents(z, cc);
}

/**
 * Project a 256-bit `target` (or proof hash `H`) onto its canonical display
 * label `NNzcc` (lowercase) — the exact integer `target → label` map with **no
 * epsilon**:
 *
 * ```
 * z  = ⌊log₂(2²⁵⁶ / T)⌋        (computed with integers)
 * cc = max{ c ∈ [0,99] : target(z, c) ≥ T }
 * ```
 *
 * @throws a {@link SharenoteError} when `target` is not in `(0, 2²⁵⁶)`.
 */
export function labelFromTarget(target: bigint): string {
  if (target <= 0n) {
    throw new SharenoteError("target must be positive");
  }
  if (target >= TWO_256) {
    throw new SharenoteError("target must be < 2²⁵⁶");
  }
  // z0 = 256 − bitlength(T); the `+1` handles exact powers of two (a bare
  // `256 − bitlength` is off by one there — e.g. 20z00's target 2²³⁶).
  const z0 = 256 - bitLength(target);
  const z = (target << BigInt(z0 + 1)) <= TWO_256 ? z0 + 1 : z0;
  // cc is the greatest denomination whose canonical target still admits T, so a
  // label never over-claims.
  let cc = 0;
  for (let c = 0; c <= 99; c++) {
    if (targetForLabelComponents(z, c) >= target) cc = c;
  }
  return `${z}z${String(cc).padStart(2, "0")}`;
}

/**
 * The display label of an exact difficulty `D` (an integer `bigint`): derive the
 * effective target `T_eff = ⌊2²⁵⁶ / D⌋` and resolve its label. This is the
 * projection standing (SNP-02) and an aggregate `total` (SNP-04) use — the
 * exact `D`-sum is authoritative, the label is for humans.
 *
 * @throws a {@link SharenoteError} when `difficulty` is not positive.
 */
export function labelFromDifficulty(difficulty: bigint): string {
  if (difficulty <= 0n) {
    throw new SharenoteError("difficulty must be positive");
  }
  return labelFromTarget(TWO_256 / difficulty);
}
