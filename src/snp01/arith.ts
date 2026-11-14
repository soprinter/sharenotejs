/**
 * SNP-01 §Z-Arithmetic: Z-bits, targets, weights, read-back, sums and the reward split — exact `bigint` only.
 *
 * @module
 */

/** A Z-bit `NNzcc`: whole bits `z` (1–255, a `u8` in the record) and centi-bits `cc` (0–99). */
export interface ZBit {
  readonly z: number;
  readonly cc: number;
}

/**
 * The scale table `S[cc] = round(2^(48 - cc/100))` (SNP-01 §Scale table), generated with integers only by
 * {@link scaleEntry}. Normative constants: the test suite regenerates each one.
 */
export const SCALE: readonly bigint[] = Object.freeze([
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
]);

/** `S[cc]` computed as SNP-01 §Scale table does: the rounded 100th root of `2^(4800 - cc)`, integers only. */
export function scaleEntry(cc: number): bigint {
  checkCc(cc);
  const a = 1n << BigInt(4800 - cc);
  let lo = 0n;
  let hi = 1n << 49n;
  while (lo < hi) {
    const mid = (lo + hi + 1n) / 2n;
    if (mid ** 100n <= a) lo = mid;
    else hi = mid - 1n;
  }
  return (2n * lo + 1n) ** 100n <= a << 100n ? lo + 1n : lo;
}

/** `2^256`. */
export const TWO_256 = 1n << 256n;
/** `2^384`: weights are values scaled by `2^128`. */
export const TWO_384 = 1n << 384n;

/** Whether `{z, cc}` is a Z-bit a record can carry: integers, 1 ≤ z ≤ 255, 0 ≤ cc ≤ 99. */
export function isZBit(zb: ZBit): boolean {
  return Number.isInteger(zb.z) && Number.isInteger(zb.cc) && zb.z >= 1 && zb.z <= 255 && zb.cc >= 0 && zb.cc <= 99;
}

function checkZBit(zb: ZBit): void {
  if (!isZBit(zb)) throw new RangeError(`not a Z-bit: z=${zb.z} cc=${zb.cc}`);
}

function checkCc(cc: number): void {
  if (!Number.isInteger(cc) || cc < 0 || cc > 99) throw new RangeError(`cc out of range: ${cc}`);
}

const ZBIT_RE = /^([1-9][0-9]*)z([0-9]{2})$/;

/**
 * Parses the canonical text form `NNzcc` — `z` in decimal without leading zeros, `z`, `cc` as two digits
 * (`20z00`, `34z10`) — with 1 ≤ z ≤ 255. Returns `undefined` for anything else.
 */
export function parseZBit(s: string): ZBit | undefined {
  const m = ZBIT_RE.exec(s);
  if (!m || m[1]!.length > 3) return undefined;
  const zb = { z: Number(m[1]), cc: Number(m[2]) };
  return isZBit(zb) ? zb : undefined;
}

/** The canonical text form of a Z-bit (`20z00`). */
export function formatZBit(zb: ZBit): string {
  checkZBit(zb);
  return `${zb.z}z${String(zb.cc).padStart(2, "0")}`;
}

/** `T(z, cc) = floor(2^(256 - z) · S[cc] / 2^48)` (SNP-01 §From Z-bit to target). */
export function target(zb: ZBit): bigint {
  checkZBit(zb);
  return ((1n << BigInt(256 - zb.z)) * SCALE[zb.cc]!) >> 48n;
}

/** The weight `w = floor(2^384 / T)` of a Z-bit (SNP-01 §From target to value). */
export function weight(zb: ZBit): bigint {
  return TWO_384 / target(zb);
}

/** The weight of a target, `floor(2^384 / T)`, for any `T ≥ 1`. */
export function weightOfTarget(t: bigint): bigint {
  if (t < 1n) throw new RangeError("target must be at least 1");
  return TWO_384 / t;
}

function bitLength(v: bigint): number {
  return v.toString(2).length;
}

/** The largest `z` a read-back gives (SNP-01 §Adding notes): the map reverses exactly up to here. */
export const MAX_READBACK_Z = 247;

/**
 * Reads a target back as a Z-bit (SNP-01 §Adding notes): `z = 256 - bitlen(T)`, plus one when `T` is a power of
 * two, and `cc` the largest with `T(z, cc) ≥ T`. Exact for every `1 ≤ z ≤ 247`. Throws when the target is out of
 * range: above `2^255`, or reading back above {@link MAX_READBACK_Z}.
 */
export function zbitOfTarget(t: bigint): ZBit {
  if (t < 1n) throw new RangeError("target must be at least 1");
  const z = 256 - bitLength(t) + ((t & (t - 1n)) === 0n ? 1 : 0);
  if (z < 1 || z > MAX_READBACK_Z) throw new RangeError("target has no Z-bit in the read-back range");
  for (let cc = 99; cc >= 0; cc--) if (target({ z, cc }) >= t) return { z, cc };
  throw new RangeError("target has no Z-bit");
}

/** The exact sum of weights. */
export function sumWeights(weights: Iterable<bigint>): bigint {
  let s = 0n;
  for (const w of weights) {
    if (w < 0n) throw new RangeError("weights are non-negative");
    s += w;
  }
  return s;
}

/** The target of a total weight, `floor(2^384 / W)`. */
export function targetOfWeight(w: bigint): bigint {
  if (w < 1n) throw new RangeError("weight must be at least 1");
  return TWO_384 / w;
}

/** The Z-bit a total weight reads back as: `zbitOfTarget(floor(2^384 / W))`. */
export function zbitOfWeight(w: bigint): ZBit {
  return zbitOfTarget(targetOfWeight(w));
}

/** Weights of several Z-bits added, read back as a Z-bit (`20z00 + 20z00 → 21z00`). */
export function addZBits(zbits: Iterable<ZBit>): ZBit {
  return zbitOfWeight(sumWeights([...zbits].map(weight)));
}

/** One recipient of a split: its weight and the smallest `H` among its notes (the tie-breaker). */
export interface SplitRecipient<K> {
  readonly key: K;
  readonly weight: bigint;
  /** The smallest `H` among the recipient's notes, read as a big-endian integer. */
  readonly minH: bigint;
}

/**
 * Splits a reward of `R` whole units in proportion to weight (SNP-01 §Splitting a reward):
 * `s_i = floor(R·w_i / W)`, and the `L = R - Σ s_i` leftover units one each to the largest remainders
 * `R·w_i mod W`, ties to the smaller `minH`. Recipients equal on both keep their input order.
 * Returns the shares in input order; they add up to exactly `R`.
 */
export function split<K>(reward: bigint, recipients: readonly SplitRecipient<K>[]): bigint[] {
  if (reward < 0n) throw new RangeError("reward is non-negative");
  if (recipients.length === 0) throw new RangeError("no recipients");
  const W = sumWeights(recipients.map((r) => r.weight));
  if (recipients.some((r) => r.weight < 1n)) throw new RangeError("every recipient needs a positive weight");
  const shares = recipients.map((r) => (reward * r.weight) / W);
  const rems = recipients.map((r) => (reward * r.weight) % W);
  const left = reward - shares.reduce((a, b) => a + b, 0n);
  const order = recipients
    .map((r, i) => i)
    .sort((a, b) => {
      if (rems[a] !== rems[b]) return rems[a]! > rems[b]! ? -1 : 1;
      const ha = recipients[a]!.minH;
      const hb = recipients[b]!.minH;
      if (ha !== hb) return ha < hb ? -1 : 1;
      return a - b;
    });
  for (let k = 0n; k < left; k++) shares[order[Number(k)]!]! += 1n;
  return shares;
}
