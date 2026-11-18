/**
 * Chain-tagged integer amounts (B-12): sat = 10⁻⁸ coin on every chain, chain msat = 10⁻¹¹ coin, Lightning msat. An
 * amount carries its unit and chain; amounts of different (unit, chain) are never added or compared. Values are
 * `bigint`, never `number`: every digit up to 40 is exact.
 *
 * @module
 */
import { type ChainId, isChainId } from "./chainid.js";
import { TypesError } from "./errors.js";

/** sharenote.types.v1.Unit. 0 (UNSPECIFIED) and any other number are not supported. */
export const Unit = Object.freeze({
  UNSPECIFIED: 0,
  CHAIN_SAT: 1,
  CHAIN_MSAT: 2,
  LIGHTNING_MSAT: 3,
} as const);
export type Unit = number;

/** The most decimal digits an amount's value has. */
export const MAX_AMOUNT_DIGITS = 40;
/** Chain msat in one sat. */
export const MSAT_PER_SAT = 1000n;
/** The largest amount: 10^40 − 1. */
export const MAX_AMOUNT = 10n ** BigInt(MAX_AMOUNT_DIGITS) - 1n;

/** The wire form of an amount (sharenote.types.v1.Amount in protojson). */
export interface AmountMessage {
  readonly unit: number;
  readonly chain: string;
  readonly value: string;
}

const DIGITS = /^(?:0|[1-9][0-9]*)$/;

/** A non-negative integer amount of one unit of one chain. Immutable. */
export class Amount {
  private constructor(
    readonly unit: Unit,
    /** `""` for Lightning msat. */
    readonly chain: ChainId,
    readonly value: bigint,
  ) {
    Object.freeze(this);
  }

  /**
   * `value` of `unit` on `chain` (`""` for Lightning msat, a chain id otherwise). Throws `amount` for an unsupported
   * unit or a chain that does not fit it, `amount_range` for a value below 0 or above {@link MAX_AMOUNT}.
   */
  static of(unit: Unit, chain: ChainId, value: bigint): Amount {
    if (unit === Unit.CHAIN_SAT || unit === Unit.CHAIN_MSAT) {
      if (!isChainId(chain)) throw new TypesError("amount", `invalid amount: unit ${unit} needs a chain id, got ${JSON.stringify(chain)}`);
    } else if (unit === Unit.LIGHTNING_MSAT) {
      if (chain !== "") throw new TypesError("amount", `invalid amount: a Lightning amount names no chain, got ${JSON.stringify(chain)}`);
    } else {
      throw new TypesError("amount", `invalid amount: unit ${String(unit)} not supported`);
    }
    if (typeof value !== "bigint" || value < 0n || value > MAX_AMOUNT) throw new TypesError("amount_range", "amount out of range (negative, or more than 40 digits)");
    return new Amount(unit, chain, value);
  }

  /** `v` sat of `chain`. */
  static sat(chain: ChainId, v: bigint): Amount {
    return Amount.of(Unit.CHAIN_SAT, chain, v);
  }

  /** `v` msat of `chain`. */
  static chainMsat(chain: ChainId, v: bigint): Amount {
    return Amount.of(Unit.CHAIN_MSAT, chain, v);
  }

  /** `v` Lightning msat. */
  static lightningMsat(v: bigint): Amount {
    return Amount.of(Unit.LIGHTNING_MSAT, "", v);
  }

  /** The (unit, chain) tag, as a string two amounts are compared by. */
  get tag(): string {
    return `${this.unit}:${this.chain}`;
  }

  get isZero(): boolean {
    return this.value === 0n;
  }

  private same(b: Amount): void {
    if (!(b instanceof Amount)) throw new TypesError("amount", "invalid amount");
    if (this.unit !== b.unit || this.chain !== b.chain)
      throw new TypesError("amount_mixed", `amounts of different (unit, chain) are never added or compared: ${this.tagString()} and ${b.tagString()}`);
  }

  private with(v: bigint): Amount {
    if (v < 0n || v > MAX_AMOUNT) throw new TypesError("amount_range", "amount out of range (negative, or more than 40 digits)");
    return new Amount(this.unit, this.chain, v);
  }

  /** `this + b`, of one tag. */
  add(b: Amount): Amount {
    this.same(b);
    return this.with(this.value + b.value);
  }

  /** `this − b`, of one tag; below zero is `amount_range`. */
  sub(b: Amount): Amount {
    this.same(b);
    return this.with(this.value - b.value);
  }

  /** −1, 0 or +1, of one tag. */
  cmp(b: Amount): -1 | 0 | 1 {
    this.same(b);
    return this.value < b.value ? -1 : this.value > b.value ? 1 : 0;
  }

  /** A chain amount in chain msat (× 1000 from sat); a Lightning amount is refused (`amount_mixed`): chain and Lightning msat are different units. */
  toChainMsat(): Amount {
    if (this.unit === Unit.CHAIN_MSAT) return this;
    if (this.unit === Unit.CHAIN_SAT) return new Amount(Unit.CHAIN_MSAT, this.chain, 0n).with(this.value * MSAT_PER_SAT);
    throw new TypesError("amount_mixed", `${this.tagString()} has no chain msat`);
  }

  /** A chain msat amount split into whole sat, rounded down, and the msat remainder (below 1000), which is carried. */
  floorSat(): { sat: Amount; remainder: Amount } {
    if (this.unit !== Unit.CHAIN_MSAT) throw new TypesError("amount_mixed", `floorSat takes chain msat, not ${this.tagString()}`);
    return { sat: new Amount(Unit.CHAIN_SAT, this.chain, this.value / MSAT_PER_SAT), remainder: new Amount(this.unit, this.chain, this.value % MSAT_PER_SAT) };
  }

  private tagString(): string {
    if (this.unit === Unit.CHAIN_SAT) return `sat of ${this.chain}`;
    if (this.unit === Unit.CHAIN_MSAT) return `msat of ${this.chain}`;
    return "Lightning msat";
  }

  /** `"1500 sat of dogecoin"`, `"42 Lightning msat"`. */
  toString(): string {
    return `${this.value} ${this.tagString()}`;
  }

  /** The wire form. */
  toMessage(): AmountMessage {
    return { unit: this.unit, chain: this.chain, value: this.value.toString() };
  }
}

/**
 * Decodes the wire form strictly: a value of decimal digits without sign or leading zero, at most 40 of them (never
 * read through `number`); a supported unit (0 or an unknown number refused, never guessed); a chain id for chain
 * units and none for Lightning. Throws `amount` on anything else.
 */
export function parseAmount(m: { readonly unit?: unknown; readonly chain?: unknown; readonly value?: unknown }): Amount {
  const s = m.value;
  if (typeof s !== "string" || s.length === 0 || s.length > MAX_AMOUNT_DIGITS || !DIGITS.test(s))
    throw new TypesError("amount", `invalid amount: value ${JSON.stringify(s)} is not canonical decimal digits`);
  const unit = m.unit ?? 0;
  const chain = m.chain ?? "";
  if (typeof unit !== "number" || !Number.isInteger(unit) || typeof chain !== "string") throw new TypesError("amount", "invalid amount: unit or chain");
  return Amount.of(unit, chain, BigInt(s));
}
