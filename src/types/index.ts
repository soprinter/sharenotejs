/**
 * sharenote.types.v1: the types every Sharenote proto shares so their versions do not couple — the chain registry
 * keyed by ChainId, the chain attributes nspd, its drivers and clients read from it, payout addresses and scripts
 * (P2PKH / P2WPKH only), group validation at configuration time ({@link checkGroup}) and chain-tagged integer amounts
 * ({@link Amount}: sat = 10⁻⁸ coin on every chain, chain msat = 10⁻¹¹ coin, Lightning msat; never mixed, never
 * floats).
 *
 * Every refusal is a {@link TypesError} whose `code` is the class the cross-SDK vectors name.
 *
 * @module
 */
export * from "./errors.js";
export * from "./chainid.js";
export * from "./amount.js";
export * from "./address.js";
export * from "./registry.js";
export * from "./group.js";
export * from "./proto.js";
