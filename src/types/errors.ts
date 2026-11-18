/**
 * The refusals of sharenote.types.v1, each named by a stable class (the `code`), never by its message.
 *
 * @module
 */

/** The class of a {@link TypesError}: the same names the cross-SDK vectors (types.json) use. */
export type TypesErrorCode =
  | "chain_id"
  | "amount"
  | "amount_mixed"
  | "amount_range"
  | "address"
  | "address_type"
  | "payout_script"
  | "marker_payload"
  | "unknown_chain"
  | "group_role"
  | "parent_gate"
  | "group_duplicate"
  | "group_network"
  | "group_algorithm"
  | "chain_id_alias"
  | "aux_separation"
  | "registry"
  | "header_size"
  | "block_hash_func";

/** A refusal of this module: `code` names its class, the message says why (for the operator). */
export class TypesError extends Error {
  constructor(
    readonly code: TypesErrorCode,
    message: string,
  ) {
    super(`types: ${message}`);
    this.name = "TypesError";
  }
}

/** Whether `e` is a {@link TypesError} of class `code`. */
export function isTypesError(e: unknown, code?: TypesErrorCode): e is TypesError {
  return e instanceof TypesError && (code === undefined || e.code === code);
}
