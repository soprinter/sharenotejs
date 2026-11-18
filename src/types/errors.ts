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

/**
 * The stable error codes of sharenote.types.v1 (SNP-03 §Shared types, Error codes), in the order the reference tries
 * them: what {@link errorCode} returns, the names types.json gives, and the `why` an `address-invalid` refusal
 * carries (SNP-07 §Refusals).
 */
export const ERROR_CODES: readonly TypesErrorCode[] = Object.freeze([
  "marker_payload",
  "address_type",
  "address",
  "payout_script",
  "amount_mixed",
  "amount_range",
  "amount",
  "chain_id",
  "unknown_chain",
  "group_role",
  "parent_gate",
  "group_duplicate",
  "group_network",
  "group_algorithm",
  "chain_id_alias",
  "aux_separation",
] as const);

/**
 * The stable code of an error this module threw, one of {@link ERROR_CODES}; `""` for anything else (no error, an
 * error of another module, or a registry or header refusal, which has no code a UI or a refusal names).
 */
export function errorCode(e: unknown): string {
  return e instanceof TypesError && (ERROR_CODES as readonly string[]).includes(e.code) ? e.code : "";
}
