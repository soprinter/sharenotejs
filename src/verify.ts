/**
 * NIP-01 event-id recomputation and Schnorr signature verification.
 *
 * Every Sharenote kind is an ordinary Nostr event; its authenticity rests on a
 * valid NIP-01 signature (SNP-01 A4). A consumer that values or displays an
 * event MUST **verify before trust** — recompute the event id from
 * `[0, pubkey, created_at, kind, tags, content]` and verify the BIP-340 Schnorr
 * signature over it (e.g. a Telemetry dashboard, SNP-05 T1; an ATTRIBUTED share
 * reader, SNP-02). This module exports that check, backed by `@noble/curves`.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { schnorr } from "@noble/curves/secp256k1.js";

import { type Tags } from "./kinds.js";

/** A signed Nostr event, as consumed by {@link verifyEvent}. */
export interface SignedEvent {
  /** The event id (32-byte lowercase hex); recomputed and checked when present. */
  readonly id?: string;
  /** The signer's x-only pubkey (32-byte lowercase hex). */
  readonly pubkey: string;
  /** Publish time, integer Unix seconds. */
  readonly created_at: number;
  /** The event kind. */
  readonly kind: number;
  /** The event tags. */
  readonly tags: Tags;
  /** The event content. */
  readonly content: string;
  /** The BIP-340 Schnorr signature (64-byte lowercase hex). */
  readonly sig: string;
}

/**
 * Recompute a Nostr event's id (NIP-01): the lowercase-hex SHA-256 of the
 * UTF-8, whitespace-free JSON serialization of
 * `[0, pubkey, created_at, kind, tags, content]`.
 */
export function computeEventId(event: {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: Tags;
  content: string;
}): string {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return bytesToHex(sha256(new TextEncoder().encode(serialized)));
}

/**
 * Verify a signed Nostr event (SNP-01 A4). Recomputes the NIP-01 event id and,
 * when the event carries an `id`, requires it to match; then verifies the
 * BIP-340 Schnorr signature over the id with the event's x-only `pubkey`.
 *
 * Returns `true` only when every check passes; any malformed field (bad hex, a
 * mismatched id, a failed signature) returns `false` rather than throwing — a
 * forged event is a `false`, not an exception.
 *
 * @example
 * ```ts
 * import { verifyEvent } from "@soprinter/sharenotejs";
 *
 * if (!verifyEvent(event)) return; // drop — never display an unverified event
 * ```
 */
export function verifyEvent(event: SignedEvent): boolean {
  try {
    const id = computeEventId(event);
    if (event.id !== undefined && event.id.toLowerCase() !== id) {
      return false;
    }
    return schnorr.verify(hexToBytes(event.sig), hexToBytes(id), hexToBytes(event.pubkey));
  } catch {
    return false;
  }
}
