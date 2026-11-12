/**
 * SNP-01 Nostr event kinds and the shared tag representation.
 */

/**
 * The Nostr event kinds of the redesigned "proof of energy" family (SNP-01
 * §Event Kinds). They span three NIP-01 ranges:
 *
 * - **Sharenote** (`1733`), **Work Offer** (`1734`), **Accounting** (`1735`) are
 *   **regular, immutable** events (1000–9999) — facts that happened once, no
 *   `d` tag, retained by relays.
 * - **Identity** (`10500`) is **replaceable** (10000–19999): latest-wins per
 *   `(kind, pubkey)`, no `d` tag.
 * - **Telemetry** (`20500`) is **ephemeral** (20000–29999): a live gauge relays
 *   do not retain.
 *
 * These replace the prior mining-specific kinds (`10520`/`10521` →
 * `10500`; `355xx` → `1735`; `35502` → `20500`; `35510` → the `1733` SNOT
 * proof), which have been removed.
 *
 * @example
 * ```ts
 * import { SharenoteKind } from "@soprinter/sharenotejs";
 *
 * event.kind === SharenoteKind.Sharenote; // 1733
 * ```
 */
export const SharenoteKind = {
  /** The core proof of energy — a SNOT preimage (regular, immutable). */
  Sharenote: 1733,
  /** Issued work / challenge / template (regular, immutable). See SNP-03. */
  WorkOffer: 1734,
  /** Aggregate / split / payout receipts (regular, immutable). See SNP-04. */
  Accounting: 1735,
  /** Role-neutral identity & discovery profile (replaceable). See SNP-02. */
  Identity: 10500,
  /** Live work-rate gauge; advisory, never retained (ephemeral). See SNP-05. */
  Telemetry: 20500,
} as const;

/** A SNP-01 event kind — one of the values of {@link SharenoteKind}. */
export type SharenoteKind = (typeof SharenoteKind)[keyof typeof SharenoteKind];

/**
 * A Nostr event's `tags`: an array of string arrays, where `tag[0]` is the tag
 * name and the remaining entries are its values (NIP-01).
 */
export type Tags = readonly (readonly string[])[];
