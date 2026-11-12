/**
 * The NIP-SN validation union, applied to a whole Nostr event.
 *
 * {@link validateEvent} dispatches a raw `{ kind, content, tags }` event to the
 * right domain validator for the redesigned "proof of energy" family:
 * Sharenote (`1733`), Work Offer (`1734`), Accounting (`1735`), Identity
 * (`10500`), and Telemetry (`20500`). A forged / malformed event throws a
 * {@link SharenoteError}; a valid one returns cleanly.
 *
 * The **core** proof (A1) is a verdict, not a boolean — see
 * {@link verifySharenote}; this union covers the companion kinds' shape rules
 * plus a Sharenote's canonical-preimage check.
 */
import { SharenoteError } from "./errors.js";
import { SharenoteKind, type Tags } from "./kinds.js";
import { validateAccountingEvent } from "./events/accounting.js";
import { decodeSharenotePreimage } from "./events/sharenote.js";
import { validateTelemetryEvent } from "./events/telemetry.js";
import { validateWorkOfferEvent } from "./events/workoffer.js";
import { validateIdentityEvent } from "./identity.js";

/** A raw Nostr event, as consumed by {@link validateEvent}. */
export interface NostrEventLike {
  readonly kind: number;
  readonly content?: string;
  readonly tags: Tags;
  readonly pubkey?: string;
}

/** Options for {@link validateEvent} (reserved for future per-kind knobs). */
export interface ValidateEventOptions {
  /** Skip the Sharenote canonical-preimage decode (shape-only). */
  readonly skipPreimageDecode?: boolean;
}

/**
 * Validate a NIP-SN event against the shape MUST-set for its kind. Throws a
 * {@link SharenoteError} describing the first violation; returns cleanly for a
 * valid event.
 *
 * For a Sharenote (`1733`) this checks that `content` is a canonical SNOT
 * preimage; the A1 **verdict** (work + attribution + signature) is a separate,
 * richer call — see {@link verifySharenote} and {@link verifyEvent}.
 *
 * @throws a {@link SharenoteError} for a forged/invalid event, or an
 *   unsupported kind.
 */
export function validateEvent(event: NostrEventLike, opts?: ValidateEventOptions): void {
  const content = event.content ?? "";
  switch (event.kind) {
    case SharenoteKind.Sharenote:
      if (!opts?.skipPreimageDecode) {
        // A generic Sharenote's content MUST be a canonical SNOT preimage; a
        // header-class share (SNP-10) carries a raw header instead and is not
        // decoded here.
        decodeSharenotePreimage(content);
      }
      return;
    case SharenoteKind.WorkOffer:
      validateWorkOfferEvent(content, event.tags);
      return;
    case SharenoteKind.Accounting:
      validateAccountingEvent(content, event.tags);
      return;
    case SharenoteKind.Identity:
      validateIdentityEvent(content, event.tags);
      return;
    case SharenoteKind.Telemetry:
      validateTelemetryEvent(content, event.tags);
      return;
    default:
      throw new SharenoteError(`unsupported event kind: ${event.kind}`);
  }
}
