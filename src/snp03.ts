/**
 * **Work Offer** — issued work / challenge (kind `1734`, SNP-03).
 *
 * One public, **immutable** event in which an issuer publishes the work it asks
 * for — the algorithm (`g`), a difficulty floor (`z`), and an optional opaque
 * `template`. A conforming proof is an ordinary Sharenote (`1733`) whose
 * committed `binding` **derives from the offer id** (§Binding Convention), which
 * scopes the proof to this offer and gives **proof-of-templates**. An offer
 * proves nothing by itself; only the Sharenote proves work.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

import { SharenoteError } from "./errors.js";
import { type Tags } from "./kinds.js";
import { targetFromLabel } from "./snp01/label.js";
import {
  type SharenoteEventLike,
  type SharenoteVerdict,
  type VerifySharenoteOptions,
  decodeSharenotePreimage,
  verifySharenote,
} from "./snp01/sharenote.js";

/** A Work Offer (kind 1734). `content` is the template payload or prose. */
export interface WorkOffer {
  version: string;
  /** The required PoW function (`g`), a lowercase registry id. */
  algorithm: string;
  /** The floor label `NNzcc` (lowercase) a conforming target MUST clear (`z`). */
  floor: string;
  /**
   * The `template` marker `sha256:<hex>` — present ⇔ `content` is a foldable
   * template a conforming proof folds into its binding; empty ⇔ `content` is
   * prose and the binding is the bare offer id.
   */
  template: string;
  /** Advisory expiry, decimal Unix seconds (`expires`), or empty. */
  expires: string;
  /** The offer body: the opaque template, a human description, or empty. */
  content: string;
}

/** Create a {@link WorkOffer}, filling defaults for omitted fields. */
export function createWorkOffer(partial?: Partial<WorkOffer>): WorkOffer {
  return {
    version: "1",
    algorithm: "",
    floor: "",
    template: "",
    expires: "",
    content: "",
    ...partial,
  };
}

/** The `sha256:<hex>` template marker for a template payload (its byte digest). */
export function templateMarker(content: string | Uint8Array): string {
  const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
  return `sha256:${bytesToHex(sha256(bytes))}`;
}

/**
 * Encode a {@link WorkOffer} as kind-1734 tags: `["v",…]`, `["g",…]`, `["z",…]`,
 * an optional `["template","sha256:<hex>"]` marker, and an optional
 * `["expires",…]`. The `content` body is carried on the event, not in a tag.
 *
 * @throws a {@link SharenoteError} when `algorithm` or `floor` is empty.
 */
export function buildWorkOfferTags(offer: WorkOffer): Tags {
  if (!offer.algorithm) throw new SharenoteError("work offer requires an algorithm (g)");
  if (!offer.floor) throw new SharenoteError("work offer requires a floor label (z)");
  const tags: string[][] = [
    ["v", offer.version || "1"],
    ["g", offer.algorithm.toLowerCase()],
    ["z", offer.floor.toLowerCase()],
  ];
  if (offer.template) tags.push(["template", offer.template]);
  if (offer.expires) tags.push(["expires", offer.expires]);
  return tags;
}

/**
 * Decode kind-1734 tags into a {@link WorkOffer} (the `content` body is set by
 * the caller from the event). Reads the first `g`/`z`/`template`/`expires`.
 */
export function parseWorkOfferTags(tags: Tags, content = ""): WorkOffer {
  const offer = createWorkOffer({ version: "", content });
  for (const tag of tags) {
    if (tag.length < 2) continue;
    const [key, value] = tag;
    if (key === "v") offer.version ||= value;
    else if (key === "g" && !offer.algorithm) offer.algorithm = value.toLowerCase();
    else if (key === "z" && !offer.floor) offer.floor = value.toLowerCase();
    else if (key === "template" && !offer.template) offer.template = value;
    else if (key === "expires" && !offer.expires) offer.expires = value;
  }
  if (!offer.version) offer.version = "1";
  return offer;
}

function u16be(n: number): Uint8Array {
  return Uint8Array.from([(n >> 8) & 0xff, n & 0xff]);
}

/**
 * Derive a conforming proof's 32-byte `binding` from an offer (§Binding
 * Convention):
 *
 * - no template: `binding = offer_id` (the raw 32-byte id);
 * - with a template: `binding = SHA256(offer_id ‖ template)`;
 * - with a per-worker `sub`: `binding = SHA256(offer_id ‖ template ‖ u16_be(len sub) ‖ sub)`.
 *
 * Returns lowercase hex. `offerId` MUST be a 32-byte hex id.
 *
 * @throws a {@link SharenoteError} when `offerId` is not 32 bytes.
 */
export function offerBinding(
  offerId: string,
  templateBytes?: Uint8Array,
  sub?: Uint8Array
): string {
  const clean = offerId.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new SharenoteError("offer id must be a 32-byte hex event id");
  }
  const id = hexToBytes(clean);
  if (templateBytes === undefined) {
    return bytesToHex(id);
  }
  const parts: Uint8Array[] = [id, templateBytes];
  if (sub !== undefined) {
    parts.push(u16be(sub.length), sub);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    buf.set(part, offset);
    offset += part.length;
  }
  return bytesToHex(sha256(buf));
}

/**
 * The binding a conforming proof commits for a given offer, deciding the fold by
 * the offer's `template` **marker** (not by inspecting `content`): with a marker
 * the UTF-8 `content` bytes are folded, otherwise the binding is the bare offer
 * id.
 */
export function offerBindingForOffer(offerId: string, offer: WorkOffer): string {
  if (offer.template) {
    return offerBinding(offerId, new TextEncoder().encode(offer.content));
  }
  return offerBinding(offerId);
}

/**
 * Validate a Work Offer (kind 1734) event (SNP-03 V1): **exactly one** `g` and
 * `z`; it MUST be **immutable** (no `d` tag); at most one `template`/`expires`;
 * and a `template` marker MUST be `sha256:<64-hex>`.
 *
 * @throws a {@link SharenoteError} on the first violation.
 */
export function validateWorkOfferEvent(_content: string, tags: Tags): void {
  let vCount = 0;
  let gCount = 0;
  let zCount = 0;
  let templateCount = 0;
  let expiresCount = 0;
  for (const tag of tags) {
    if (!tag.length) continue;
    if (tag[0] === "v") vCount += 1;
    else if (tag[0] === "g") gCount += 1;
    else if (tag[0] === "z") zCount += 1;
    else if (tag[0] === "d") {
      throw new SharenoteError("work offer MUST be immutable — no d tag (V1)");
    } else if (tag[0] === "template") {
      templateCount += 1;
      if (!/^sha256:[0-9a-f]{64}$/.test(tag[1] ?? "")) {
        throw new SharenoteError("work offer template marker must be sha256:<64-hex> (V1)");
      }
    } else if (tag[0] === "expires") {
      expiresCount += 1;
    }
  }
  if (vCount !== 1) throw new SharenoteError("work offer requires exactly one v tag (V1)");
  if (gCount !== 1) throw new SharenoteError("work offer requires exactly one g tag (V1)");
  if (zCount !== 1) throw new SharenoteError("work offer requires exactly one z tag (V1)");
  if (templateCount > 1) throw new SharenoteError("work offer allows at most one template (V1)");
  if (expiresCount > 1) throw new SharenoteError("work offer allows at most one expires (V1)");
}

/** The proof-of-templates result for a share against a published offer. */
export interface OnTemplateResult {
  /** `V2 ∧ V3 ∧ V4 ∧ V5` — the proof is on-template for this offer. */
  onTemplate: boolean;
  /** The share's A1 verdict (attribution is reported alongside, V6). */
  verdict: SharenoteVerdict;
  /** V2: the committed algorithm equals the offer's `g`. */
  algorithmMatch: boolean;
  /** V3: `to_int(H) ≤ to_int(declared target)` — valid energy. */
  workCleared: boolean;
  /** V4: the declared target clears the offer's `z` floor. */
  floorCleared: boolean;
  /** V5: the committed binding reproduces `offer_binding` over this offer. */
  bindingMatch: boolean;
}

/**
 * Run **proof-of-templates** (SNP-03 V2–V5) for a generic Sharenote against a
 * published offer and its 32-byte `offerId`: recompute `H`; check the committed
 * algorithm equals the offer's `g`; `to_int(H) ≤ declared target`; the declared
 * target clears the `z` floor; and the committed binding reproduces
 * `offer_binding`. Attribution (V6) is carried in the returned `verdict`.
 */
export function checkOnTemplate(
  share: SharenoteEventLike,
  offer: WorkOffer,
  offerId: string,
  opts?: VerifySharenoteOptions
): OnTemplateResult {
  const verdict = verifySharenote(share, opts);
  let algorithmMatch = false;
  let floorCleared = false;
  let bindingMatch = false;
  try {
    const pre = decodeSharenotePreimage(share.content);
    algorithmMatch = pre.algorithm === offer.algorithm.toLowerCase();
    const declaredTarget = BigInt(`0x${pre.target}`);
    floorCleared = declaredTarget <= targetFromLabel(offer.floor);
    bindingMatch = pre.binding === offerBindingForOffer(offerId, offer);
  } catch {
    // A non-generic / malformed preimage is simply not on-template here.
  }
  const workCleared = verdict.validEnergy === true;
  return {
    onTemplate: algorithmMatch && workCleared && floorCleared && bindingMatch,
    verdict,
    algorithmMatch,
    workCleared,
    floorCleared,
    bindingMatch,
  };
}
