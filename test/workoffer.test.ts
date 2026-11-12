import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  createWorkOffer,
  templateMarker,
  buildWorkOfferTags,
  parseWorkOfferTags,
  offerBinding,
  offerBindingForOffer,
  validateWorkOfferEvent,
  checkOnTemplate,
  proofHash,
  achievedLabel,
  type Tags,
} from "../src/index";
import { loadVector } from "./load-vector";

describe("work offer (kind 1734, SNP-03)", () => {
  it("is the regular immutable kind 1734", () => {
    expect(SharenoteKind.WorkOffer).toBe(1734);
  });

  it("builds and parses an offer; a template marker is its content digest", () => {
    const content = "btc-block-template:height=843000";
    const offer = createWorkOffer({ algorithm: "sha256d", floor: "16z00", template: templateMarker(content), expires: "1760000000", content });
    const tags = buildWorkOfferTags(offer);
    expect(tags).toContainEqual(["g", "sha256d"]);
    expect(tags).toContainEqual(["z", "16z00"]);
    expect(tags.find((t) => t[0] === "template")![1]).toMatch(/^sha256:[0-9a-f]{64}$/);
    const parsed = parseWorkOfferTags(tags, content);
    expect(parsed.algorithm).toBe("sha256d");
    expect(parsed.floor).toBe("16z00");
    expect(parsed.template).toBe(offer.template);
  });

  it("derives a bare vs template-folded binding (both 32 bytes)", () => {
    const offerId = "ab".repeat(32);
    expect(offerBinding(offerId)).toBe(offerId);
    const folded = offerBinding(offerId, new TextEncoder().encode("tmpl"));
    expect(folded).toMatch(/^[0-9a-f]{64}$/);
    expect(folded).not.toBe(offerId);
    expect(() => offerBinding("short")).toThrow(SharenoteError);
  });

  describe("validateWorkOfferEvent (V1)", () => {
    const ok: Tags = [["v", "1"], ["g", "sha256d"], ["z", "16z00"]];
    it("accepts a valid offer and rejects shape / mutability violations", () => {
      expect(() => validateWorkOfferEvent("", ok)).not.toThrow();
      expect(() => validateWorkOfferEvent("", [["g", "sha256d"], ["z", "16z00"]])).toThrow(/one v|one g|one z/);
      expect(() => validateWorkOfferEvent("", [...ok, ["d", "addr"]])).toThrow(/immutable/);
      expect(() => validateWorkOfferEvent("", [...ok, ["template", "notadigest"]])).toThrow(/sha256:/);
    });
  });
});

describe("work-offer.json conformance", () => {
  interface Case {
    name: string;
    algorithm: string;
    floor: string;
    template?: string;
    offer_id: string;
    binding_hex: string;
    share_preimage_hex: string;
    proof_hash_hex: string;
    achieved_label: string;
    share: { pubkey: string; content: string; tags: Tags };
    verdict: string;
    on_template: boolean;
  }
  const { data: v, canonicalMatches } = loadVector<{ cases: Case[] }>("work-offer.json");

  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  for (const c of v.cases) {
    it(`${c.name}: derives the binding, recomputes H, and is on-template + ATTRIBUTED`, () => {
      const offer = createWorkOffer({
        algorithm: c.algorithm,
        floor: c.floor,
        template: c.template ? templateMarker(c.template) : "",
        content: c.template ?? "",
      });
      expect(offerBindingForOffer(c.offer_id, offer)).toBe(c.binding_hex);
      expect(proofHash(c.share.content, c.algorithm)).toBe(c.proof_hash_hex);
      expect(achievedLabel(c.proof_hash_hex)).toBe(c.achieved_label);

      const result = checkOnTemplate(c.share, offer, c.offer_id);
      expect(result.verdict.verdict).toBe(c.verdict); // ATTRIBUTED
      expect(result.onTemplate).toBe(c.on_template);
      expect(result.algorithmMatch).toBe(true);
      expect(result.workCleared).toBe(true);
      expect(result.floorCleared).toBe(true);
      expect(result.bindingMatch).toBe(true);
    });

    it(`${c.name}: a share pointed at a different offer is off-template (V5 fails)`, () => {
      const offer = createWorkOffer({
        algorithm: c.algorithm,
        floor: c.floor,
        template: c.template ? templateMarker(c.template) : "",
        content: c.template ?? "",
      });
      const wrongOfferId = "cd".repeat(32);
      const result = checkOnTemplate(c.share, offer, wrongOfferId);
      expect(result.bindingMatch).toBe(false);
      expect(result.onTemplate).toBe(false);
    });
  }
});
