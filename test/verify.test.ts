import { describe, expect, it } from "vitest";

import { computeEventId, verifyEvent, type SignedEvent, type Tags } from "../src/index";
import { loadVector } from "./load-vector";

describe("verifyEvent (NIP-01 id recompute + BIP-340 Schnorr)", () => {
  interface SignedCaseEvent {
    id: string;
    pubkey: string;
    created_at: number;
    kind: number;
    tags: Tags;
    content: string;
    sig: string;
  }
  interface Case {
    name: string;
    offer: SignedCaseEvent;
    share: SignedCaseEvent;
  }
  const { data: v } = loadVector<{ cases: Case[] }>("work-offer.json");
  const events = v.cases.flatMap((c) => [c.offer, c.share]);

  it("recomputes each event id from [0,pubkey,created_at,kind,tags,content]", () => {
    for (const e of events) {
      expect(computeEventId(e)).toBe(e.id);
    }
  });

  it("verifies a genuine signature and the recomputed id", () => {
    for (const e of events) {
      expect(verifyEvent(e)).toBe(true);
    }
  });

  it("rejects a tampered tag, a tampered content, and a flipped signature byte", () => {
    const e = events[0];

    // A swapped tag riding the old id/signature → recomputed id ≠ stored id.
    const tamperedTags: SignedEvent = { ...e, tags: [...e.tags, ["z", "99z99"]] };
    expect(verifyEvent(tamperedTags)).toBe(false);

    // Tampered content, same stored id → id mismatch, dropped.
    const tamperedContent: SignedEvent = { ...e, content: `${e.content}00` };
    expect(verifyEvent(tamperedContent)).toBe(false);

    // A flipped signature byte over the correct id → signature fails.
    const flipped = (e.sig[0] === "a" ? "b" : "a") + e.sig.slice(1);
    const tamperedSig: SignedEvent = { ...e, sig: flipped };
    expect(verifyEvent(tamperedSig)).toBe(false);

    // Malformed hex never throws — it is a `false`, not an exception.
    expect(verifyEvent({ ...e, sig: "zz" })).toBe(false);
  });

  it("verifies an event with no stored id (id is recomputed, not required)", () => {
    const { id: _id, ...noId } = events[0];
    expect(verifyEvent(noId as SignedEvent)).toBe(true);
  });
});
