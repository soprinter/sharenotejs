import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  createAggregate,
  createSplit,
  createPayout,
  buildAggregateTags,
  buildSplitTags,
  buildPayoutTags,
  parseAccountingTags,
  accountingType,
  noteWeight,
  allocateSplit,
  aggregateDifficulty,
  splitReconciles,
  validateAccountingEvent,
  TWO_256,
} from "../src/index";
import { loadVector } from "./load-vector";

describe("accounting (kind 1735, SNP-03)", () => {
  it("is the regular immutable kind 1735", () => {
    expect(SharenoteKind.Accounting).toBe(1735);
  });

  it("builds and parses an aggregate", () => {
    const tags = buildAggregateTags(
      createAggregate({ algorithm: "sha256d", offerId: "off", chain: "21", block: "843000", notes: ["n1", "n2"], n: "2", total: "34z58" })
    );
    expect(accountingType(tags)).toBe("aggregate");
    const parsed = parseAccountingTags(tags);
    expect(parsed.type).toBe("aggregate");
    if (parsed.type === "aggregate") {
      expect(parsed.algorithm).toBe("sha256d");
      expect(parsed.notes).toEqual(["n1", "n2"]);
      expect(parsed.n).toBe("2");
      expect(parsed.total).toBe("34z58");
    }
  });

  it("builds and parses a split, each slice self-describing its backing notes", () => {
    const tags = buildSplitTags(
      createSplit({ algorithm: "sha256d", reward: 1000000n, slices: [
        { id: "A", amount: 337008n, noteIds: ["na"] },
        { id: "B", amount: 483328n, noteIds: ["nb", "nb2"] },
      ] })
    );
    expect(tags).toContainEqual(["slice", "A", "337008", "na"]);
    expect(tags).toContainEqual(["slice", "B", "483328", "nb", "nb2"]);
    const parsed = parseAccountingTags(tags);
    expect(parsed.type).toBe("split");
    if (parsed.type === "split") {
      expect(parsed.reward).toBe(1000000n);
      expect(parsed.slices[1].noteIds).toEqual(["nb", "nb2"]);
    }
  });

  it("builds and parses a payout with a fixed 4-element settle tuple", () => {
    const tags = buildPayoutTags(
      createPayout({ payee: "fc1q", amount: 990n, fee: 10n, forRef: "sliceA", settle: { ref: "txid", height: "843006", blockHash: "bh" } })
    );
    expect(tags).toContainEqual(["settle", "txid", "843006", "bh"]);
    const parsed = parseAccountingTags(tags);
    expect(parsed.type).toBe("payout");
    if (parsed.type === "payout") {
      expect(parsed.amount).toBe(990n);
      expect(parsed.fee).toBe(10n);
      expect(parsed.settle).toEqual({ ref: "txid", height: "843006", blockHash: "bh" });
    }
  });

  it("noteWeight is floor(2^256 * 2^128 / to_int(H))", () => {
    const H = "00".repeat(31) + "04"; // to_int = 4
    expect(noteWeight(H)).toBe((TWO_256 << 128n) / 4n);
  });

  it("aggregateDifficulty dedups by H and sums exact D", () => {
    const H1 = "00".repeat(31) + "02";
    const H2 = "00".repeat(31) + "04";
    const agg = aggregateDifficulty([H1, H2, H1]); // H1 repeated → counted once
    expect(agg.n).toBe(2);
    expect(agg.dSum).toBe(TWO_256 / 2n + TWO_256 / 4n);
  });

  describe("validateAccountingEvent", () => {
    it("rejects non-empty content, a missing acct, and a mismatched split sum", () => {
      const splitTags = buildSplitTags(createSplit({ algorithm: "sha256d", reward: 100n, slices: [{ id: "A", amount: 100n, noteIds: ["n"] }] }));
      expect(() => validateAccountingEvent("", splitTags)).not.toThrow();
      expect(() => validateAccountingEvent("x", splitTags)).toThrow(/content/);
      expect(() => validateAccountingEvent("", [["v", "1"]])).toThrow(/acct/);
      expect(() => validateAccountingEvent("", [["acct", "split"], ["g", "sha256d"], ["reward", "100"], ["slice", "A", "99", "n"]])).toThrow(/reward/);
    });
  });
});

describe("accounting-split.json conformance", () => {
  interface Vector {
    algorithm: string;
    reward: number;
    slices: Array<{ note_H: string; amount: number }>;
    rule: string;
  }
  const { data: v, canonicalMatches } = loadVector<Vector>("accounting-split.json");

  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  it("reproduces the fixed-point largest-remainder allocation exactly", () => {
    const amounts = allocateSplit(
      BigInt(v.reward),
      v.slices.map((s) => ({ hashes: [s.note_H] }))
    );
    expect(amounts.map(String)).toEqual(v.slices.map((s) => String(s.amount)));
    // Σ slice == reward, exactly.
    expect(amounts.reduce((a, b) => a + b, 0n)).toBe(BigInt(v.reward));
  });

  it("splitReconciles accepts the honest split and rejects a cooked (same-sum) one", () => {
    const noteIds = v.slices.map((_, i) => `note${i}`);
    const resolve = (id: string): string => v.slices[noteIds.indexOf(id)].note_H;

    const honest = createSplit({
      algorithm: v.algorithm,
      reward: BigInt(v.reward),
      slices: v.slices.map((s, i) => ({ id: `r${i}`, amount: BigInt(s.amount), noteIds: [noteIds[i]] })),
    });
    expect(splitReconciles(honest, resolve)).toBe(true);

    // Shift one unit between two slices (same total) → MUST be rejected per-amount.
    const cooked = createSplit({
      ...honest,
      slices: honest.slices.map((s, i) =>
        i === 0 ? { ...s, amount: s.amount + 1n } : i === 1 ? { ...s, amount: s.amount - 1n } : s
      ),
    });
    expect(splitReconciles(cooked, resolve)).toBe(false);
  });
});

it("throws SharenoteError on malformed accounting input", () => {
  expect(() => parseAccountingTags([["v", "1"]])).toThrow(SharenoteError);
  expect(() => allocateSplit(100n, [])).toThrow(SharenoteError);
});
