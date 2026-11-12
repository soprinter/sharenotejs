import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  buildTelemetryTags,
  parseTelemetryTags,
  createTelemetry,
  createTelemetryUnit,
  effectiveTotalRate,
  validateTelemetryEvent,
  type Tags,
} from "../src/index";
import { loadVector } from "./load-vector";

describe("telemetry (kind 20500, SNP-04)", () => {
  it("is kind 20500", () => {
    expect(SharenoteKind.Telemetry).toBe(20500);
  });

  describe("buildTelemetryTags", () => {
    it("emits v/g and a self-describing rate total + unit", () => {
      const tags = buildTelemetryTags(
        createTelemetry({
          algorithm: "sha256d",
          total: { rate: "480000000000", msn: "34z10", unknown: {} },
          units: [
            createTelemetryUnit({ id: "unit-01", rate: "240000000000", msn: "34z12", n: "1842", rej: "3", last: "1743638400", ua: "prover/2.0.0" }),
          ],
        })
      );
      expect(tags).toContainEqual(["v", "1"]);
      expect(tags).toContainEqual(["g", "sha256d"]);
      expect(tags).toContainEqual(["rate", "480000000000", "msn:34z10"]);
      expect(tags.find((t) => t[0] === "unit")).toEqual([
        "unit", "unit-01", "rate:240000000000", "msn:34z12", "n:1842", "rej:3", "last:1743638400", "ua:prover/2.0.0",
      ]);
    });

    it("omits a zero rej: sub-field and lowercases msn", () => {
      const tags = buildTelemetryTags(
        createTelemetry({ algorithm: "sha256d", units: [createTelemetryUnit({ id: "u", rate: "5", rej: "0", msn: "34Z08" })] })
      );
      const unit = tags.find((t) => t[0] === "unit")!;
      expect(unit.some((f) => f.startsWith("rej:"))).toBe(false);
      expect(unit).toContain("msn:34z08");
    });

    it("throws without an algorithm, without any rate/unit, or with a blank unit id", () => {
      expect(() => buildTelemetryTags(createTelemetry({ units: [createTelemetryUnit({ id: "u", rate: "1" })] }))).toThrow(SharenoteError);
      expect(() => buildTelemetryTags(createTelemetry({ algorithm: "sha256d" }))).toThrow(SharenoteError);
      expect(() => buildTelemetryTags(createTelemetry({ algorithm: "sha256d", units: [createTelemetryUnit({ id: "  ", rate: "1" })] }))).toThrow(SharenoteError);
    });
  });

  describe("parseTelemetryTags", () => {
    it("splits sub-fields on the FIRST colon (ua may contain ':') and ignores unknowns", () => {
      const t = parseTelemetryTags([
        ["v", "1"], ["g", "sha256d"],
        ["unit", "unit-x", "rate:5", "temp:71", "fanrpm:3000", "ua:prover/2.0.0+exp:beta"],
        ["futuretag", "ignored"],
      ]);
      expect(t.units).toHaveLength(1);
      expect(t.units[0].rate).toBe("5");
      expect(t.units[0].ua).toBe("prover/2.0.0+exp:beta");
      expect(t.units[0].unknown).toEqual({ temp: "71", fanrpm: "3000" });
    });

    it("keeps the FIRST on a duplicate prefix and drops a no-colon element", () => {
      const t = parseTelemetryTags([["v", "1"], ["g", "sha256d"], ["unit", "u", "rate:1", "rate:2", "nocolon"]]);
      expect(t.units[0].rate).toBe("1");
    });

    it("drops a unit with an empty id and keeps the first total", () => {
      const t = parseTelemetryTags([
        ["v", "1"], ["g", "sha256d"],
        ["rate", "100", "msn:10z00"], ["rate", "999"],
        ["unit", "", "rate:1"],
      ]);
      expect(t.total?.rate).toBe("100");
      expect(t.units).toHaveLength(0);
    });
  });

  it("derives the effective total by summing unit rates when no rate total is present", () => {
    const t = parseTelemetryTags([
      ["v", "1"], ["g", "sha256d"],
      ["unit", "a", "rate:240000000000"], ["unit", "b", "rate:240000000000"],
    ]);
    expect(effectiveTotalRate(t)).toBe(480000000000n);
  });

  describe("validateTelemetryEvent (T3/T5)", () => {
    const base: Tags = [["v", "1"], ["g", "sha256d"], ["unit", "u", "rate:1"]];
    it("accepts a well-formed gauge and rejects shape violations", () => {
      expect(() => validateTelemetryEvent("", base)).not.toThrow();
      expect(() => validateTelemetryEvent("not-empty", base)).toThrow(SharenoteError);
      expect(() => validateTelemetryEvent("", [["g", "sha256d"], ["unit", "u", "rate:1"]])).toThrow(/one v/);
      expect(() => validateTelemetryEvent("", [["v", "1"], ["v", "1"], ["g", "sha256d"], ["unit", "u", "rate:1"]])).toThrow(/one v/);
      expect(() => validateTelemetryEvent("", [["v", "1"], ["g", "sha256d"]])).toThrow(/at least one/);
      expect(() => validateTelemetryEvent("", [["v", "1"], ["g", "sha256d"], ["unit", "", "rate:1"]])).toThrow(/element 1/);
      expect(() => validateTelemetryEvent("", [["v", "1"], ["g", "sha256d"], ["unit", "u", "n:5"]])).toThrow(/rate:/);
    });
  });
});

describe("telemetry-20500.json conformance", () => {
  interface Vector {
    event: { kind: number; content: string; tags: Tags };
    expect: {
      v: string; g: string; has_total: boolean; total_rate: string; total_msn: string;
      units: Array<{ id: string; rate: string; msn: string; n: string; rej: string; last: string; ua: string }>;
      effective_total_rate: string; unit_rate_sum: string; rej_omitted_is_zero: boolean;
    };
    tolerance: { tags: Tags; expect_units: Array<{ id: string; rate: string; ua: string; unknown: Record<string, string> }> };
  }
  const { data: v, canonicalMatches } = loadVector<Vector>("telemetry-20500.json");

  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  it("parses the golden gauge: v/g, total, per-unit table, omitted-rej→0", () => {
    const t = parseTelemetryTags(v.event.tags);
    expect(t.version).toBe(v.expect.v);
    expect(t.algorithm).toBe(v.expect.g);
    expect(t.total).not.toBeNull();
    expect(t.total!.rate).toBe(v.expect.total_rate);
    expect(t.total!.msn).toBe(v.expect.total_msn);

    expect(t.units).toHaveLength(v.expect.units.length);
    v.expect.units.forEach((e, i) => {
      const u = t.units[i];
      expect(u.id).toBe(e.id);
      expect(u.rate).toBe(e.rate);
      expect(u.msn).toBe(e.msn);
      expect(u.n).toBe(e.n);
      expect(u.rej).toBe(e.rej); // unit-02 rej was omitted → ""
      expect(u.last).toBe(e.last);
      expect(u.ua).toBe(e.ua);
    });

    // rej omitted reads back as 0.
    expect(t.units[1].rej === "" ? 0 : Number(t.units[1].rej)).toBe(0);
    // Effective total equals both the declared total and the unit-rate sum.
    expect(effectiveTotalRate(t).toString()).toBe(v.expect.effective_total_rate);
  });

  it("ignores unknown sub-fields and an unknown top-level tag (tolerance case)", () => {
    const t = parseTelemetryTags(v.tolerance.tags);
    expect(t.units).toHaveLength(v.tolerance.expect_units.length);
    const e = v.tolerance.expect_units[0];
    const u = t.units[0];
    expect(u.id).toBe(e.id);
    expect(u.rate).toBe(e.rate);
    expect(u.ua).toBe(e.ua); // ua: value may itself contain a colon
    expect(u.unknown).toEqual(e.unknown);
  });
});
