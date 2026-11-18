// SNP-01 §Event ids (P3 R1 PAR-01/02): every case of test/fixtures/vectors/snp01-events.json (a byte copy of snps
// vectors/, its SHA-256 in MANIFEST) read through the package source — the event as JSON.parse reads its text, its
// serialization, id and verdict — plus this SDK's attacks on the serialization and on verification.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "../src/bytes.js";
import { eventId, serializeEvent, signEvent, verifyEvent } from "../src/nostr.js";
import { NOW, SK, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const CASES = vector("snp01-events.json").cases as Any[];

describe("snp01-events.json", () => {
  it("has the 15 event_id cases", () => {
    expect(CASES.length).toBe(15);
    expect(CASES.every((c) => c.kind === "event_id")).toBe(true);
  });

  it.each(CASES.map((c) => [c.case, c]))("%s", (_name, c) => {
    const e = JSON.parse(c.event_json);
    expect(serializeEvent(e)).toBe(c.expect.serialized);
    expect(eventId(e)).toBe(c.expect.id);
    expect(verifyEvent(e)).toBe(c.expect.valid);
  });
});

describe("attack: NIP-01 serialization (SNP-01 §Event ids)", () => {
  const tmpl = (content: string, tags: string[][] = []) => ({ kind: 1, created_at: NOW, tags, content });

  it("every character below U+0020 is a short escape or \\u00XX lowercase; U+007F, U+2028/9, HTML and non-ASCII verbatim", () => {
    for (let c = 0; c < 0x20; c++) {
      const s = serializeEvent({ ...tmpl(String.fromCharCode(c)), pubkey: "" });
      const short: Record<number, string> = { 8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r" };
      expect(s).toContain(`"${short[c] ?? `\\u00${c.toString(16).padStart(2, "0")}`}"]`);
    }
    for (const v of ["\u007f", " ", " ", "<&>/", "é漢🙂"]) expect(serializeEvent({ ...tmpl(v), pubkey: "" })).toContain(`"${v}"]`);
  });

  it("an unpaired surrogate reads as U+FFFD in content, tag values and pubkey; a pair stays the character", () => {
    for (const lone of ["\ud800", "\udfff", "a\ud83d", "\ude00b"]) {
      const e = { ...tmpl(lone, [["t", lone]]), pubkey: lone };
      const want = lone.replace(/[\ud800-\udfff]/g, "�");
      expect(serializeEvent(e)).toBe(JSON.stringify([0, want, NOW, 1, [["t", want]], want]));
      expect(() => eventId(e)).not.toThrow();
    }
    expect(serializeEvent({ ...tmpl("\ud83d\ude00"), pubkey: "" })).toContain('"\ud83d\ude00"]'); // a pair: the character, verbatim
  });

  it("an event signed over the lone surrogate kept escaped does not verify, one signed over U+FFFD does", () => {
    const good = signEvent(tmpl("x�y"), sk(SK.ALICE));
    expect(verifyEvent({ ...good, content: "x\ud800y" })).toBe(true); // read as U+FFFD: the same id
    const escaped = `[0,"${good.pubkey}",${NOW},1,[],"x\\ud800y"]`;
    expect(verifyEvent({ ...good, content: "x\ud800y", id: sha256Hex(escaped) })).toBe(false);
  });

  it("an id over a control written verbatim (another SDK's serialization) is a forgery here", () => {
    const e = signEvent(tmpl("a\u0001b"), sk(SK.ALICE));
    const verbatim = sha256Hex(`[0,"${e.pubkey}",${NOW},1,[],"a\u0001b"]`);
    expect(verbatim).not.toBe(e.id);
    expect(verifyEvent({ ...e, id: verbatim })).toBe(false);
  });

  it("verifying never raises: any shape, any field, any signature", () => {
    const e = signEvent(tmpl("hi"), sk(SK.ALICE));
    const weird: unknown[] = [
      null,
      undefined,
      42,
      "event",
      [],
      { ...e, tags: "x" },
      { ...e, tags: [[]] },
      { ...e, tags: [[1]] },
      { ...e, pubkey: "00".repeat(32) }, // not on the curve
      { ...e, pubkey: "ff".repeat(32) }, // past the field
      { ...e, sig: "ff".repeat(64) },
      { ...e, sig: "zz".repeat(64) },
      { ...e, created_at: 2 ** 53 },
      { ...e, created_at: 1.5 },
      { ...e, kind: -1 },
      Object.defineProperty({ ...e }, "content", {
        get() {
          throw new Error("boom");
        },
        enumerable: true,
      }),
    ];
    for (const w of weird) expect(() => verifyEvent(w)).not.toThrow();
    for (const w of weird) expect(verifyEvent(w)).toBe(false);
  });

  it("property: sign then verify round-trips over any string, lone surrogates included", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary" }), fc.string({ unit: "binary" }), (content, tag) => {
        const e = signEvent(tmpl(content, [["t", tag]]), sk(SK.BOB));
        expect(verifyEvent(e)).toBe(true);
        expect(verifyEvent(JSON.parse(JSON.stringify(e)))).toBe(true);
      }),
      { numRuns: 100 },
    );
  });
});
