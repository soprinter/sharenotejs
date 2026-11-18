// SNP-01 §Event ids and §Reading an event (P3 R1 PAR-01/02, P3 R2 P3F2-1): every case of
// test/fixtures/vectors/snp01-events.json (a byte copy of snps vectors/, its SHA-256 in MANIFEST) read through the
// package source — the event as readEvent reads its text, its serialization, id and verdict, or the reading refused —
// plus this SDK's attacks on the reading, the serialization and on verification.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { fromHex, sha256Hex } from "../src/bytes.js";
import { eventId, readEvent, readPlaintext, serializeEvent, signEvent, verifyEvent } from "../src/nostr.js";
import { NOW, SK, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const CASES = vector("snp01-events.json").cases as Any[];

describe("snp01-events.json", () => {
  it("has the 15 event_id, 76 event_read, 17 event_verify and 16 plaintext_read cases", () => {
    expect(CASES.filter((c) => c.kind === "event_id").length).toBe(15);
    expect(CASES.filter((c) => c.kind === "event_read").length).toBe(76);
    expect(CASES.filter((c) => c.kind === "event_read" && c.event_hex !== undefined).length).toBe(7);
    expect(CASES.filter((c) => c.kind === "event_verify").length).toBe(17);
    expect(CASES.filter((c) => c.kind === "plaintext_read").length).toBe(16);
    expect(CASES.length).toBe(124);
  });

  it.each(CASES.map((c) => [c.case, c]))("%s", (_name, c) => {
    if (c.kind === "event_verify") {
      // the object itself, keys and types strict (P3F3-4)
      expect({ valid: verifyEvent(c.event_object) }).toEqual(c.expect);
      return;
    }
    // the text, or the bytes of event_hex (that may not be UTF-8: malformed, never U+FFFD); a seal or rumor plaintext
    // (plaintext_read) also refuses U+FFFD in any string, before the created_at bound (P3F4-10)
    const r = (c.kind === "plaintext_read" ? readPlaintext : readEvent)(c.event_hex !== undefined ? fromHex(c.event_hex) : c.event_json);
    if (c.kind === "event_id") {
      expect(r.ok).toBe(true);
      const e = { id: "", sig: "", ...(r as Any).event };
      expect(serializeEvent(e)).toBe(c.expect.serialized);
      expect(eventId(e)).toBe(c.expect.id);
      expect(verifyEvent(e)).toBe(c.expect.valid);
      return;
    }
    if (!r.ok) {
      expect({ read: r.error }).toEqual(c.expect);
      return;
    }
    const e = { id: "", sig: "", ...r.event };
    expect({ read: "ok", id: eventId(e), content: e.content, valid: verifyEvent(e) }).toEqual(c.expect);
  });
});

describe("attack: reading an event (SNP-01 §Reading an event)", () => {
  const good = signEvent({ kind: 1, created_at: NOW, tags: [["t", "x"]], content: "hi" }, sk(SK.ALICE));
  const text = JSON.stringify(good);
  const swap = (from: string, to: string) => text.replace(from, to);

  it("JSON.parse would read these as the event; readEvent refuses every one (no equivocation across SDKs)", () => {
    const forms = [
      text.slice(0, -1) + `,"content":"other"}`, // a duplicate key: JSON.parse keeps the last
      text.slice(0, -1) + `,"Content":"other"}`, // a case variant: another SDK might fold it
      swap(`"kind":1`, `"kind":1.0`),
      swap(`"kind":1`, `"kind":1e0`),
      swap(`"created_at":${NOW}`, `"created_at":${NOW}.0`),
      swap(`"created_at":${NOW}`, `"created_at":0${NOW}`),
      swap(good.sig, good.sig.toUpperCase()),
      text + " {}",
    ];
    for (const f of forms) expect(readEvent(f), f.slice(-60)).toEqual({ ok: false, error: "malformed" });
  });

  it("created_at past 2^53 − 1 is decided on the literal (no id), even where a double would round it into range", () => {
    for (const lit of ["9007199254740992", "9007199254740993", "18446744073709551615", "18446744073709551616", "1" + "0".repeat(30)]) {
      const r = readEvent(swap(`"created_at":${NOW}`, `"created_at":${lit}`));
      expect(r.ok, lit).toBe(false);
      expect((r as Any).error).toBe("created-at-range");
    }
    expect(readEvent(swap(`"created_at":${NOW}`, `"created_at":9007199254740991`)).ok).toBe(true);
    // malformed wins over the range
    expect(readEvent(swap(`"created_at":${NOW}`, `"created_at":9007199254740992`).replace(`"kind":1`, `"kind":1.0`))).toEqual({ ok: false, error: "malformed" });
  });

  it("an empty tag [] is a tag: read, hashed, and verifies when signed over it (P3R2-ATT-03)", () => {
    const e = signEvent({ kind: 31725, created_at: NOW, tags: [[], ["d", "x"], []], content: "" }, sk(SK.ALICE));
    expect(verifyEvent(e)).toBe(true);
    const r = readEvent(JSON.stringify(e));
    expect(r.ok && r.event.tags).toEqual([[], ["d", "x"], []]);
    expect(verifyEvent({ ...e, tags: [["d", "x"]] })).toBe(false); // dropping it changes the id
  });

  it("nesting past 64 levels is refused without exhausting the stack", () => {
    const deep = swap(`"tags":[["t","x"]]`, `"tags":${"[".repeat(100000)}${"]".repeat(100000)}`);
    expect(deep).not.toBe(text);
    expect(readEvent(deep)).toEqual({ ok: false, error: "malformed" });
  });

  it("property: readEvent(JSON.stringify(signed)) is the event, for any content and tag", () => {
    fc.assert(
      fc.property(fc.string(), fc.string(), (content, tag) => {
        const e = signEvent({ kind: 1, created_at: NOW, tags: [["t", tag]], content }, sk(SK.BOB));
        const r = readEvent(JSON.stringify(e));
        expect(r.ok).toBe(true);
        expect(verifyEvent({ id: "", sig: "", ...(r as Any).event })).toBe(true);
      }),
      { numRuns: 100 },
    );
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

  it("an object holding a lone surrogate never verifies (not UTF-8, P3F3-4), whatever id it carries", () => {
    const good = signEvent(tmpl("x�y"), sk(SK.ALICE));
    expect(verifyEvent(good)).toBe(true);
    expect(verifyEvent({ ...good, content: "x\ud800y" })).toBe(false); // no replacement on an object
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
