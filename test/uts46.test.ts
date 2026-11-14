import { TABLE } from "../src/uts46/table.js";
import { Status, UNICODE_VERSION, hostToASCII, idna2008Excluded, lookup } from "../src/uts46/index.js";
import { serializeOrigin } from "../src/snp09/index.js";
// @ts-expect-error -- a plain .mjs script without types
import { generate } from "../scripts/gen-uts46-table.mjs";

const l63 = "a".repeat(63);
const at253 = [l63, l63, l63, "a".repeat(61)].join(".");

describe("uts46: hosts as SNP-09 pins them", () => {
  it.each([
    ["api.example", "api.example"],
    ["API.Example", "api.example"],
    ["bücher.example", "xn--bcher-kva.example"],
    ["BÜCHER.example", "xn--bcher-kva.example"],
    ["xn--bcher-kva.example", "xn--bcher-kva.example"],
    ["XN--BCHER-KVA.example", "xn--bcher-kva.example"],
    ["faß.de", "xn--fa-hia.de"], // non-transitional: ß is kept
    ["a．example", "a.example"], // a full stop that maps to "."
    ["אב.example", "xn--4dbc.example"],
    ["a·b.example", "xn--ab-0ea.example"], // CONTEXTO rules are not part of the processing
    ["例え.テスト", "xn--r8jz45g.xn--zckzah"],
    ["a\u1E9Eb.example", "assb.example"], // Unicode 15.0 maps U+1E9E to "ss" (15.1 and later: to ß)
    [`${l63}.example`, `${l63}.example`],
    [at253, at253],
  ])("accepts %s", (host, want) => {
    expect(hostToASCII(host)).toBe(want);
  });

  it.each([
    ["under_score.example", "UseSTD3ASCIIRules"],
    ["-lead.example", "CheckHyphens: leading hyphen"],
    ["trail-.example", "CheckHyphens: trailing hyphen"],
    ["ab--cd.example", "CheckHyphens: hyphens in positions 3 and 4"],
    ["☃.example", "IDNA2008: U+2603 is NV8"],
    ["xn--n3h.example", "IDNA2008: the A-label of U+2603"],
    ["᧚.example", "IDNA2008: U+19DA is XV8"],
    ["a..b", "VerifyDnsLength: empty label"],
    [".example", "VerifyDnsLength: empty first label"],
    ["api.example.", "VerifyDnsLength: the root label is empty"],
    ["a.example..", "VerifyDnsLength: empty labels at the end"],
    ["", "VerifyDnsLength: empty name"],
    [`${l63}a.example`, "VerifyDnsLength: a 64-octet label"],
    [`${at253}a`, "VerifyDnsLength: 254 octets"],
    ["xn--zz.example", "invalid Punycode"],
    ["xn--.example", "empty Punycode"],
    ["xn--abc-.example", "Punycode decoding to ASCII only"],
    ["xn--ü.example", "an xn-- label with non-ASCII"],
    ["xn--wca.example", "an xn-- label of a mapped code point (U+00DC)"],
    ["xn--jm6c.example", "an xn-- label of a mapped code point (U+FB01)"],
    ["a‍b.example", "CheckJoiners"],
    ["0a.א", "CheckBidi: an LTR label starting with a digit in a Bidi domain name"],
    ["́a.example", "a leading combining mark"],
    ["a b.example", "UseSTD3ASCIIRules: space"],
    ["\u{2EBF0}.example", "U+2EBF0 is assigned in Unicode 15.1, after the pinned 15.0"],
    ["xn--8g0n.example", "the A-label of U+2EBF0 (15.1)"],
    ["\u{105C0}.example", "U+105C0 is assigned in Unicode 16.0"],
    ["xn--4u8c.example", "the A-label of U+105C0 (16.0)"],
    ["xn--ab-54s.example", "an xn-- label of a mapped code point (U+1E9E)"],
    ["a\uFFFDb.example", "U+FFFD is disallowed"],
    ["a\uD800b.example", "a lone surrogate"],
  ])("refuses %s (%s)", (host) => {
    expect(hostToASCII(host)).toBeUndefined();
  });

  it("origins: refused hosts have no origin; IP literals are not payable", () => {
    for (const h of ["under_score.example", "-lead.example", "ab--cd.example", "☃.example", "xn--n3h.example", "a..b", "api.example.", `${l63}a.example`]) {
      expect(() => serializeOrigin(`https://${h}/`)).toThrow(TypeError);
    }
    expect(() => serializeOrigin("https://[2001:DB8::1]:443/")).toThrow(TypeError);
    expect(() => serializeOrigin("https://127.0.0.1:8080/x")).toThrow(TypeError);
    expect(serializeOrigin("https://ПРИМЕР.рф:8443")).toBe("https://xn--e1afmkfd.xn--p1ai:8443");
  });

  it("table: Unicode 15.0.0, sorted, with the pinned statuses", () => {
    expect(UNICODE_VERSION).toBe("15.0.0");
    const want: [number, Status][] = [
      [0x61, Status.Valid], [0x30, Status.Valid], [0x2d, Status.Valid], [0xb7, Status.Valid], [0xfc, Status.Valid], [0x5d0, Status.Valid],
      [0xdf, Status.Valid], [0x3c2, Status.Valid], [0x200c, Status.Valid], [0x200d, Status.Valid], // deviations, kept
      [0x2603, Status.Excluded], [0x19da, Status.Excluded], [0x2600, Status.Excluded], [0x2613, Status.Excluded],
      [0x41, Status.Mapped], [0x1e9e, Status.Mapped], [0xfb01, Status.Mapped], [0xff0e, Status.Mapped],
      [0xad, Status.Ignored], [0xfe0f, Status.Ignored],
      [0x5f, Status.Disallowed], [0x20, Status.Disallowed], [0x2f, Status.Disallowed], [0xa0, Status.Disallowed], [0x2474, Status.Disallowed],
      [0xfffd, Status.Disallowed], [0x2ebf0, Status.Disallowed], [0x105c0, Status.Disallowed], [0x10ffff, Status.Disallowed],
    ];
    for (const [cp, st] of want) expect([cp, lookup(cp).status]).toEqual([cp, st]);
    expect(lookup(0x1e9e).mapping).toBe("ss");
    expect(idna2008Excluded(0x2603)).toBe(true);
    expect(idna2008Excluded(0x61)).toBe(false);
    for (let i = 1; i < TABLE.length; i++) {
      expect(TABLE[i]![0]).toBeGreaterThan(TABLE[i - 1]![1]);
      expect(TABLE[i]![0]).toBeLessThanOrEqual(TABLE[i]![1]);
    }
  });

  it("the generator merges ranges, maps statuses and refuses other files", () => {
    const out: string = generate(
      [
        "# Version: 99.0.0",
        "0000..002C    ; disallowed_STD3_valid                  # controls..comma",
        "002D..002E    ; valid                                  # hyphen..full stop",
        "0030..0039    ; valid                                  # digits",
        "0041          ; mapped                 ; 0061          # A",
        "00A0          ; disallowed_STD3_mapped ; 0020          # no-break space",
        "00AD          ; ignored                                # soft hyphen",
        "00DF          ; deviation              ; 0073 0073     # sharp s",
        "00E0          ; valid                                  # a grave",
        "19DA          ; valid                  ;      ; XV8    # new tai lue tham digit one",
        "2600..2613    ; valid                  ;      ; NV8    # suns",
        "2614..2615    ; valid                  ;      ; NV8    # umbrellas",
        "1F100         ; disallowed                             # digit zero full stop",
        "1F101         ; mapped                 ; 0030 002C     # digit zero comma",
      ].join("\n"),
    );
    expect(out).toContain('UNICODE_VERSION = "99.0.0"');
    expect(out).toContain(
      '  [0x002D, 0x002E, 1],\n  [0x0030, 0x0039, 1],\n  [0x0041, 0x0041, 3, "a"],\n  [0x00AD, 0x00AD, 4],\n' +
        '  [0x00DF, 0x00E0, 1],\n  [0x19DA, 0x19DA, 2],\n  [0x2600, 0x2615, 2],\n  [0x1F101, 0x1F101, 3, "0,"],\n];',
    );
    for (const bad of ["not a table\n", "# Version: 1\n0041 ; mapped\n", "# Version: 1\n0041 ; odd\n",
      "# Version: 1\n0042 ; valid\n0041 ; valid\n", "# Version: 1\nZZ ; valid\n"]) {
      expect(() => generate(bad)).toThrow();
    }
  });
});
