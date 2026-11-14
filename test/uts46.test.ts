import { IDNA2008_EXCLUDED } from "../src/uts46/idna2008.js";
import { UNICODE_VERSION, hostToASCII, idna2008Excluded } from "../src/uts46/index.js";
import { serializeOrigin } from "../src/snp09/index.js";
// @ts-expect-error -- a plain .mjs script without types
import { generate } from "../scripts/gen-idna2008.mjs";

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
  ])("refuses %s (%s)", (host) => {
    expect(hostToASCII(host)).toBeUndefined();
  });

  it("origins: refused hosts have no origin; IPs skip IDNA", () => {
    for (const h of ["under_score.example", "-lead.example", "ab--cd.example", "☃.example", "xn--n3h.example", "a..b", "api.example.", `${l63}a.example`]) {
      expect(() => serializeOrigin(`https://${h}/`)).toThrow(TypeError);
    }
    expect(serializeOrigin("https://[2001:DB8::1]:443/")).toBe("https://[2001:db8::1]");
    expect(serializeOrigin("http://127.0.0.1:8080/x")).toBe("http://127.0.0.1:8080");
    expect(serializeOrigin("https://ПРИМЕР.рф:8443")).toBe("https://xn--e1afmkfd.xn--p1ai:8443");
  });

  it("NV8/XV8 table: version 18.0.0, sorted and merged", () => {
    expect(UNICODE_VERSION).toBe("18.0.0");
    for (const cp of [0x2603, 0x19da, 0x5f, 0x20, 0x2600, 0x2613]) expect(idna2008Excluded(cp)).toBe(true);
    for (const cp of [0x61, 0x7a, 0x30, 0x2d, 0xb7, 0xfc, 0x5d0, 0x10ffff]) expect(idna2008Excluded(cp)).toBe(false);
    for (let i = 2; i < IDNA2008_EXCLUDED.length; i += 2) {
      expect(IDNA2008_EXCLUDED[i]!).toBeGreaterThan(IDNA2008_EXCLUDED[i - 1]! + 1);
      expect(IDNA2008_EXCLUDED[i]!).toBeLessThanOrEqual(IDNA2008_EXCLUDED[i + 1]!);
    }
  });

  it("the generator merges adjacent NV8/XV8 lines and refuses other files", () => {
    const out: string = generate(
      [
        "# Version: 99.0.0",
        "0000..002C    ; valid      ;      ; NV8    # controls..comma",
        "002D..002E    ; valid                      # hyphen..full stop",
        "002F          ; valid      ;      ; NV8    # solidus",
        "0041          ; mapped     ; 0061          # A",
        "19DA          ; valid      ;      ; XV8    # new tai lue tham digit one",
        "2600..2613    ; valid      ;      ; NV8    # suns",
        "2614..2615    ; valid      ;      ; NV8    # umbrellas",
      ].join("\n"),
    );
    expect(out).toContain('UNICODE_VERSION = "99.0.0"');
    expect(out).toContain("  0x0000, 0x002C,\n  0x002F, 0x002F,\n  0x19DA, 0x19DA,\n  0x2600, 0x2615,\n];");
    expect(() => generate("not a table\n")).toThrow();
  });
});
