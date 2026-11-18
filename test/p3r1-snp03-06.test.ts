// P3 R1 rules of SNP-03 to SNP-06 attacked from this SDK's side: forged and replayed inputs, the boundary of every
// new bound (±1), non-canonical numbers and unknown fields. The vectors (p3-vectors.test.ts) hold the cross-SDK
// outcomes; these hold what only a JS reader can get wrong (strings, bigint edges, prototype keys).
import { signEvent } from "../src/nostr.js";
import * as snp03 from "../src/snp03/index.js";
import * as snp04 from "../src/snp04/index.js";
import * as snp05 from "../src/snp05/index.js";
import * as snp06 from "../src/snp06/index.js";
import { NOW, SK, sk, vector } from "./helpers.js";

// ---------------------------------------------------------------------------------------------- SNP-03

const BASE: string = vector("snp03-nsp.json").cases[0].event.content;
const nsp = (o: Record<string, unknown>) => {
  const r = snp03.parseNsp(signEvent(snp03.nspContentTemplate("main", JSON.stringify(o), NOW), sk(SK.SERVICE)));
  if (!r.ok) throw new Error(r.reason);
  return r.value;
};
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const edited = (f: (o: any) => void) => {
  const o = JSON.parse(BASE);
  f(o);
  return nsp(o);
};
const caps = (n: number) => Array.from({ length: n }, (_, i) => `snp07.c${i}`);

describe("snp03 P3 R1: capabilities, price bound, unknown top-level keys, reason codes", () => {
  it("a required list of 32 known names is usable, 33 never — even when the reader knows every one", () => {
    const r = { ...snp03.defaultReader(), capabilities: caps(40) };
    const at = (n: number) => snp03.usable(edited((o) => (o.groups[0].required_capabilities = caps(n))), "scrypt-main", r);
    expect(at(snp03.MAX_CAPABILITIES).ok).toBe(true);
    expect(at(snp03.MAX_CAPABILITIES + 1)).toEqual({ ok: false, reason: "capability", detail: "33 names, more than 32" });
    const top = edited((o) => (o.required_capabilities = caps(33)));
    expect(snp03.usableGroups(top, r)).toEqual([]);
  });

  it("the capability grammar: a feature of 32 characters (1 + 31) is one, 33 not; case, padding and look-alikes refused", () => {
    expect(snp03.isCapability(`snp99.a${"b".repeat(31)}`)).toBe(true);
    expect(snp03.isCapability(`snp99.a${"b".repeat(32)}`)).toBe(false);
    for (const s of ["SNP07.x", "snp07.X", " snp07.x", "snp07.x ", "snp07.x\n", "snp7.x", "snp07.", "snp07.-x", "snp07.1x", "snp07.x_y", "snp07..x", "﻿snp07.x", "snp07.x​", "snp０7.x", "__proto__", "constructor", ""])
      expect(snp03.isCapability(s), JSON.stringify(s)).toBe(false);
  });

  it("a name outside the grammar is unknown even when a (forged) reader lists it", () => {
    for (const bad of ["SNP07.x", "snp07.x ", "constructor", "__proto__"]) {
      const r = { ...snp03.defaultReader(), capabilities: [bad] };
      const n = edited((o) => (o.required_capabilities = [bad]));
      expect(snp03.usable(n, "scrypt-main", r), bad).toEqual({ ok: false, reason: "capability", detail: bad });
    }
  });

  it("an hourly price of 2^64 − 1 msat is usable, 2^64 is not (price); 40 digits neither", () => {
    const priced = (v: string) => snp03.usable(edited((o) => (o.groups[0].service.hourly.price.value = v)), "scrypt-main", snp03.defaultReader());
    const most = priced("18446744073709551615");
    expect(most.ok && most.value.price?.value).toBe(snp03.MAX_HOURLY_PRICE_MSAT);
    expect(priced("18446744073709551616")).toEqual({ ok: false, reason: "price" });
    expect(priced("9".repeat(40))).toEqual({ ok: false, reason: "price" });
    expect(priced("1").ok).toBe(true);
  });

  it("a number string is exactly one JSON number token: two tokens, padding or trailing JSON make the group malformed", () => {
    const ppm = (v: unknown) => snp03.usableGroups(edited((o) => (o.groups[1].service.fees[0].ppm_fee.ppm = v)));
    for (const s of ["12 34", "5000,1", "5000]", "5000}", " 5000", "5000 ", "5000\t", "5000\u0000", "0x10", "+5000", "5_000", "Infinity", "NaN", ""]) expect(ppm(s), JSON.stringify(s)).toEqual(["scrypt-main"]);
    expect(ppm("5000")).toEqual(["scrypt-main", "other"]);
    expect(ppm("5e3")).toEqual(["scrypt-main", "other"]); // one token, integral: protojson reads it
    const minHours = (v: unknown) => snp03.usableGroups(edited((o) => (o.groups[0].service.hourly.min_hours = v)));
    expect(minHours("24 1")).toEqual(["other"]);
    expect(minHours("24")).toEqual(["scrypt-main", "other"]);
  });

  it("unknown top-level keys are kept sorted by key, never break the version, never change auto-accept", () => {
    const old = nsp(JSON.parse(BASE));
    for (const v of [{}, [1, 2], "x", null, { groups: [] }, { required_capabilities: ["snp07.client-tree"] }]) {
      const n = edited((o) => {
        o.zz = v;
        o.__proto__x = 1;
        o.requiredCapabilities = ["snp07.x"]; // a lowerCamel name is an unknown, not the field
      });
      expect(n.unknowns.map((u) => u.path)).toEqual(["__proto__x", "requiredCapabilities", "zz"]);
      expect(snp03.usableGroups(n)).toEqual(["scrypt-main", "other"]);
      expect(snp03.autoAccept(old, n, "scrypt-main")).toBeUndefined();
    }
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });

  it("a fee script refused names its sharenote.types.v1 error code as the detail", () => {
    const p2sh = edited((o) => (o.groups[1].service.fees[0].ppm_fee.script = "qRQAAAAAAAAAAAAAAAAAAAAAAAAAAIc="));
    const u = snp03.usable(p2sh, "other", snp03.defaultReader());
    expect(u.ok).toBe(false);
    if (!u.ok) {
      expect(u.reason).toBe("fee-script");
      expect(u.detail).toBe("payout_script"); // types ErrorCode, as the reference names it
    }
  });

  it("every reason code has its sentence; codes are kebab-case and distinct", () => {
    for (const table of [snp03.UNUSABLE_TEXT, snp03.ASK_TEXT])
      for (const [code, text] of Object.entries(table)) {
        expect(code).toMatch(/^[a-z]+(?:-[a-z]+)*$/);
        expect(text.length).toBeGreaterThan(0);
      }
    expect(Object.keys(snp03.UNUSABLE_TEXT)).toContain("group-id-taken");
  });

  it("min: an amount of 0 or less is nothing to pay, whatever the min", () => {
    const pay = { d: "lightning", pay: [], relays: [], min: { amount: 1n, unit: "msat" } } as unknown as snp03.Pay;
    expect(snp03.minDue(pay, 0n, "msat")).toBe("none");
    expect(snp03.minDue(pay, -1n, "msat")).toBe("none");
    expect(snp03.minDue(pay, 1n, "msat")).toBe("pay");
    expect(snp03.minDue({ ...pay, min: undefined } as unknown as snp03.Pay, 0n, "msat")).toBe("none");
  });
});
