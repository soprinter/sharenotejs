// P3 R1 rules of SNP-03 to SNP-06 attacked from this SDK's side: forged and replayed inputs, the boundary of every
// new bound (±1), non-canonical numbers and unknown fields. The vectors (p3-vectors.test.ts) hold the cross-SDK
// outcomes; these hold what only a JS reader can get wrong (strings, bigint edges, prototype keys).
import { signEvent } from "../src/nostr.js";
import * as snp03 from "../src/snp03/index.js";
import * as snp04 from "../src/snp04/index.js";
import * as snp05 from "../src/snp05/index.js";
import * as snp06 from "../src/snp06/index.js";
import { type DueAt, NOW, SK, dueLedger, paidZaps, sk, vector } from "./helpers.js";

/** planSettles over a due list alone: an issuer whose wallet sent nothing (P3F8-1). */
const planDue = (due: DueAt[]) => snp05.planSettles(due, [], dueLedger(due));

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
    expect(ppm("5e3")).toEqual(["scrypt-main"]); // P3R2-ATT-05: the string holds exactly a canonical literal, or the group is malformed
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

// ---------------------------------------------------------------------------------------------- SNP-04

describe("snp04 P3 R1: username why, rig names and secrets, pot units", () => {
  const why = (s: string) => {
    const r = snp04.checkUsername(s);
    return r.ok ? r.username.kind : r.why;
  };

  it("a rig name of 64 bytes is one, 65 not; the worker bound is the same", () => {
    expect(why("r".repeat(64))).toBe("rig");
    expect(why("r".repeat(65))).toBe("rig-name");
    expect(why(`rig/${"w".repeat(64)}`)).toBe("rig");
    expect(why(`rig/${"w".repeat(65)}`)).toBe("worker");
  });

  it("rig names are ASCII A-Za-z0-9_- only: look-alikes, zero-width and dotless i refused; a '.' is a pool's user.worker", () => {
    for (const s of ["rig 7", "Kelvin", "rig​7", "rıg", "ﬁ", "é".repeat(30), "rig!", "rig#1"]) expect(why(s), JSON.stringify(s)).toBe("rig-name");
    expect(why("Rig_7-a_b")).toBe("rig");
    expect(why("Rig_7.a-b")).toBe("pool-username");
  });

  it("key-looking text that is not a valid key is refused (key), never read as a rig or NIP-05 name", () => {
    expect(why("npub1notakey")).toBe("key");
    expect(why(`NPUB1${"q".repeat(58)}`)).toBe("key");
    expect(why("0".repeat(64))).toBe("key"); // 64 hex, not on the curve
    expect(why("AB".repeat(32))).toBe("key"); // upper-case hex
    expect(why("0".repeat(63))).toBe("rig"); // 63 hex digits: a rig name
    expect(why("npub1x@example.com")).toBe("key"); // before the NIP-05 row
  });

  it("whitespace at either end (a paste) is its own refusal, inner space is not", () => {
    for (const s of [" alice@example.com", "alice@example.com ", "alice@example.com ", "　rig", "rig "]) expect(why(s), JSON.stringify(s)).toBe("whitespace");
    // P3R2-UX-L01: a pasted newline, tab, CR, VT, FF or NEL is whitespace (checked before forbidden-char)
    for (const s of ["alice@example.com\t", "alice@example.com\n", "\talice", "rig\r", "\u000brig", "rig\u000c", "\u0085rig", "rig\r\n"]) expect(why(s), JSON.stringify(s)).toBe("whitespace");
    // U+001C–U+001F are no White_Space (Python's str.isspace takes them): forbidden-char, as any other control
    for (const s of ["rig\u001c", "\u001frig", "a\nb", "\u200erig"]) expect(why(s), JSON.stringify(s)).toBe("forbidden-char");
    expect(why("rig﻿")).toBe("rig-name"); // U+FEFF is not white space here
  });

  it("ln: addresses are ASCII-lowercased; LN: and other schemes are scheme", () => {
    expect(snp04.parseUsername("ln:Alice@Example.COM")).toEqual({ kind: "ln", name: "alice@example.com", worker: "" });
    for (const s of ["LN:a@b.com", "Ln:a@b.com", "btc:x", "rig:7"]) expect(why(s), s).toBe("scheme");
    for (const s of ["ln:", "ln:alice", "ln:alice@@example.com"]) expect(why(s), s).toBe("ln-address");
  });

  it("the rig secret: exactly the critical !rig option, equal in full; replayed with another value, non-critical or a prefix refused", () => {
    const opts = (pw: string) => snp04.parseOptions(pw, [snp04.OPTION_RIG]) ?? [];
    const AUTH = { code: "rig-auth" };
    const PLAIN = { code: "rig-auth", why: "not-critical" };
    expect(snp04.checkRig(opts("x,!rig=s3cret"), "s3cret")).toBeUndefined();
    for (const pw of ["x", "!rig=wrong", "!rig=", "!rig=s3cre", "!rig=s3cret0", "!rig=S3CRET"]) expect(snp04.checkRig(opts(pw), "s3cret"), pw).toEqual(AUTH);
    // P3R2-UX-L02: written without "!", refused distinctly whatever the value (never compared: it tells nothing of it)
    for (const pw of ["rig=s3cret", "rig=wrong", "rig="]) expect(snp04.checkRig(opts(pw), "s3cret"), pw).toEqual(PLAIN);
    // the first critical rig decides: a guess after a wrong one, or a plain one beside a wrong critical one, never helps
    expect(snp04.checkRig(opts("!rig=wrong,!rig=s3cret"), "s3cret")).toEqual(AUTH);
    expect(snp04.checkRig(opts("!rig=wrong,rig=s3cret"), "s3cret")).toEqual(AUTH);
    expect(snp04.checkRig(opts("rig=s3cret,!rig=wrong"), "s3cret")).toEqual(AUTH);
    expect(snp04.checkRig(opts("rig=x,!rig=s3cret"), "s3cret")).toBeUndefined();
    expect(snp04.checkRig(opts("!rig="), "")).toEqual(AUTH); // no configured secret accepts nothing
    expect(snp04.parseOptions("!rig=s3cret", [])).toBeUndefined(); // a server without rig names: bad-option
  });

  it("the stratum error of a refusal", () => {
    expect(snp04.authorizeError({ code: "bad-username", why: "key" })).toEqual([24, "bad-username: key", null]);
    expect(snp04.authorizeError({ code: "rig-auth" })).toEqual([24, "rig-auth", null]);
    expect(snp04.authorizeError({ code: "nip05-unresolved" })).toEqual([24, "nip05-unresolved", null]);
    expect(snp04.authorizeError({ code: "rig-auth", why: "not-critical" })).toEqual([24, "rig-auth: not-critical", null]);
    expect(snp04.authorizeError({ code: "bad-username" })).toEqual([24, "bad-username", null]);
    // P3R2-UX-L07: what the server cannot name is internal, never a bad username
    for (const e of [new Error("resolver: timeout"), undefined, null, "x", { code: "bogus" }, { code: "bad-username-ish" }]) expect(snp04.authorizeError(e), String(e)).toEqual([24, "internal", null]);
  });

  it("potMsat converts only sat and msat, exactly those names; pays() refuses a pot in any other unit", () => {
    expect(snp04.potMsat("sat", 445n)).toBe(445000n);
    expect(snp04.potMsat("msat", 445n)).toBe(445n);
    expect(snp04.potMsat("sat", 0n)).toBe(0n);
    for (const u of ["SAT", "Sat", "usd", "", "sats", "msat "]) expect(snp04.potMsat(u, 1n), u).toBeUndefined();
    expect(snp04.potMsat("sat", -1n)).toBeUndefined();
    const pot = (unit: string) => ({ pricing: { case: "pot" }, methods: ["lightning"], reward: { amount: 5n, unit } }) as unknown as Parameters<typeof snp04.pays>[0];
    expect(snp04.pays(pot("sat"))).toBe(true);
    expect(snp04.pays(pot("usd"))).toBe(false);
    expect(snp04.pays({ ...pot("sat"), reward: undefined } as unknown as Parameters<typeof snp04.pays>[0])).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05

describe("snp05 P3 R1: payee, final parts, contiguous ranges, ln: payouts", () => {
  const id = (n: number) => n.toString(16).padStart(64, "0");
  const OFFER = "ab".repeat(32);
  const PAYEE = "cd".repeat(32);
  const ISSUER = "e1".repeat(32);
  // periods 1..5, receipt id(k) the final part of period k unless notFinal lists it
  const ledger = (o: { notFinal?: number[]; payee?: string } = {}): snp05.Ledger => ({
    issuer: () => ISSUER,
    serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
    payee: () => o.payee ?? PAYEE,
    allFinal: (s) => !(o.notFinal ?? []).some((p) => p >= s.from && p <= s.to),
    receipt: (r) => {
      const k = parseInt(r, 16);
      return k >= 1 && k <= 5 ? { offer: OFFER, pot: false, period: k, final: true } : undefined;
    },
    owed: (s) => BigInt(s.to - s.from + 1) * 10n,
  });
  const zap = (tags: string[][], amount: bigint, signer = ISSUER, createdAt = 2): snp05.PayoutZap => ({ id: id(createdAt), createdAt, signer, amountMsat: amount, tags: [...tags, ["e", OFFER]] }); // P3F10-5: the offer's e
  // the zap judged after `paid` — an earlier issuer zap per period it settled (P3F6-4: what is paid follows from the zaps)
  const judge1 = (z: snp05.PayoutZap, l: snp05.Ledger, paid: number[] = []) => {
    const earlier = paid.map((p) => zap([["payee", l.payee()], ["settles", id(p), "10"]], 10n, ISSUER, 1));
    const vs = snp05.judgePayouts(paidZaps([...earlier, z]), l);
    const v = vs[vs.length - 1]!;
    return { spans: v.spans, refused: v.refused, error: v.error };
  };
  const verdict = (z: snp05.PayoutZap, l: snp05.Ledger, paid: number[] = []) => {
    const v = judge1(z, l, paid);
    if (v.error) throw v.error;
    return { spans: v.spans, refused: v.refused };
  };

  it("a forged or missing payee tag never pays: another key, two tags, an empty value", () => {
    const settles = ["settles", id(1), "10"];
    expect(verdict(zap([["payee", PAYEE], settles], 10n), ledger()).spans).toHaveLength(1);
    for (const tags of [[settles], [["payee", "ef".repeat(32)], settles], [["payee", PAYEE], ["payee", PAYEE], settles], [["payee", ""], settles], [["payee"], settles]])
      expect(() => verdict(zap(tags, 10n), ledger()), JSON.stringify(tags)).toThrow(snp05.PayeeError);
  });

  it("a range only over final parts: one period without its final part refuses the whole range (tag level, P3F5-4)", () => {
    const range = zap([["payee", PAYEE], ["settles", id(1), "30", id(3)]], 30n);
    expect(verdict(range, ledger())).toEqual({ spans: [{ offer: OFFER, pot: false, from: 1, to: 3 }], refused: [] });
    expect(verdict(range, ledger({ notFinal: [2] }))).toEqual({ spans: [], refused: [{ index: 0, reason: "not-final" }] });
    expect(verdict(range, ledger({ notFinal: [4] })).spans).toHaveLength(1); // outside the range
  });

  it("a replayed payout never pays a period twice, inside a range included", () => {
    const range = zap([["payee", PAYEE], ["settles", id(1), "30", id(3)]], 30n);
    expect(verdict(range, ledger(), [3])).toEqual({ spans: [], refused: [{ index: 0, reason: "already-paid" }] });
    expect(verdict(zap([["payee", PAYEE], ["settles", id(2), "10"]], 10n), ledger(), [2])).toEqual({ spans: [], refused: [{ index: 0, reason: "already-paid" }] });
  });

  it("settles: a 5th element is ignored; a 4th that is not an id is not in form", () => {
    expect(snp05.parseSettles([["settles", id(1), "30", id(3), "junk"]], 30n)).toEqual([{ first: id(1), msat: 30n, last: id(3) }]);
    for (const last of ["", "x", "AB".repeat(32), `${id(3)}0`]) expect(() => snp05.parseSettles([["settles", id(1), "30", last]], 30n), last).toThrow(snp05.SettlesError);
  });

  it("planSettles folds the run with the most periods owed, whole; a gap never sits inside a range (P3R2-COR-01)", () => {
    const owed = (periods: number[]) => periods.map((p) => ({ receipt: id(p + 1), period: p, msat: 1n }));
    const contiguous = planDue(owed(Array.from({ length: 30 }, (_, i) => i)));
    expect(contiguous.tags).toEqual([{ first: id(1), msat: 30n, last: id(30) }]); // one range over all of them
    expect(contiguous.rest).toEqual([]);
    // a gap after the first period: the run of 29 behind it folds, the isolated oldest follows as a single tag
    const gap = planDue(owed([0, ...Array.from({ length: 29 }, (_, i) => i + 2)]));
    expect(gap.tags).toEqual([{ first: id(3), msat: 29n, last: id(31) }, { first: id(1), msat: 1n }]);
    expect(gap.rest).toEqual([]);
    // two runs: the longer folds, the shorter as single tags; the range never spans the gap
    const run = planDue(owed([0, 1, 2, 4, ...Array.from({ length: 26 }, (_, i) => i + 5)]));
    expect(run.tags[0]).toEqual({ first: id(5), msat: 27n, last: id(31) });
    expect(run.tags.slice(1)).toEqual([0, 1, 2].map((p) => ({ first: id(p + 1), msat: 1n })));
    // a tie folds the oldest run
    const later = Array.from({ length: 30 }, (_, i) => i + 40);
    const tie = planDue(owed([...Array.from({ length: 30 }, (_, i) => i), ...later]));
    expect(tie.tags[0]).toEqual({ first: id(1), msat: 30n, last: id(30) });
    expect(tie.tags.slice(1).map((t) => t.first)).toEqual(later.slice(0, snp05.MAX_SETTLES - 1).map((p) => id(p + 1)));
    expect(tie.rest.map((d) => d.period)).toEqual(later.slice(snp05.MAX_SETTLES - 1));
  });

  it("planSettles: a 0-msat period only joins two runs inside a range — never a single tag, a range end, or left over (P3R2-COR-03)", () => {
    const at = (p: number, msat: bigint) => ({ receipt: id(p + 1), period: p, msat });
    const many = Array.from({ length: 30 }, (_, i) => at(i, i === 0 || i === 29 || i === 10 ? 0n : 1n));
    const r = planDue(many);
    expect(r.tags).toEqual([{ first: id(2), msat: 27n, last: id(29) }]); // trimmed to ends owed something; 10 inside
    expect(r.rest).toEqual([]);
    expect(planDue([at(0, 0n), at(1, 5n), at(2, 0n)])).toEqual({ tags: [{ first: id(2), msat: 5n }], rest: [] });
    expect(planDue([at(0, 0n), at(1, 0n)])).toEqual({ tags: [], rest: [] }); // nothing owed: no error (P3F9-5)
    expect(() => planDue([at(0, -1n), at(1, 5n)])).toThrow(snp05.SettlesError);
  });

  it("judgePayouts: a 0-msat single tag, a range end owed nothing, or a range of one period never pays (COR-03, COR-06)", () => {
    const l = { ...ledger(), owed: (s: snp05.Span) => (s.from === s.to && (s.from === 1 || s.from === 3) ? 0n : BigInt(s.to - s.from + 1) * 10n) };
    expect(() => verdict(zap([["payee", PAYEE], ["settles", id(1), "0"]], 0n), l)).toThrow(snp05.SettlesError); // zap level
    expect(verdict(zap([["payee", PAYEE], ["settles", id(1), "30", id(3)]], 30n), l).refused).toEqual([{ index: 0, reason: "range-end" }]);
    expect(() => verdict(zap([["payee", PAYEE], ["settles", id(2), "10", id(2)]], 10n), ledger())).toThrow(snp05.SettlesError); // one id twice
  });

  it("judgePayouts: only the issuer's zap request is a payout; a stranger's settles and blocks nothing (P3R2-AUD-04)", () => {
    const z = (signer: string) => zap([["payee", PAYEE], ["settles", id(2), "10"]], 10n, signer);
    expect(verdict(z(ISSUER), ledger()).spans).toHaveLength(1);
    for (const signer of ["", PAYEE, "ab".repeat(32), ISSUER.toUpperCase()]) expect(() => verdict(z(signer), ledger()), signer).toThrow(snp05.PayoutSignerError);
    expect(() => verdict({ amountMsat: 10n, tags: z(ISSUER).tags }, ledger())).toThrow(snp05.PayoutSignerError); // no signer read
  });

  it("ln: payouts — the payee is ln:<guest>, one period tag per (offer, start), never paid twice, no settles beside them", () => {
    const tags = (ps: snp05.LnPeriod[]) => [["payee", "ln:alice@example.com"], ["e", OFFER], ...ps.map(snp05.lnPeriodTag)];
    const p1 = { offer: OFFER, start: 0, end: 3600, msat: 5n };
    const p2 = { offer: OFFER, start: 3600, end: 7200, msat: 7n };
    const z = { ...snp05.lnGuestPayout("alice@example.com", [p1, p2]), signer: ISSUER, id: id(2), createdAt: 2 };
    expect(z.amountMsat).toBe(12n);
    const owed = [p1, p2];
    const ln = (list = owed): snp05.LnLedger => ({
      issuer: () => ISSUER,
      serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
      owed: (o, s) => list.find((p) => p.offer === o && p.start === s),
    });
    const at = (amountMsat: bigint, t: string[][]): snp05.PayoutZap => ({ id: id(2), createdAt: 2, signer: ISSUER, amountMsat, tags: t });
    // the last zap's verdict, judged after `earlier` (P3F6-4); a zap-level refusal throws, as the old check did
    const checkLn = (zz: snp05.PayoutZap, guest: string, l: snp05.LnLedger, earlier: snp05.PayoutZap[] = []) => {
      const pzs = paidZaps([...earlier, zz]);
      const v = snp05.judgeLnPayouts(pzs, guest, l).find((x) => x.paid === pzs.at(-1))!;
      if (v.error) throw v.error;
      return { periods: v.periods, refused: v.refused };
    };
    expect(checkLn(z, "alice@example.com", ln())).toEqual({ periods: [p1, p2], refused: [] });
    // replayed: the paid period is refused alone, the other still settles (P3F5-4)
    const paidP2 = { ...at(7n, tags([p2])), id: id(1), createdAt: 1 };
    expect(checkLn(z, "alice@example.com", ln(), [paidP2])).toEqual({ periods: [p1], refused: [{ index: 1, reason: "already-paid" }] });
    expect(() => checkLn(z, "bob@example.com", ln())).toThrow(snp05.PayeeError); // forged payee
    expect(() => checkLn({ ...z, signer: PAYEE }, "alice@example.com", ln())).toThrow(snp05.PayoutSignerError); // a stranger's zap
    expect(() => checkLn(at(10n, tags([p1, { ...p1, msat: 5n }])), "alice@example.com", ln())).toThrow(snp05.SettlesError); // one period twice
    expect(() => checkLn(at(5n, [...tags([p1]), ["settles", id(1), "5"]]), "alice@example.com", ln())).toThrow(snp05.SettlesError);
    expect(() => checkLn(at(0n, tags([{ ...p1, msat: 0n }])), "alice@example.com", ln())).toThrow(snp05.SettlesError); // a zero zap
    // P3R2-MON-06: exactly the owed msat and the period's own bounds
    const one = (reason: string) => ({ periods: [], refused: [{ index: 0, reason }] });
    expect(checkLn(at(4n, tags([{ ...p1, msat: 4n }])), "alice@example.com", ln())).toEqual(one("amount")); // short
    expect(checkLn(at(6n, tags([{ ...p1, msat: 6n }])), "alice@example.com", ln())).toEqual(one("amount")); // long
    expect(checkLn(at(5n, tags([{ ...p1, end: 3599 }])), "alice@example.com", ln())).toEqual(one("unknown")); // wrong end
    expect(checkLn(at(5n, tags([{ ...p1, start: 1, end: 3600 }])), "alice@example.com", ln())).toEqual(one("unknown")); // not a period start
    expect(checkLn(at(5n, tags([p1])), "alice@example.com", ln([p2]))).toEqual(one("unknown")); // not owed
    expect(() => snp05.lnGuestPayout("alice@example.com", [p1, { ...p2, msat: 0n }])).toThrow(snp05.SettlesError); // 0 msat is not in form
  });

  it("ln: period bounds: start < end, both at most 2^53 − 1, canonical decimals", () => {
    const one = (t: string[], amount = 5n) => () => snp05.parseLnPeriods([t, ["e", OFFER]], amount);
    const max = String(Number.MAX_SAFE_INTEGER);
    expect(one(["period", OFFER, String(Number.MAX_SAFE_INTEGER - 1), max, "5"])()).toHaveLength(1);
    for (const t of [
      ["period", OFFER, max, "9007199254740992", "5"],
      ["period", OFFER, "10", "10", "5"],
      ["period", OFFER, "10", "9", "5"],
      ["period", OFFER, "01", "10", "5"],
      ["period", OFFER, "0", "10", "05"],
      ["period", OFFER, "-1", "10", "5"],
      ["period", OFFER.toUpperCase(), "0", "10", "5"],
      ["period", OFFER, "0", "10"],
    ])
      expect(one(t), JSON.stringify(t)).toThrow(snp05.SettlesError);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-06

describe("snp06 P3 R1: the customer's limit, payments by hash", () => {
  const quotes = vector("snp06.json").cases.filter((c: { kind: string }) => c.kind === "quote");
  const unpriced = quotes.find((c: { case: string }) => c.case === "quote: unpriced, at the limit");
  const check = (c: typeof unpriced, maxMsat?: bigint) => {
    const p = snp03.parseProvider(c.announcement);
    const o = snp06.parseOrder(c.order);
    if (!p.ok || !o.ok) throw new Error("fixture");
    return snp06.checkQuote({ quote: c.quote, order: o.order, orderId: c.order.id, terms: snp06.termsOf(p.value), now: c.now, margin: c.margin, paidBefore: false, ...(maxMsat === undefined ? {} : { maxMsat }) });
  };

  it("an unpriced quote is never paid without a limit; at the limit yes, one msat over no; a limit of 0 refuses every quote (P3R2-COR-07)", () => {
    const amount = snp06.parseQuote(unpriced.quote)!.amountMsat;
    expect(check(unpriced)).toEqual({ pay: false, reason: "unpriced" });
    expect(check(unpriced, 0n)).toEqual({ pay: false, reason: "over-own-limit" });
    expect(check(unpriced, -amount)).toEqual({ pay: false, reason: "over-own-limit" });
    expect(check(unpriced, amount).pay).toBe(true);
    expect(check(unpriced, amount - 1n)).toEqual({ pay: false, reason: "over-own-limit" });
    expect(check(unpriced, 1n << 200n).pay).toBe(true);
  });

  it("a payment is its hash: replayed it changes nothing (also after a restart over the same store); another hash is another payment", async () => {
    const c = vector("snp06.json").cases.find((x: { case: string }) => x.case.startsWith("payments: settled at the quote's expiration"));
    const p = snp03.parseProvider(c.announcement);
    if (!p.ok) throw new Error(p.reason);
    const store = new snp06.MemoryProviderStore();
    const cfg = { pubkey: p.value.event.pubkey, services: new Map([[p.value.d, snp06.termsOf(p.value)]]), quoteTtl: 600, store };
    const book = new snp06.OrderBook(cfg);
    await book.receive(c.order, c.now, () => BigInt(c.price));
    const good = c.steps[1];
    const settle = (h: string, amount = good.amount, received = amount) => ({ paymentHash: h, amountMsat: BigInt(amount), receivedMsat: BigInt(received), descriptionHash: snp05.descriptionHash(good.zap_request)!, settledAt: good.settled_at });
    const h1 = "a1".repeat(32);
    const first = book.payment(good.zap_request, settle(h1), good.now);
    expect(first.outcome).toBe("taken");
    expect(first.messages).toHaveLength(1);
    const replay = book.payment(good.zap_request, settle(h1), good.now);
    expect(replay).toEqual({ messages: [], outcome: "taken" });
    expect(book.heldFor(c.order.id)).toHaveLength(0);
    const h2 = "a2".repeat(32);
    expect(book.payment(good.zap_request, settle(h2), good.now).outcome).toBe("second");
    expect(book.payment(good.zap_request, settle(h2), good.now).outcome).toBe("second");
    expect(book.heldFor(c.order.id)).toHaveLength(1);
    const restarted = new snp06.OrderBook(cfg);
    expect(restarted.payment(good.zap_request, settle(h1), good.now)).toEqual({ messages: [], outcome: "taken" });
    expect(restarted.payment(good.zap_request, settle(h2), good.now).outcome).toBe("second");
    expect(restarted.heldFor(c.order.id)).toHaveLength(1);
    expect(restarted.payment(good.zap_request, settle("00".repeat(32)), good.now).outcome).toBe("none"); // no hash: never counts
    expect(restarted.payment(good.zap_request, settle(h1.toUpperCase()), good.now).outcome).toBe("none"); // not lowercase hex
    expect(restarted.payment(good.zap_request, settle("a3".repeat(32), good.amount, String(BigInt(good.amount) - 1n)), good.now).outcome).toBe("none"); // less received
  });
});
