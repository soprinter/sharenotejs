import fc from "fast-check";
import { fromHex, toHex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import { MixedAlgorithmsError, formatZBit, mineRecord, parseZBit, verifyRecord, weight, zbitOfWeight } from "../src/snp01/index.js";
import {
  type AnswerFailure,
  type OfferEvent,
  type OfferRule,
  KIND_OFFER,
  Contributions,
  answers,
  contributionFilters,
  contributions,
  OFFER_RULE_TEXT,
  answerFailureText,
  countsForReward,
  rewardMode,
  offerTemplate,
  offersFilter,
  rewardedBinding,
  splitReward,
  validateOffer,
  pays,
  perNote,
  period,
  periodOf,
  isPeriod,
  spendCap,
  partAmounts,
  lnGuestPay,
  parseUsername,
  checkUsername,
  parseOptions,
  CODE_BAD_USERNAME,
  CODE_BAD_OPTION,
} from "../src/snp04/index.js";
import { NOW, SK, vector, pk, pkBytes, sk } from "./helpers.js";

// The snps copy's offers predate the pricing tag; their cases, ported to ["pricing", "pot"], are in snp04.json.
const P = vector("snp04.json");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const cases = (kind: string): any[] => P.cases.filter((c: { kind: string }) => c.kind === kind);
const valid = (e: unknown): OfferEvent => {
  const r = validateOffer(e);
  if (!r.ok) throw new Error(`offer invalid: ${r.rule}`);
  return r.offer;
};
const C = cases("contributions")[0];
const potOffer = valid(C.offer);
const potRecords: Uint8Array[] = C.records.map((r: string) => fromHex(r));
const answering = cases("answer");
const targetOffer = valid(answering.find((c) => c.case === "answer: on a target, note 1").offer);
const viaCase = answering.find((c) => c.case === "answer: through a via event, note 1");
const viaOffer = valid(viaCase.offer);

describe("snp04 (snp04.json) through the API", () => {
  it.each(cases("offer"))("$case", (c) => {
    const r = validateOffer(c.event);
    if (!r.ok) {
      expect({ valid: false, rule: OFFER_RULE_TEXT[r.rule] }).toEqual({ valid: c.expect.valid, rule: c.expect.rule });
      return;
    }
    expect({ valid: true, rule: null, pays: pays(r.offer), per_note: perNote(r.offer) }).toEqual(c.expect);
  });

  it.each(answering)("$case", (c) => {
    const a = answers(valid(c.offer), fromHex(c.record), c.via_event ?? undefined);
    expect({ answers: a.ok, fails: a.ok ? null : answerFailureText(valid(c.offer), a.failure) }).toEqual(c.expect);
  });

  it("contributions count a duplicate once; the split is the vector's", () => {
    const cs = contributions(potOffer, potRecords);
    const ws = [...cs.values()].sort((x, y) => (x.identity < y.identity ? -1 : 1));
    expect(ws.map((w) => [w.identity, w.weight.toString(), formatZBit(zbitOfWeight(w.weight)), w.keys.length])).toEqual(C.expect.workers);
    const shares = splitReward(potOffer, cs)!;
    expect(ws.map((w) => [w.identity, shares.get(w.identity)!.toString()])).toEqual(C.expect.split);
  });

  it.each(cases("period_of"))("$case", (c) => {
    const o = valid(c.offer);
    const k = periodOf(o, c.at);
    const p = k === undefined ? undefined : period(o, k);
    expect({ period: k ?? null, start: p?.start ?? null, end: p?.end ?? null }).toEqual(c.expect);
    if (p) expect(isPeriod(o, p.start, p.end)).toBe(k);
  });

  it.each(cases("part_amounts"))("$case", (c) => {
    const w = weight(parseZBit(c.z)!);
    const dues = c.notes.map((n: { identity: string; zbit: string }) => ({ identity: n.identity, weight: weight(parseZBit(n.zbit)!) }));
    const s = spendCap(BigInt(c.rate), BigInt(c.cap), w, BigInt(c.cap_applied || 0), dues);
    const a = partAmounts(BigInt(c.rate), BigInt(c.cap), w, BigInt(c.cap_applied || 0), dues);
    expect({ paid: s.paid.map(String), spent: s.spent.toString(), amounts: a.amounts.map((x) => [x.identity, x.amount.toString()]) }).toEqual(c.expect);
  });

  it.each(cases("ln_guest"))("$case", (c) => {
    const r = lnGuestPay(BigInt(c.rate), weight(parseZBit(c.z)!), BigInt(c.carry || 0), c.shares.map((z: string) => weight(parseZBit(z)!)));
    expect({ pay: r.pay.toString(), rest: r.rest.toString() }).toEqual(c.expect);
  });

  it.each(cases("username"))("$case", (c) => {
    const r = checkUsername(c.input);
    const u = r.ok ? r.username : undefined;
    expect(
      u
        ? { error: null, why: null, identity: u.kind, key: u.kind === "key" ? u.key : null, name: u.kind === "key" ? null : u.name, worker: u.worker }
        : { error: CODE_BAD_USERNAME, why: r.ok ? null : r.why, identity: null, key: null, name: null, worker: null },
    ).toEqual(c.expect);
    expect(parseUsername(c.input)).toEqual(u);
  });

  it.each(cases("options"))("$case", (c) => {
    const o = parseOptions(c.password, c.known ?? []);
    expect(o ? { error: null, options: o.map((x) => [x.key, x.value, x.critical]) } : { error: CODE_BAD_OPTION, options: null }).toEqual(c.expect);
  });

  it("via event checks run signed, identity, kind, target: another key's event of another kind fails identity", () => {
    const ev = signEvent({ kind: 1, created_at: NOW, tags: [["e", viaOffer.target!]], content: "" }, sk(SK.MALLORY));
    const rec = mineRecord({ algorithm: viaOffer.algorithm, identity: pkBytes(SK.ALICE), zbit: viaOffer.zbit, binding: fromHex(ev.id) });
    expect(answers(viaOffer, rec, ev)).toMatchObject({ ok: false, failure: "event-identity" });
    expect(answers(viaOffer, fromHex(viaCase.record), { ...viaCase.via_event, sig: "00".repeat(64) })).toMatchObject({ ok: false, failure: "event-signed" });
  });

  it("rule and check texts, and the reward mode", () => {
    expect(Object.keys(OFFER_RULE_TEXT).length).toBe(19);
    expect(rewardMode(potOffer)).toBe("offer");
    expect(rewardMode(targetOffer)).toBe("target");
    expect(rewardMode(viaOffer)).toBe("via");
    expect(answerFailureText(targetOffer, "binding")).toBe("binding is the target id");
    expect(rewardedBinding(targetOffer)).toBe(targetOffer.target);
    expect(contributionFilters(targetOffer).notes()).toEqual({ kinds: [1723], "#b": [targetOffer.target] });
    expect(contributionFilters(viaOffer).events).toEqual({ kinds: [...viaOffer.via], "#e": [viaOffer.target] });
  });
});

describe("snp04 offers", () => {
  const base = [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]];
  const make = (tags: string[][], kind = KIND_OFFER) => signEvent({ kind, created_at: NOW, tags, content: "" }, sk(SK.ISSUER));
  const T = "ab".repeat(32);
  const RIG = pk(SK.ALICE);

  it("accepts the minimal offer and every optional tag", () => {
    expect(validateOffer(make(base)).ok).toBe(true);
    const full = valid(make([...base, ["pricing", "pot"], ["reward", "5", "sat"], ["method", "lightning"], ["method", "ecash"], ["closes", "1731003600"], ["target", T], ["via", "7"], ["via", "1111"], ["unknown", "x"]]));
    expect(full).toMatchObject({ closes: 1731003600, target: T, via: [7, 1111], methods: ["lightning", "ecash"], pricing: { case: "pot" } });
    expect(pays(full) && !perNote(full)).toBe(true);
    const pn = valid(make([...base, ["pricing", "per_note", "1000", "10000", "3600", "extra"], ["method", "lightning"], ["stratum", "stratum+tcp://[::1]:3333", RIG], ["stratum", "stratum+ssl://10.0.0.1:65535", RIG]]));
    expect(pn.pricing).toEqual({ case: "per_note", rate: 1000n, cap: 10000n, period: 3600 });
    expect(perNote(pn)).toBe(true);
    const unknown = valid(make([...base, ["pricing", "auction", "x"], ["reward", "5", "sat"], ["method", "lightning"]]));
    expect(pays(unknown)).toBe(false); // a case this reader does not know pays it nothing, the reward unchecked
    expect(pays(valid(make([...base, ["pricing", "pot"], ["reward", "5", "sat"], ["method", "ecash"]])))).toBe(false);
  });

  it.each<[string, string[][], OfferRule]>([
    ["two g", [...base, ["g", "scrypt"]], "g"],
    ["no z", base.filter((t) => t[0] !== "z"), "z"],
    ["two targets", [...base, ["target", T], ["target", T]], "target"],
    ["unknown algorithm", [["g", "blake3"], ...base.slice(1)], "well-formed"],
    ["z out of range", [base[0]!, ["z", "256z00"], base[2]!], "well-formed"],
    ["z not canonical", [base[0]!, ["z", "08z00"], base[2]!], "well-formed"],
    ["reward with leading zero", [...base, ["reward", "010", "sat"]], "well-formed"],
    ["reward without unit", [...base, ["reward", "10"]], "well-formed"],
    ["duplicate method", [...base, ["pricing", "pot"], ["reward", "1", "sat"], ["method", "lightning"], ["method", "lightning"]], "method-once"],
    ["two pricing tags", [...base, ["pricing", "pot"], ["pricing", "pot"]], "pricing"],
    ["9 stratum tags", [...base, ...Array.from({ length: 9 }, () => ["stratum", "stratum+tcp://pool.example.com:3333", RIG])], "stratum"],
    ["per_note period below an hour", [...base, ["pricing", "per_note", "1", "1", "3599"]], "well-formed"],
    ["per_note rate 0", [...base, ["pricing", "per_note", "0", "1", "3600"]], "well-formed"],
    ["per_note period past 2^53 - 1", [...base, ["pricing", "per_note", "1", "1", "9007199254740992"]], "well-formed"],
    ["stratum not a stratum url", [...base, ["stratum", "http://pool.example.com:3333", RIG]], "well-formed"],
    ["stratum port 0", [...base, ["stratum", "stratum+tcp://pool.example.com:0", RIG]], "well-formed"],
    ["stratum port with a leading zero", [...base, ["stratum", "stratum+tcp://pool.example.com:03333", RIG]], "well-formed"],
    ["stratum with a path", [...base, ["stratum", "stratum+tcp://pool.example.com:3333/x", RIG]], "well-formed"],
    ["stratum with userinfo", [...base, ["stratum", "stratum+tcp://u@pool.example.com:3333", RIG]], "well-formed"],
    ["stratum rig key not x-only", [...base, ["stratum", "stratum+tcp://pool.example.com:3333", "00".repeat(32)]], "well-formed"],
    ["stratum with a target", [...base, ["target", T], ["stratum", "stratum+tcp://pool.example.com:3333", RIG]], "stratum-mode"],
    ["method without pricing", [...base, ["method", "lightning"]], "method"],
    ["pricing without method", [...base, ["pricing", "pot"], ["reward", "1", "sat"]], "method"],
    ["a reward without pricing", [...base, ["reward", "1", "sat"]], "reward-pricing"],
    ["pot without a reward", [...base, ["pricing", "pot"], ["method", "lightning"]], "reward-pricing"],
    ["per_note with a reward", [...base, ["pricing", "per_note", "1", "1", "3600"], ["reward", "1", "sat"], ["method", "lightning"], ["stratum", "stratum+tcp://pool.example.com:3333", RIG]], "reward-pricing"],
    ["per_note without stratum", [...base, ["pricing", "per_note", "1", "1", "3600"], ["method", "lightning"]], "per-note"],
    ["per_note with two methods", [...base, ["pricing", "per_note", "1", "1", "3600"], ["method", "lightning"], ["method", "ecash"], ["stratum", "stratum+tcp://pool.example.com:3333", RIG]], "per-note"],
    ["closes not decimal", [...base, ["closes", "soon"]], "well-formed"],
    ["target not an id", [...base, ["target", "AB".repeat(32)]], "well-formed"],
    ["via above 65535", [...base, ["target", T], ["via", "65536"]], "well-formed"],
    ["via with leading zero", [...base, ["target", T], ["via", "07"]], "well-formed"],
    ["via twice for one kind", [...base, ["target", T], ["via", "7"], ["via", "7"]], "via-once"],
    ["relay not wss", [base[0]!, base[1]!, ["relay", "https://r.example"]], "well-formed"],
    ["via without target", [...base, ["via", "7"]], "via"],
  ])("refuses %s (%s)", (_n, tags, rule) => {
    expect(validateOffer(make(tags))).toEqual({ ok: false, rule });
  });

  it("offerTemplate builds valid offers and refuses invalid ones", () => {
    const o = potOffer;
    const t = offerTemplate(o, NOW);
    expect(validateOffer(signEvent(t, sk(SK.ISSUER))).ok).toBe(true);
    expect(() => offerTemplate({ ...o, reward: undefined }, NOW)).toThrow(TypeError); // pot without a reward
    expect(() => offerTemplate({ ...o, relays: [] }, NOW)).toThrow(TypeError);
    expect(offersFilter("sha256d")).toEqual({ kinds: [1726], "#g": ["sha256d"] });
  });

  it("the reward window: first seen at/after publication and strictly before closes", () => {
    const o = valid(make([...base, ["pricing", "pot"], ["method", "lightning"], ["reward", "1", "sat"], ["closes", "100"]]));
    expect(countsForReward(o, 50, 50)).toBe(true);
    expect(countsForReward(o, 49, 50)).toBe(false);
    expect(countsForReward(o, 99, 50)).toBe(true);
    expect(countsForReward(o, 100, 50)).toBe(false);
    expect(countsForReward(valid(make(base)), 1e9, 50)).toBe(true);
  });

  it("no reward or nothing counted: nothing is split", () => {
    expect(splitReward(valid(make(base)), new Map([["x", { identity: "00".repeat(32), weight: 1n, minH: "00".repeat(32), keys: [] }]]))).toBeUndefined();
    expect(splitReward(potOffer, new Map())).toBeUndefined();
  });

  it("property: contributions do not depend on note order or repetition", () => {
    const o = potOffer;
    const recs = potRecords;
    const notAns = answering.filter((c) => !c.expect.answers).map((c) => fromHex(c.record));
    const all = [...recs, ...notAns];
    const ref = splitReward(o, contributions(o, all));
    fc.assert(fc.property(fc.array(fc.nat({ max: all.length - 1 }), { minLength: all.length, maxLength: all.length + 6 }), (idx) => {
      const order = [...new Set([...idx, ...all.map((_: unknown, i: number) => i)])].flatMap((i) => [all[i]!, ...(i % 2 ? [all[i]!] : [])]);
      expect(splitReward(o, contributions(o, order))).toEqual(ref);
    }), { numRuns: 25 });
  });

  it("a note credited to anyone answers when bound to the offer", () => {
    const o = potOffer;
    const rec = mineRecord({ algorithm: "sha256d", identity: pkBytes(SK.CAROL), zbit: { z: 8, cc: 1 }, binding: fromHex(o.event.id) });
    expect(answers(o, rec).ok).toBe(true);
  });

  it("an invalid via event signature fails event-signed", () => {
    const o = viaOffer;
    const c = { record: viaCase.record, event: viaCase.via_event };
    expect(answers(o, fromHex(c.record), { ...c.event, sig: "00".repeat(64) })).toMatchObject({ ok: false, failure: "event-signed" });
  });
});

// R3-A-03: an offer lists 1 to 8 relays; one with more is not valid (never truncated).
describe("R3-A-03 offer relays", () => {
  it("9 relays break at most 8 relays; 8 are valid", () => {
    const nine = cases("offer").find((c) => c.case === "offer: 9 relays");
    expect(validateOffer(nine.event)).toEqual({ ok: false, rule: "max-relays" });
    const eight = cases("offer").find((c) => c.case === "offer: 8 relays, the most");
    const v = validateOffer(eight.event);
    expect(v.ok && v.offer.relays.length).toBe(8);
  });
});

// R5-D-13: addNote counts a note answers already checked, without verifying it again, to the same contributions as
// add; a note counted already is not counted again, and one in another algorithm is refused, nothing counted.
describe("R5-D-13 Contributions.addNote", () => {
  it("counts verified notes as add does", () => {
    const o = potOffer;
    const viaAdd = new Contributions(o);
    const viaNote = new Contributions(o);
    const distinct = potRecords.filter((r, i) => potRecords.findIndex((x) => toHex(x) === toHex(r)) === i && answers(o, r).ok);
    const dupe = potRecords.find((r, i) => potRecords.findIndex((x) => toHex(verifyRecord(x).hash!) === toHex(verifyRecord(r).hash!)) !== i)!;
    for (const rec of distinct) {
      expect(viaAdd.add(rec)).toBe(true);
      const a = answers(o, rec);
      if (!a.ok) throw new Error("a vector note does not answer");
      expect(viaNote.addNote(a.note)).toBe(true);
    }
    const dup = answers(o, dupe);
    if (!dup.ok) throw new Error("the duplicate does not answer");
    expect(viaNote.addNote(dup.note)).toBe(false);
    expect(viaNote.size).toBe(distinct.length);
    expect(viaNote.workers()).toEqual(viaAdd.workers());
    expect(viaNote.workers()).toEqual(contributions(o, distinct));
  });

  it("refuses a note in another algorithm and one not ATTRIBUTED", () => {
    const o = potOffer;
    const c = new Contributions(o);
    const scryptRec = fromHex(answering.find((c) => c.case === "answer: wrong algorithm (scrypt)").record);
    const other = verifyRecord(scryptRec);
    expect(other.verdict).toBe("ATTRIBUTED");
    expect(other.fields!.algorithm).not.toBe(o.algorithm);
    expect(() => c.addNote(other)).toThrow(MixedAlgorithmsError);
    expect(() => c.addNote({ verdict: "REJECT", check: 5 })).toThrow(TypeError);
    expect(c.size).toBe(0);
    expect(c.add(scryptRec)).toBe(false);
  });
});
