import fc from "fast-check";
import { fromHex, toHex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import { MixedAlgorithmsError, formatZBit, mineRecord, verifyRecord, zbitOfWeight } from "../src/snp01/index.js";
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
} from "../src/snp04/index.js";
import { NOW, SK, pkBytes, sk, vector } from "./helpers.js";

const V = vector("snp04.json");
const valid = (e: unknown): OfferEvent => {
  const r = validateOffer(e);
  if (!r.ok) throw new Error(`offer invalid: ${r.rule}`);
  return r.offer;
};
const RULE: Record<string, OfferRule> = {
  "a signed kind:1726 event": "signed",
  "exactly one g": "g",
  "exactly one z": "z",
  "at least one relay": "relay",
  "at most 8 relays": "max-relays",
  "at most one reward": "reward",
  "at most one closes": "closes",
  "every listed tag well-formed": "well-formed",
  "method with reward only": "method",
};
const FAILS: Record<string, AnswerFailure> = {
  "verifies ATTRIBUTED": "verifies",
  "algorithm equals g": "algorithm",
  "binding is the offer id": "binding",
  "target at most the z target": "denomination",
  "event signed by the note's identity": "event-identity",
  "event kind in via": "event-kind",
  "event references the target": "event-target",
  "binding is an event of a via kind": "binding",
};

describe("snp04 vectors", () => {
  const offer = valid(V.offer);

  it("the offer is valid", () => {
    expect(V.offer_sig_valid).toBe(true);
    expect(offer).toMatchObject({ algorithm: "sha256d", zbit: { z: 8, cc: 0 }, reward: { amount: 1000n, unit: "sat" }, methods: ["lightning"], via: [], relays: ["wss://relay.example"], template: "count words in a text" });
  });

  it.each<{ rule: string; case: string; offer: unknown }>(V.invalid_offers)("invalid: $case ($rule)", (c) => {
    const v = validateOffer(c.offer);
    expect(v).toEqual({ ok: false, rule: RULE[c.rule] });
    if (!v.ok) expect(OFFER_RULE_TEXT[v.rule]).toBe(c.rule);
  });

  it.each<{ case: string; offer: unknown; valid: boolean }>(V.offer_edges)("offer edge: $case → $valid", (c) => {
    expect(validateOffer(c.offer).ok).toBe(c.valid);
  });

  it.each<{ worker: string; record: string; H: string }>(V.notes)("$worker's note answers", (c) => {
    const a = answers(offer, fromHex(c.record));
    expect(a.ok).toBe(true);
    expect(toHex(a.note.hash!)).toBe(c.H);
  });

  it.each<{ case: string; fails_check: string; record: string }>(V.not_answering)("does not answer: $case", (c) => {
    const a = answers(offer, fromHex(c.record));
    expect(a).toMatchObject({ ok: false, failure: FAILS[c.fails_check] });
    if (!a.ok) expect(answerFailureText(offer, a.failure)).toBe(c.fails_check);
  });

  it("via event checks run signed, identity, kind, target: another key's event of another kind fails identity", () => {
    const o = valid(V.via_events.offer);
    const ev = signEvent({ kind: 1, created_at: NOW, tags: [["e", o.target!]], content: "" }, sk(SK.MALLORY));
    const rec = mineRecord({ algorithm: o.algorithm, identity: pkBytes(SK.ALICE), zbit: o.zbit, binding: fromHex(ev.id) });
    expect(answers(o, rec, ev)).toMatchObject({ ok: false, failure: "event-identity" });
  });

  it("rule and check texts, and the reward mode", () => {
    expect(Object.keys(OFFER_RULE_TEXT).length).toBe(13);
    expect(rewardMode(offer)).toBe("offer");
    expect(rewardMode(valid(V.on_target.offer))).toBe("target");
    expect(rewardMode(valid(V.via_events.offer))).toBe("via");
    expect(answerFailureText(valid(V.on_target.offer), "binding")).toBe("binding is the target id");
    expect(answerFailureText(valid(V.via_events.offer), "binding")).toBe("binding is an event of a via kind");
    expect(answerFailureText(offer, "event-signed")).toBe("event signed by the note's identity");
    expect(answerFailureText(offer, "event-target")).toBe("event references the target");
  });

  it("contributions count a duplicate once; the split is 429 / 571", () => {
    const recs = V.notes.map((n: { record: string }) => fromHex(n.record));
    const c = contributions(offer, [...recs, fromHex(V.duplicate.record)]);
    for (const [name, want] of Object.entries<{ identity: string; weight: string; zbit: string }>(V.contributions)) {
      const got = c.get(want.identity)!;
      expect(got.weight.toString(), name).toBe(want.weight);
      expect(formatZBit(zbitOfWeight(got.weight))).toBe(want.zbit);
    }
    const shares = splitReward(offer, c)!;
    expect(shares.get(V.contributions.alice.identity)).toBe(BigInt(V.split.amounts.alice));
    expect(shares.get(V.contributions.bob.identity)).toBe(BigInt(V.split.amounts.bob));
    expect(c.get(V.contributions.alice.identity)!.keys.length).toBe(2);
  });

  it("an offer on a target: notes bound to the target answer", () => {
    const o = valid(V.on_target.offer);
    expect(o.target).toBe(V.on_target.target.id);
    expect(rewardedBinding(o)).toBe(V.on_target.target.id);
    for (const c of V.on_target.answering) expect(answers(o, fromHex(c.record)).ok).toBe(c.answers);
    expect(contributionFilters(o).notes()).toEqual({ kinds: [1723], "#b": [V.on_target.target.id] });
  });

  it("an offer on events of a via kind", () => {
    const o = valid(V.via_events.offer);
    expect(o.via).toEqual([7]);
    for (const c of V.via_events.answering) expect(answers(o, fromHex(c.record), c.event).ok).toBe(true);
    for (const c of V.via_events.not_answering)
      expect(answers(o, fromHex(c.record), c.event ?? undefined), c.case).toMatchObject({ ok: false, failure: FAILS[c.fails] });
    const f = contributionFilters(o);
    expect(f.events).toEqual({ kinds: [7], "#e": [V.via_events.target.id] });
    expect(f.notes(["ab"])).toEqual({ kinds: [1723], "#b": ["ab"] });
    // contributions find the event by the note's binding
    const recs = [...V.via_events.answering, ...V.via_events.not_answering].map((c: { record: string }) => fromHex(c.record));
    const evs = [...V.via_events.answering, ...V.via_events.not_answering].map((c: { event: NostrEvent | null }) => c.event).filter(Boolean) as NostrEvent[];
    const c = contributions(o, recs, evs);
    expect([...c.keys()]).toEqual([V.via_events.answering[0].event.pubkey]);
  });
});

describe("snp04 offers", () => {
  const base = [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]];
  const make = (tags: string[][], kind = KIND_OFFER) => signEvent({ kind, created_at: NOW, tags, content: "" }, sk(SK.ISSUER));
  const T = "ab".repeat(32);

  it("accepts the minimal offer and every optional tag", () => {
    expect(validateOffer(make(base)).ok).toBe(true);
    const full = valid(make([...base, ["reward", "5", "sat"], ["method", "lightning"], ["method", "onchain"], ["closes", "1731003600"], ["target", T], ["via", "7"], ["via", "1111"], ["unknown", "x"]]));
    expect(full).toMatchObject({ closes: 1731003600, target: T, via: [7, 1111], methods: ["lightning", "onchain"] });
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
    ["duplicate method", [...base, ["reward", "1", "sat"], ["method", "onchain"], ["method", "onchain"]], "method-once"],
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
    const o = valid(V.offer);
    const t = offerTemplate(o, NOW);
    expect(validateOffer(signEvent(t, sk(SK.ISSUER))).ok).toBe(true);
    expect(() => offerTemplate({ ...o, reward: undefined }, NOW)).toThrow(TypeError); // method without reward
    expect(() => offerTemplate({ ...o, relays: [] }, NOW)).toThrow(TypeError);
    expect(offersFilter("sha256d")).toEqual({ kinds: [1726], "#g": ["sha256d"] });
  });

  it("the reward window: first seen at/after publication and strictly before closes", () => {
    const o = valid(make([...base, ["reward", "1", "sat"], ["closes", "100"]]));
    expect(countsForReward(o, 50, 50)).toBe(true);
    expect(countsForReward(o, 49, 50)).toBe(false);
    expect(countsForReward(o, 99, 50)).toBe(true);
    expect(countsForReward(o, 100, 50)).toBe(false);
    expect(countsForReward(valid(make(base)), 1e9, 50)).toBe(true);
  });

  it("no reward or nothing counted: nothing is split", () => {
    expect(splitReward(valid(make(base)), new Map([["x", { identity: "00".repeat(32), weight: 1n, minH: "00".repeat(32), keys: [] }]]))).toBeUndefined();
    expect(splitReward(valid(V.offer), new Map())).toBeUndefined();
  });

  it("property: contributions do not depend on note order or repetition", () => {
    const o = valid(V.offer);
    const recs = V.notes.map((n: { record: string }) => fromHex(n.record));
    const notAns = V.not_answering.map((n: { record: string }) => fromHex(n.record));
    const all = [...recs, ...notAns];
    const ref = splitReward(o, contributions(o, all));
    fc.assert(fc.property(fc.array(fc.nat({ max: all.length - 1 }), { minLength: all.length, maxLength: 12 }), (idx) => {
      const order = [...new Set([...idx, ...all.map((_: unknown, i: number) => i)])].flatMap((i) => [all[i]!, ...(i % 2 ? [all[i]!] : [])]);
      expect(splitReward(o, contributions(o, order))).toEqual(ref);
    }), { numRuns: 25 });
  });

  it("a note credited to anyone answers when bound to the offer", () => {
    const o = valid(V.offer);
    const rec = mineRecord({ algorithm: "sha256d", identity: pkBytes(SK.CAROL), zbit: { z: 8, cc: 1 }, binding: fromHex(o.event.id) });
    expect(answers(o, rec).ok).toBe(true);
  });

  it("an invalid via event signature fails event-signed", () => {
    const o = valid(V.via_events.offer);
    const c = V.via_events.answering[0];
    expect(answers(o, fromHex(c.record), { ...c.event, sig: "00".repeat(64) })).toMatchObject({ ok: false, failure: "event-signed" });
  });
});

// R3-A-03: an offer lists 1 to 8 relays; one with more is not valid (never truncated).
describe("R3-A-03 offer relays", () => {
  it("9 relays break at most 8 relays; 8 are valid", () => {
    const nine = V.invalid_offers.find((c: { case: string }) => c.case === "9 relays");
    expect(validateOffer(nine.offer)).toEqual({ ok: false, rule: "max-relays" });
    const eight = V.offer_edges.find((c: { case: string }) => c.case === "8 relays, the most");
    const v = validateOffer(eight.offer);
    expect(v.ok && v.offer.relays.length).toBe(8);
  });
});

// R5-D-13: addNote counts a note answers already checked, without verifying it again, to the same contributions as
// add; a note counted already is not counted again, and one in another algorithm is refused, nothing counted.
describe("R5-D-13 Contributions.addNote", () => {
  it("counts verified notes as add does", () => {
    const o = valid(V.offer);
    const viaAdd = new Contributions(o);
    const viaNote = new Contributions(o);
    for (const n of V.notes as { record: string }[]) {
      expect(viaAdd.add(fromHex(n.record))).toBe(true);
      const a = answers(o, fromHex(n.record));
      if (!a.ok) throw new Error("a vector note does not answer");
      expect(viaNote.addNote(a.note)).toBe(true);
    }
    const dup = answers(o, fromHex(V.duplicate.record));
    if (!dup.ok) throw new Error("the duplicate does not answer");
    expect(viaNote.addNote(dup.note)).toBe(false);
    expect(viaNote.size).toBe(V.notes.length);
    expect(viaNote.workers()).toEqual(viaAdd.workers());
    expect(viaNote.workers()).toEqual(contributions(o, (V.notes as { record: string }[]).map((n) => fromHex(n.record))));
  });

  it("refuses a note in another algorithm and one not ATTRIBUTED", () => {
    const o = valid(V.offer);
    const c = new Contributions(o);
    const other = verifyRecord(fromHex(V.not_answering[1].record));
    expect(other.verdict).toBe("ATTRIBUTED");
    expect(other.fields!.algorithm).not.toBe(o.algorithm);
    expect(() => c.addNote(other)).toThrow(MixedAlgorithmsError);
    expect(() => c.addNote({ verdict: "REJECT", check: 5 })).toThrow(TypeError);
    expect(c.size).toBe(0);
    expect(c.add(fromHex(V.not_answering[1].record))).toBe(false);
  });
});
