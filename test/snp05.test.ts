import fc from "fast-check";
import { fromHex } from "../src/bytes.js";
import { type NostrEvent, makeRumor, signEvent } from "../src/nostr.js";
import { encodeRecord, noteKey, verifyRecord } from "../src/snp01/index.js";
import { type OfferEvent, contributions, validateOffer } from "../src/snp04/index.js";
import {
  type Finding,
  type Receipt,
  FINDING_KIND,
  KIND_RECEIPT,
  MAX_CLOSED,
  cutoff,
  findingKinds,
  parseDestinationRequest,
  audit,
  checkInvoiceAnswer,
  destinationRequestTemplate,
  equivocates,
  expectedAmounts,
  hrpAmountMsat,
  invoiceHrp,
  isNoteKey,
  latestCutoff,
  owedMsat,
  parseReceipt,
  receiptTemplate,
  receiptsFilter,
} from "../src/snp05/index.js";
import { NOW, SK, pk, pkBytes, sk, vector } from "./helpers.js";

const V = vector("snp05.json");
const offer = (() => {
  const r = validateOffer(V.offer);
  if (!r.ok) throw new Error(r.rule);
  return r.offer;
})();
const records: Uint8Array[] = V.relay_notes.map((h: string) => fromHex(h));
/** The relay notes, each shown on the offer's relays at shown[i] (null: unknown). */
const foundAt = (shown: (number | null)[]) => records.map((record, i) => (shown[i] === null ? record : { record, shown: shown[i]! }));
const relay = foundAt(V.relay_shown_at);
const receipt = (e: unknown, o: OfferEvent = offer): Receipt => {
  const r = parseReceipt(e, o);
  if (!r.ok) throw new Error(r.reason);
  return r.receipt;
};
const labels = (f: ReadonlySet<Finding>) => [...new Set([...f].map((x) => FINDING_KIND[x]))].sort();

describe("snp05 vectors", () => {
  it.each<{ case: string; receipt: NostrEvent; expect: string[]; omitted?: string[] }>(V.receipts)("$case → $expect", (c) => {
    const a = audit({ offer, receipt: receipt(c.receipt), records: relay });
    expect(labels(a.findings)).toEqual(c.expect.filter((x) => x !== "consistent").sort());
    expect(a.findings.size === 0).toBe(c.expect.includes("consistent"));
    if (c.omitted) expect(a.omitted).toEqual(c.omitted);
    expect(findingKinds(a)).toEqual([...c.expect].sort());
    expect(a.provablyFalse).toBe(c.expect.some((x) => x.startsWith("provably false")));
  });

  it.each<{ case: string; receipt: NostrEvent; shown_at: (number | null)[]; cutoff: number; expect: string[] }>(V.cutoffs)("cutoff: $case → $expect", (c) => {
    const r = receipt(c.receipt);
    expect(cutoff(offer, r)).toBe(c.cutoff);
    const a = audit({ offer, receipt: r, records: foundAt(c.shown_at) });
    expect(findingKinds(a)).toEqual([...c.expect].sort());
    expect(a.late.length === 1).toBe(c.expect.includes("late"));
    expect(a.omitted.length === 1).toBe(c.expect.includes("omission"));
    expect(a.provablyFalse).toBe(false);
  });

  it.each<{ case: string; offer?: NostrEvent; receipt: NostrEvent; malformed: boolean }>(V.malformed)("closed: $case → malformed $malformed", (c) => {
    const o = c.offer ? validateOffer(c.offer) : { ok: true as const, offer };
    if (!o.ok) throw new Error(o.rule);
    const r = parseReceipt(c.receipt, o.offer);
    expect(!r.ok).toBe(c.malformed);
    if (c.case.startsWith("closed") || c.case.includes("closed ")) expect(r.ok ? undefined : r.reason).toBe(c.malformed ? "closed" : undefined);
  });

  it.each<{ case: string; receipts: NostrEvent[]; equivocation: boolean; cutoff: number; shown_at: (number | null)[]; expect: string[][] }>(
    V.equivocation_pairs,
  )("equivocation pair: $case → $equivocation", (c) => {
    const [a, b] = c.receipts.map((e) => receipt(e)) as [Receipt, Receipt];
    expect(equivocates(a, b, offer)).toBe(c.equivocation);
    expect(equivocates(b, a, offer)).toBe(c.equivocation);
    expect(latestCutoff(offer, [a, b])).toBe(c.cutoff);
    const shown = foundAt(c.shown_at);
    expect([a, b].map((r) => findingKinds(audit({ offer, receipt: r, records: shown, cutoff: c.cutoff })))).toEqual(c.expect);
  });

  it("the equivocating pair", () => {
    const [a, b] = V.equivocation.receipts.map((e: unknown) => receipt(e));
    expect(equivocates(a, b)).toBe(true);
    expect(labels(audit({ offer, receipt: b, records: relay }).findings)).toEqual(V.equivocation.second_receipt_alone);
    expect(equivocates(a, a)).toBe(false);
  });

  it("the destination request and which invoices may be paid", () => {
    const dr = V.destination_request;
    const amt = dr.request.tags.find((t: string[]) => t[0] === "amount");
    const t = destinationRequestTemplate({ identity: dr.request.tags[0][1], receiptId: dr.request.tags[1][1], amount: BigInt(amt[1]), unit: amt[2], content: dr.request.content }, dr.request.created_at);
    expect({ ...t, pubkey: dr.request.pubkey }).toEqual(dr.request);
    expect(owedMsat(BigInt(amt[1]), amt[2])).toBe(BigInt(dr.owed_msat));
    for (const c of dr.invoices) expect(hrpAmountMsat(c.hrp) === BigInt(dr.owed_msat), c.case).toBe(c.pay);
  });

  it("the identity reads the request rumor", () => {
    const dr = V.destination_request;
    const r = makeRumor(dr.request, dr.request.pubkey);
    const p = parseDestinationRequest(r)!;
    expect(p).toEqual({ id: r.id, issuer: dr.request.pubkey, identity: dr.request.tags[0][1], receiptId: dr.request.tags[1][1], amount: 222n, unit: "sat", content: dr.request.content });
    expect(owedMsat(p.amount, p.unit)).toBe(BigInt(dr.owed_msat));
    expect(parseDestinationRequest({ ...r, id: "00".repeat(32) })).toBeUndefined(); // not its NIP-01 id
    const re = (tags: string[][]) => makeRumor({ ...dr.request, tags }, dr.request.pubkey);
    const [p1, e1] = dr.request.tags;
    expect(parseDestinationRequest(re([p1, e1, ["amount", "222", "btc"]]))).toBeUndefined();
    expect(parseDestinationRequest(re([p1, e1, ["amount", "0", "sat"]]))).toBeUndefined();
    expect(parseDestinationRequest(re([p1, e1, ["amount", "222", "msat"]]))).toMatchObject({ amount: 222n, unit: "msat" });
    expect(parseDestinationRequest(re([p1, p1, e1, ["amount", "1", "sat"]]))).toBeUndefined();
    expect(parseDestinationRequest(re([p1, ["amount", "1", "sat"]]))).toBeUndefined();
    expect(parseDestinationRequest({ ...re(dr.request.tags), kind: 4 })).toBeUndefined();
  });

  it("the receipt template reproduces the issuer's counted-all receipt", () => {
    const full = V.receipts[0].receipt;
    const t = receiptTemplate(offer, contributions(offer, records), full.created_at);
    expect(signEvent(t, sk(SK.ISSUER)).id).toBe(full.id);
    const closed = V.cutoffs[0].receipt;
    const tc = receiptTemplate(offer, contributions(offer, records), closed.created_at, V.cutoffs[0].cutoff);
    expect(signEvent(tc, sk(SK.ISSUER)).id).toBe(closed.id); // closed is the last tag
    expect(receipt(closed).closed).toBe(V.cutoffs[0].cutoff);
    expect(receiptsFilter(offer.event.pubkey, offer.event.id)).toEqual({ kinds: [1727], authors: [offer.event.pubkey], "#e": [offer.event.id] });
  });
});

describe("snp05 receipts", () => {
  const full: NostrEvent = V.receipts[0].receipt;
  const resign = (tags: string[][], content = "", key: bigint = SK.ISSUER, kind = KIND_RECEIPT) => signEvent({ kind, created_at: NOW, tags, content }, sk(key));
  const pays = full.tags.filter((t) => t[0] === "pay");

  it.each<[string, () => unknown, string]>([
    ["bad signature", () => ({ ...full, sig: "00".repeat(64) }), "signature"],
    ["wrong kind", () => resign(full.tags, "", SK.ISSUER, 1), "kind"],
    ["not the issuer", () => resign(full.tags, "", SK.MALLORY), "issuer"],
    ["content", () => resign(full.tags, "hi"), "content"],
    ["e missing", () => resign(full.tags.filter((t) => t[0] !== "e")), "e"],
    ["e twice", () => resign([...full.tags, ["e", offer.event.id]]), "e"],
    ["e another offer", () => resign(full.tags.map((t) => (t[0] === "e" ? ["e", "00".repeat(32)] : t))), "offer"],
    ["reward missing", () => resign(full.tags.filter((t) => t[0] !== "reward")), "reward"],
    ["reward twice", () => resign([...full.tags, ["reward", "1000", "sat"]]), "reward"],
    ["reward not decimal", () => resign(full.tags.map((t) => (t[0] === "reward" ? ["reward", "1e3", "sat"] : t))), "reward"],
    ["no pay", () => resign(full.tags.filter((t) => t[0] !== "pay")), "pay"],
    ["pay identity not x-only", () => resign([...full.tags, ["pay", "00".repeat(32), "0", "1", "11".repeat(32)]]), "pay"],
    ["pay weight 0", () => resign([...full.tags, ["pay", pk(SK.MALLORY), "0", "0", "11".repeat(32)]]), "pay"],
    ["pay amount with leading zero", () => resign([...full.tags, ["pay", pk(SK.MALLORY), "01", "1", "11".repeat(32)]]), "pay"],
    ["pay min H uppercase", () => resign([...full.tags, ["pay", pk(SK.MALLORY), "0", "1", "AB".repeat(32)]]), "pay"],
    ["two pay share an identity", () => resign([...full.tags, ["pay", pays[0]![1]!, "0", "1", "11".repeat(32)]]), "pay"],
    ["two pay share a min H", () => resign([...full.tags, ["pay", pk(SK.MALLORY), "0", "1", pays[0]![4]!]]), "pay"],
    ["no n", () => resign(full.tags.filter((t) => t[0] !== "n")), "n"],
    ["n not a key", () => resign([...full.tags, ["n", "sha256d"]]), "n"],
  ])("malformed: %s (%s)", (_n, make, reason) => {
    expect(parseReceipt(make(), offer)).toEqual({ ok: false, reason });
  });

  it("extra elements and unlisted tags are ignored", () => {
    const r = parseReceipt(resign([...full.tags.map((t) => [...t, "extra"]), ["x", "y"]]), offer);
    expect(r.ok).toBe(true);
  });

  it("an offer without a reward has no receipts", () => {
    const noReward = validateOffer(signEvent({ kind: 1726, created_at: NOW, tags: [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]], content: "" }, sk(SK.ISSUER)));
    if (!noReward.ok) throw new Error();
    expect(parseReceipt(full, noReward.offer)).toEqual({ ok: false, reason: "offer" });
    expect(() => receiptTemplate(noReward.offer, new Map(), NOW)).toThrow(TypeError);
  });

  it("closed only for an offer without closes, within 2^53 - 1", () => {
    const c = contributions(offer, records);
    expect(() => receiptTemplate(offer, c, NOW, MAX_CLOSED + 1)).toThrow(TypeError);
    expect(() => receiptTemplate(offer, c, NOW, -1)).toThrow(TypeError);
    expect(receiptTemplate(offer, c, NOW, MAX_CLOSED).tags.at(-1)).toEqual(["closed", "9007199254740991"]);
    const withCloses = { ...offer, closes: NOW };
    expect(() => receiptTemplate(withCloses, c, NOW, NOW)).toThrow(TypeError);
    // With closes, the cutoff is closes, never later than created_at.
    const r = receipt(full);
    expect(cutoff(withCloses, r)).toBe(Math.min(NOW, r.event.created_at));
    expect(cutoff({ ...offer, closes: r.event.created_at + 10 }, r)).toBe(r.event.created_at);
  });

  it("a note known at several times counts by its earliest", () => {
    const c = V.cutoffs[2]; // closed; Carol's note shown at it
    const r = receipt(c.receipt);
    expect(findingKinds(audit({ offer, receipt: r, records: foundAt(c.shown_at) }))).toEqual(["late"]);
    const again = [...foundAt(c.shown_at), { record: records[3]!, shown: c.cutoff - 1 }, records[3]!];
    expect(findingKinds(audit({ offer, receipt: r, records: again }))).toEqual(["omission"]);
  });

  it("note keys", () => {
    expect(isNoteKey(`sha256d:${"ab".repeat(32)}`)).toBe(true);
    expect(isNoteKey(`sha256d-aux:${"ab".repeat(32)}`)).toBe(true);
    for (const k of [`:${"ab".repeat(32)}`, `SHA256D:${"ab".repeat(32)}`, `sha256d:${"AB".repeat(32)}`, "sha256d:ab"]) expect(isNoteKey(k), k).toBe(false);
  });

  it("a listed note that does not answer is provably false", () => {
    const forged = encodeRecord({ algorithm: "sha256d", identity: pkBytes(SK.BOB), zbit: { z: 30, cc: 0 }, binding: fromHex(offer.event.id), nonce: Uint8Array.of(0) });
    const tags = [...full.tags];
    // the forged note's key (work REJECT, but it has an H) listed among the counted
    const v = verifyRecord(forged);
    tags.push(["n", noteKey("sha256d", v.hash!)]);
    const a = audit({ offer, receipt: receipt(resign(tags)), records: [...relay, forged] });
    expect(a.findings.has("not-answering")).toBe(true);
    expect(a.notAnswering).toEqual([noteKey("sha256d", v.hash!)]);
    expect(a.provablyFalse).toBe(true);
  });

  it("a pay tag for an identity with no listed notes differs from the notes", () => {
    const extra = resign([...full.tags, ["pay", pk(SK.MALLORY), "0", "1", "ff".repeat(32)]]);
    const a = audit({ offer, receipt: receipt(extra), records: relay });
    expect(a.findings.has("pay")).toBe(true);
  });

  it("equivocation compares sets: reordering or repeating tags is not equivocation", () => {
    const a = receipt(full);
    const b = receipt(resign([...full.tags].reverse()));
    expect(equivocates(a, b)).toBe(false);
    expect(equivocates(a, receipt(resign(full.tags.map((t) => (t[0] === "reward" ? ["reward", "1000", "msat"] : t)))))).toBe(true);
    expect(equivocates(a, receipt(resign(full.tags.filter((t, i) => t[0] !== "n" || i !== full.tags.findIndex((x) => x[0] === "n")))))).toBe(true);
  });

  it("property: expected amounts add up to the reward", () => {
    fc.assert(fc.property(fc.bigInt({ min: 0n, max: 1n << 50n }), (R) => {
      const r = { ...receipt(full), reward: { amount: R, unit: "sat" } };
      expect(expectedAmounts(r).reduce((x, y) => x + y, 0n)).toBe(R);
    }));
  });

  it("fuzz: parseReceipt never throws on arbitrary tags", () => {
    const val = fc.oneof(fc.constantFrom("e", "reward", "pay", "n", offer.event.id, "1000", "sat", pk(SK.ALICE), "ab".repeat(32), `sha256d:${"ab".repeat(32)}`), fc.string({ maxLength: 5 }));
    fc.assert(fc.property(fc.array(fc.array(val, { minLength: 1, maxLength: 5 }), { maxLength: 8 }), (tags) => {
      const r = parseReceipt(resign(tags), offer);
      if (r.ok) expect(r.receipt.pay.length).toBeGreaterThan(0);
    }), { numRuns: 150 });
  });
});

describe("snp05 destination request", () => {
  const issuer = pk(SK.ISSUER);
  const carol = pk(SK.CAROL);
  const reqT = destinationRequestTemplate({ identity: carol, receiptId: "ab".repeat(32), amount: 222n, unit: "sat", content: "invoice please" }, NOW);
  const request = makeRumor(reqT, issuer);
  const answer = (content: string, who = carol, e = request.id, kind = 14) => makeRumor({ kind, created_at: NOW + 1, tags: [["e", e]], content }, who);
  const inv = "lnbc2220n1pjexampleqqqq";

  it("only for sat or msat, with a valid identity and receipt", () => {
    expect(() => destinationRequestTemplate({ identity: carol, receiptId: "ab".repeat(32), amount: 1n, unit: "usd", content: "" }, NOW)).toThrow(TypeError);
    expect(() => destinationRequestTemplate({ identity: "00".repeat(32), receiptId: "ab".repeat(32), amount: 1n, unit: "sat", content: "" }, NOW)).toThrow(TypeError);
    expect(() => destinationRequestTemplate({ identity: carol, receiptId: "ab", amount: 1n, unit: "sat", content: "" }, NOW)).toThrow(TypeError);
    expect(() => owedMsat(1n, "usd")).toThrow(TypeError);
    expect(owedMsat(5n, "msat")).toBe(5n);
  });

  it("pays only an exact, unpaid invoice from the identity answering this request", () => {
    expect(checkInvoiceAnswer({ request, answer: answer(inv), alreadyPaid: false })).toEqual({ pay: true, invoice: inv });
    expect(checkInvoiceAnswer({ request, answer: answer(inv.toUpperCase()), alreadyPaid: false })).toMatchObject({ pay: true });
    expect(checkInvoiceAnswer({ request, answer: answer(inv), alreadyPaid: true })).toEqual({ pay: false, reason: "paid" });
    expect(checkInvoiceAnswer({ request, answer: answer("lnbc2230n1pjexample"), alreadyPaid: false })).toEqual({ pay: false, reason: "amount" });
    expect(checkInvoiceAnswer({ request, answer: answer("lntb2220n1pjexample"), alreadyPaid: false })).toEqual({ pay: false, reason: "amount" });
    expect(checkInvoiceAnswer({ request, answer: answer("lntb2220n1pjexample"), network: "tb", alreadyPaid: false })).toMatchObject({ pay: true });
    expect(checkInvoiceAnswer({ request, answer: answer("lnbcrt2220n1pjexample"), alreadyPaid: false })).toEqual({ pay: false, reason: "amount" }); // regtest is not on lnbc
    expect(checkInvoiceAnswer({ request, answer: answer("lnbcrt2220n1pjexample"), network: "bcrt", alreadyPaid: false })).toMatchObject({ pay: true });
    expect(checkInvoiceAnswer({ request, answer: answer(inv, pk(SK.MALLORY)), alreadyPaid: false })).toEqual({ pay: false, reason: "author" });
    expect(checkInvoiceAnswer({ request, answer: answer(inv, carol, "00".repeat(32)), alreadyPaid: false })).toEqual({ pay: false, reason: "reference" });
    expect(checkInvoiceAnswer({ request, answer: answer(inv, carol, request.id, 4), alreadyPaid: false })).toEqual({ pay: false, reason: "kind" });
    expect(checkInvoiceAnswer({ request, answer: answer("not an invoice"), alreadyPaid: false })).toEqual({ pay: false, reason: "invoice" });
    expect(checkInvoiceAnswer({ request, answer: answer("LnBc2220n1x"), alreadyPaid: false })).toEqual({ pay: false, reason: "invoice" });
  });

  it("BOLT11 amounts", () => {
    expect(hrpAmountMsat("lnbc1m")).toBe(100_000_000n);
    expect(hrpAmountMsat("lnbc1")).toBe(100_000_000_000n);
    expect(hrpAmountMsat("lnbc10p")).toBe(1n);
    expect(hrpAmountMsat("lnbc1p")).toBeUndefined(); // not a whole msat
    expect(hrpAmountMsat("lnbcrt100n")).toBeUndefined();
    expect(hrpAmountMsat("lnbcrt100n", "bcrt")).toBe(10_000n);
    expect(hrpAmountMsat("lnbc100x")).toBeUndefined();
    expect(hrpAmountMsat("lnbc0100n")).toBeUndefined(); // leading zero
    expect(hrpAmountMsat("lnbc0")).toBeUndefined();
    expect(hrpAmountMsat("lntb2220n")).toBeUndefined(); // testnet is not on lnbc
    expect(hrpAmountMsat("lntb2220n", "tb")).toBe(222_000n);
    expect(hrpAmountMsat("lnbc2220n", "bcrt")).toBeUndefined();
    expect(invoiceHrp("lnbc2220n1abc1def")).toBe("lnbc2220n1abc");
    expect(invoiceHrp("1abc")).toBeUndefined();
  });

  it("fuzz: hrp parsing never throws", () => {
    fc.assert(fc.property(fc.string({ maxLength: 20 }), (s) => {
      const v = hrpAmountMsat(s);
      if (v !== undefined) expect(v >= 0n).toBe(true);
      invoiceHrp(s);
    }));
  });
});
