// P3 R10 attacks, JS side (P3F10-1 … P3F10-8, P3F10R-1…7): one test per new rule, beside the vectors the CLI and the
// vector tests already run (snp05.json `bolt11`, `zap_receipt`, `judge_payouts`, `judge_ln_payouts`, `plan_settles`).
// Each names the rule it pins.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { bech32Encode } from "../src/bech32.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import * as S from "../src/snp05/index.js";
import { SPAN_BLOCK, SpanSet } from "../src/snp05/spanset.js";
import { BECH32M, type Field, bytesField, encodeWords, invoice, toWords } from "./bolt11.js";
import { LNURL_SERVER, SK, copiedE, pk, sk, lnTable } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xb0000 + n).toString(16).padStart(64, "0");
const OF = id(0xf00);
const OP = id(0xf01);
const PH = "93".repeat(32);
const ISSUER_SK = sk(SK.ISSUER);
const ISSUER = pk(SK.ISSUER);
const SERVER_SK = sk(SK.BOB);
const SERVER = pk(SK.BOB);
const PAYEE = pk(SK.ALICE);

// ---------------------------------------------------------------------------------------------- the bolt11 grammar (P3F10-2)

describe("SNP-05 readBolt11: the grammar, and nothing more (P3F10-2, P3F10R-2)", () => {
  const p = bytesField("p", Buffer.from(PH, "hex"));
  const read = (o: Partial<Parameters<typeof invoice>[0]>) => S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, ...o }));

  it("reads the amount and the one payment hash; no amount reads with amountMsat absent", () => {
    expect(read({})).toEqual({ amountMsat: 100n, paymentHash: PH });
    expect(S.readBolt11(invoice({ paymentHash: PH }))).toEqual({ paymentHash: PH });
  });

  it("lowercase only, bech32 only, at most 7089 characters", () => {
    const inv = invoice({ amountMsat: 100n, paymentHash: PH });
    expect(S.readBolt11(inv.toUpperCase())).toBeUndefined(); // all upper case: BIP-173 allows it, the grammar does not
    expect(S.readBolt11(inv.slice(0, 20) + inv[20]!.toUpperCase() + inv.slice(21))).toBeUndefined();
    expect(read({ constant: BECH32M })).toBeUndefined();
    // pad to exactly 7089 and 7090 characters with unknown fields (each at most 1023 words)
    const pad = (k: number): Field[] => {
      const out: Field[] = [];
      for (; k > 1003; k -= 1003) out.push(["v", Array<number>(1000).fill(0)]);
      out.push(["v", Array<number>(k - 3).fill(0)]);
      return out;
    };
    const n = 7089 - invoice({ amountMsat: 100n, paymentHash: PH }).length;
    expect(invoice({ amountMsat: 100n, paymentHash: PH, extra: pad(n) }).length).toBe(7089);
    expect(invoice({ amountMsat: 100n, paymentHash: PH, extra: pad(n + 1) }).length).toBe(7090);
    expect(read({ extra: pad(n) })).toEqual({ amountMsat: 100n, paymentHash: PH });
    expect(read({ extra: pad(n + 1) })).toBeUndefined();
    for (const junk of [undefined, null, 7, {}, ""]) expect(S.readBolt11(junk as never)).toBeUndefined();
  });

  it("the hrp: ln, a currency of a–z, 1 to 19 digits without leading zeros (P3F11-1) and a multiplier; p ends in 0; at most ⌊(2^63 − 1)/10⌋ msat", () => {
    const at = (hrp: string) => S.readBolt11(invoice({ hrp, paymentHash: PH }));
    expect(at("bc1")?.amountMsat).toBe(100_000_000_000n);
    expect(at("bc1m")?.amountMsat).toBe(100_000_000n);
    expect(at("bc1u")?.amountMsat).toBe(100_000n);
    expect(at("bc1n")?.amountMsat).toBe(100n);
    expect(at("bc10p")?.amountMsat).toBe(1n);
    expect(at("bc001n")).toBeUndefined(); // leading zeros (P3F11-1 reverses P3F10R-2(c))
    expect(at("bc01n")).toBeUndefined();
    expect(at("bc0n")?.amountMsat).toBe(0n);
    expect(at("bcrt25m")?.amountMsat).toBe(2_500_000_000n);
    expect(at("tbs")).toEqual({ paymentHash: PH }); // currency "tbs", no amount
    expect(at("bcm")).toEqual({ paymentHash: PH }); // currency "bcm": a multiplier needs digits
    expect(at("bc1p")).toBeUndefined(); // a tenth of a msat
    expect(at("bc15p")).toBeUndefined();
    expect(at(`bc${S.MAX_ZAP_MSAT * 10n}p`)?.amountMsat).toBe(S.MAX_ZAP_MSAT);
    expect(at(`bc${S.MAX_ZAP_MSAT * 10n + 10n}p`)).toBeUndefined();
    expect(at("bc9223372")?.amountMsat).toBe(922_337_200_000_000_000n);
    expect(at("bc9223373")).toBeUndefined(); // whole units past the bound
    for (const bad of ["", "1", "bc1x", "bc1mm", "bc1m0", "BC1n", "bc-1n", "b2c1n"]) expect(at(bad), bad).toBeUndefined();
    expect(S.readBolt11(encodeWords("lb", [...Array<number>(7).fill(0), 1, 1, 20, ...toWords(Buffer.from(PH, "hex")), ...Array<number>(104).fill(0)]))).toBeUndefined(); // not ln
  });

  it("the data: a 7-word timestamp, fields that end exactly at the 104-word signature; a field cut short or 1–2 words left over do not read", () => {
    expect(read({ tail: [0] })).toBeUndefined();
    expect(read({ tail: [0, 0] })).toBeUndefined();
    expect(read({ tail: [0, 0, 0] })).toEqual({ amountMsat: 100n, paymentHash: PH }); // a whole empty field of type q
    expect(read({ tail: [3, 0, 5, 1] })).toBeUndefined(); // a field of 5 words with 1
    expect(S.readBolt11(encodeWords("lnbc1n", [1, 2, 3]))).toBeUndefined(); // too short for a timestamp and a signature
    expect(S.readBolt11(encodeWords("lnbc1n", Array<number>(110).fill(0)))).toBeUndefined();
  });

  it("exactly one p of 52 words, its last 4 bits 0; every other field skipped, of any type, size or count", () => {
    const f = (fields: Field[]) => S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, fields }));
    expect(f([p])).toEqual({ amountMsat: 100n, paymentHash: PH }); // no s, no h, no d
    expect(f([])).toBeUndefined();
    expect(f([p, p])).toBeUndefined();
    expect(f([["p", toWords(new Uint8Array(31))]])).toBeUndefined();
    expect(f([["p", [...toWords(Buffer.from(PH, "hex")), 0]]])).toBeUndefined(); // 53 words
    const w = toWords(Buffer.from(PH, "hex"));
    expect(f([["p", [...w.slice(0, 51), w[51]! | 1]]])).toBeUndefined(); // a padding bit set
    const junk: Field[] = [["h", [1]], ["h", [2, 3]], ["d", [31, 31, 31]], ["x", Array<number>(40).fill(31)], ["n", [0]], ["9", [0, 0, 1]], ["c", []], ["s", []], ["r", [5]], ["f", []]];
    expect(f([...junk, p, ...junk])).toEqual({ amountMsat: 100n, paymentHash: PH });
  });

  it("property: an invoice of random other fields around one p reads its amount and hash; one changed data character never reads", () => {
    const letters = "qzry9x8gf2tvdw0s3jn54khce6mua7l"; // every type but p
    fc.assert(
      fc.property(
        fc.bigInt({ min: 0n, max: S.MAX_ZAP_MSAT }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.array(fc.tuple(fc.constantFrom(...letters), fc.array(fc.integer({ min: 0, max: 31 }), { maxLength: 70 })), { maxLength: 5 }),
        fc.nat(),
        (amount, h, others, at) => {
          const hex = Buffer.from(h).toString("hex");
          const fields: Field[] = [...others, bytesField("p", h), ...others];
          const inv = invoice({ amountMsat: amount, paymentHash: hex, fields });
          expect(S.readBolt11(inv)).toEqual({ amountMsat: amount, paymentHash: hex });
          const i = inv.lastIndexOf("1") + 1 + (at % (inv.length - inv.lastIndexOf("1") - 1));
          const c = inv[i] === "q" ? "p" : "q";
          expect(S.readBolt11(inv.slice(0, i) + c + inv.slice(i + 1))).toBeUndefined(); // the checksum catches it
        },
      ),
      { numRuns: 200 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- readZapReceipt (P3F10-1…4)

/** A zap request and its receipt, by default one the reader reads. */
function receipt(o: { reqTags?: string[][]; inv?: string; reqEdit?: (r: NostrEvent) => NostrEvent; receiptEdit?: (r: NostrEvent) => NostrEvent; reqP?: string } = {}): NostrEvent {
  const request = signEvent(
    S.zapRequestTemplate({ payee: o.reqP ?? PAYEE, amountMsat: 100n, relays: ["wss://relay.example.com"], tags: o.reqTags ?? [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]], content: "", createdAt: 1700000000 }),
    ISSUER_SK,
  );
  const r = o.reqEdit ? o.reqEdit(request) : request;
  const desc = S.canonicalZapRequest(r) ?? JSON.stringify(r);
  const ev = signEvent({ kind: S.KIND_ZAP_RECEIPT, created_at: 1700000005, tags: [["p", o.reqP ?? PAYEE], ["bolt11", o.inv ?? invoice({ amountMsat: 100n, paymentHash: PH })], ["description", desc], ...copiedE(r)], content: "" }, SERVER_SK);
  return o.receiptEdit ? o.receiptEdit(ev) : ev;
}
const reads = (e: unknown) => S.readZapReceipt(e).ok;

describe("SNP-05 readZapReceipt: the R10 reading (P3F10-1, P3F10-2, P3F10-3, P3F10-4)", () => {
  it("a built receipt reads: p the payee, the bolt11 read by the grammar", () => {
    const r = S.readZapReceipt(receipt());
    expect(r.ok && [r.paid.zap.payee, r.paid.paymentHash, r.paid.receiptPubkey]).toEqual([PAYEE, PH, SERVER]);
  });

  it("an lnurl tag on the zap request, in any form, valueless included, is receipt-invalid (P3F10-1)", () => {
    const base = [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]];
    const lnurl = bech32Encode("lnurl", new TextEncoder().encode("https://ln.example/p"));
    for (const t of [["lnurl", lnurl], ["lnurl", lnurl.toUpperCase()], ["lnurl", "user@ln.example"], ["lnurl", ""], ["lnurl"], ["lnurl", lnurl, "x"]])
      expect(reads(receipt({ reqTags: [...base, t] })), JSON.stringify(t)).toBe(false);
    expect(reads(receipt({ reqTags: [...base, ["lnurlx", lnurl]] }))).toBe(true); // another tag name
  });

  it("the invoice's h, d, x, n, 9 and signature are never read (P3F10-2): an h over other bytes reads", () => {
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: "ab".repeat(32) }) }))).toBe(true);
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH, description: "anything" }) }))).toBe(true);
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH, extra: [["x", Array<number>(30).fill(31)], ["n", [1]], ["9", [0]]] }) }))).toBe(true);
    // the grammar still decides: no amount, an upper-case or bech32m invoice, two p fields
    expect(reads(receipt({ inv: invoice({ paymentHash: PH }) }))).toBe(false);
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH }).toUpperCase() }))).toBe(false);
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH, constant: BECH32M }) }))).toBe(false);
    expect(reads(receipt({ inv: invoice({ amountMsat: 100n, paymentHash: PH, extra: [bytesField("p", Buffer.from(PH, "hex"))] }) }))).toBe(false);
  });

  it("sig is 128 lowercase hex on the receipt and on the request inside description, id and pubkey 64 (P3F10-3)", () => {
    const b = receipt();
    expect(reads({ ...b, sig: b.sig.toUpperCase() })).toBe(false);
    expect(reads({ ...b, id: b.id.toUpperCase() })).toBe(false);
    expect(reads({ ...b, pubkey: b.pubkey.toUpperCase() })).toBe(false);
    // the request's sig re-cased inside the description, the receipt re-signed over it: the strict reader refuses
    const recased = (r: NostrEvent) => ({ ...r, sig: r.sig.toUpperCase() });
    const ev = receipt({ reqEdit: recased });
    expect(ev.tags[2]![1]).toMatch(/"sig":"[0-9A-F]{128}"}$/);
    expect(reads(ev)).toBe(false);
  });

  it("the description goes through the strict SNP-01 reader: a created_at past 2^53 − 1, a duplicate key, an unknown key", () => {
    const desc = (f: (d: string) => string) => {
      const b = receipt();
      const tags = b.tags.map((t) => (t[0] === "description" ? ["description", f(t[1]!)] : t));
      return signEvent({ kind: b.kind, created_at: b.created_at, tags, content: "" }, SERVER_SK);
    };
    expect(reads(desc((d) => d))).toBe(true);
    expect(reads(desc((d) => d.replace(/"created_at":\d+/, '"created_at":9007199254740993')))).toBe(false);
    expect(reads(desc((d) => d.replace('{"id":', '{"id":"00","id":')))).toBe(false);
    expect(reads(desc((d) => d.replace('{"id":', '{"relay":"x","id":')))).toBe(false);
  });

  it("p is the payee's key (P3F10-4): any 64-hex p reads, the receipt's p the request's", () => {
    for (const p of [PAYEE, SERVER, ISSUER, "ab".repeat(32)]) expect(reads(receipt({ reqP: p })), p).toBe(true);
    expect(reads(receipt({ receiptEdit: (r) => signEvent({ kind: r.kind, created_at: r.created_at, tags: [["p", SERVER], ...r.tags.slice(1)], content: "" }, SERVER_SK) }))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- p is the payee (P3F10-4)

describe("SNP-05: p is the payee, the signer the ledger's server key (P3F10-4)", () => {
  it("checkInvoice pays whatever key p names; zappable still required", () => {
    const zr = signEvent(S.zapRequestTemplate({ payee: PAYEE, amountMsat: 21_000n, relays: ["wss://r.example"], tags: [], content: "", createdAt: 1 }), ISSUER_SK);
    const server = { minSendable: 1000n, maxSendable: 10n ** 9n, allowsNostr: true, nostrPubkey: SERVER };
    const inv = { amountMsat: 21_000n, descriptionHash: S.descriptionHash(zr)!, network: "lnbc", paymentHash: PH };
    expect(S.checkInvoice(zr, server, inv, "lnbc")).toBeUndefined();
    expect(S.checkInvoice(zr, { ...server, nostrPubkey: PAYEE }, inv, "lnbc")).toBeUndefined();
    expect(S.checkInvoice(zr, { ...server, allowsNostr: false }, inv, "lnbc")).toBe("the LNURL-pay server does not answer allowsNostr with a nostrPubkey");
  });

  it("receipt-signer is the ledger's key alone: the request's p is never compared with it", () => {
    const l = ledger();
    for (const p of [PAYEE, SERVER, "ab".repeat(32), undefined]) {
      const z = { ...payout(1, [single(1)]), payee: p };
      expect(view(S.judgePayouts([pay(z, 1, 5, LNURL_SERVER)], l)), String(p)).toEqual([[id(901), null, 10n]]);
    }
    expect(view(S.judgePayouts([pay(payout(1, [single(1)]), 1, 5, PAYEE)], l))).toEqual([[id(901), "receipt-signer", 0n]]);
  });
});

// ---------------------------------------------------------------------------------------------- the e tag (P3F10-5)

/** Periods 1..50 of OF, receipt id(k) the final part of period k; id(100 + k) of OP's period k; 10 msat each. */
function ledger(): S.Ledger {
  return {
    issuer: () => ISSUER,
    serverKey: (k) => k === LNURL_SERVER,
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => {
      const k = parseInt(r, 16);
      if (k >= 1 && k <= 50) return { offer: OF, pot: false, period: k, final: true };
      if (k >= 101 && k <= 150) return { offer: OP, pot: false, period: k - 100, final: true };
      return undefined;
    },
    owed: (s) => BigInt(s.to - s.from + 1) * 10n,
  };
}
const single = (p: number, m = "10") => ["settles", id(p), m];
/** A payout zap with tags `tags` after its payee tag, its e by default OF. */
const payout = (n: number, tags: string[][], e: string[][] = [["e", OF]]): S.PayoutZap => ({
  id: id(1000 + n),
  createdAt: 1,
  signer: ISSUER,
  payee: PAYEE,
  amountMsat: tags.reduce((s, t) => s + BigInt(t[2]!), 0n),
  tags: [["payee", PAYEE], ...e, ...tags],
});
const pay = (z: S.PayoutZap, n: number, at: number, by = LNURL_SERVER, ph = hash(n)): S.PaidZap => ({ zap: z, paymentHash: ph, receiptId: id(900 + n), receiptPubkey: by, receiptCreatedAt: at });
const view = (vs: readonly S.PayoutVerdict[]) => vs.map((v) => [v.paid.receiptId, v.error instanceof S.ReceiptError ? v.error.reason : v.error ? "zap" : null, v.paidMsat]);

describe("SNP-05: a payout's one e tag names its offer (P3F10-5, P3F10R-3)", () => {
  it("judgePayouts: no e, an upper-case, short or valueless e, two e, or a held receipt of another offer settles nothing (zap level)", () => {
    const l = ledger();
    const bad: [string, string[][]][] = [
      ["no e", []],
      ["upper case", [["e", OF.toUpperCase()]]],
      ["63 hex", [["e", OF.slice(1)]]],
      ["no value", [["e"]]],
      ["empty", [["e", ""]]],
      ["two e", [["e", OF], ["e", OF]]],
      ["e of OP", [["e", OP]]],
    ];
    for (const [name, e] of bad) {
      const [v] = S.judgePayouts([pay(payout(1, [single(1)], e), 1, 5)], l);
      expect(v!.error, name).toBeInstanceOf(S.SettlesError);
      expect([v!.spans, v!.refused, v!.paidMsat], name).toEqual([[], [], 0n]);
    }
    expect(S.judgePayouts([pay(payout(1, [single(1)], [["e"]]), 1, 5)], l)[0]!.error).toBeInstanceOf(S.PayoutOfferError);
    // a 3rd element is ignored; the receipt of another offer beside a good one refuses the whole zap
    expect(view(S.judgePayouts([pay(payout(1, [single(1)], [["e", OF, "wss://r", "root"]]), 1, 5)], l))).toEqual([[id(901), null, 10n]]);
    expect(view(S.judgePayouts([pay(payout(1, [single(1), single(101)]), 1, 5)], l))).toEqual([[id(901), "zap", 0n]]);
  });

  it("an e naming an offer the reader holds no receipt of makes the tags unknown, never an error", () => {
    const [v] = S.judgePayouts([pay(payout(1, [single(77)], [["e", id(0xf09)]]), 1, 5)], ledger());
    expect([v!.error, v!.refused]).toEqual([undefined, [{ index: 0, reason: "unknown" }]]);
  });

  it("a refused zap blocks nothing: the next payout with its e settles the period", () => {
    expect(view(S.judgePayouts([pay(payout(1, [single(1)], []), 1, 5), pay(payout(2, [single(1)]), 2, 6)], ledger()))).toEqual([[id(901), "zap", 0n], [id(902), null, 10n]]);
  });

  it("ln: guests: one e naming the periods' offer, else the zap pays nothing", () => {
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: (k) => k === LNURL_SERVER, ...lnTable((o, s) => ((o === OF || o === OP) && s === 0 ? { end: 10, msat: 5n } : undefined)) };
    const p0 = { offer: OF, start: 0, end: 10, msat: 5n };
    const good = S.lnGuestPayout("g@ex.com", [p0]);
    expect(good.tags).toEqual([["payee", "ln:g@ex.com"], ["e", OF], S.lnPeriodTag(p0)]);
    const lz = (tags: string[][]): S.PayoutZap => ({ id: id(1), createdAt: 1, signer: ISSUER, payee: LNURL_SERVER, amountMsat: 5n, tags });
    const judge = (tags: string[][]) => S.judgeLnPayouts([pay(lz(tags), 1, 5)], "g@ex.com", ln)[0]!;
    expect(judge(good.tags).paidMsat).toBe(5n);
    for (const tags of [
      [["payee", "ln:g@ex.com"], S.lnPeriodTag(p0)],
      [["payee", "ln:g@ex.com"], ["e", OF], ["e", OF], S.lnPeriodTag(p0)],
      [["payee", "ln:g@ex.com"], ["e", OP], S.lnPeriodTag(p0)],
      [["payee", "ln:g@ex.com"], ["e", OF.toUpperCase()], S.lnPeriodTag(p0)],
    ]) {
      const v = judge(tags);
      expect(v.error, JSON.stringify(tags[1])).toBeInstanceOf(S.SettlesError);
      expect(v.paidMsat).toBe(0n);
    }
    expect(() => S.parseLnPeriods([["e", OP], S.lnPeriodTag(p0)], 5n)).toThrow(S.PayoutOfferError);
  });

  it("the issuer's books: its own pending or settled zap without a valid e still names its tags' periods (N2SF-29)", () => {
    const l = ledger();
    const due = [1, 2].map((p) => ({ receipt: id(p), period: p }));
    const plan = (sent: S.Sent[]) => S.planSettles(due, sent, l, undefined, S.MAX_ZAP_MSAT).tags.map(S.settlesTag);
    for (const e of [[], [["e", OF.toUpperCase()]], [["e", OF], ["e", OF]], [["e", OP]]]) {
      const z = payout(1, [single(1)], e);
      expect(plan([{ zap: z, paymentHash: hash(1), state: "pending" }]), JSON.stringify(e)).toEqual([single(2)]);
      expect(plan([{ zap: z, paymentHash: hash(1), state: "settled" }]), JSON.stringify(e)).toEqual([single(2)]);
      expect(plan([{ zap: z, paymentHash: hash(1), state: "failed" }]), JSON.stringify(e)).toEqual([single(1), single(2)]);
    }
  });

  it("planLnPeriods: a pending zap without its e still names its period (N2SF-29)", () => {
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, ...lnTable((o, s) => (o === OF && s === 0 ? { end: 10, msat: 5n } : undefined)) };
    const p0 = { offer: OF, start: 0, end: 10, msat: 5n };
    const zap = (tags: string[][]): S.PayoutZap => ({ id: id(1), createdAt: 1, signer: ISSUER, payee: LNURL_SERVER, amountMsat: 5n, tags });
    const sent = (tags: string[][]): S.Sent[] => [{ zap: zap(tags), paymentHash: hash(1), state: "pending" }];
    expect(S.planLnPeriods([p0], sent(S.lnGuestPayout("g@ex.com", [p0]).tags), "g@ex.com", ln, undefined, S.MAX_ZAP_MSAT).periods).toEqual([]);
    expect(S.planLnPeriods([p0], sent([["payee", "ln:g@ex.com"], S.lnPeriodTag(p0)]), "g@ex.com", ln, undefined, S.MAX_ZAP_MSAT).periods).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------- builders (P3F10R-5)

describe("SNP-05 payoutZap: p the payee, its payee tag, its e, then the settles tags (P3F10R-5)", () => {
  it("writes the request a reader judges, round trip through a signed receipt", () => {
    const settles = [{ first: id(1), msat: 10n }, { first: id(2), msat: 30n, last: id(4) }];
    const z = S.payoutZap(PAYEE, OF, settles, ["wss://relay.example.com"], 1700000000);
    expect(z).toEqual({ payee: PAYEE, amountMsat: 40n, relays: ["wss://relay.example.com"], tags: [["payee", PAYEE], ["e", OF], ["settles", id(1), "10"], ["settles", id(2), "30", id(4)]], content: "", createdAt: 1700000000 });
    const req = signEvent(S.zapRequestTemplate(z), ISSUER_SK);
    const desc = S.canonicalZapRequest(req)!;
    const ev = signEvent({ kind: S.KIND_ZAP_RECEIPT, created_at: 1700000005, tags: [["p", PAYEE], ["bolt11", invoice({ amountMsat: 40n, paymentHash: PH })], ["description", desc], ...copiedE(req)], content: "" }, sk(SK.CAROL));
    const r = S.readZapReceipt(ev);
    if (!r.ok) throw new Error("not read");
    const l: S.Ledger = { ...ledger(), serverKey: (k) => k === pk(SK.CAROL), receipt: (x) => (parseInt(x, 16) <= 4 ? { offer: OF, pot: false, period: parseInt(x, 16), final: true } : undefined) };
    const [v] = S.judgePayouts([r.paid], l);
    expect([v!.error, v!.paidMsat]).toEqual([undefined, 40n]);
  });

  it("refuses a payee or offer not 64 lowercase hex, and tags that would not parse", () => {
    expect(() => S.payoutZap(PAYEE.toUpperCase(), OF, [{ first: id(1), msat: 1n }], [], 1)).toThrow(S.PayeeError); // P3R11-UX-L01
    expect(() => S.payoutZap(PAYEE, "o", [{ first: id(1), msat: 1n }], [], 1)).toThrow(S.PayoutOfferError);
    expect(() => S.payoutZap(PAYEE, OF, [], [], 1)).toThrow(S.SettlesError);
    expect(() => S.payoutZap(PAYEE, OF, [{ first: id(1), msat: 1n }, { first: id(1), msat: 1n }], [], 1)).toThrow(S.SettlesError);
  });
});

// ---------------------------------------------------------------------------------------------- the settled set (P3F10-6)

describe("SNP-05: the settled set is a chunked sorted list (P3F10-6, P3R10-LAT-02)", () => {
  it("overlaps agrees with a linear scan on small and block-splitting histories; blocks stay non-empty, bounded, in order", () => {
    let seed = 7;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) % 2 ** 31;
      return seed % n;
    };
    for (let round = 0; round < 60; round++) {
      const [inserts, width] = round >= 50 ? [6000, 40000] : [64, 200];
      const set = new SpanSet();
      const lin: S.Span[] = [];
      const linHas = (sp: S.Span) => lin.some((x) => x.from <= sp.to && sp.from <= x.to);
      for (let k = 0; k < inserts; k++) {
        const a = rnd(width);
        const sp: S.Span = { offer: OF, pot: false, from: a, to: a + rnd(6) };
        const has = linHas(sp);
        if (k % 7 === 0 || inserts === 64) expect(set.overlaps(sp)).toBe(has);
        if (!has) {
          set.insert(sp);
          lin.push(sp);
        }
      }
      for (const blk of set.blocks) expect(blk.length > 0 && blk.length <= SPAN_BLOCK).toBe(true);
      const all = set.all();
      expect(all.length).toBe(lin.length);
      for (let i = 1; i < all.length; i++) expect(all[i - 1]!.to < all[i]!.from).toBe(true);
      if (round >= 50) expect(set.blocks.length).toBeGreaterThan(1);
    }
    expect(new SpanSet().overlaps({ offer: OF, pot: false, from: 1, to: 1 })).toBe(false);
  });

  it("newest first: judging 80 000 one-period payouts costs at most 8× judging 20 000 (best of 3; near-linear is ≈4.6×, quadratic 16×)", () => {
    const l: S.Ledger = { ...ledger(), receipt: (r) => ({ offer: OF, pot: false, period: parseInt(r, 16), final: true }) };
    const payouts = (n: number) =>
      Array.from({ length: n }, (_, k) => {
        const z: S.PayoutZap = { id: id(1 + k), createdAt: 1, signer: ISSUER, amountMsat: 10n, tags: [["payee", PAYEE], ["e", OF], ["settles", id(1 + k), "10"]] };
        return { zap: z, paymentHash: id(0x10000000 + k), receiptId: id(0x20000000 + k), receiptPubkey: LNURL_SERVER, receiptCreatedAt: 1000 + n - 1 - k }; // the newest period settled first
      });
    const best = (n: number) => {
      const ps = payouts(n);
      let b = Infinity;
      for (let r = 0; r < 3; r++) {
        const t = performance.now();
        const vs = S.judgePayouts(ps, l);
        b = Math.min(b, performance.now() - t);
        vs.forEach((v, i) => {
          if (v.error || v.refused.length !== 0 || v.spans.length !== 1 || v.spans[0]!.from !== n - i) throw new Error(`n ${n} payout ${i}`);
        });
      }
      return b;
    };
    best(5000); // warm up the JIT
    // A 4× size gap separates near-linear (≈4.6×) from quadratic (16×) with room for a shared runner's noise:
    // the 2× gap (2.1× vs 4×) failed CI at 3.25 against 3.2 (2026-12-03).
    const small = best(20_000);
    const large = best(80_000);
    expect(large / small, `20k ${small.toFixed(0)} ms, 80k ${large.toFixed(0)} ms`).toBeLessThanOrEqual(8);
  }, 120_000);
});
