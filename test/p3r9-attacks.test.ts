// P3 R9 attacks, JS side (P3F9-1 … P3F9-8, P3F9P-1…12 and the JS findings P3R9-LAT-01, MON-02, AUD-03, UX-L03,
// COR-03, AUD-04): one test per new rule, beside the vectors the CLI and the vector tests already run. Each names the
// rule it pins.
import { schnorr } from "@noble/curves/secp256k1.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { bech32Encode } from "../src/bech32.js";
import { sha256Hex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import * as snp03 from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import { type Field, NODE_PUB, bytesField, encodeWords, invoice, numField, toWords } from "./bolt11.js";
import { LNURL_SERVER, NOW, SK, pk, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xb0000 + n).toString(16).padStart(64, "0");

// ---------------------------------------------------------------------------------------------- readZapReceipt (P3F9-1)

const SERVER_SK = sk(SK.BOB);
const SERVER = pk(SK.BOB);
const ISSUER_SK = sk(SK.ISSUER);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const PH = "93".repeat(32);

interface Built {
  readonly receipt: NostrEvent;
  readonly request: NostrEvent;
  readonly description: string;
}

/** A zap request and its receipt, each part overridable; by default one the reader reads. */
function build(o: { amount?: bigint; reqTags?: string[][]; reqP?: string; reqSigner?: Uint8Array; desc?: (d: string) => string; inv?: (h: string) => string; receiptTags?: (t: string[][]) => string[][]; createdAt?: number; kind?: number; signer?: Uint8Array } = {}): Built {
  const amount = o.amount ?? 100n;
  const request = signEvent(
    S.zapRequestTemplate({ payee: o.reqP ?? SERVER, amountMsat: amount, relays: ["wss://relay.example.com"], tags: o.reqTags ?? [["payee", PAYEE], ["settles", id(1), String(amount)]], content: "", createdAt: 1700000000 }),
    o.reqSigner ?? ISSUER_SK,
  );
  const canon = S.canonicalZapRequest(request)!;
  const description = o.desc ? o.desc(canon) : canon;
  const h = sha256Hex(new TextEncoder().encode(description));
  const bolt11 = o.inv ? o.inv(h) : invoice({ amountMsat: amount, paymentHash: PH, descriptionHash: h });
  const tags = [["p", o.reqP ?? SERVER], ["bolt11", bolt11], ["description", description]];
  const receipt = signEvent({ kind: o.kind ?? S.KIND_ZAP_RECEIPT, created_at: o.createdAt ?? 1700000005, tags: o.receiptTags ? o.receiptTags(tags) : tags, content: "" }, o.signer ?? SERVER_SK);
  return { receipt, request, description };
}
const reads = (e: unknown) => S.readZapReceipt(e).ok;

describe("SNP-05 readZapReceipt: a receipt counts only once read in full (P3F9-1, P3F9P-2…5, P3F9P-11)", () => {
  it("a built receipt reads, every field from the events; one code for every refusal", () => {
    const b = build();
    const r = S.readZapReceipt(b.receipt);
    expect(r).toEqual({
      ok: true,
      paid: {
        zap: { id: b.request.id, createdAt: 1700000000, signer: ISSUER, payee: SERVER, amountMsat: 100n, tags: [["payee", PAYEE], ["settles", id(1), "100"]] },
        paymentHash: PH,
        receiptId: b.receipt.id,
        receiptPubkey: SERVER,
        receiptCreatedAt: 1700000005,
      },
    });
    expect(S.readZapReceipt({ ...b.receipt, kind: 9734 })).toEqual({ ok: false, reason: "receipt-invalid" });
    for (const junk of [null, undefined, 7, "x", [], {}, { ...b.receipt, sig: undefined }]) expect(S.readZapReceipt(junk)).toEqual({ ok: false, reason: "receipt-invalid" });
  });

  it("the receipt's own signature and id: a re-signed, retagged or re-timed receipt never reads under the old signature", () => {
    const b = build();
    expect(reads({ ...b.receipt, created_at: b.receipt.created_at + 1 })).toBe(false);
    expect(reads({ ...b.receipt, tags: [...b.receipt.tags, ["e", id(5)]] })).toBe(false);
    expect(reads({ ...b.receipt, pubkey: ISSUER })).toBe(false);
    expect(reads({ ...b.receipt, relay: "wss://x" })).toBe(false); // a key no event has
  });

  it("created_at is not bounded by the reader: 2^53 reads (judgePayouts places it); a value JSON.parse rounded never reads", () => {
    const b = build({ createdAt: 2 ** 53 });
    const r = S.readZapReceipt(b.receipt);
    expect(r.ok && r.paid.receiptCreatedAt).toBe(2 ** 53);
    const v = S.judgePayouts([(r as Any).paid], { issuer: () => ISSUER, serverKey: (k) => k === SERVER, payee: () => PAYEE, allFinal: () => true, receipt: () => ({ offer: "o", pot: false, period: 1, final: true }), owed: () => 100n });
    expect((v[0]!.error as S.ReceiptError).reason).toBe("created-at-range");
    // 2^53 + 1 written in the text and signed over: JSON.parse reads 2^53, the id is over the written value, so the
    // receipt does not read (never read as another time)
    const base = build().receipt;
    const ser = `[0,"${SERVER}",${2n ** 53n + 1n},9735,${JSON.stringify(base.tags)},""]`;
    const eid = sha256Hex(new TextEncoder().encode(ser));
    const sig = Buffer.from(schnorr.sign(Buffer.from(eid, "hex"), SERVER_SK)).toString("hex");
    const text = `{"id":"${eid}","pubkey":"${SERVER}","created_at":${2n ** 53n + 1n},"kind":9735,"tags":${JSON.stringify(base.tags)},"content":"","sig":"${sig}"}`;
    expect(JSON.parse(text).created_at).toBe(2 ** 53);
    expect(reads(JSON.parse(text))).toBe(false);
    expect(reads({ ...build().receipt, created_at: -1 })).toBe(false);
    expect(reads({ ...build().receipt, created_at: 1.5 })).toBe(false);
  });

  it("exactly one p, one bolt11, one description; no nonce tag on the receipt or the request (P3F9P-3), whatever its length", () => {
    expect(reads(build({ receiptTags: (t) => [...t, ["nonce"]] }).receipt)).toBe(false);
    expect(reads(build({ receiptTags: (t) => [...t, ["nonce", "1", "8"]] }).receipt)).toBe(false);
    expect(reads(build({ reqTags: [["payee", PAYEE], ["settles", id(1), "100"], ["nonce", "0", "0"]] }).receipt)).toBe(false);
    expect(reads(build({ receiptTags: (t) => [t[0]!, ["p"], t[1]!, t[2]!] }).receipt)).toBe(false); // a bare second p
    expect(reads(build({ receiptTags: (t) => [["p"], t[1]!, t[2]!] }).receipt)).toBe(false); // a p with no value
    expect(reads(build({ receiptTags: (t) => [t[0]!, t[1]!, ["description"]] }).receipt)).toBe(false);
  });

  it("the description is the request's canonical serialization byte for byte (P3F9P-5): a duplicate key, __proto__, whitespace, an escape spelled another way", () => {
    // each variant is hashed by its own invoice, so only the byte rule refuses it
    const dup = (d: string) => d.replace('{"id":', '{"id":"00","id":');
    expect(reads(build({ desc: dup }).receipt)).toBe(false);
    expect(reads(build({ desc: (d) => d.replace('{"id":', '{"__proto__":{},"id":') }).receipt)).toBe(false);
    expect(reads(build({ desc: (d) => `${d} ` }).receipt)).toBe(false);
    expect(reads(build({ desc: (d) => d.replace('"kind":9734', '"kind":9734.0') }).receipt)).toBe(false);
    expect(reads(build({ desc: (d) => d.replace("wss://relay.example.com", "wss:\\/\\/relay.example.com") }).receipt)).toBe(false);
    for (const d of ["[]", '"x"', "1", "null", "{", ""]) expect(reads(build({ desc: () => d }).receipt), d).toBe(false);
  });

  it("the request read as NIP-57 reads it: an lnurl to https (or http .onion), at most one e and one P of 64 hex (any case), an amount ≤ 2^63 − 1 (P3F9P-11)", () => {
    const base = [["payee", PAYEE], ["settles", id(1), "100"]];
    const lnurl = (u: string) => bech32Encode("lnurl", new TextEncoder().encode(u));
    expect(reads(build({ reqTags: [...base, ["lnurl", lnurl("https://ln.example/p")]] }).receipt)).toBe(true);
    expect(reads(build({ reqTags: [...base, ["lnurl", lnurl("https://ln.example/p").toUpperCase()]] }).receipt)).toBe(true);
    expect(reads(build({ reqTags: [...base, ["lnurl", lnurl("http://abc.onion/p")]] }).receipt)).toBe(true);
    for (const bad of [lnurl("http://ln.example/p"), lnurl("ftp://ln.example"), "user@ln.example", "lnurl1qqqq", bech32Encode("lnurx", new TextEncoder().encode("https://x"))])
      expect(reads(build({ reqTags: [...base, ["lnurl", bad]] }).receipt), bad).toBe(false);
    expect(reads(build({ reqTags: [...base, ["e", "AB".repeat(32)]] }).receipt)).toBe(true);
    expect(reads(build({ reqTags: [...base, ["e", id(1)], ["e", id(2)]] }).receipt)).toBe(false);
    expect(reads(build({ reqTags: [...base, ["P", "zz".repeat(32)]] }).receipt)).toBe(false);
    expect(reads(build({ reqTags: [...base, ["P", ISSUER], ["P", ISSUER]] }).receipt)).toBe(false);
    const max = 2n ** 63n - 1n;
    expect(reads(build({ amount: max, reqTags: [["payee", PAYEE], ["settles", id(1), String(max)]], inv: (h) => invoice({ hrp: `bc${max * 10n}p`, paymentHash: PH, descriptionHash: h }) }).receipt)).toBe(true);
    const over = 2n ** 63n;
    expect(reads(build({ amount: over, reqTags: [["payee", PAYEE], ["settles", id(1), String(over)]], inv: (h) => invoice({ hrp: `bc${over * 10n}p`, paymentHash: PH, descriptionHash: h }) }).receipt)).toBe(false);
  });

  it("binding: the invoice's h is sha256 of the description, its amount the request's (±1 msat), the receipt's p the request's; a stranger's or a re-signed request never reads as the issuer's", () => {
    expect(reads(build({ inv: () => invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: "00".repeat(32) }) }).receipt)).toBe(false);
    expect(reads(build({ inv: (h) => invoice({ amountMsat: 99n, paymentHash: PH, descriptionHash: h }) }).receipt)).toBe(false);
    expect(reads(build({ inv: (h) => invoice({ amountMsat: 101n, paymentHash: PH, descriptionHash: h }) }).receipt)).toBe(false);
    expect(reads(build({ inv: (h) => invoice({ paymentHash: PH, descriptionHash: h }) }).receipt)).toBe(false); // no amount
    expect(reads(build({ inv: (h) => invoice({ amountMsat: 100n, paymentHash: PH, description: h }) }).receipt)).toBe(false); // a d, not an h
    expect(reads(build({ receiptTags: (t) => [["p", ISSUER], t[1]!, t[2]!] }).receipt)).toBe(false);
    // the description's request with a forged signature
    expect(reads(build({ desc: (d) => d.replace(/"sig":"[0-9a-f]{2}/, '"sig":"00') }).receipt)).toBe(false);
    // a stranger's request reads (the reader is not the ledger): its signer is what judgePayouts refuses
    const st = S.readZapReceipt(build({ reqSigner: sk(SK.MALLORY) }).receipt);
    expect(st.ok && st.paid.zap.signer).toBe(pk(SK.MALLORY));
  });

  it("property: one character changed anywhere in the bolt11 never reads as the same payment", () => {
    const b = build();
    const bolt = b.receipt.tags[1]![1]!;
    fc.assert(
      fc.property(fc.integer({ min: 0, max: bolt.length - 1 }), fc.constantFrom(..."qpzry9x8gf2tvdw0s3jn54khce6mua7l"), (i, ch) => {
        fc.pre(bolt[i] !== ch && i > bolt.lastIndexOf("1"));
        const t = bolt.slice(0, i) + ch + bolt.slice(i + 1);
        const e = signEvent({ kind: 9735, created_at: 1700000005, tags: [b.receipt.tags[0]!, ["bolt11", t], b.receipt.tags[2]!], content: "" }, SERVER_SK);
        expect(reads(e)).toBe(false); // the checksum catches every one-character change
      }),
      { numRuns: 40 },
    );
  });
});

describe("SNP-05 readBolt11: a paid invoice read strictly, any feature bit accepted (P3F9P-4)", () => {
  const h = "ab".repeat(32);
  const ok = (o: Partial<Parameters<typeof invoice>[0]> = {}) => S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: h, ...o }));

  it("reads amount, h and p; the n field verified, or the key recovered", () => {
    expect(ok()).toEqual({ amountMsat: 100n, descriptionHash: h, paymentHash: PH });
    expect(ok({ withPayee: true })).toEqual({ amountMsat: 100n, descriptionHash: h, paymentHash: PH });
    expect(S.readBolt11(invoice({ paymentHash: PH, descriptionHash: h }))).toEqual({ amountMsat: 0n, descriptionHash: h, paymentHash: PH });
    expect(S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, description: "coffee" }))).toEqual({ amountMsat: 100n, paymentHash: PH });
    expect(S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: h }).toUpperCase())).toEqual({ amountMsat: 100n, descriptionHash: h, paymentHash: PH });
  });

  it("the node signature: another key at n, a high S with n, a recovery id past 3 are refused; a high S with no n still recovers", () => {
    expect(ok({ withPayee: true, signer: sk(SK.MALLORY) })).toBeUndefined();
    expect(ok({ withPayee: true, highS: true })).toBeUndefined();
    expect(ok({ highS: true })).toBeDefined();
    for (const recovery of [4, 7, 255]) expect(ok({ recovery }), String(recovery)).toBeUndefined();
    expect(ok({ extra: [bytesField("n", new Uint8Array(33).fill(2))] })).toBeUndefined(); // n not on the curve
    expect(ok({ extra: [bytesField("n", NODE_PUB.slice(0, 32))] })).toBeUndefined(); // n not 53 words
  });

  it("fields: one p and one s, d xor h, at most one of p/s/h/d/n/x/c/9, minimal x/c/9; every feature bit, unknown ones included, accepted", () => {
    const p = bytesField("p", Uint8Array.from(Buffer.from(PH, "hex")));
    const s = bytesField("s", new Uint8Array(32).fill(1));
    const hh = bytesField("h", Uint8Array.from(Buffer.from(h, "hex")));
    const read = (fields: Field[]) => S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, fields }));
    expect(read([p, s, hh])).toBeDefined();
    expect(read([s, hh])).toBeUndefined(); // no p
    expect(read([p, hh])).toBeUndefined(); // no s
    expect(read([p, s])).toBeUndefined(); // neither d nor h
    expect(read([p, s, hh, bytesField("d", new TextEncoder().encode("x"))])).toBeUndefined(); // both
    expect(read([p, p, s, hh])).toBeUndefined();
    expect(read([p, s, hh, numField("x", 60), numField("x", 60)])).toBeUndefined();
    expect(read([p, s, hh, numField("x", 60)])).toBeDefined();
    expect(read([p, s, hh, ["x", [0, 1]]])).toBeUndefined(); // a leading zero word
    expect(read([p, s, hh, ["c", [0, 18]]])).toBeUndefined();
    expect(read([p, s, hh, ["9", [0, 1]]])).toBeUndefined();
    expect(read([p, s, hh, ["x", Array(14).fill(1)]])).toBeUndefined(); // past 64 bits
    expect(read([p, s, hh, ["9", [1, ...Array(40).fill(31)]]])).toBeDefined(); // feature bits no reader knows, required ones too
    expect(read([p, s, hh, ["9", [21, 10]]])).toBeDefined();
    expect(read([["p", toWords(new Uint8Array(31))], s, hh])).toBeUndefined(); // a short payment hash
    expect(read([p, s, bytesField("d", new TextEncoder().encode("é"))])).toBeDefined();
    expect(read([p, s, bytesField("d", Uint8Array.from([0xc3, 0x28]))])).toBeUndefined(); // d not UTF-8
    expect(read([p, s, hh, ["r", toWords(new Uint8Array(50))]])).toBeUndefined(); // a route of 50 bytes
    expect(read([p, s, hh, ["r", toWords(new Uint8Array(51))]])).toBeDefined();
    expect(read([p, s, hh, ["f", []]])).toBeUndefined();
    expect(read([p, s, hh, ["v", [1, 2, 3]]])).toBeDefined(); // an unknown field is skipped
  });

  it("the hrp and the amount: a whole msat, at most 2^63 − 1, no leading zero, no multiplier without digits; length and case", () => {
    const at = (hrp: string) => S.readBolt11(invoice({ hrp, paymentHash: PH, descriptionHash: h }));
    expect(at("bc1n")?.amountMsat).toBe(100n);
    expect(at("bc25m")?.amountMsat).toBe(2_500_000_000n);
    expect(at("bcrt1u")?.amountMsat).toBe(100_000n);
    expect(at("bc10p")?.amountMsat).toBe(1n);
    expect(at("bc1p")).toBeUndefined(); // a tenth of a msat
    expect(at("bc01n")).toBeUndefined();
    expect(at("bcm")).toBeUndefined(); // a multiplier and no digits reads as currency "bc", multiplier "m"
    expect(at(`bc${(2n ** 63n) * 10n}p`)).toBeUndefined();
    expect(at("")).toBeUndefined(); // "ln" alone: no currency
    const inv = invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: h });
    expect(S.readBolt11(inv.slice(0, 10) + inv.slice(10, 11).toUpperCase() + inv.slice(11))).toBeUndefined(); // mixed case
    expect(S.readBolt11(invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: h, extra: [["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)], ["v", Array(1023).fill(0)]] }))).toBeUndefined(); // past 7089 characters
    expect(S.readBolt11(encodeWords("lnbc1n", [1, 2, 3]))).toBeUndefined(); // too short for a timestamp and a signature
  });
});

// ---------------------------------------------------------------------------------------------- the server key (P3F9-1)

describe("SNP-05 judgePayouts: the receipt signer is a key the ledger holds; strangers never take a payout's hash (P3F9-1, P3F9P-1, P3F9P-6)", () => {
  const OTHER = "5f" + "0".repeat(62);
  const ledger = (keys: string[]): S.Ledger => ({
    issuer: () => ISSUER,
    serverKey: (k) => keys.includes(k),
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => (parseInt(r, 16) >= 1 && parseInt(r, 16) <= 50 ? { offer: "o", pot: false, period: parseInt(r, 16), final: true } : undefined),
    owed: (s) => BigInt(s.to - s.from + 1) * 10n,
  });
  const zap = (n: number, signer = ISSUER, payee = LNURL_SERVER): S.PayoutZap => ({ id: id(1000 + n), createdAt: 1, signer, payee, amountMsat: 10n, tags: [["payee", PAYEE], ["settles", id(1), "10"]] });
  const pay = (z: S.PayoutZap, n: number, at: number, ph = hash(n), by = z.payee!): S.PaidZap => ({ zap: z, paymentHash: ph, receiptId: id(900 + n), receiptPubkey: by, receiptCreatedAt: at });
  const view = (vs: readonly S.PayoutVerdict[]) => vs.map((v) => [v.paid.receiptId, v.error instanceof S.ReceiptError ? v.error.reason : v.error instanceof S.PayoutSignerError ? "issuer" : v.error ? "zap" : null, v.paidMsat]);

  it("a receipt by a key the ledger does not hold is receipt-signer, even when the request's p names that key", () => {
    expect(view(S.judgePayouts([pay(zap(1, ISSUER, OTHER), 1, 5)], ledger([LNURL_SERVER])))).toEqual([[id(901), "receipt-signer", 0n]]);
    expect(view(S.judgePayouts([pay(zap(1), 1, 5)], ledger([])))).toEqual([[id(901), "receipt-signer", 0n]]);
    // the key held, the p another: still receipt-signer
    expect(view(S.judgePayouts([pay(zap(1, ISSUER, OTHER), 1, 5, hash(1), LNURL_SERVER)], ledger([LNURL_SERVER, OTHER])))).toEqual([[id(901), "receipt-signer", 0n]]);
    // the issuer's own key as p and signer counts only if the ledger names it
    expect(view(S.judgePayouts([pay(zap(1, ISSUER, ISSUER), 1, 5)], ledger([LNURL_SERVER])))).toEqual([[id(901), "receipt-signer", 0n]]);
  });

  it("two server keys (an address change): receipts under both count, one hash still one payment", () => {
    const vs = S.judgePayouts([pay(zap(1), 1, 5), pay({ ...zap(2, ISSUER, OTHER), tags: [["payee", PAYEE], ["settles", id(2), "10"]] }, 2, 6)], ledger([LNURL_SERVER, OTHER]));
    expect(view(vs)).toEqual([[id(901), null, 10n], [id(902), null, 10n]]);
  });

  it("a stranger's request with the payout's hash, earlier, at the same time with a lower receipt id, or signed by the server: refused before the hash slot", () => {
    const L = ledger([LNURL_SERVER]);
    const mine = pay(zap(5), 5, 10, hash(1));
    for (const [name, st] of [
      ["earlier", pay(zap(1, pk(SK.MALLORY)), 1, 3, hash(1))],
      ["same time, lower id", pay(zap(1, pk(SK.MALLORY)), 1, 10, hash(1))],
      ["signed by the server", pay(zap(1, LNURL_SERVER), 1, 3, hash(1))],
    ] as [string, S.PaidZap][]) {
      for (const order of [[st, mine], [mine, st]]) expect(view(S.judgePayouts(order, L)), name).toEqual([[id(901), "issuer", 0n], [id(905), null, 10n]]);
    }
    // the stranger's verdict says no receipt problem: receipt null, ok false (its error a PayoutSignerError)
    const v = S.judgePayouts([pay(zap(1, pk(SK.MALLORY)), 1, 3, hash(1))], L)[0]!;
    expect(v.error).toBeInstanceOf(S.PayoutSignerError);
    expect(v.error).not.toBeInstanceOf(S.ReceiptError);
    // the issuer's two receipts of one hash: the later is receipt-duplicate
    expect(view(S.judgePayouts([pay(zap(5), 5, 10, hash(1)), pay(zap(6), 6, 11, hash(1))], L))).toEqual([[id(905), null, 10n], [id(906), "receipt-duplicate", 0n]]);
  });

  it("property: strangers' payments, any hash and time, never change the issuer's verdicts or <paid>", () => {
    const L = ledger([LNURL_SERVER]);
    fc.assert(
      fc.property(fc.array(fc.tuple(fc.integer({ min: 0, max: 20 }), fc.integer({ min: 1, max: 4 })), { maxLength: 12 }), (strangers) => {
        const mine = [pay(zap(50), 50, 10, hash(1)), pay({ ...zap(51), tags: [["payee", PAYEE], ["settles", id(2), "10"]] }, 51, 12, hash(2))];
        const noise = strangers.map(([at, h], i) => pay(zap(100 + i, pk(SK.MALLORY)), 100 + i, at, hash(h)));
        const got = S.judgePayouts([...noise, ...mine], L).filter((v) => !(v.error instanceof S.PayoutSignerError));
        expect(view(got)).toEqual([[id(950), null, 10n], [id(951), null, 10n]]);
      }),
      { numRuns: 60 },
    );
  });

  it("ln: guests: the guest's server key, the issuer before the hash slot", () => {
    const OFFER = "0f".repeat(32);
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: (k) => k === LNURL_SERVER, owed: (o, s) => (o === OFFER && s === 0 ? { end: 10, msat: 5n } : undefined) };
    const lz = (n: number, signer = ISSUER, payee = LNURL_SERVER): S.PayoutZap => ({ ...S.lnGuestPayout("g@ex.com", [{ offer: OFFER, start: 0, end: 10, msat: 5n }]), id: id(1000 + n), createdAt: 1, signer, payee });
    const lv = (vs: readonly S.LnPayoutVerdict[]) => vs.map((v) => [v.paid.receiptId, v.error instanceof S.ReceiptError ? v.error.reason : v.error instanceof S.PayoutSignerError ? "issuer" : null, v.paidMsat]);
    expect(lv(S.judgeLnPayouts([pay(lz(1, pk(SK.MALLORY)), 1, 1, hash(1)), pay(lz(2), 2, 5, hash(1))], "g@ex.com", ln))).toEqual([[id(901), "issuer", 0n], [id(902), null, 5n]]);
    expect(lv(S.judgeLnPayouts([pay(lz(1, ISSUER, OTHER), 1, 1)], "g@ex.com", ln))).toEqual([[id(901), "receipt-signer", 0n]]);
  });

  it("end to end: readZapReceipt then judgePayouts — a receipt signed by the payee's server counts; the same receipt read for another ledger's server key does not", () => {
    const b = build();
    const r = S.readZapReceipt(b.receipt);
    if (!r.ok) throw new Error("not read");
    const L = (keys: string[]): S.Ledger => ({ ...ledger(keys), owed: () => 100n, receipt: () => ({ offer: "o", pot: false, period: 1, final: true }) });
    expect(view(S.judgePayouts([r.paid], L([SERVER])))).toEqual([[b.receipt.id, null, 100n]]);
    expect(view(S.judgePayouts([r.paid], L([LNURL_SERVER])))).toEqual([[b.receipt.id, "receipt-signer", 0n]]);
  });
});

// ---------------------------------------------------------------------------------------------- checkInvoice (P3F9-2)

describe("SNP-05 checkInvoice: p is the server's key; a hash paid or tried is never paid again (P3F9-2, P3F9P-7)", () => {
  const zr = signEvent(S.zapRequestTemplate({ payee: SERVER, amountMsat: 21_000n, relays: ["wss://r.example"], tags: [], content: "", createdAt: NOW }), ISSUER_SK);
  const server = { minSendable: 1000n, maxSendable: 10n ** 9n, allowsNostr: true, nostrPubkey: SERVER };
  const inv = (paymentHash: string) => ({ amountMsat: 21_000n, descriptionHash: S.descriptionHash(zr)!, network: "lnbc", paymentHash });

  it("pays a fresh lowercase hash; refuses another p, a tried or paid hash, and a hash not 64 lowercase hex — checked last", () => {
    expect(S.checkInvoice(zr, server, inv(PH), "lnbc")).toBeUndefined();
    expect(S.checkInvoice(zr, server, inv(PH), "lnbc", () => false)).toBeUndefined();
    expect(S.checkInvoice(zr, { ...server, nostrPubkey: ISSUER }, inv(PH), "lnbc")).toBe("the zap request's p is not the server's nostrPubkey");
    const seen: string[] = [];
    expect(S.checkInvoice(zr, server, inv(PH), "lnbc", (h) => (seen.push(h), h === PH))).toBe("invoice payment hash missing, or already paid or tried");
    expect(seen).toEqual([PH]); // asked with the invoice's exact hash, once
    for (const h of ["", "AB".repeat(32), PH.slice(2), `${PH}00`, undefined as never]) expect(S.checkInvoice(zr, server, inv(h), "lnbc"), String(h)).toBe("invoice payment hash missing, or already paid or tried");
    // checked last: a wrong network is reported first, the server key right after zappable
    expect(S.checkInvoice(zr, server, inv(""), "lntb")).toBe("invoice on another network");
    expect(S.checkInvoice(zr, { ...server, nostrPubkey: ISSUER }, { ...inv(""), amountMsat: 1n }, "lntb")).toBe("the zap request's p is not the server's nostrPubkey");
    expect(S.checkInvoice(zr, { ...server, allowsNostr: false, nostrPubkey: ISSUER }, inv(PH), "lnbc")).toBe("the LNURL-pay server does not answer allowsNostr with a nostrPubkey");
  });
});

// ---------------------------------------------------------------------------------------------- planSettles (P3F9-3/4/5, P3F9P-8…10)

describe("SNP-05 planSettles: every amount the ledger's; nothing owed is no error; refusals are input errors (P3F9-4, P3F9-5, P3F9P-9, P3F9P-10)", () => {
  const owed = new Map<number, bigint>([[1, 10n], [2, 10n], [3, 0n], [4, 10n]]);
  const ledger: S.Ledger = {
    issuer: () => ISSUER,
    serverKey: () => true,
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => {
      const k = parseInt(r, 16);
      if (k === 500) return { offer: "o", pot: true, period: 0, final: true };
      return k >= 1 && k <= 30 ? { offer: "o", pot: false, period: k, final: true } : undefined;
    },
    owed: (s) => {
      if (s.pot) return 70n;
      let t = 0n;
      for (let p = s.from; p <= s.to; p++) t += owed.get(p) ?? 10n;
      return t;
    },
  };
  const due = (...ps: number[]): S.Due[] => ps.map((p) => ({ receipt: id(p), period: p }));
  const single = (p: number, m = "10") => ["settles", id(p), m];
  const req = (n: number, tags: string[][]): S.PayoutZap => ({ id: id(1000 + n), createdAt: 1, signer: ISSUER, payee: LNURL_SERVER, amountMsat: tags.reduce((s, t) => s + BigInt(t[2]!), 0n), tags: [["payee", PAYEE], ...tags] });
  const sent = (z: S.PayoutZap, n: number, state: S.SentState, settledAt?: number | bigint): S.Sent => ({ zap: z, paymentHash: hash(n), state, ...(settledAt === undefined ? {} : { settledAt }) });
  const plan = (d: readonly S.Due[], s: S.Sent[] = [], l = ledger) => {
    try {
      const p = S.planSettles(d, s, l);
      return { tags: p.tags.map(S.settlesTag), rest: p.rest.map((x) => x.period) };
    } catch (e) {
      if (e instanceof S.SentError) return "sent";
      if (e instanceof S.SettlesError) return "settles";
      throw e;
    }
  };

  it("a caller's msat never reaches a tag: the tag carries the ledger's (P3R9-MON-01, AUD-01)", () => {
    const lying = [{ receipt: id(1), period: 1, msat: 1n }, { receipt: id(2), period: 2, msat: 999n }] as unknown as S.Due[];
    expect(plan(lying)).toEqual({ tags: [single(1), single(2)], rest: [] });
    expect(plan([{ receipt: id(500), period: 0 }])).toEqual({ tags: [["settles", id(500), "70"]], rest: [] }); // the pot at the ledger's
  });

  it("nothing owed: no tags, nothing left, never an error — a period owing 0, everything paid, everything pending", () => {
    expect(plan(due(3))).toEqual({ tags: [], rest: [] });
    expect(plan([])).toEqual({ tags: [], rest: [] });
    expect(plan(due(1), [sent(req(1, [single(1)]), 1, "settled", 5)])).toEqual({ tags: [], rest: [] });
    expect(plan(due(1, 2), [sent(req(1, [single(1), single(2)]), 1, "pending")])).toEqual({ tags: [], rest: [] });
  });

  it("refused input: due not ascending or listed twice, a negative or missing ledger amount, a pot owing 0 (settles); books not a wallet's (sent)", () => {
    expect(plan(due(2, 1))).toBe("settles");
    expect(plan(due(1, 1))).toBe("settles");
    expect(plan(due(1), [], { ...ledger, owed: () => -1n })).toBe("settles");
    expect(plan(due(1), [], { ...ledger, owed: () => undefined as never })).toBe("settles");
    expect(plan(due(1), [], { ...ledger, owed: () => 10 as never })).toBe("settles"); // a number, not a bigint
    expect(plan([{ receipt: id(500), period: 0 }], [], { ...ledger, owed: () => 0n })).toBe("settles");
    expect(plan(due(1), [sent(req(1, [single(1)]), 1, "settled")])).toBe("sent"); // settled without a time
  });

  it("SentError is not a SettlesError (P3R9-UX-L03): a caller catching refused plans never swallows corrupt books", () => {
    const e = (() => {
      try {
        S.planSettles(due(1), [sent(req(1, [single(1)]), 1, "settled", 1), sent(req(2, [single(1)]), 1, "failed")], ledger);
      } catch (x) {
        return x;
      }
    })();
    expect(e).toBeInstanceOf(S.SentError);
    expect(e).not.toBeInstanceOf(S.SettlesError);
    expect(new S.SettlesError("x")).not.toBeInstanceOf(S.SentError);
    expect((e as Error).message.startsWith("snp05: sent payments:")).toBe(true);
  });

  it("settledAt: required for a settled payment, 0 a real time ordered first (MON-02, AUD-03)", () => {
    const a = req(1, [single(1)]);
    const b = req(2, [single(1), single(2)]); // its first tag already-paid after a
    for (const at of [undefined, null]) expect(plan(due(1, 2, 4), [{ zap: a, paymentHash: hash(1), state: "settled", settledAt: at as never }]), String(at)).toBe("sent");
    // a at 0, b at 1: a settles 1, b's good tag 2 — only 4 left; whatever the list order
    for (const s of [[sent(a, 1, "settled", 0), sent(b, 2, "settled", 1)], [sent(b, 2, "settled", 1), sent(a, 1, "settled", 0)]]) expect(plan(due(1, 2, 4), s)).toEqual({ tags: [single(4)], rest: [] });
    // pending and failed need no time
    expect(plan(due(1, 2, 4), [sent(a, 1, "pending"), sent(b, 2, "failed")])).toEqual({ tags: [single(2), single(4)], rest: [] });
  });

  it("gifts only at the owed msat (P3R9-COR-03): an already-paid tag at another msat reopens its periods; at the right msat keeps them out", () => {
    const first = req(1, [single(1)]);
    // a retry over period 1 at 7 msat: already-paid, but no gift — nothing reopens for 1 (paid by first); period 2 named short
    const short = req(2, [single(1, "7"), single(2, "3")]);
    expect(plan(due(1, 2, 4), [sent(first, 1, "settled", 1), sent(short, 2, "settled", 2)])).toEqual({ tags: [single(2), single(4)], rest: [] });
    // a range over 1..2 at the owed 20 msat after 1 is paid: a gift, 2 stays out
    const giftRange = req(3, [["settles", id(1), "20", id(2)]]);
    expect(plan(due(1, 2, 4), [sent(first, 1, "settled", 1), sent(giftRange, 3, "settled", 2)])).toEqual({ tags: [single(4)], rest: [] });
    // the same range at 15 msat: already-paid, no gift — 2 is owed again
    const shortRange = req(4, [["settles", id(1), "15", id(2)]]);
    expect(plan(due(1, 2, 4), [sent(first, 1, "settled", 1), sent(shortRange, 4, "settled", 2)])).toEqual({ tags: [single(2), single(4)], rest: [] });
    // the readers agree: the short range is refused already-paid and settles nothing
    const vs = S.judgePayouts(
      [first, shortRange].map((z, i) => ({ zap: z, paymentHash: hash(i), receiptId: id(900 + i), receiptPubkey: LNURL_SERVER, receiptCreatedAt: i + 1 })),
      ledger,
    );
    expect(vs.map((v) => [v.refused.map((r) => r.reason), v.paidMsat])).toEqual([[[], 10n], [["already-paid"], 0n]]);
  });

  it("a pay call that errored or timed out stays pending, its periods out until the wallet shows it (P3F9-3); one settled after the timeout is never paid twice", () => {
    const z = req(1, [single(1), single(2)]);
    expect(plan(due(1, 2, 4), [sent(z, 1, "pending")])).toEqual({ tags: [single(4)], rest: [] });
    expect(plan(due(1, 2, 4), [sent(z, 1, "settled", 99)])).toEqual({ tags: [single(4)], rest: [] }); // settled after the timeout
    expect(plan(due(1, 2, 4), [sent(z, 1, "failed")])).toEqual({ tags: [single(1), single(2), single(4)], rest: [] }); // final: the wallet saw it fail
  });

  it("planLnPeriods: nothing open is no error; refused input throws", () => {
    const OFFER = "0f".repeat(32);
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, owed: (o, s) => (o === OFFER && s % 10 === 0 ? { end: s + 10, msat: 5n } : undefined) };
    const p0 = { offer: OFFER, start: 0, end: 10, msat: 5n };
    expect(S.planLnPeriods([], [], "g@ex.com", ln)).toEqual({ periods: [], rest: [] });
    const z = { ...S.lnGuestPayout("g@ex.com", [p0]), id: id(1), createdAt: 1, signer: ISSUER, payee: LNURL_SERVER };
    expect(S.planLnPeriods([p0], [sent(z, 1, "settled", 3)], "g@ex.com", ln)).toEqual({ periods: [], rest: [] });
    expect(() => S.planLnPeriods([{ ...p0, msat: 4n }], [], "g@ex.com", ln)).toThrow(S.SettlesError);
    expect(() => S.planLnPeriods([p0], [sent(z, 1, "settled")], "g@ex.com", ln)).toThrow(S.SentError);
  });

  it("scale (P3F9-7, P3R9-LAT-01): 20 000 settled payments plan in well under 2 s, linear in the history", () => {
    const H = 20_000;
    const big: S.Ledger = { ...ledger, receipt: (r) => ({ offer: "o", pot: false, period: parseInt(r, 16), final: true }), owed: (s) => BigInt(s.to - s.from + 1) * 10n };
    const sentAll: S.Sent[] = [];
    for (let i = 1; i <= H; i++) sentAll.push(sent(req(i, [single(i)]), i, "settled", i));
    const t0 = performance.now();
    const r = S.planSettles(due(H + 1), sentAll, big);
    expect(performance.now() - t0).toBeLessThan(2000); // cold, as a caller meets it
    expect(r.tags.map(S.settlesTag)).toEqual([single(H + 1)]);
    // linear: four times the history costs about 4×, far under the 16× of the old per-span copy (quadratic); best of 3
    // once warm, the bound loose enough for a loaded test host
    const best = (xs: S.Sent[]) => {
      let m = Infinity;
      for (let k = 0; k < 3; k++) {
        const t = performance.now();
        S.planSettles(due(H + 1), xs, big);
        m = Math.min(m, performance.now() - t);
      }
      return Math.max(m, 1);
    };
    const quarter = best(sentAll.slice(0, H / 4));
    expect(best(sentAll) / quarter).toBeLessThan(10);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 one url, one key (AUD-04, P3F9-8)

describe("SNP-03: a url and a receipt_pubkey map one to one; only groups that decode count (P3R9-AUD-04, P3F9-8)", () => {
  const BASE: string = vector("snp03-nsp.json").cases[0].event.content;
  const K = (b: number) => Buffer.from(new Uint8Array(32).fill(b)).toString("base64");
  const nsp = (f: (o: Any) => void) => {
    const o = JSON.parse(BASE);
    f(o);
    const r = snp03.parseNsp(signEvent(snp03.nspContentTemplate("main", JSON.stringify(o), NOW), sk(SK.SERVICE)));
    if (!r.ok) throw new Error(r.reason);
    return r.value;
  };

  it("one url with two keys, in one group or in two, makes no group usable; the same key at the same url twice is one server", () => {
    const url = (o: Any, g: number, e: number) => o.groups[g].endpoints[e].url;
    expect(snp03.usableGroups(nsp((o) => o.groups[1].endpoints.push({ url: url(o, 0, 0), receipt_pubkey: K(0x77) })))).toEqual([]);
    expect(snp03.usableGroups(nsp((o) => o.groups[0].endpoints.push({ url: url(o, 0, 0), receipt_pubkey: K(0x77) })))).toEqual([]);
    expect(snp03.usableGroups(nsp((o) => o.groups[1].endpoints.push({ ...o.groups[0].endpoints[0] })))).toEqual(["scrypt-main", "other"]);
    const u = snp03.usable(nsp((o) => o.groups[1].endpoints.push({ url: url(o, 0, 0), receipt_pubkey: K(0x77) })), "scrypt-main", snp03.defaultReader());
    expect(u.ok ? "ok" : u.reason).toBe("receipt-key-shared");
  });

  it("a malformed group's endpoints are never compared: a key it lists at another url leaves the others usable", () => {
    const n = nsp((o) => {
      o.groups.push({ ...JSON.parse(JSON.stringify(o.groups[1])), id: "broken", label: 5, endpoints: [{ url: "https://evil.example.com", receipt_pubkey: o.groups[0].endpoints[0].receipt_pubkey }] });
    });
    expect(snp03.usableGroups(n)).toEqual(["scrypt-main", "other"]);
  });
});

