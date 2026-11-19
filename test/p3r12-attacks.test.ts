// P3 R12 attacks, JS side (P3F12-1 … P3F12-3, P3F12F-1…6 and the port items ATT-02, ATT-03, MON-01, PAR-L01,
// PAR-L02): one test per new rule, beside the vectors the CLI and the vector tests already run (snp05.json
// `zap_receipt` created_at 2^53 − 1 … 2^64 − 1 and the receipt-level P, `judge_payouts` at 2^53 − 1, `check_invoice`
// with "payout": true and the PayoutRead cases, `payout_destination` of a non-valid Pay). Each names the rule it pins.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { schnorr } from "@noble/curves/secp256k1.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "../src/bytes.js";
import { type NostrEvent, createdAtOutOfRange, isCreatedAt, readEvent, signEvent } from "../src/nostr.js";
import * as S from "../src/snp05/index.js";
import { MemoryRigStore, Rig, checkReport, parseReport, parseStatus, statusTemplate } from "../src/snp08/index.js";
import { invoice } from "./bolt11.js";
import { NOW, SK, copiedE, pk, sk } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
const OF = id(0xf00);
const OP = id(0xf01);
const PH = "93".repeat(32);
const ISSUER_SK = sk(SK.ISSUER);
const ISSUER = pk(SK.ISSUER);
const SERVER_SK = sk(SK.BOB);
const SERVER = pk(SK.BOB);
const PAYEE = pk(SK.ALICE);
const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

/** A payout zap request and the server's receipt for it, as text signed over `createdAt` written as is. */
function receiptText(createdAt: string, o: { receiptTags?: (t: string[][]) => string[][]; reqTags?: string[][] } = {}): { text: string; request: NostrEvent } {
  const request = signEvent(
    S.zapRequestTemplate({ payee: SERVER, amountMsat: 100n, relays: ["wss://relay.example.com"], tags: o.reqTags ?? [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]], content: "", createdAt: 1700000000 }),
    ISSUER_SK,
  );
  const description = S.canonicalZapRequest(request)!;
  const h = sha256Hex(new TextEncoder().encode(description));
  const base = [["p", SERVER], ["bolt11", invoice({ amountMsat: 100n, paymentHash: PH, descriptionHash: h })], ["description", description], ...copiedE(request)];
  const tags = o.receiptTags ? o.receiptTags(base) : base;
  const eid = sha256Hex(new TextEncoder().encode(`[0,"${SERVER}",${createdAt},9735,${JSON.stringify(tags)},""]`));
  const sig = Buffer.from(schnorr.sign(Buffer.from(eid, "hex"), SERVER_SK)).toString("hex");
  return { text: `{"id":"${eid}","pubkey":"${SERVER}","created_at":${createdAt},"kind":9735,"tags":${JSON.stringify(tags)},"content":"","sig":"${sig}"}`, request };
}

/** A receipt as a relay delivers it: its text read by the strict SNP-01 reader, then by readZapReceipt. */
const fromText = (text: string) => {
  const r = readEvent(text);
  return r.ok ? S.readZapReceipt(r.event) : { ok: false as const, reason: "receipt-invalid" as const };
};

/** The CLI over a P3 file holding raw case texts (written as is, so the receipt text is never re-serialized). */
function cli(cases: string[]): Any[] {
  const dir = mkdtempSync(join(tmpdir(), "p3r12-"));
  const f = join(dir, "snp05.json");
  writeFileSync(f, `{"snp":"SNP-05","about":"","cases":[${cases.join(",")}]}`);
  const r = spawnSync(process.execPath, [CLI, f], { encoding: "utf8" });
  expect(r.stderr).toBe("");
  expect(r.status).toBe(0);
  return JSON.parse(r.stdout).cases;
}

// ---------------------------------------------------------------------------------------------- receipt created_at (P3F12-1)

describe("SNP-05 readZapReceipt: a receipt past 2^53 − 1 is receipt-invalid on every path, as every SNP-01 event (P3F12-1, P3R12-ATT-01)", () => {
  const MAX = "9007199254740991";
  const PAST = ["9007199254740992", "9007199254740993", "10000000000000000", "9223372036854775808", "18446744073709551615", "1".repeat(4400)];

  it("text path: 2^53 − 1 reads exactly; 2^53, 2^53 + 1, 10^16, 2^63, 2^64 − 1 and a 4400-digit literal never read", () => {
    const r = fromText(receiptText(MAX).text);
    expect(r.ok && r.paid.receiptCreatedAt).toBe(Number.MAX_SAFE_INTEGER);
    for (const at of PAST) expect(fromText(receiptText(at).text), at.slice(0, 20)).toEqual({ ok: false, reason: "receipt-invalid" });
  });

  it("struct path: JSON.parse's value (exact 2^53 and 10^16, rounded 2^53 + 1), a bigint, Infinity, -1 and 1.5 are refused before any signature work", () => {
    for (const at of PAST.slice(0, 5)) expect(S.readZapReceipt(JSON.parse(receiptText(at).text)).ok, at).toBe(false);
    const ok = JSON.parse(receiptText(MAX).text);
    expect(S.readZapReceipt(ok).ok).toBe(true);
    for (const at of [2n ** 53n, BigInt(MAX), Number.POSITIVE_INFINITY, Number.NaN, -1, 1.5]) expect(S.readZapReceipt({ ...ok, created_at: at }).ok, String(at)).toBe(false);
  });

  it("the CLI reads zap_receipt from the case's text (ATT-03): a past-the-bound literal and a duplicate key are receipt-invalid, 2^53 − 1 reads", () => {
    const { text } = receiptText(MAX);
    const dup = text.replace('"content":""', '"content":"","content":""'); // JSON.parse keeps one; the strict reader refuses
    expect(S.readZapReceipt(JSON.parse(dup)).ok).toBe(true);
    const out = cli([MAX, PAST[1]!, PAST[3]!].map((at) => `{"case":"${at}","kind":"zap_receipt","receipt":${receiptText(at).text},"expect":{}}`).concat(`{"case":"dup","kind":"zap_receipt","receipt":${dup},"expect":{}}`));
    expect(out.map((c) => c.error)).toEqual([null, "receipt-invalid", "receipt-invalid", "receipt-invalid"]);
    expect(out[0].paid.receipt_created_at).toBe(Number.MAX_SAFE_INTEGER);
  });

  it("judgePayouts has no created-at-range receipt reason and no 'last by receipt id' order: a receipt at 2^53 − 1 is judged in its place, last", () => {
    const ledger: S.Ledger = { issuer: () => ISSUER, serverKey: (k) => k === SERVER, payee: () => PAYEE, allFinal: () => true, receipt: (r) => (r === id(1) || r === id(2) ? { offer: OF, pot: false, period: parseInt(r, 16), final: true } : undefined), owed: () => 100n };
    const z = (n: number) => ({ id: id(100 + n), createdAt: 1, signer: ISSUER, payee: SERVER, amountMsat: 100n, tags: [["payee", PAYEE], ["e", OF], ["settles", id(n), "100"]] });
    const late: S.PaidZap = { zap: z(1), paymentHash: id(0xa1), receiptId: id(0x901), receiptPubkey: SERVER, receiptCreatedAt: Number.MAX_SAFE_INTEGER };
    const early: S.PaidZap = { zap: z(2), paymentHash: id(0xa2), receiptId: id(0x902), receiptPubkey: SERVER, receiptCreatedAt: 5 };
    for (const ps of [[late, early], [early, late]]) {
      const vs = S.judgePayouts(ps, ledger);
      expect(vs.map((v) => [v.paid.receiptId, v.error ?? null, v.paidMsat])).toEqual([
        [id(0x902), null, 100n],
        [id(0x901), null, 100n],
      ]);
    }
    const reasons: S.ReceiptReason[] = ["receipt-invalid", "receipt-signer", "receipt-duplicate"];
    expect(reasons).not.toContain("created-at-range");
  });
});

// ---------------------------------------------------------------------------------------------- what is not read (ATT-02, PAR-L01)

describe("SNP-05: what a reader does not read (P3F12F-6, P3R12-ATT-02, PAR-L01)", () => {
  const P = pk(SK.ISSUER);

  it("the receipt's own P is not read: two P, or a P not 64 hex, on the receipt still reads", () => {
    for (const extra of [[["P", P], ["P", P]], [["P", "zz"]], [["P"]]]) {
      const r = fromText(receiptText("1700000005", { receiptTags: (t) => [...t, ...extra] }).text);
      expect(r.ok, JSON.stringify(extra)).toBe(true);
    }
  });

  it("an empty tag [] in the zap request reads, and is not among the payment's tags (Go and Py drop it)", () => {
    const { text } = receiptText("1700000005", { reqTags: [["payee", PAYEE], [], ["e", OF], ["settles", id(1), "100"]] });
    const r = fromText(text);
    expect(r.ok && r.paid.zap.tags).toEqual([["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]]);
    const zr = signEvent(S.zapRequestTemplate({ payee: SERVER, amountMsat: 1n, relays: ["wss://relay.example.com"], tags: [[], ["x", "y"], []], content: "", createdAt: 1 }), ISSUER_SK);
    const p = S.parseZapRequest(zr);
    expect(p.ok && p.zap.tags).toEqual([["x", "y"]]);
  });
});

// ---------------------------------------------------------------------------------------------- PayoutRead (P3F12-3)

describe("SNP-05 checkPayoutInvoice: the zap level of the judges, run before paying (P3F12-3, P3F12F-3)", () => {
  const server = { minSendable: 1n, maxSendable: 10n ** 12n, allowsNostr: true, nostrPubkey: SERVER };
  const zr = (tags: string[][], amount = 100n) => signEvent(S.zapRequestTemplate({ payee: PAYEE, amountMsat: amount, relays: ["wss://relay.example.com"], tags, content: "", createdAt: 1700000000 }), ISSUER_SK);
  const pay = (tags: string[][], amount = 100n) => {
    const e = zr(tags, amount);
    return S.checkPayoutInvoice(e, server, { amountMsat: amount, descriptionHash: S.descriptionHash(e)!, network: "lnbc", paymentHash: PH }, "lnbc");
  };
  const period = (offer = OF) => ["period", offer, "0", "3600", "100"];

  it("a key payout and an ln: guest payout of one period pay", () => {
    expect(pay([["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]])).toBeUndefined();
    expect(pay([["payee", "ln:g@example.com"], ["e", OF], period()])).toBeUndefined();
    expect(pay([["payee", PAYEE], ["e", OF], ["settles", id(1), "0", id(2)], ["settles", id(3), "100"]])).toBeUndefined(); // a 0-msat range is no single
  });

  it.each([
    ["payee in upper case", [["payee", PAYEE.toUpperCase()], ["e", OF], ["settles", id(1), "100"]]],
    ["no payee", [["e", OF], ["settles", id(1), "100"]]],
    ["two payee", [["payee", PAYEE], ["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]]],
    ["payee not a key", [["payee", "alice"], ["e", OF], ["settles", id(1), "100"]]],
    ["payee ln: with no address", [["payee", "ln:"], ["e", OF], period()]],
    ["payee ln: mis-cased (N2SF-34)", [["payee", "ln:G@example.com"], ["e", OF], period()]],
    ["payee LN: upper (N2SF-34)", [["payee", "LN:G@EXAMPLE.COM"], ["e", OF], period()]],
    ["no settles", [["payee", PAYEE], ["e", OF]]],
    ["settles msat 021000", [["payee", PAYEE], ["e", OF], ["settles", id(1), "0100"]]],
    ["settles msat of 21 digits", [["payee", PAYEE], ["e", OF], ["settles", id(1), "1".repeat(21)]]],
    ["settles not adding up to the amount", [["payee", PAYEE], ["e", OF], ["settles", id(1), "99"]]],
    ["a single settles of 0 msat", [["payee", PAYEE], ["e", OF], ["settles", id(1), "0"], ["settles", id(2), "100"]]],
    ["ln: guest payout with a settles tag", [["payee", "ln:g@example.com"], ["e", OF], period(), ["settles", id(1), "100"]]],
    ["ln: guest payout whose e is another offer than its periods'", [["payee", "ln:g@example.com"], ["e", OP], period()]],
    ["key payout with period tags only", [["payee", PAYEE], ["e", OF], period()]],
  ])("attack: %s is payout-unreadable (held), as checkPayoutRequest says", (_n, tags) => {
    expect(pay(tags as string[][])).toBe(S.PAYOUT_UNREADABLE);
    expect(S.checkPayoutRequest(zr(tags as string[][]))).toBe(S.PAYOUT_UNREADABLE);
  });

  it("order: parseZapRequest keeps its own refusal; the request's refusal comes before payout-unreadable", () => {
    const e = zr([["e", OF]]);
    expect(S.checkPayoutRequest({ ...e, sig: "00".repeat(64) })).toBe("not a validly signed kind:9734");
    expect(S.checkPayoutRequest(e)).toBe(S.PAYOUT_UNREADABLE);
    expect(S.checkPayoutRequest(null)).toBe("not a validly signed kind:9734");
  });

  it("payoutRead returns the judges' own error: PayeeError, SettlesError, PayoutOfferError", () => {
    const z = (tags: string[][]) => ({ amountMsat: 100n, tags });
    expect(S.payoutRead(z([["e", OF], ["settles", id(1), "100"]]))).toBeInstanceOf(S.PayeeError);
    expect(S.payoutRead(z([["payee", PAYEE], ["settles", id(1), "100"]]))).toBeInstanceOf(S.PayoutOfferError);
    expect(S.payoutRead(z([["payee", PAYEE], ["e", OF]]))).toBeInstanceOf(S.SettlesError);
    expect(S.payoutRead(z([["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]]))).toBeUndefined();
  });

  it("property: payoutRead fails exactly when judgePayouts / judgeLnPayouts refuse the zap at zap level on a ledger holding nothing", () => {
    const ledger: S.Ledger = { issuer: () => ISSUER, serverKey: () => true, payee: () => PAYEE, allFinal: () => true, receipt: () => undefined, owed: () => 0n };
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, owed: () => undefined, periodEnd: () => undefined };
    const k = (...t: string[]): fc.Arbitrary<string[]> => fc.constant(t);
    const tag: fc.Arbitrary<string[]> = fc.oneof(
      k("payee", PAYEE),
      k("payee", PAYEE.toUpperCase()),
      k("payee", "ln:g@example.com"),
      k("payee", "ln:"),
      k("payee", "ln:G@example.com"),
      k("e", OF),
      k("e", OP),
      k("e"),
      fc.constant(period()),
      fc.constant(period(OP)),
      fc.tuple(fc.integer({ min: 1, max: 4 }), fc.constantFrom("0", "50", "100", "0100", "1".repeat(21))).map(([n, m]) => ["settles", id(n), m]),
      fc.tuple(fc.integer({ min: 1, max: 4 }), fc.constantFrom("0", "50", "100")).map(([n, m]) => ["settles", id(n), m, id(n + 4)]),
      k(),
    );
    fc.assert(
      fc.property(fc.array(tag, { maxLength: 6 }), fc.constantFrom(50n, 100n, 150n), (tags, amountMsat) => {
        const z = { id: id(7), createdAt: 1, signer: ISSUER, payee: SERVER, amountMsat, tags };
        const paid: S.PaidZap = { zap: z, paymentHash: PH, receiptId: id(9), receiptPubkey: SERVER, receiptCreatedAt: 1 };
        const err = S.payoutRead(z);
        // the judges run for the payee the ledger names: PAYEE, or the ln: guest g@example.com
        const ln_ = tags.some((t) => t[0] === "payee" && t[1]?.startsWith("ln:"));
        const level = ln_ ? S.judgeLnPayouts([paid], "g@example.com", ln)[0]!.error : S.judgePayouts([paid], ledger)[0]!.error;
        expect(err === undefined, JSON.stringify(tags)).toBe(level === undefined);
      }),
      { numRuns: 2000 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- builders (P3F12-2)

describe("SNP-08 builders refuse what readers refuse (P3F12-2, P3R12-UX-01)", () => {
  it("checkReport: a report or worker rate past 20 digits and a balance amount past 40 are refused; at the bound written", () => {
    const base = { scope: "guest" as const, e: OF, state: "mining" as const, since: 1, workers: [], count: 0 };
    const worker = { name: "w1", algorithm: "scrypt-aux", rate: 10n ** 20n - 1n, lastShare: 1 };
    expect(checkReport({ ...base, rates: [], workers: [worker], count: 1 })).toBeUndefined();
    expect(checkReport({ ...base, rates: [], workers: [{ ...worker, rate: 10n ** 20n }], count: 1 })).toMatch(/worker/);
    expect(checkReport({ ...base, rates: [{ algorithm: "scrypt-aux", rate: 2n * 10n ** 20n }] })).toBe("rate");
    const bal = { offer: OF, unit: "lightning-msat" as const, chain: "", earned: 10n ** 40n, paid: 10n ** 40n, unpaid: 0n, flags: [] };
    expect(checkReport({ ...base, rates: [], balances: [bal] })).toMatch(/40 digits/);
  });

  it("statusTemplate: a running status with a rate of 21 digits throws; 20 digits is written and read back", () => {
    const st = { d: "dd".repeat(32), e: "ee".repeat(32), state: "running" as const, g: "scrypt-aux", z: "10z00" };
    const t = statusTemplate(st, NOW, { rate: 10n ** 20n - 1n });
    expect(parseStatus(t)).toBeDefined();
    expect(() => statusTemplate(st, NOW, { rate: 10n ** 20n })).toThrow(TypeError);
  });
});

// ---------------------------------------------------------------------------------------------- struct created_at (PAR-L02)

describe("SNP-08: a struct created_at no text read gives is never taken (P3R12-PAR-L02)", () => {
  const OWNER = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102";
  const D = "dd".repeat(32);
  const ask = (createdAt: number) => ({ kind: 1728, pubkey: OWNER, created_at: createdAt, tags: [["d", D], ["expiration", String(NOW + 3600)], ["b", ""]], content: "" });
  const rig = () => new Rig({ owners: { [OWNER]: 1 }, algorithms: ["scrypt-aux"], defaultZ: "10z00", store: new MemoryRigStore() });

  it("isCreatedAt: 0 … 2^53 − 1 only; createdAtOutOfRange: Infinity is past the bound", () => {
    for (const c of [0, 1, Number.MAX_SAFE_INTEGER]) expect(isCreatedAt(c), String(c)).toBe(true);
    for (const c of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 1n, "1", undefined]) expect(isCreatedAt(c), String(c)).toBe(false);
    expect(createdAtOutOfRange({ created_at: Number.POSITIVE_INFINITY })).toBe(true);
    expect(createdAtOutOfRange({ created_at: -1 })).toBe(false);
  });

  it("Rig.ask: -1, 1.5 and NaN are malformed (silence, nothing queued); Infinity (a 10^400 literal) is refused created-at-range naming no rumor", () => {
    for (const c of [-1, 1.5, Number.NaN]) {
      const r = rig();
      expect(r.ask(ask(c), NOW), String(c)).toEqual([]);
      expect(r.entries()).toEqual([]);
      expect(r.running).toBeUndefined();
    }
    const [st] = rig().ask(ask(Number.POSITIVE_INFINITY), NOW);
    expect(st).toMatchObject({ d: D, e: "", state: "refused", reason: "created-at-range" });
    expect(rig().ask(ask(NOW - 1), NOW).map((s) => s.state)).not.toContain("refused");
  });

  it("parseReport: a struct created_at of -1, 1.5 or NaN is malformed; Infinity created-at-range", () => {
    const rp = (c: number) => ({ kind: 1730, created_at: c, tags: [["e", OF], ["state", "mining", "1700000000"], ["rate", "scrypt-aux", "3"], ["workers", "0"]] });
    expect(parseReport(rp(1700000000), "guest").ok).toBe(true);
    for (const c of [-1, 1.5, Number.NaN]) expect(parseReport(rp(c), "guest"), String(c)).toEqual({ ok: false, reason: "malformed" });
    expect(parseReport(rp(Number.POSITIVE_INFINITY), "guest")).toEqual({ ok: false, reason: "created-at-range" });
  });
});
