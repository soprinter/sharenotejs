// P3 R11 attacks, JS side (P3F11-1 … P3F11-6, P3F11D-1…4, P3F11P-1…7): one test per new rule, beside the vectors the
// CLI and the vector tests already run (snp05.json `zap_receipt`, `check_invoice` with "payout": true,
// `payout_destination`, `bolt11`; the 21- and 4400-digit cases of every file; snp07 `adjust` and snp08 `found` with a
// sig in upper case). Each names the rule it pins.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MAX_DIGITS, MAX_U64, MAX_WEIGHT_DIGITS, fromHex, isDecimal, isDecimalN, isPositiveDecimal, parseBig, parseNumber, parsePositiveBig, parseU64 } from "../src/bytes.js";
import { parseJson } from "../src/json.js";
import { type NostrEvent, readEvent, signEvent, verifyEvent } from "../src/nostr.js";
import { parsePay } from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import { KIND_QUOTE, parseQuote, quoteTemplate } from "../src/snp06/index.js";
import * as snp07 from "../src/snp07/index.js";
import { checkReport, parseFound, parseReport, signFound } from "../src/snp08/index.js";
import { invoice } from "./bolt11.js";
import { SK, copiedE, pk, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
const OF = id(0xf00);
const OP = id(0xf01);
const PH = "93".repeat(32);
const ISSUER_SK = sk(SK.ISSUER);
const SERVER_SK = sk(SK.BOB);
const SERVER = pk(SK.BOB);
const PAYEE = pk(SK.ALICE);
const LONG = "1".repeat(4400);

// ---------------------------------------------------------------------------------------------- decimals (P3F11-1)

describe("SNP-01 §Decimals: one bounded-decimal helper, the length checked before any conversion (P3F11-1, P3F11D-1, P3F11D-4)", () => {
  it("isDecimalN / isDecimal: canonical digits, at most n (20 by default); 21 and 4400 digits refused", () => {
    expect(MAX_DIGITS).toBe(20);
    expect(MAX_WEIGHT_DIGITS).toBe(160);
    expect(isDecimal("9".repeat(20))).toBe(true);
    expect(isDecimal("1".padEnd(21, "0"))).toBe(false);
    expect(isDecimal(LONG)).toBe(false);
    expect(isDecimal("0")).toBe(true);
    for (const bad of ["", "00", "01", "-1", "+1", "1.0", "1e3", " 1", "١"]) expect(isDecimal(bad), bad).toBe(false);
    expect(isPositiveDecimal("0")).toBe(false);
    expect(isPositiveDecimal("9".repeat(21))).toBe(false);
    expect(isDecimalN("9".repeat(160), 160)).toBe(true);
    expect(isDecimalN("9".repeat(161), 160)).toBe(false);
  });

  it("parseBig / parsePositiveBig / parseU64: exact within the bound, undefined past it; a 64-bit field also at most 2^64 − 1", () => {
    expect(parseBig("9".repeat(20))).toBe(10n ** 20n - 1n);
    expect(parseBig("9".repeat(21))).toBeUndefined();
    expect(parseBig("9".repeat(40), 40)).toBe(10n ** 40n - 1n);
    expect(parseBig(undefined)).toBeUndefined();
    expect(parsePositiveBig("0")).toBeUndefined();
    expect(parseU64(MAX_U64.toString())).toBe(MAX_U64);
    expect(parseU64((MAX_U64 + 1n).toString())).toBeUndefined(); // 20 digits, past 2^64 − 1
    expect(parseU64("01")).toBeUndefined();
  });

  it("attack: a 4400-digit value is refused by length, without scanning it into a number (no quadratic conversion)", () => {
    const huge = "9".repeat(1 << 20); // 1 MiB of digits
    const t = performance.now();
    for (let i = 0; i < 1000; i++) expect(parseBig(huge)).toBeUndefined();
    expect(performance.now() - t).toBeLessThan(500);
    expect(parseNumber(huge)).toBeUndefined();
  });

  it("readEvent: a created_at literal past 16 digits is created-at-range by its length; a kind past 5 digits malformed", () => {
    const ev = signEvent({ kind: 1, created_at: 1700000000, tags: [], content: "" }, ISSUER_SK);
    const text = (at: string, kind = "1") => JSON.stringify({ ...ev, created_at: 0, kind: 0 }).replace('"created_at":0', `"created_at":${at}`).replace('"kind":0', `"kind":${kind}`);
    expect(readEvent(text("1700000000")).ok).toBe(true);
    expect(readEvent(text("9007199254740992"))).toMatchObject({ ok: false, error: "created-at-range" }); // 16 digits, past 2^53 − 1
    for (const at of ["10000000000000000", LONG]) {
      const r = readEvent(text(at));
      expect(r, at.slice(0, 20)).toMatchObject({ ok: false, error: "created-at-range" });
      expect(!r.ok && r.error === "created-at-range" && r.event.created_at).toBe(2 ** 53);
    }
    for (const kind of ["1".repeat(21), LONG]) expect(readEvent(text("1700000000", kind))).toEqual({ ok: false, error: "malformed" });
  });

  it("parseJson integers: a literal past 20 digits is never converted and reads as ±10^20, past every bound", () => {
    expect(parseJson(`[${"9".repeat(20)}]`)).toEqual([1e20]); // the nearest double of a 20-digit value
    expect(parseJson(`[${LONG},-${LONG}]`)).toEqual([1e20, -1e20]);
    expect(parseJson("[123]")).toEqual([123]);
  });

  it("zap request amount: MAX_ZAP_MSAT read exactly; 20 digits, 21 and 4400 refused (not exactly one amount, P3F13-1)", () => {
    const zr = (amount: string) =>
      signEvent({ kind: S.KIND_ZAP_REQUEST, created_at: 1700000000, tags: [["p", PAYEE], ["amount", amount], ["relays", "wss://r.example"]], content: "" }, ISSUER_SK);
    const r = S.parseZapRequest(zr(S.MAX_ZAP_MSAT.toString()));
    expect(r.ok && r.zap.amountMsat).toBe(S.MAX_ZAP_MSAT);
    for (const a of ["9".repeat(20), "1".padEnd(21, "0"), LONG]) expect(S.parseZapRequest(zr(a))).toEqual({ ok: false, reason: "not exactly one amount, a positive number of msat at most 922337203685477580" });
  });

  it("bolt11 amount: 1 to 19 digits without leading zeros, 0 alone allowed; 20 digits or 4400 leading zeros refused", () => {
    const at = (hrp: string) => S.readBolt11(invoice({ hrp, paymentHash: PH }));
    expect(S.MAX_BOLT11_DIGITS).toBe(19);
    expect(at("bc9223372036854775800p")?.amountMsat).toBe(S.MAX_ZAP_MSAT); // 19 digits at the bound
    expect(at("bc0n")?.amountMsat).toBe(0n);
    for (const hrp of ["bc01n", "bc001n", "bc00n", `bc${"0".repeat(4400)}1n`, `bc1${"0".repeat(4399)}n`, "bc10000000000000000000p"]) expect(at(hrp), hrp.slice(0, 30)).toBeUndefined();
  });

  it("SNP-07 retry_after: a canonical decimal of at most 20 digits and 2^64 − 1, else 1 (as Go's ParseDecimal)", () => {
    const after = (v: string) => snp07.reactionOf("SubmitShare", "rate-limited", { retry_after: v }).retryAfter;
    expect(after("30")).toBe(30n);
    expect(after(MAX_U64.toString())).toBe(MAX_U64);
    for (const v of [(MAX_U64 + 1n).toString(), "1".repeat(21), LONG, "01", ""]) expect(after(v), v.slice(0, 22)).toBe(1n);
  });

  it("writers never write a decimal no reader reads: a quote amount past S.MAX_ZAP_MSAT, report rate or 41-digit balance is refused", () => {
    const q = { order: OF, amountMsat: S.MAX_ZAP_MSAT, expiration: 1700000600 };
    expect(parseQuote(quoteTemplate(q, 1700000000))?.amountMsat).toBe(q.amountMsat);
    expect(() => quoteTemplate({ ...q, amountMsat: S.MAX_ZAP_MSAT + 1n }, 1700000000)).toThrow(TypeError); // P3R14-COR-01
    expect(() => quoteTemplate({ ...q, amountMsat: 10n ** 20n }, 1700000000)).toThrow(TypeError);
    expect(parseQuote({ kind: KIND_QUOTE, tags: [["e", OF], ["amount", LONG], ["expiration", "1700000600"]] })).toBeUndefined();
    const base = { scope: "guest" as const, e: OF, state: "mining" as const, since: 1, workers: [], count: 0 };
    expect(checkReport({ ...base, rates: [{ algorithm: "scrypt-aux", rate: 10n ** 20n - 1n }] })).toBeUndefined();
    expect(checkReport({ ...base, rates: [{ algorithm: "scrypt-aux", rate: 10n ** 20n }] })).toBe("rate");
    const bal = { offer: OF, unit: "lightning-msat" as const, chain: "", earned: 10n ** 40n - 1n, paid: 0n, unpaid: 10n ** 40n - 1n, flags: [] };
    expect(checkReport({ ...base, rates: [], balances: [bal] })).toBeUndefined();
    expect(checkReport({ ...base, rates: [], balances: [{ ...bal, earned: 10n ** 40n, unpaid: 10n ** 40n }] })).toMatch(/40 digits/);
  });

  it("SNP-08 balance: an amount past 40 digits makes the report not valid (the shown-as-written rule is deleted, P3F11D-2)", () => {
    const guest = (b: string[]) => ({ kind: 1730, created_at: 1700000000, tags: [["e", OF], ["state", "mining", "1700000000"], ["rate", "scrypt-aux", "3"], ["workers", "1"], ["worker", "w1", "scrypt-aux", "3", "1700000000"], ["balance", OF, ...b]] });
    expect(parseReport(guest(["lightning-msat", "", "9".repeat(40), "0", "9".repeat(40)]), "guest").ok).toBe(true);
    for (const a of ["1".padEnd(41, "0"), LONG]) expect(parseReport(guest(["lightning-msat", "", a, "0", a]), "guest").ok, a.slice(0, 42)).toBe(false);
  });

  it("SNP-05 pay weight and cap_applied: 160 digits read, 161 refused; a pay amount 20 (P3F11D-1)", () => {
    // the vectors pin each bound on a signed receipt; here the bound itself, through the helper every reader uses
    expect(parseBig("9".repeat(160), MAX_WEIGHT_DIGITS)).toBe(10n ** 160n - 1n);
    expect(parseBig("9".repeat(161), MAX_WEIGHT_DIGITS)).toBeUndefined();
    const V = vector("snp05.json");
    const names = V.cases.map((c: Any) => c.case as string);
    for (const n of ["a pay weight of 161 digits", "a cap_applied of 161 digits", "a pay amount of 21 digits", "a reward of 21 digits"]) expect(names.some((x: string) => x.includes(n)), n).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------- receipts (P3F11-3, P3F11-6)

/** A payout zap request and its receipt, the receipt's e copied from the request (copiedE) unless receiptE is given. */
function built(o: { reqTags?: string[][]; receiptE?: (req: NostrEvent) => string[][]; sig?: (s: string) => string } = {}): NostrEvent {
  const request = signEvent(
    S.zapRequestTemplate({ payee: PAYEE, amountMsat: 100n, relays: ["wss://relay.example.com"], tags: o.reqTags ?? [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]], content: "", createdAt: 1700000000 }),
    ISSUER_SK,
  );
  const desc = S.canonicalZapRequest(request)!;
  const es = o.receiptE ? o.receiptE(request) : copiedE(request);
  const ev = signEvent({ kind: S.KIND_ZAP_RECEIPT, created_at: 1700000005, tags: [["p", PAYEE], ...es, ["bolt11", invoice({ amountMsat: 100n, paymentHash: PH })], ["description", desc]], content: "" }, SERVER_SK);
  return o.sig ? { ...ev, sig: o.sig(ev.sig) } : ev;
}
const reads = (e: unknown) => S.readZapReceipt(e).ok;

describe("SNP-05 readZapReceipt: the receipt copies the request's one e (P3F11-3, P3F11P-3)", () => {
  it("a receipt with its request's e reads; the e is what the #e filter of SNP-05/08 matches", () => {
    const r = S.readZapReceipt(built());
    expect(r.ok && r.paid.zap.tags.filter((t) => t[0] === "e")).toEqual([["e", OF]]);
  });

  it.each([
    ["no e on the receipt", () => []],
    ["another offer's e", () => [["e", OP]]],
    ["two e, one the request's", () => [["e", OF], ["e", OP]]],
    ["the request's e twice", () => [["e", OF], ["e", OF]]],
    ["the e in upper case (not byte-equal)", () => [["e", OF.toUpperCase()]]],
  ] as const)("attack: %s is receipt-invalid (a receipt no #e filter returns, or one that counts twice)", (_n, es) => {
    expect(S.readZapReceipt(built({ receiptE: es as () => string[][] }))).toEqual({ ok: false, reason: "receipt-invalid" });
  });

  it("a relay hint on the receipt's e and a 1-element e beside it read (NIP-57 readers skip a valueless e)", () => {
    expect(reads(built({ receiptE: () => [["e", OF, "wss://relay.example.com"], ["e"]] }))).toBe(true);
  });

  it("attack: a request without e, or with two, is receipt-invalid whatever the receipt carries", () => {
    expect(reads(built({ reqTags: [["payee", PAYEE], ["settles", id(1), "100"]], receiptE: () => [["e", OF]] }))).toBe(false);
    expect(reads(built({ reqTags: [["payee", PAYEE], ["e", OF], ["e", OP], ["settles", id(1), "100"]] }))).toBe(false);
  });

  it("attack: the receipt's sig re-cased is receipt-invalid (P3F10-3 kept with CheckSignature, P3F11P-1)", () => {
    expect(reads(built({ sig: (s) => s.toUpperCase() }))).toBe(false);
  });

  it("no path depends on a library's bolt11 decoder (P3F11-6): src imports none, and a receipt whose invoice signature is garbage reads", () => {
    const src = join(__dirname, "..", "src");
    const all: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts")) all.push(readFileSync(p, "utf8"));
      }
    };
    walk(src);
    for (const text of all) for (const m of text.matchAll(/from "([^"]+)"/g)) expect(m[1], m[1]).not.toMatch(/bolt11|nip57|light-bolt/);
    // the helper's invoice signs nothing (its 104 signature words are zero): only SNP-05's grammar reads it
    expect(reads(built())).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------- payout-unreadable (P3F11-4)

describe("SNP-05 checkPayoutInvoice: a payer never pays a payout no reader reads (P3F11-4, P3F11P-4)", () => {
  const server = { minSendable: 1n, maxSendable: 10n ** 12n, allowsNostr: true, nostrPubkey: SERVER };
  const zr = (tags: string[][], signer = ISSUER_SK) =>
    signEvent(S.zapRequestTemplate({ payee: PAYEE, amountMsat: 100n, relays: ["wss://relay.example.com"], tags, content: "", createdAt: 1700000000 }), signer);
  const facts = (e: NostrEvent) => ({ amountMsat: 100n, descriptionHash: S.descriptionHash(e)!, network: "lnbc", paymentHash: PH });
  const payout = (tags: string[][]) => {
    const e = zr(tags);
    return S.checkPayoutInvoice(e, server, facts(e), "lnbc");
  };
  const base = [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]];

  it("a payout request a reader reads pays; one P (any case, 64 hex) too", () => {
    expect(payout(base)).toBeUndefined();
    expect(payout([...base, ["P", pk(SK.ISSUER)]])).toBeUndefined();
    expect(payout([...base, ["P", pk(SK.ISSUER).toUpperCase()]])).toBeUndefined();
  });

  it.each([
    ["an lnurl tag", [...base, ["lnurl", "lnurl1dp68gurn8ghj7"]]],
    ["a valueless lnurl tag", [...base, ["lnurl"]]],
    ["a nonce tag", [...base, ["nonce", "1", "20"]]],
    ["no e", [["payee", PAYEE], ["settles", id(1), "100"]]],
    ["two e", [...base, ["e", OP]]],
    ["an upper-case e", [["payee", PAYEE], ["e", OF.toUpperCase()], ["settles", id(1), "100"]]],
    ["a 1-element e beside its e", [...base, ["e"]]],
    ["two P", [...base, ["P", pk(SK.ISSUER)], ["P", pk(SK.ISSUER)]]],
    ["a P not 64 hex", [...base, ["P", "zz".repeat(32)]]],
  ])("attack: %s is payout-unreadable (held, still owed)", (_n, tags) => {
    expect(payout(tags as string[][])).toBe(S.PAYOUT_UNREADABLE);
    expect(S.checkPayoutRequest(zr(tags as string[][]))).toBe("payout-unreadable");
  });

  it("order: the request's own reason first, then payout-unreadable, then every check of checkInvoice", () => {
    const e = zr([...base, ["lnurl"]]);
    expect(S.checkPayoutInvoice({ ...e, sig: "00".repeat(64) }, server, facts(e), "lnbc")).toBe("not a validly signed kind:9734");
    expect(S.checkPayoutInvoice(e, { ...server, allowsNostr: false }, facts(e), "lnbc")).toBe("payout-unreadable");
    const ok = zr(base);
    expect(S.checkPayoutInvoice(ok, server, { ...facts(ok), amountMsat: 99n }, "lnbc")).toBe("invoice amount is not the zap request's amount");
    expect(S.checkPayoutInvoice(ok, server, facts(ok), "lnbc", (h) => h === PH)).toBe("invoice payment hash missing, or already paid or tried");
  });

  it("order and access payments are untouched: checkInvoice still pays a generic wallet's request with an lnurl and no e (UX-01)", () => {
    const e = zr([["lnurl", "lnurl1dp68gurn8ghj7"]]);
    expect(S.checkInvoice(e, server, facts(e), "lnbc")).toBeUndefined();
    expect(S.parseZapRequest(e).ok).toBe(true);
  });

  it("payoutZap builds a request that passes, and refuses a bad payee with PayeeError (P3R11-UX-L01)", () => {
    const z = S.payoutZap(PAYEE, OF, [{ first: id(1), msat: 100n }], ["wss://relay.example.com"], 1700000000);
    const e = signEvent(S.zapRequestTemplate(z), ISSUER_SK);
    expect(S.checkPayoutRequest(e)).toBeUndefined();
    expect(() => S.payoutZap("zz", OF, [{ first: id(1), msat: 1n }], [], 1)).toThrow(S.PayeeError);
    expect(() => S.payoutZap(PAYEE, "zz", [{ first: id(1), msat: 1n }], [], 1)).toThrow(S.PayoutOfferError);
  });
});

// ---------------------------------------------------------------------------------------------- one destination (P3F11-5)

describe("SNP-05 payoutDestination: the first lightning destination only, never a fallback (P3F11-5, P3F11P-5)", () => {
  const announce = (pays: string[][], signer = sk(SK.ALICE)) => {
    const r = parsePay(signEvent({ kind: 31726, created_at: 1700000000, tags: [["d", "lightning"], ...pays.map((p) => ["pay", ...p])], content: "" }, signer));
    if (!r.ok) throw new Error(r.reason);
    return r.value;
  };

  it("the first lightning destination, after an onchain one; a later one is never chosen", () => {
    const pay = announce([["onchain", "x"], ["lightning", "first@b.example"], ["lightning", "bob@b.example"]]);
    expect(S.payoutDestination(PAYEE, pay)).toBe("first@b.example");
  });

  it("attack: an announcement another key signed, none, or one without a lightning destination holds the payout", () => {
    expect(S.payoutDestination(PAYEE, announce([["lightning", "mallory@m.example"]], sk(SK.MALLORY)))).toBeUndefined();
    expect(S.payoutDestination(PAYEE, undefined)).toBeUndefined();
    expect(S.payoutDestination(PAYEE, announce([["onchain", "x"]]))).toBeUndefined();
  });

  it("the zappable fallback parameter is deleted: the function takes the payee and the announcement only", () => {
    expect(S.payoutDestination.length).toBe(2);
  });
});

// ---------------------------------------------------------------------------------------------- sig case (P3F11-2)

describe("every entry point that verifies a signature refuses a sig not in lowercase hex (P3F11-2, P3F11P-6)", () => {
  it("verifyEvent: an upper-case sig verifies as bytes but is no SNP-01 event", () => {
    const e = signEvent({ kind: 1, created_at: 1700000000, tags: [], content: "" }, ISSUER_SK);
    expect(verifyEvent(e)).toBe(true);
    expect(/[a-f]/.test(e.sig)).toBe(true);
    expect(verifyEvent({ ...e, sig: e.sig.toUpperCase() })).toBe(false);
  });

  it("parseFound: an upper-case sig is signature (the local signed() is deleted; verifyEvent, ATT-02/06)", () => {
    const V = vector("snp08.json");
    const c = V.cases.find((x: Any) => x.kind === "found" && x.expect.valid);
    const ev = c.event as NostrEvent;
    expect(parseFound(ev).ok).toBe(true);
    expect(parseFound({ ...ev, sig: ev.sig.toUpperCase() })).toMatchObject({ ok: false, error: "signature" });
    // one letter re-cased is enough
    const i = ev.sig.search(/[a-f]/);
    expect(parseFound({ ...ev, sig: ev.sig.slice(0, i) + ev.sig[i]!.toUpperCase() + ev.sig.slice(i + 1) })).toMatchObject({ ok: false, error: "signature" });
    expect(typeof signFound).toBe("function");
  });

  it("verifyAdjustment: an upper-case sig is adjust-event", () => {
    const V = vector("snp07.json");
    const c = V.adjust.find((x: Any) => x.expect.error === null);
    const ev = c.input.event as NostrEvent;
    const body = fromHex(c.input.body);
    expect(() => snp07.verifyAdjustment(ev, body, c.input.announcer, c.input.operators ?? [])).not.toThrow();
    let err: unknown;
    try {
      snp07.verifyAdjustment({ ...ev, sig: ev.sig.toUpperCase() }, body, c.input.announcer, c.input.operators ?? []);
    } catch (e) {
      err = e;
    }
    expect(snp07.errName(err)).toBe("adjust-event");
  });

  it("verifyBlockReport: an upper-case sig is a report error", () => {
    const V = vector("snp07.json");
    const ok = V.reports.find((c: Any) => c.input?.event && c.expect.valid);
    const vs = ok.input.versions.map((v: Any) => ({ announcer: fromHex(v.announcer), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map((k: string) => fromHex(k)) }));
    const ev = ok.input.event as NostrEvent;
    expect(() => snp07.verifyBlockReport(ev, vs)).not.toThrow();
    expect(() => snp07.verifyBlockReport({ ...ev, sig: ev.sig.toUpperCase() }, vs)).toThrow(snp07.ReportError);
  });

  it("NIP-98 auth handed in as a struct: an id, pubkey or sig not lowercase is auth-invalid bad-sig", () => {
    const V = vector("snp07.json");
    const H = V.auth.find((c: Any) => c.case === "NIP-98 over the exact request bytes").input;
    const verify = (e: unknown) => {
      const r = snp07.verifyAuth({ endpointUrl: H.endpoint, started: H.started, now: () => H.now }, e, H.method, fromHex(H.request));
      return "refusal" in r ? [r.refusal.code, r.refusal.metadata.why ?? null] : ["ok", null];
    };
    const ev = H.event as NostrEvent;
    expect(verify(ev)).toEqual(["ok", null]);
    for (const k of ["sig", "id", "pubkey"] as const) expect(verify({ ...ev, [k]: ev[k].toUpperCase() }), k).toEqual(["auth-invalid", "bad-sig"]);
  });
});
