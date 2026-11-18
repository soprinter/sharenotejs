// P3 R8 attacks, JS side (P3F8-1 … P3F8-7 and the JS findings P3R8-PAR-01, ATT-02, COR-08): one test per new rule,
// beside the vectors the CLI and the vector tests already run. Each names the rule it pins.
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fromHex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import * as snp03 from "../src/snp03/index.js";
import { fetchHops, type RequestFn } from "../src/snp03/payerhops.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { type DueAt, LNURL_SERVER, NOW, SK, paidZap, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
// P3F10-5: offers are 64 hex (the vectors' %064x of 0xf00 / 0xf01), and every payout zap carries its e
const OF = id(0xf00);
const OP = id(0xf01);
const hash = (n: number) => (0xa0000 + n).toString(16).padStart(64, "0");

// ---------------------------------------------------------------------------------------------- SNP-05 receipts (P3F8-2)

const ISSUER = "e1".repeat(32);
const PAYEE = "cd".repeat(32);
// id(k) is the final part of period k (1..100) of offer "o"; id(500) the pot receipt of offer "o"
const ledger: S.Ledger = {
  issuer: () => ISSUER,
  serverKey: (k) => k === LNURL_SERVER, // the payee's one server key (P3F10-4: the request's p is never judged)
  payee: () => PAYEE,
  allFinal: () => true,
  receipt: (r) => {
    const k = parseInt(r, 16);
    if (k === 500) return { offer: OF, pot: true, period: 0, final: true };
    if (k >= 1 && k <= 100) return { offer: OF, pot: false, period: k, final: true };
    if (k >= 201 && k <= 300) return { offer: OF, pot: false, period: k - 200, final: false }; // a part, not final
    return undefined;
  },
  owed: (s) => (s.pot ? 70n : BigInt(s.to - s.from + 1) * 10n),
};
const request = (n: number, tags: string[][], amount?: bigint): S.PayoutZap => ({
  id: id(1000 + n),
  createdAt: 1,
  signer: ISSUER,
  payee: LNURL_SERVER,
  amountMsat: amount ?? tags.reduce((s, t) => s + BigInt(t[2]!), 0n),
  tags: [["payee", PAYEE], ["e", OF], ...tags],
});
/** A payment of `z` with its receipt: id(900 + n), at `at`, payment hash hash(n). */
const pay = (z: S.PayoutZap, n: number, at: number | bigint, o: Partial<S.PaidZap> = {}): S.PaidZap => ({ ...paidZap(z, at, id(900 + n)), paymentHash: hash(n), ...o });
const view = (vs: readonly S.PayoutVerdict[]) => vs.map((v) => [v.paid.receiptId, v.error instanceof S.ReceiptError ? v.error.reason : v.error ? "zap" : null, v.refused.map((r) => r.reason), v.paidMsat]);

describe("SNP-05: a payment counts only by its one counting zap receipt (P3F8-2, P3R8-PAR-01)", () => {
  const z = request(1, [["settles", id(3), "10"]]);

  it("created_at: a safe integer counts; 2^53 and past — a bigint, or a number JSON.parse rounded — is created-at-range, never compared", () => {
    const max = Number.MAX_SAFE_INTEGER;
    expect(view(S.judgePayouts([pay(z, 1, max)], ledger))).toEqual([[id(901), null, [], 10n]]);
    expect(view(S.judgePayouts([pay(z, 1, BigInt(max))], ledger))).toEqual([[id(901), null, [], 10n]]); // a bigint in range is exact too
    for (const at of [2 ** 53, 2 ** 53 + 2, 2n ** 53n, 2n ** 53n + 1n, 2n ** 64n, 1.5, -1, -1n, Number.NaN, Number.POSITIVE_INFINITY])
      expect(view(S.judgePayouts([pay(z, 1, at)], ledger)), String(at)).toEqual([[id(901), "created-at-range", [], 0n]]);
  });

  it("past 2^53 − 1, two receipts JSON.parse rounds alike are neither ordered nor judged: the earlier in-range payment settles (PAR-01)", () => {
    // 2^53 + 1 and 2^53 are one number in JS: had they been ordered, receipt id would decide; now neither is judged
    const range = request(2, [["settles", id(3), "20", id(4)]]);
    const vs = S.judgePayouts([pay(range, 2, 2n ** 53n + 1n), pay(z, 1, 2 ** 53), pay(z, 3, 100)], ledger);
    expect(view(vs)).toEqual([
      [id(903), null, [], 10n], // in range first, in the payment order
      [id(901), "created-at-range", [], 0n], // then the others by receipt id
      [id(902), "created-at-range", [], 0n],
    ]);
    // an out-of-range receipt blocks nothing: period 4 is still open to a later payment
    const later = S.judgePayouts([pay(range, 2, 2n ** 53n + 1n), pay(request(4, [["settles", id(4), "10"]]), 4, 7)], ledger);
    expect(view(later)).toEqual([
      [id(904), null, [], 10n],
      [id(902), "created-at-range", [], 0n],
    ]);
  });

  it("payment-hash: not 64 lowercase hex — upper case, short, empty, a non-hex letter", () => {
    expect(view(S.judgePayouts([pay(z, 1, 5)], ledger))[0]![1]).toBeNull();
    for (const h of [hash(1).toUpperCase(), "AB".repeat(32), "ab".repeat(31), "", `${"0".repeat(63)}g`, `${hash(1)}00`])
      expect(view(S.judgePayouts([pay(z, 1, 5, { paymentHash: h })], ledger))[0]![1], h).toBe("payment-hash");
  });

  it("receipt-signer: the receipt must be signed by a server key the ledger holds — a stranger, an empty key, a case change; the request's p is not judged (P3F10-4)", () => {
    const cases = [{ receiptPubkey: "ab".repeat(32) }, { receiptPubkey: "" }, { receiptPubkey: LNURL_SERVER.toUpperCase() }] as Partial<S.PaidZap>[];
    cases.forEach((o, i) => expect(view(S.judgePayouts([pay(z, 1, 5, o)], ledger))[0]![1], String(i)).toBe("receipt-signer"));
    for (const p of [undefined, PAYEE, "ab".repeat(32)]) expect(view(S.judgePayouts([pay(z, 1, 5, { zap: { ...z, payee: p }, receiptPubkey: LNURL_SERVER })], ledger))[0]![1], String(p)).toBeNull();
    // the order of checks: range, then hash, then signer
    expect(view(S.judgePayouts([pay(z, 1, 2n ** 60n, { paymentHash: "", receiptPubkey: "" })], ledger))[0]![1]).toBe("created-at-range");
    expect(view(S.judgePayouts([pay(z, 1, 5, { paymentHash: "", receiptPubkey: "" })], ledger))[0]![1]).toBe("payment-hash");
  });

  it("a stranger's earlier receipt for the payment neither counts nor makes the server's own later one a duplicate", () => {
    const stranger = pay(z, 1, 3, { receiptPubkey: "ab".repeat(32) });
    const server = pay(z, 2, 9, { paymentHash: hash(1) });
    for (const ps of [[stranger, server], [server, stranger]])
      expect(view(S.judgePayouts(ps, ledger))).toEqual([
        [id(901), "receipt-signer", [], 0n],
        [id(902), null, [], 10n],
      ]);
  });

  it("receipt-duplicate: only the first receipt of a payment hash in (created_at, id) counts, whatever the listed order", () => {
    const first = pay(z, 1, 9);
    const dup = pay(request(2, [["settles", id(4), "10"]]), 2, 9, { paymentHash: hash(1) }); // same hash, higher id
    const earlier = pay(request(3, [["settles", id(5), "10"]]), 3, 4, { paymentHash: hash(1) }); // the server's earlier second receipt
    expect(view(S.judgePayouts([dup, first], ledger))).toEqual([
      [id(901), null, [], 10n],
      [id(902), "receipt-duplicate", [], 0n],
    ]);
    expect(view(S.judgePayouts([first, dup, earlier], ledger))).toEqual([
      [id(903), null, [], 10n],
      [id(901), "receipt-duplicate", [], 0n],
      [id(902), "receipt-duplicate", [], 0n],
    ]);
    // a duplicate settles nothing and blocks nothing: its period stays open for its own payment
    expect(view(S.judgePayouts([dup, first, pay(request(2, [["settles", id(4), "10"]]), 4, 20)], ledger)).at(-1)).toEqual([id(904), null, [], 10n]);
  });

  it("property: no verdict depends on the listed order, out-of-range and duplicate receipts included", () => {
    const zs = [request(1, [["settles", id(3), "10"]]), request(2, [["settles", id(3), "20", id(4)]]), request(3, [["settles", id(4), "10"]])];
    const arb = fc.array(
      fc.record({ z: fc.integer({ min: 0, max: 2 }), at: fc.oneof(fc.integer({ min: 0, max: 5 }), fc.constant(2 ** 53), fc.constant(2n ** 53n + 1n)), h: fc.integer({ min: 0, max: 3 }), n: fc.integer({ min: 0, max: 40 }) }),
      { maxLength: 7 },
    );
    fc.assert(
      fc.property(arb, fc.integer(), (xs, seed) => {
        const seen = new Set<number>();
        const ps = xs.filter((x) => !seen.has(x.n) && seen.add(x.n)).map((x) => pay(zs[x.z]!, x.n, x.at, { paymentHash: hash(x.h) }));
        const shuffled = [...ps].sort((a, b) => ((a.receiptId.charCodeAt(63) * 31 + seed) % 7) - ((b.receiptId.charCodeAt(63) * 31 + seed) % 7));
        expect(view(S.judgePayouts(shuffled, ledger))).toEqual(view(S.judgePayouts(ps, ledger)));
      }),
      { numRuns: 200 },
    );
  });

  it("a repaid request is judged afresh in payment order: A refused amount, its retry C settles, A paid again is already-paid (P3F8-3)", () => {
    const a = request(1, [["settles", id(6), "9"]]); // 1 msat short
    const c = request(3, [["settles", id(6), "10"]]);
    const vs = S.judgePayouts([pay(a, 3, 30), pay(c, 2, 20), pay(a, 1, 10)], ledger);
    expect(view(vs)).toEqual([
      [id(901), null, ["amount"], 0n],
      [id(902), null, [], 10n],
      [id(903), null, ["already-paid"], 0n],
    ]);
  });

  it("ln: guests follow the same receipt rule", () => {
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: (k) => k === LNURL_SERVER, owed: (o, s) => (o === "0f".repeat(32) && s === 0 ? { end: 10, msat: 5n } : undefined) };
    const zz = { ...S.lnGuestPayout("g@ex.com", [{ offer: "0f".repeat(32), start: 0, end: 10, msat: 5n }]), id: id(77), createdAt: 1, signer: ISSUER, payee: LNURL_SERVER };
    const vs = S.judgeLnPayouts([pay(zz, 1, 2n ** 53n), pay(zz, 2, 5, { paymentHash: hash(3) }), pay(zz, 3, 6), pay(zz, 4, 1, { receiptPubkey: PAYEE })], "g@ex.com", ln);
    expect(vs.map((v) => [v.paid.receiptId, v.error instanceof S.ReceiptError ? v.error.reason : null, v.paidMsat])).toEqual([
      [id(904), "receipt-signer", 0n],
      [id(902), null, 5n],
      [id(903), "receipt-duplicate", 0n],
      [id(901), "created-at-range", 0n],
    ]);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05 the issuer's books (P3F8-1)

describe("SNP-05: the issuer's books are its own wallet (P3F8-1, P3F8P-1…4)", () => {
  const due = (...ps: number[]): DueAt[] => ps.map((p) => ({ receipt: id(p), period: p, msat: 10n }));
  const sent = (z: S.PayoutZap, n: number, state: S.SentState, settledAt?: number | bigint): S.Sent => ({ zap: z, paymentHash: hash(n), state, ...(settledAt === undefined ? {} : { settledAt }) });
  const plan = (d: DueAt[], s: S.Sent[]) => {
    try {
      const p = S.planSettles(d, s, ledger);
      return { tags: p.tags.map(S.settlesTag), rest: p.rest.map((x) => x.period) };
    } catch (e) {
      return e instanceof S.SentError ? "sent" : e instanceof S.SettlesError ? "settles" : (() => { throw e; })();
    }
  };
  const single = (p: number) => ["settles", id(p), "10"];

  it("the old owed-only planner is gone (PREFER DELETION): one entry point, fed the wallet", () => {
    expect("planOwed" in S).toBe(false);
    expect(S.planSettles.length).toBe(3);
    expect(plan(due(1, 2), [])).toEqual({ tags: [single(1), single(2)], rest: [] });
  });

  it("settled payments are judged in wallet order (settledAt, then the hash): the first settled settles, whatever the list order", () => {
    const a = request(1, [["settles", id(1), "10"]]);
    const b = request(2, [["settles", id(1), "10"], ["settles", id(2), "10"]]); // its first tag already-paid after a
    for (const s of [[sent(a, 1, "settled", 5), sent(b, 2, "settled", 9)], [sent(b, 2, "settled", 9), sent(a, 1, "settled", 5)]])
      expect(plan(due(1, 2, 3), s)).toEqual({ tags: [single(3)], rest: [] }); // 1 by a, 2 by b's good tag
    // b first: b settles 1 and 2, a's tag is already-paid — still nothing reopens
    expect(plan(due(1, 2, 3), [sent(a, 1, "settled", 9), sent(b, 2, "settled", 5)])).toEqual({ tags: [single(3)], rest: [] });
    // equal settle times: the lower hash first
    expect(plan(due(1, 2, 3), [sent(b, 2, "settled", 5), sent(a, 1, "settled", 5)])).toEqual({ tags: [single(3)], rest: [] });
  });

  it("already-paid keeps a period out for good; an order-free refusal (amount, unknown, not-final, range-end) or a zap refused whole reopens it", () => {
    const first = request(1, [["settles", id(1), "10"]]);
    const again = request(2, [["settles", id(1), "30", id(3)]]); // a range over 1..3: already-paid because 1 is paid
    expect(plan(due(1, 2, 3, 4), [sent(first, 1, "settled", 1), sent(again, 2, "settled", 2)])).toEqual({ tags: [single(4)], rest: [] });
    for (const [why, z] of [
      ["amount", request(1, [["settles", id(2), "9"]])],
      ["unknown", request(1, [["settles", id(99_000), "10"]])],
      ["not-final", request(1, [["settles", id(202), "10"]])],
      ["zap level: another payee", { ...request(1, [single(2)]), tags: [["payee", ISSUER], single(2)] }],
      ["zap level: not the issuer's", { ...request(1, [single(2)]), signer: PAYEE }],
    ] as [string, S.PayoutZap][])
      expect(plan(due(2), [sent(z, 1, "settled", 1)]), why).toEqual({ tags: [single(2)], rest: [] });
  });

  it("a pending payment names every held receipt (a non-final single included) and a range end to end; a failed one names nothing", () => {
    const pend = request(1, [["settles", id(203), "10"], ["settles", id(5), "30", id(7)]]); // part of 3 (not final), range 5..7
    expect(plan(due(3, 4, 5, 6, 7, 8), [sent(pend, 1, "pending")])).toEqual({ tags: [single(4), single(8)], rest: [] });
    expect(plan(due(3, 4, 5, 6, 7, 8), [sent(pend, 1, "failed")])).toEqual({ tags: [3, 4, 5, 6, 7, 8].map(single), rest: [] });
    // a range of another offer's or reversed ends names nothing; a stranger's request names nothing
    expect(plan(due(5, 6, 7), [sent(request(1, [["settles", id(7), "30", id(5)]]), 1, "pending")])).toEqual({ tags: [5, 6, 7].map(single), rest: [] });
    expect(plan(due(5), [sent({ ...request(1, [single(5)]), signer: PAYEE }, 1, "pending")])).toEqual({ tags: [single(5)], rest: [] });
    // the pot
    expect(plan([{ receipt: id(500), period: 0, msat: 70n }], [sent(request(1, [["settles", id(500), "70"]]), 1, "pending")])).toEqual({ tags: [], rest: [] }); // nothing open: no error (P3F9-5)
  });

  it("zap receipts never enter the books: a back-dated receipt of a failed request changes nothing", () => {
    const failed = request(1, [single(1)]);
    const retry = request(2, [single(1)]);
    // the wallet: the request failed, its retry settled; the failed one's receipt (claimed earlier) is not an input at all
    expect(plan(due(1, 2), [sent(failed, 1, "failed"), sent(retry, 2, "settled", 50)])).toEqual({ tags: [single(2)], rest: [] });
  });

  it("SentError: books that are not a wallet's — a hash twice or not 64 lowercase hex, an unknown state, a settle time past 2^53 − 1, no zap", () => {
    const z = request(1, [single(1)]);
    expect(plan(due(1), [sent(z, 1, "settled", 1), sent(z, 1, "failed")])).toBe("sent");
    for (const h of ["", hash(1).toUpperCase(), "AB".repeat(32), "ab".repeat(31)]) expect(plan(due(1), [{ zap: z, paymentHash: h, state: "pending" }]), h).toBe("sent");
    expect(plan(due(1), [{ zap: z, paymentHash: hash(1), state: "done" as never }])).toBe("sent");
    for (const at of [2 ** 53, 2n ** 53n, 1.5, -1]) expect(plan(due(1), [sent(z, 1, "settled", at)]), String(at)).toBe("sent");
    expect(plan(due(1), [sent(z, 1, "settled", Number.MAX_SAFE_INTEGER)])).toEqual({ tags: [], rest: [] }); // in range: settles 1, nothing open
    expect(plan(due(1), [sent(z, 1, "pending", 2n ** 60n)])).toEqual({ tags: [], rest: [] }); // a settle time only counts when settled
    expect(plan(due(1), [{ zap: undefined as never, paymentHash: hash(1), state: "pending" }])).toBe("sent");
    expect(new S.SentError("x")).not.toBeInstanceOf(S.SettlesError); // a sibling, as Go ErrSent is not ErrSettles (P3R9-UX-L03)
  });

  it("ErrSettles: a due receipt that is not a held final part (or pot) at its period, or due of two offers", () => {
    expect(plan([{ receipt: id(203), period: 3, msat: 10n }], [])).toBe("settles"); // a part, not final
    expect(plan([{ receipt: id(3), period: 4, msat: 10n }], [])).toBe("settles"); // another period
    expect(plan([{ receipt: id(99_000), period: 3, msat: 10n }], [])).toBe("settles"); // not held
    const two: S.Ledger = { ...ledger, receipt: (r) => (r === id(9) ? { offer: OP, pot: false, period: 9, final: true } : ledger.receipt(r)) };
    expect(() => S.planSettles(due(1, 9), [], two)).toThrow(S.SettlesError);
  });

  it("planLnPeriods: the 24 oldest open, pending and already-paid out, a short payment and a failed one owed again", () => {
    const O = "0f".repeat(32);
    const periods = Array.from({ length: 30 }, (_, i) => ({ offer: O, start: i * 10, end: i * 10 + 10, msat: 5n }));
    const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, owed: (o, s) => periods.find((p) => p.offer === o && p.start === s) };
    const zap = (ps: S.LnPeriod[]) => ({ ...S.lnGuestPayout("g@ex.com", ps), id: id(1), createdAt: 1, signer: ISSUER });
    const starts = (r: { periods: S.LnPeriod[]; rest: S.LnPeriod[] }) => [r.periods.map((p) => p.start), r.rest.map((p) => p.start)];
    const s = (ps: S.LnPeriod[], n: number, state: S.SentState, at?: number) => sent(zap(ps), n, state, at);
    expect(starts(S.planLnPeriods(periods, [], "g@ex.com", ln))).toEqual([periods.slice(0, 24).map((p) => p.start), [240, 250, 260, 270, 280, 290]]);
    const r = S.planLnPeriods(
      periods,
      [s([periods[0]!], 1, "settled", 1), s([periods[1]!], 2, "pending"), s([periods[2]!], 3, "failed"), s([{ ...periods[3]!, msat: 4n }], 4, "settled", 2), s([periods[0]!, periods[4]!], 5, "settled", 3)],
      "g@ex.com",
      ln,
    );
    // 0 settled; 1 pending; 2 failed (owed again); 3 paid 1 msat short (owed again); 4 settled by the tag beside an already-paid one
    expect(starts(r)[0]!.slice(0, 3)).toEqual([20, 30, 50]);
    expect(() => S.planLnPeriods(periods, [s([periods[0]!], 1, "settled", 1), s([periods[1]!], 1, "pending")], "g@ex.com", ln)).toThrow(S.SentError);
    expect(() => S.planLnPeriods([{ ...periods[0]!, msat: 6n }], [], "g@ex.com", ln)).toThrow(S.SettlesError); // not the guest's pay
    expect(() => S.planLnPeriods([periods[1]!, periods[0]!], [], "g@ex.com", ln)).toThrow(S.SettlesError); // not ascending
    expect(starts(S.planLnPeriods([periods[0]!], [s([periods[0]!], 1, "pending")], "g@ex.com", ln))).toEqual([[], []]); // nothing open: no error (P3F9-5)
    // another guest's pending payment names nothing for this guest
    const other = { ...S.lnGuestPayout("h@ex.com", [periods[0]!]), id: id(1), createdAt: 1, signer: ISSUER };
    expect(starts(S.planLnPeriods([periods[0]!], [sent(other, 1, "pending")], "g@ex.com", ln))).toEqual([[0], []]);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 receipt keys (P3F8-5)

describe("SNP-03: one receipt_pubkey per endpoint url within a version (P3F8-5)", () => {
  const BASE: string = vector("snp03-nsp.json").cases[0].event.content;
  const K = (b: number, n = 32) => Buffer.from(new Uint8Array(n).fill(b)).toString("base64");
  const nsp = (f: (o: Any) => void) => {
    const o = JSON.parse(BASE);
    f(o);
    const r = snp03.parseNsp(signEvent(snp03.nspContentTemplate("main", JSON.stringify(o), NOW), sk(SK.SERVICE)));
    if (!r.ok) throw new Error(r.reason);
    return r.value;
  };
  const why = (n: snp03.Nsp, g: string) => {
    const u = snp03.usable(n, g, snp03.defaultReader());
    return u.ok ? "ok" : u.reason;
  };

  it("the base version is usable (distinct keys); a key at two urls makes every group unusable, after no-endpoint", () => {
    const base = nsp(() => {});
    expect(snp03.usableGroups(base)).toEqual(["scrypt-main", "other"]);
    const shared = nsp((o) => (o.groups[0].endpoints[1].receipt_pubkey = o.groups[0].endpoints[0].receipt_pubkey));
    expect([why(shared, "scrypt-main"), why(shared, "other")]).toEqual(["receipt-key-shared", "receipt-key-shared"]);
    // across groups, a skipped http endpoint included
    const http = nsp((o) => o.groups[1].endpoints.push({ url: "http://nsp9.example.com", receipt_pubkey: K(2) }));
    expect(snp03.usableGroups(http)).toEqual([]);
    // no usable endpoint is reported first
    const none = nsp((o) => {
      o.groups[1].endpoints = [{ url: "http://a.example.com", receipt_pubkey: K(7) }, { url: "http://b.example.com", receipt_pubkey: K(7) }];
    });
    expect(why(none, "other")).toBe("no-endpoint");
    expect(why(none, "scrypt-main")).toBe("receipt-key-shared");
  });

  it("one url listed with one key in two groups is one server; one url with two keys makes no group usable (P3R9-AUD-04); a 16-byte key is never compared", () => {
    expect(snp03.usableGroups(nsp((o) => (o.groups[1].endpoints[0].receipt_pubkey = K(9))))).toEqual([]); // nsp1 with keys 01… and 09…
    const short = nsp((o) => {
      o.groups[1].endpoints.push({ url: "https://x.example.com", receipt_pubkey: K(5, 16) }, { url: "https://y.example.com", receipt_pubkey: K(5, 16) });
    });
    expect(snp03.usableGroups(short)).toEqual(["scrypt-main", "other"]);
    // the same url spelled another way is another url (compared as written)
    expect(snp03.usableGroups(nsp((o) => o.groups[1].endpoints.push({ url: "https://NSP2.example.com", receipt_pubkey: o.groups[0].endpoints[1].receipt_pubkey })))).toEqual([]);
  });

  it("the code and text are listed last, as SNP-03's table (Go WhyReceiptKeyShared)", () => {
    expect(Object.keys(snp03.UNUSABLE_TEXT).at(-1)).toBe("receipt-key-shared");
    expect(snp03.UNUSABLE_TEXT["receipt-key-shared"]).toBe("the version lists one receipt key at two endpoint urls, or two at one url");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 the payer's fetch (P3F8-4)

describe("SNP-03: the payer's fetch has one deadline, a byte cap, at most 5 redirects of 301/302/303/307/308 (P3F8-4, ATT-02, COR-08)", () => {
  let server: Server;
  let port = 0;
  const handlers = new Map<string, (req: IncomingMessage, res: ServerResponse) => void>();
  beforeAll(async () => {
    server = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "https://ln.example");
      const h = handlers.get(u.pathname);
      if (h) return h(req, res);
      const left = Number(u.searchParams.get("left") ?? 0);
      if (u.pathname === "/loop") return void res.writeHead(302, { location: "https://ln.example/loop2" }).end();
      if (u.pathname === "/loop2") return void res.writeHead(302, { location: "https://ln.example/loop" }).end();
      if (left > 0) return void res.writeHead(307, { location: `https://ln.example/hop?left=${left - 1}` }).end();
      res.end("ok");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));
  // the guard's loop over a loopback transport: every https URL (ln.example, a public name) goes to the test server
  const transport: RequestFn = (o, cb) => httpRequest({ host: "127.0.0.1", port, path: o.path, method: o.method, headers: o.headers }, cb);
  const get = (path: string, opts: { timeoutMs?: number; maxBytes?: number } = {}) => fetchHops(`https://ln.example${path}`, { timeoutMs: 2000, ...opts }, transport);

  it("0 to 5 redirects are followed; a 6th, or a loop A→B→A counting each hop, holds the payout", async () => {
    for (let hops = 0; hops <= snp03.MAX_PAYER_REDIRECTS; hops++) {
      const a = await get(`/hop?left=${hops}`);
      expect([a.status, new TextDecoder().decode(a.body)], String(hops)).toEqual([200, "ok"]);
    }
    await expect(get(`/hop?left=${snp03.MAX_PAYER_REDIRECTS + 1}`)).rejects.toMatchObject({ name: "PayerDialError", reason: "redirect" });
    await expect(get("/loop")).rejects.toMatchObject({ reason: "redirect" });
    expect(snp03.checkPayerRedirect(new URL("https://ln.example/"), 4)).toBe(true); // the 5th
    expect(snp03.checkPayerRedirect(new URL("https://ln.example/"), 5)).toBe(false); // the 6th
  });

  it("only 301, 302, 303, 307 and 308 are followed: 300, 304, 305 and 399 with a Location are the answer", async () => {
    for (const status of [300, 304, 305, 306, 399]) {
      handlers.set("/odd", (_q, res) => void res.writeHead(status, { location: "https://ln.example/hop?left=0" }).end());
      expect((await get("/odd")).status, String(status)).toBe(status);
    }
    for (const status of [301, 302, 303, 307, 308]) {
      handlers.set("/odd", (_q, res) => void res.writeHead(status, { location: "https://ln.example/hop?left=0" }).end());
      expect((await get("/odd")).status, String(status)).toBe(200);
    }
    expect([...snp03.PAYER_REDIRECT_STATUSES].sort()).toEqual([301, 302, 303, 307, 308]);
    // a redirect to http is refused, never followed
    handlers.set("/plain", (_q, res) => void res.writeHead(302, { location: "http://ln.example/hop" }).end());
    await expect(get("/plain")).rejects.toMatchObject({ reason: "redirect" });
  });

  it("a server dripping a byte at a time fails at the whole-fetch deadline, not at an idle timeout (ATT-02)", async () => {
    handlers.set("/drip", (_q, res) => {
      res.writeHead(200);
      const t = setInterval(() => (res.writableEnded ? clearInterval(t) : res.write("x")), 20);
      res.on("close", () => clearInterval(t));
    });
    const t0 = Date.now();
    await expect(get("/drip", { timeoutMs: 300 })).rejects.toMatchObject({ name: "PayerDialError", reason: "timeout" });
    expect(Date.now() - t0).toBeLessThan(1500);
  });

  it("the deadline spans every redirect: slow hops add up", async () => {
    handlers.set("/slowhop", (req, res) => {
      const n = Number(new URL(req.url!, "https://x").searchParams.get("n") ?? 0);
      setTimeout(() => (n < 4 ? res.writeHead(302, { location: `https://ln.example/slowhop?n=${n + 1}` }).end() : res.end("late")), 120);
    });
    await expect(get("/slowhop", { timeoutMs: 400 })).rejects.toMatchObject({ reason: "timeout" });
  });

  it("the byte cap holds with or without Content-Length, a redirect's body included", async () => {
    handlers.set("/big", (_q, res) => void res.end("y".repeat(100)));
    handlers.set("/chunked", (_q, res) => {
      res.writeHead(200);
      for (let i = 0; i < 10; i++) res.write("z".repeat(20));
      res.end();
    });
    handlers.set("/bigredirect", (_q, res) => void res.writeHead(302, { location: "https://ln.example/hop" }).end("r".repeat(100)));
    expect((await get("/big", { maxBytes: 100 })).body.length).toBe(100);
    await expect(get("/big", { maxBytes: 99 })).rejects.toMatchObject({ reason: "too-large" });
    await expect(get("/chunked", { maxBytes: 150 })).rejects.toMatchObject({ reason: "too-large" });
    await expect(get("/bigredirect", { maxBytes: 99 })).rejects.toMatchObject({ reason: "too-large" });
    expect(snp03.MAX_PAYER_ANSWER).toBe(64 << 10);
  });

  it("payerFetch still refuses an http URL, an internal literal and user info before any transport", async () => {
    await expect(snp03.payerFetch("http://ln.example/x", { timeoutMs: 100 })).rejects.toMatchObject({ reason: "scheme" });
    await expect(fetchHops("https://127.0.0.1/x", { timeoutMs: 100 }, transport)).rejects.toMatchObject({ reason: "not-public" });
    await expect(fetchHops("https://u:p@ln.example/x", { timeoutMs: 100 }, transport)).rejects.toMatchObject({ reason: "scheme" });
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 auth over an empty body

describe("SNP-07 auth: the payload is required over a 0-byte body too, compared last (P3R8-UX-L01, LAT-01)", () => {
  const V7 = vector("snp07.json");
  const H = V7.auth.find((x: Any) => x.case === "NIP-98 over the exact request bytes").input;
  const ev = H.event as NostrEvent;
  const EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  const resign = (tags: string[][], o: Partial<NostrEvent> = {}) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags, content: ev.content, ...o }, sk(SK.ALICE));
  const why = (e: unknown, body: Uint8Array) => {
    const r = snp07.verifyAuth({ endpointUrl: H.endpoint, started: H.started, now: () => H.now }, e, H.method, body);
    return "refusal" in r ? r.refusal.metadata.why : "ok";
  };
  const u = ev.tags.find((t) => t[0] === "u")!;
  const m = ev.tags.find((t) => t[0] === "method")!;

  it("a 0-byte body: the empty string's SHA-256 is accepted, no payload tag is payload-mismatch", () => {
    expect(why(resign([u, m, ["payload", EMPTY]]), new Uint8Array())).toBe("ok");
    expect(why(resign([u, m]), new Uint8Array())).toBe("payload-mismatch");
    expect(why(resign([u, m, ["payload", EMPTY.toUpperCase()]]), new Uint8Array())).toBe("payload-mismatch");
  });

  it("payload-mismatch is the last why: a wrong url, method, window or signature is reported first", () => {
    const body = fromHex(H.request);
    expect(why(resign([["u", "https://other.example/x"], m]), body)).toBe("url");
    expect(why(resign([u, ["method", "GET"]]), body)).toBe("method");
    expect(why(resign([u, m], { created_at: H.now - 1000 }), body)).toBe("clock-skew");
    expect(why({ ...resign([u, m]), sig: "00".repeat(64) }, body)).toBe("bad-sig");
  });
});
