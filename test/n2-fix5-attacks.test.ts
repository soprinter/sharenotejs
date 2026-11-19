// N2 SDK fix 5, JS side (go-sharenote n2/sdk-fix4 a14d61d: snp05/n2sf_fix5_test.go, FuzzNamed in n2sf_fix2_test.go):
// one ASCII payee reader (readPayee: SNP-04 row 3's address, never a runtime's Unicode case tables; SNPS-0067,
// SNPS-0070; N2SF-36, N2SF-39), the whole wallet read once per round (splitSent; SNPS-0068, N2SF-37), and a signer or
// issuer key not 64 lowercase hex is no wallet's (SentError; SNPS-0069, N2SF-38).
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { parseUsername } from "../src/snp04/username.js";
import { SK, gridLnLedger, paidZap, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xf50000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const STRANGER = pk(SK.BOB);
const GUEST = "alice@ln.example";
const H = 3600;
const NPUB = "npub1" + "q".repeat(58);
const ALL_STATES: S.SentState[] = ["settled", "pending", "failed"];

const rid = (k: number) => id(0x2000 + k);
const refs = new Map<string, S.ReceiptRef>(Array.from({ length: 3 }, (_, k): [string, S.ReceiptRef] => [rid(k), { offer: OF, pot: false, period: k, final: true }]));
const ledgerOf = (o: { issuer?: string; payee?: string } = {}): S.Ledger => ({
  issuer: () => o.issuer ?? ISSUER,
  serverKey: () => true,
  payee: () => o.payee ?? PAYEE,
  receipt: (r) => refs.get(r),
  allFinal: () => true,
  owed: (s) => (s.pot ? 0n : BigInt(100 * (s.to - s.from + 1))),
});
const dueAll = (n: number): S.Due[] => Array.from({ length: n }, (_, k) => ({ receipt: rid(k), period: k }));
const plan = (sent: readonly S.Sent[], l: S.Ledger = ledgerOf()) => S.planSettles(dueAll(3), sent, l, undefined, S.MAX_ZAP_MSAT);
const sentOf = (z: S.PayoutZap, n: number, state: S.SentState): S.Sent => ({ zap: z, paymentHash: hash(n), state });
const withPayee = (z: S.PayoutZap, v: string): S.PayoutZap => ({ ...z, tags: z.tags.map((t) => (t[0] === "payee" ? ["payee", v] : t)) });

/** A key payout of period k (or a range) to PAYEE, signed by the issuer. */
const keyZap = (n: number, s: S.Settles = { first: rid(0), msat: 100n }): S.PayoutZap => ({
  ...S.payoutZap(PAYEE, OF, [s], ["wss://r.example"], 1),
  id: id(0xf100 + n),
  createdAt: 1,
  signer: ISSUER,
});
const grid = (n: number) => {
  const g = gridLnLedger(OF, ISSUER, 0, H, new Map(Array.from({ length: n }, (_, k): [number, bigint] => [k * H, 100n])));
  g.ended = n * H;
  return g;
};
const starts = (n: number): S.LnDue[] => Array.from({ length: n }, (_, k) => ({ offer: OF, start: k * H }));
/** An ln: payout of the first period to GUEST, signed by the issuer. */
const lnZap = (n: number): S.PayoutZap => ({ ...S.lnGuestPayout(GUEST, [{ offer: OF, start: 0, end: H, msat: 100n }]), id: id(0xe100 + n), createdAt: 1, signer: ISSUER });
const planLn = (n: number, sent: readonly S.Sent[], guest = GUEST, g: S.LnLedger = grid(n)) => S.planLnPeriods(starts(n), sent, guest, g, undefined, S.MAX_ZAP_MSAT);

function mustBehind(fn: () => unknown, payments: readonly string[], why: string): void {
  let err: unknown;
  try {
    fn();
  } catch (e) {
    err = e;
  }
  expect(err, why).toBeInstanceOf(S.BooksBehindError);
  expect([(err as S.BooksBehindError).receipts, (err as S.BooksBehindError).payments], why).toEqual([[], payments]);
}

const long = (n: number) => "ln:" + "a".repeat(n) + "@x.example";
const PAYEES: [string, boolean][] = [
  [PAYEE, true],
  ["ln:alice@ln.example", true],
  ["ln:a.b_c+d-e@x-y.example", true],
  [long(307), true], // 320 bytes in all, SNP-04's most
  [long(308), false],
  ["ln:Ɤ@x.example", false], // a capital since Unicode 16: Node 24 lowers it, Go and Py did not
  ["ln:Kim@x.example", false], // the Kelvin sign
  ["ln:É@x.com", false],
  ["ln:é@x.com", false],
  ["ln:alice", false],
  ["ln:al ice@x.example", false],
  ["ln:a@b@c.example", false],
  ["ln:Alice@ln.example", false],
  ["ln:alice@LN.example", false],
  ["LN:alice@ln.example", false],
  ["ln:alice@localhost", false],
  ["ln:alice@10.0.0.1", false],
  ["ln:alice@ln.example/w", false],
  ["ln:", false],
  ["", false],
  [PAYEE.toUpperCase(), false],
  [NPUB, false],
];

describe("SNP-05 §Settling: one ASCII payee reader (SNPS-0067, SNPS-0070; N2SF-36, N2SF-39)", () => {
  it.each(PAYEES)("attack (Go TestReadPayeeASCII): readPayee(%j) reads: %s", (v, ok) => {
    if (ok) expect(S.readPayee([["payee", v, "extra"]])).toBe(v);
    else expect(() => S.readPayee([["payee", v, "extra"]])).toThrow(S.PayeeError);
    if (!v.startsWith("ln:")) return;
    const z = withPayee(lnZap(1), v);
    expect(S.payoutRead(z) === undefined, "payoutRead").toBe(ok);
    if (ok) return;
    // an own settled payment with that payee may have paid alice: every plan is refused, never "another guest's"
    mustBehind(() => planLn(2, [sentOf(z, 1, "settled")]), [hash(1)], v);
  });

  it("parsePayee is gone: readPayee is the one reader", () => {
    expect((S as Record<string, unknown>).parsePayee).toBeUndefined();
    expect(() => S.readPayee([])).toThrow(S.PayeeError);
    expect(() => S.readPayee([["payee", PAYEE], ["payee", PAYEE]])).toThrow(S.PayeeError);
    expect(() => S.readPayee([["payee"]])).toThrow(S.PayeeError);
  });

  it("property (Go FuzzReadPayee): an ln: value reads iff SNP-04 row 3 writes it; any other iff 64 lowercase hex; what reads is ASCII with no A-Z", () => {
    const ch = fc.constantFrom(..."aAzZ09-_.+@: /KꟋéİ\n".split(""), "ln:", ".example", "x");
    fc.assert(
      fc.property(fc.oneof(fc.array(ch, { maxLength: 24 }).map((xs) => xs.join("")), fc.array(ch, { maxLength: 24 }).map((xs) => "ln:" + xs.join("")), fc.constantFrom(PAYEE, PAYEE.toUpperCase(), "ln:alice@ln.example", "ln:a@b.example\n")), (v) => {
        let p: string | undefined;
        try {
          p = S.readPayee([["payee", v]]);
        } catch (e) {
          expect(e).toBeInstanceOf(S.PayeeError);
        }
        let want: boolean;
        if (v.startsWith("ln:")) {
          const u = parseUsername(v);
          want = u !== undefined && u.kind === "ln" && u.worker === "" && `ln:${u.name}` === v;
        } else want = /^[0-9a-f]{64}$/.test(v);
        expect(p !== undefined, JSON.stringify(v)).toBe(want);
        if (p !== undefined) expect(/^[\x00-\x40\x5b-\x7f]*$/.test(p), p).toBe(true);
      }),
      { numRuns: 2000 },
    );
  });

  it.each(["Alice@ln.example", "alice", "alice@LN.example", "Klice@ln.example"])("attack (Go TestOnePayeeReader): guest %j — planner settles, builder PayeeError, judge PayeeError", (guest) => {
    const g = grid(2);
    expect(() => planLn(2, [sentOf(lnZap(1), 1, "settled")], guest, g)).toThrow(S.SettlesError);
    expect(() => planLn(2, [], guest, g)).toThrow(/is not an ln: address readPayee reads/);
    expect(() => S.lnGuestPayout(guest, [{ offer: OF, start: 0, end: H, msat: 100n }])).toThrow(S.PayeeError);
    const z = withPayee(lnZap(2), `ln:${guest}`);
    const [v] = S.judgeLnPayouts([paidZap(z, 1)], guest, g);
    expect(v!.error).toBeInstanceOf(S.PayeeError);
    expect(v!.periods).toEqual([]);
    expect(v!.paidMsat).toBe(0n);
  });

  it.each([PAYEE.toUpperCase(), "ln:alice@ln.example", ""])("attack (Go TestOnePayeeReader): ledger payee %j — planSettles settles, judgePayouts PayeeError", (p) => {
    const l = ledgerOf({ payee: p });
    expect(() => plan([], l)).toThrow(S.SettlesError);
    expect(() => plan([], l)).not.toThrow(S.PayeeError); // a refused plan, not a zap
    const z = withPayee(keyZap(1), p);
    expect(S.judgePayouts([paidZap(z, 1)], l)[0]!.error).toBeInstanceOf(S.PayeeError);
  });

  it("order (fix 6, N2SF-44): sent, then the payee / guest form (settles), then books-behind", () => {
    const bad = sentOf({ ...keyZap(1), signer: "" }, 1, "settled");
    expect(() => plan([bad], ledgerOf({ payee: "x" }))).toThrow(S.SentError);
    const unreadable = sentOf(withPayee(keyZap(2), "ln:Bob@b.example"), 2, "settled");
    expect(() => plan([unreadable], ledgerOf({ payee: "x" })), "payee before behind").toThrow(S.SettlesError);
    expect(() => planLn(2, [unreadable], "Alice@ln.example"), "guest before behind").toThrow(S.SettlesError);
    mustBehind(() => plan([unreadable]), [hash(2)], "payee in form: behind");
  });
});

describe("SNP-05 §Settling: a signer or issuer key not 64 lowercase hex is no wallet's (SNPS-0069; N2SF-38)", () => {
  it.each([ISSUER.toUpperCase(), NPUB, " " + ISSUER, ISSUER.slice(1)])("attack (Go TestSentSignerForm): signer %j — SentError in splitSent and both planners, every state", (signer) => {
    for (const st of ALL_STATES) {
      const z = { ...keyZap(1, { first: rid(0), msat: 300n, last: rid(2) }), signer };
      const lz = { ...lnZap(1), signer };
      expect(() => S.splitSent([sentOf(z, 1, st)], ISSUER), st).toThrow(/zap request signer not 64 lowercase hex/);
      expect(() => plan([sentOf(z, 1, st)]), st).toThrow(S.SentError);
      expect(() => planLn(2, [sentOf(lz, 1, st)]), st).toThrow(S.SentError);
    }
  });

  it.each([ISSUER.toUpperCase(), "", NPUB])("attack: issuer key %j — SentError in both planners, even with an empty sent", (k) => {
    expect(() => plan([], ledgerOf({ issuer: k }))).toThrow(/issuer key not 64 lowercase hex/);
    expect(() => planLn(2, [], GUEST, { ...grid(2), issuer: () => k })).toThrow(S.SentError);
    expect(() => S.splitSent([], k)).toThrow(S.SentError);
  });
});

describe("SNP-05 §Settling: splitSent reads the whole wallet once per round (SNPS-0068; N2SF-37)", () => {
  const mine = sentOf(keyZap(1), 1, "settled");
  const bobs = sentOf(withPayee(keyZap(2, { first: rid(1), msat: 100n }), STRANGER), 2, "pending");
  const alices = sentOf(lnZap(3), 3, "settled");
  const failed = sentOf(keyZap(4, { first: rid(1), msat: 100n }), 4, "failed");
  const stranger = sentOf({ ...keyZap(5, { first: rid(2), msat: 100n }), signer: STRANGER }, 5, "settled");
  const wallet = [stranger, mine, alices, bobs, failed];

  it("Go TestSplitSent: buckets of own, non-failed payments by payee, in sent's order", () => {
    const own = S.splitSent(wallet, ISSUER);
    expect([...own.keys()].sort()).toEqual([PAYEE, STRANGER, `ln:${GUEST}`].sort());
    expect(own.get(PAYEE)).toEqual([mine]);
    expect(own.get(STRANGER)).toEqual([bobs]);
    expect(own.get(`ln:${GUEST}`)).toEqual([alices]);
  });

  it("a plan over the whole wallet equals the plan over the payee's bucket", () => {
    const own = S.splitSent(wallet, ISSUER);
    const whole = plan(wallet);
    expect(whole).toEqual(plan(own.get(PAYEE)!));
    expect(whole.tags.map((t) => t.first)).toEqual([rid(1), rid(2)]);
    const lw = planLn(3, wallet);
    expect(lw).toEqual(planLn(3, own.get(`ln:${GUEST}`)!));
    expect(lw.periods.map((p) => p.start)).toEqual([H, 2 * H]);
  });

  it("attack: one unreadable own payment — to bob, say — stops the key payee's and alice's plans; failed names nothing", () => {
    const bad = sentOf(withPayee(keyZap(6, { first: rid(1), msat: 100n }), "LN:BOB@LN.EXAMPLE"), 6, "settled");
    const w = [...wallet, bad];
    mustBehind(() => S.splitSent(w, ISSUER), [hash(6)], "splitSent");
    mustBehind(() => plan(w), [hash(6)], "planSettles");
    mustBehind(() => planLn(3, w), [hash(6)], "planLnPeriods");
    expect(() => S.splitSent([...wallet, { ...bad, state: "failed" }], ISSUER)).not.toThrow();
    // another signer's unreadable payment is not the issuer's: no bucket, no refusal
    expect(() => S.splitSent([...wallet, { ...bad, zap: { ...bad.zap, signer: STRANGER } }], ISSUER)).not.toThrow();
  });

  it("books-behind of splitSent and of the payee's own books is one error (fix 6, N2SF-44)", () => {
    const lacking = sentOf(keyZap(7, { first: id(0xdead), msat: 100n }), 7, "settled"); // a receipt the ledger lacks
    const bad = sentOf(withPayee(keyZap(8), "ln:Kim@ln.example"), 8, "pending");
    let err: unknown;
    try {
      plan([lacking, bad]);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(S.BooksBehindError);
    expect([(err as S.BooksBehindError).receipts, (err as S.BooksBehindError).payments]).toEqual([[id(0xdead)], [hash(8)]]);
    mustBehind(() => S.splitSent([lacking, bad], ISSUER), [hash(8)], "splitSent alone reads no ledger");
  });

  it("property: every split of the wallet plans as the whole (random wallets of good payments)", () => {
    const zs = [mine, bobs, alices, failed, stranger];
    fc.assert(
      fc.property(fc.subarray(zs), (w) => {
        const own = S.splitSent(w, ISSUER);
        expect(plan(w)).toEqual(plan(own.get(PAYEE) ?? []));
        expect(planLn(3, w)).toEqual(planLn(3, own.get(`ln:${GUEST}`) ?? []));
        for (const xs of own.values()) for (const s of xs) expect(s.state !== "failed" && s.zap.signer === ISSUER).toBe(true);
      }),
    );
  });
});
