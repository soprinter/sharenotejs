// N2 SDK fix 4, JS side (go-sharenote n2/sdk-fix4 cea7d5e: snp05/n2sf_fix4_test.go, FuzzNamed in n2sf_fix2_test.go):
// an issuer-signed, non-failed payment whose payee tag the books cannot read is books-behind, on every offer of the
// payee (SNPS-0065; N2SF-34); a Sent without its zap request's signer is no wallet's list (SentError); one payee
// reader (readPayee) for payoutRead and the books, `ln:` addresses in lower case.
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { SK, gridLnLedger, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xf40000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const OTHER = "0e".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const STRANGER = pk(SK.BOB);
const GUEST = "alice@ln.example";
const H = 3600;
const STATES: S.SentState[] = ["settled", "pending"];

/** rid(k): period k's final part of OF; rid(90): period 0 of OTHER. */
const rid = (k: number) => id(0x1000 + k);
const refs = new Map<string, S.ReceiptRef>([
  ...Array.from({ length: 3 }, (_, k): [string, S.ReceiptRef] => [rid(k), { offer: OF, pot: false, period: k, final: true }]),
  [rid(90), { offer: OTHER, pot: false, period: 0, final: true }],
]);
const ledger: S.Ledger = {
  issuer: () => ISSUER,
  serverKey: () => true,
  payee: () => PAYEE,
  receipt: (r) => refs.get(r),
  allFinal: () => true,
  owed: (s) => (s.pot ? 0n : BigInt(100 * (s.to - s.from + 1))),
};
const dueAll = (n: number): S.Due[] => Array.from({ length: n }, (_, k) => ({ receipt: rid(k), period: k }));
const plan = (due: readonly S.Due[], sent: readonly S.Sent[]) => S.planSettles(due, sent, ledger, undefined, S.MAX_ZAP_MSAT);
const sentOf = (z: S.PayoutZap, n: number, state: S.SentState): S.Sent => ({ zap: z, paymentHash: hash(n), state });
const withPayee = (z: S.PayoutZap, pt: readonly string[][]): S.PayoutZap => ({ ...z, tags: [...pt, ...z.tags.filter((t) => t[0] !== "payee")] });

function mustBehind(fn: () => unknown, payments: readonly string[], why: string): void {
  let err: unknown;
  try {
    fn();
  } catch (e) {
    err = e;
  }
  expect(err, why).toBeInstanceOf(S.BooksBehindError);
  expect(err instanceof S.SentError || err instanceof S.SettlesError, why).toBe(false);
  expect([(err as S.BooksBehindError).receipts, (err as S.BooksBehindError).payments], why).toEqual([[], payments]);
}

const keyZap = (n: number): S.PayoutZap => ({
  ...S.payoutZap(PAYEE, OF, [{ first: rid(0), msat: 300n, last: rid(2) }], ["wss://r.example"], 1),
  id: id(0xf000 + n),
  createdAt: 1,
  signer: ISSUER,
});
const UNREADABLE_KEY: [string, string[][]][] = [
  ["no payee", []],
  ["two payee", [["payee", PAYEE], ["payee", PAYEE]]],
  ["payee2", [["payee2", PAYEE]]],
  ["empty payee", [["payee", ""]]],
  ["upper-case payee", [["payee", PAYEE.toUpperCase()]]],
  ["payee of 1 element", [["payee"]]],
];

describe("SNP-05 §Settling: an own payment whose payee the books cannot read is books-behind (SNPS-0065; N2SF-34)", () => {
  it.each(UNREADABLE_KEY)("attack (Go TestOwnPaymentWithAnUnreadablePayee): %s refuses the plan on every offer of the payee; failed plans", (name, pt) => {
    const z = withPayee(keyZap(1), pt);
    for (const st of STATES) {
      mustBehind(() => plan(dueAll(3), [sentOf(z, 1, st)]), [hash(1)], `${name} ${st}`);
      // every offer of the payee stops: the books cannot tell which offer that payment paid
      mustBehind(() => plan([{ receipt: rid(90), period: 0 }], [sentOf(z, 1, st)]), [hash(1)], `${name} ${st} other offer`);
    }
    expect(plan(dueAll(3), [sentOf(z, 1, "failed")]).tags.length, `${name}: failed`).toBe(3);
  });

  it("another payee's readable zap and another signer's zap with no payee name nothing and refuse nothing", () => {
    expect(plan(dueAll(3), [sentOf(withPayee(keyZap(2), [["payee", STRANGER]]), 2, "settled")]).tags.length).toBe(3);
    expect(plan(dueAll(3), [sentOf({ ...withPayee(keyZap(3), []), signer: STRANGER }, 3, "settled")]).tags.length).toBe(3);
  });

  it("a pending own zap with two payee tags beside a good settled payment: books-behind naming only it", () => {
    const good = keyZap(4);
    const two = withPayee(keyZap(5), [["payee", PAYEE], ["payee", PAYEE]]);
    mustBehind(() => plan(dueAll(3), [sentOf(good, 4, "settled"), sentOf(two, 5, "pending")]), [hash(5)], "two beside good");
  });

  it.each([
    ["two payee", [["payee", `ln:${GUEST}`], ["payee", `ln:${GUEST}`]]],
    ["LN: upper", [["payee", "LN:ALICE@LN.EXAMPLE"]]],
    ["address cased", [["payee", "ln:Alice@ln.example"]]],
    ["no payee", []],
    ["ln: alone", [["payee", "ln:"]]],
  ])("attack (ln:): %s refuses the plan; failed plans both periods", (name, pt) => {
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map([[0, 100n], [H, 100n]]));
    g.ended = 2 * H;
    const lz = withPayee({ ...S.lnGuestPayout(GUEST, [{ offer: OF, start: 0, end: H, msat: 100n }]), id: id(0xe1), createdAt: 1, signer: ISSUER }, pt as string[][]);
    const due: S.LnDue[] = [{ offer: OF, start: 0 }, { offer: OF, start: H }];
    const planLn = (sent: S.Sent[]) => S.planLnPeriods(due, sent, GUEST, g, undefined, S.MAX_ZAP_MSAT);
    for (const st of STATES) mustBehind(() => planLn([sentOf(lz, 1, st)]), [hash(1)], `${name} ${st}`);
    expect(planLn([sentOf(lz, 1, "failed")]).periods.length, `${name}: failed`).toBe(2);
    const bob = withPayee(lz, [["payee", "ln:bob@ln.example"]]);
    expect(planLn([sentOf(bob, 2, "settled")]).periods.length, "another guest's zap").toBe(2);
  });

  it("readPayee: 64 lowercase hex or ln: and a non-empty lower-case address; nothing else", () => {
    expect(S.readPayee([["payee", PAYEE]])).toBe(PAYEE);
    expect(S.readPayee([["payee", `ln:${GUEST}`, "x"]])).toBe(`ln:${GUEST}`);
    for (const [, pt] of UNREADABLE_KEY) expect(() => S.readPayee(pt), JSON.stringify(pt)).toThrow(S.PayeeError);
    for (const p of ["ln:", "LN:alice@ln.example", "ln:Alice@ln.example", "ln:ALICE@LN.EXAMPLE", "alice", "ln:İ@x"]) expect(() => S.readPayee([["payee", p]]), p).toThrow(S.PayeeError);
    expect(S.payoutRead({ amountMsat: 100n, tags: [["payee", "ln:Alice@ln.example"], ["e", OF], ["period", OF, "0", "3600", "100"]] })).toBeInstanceOf(S.PayeeError);
  });

  it("fuzz (Go FuzzNamed payee form): every non-good payee tag names nothing; it lists the payment iff the payee is unreadable", () => {
    const forms: (string[][] | undefined)[] = [undefined, [["payee", STRANGER]], [], [["payee", PAYEE], ["payee", PAYEE]], [["payee", PAYEE.toUpperCase()]], [["payee2", PAYEE]], [["payee", ""]], [["payee"]]];
    forms.forEach((pt, f) => {
      for (const st of STATES) {
        const z = pt === undefined ? keyZap(10 + f) : withPayee(keyZap(10 + f), pt);
        if (pt === undefined) expect(plan(dueAll(3), [sentOf(z, f, st)]).tags.length, "good: names its periods").toBe(0);
        else if (f === 1) expect(plan(dueAll(3), [sentOf(z, f, st)]).tags.length, "another payee").toBe(3);
        else mustBehind(() => plan(dueAll(3), [sentOf(z, f, st)]), [hash(f)], JSON.stringify(pt));
      }
    });
  });
});

describe("SNP-05 §Settling: a Sent without its signer is not a wallet's (N2SF-34)", () => {
  it("attack (Go TestSentWithoutItsSigner): an empty or absent signer is SentError in both planners, also when failed", () => {
    const z = keyZap(20);
    const { signer: _s, ...noSigner } = z;
    for (const zz of [{ ...z, signer: "" }, noSigner as S.PayoutZap])
      for (const st of ["settled", "pending", "failed"] as const) expect(() => plan(dueAll(3), [sentOf(zz, 20, st)]), st).toThrow(/zap request signer not 64 lowercase hex/);
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map([[0, 100n], [H, 100n]]));
    g.ended = 2 * H;
    const lz = { ...S.lnGuestPayout(GUEST, [{ offer: OF, start: 0, end: H, msat: 100n }]), id: id(0xe2), createdAt: 1, signer: "" };
    expect(() => S.planLnPeriods([{ offer: OF, start: 0 }], [sentOf(lz, 21, "failed")], GUEST, g, undefined, S.MAX_ZAP_MSAT)).toThrow(S.SentError);
  });

  it("order: SentError comes before books-behind", () => {
    const unreadable = withPayee(keyZap(22), []);
    expect(() => plan(dueAll(3), [sentOf(unreadable, 22, "settled"), sentOf({ ...keyZap(23), signer: "" }, 23, "settled")])).toThrow(S.SentError);
  });
});
