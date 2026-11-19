// N2 SDK fix 6, JS side (go-sharenote n2/sdk-fix6 96833ae: snp05/n2sf_fix6_test.go): both planners check the payee or
// guest form before the books, in the order sent → settles (payee form) → books-behind → settles (due) (SNPS-0074,
// N2SF-44), and a round reads the wallet once with splitSent and gives each planner its payee's bucket (SNPS-0073,
// N2SF-43).
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { SK, gridLnLedger, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xf60000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const GUEST = "alice@ln.example";
const H = 3600;

const rid = (k: number) => id(0x2000 + k);
const refs = new Map<string, S.ReceiptRef>(Array.from({ length: 3 }, (_, k): [string, S.ReceiptRef] => [rid(k), { offer: OF, pot: false, period: k, final: true }]));
const ledgerOf = (payee = PAYEE): S.Ledger => ({
  issuer: () => ISSUER,
  serverKey: () => true,
  payee: () => payee,
  receipt: (r) => refs.get(r),
  allFinal: () => true,
  owed: (s) => (s.pot ? 0n : BigInt(100 * (s.to - s.from + 1))),
});
const dueAll = (n: number): S.Due[] => Array.from({ length: n }, (_, k) => ({ receipt: rid(k), period: k }));
const plan = (sent: readonly S.Sent[], payee = PAYEE, due = dueAll(3)) => S.planSettles(due, sent, ledgerOf(payee), undefined, S.MAX_ZAP_MSAT);
const sentOf = (z: S.PayoutZap, n: number, state: S.SentState): S.Sent => ({ zap: z, paymentHash: hash(n), state });
const withPayee = (z: S.PayoutZap, v: string): S.PayoutZap => ({ ...z, tags: z.tags.map((t) => (t[0] === "payee" ? ["payee", v] : t)) });
const keyZap = (n: number, k = 0): S.PayoutZap => ({ ...S.payoutZap(PAYEE, OF, [{ first: rid(k), msat: 100n }], ["wss://r.example"], 1), id: id(0xf100 + n), createdAt: 1, signer: ISSUER });
const grid = (n: number) => {
  const g = gridLnLedger(OF, ISSUER, 0, H, new Map(Array.from({ length: n }, (_, k): [number, bigint] => [k * H, 100n])));
  g.ended = n * H;
  return g;
};
const starts = (n: number): S.LnDue[] => Array.from({ length: n }, (_, k) => ({ offer: OF, start: k * H }));
const lnZap = (n: number): S.PayoutZap => ({ ...S.lnGuestPayout(GUEST, [{ offer: OF, start: 0, end: H, msat: 100n }]), id: id(0xe100 + n), createdAt: 1, signer: ISSUER });
const planLn = (sent: readonly S.Sent[], guest = GUEST, due = starts(2), n = 2) => S.planLnPeriods(due, sent, guest, grid(n), undefined, S.MAX_ZAP_MSAT);

const lnPaid = sentOf(lnZap(1), 1, "settled");
const unreadable = sentOf(withPayee(keyZap(2, 1), "LN:BOB@LN.EXAMPLE"), 2, "settled");
const noWallet = sentOf({ ...keyZap(3, 2), signer: ISSUER.toUpperCase() }, 3, "settled");

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
}

describe("SNP-05 §Settling: the payee form before the books (SNPS-0074, N2SF-44)", () => {
  it.each<[string, string, S.Sent[], new (...a: never[]) => Error]>([
    ["ln: ledger payee with its own good ln: payout", "ln:alice@ln.example", [lnPaid], S.SettlesError],
    ["upper-case ledger payee beside an unreadable own payment", PAYEE.toUpperCase(), [unreadable], S.SettlesError],
    ["upper-case ledger payee beside a payment that is no wallet's", PAYEE.toUpperCase(), [unreadable, noWallet], S.SentError],
    ["a payee in form beside an unreadable own payment", PAYEE, [unreadable], S.BooksBehindError],
  ])("attack (Go TestPayeeFormBeforeBooks): planSettles, %s", (_, payee, sent, want) => {
    expect(thrown(() => plan(sent, payee))).toBeInstanceOf(want);
  });

  it("attack: planSettles reports books-behind before a due list that is not the ledger's", () => {
    const err = thrown(() => plan([unreadable], PAYEE, [{ receipt: "f".repeat(64), period: 9 }]));
    expect(err).toBeInstanceOf(S.BooksBehindError);
    expect((err as S.BooksBehindError).payments).toEqual([hash(2)]);
  });

  it.each<[string, string, S.Sent[], new (...a: never[]) => Error]>([
    ["mis-cased guest beside an unreadable own payment", "Alice@ln.example", [lnPaid, unreadable], S.SettlesError],
    ["guest without @ beside an unreadable own payment", "alice", [unreadable], S.SettlesError],
    ["mis-cased guest beside a payment that is no wallet's", "Alice@ln.example", [noWallet], S.SentError],
    ["a guest in form beside an unreadable own payment", GUEST, [lnPaid, unreadable], S.BooksBehindError],
  ])("attack (Go TestPayeeFormBeforeBooks): planLnPeriods, %s", (_, guest, sent, want) => {
    expect(thrown(() => planLn(sent, guest))).toBeInstanceOf(want);
  });

  it("attack: planLnPeriods reports books-behind before a due start that is not one of the offer's ended periods", () => {
    expect(thrown(() => planLn([unreadable], GUEST, [{ offer: OF, start: 7 }]))).toBeInstanceOf(S.BooksBehindError);
  });

  it("splitSent keeps its behaviour: an unreadable own payment still throws books-behind", () => {
    const err = thrown(() => S.splitSent([lnPaid, unreadable], ISSUER));
    expect(err).toBeInstanceOf(S.BooksBehindError);
    expect((err as S.BooksBehindError).payments).toEqual([hash(2)]);
  });
});

describe("SNP-05 §Settling: one split per round (SNPS-0073, N2SF-43)", () => {
  it("attack (Go TestOneSplitPerRound): a bucket, the whole wallet and a bucket with a failed payment plan alike", () => {
    const mine = sentOf(keyZap(11, 0), 11, "settled");
    const guest = sentOf(lnZap(12), 12, "pending");
    const failed = sentOf(keyZap(13, 1), 13, "failed");
    const wallet = [guest, mine, failed];
    const own = S.splitSent(wallet, ISSUER);
    for (const sent of [wallet, own.get(PAYEE)!, [...own.get(PAYEE)!, failed]]) {
      const { tags } = plan(sent);
      expect(tags.length).toBe(2);
      expect(tags[0]!.first).toBe(rid(1));
    }
    for (const sent of [wallet, own.get("ln:" + GUEST)!]) {
      const { periods } = planLn(sent, GUEST, starts(3), 3);
      expect(periods.length).toBe(2);
      expect(periods[0]!.start).toBe(H);
    }
    // a guest never paid: its missing bucket is no payment, every period planned
    expect(own.get("ln:carol@ln.example")).toBeUndefined();
    const { periods } = planLn(own.get("ln:carol@ln.example") ?? [], "carol@ln.example", starts(3), 3);
    expect(periods.length).toBe(3);
  });
});
