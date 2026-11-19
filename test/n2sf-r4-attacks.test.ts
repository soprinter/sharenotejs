// N2 SDK follow-up R4 fixes, JS side (go-sharenote n2/sdk-followup f192991: snp05/n2sf_r4_test.go, settles_test.go):
// the issuer's ln: books never re-judge its own payments (SNPS-0053; N2SF-24), an ln: due entry is one period by its
// start (SNPS-0054; N2SF-25) and the planners fold across gaps the ledger answers (SNPS-0056; N2SF-27). The vectors
// (snp05.json plan_settles / plan_ln_periods) run in p3-vectors and snp05; these pin each rule and its attack.
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { type DueAt, SK, dueLedger, gapsNotFinal, gridLnLedger, paidZap, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xd0000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const GUEST = "alice@ln.example";
const H = 3600;
const sum = (ts: readonly { msat: bigint }[]) => ts.reduce((s, t) => s + t.msat, 0n);

/** n hourly periods of OF from 0, each owing msat, all ended. */
function hourGrid(n: number, msat: bigint) {
  const g = gridLnLedger(OF, ISSUER, 0, H, new Map(Array.from({ length: n }, (_, k) => [k * H, msat])));
  g.ended = n * H;
  return g;
}
/** The due list of every period start in [from, to) hours. */
const starts = (from: number, to: number, offer = OF): S.LnDue[] => Array.from({ length: to - from }, (_, k) => ({ offer, start: (from + k) * H }));
const hours = (ps: readonly S.LnPeriod[]) => ps.map((p) => p.start / H);
const P = (k: number, n: number, msat: bigint): S.LnPeriod => ({ offer: OF, start: k * H, end: (k + n) * H, msat });

let zapN = 0;
const lnZap = (ps: readonly S.LnPeriod[], guest = GUEST, signer = ISSUER) => ({ ...S.lnGuestPayout(guest, ps), id: id(0xd000 + ++zapN), createdAt: 1, signer });
const judgeLn = (l: S.LnLedger, z: ReturnType<typeof lnZap>) => S.judgeLnPayouts([paidZap(z, 1)], GUEST, l)[0]!;
const sentOf = (z: S.PayoutZap, n: number, state: S.SentState): S.Sent => ({ zap: z, paymentHash: hash(n), state, settledAt: state === "settled" ? n : undefined });
const plan = (due: readonly S.LnDue[], sent: readonly S.Sent[], l: S.LnLedger, lo?: bigint, hi: bigint = S.MAX_ZAP_MSAT, guest = GUEST) =>
  S.planLnPeriods(due, sent, guest, l, lo, hi);
const NOTHING = { periods: [], rest: [], held: [], carried: [] };

describe("SNP-05 §Settling: the issuer's ln: books never re-judge its own payments (SNPS-0053; N2SF-24)", () => {
  it("attack: a settled range of 24 stays paid after a late share, a ledger behind the clock, or both; a period ending later is planned alone", () => {
    const g = hourGrid(24, 30n);
    const paid = lnZap([P(0, 24, 720n)]);
    const sent = [sentOf(paid, 1, "settled")];
    const due = starts(0, 24);
    expect(plan(due, sent, g)).toEqual(NOTHING);
    g.pay.set(23 * H, 31n); // (a) a share aimed at the edge of period 23 lands after its end
    expect(judgeLn(g, paid).refused).toEqual([{ index: 0, reason: "amount" }]); // a reader sees the changed period
    expect(plan(due, sent, g), "a late share").toEqual(NOTHING);
    g.pay.set(23 * H, 30n);
    g.ended = 4 * H; // (b) a replica or a restore behind the clock
    expect(judgeLn(g, paid).refused).toEqual([{ index: 0, reason: "unknown" }]);
    expect(plan(due.slice(0, 4), sent, g), "ended behind").toEqual(NOTHING);
    g.pay.set(3 * H, 31n); // (c) both
    expect(plan(due.slice(0, 4), sent, g), "both").toEqual(NOTHING);
    // the ledger catches up and period 24 ends: only it is planned, once
    g.pay.set(3 * H, 30n);
    g.pay.set(24 * H, 30n);
    g.ended = 25 * H;
    const p = plan(starts(0, 25), sent, g);
    expect([hours(p.periods), p.rest]).toEqual([[24], []]);
  });

  it("a failed payment, a stranger's zap or another guest's names nothing: all 24 periods owed again", () => {
    const g = hourGrid(24, 30n);
    const paid = lnZap([P(0, 24, 720n)]);
    expect(plan(starts(0, 24), [sentOf(paid, 1, "failed")], g).periods).toHaveLength(24);
    expect(plan(starts(0, 24), [sentOf(lnZap([P(0, 24, 720n)], GUEST, PAYEE), 1, "settled")], g).periods).toHaveLength(24);
    expect(plan(starts(0, 24), [sentOf(paid, 1, "settled")], g, undefined, S.MAX_ZAP_MSAT, "bob@ln.example").periods).toHaveLength(24);
  });

  it("the ln: judge carries no gift list: a verdict holds only paid, error, periods, refused and paidMsat", () => {
    const g = hourGrid(3, 100n);
    const vs = S.judgeLnPayouts([paidZap(lnZap([P(1, 1, 100n)]), 1), paidZap(lnZap([P(0, 3, 300n)]), 2)], GUEST, g);
    expect(vs[1]!.refused).toEqual([{ index: 0, reason: "already-paid" }]);
    for (const v of vs) expect(Object.keys(v).sort()).toEqual(["paid", "paidMsat", "periods", "refused"]);
  });
});

describe("SNP-05 §Settling: an ln: due entry is one period by its start (SNPS-0054; N2SF-25)", () => {
  it("attack: A, B, C at 100 with B paid alone: A and C planned (no due span hides them)", () => {
    const g = hourGrid(3, 100n);
    const p = plan(starts(0, 3), [sentOf(lnZap([P(1, 1, 100n)]), 1, "settled")], g);
    expect([hours(p.periods), p.rest.length + p.held.length + p.carried.length]).toEqual([[0, 2], 0]);
    expect(p.periods.map((x) => x.end - x.start)).toEqual([H, H]); // the ledger's end
  });

  it("at max 250 nothing is held: two go, one rests", () => {
    const p = plan(starts(0, 3), [], hourGrid(3, 100n), undefined, 250n);
    expect([p.periods.length, p.rest.length, p.held.length]).toEqual([2, 1, 0]);
  });

  it("a start inside a period, not ended, of another offer, twice or descending is the caller's error", () => {
    const g = hourGrid(3, 100n);
    for (const [name, due] of [
      ["inside a period", [{ offer: OF, start: H / 2 }]],
      ["not ended", [{ offer: OF, start: 3 * H }]],
      ["another offer", [{ offer: "0e".repeat(32), start: 0 }]],
      ["twice", [{ offer: OF, start: 0 }, { offer: OF, start: 0 }]],
      ["descending", [{ offer: OF, start: H }, { offer: OF, start: 0 }]],
    ] as const)
      expect(() => plan(due, [], g), name).toThrow(S.SettlesError);
  });
});

describe("SNP-05 §Settling: the planners fold across gaps the ledger answers (SNPS-0056; N2SF-27)", () => {
  /** 40 msat in the odd hours 1..59 of a grid ledger, due the odd ones only. */
  function oddGrid() {
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map(Array.from({ length: 30 }, (_, k) => [(2 * k + 1) * H, 40n])));
    g.ended = 60 * H;
    return { g, odd: Array.from({ length: 30 }, (_, k) => ({ offer: OF, start: (2 * k + 1) * H })) };
  }
  const spans = (ps: readonly S.LnPeriod[], k: number) => ps.some((p) => p.start < k * H && p.end > k * H);

  it("ln: odd-only due folds into one range of 1200, with a constant number of ledger calls per due period", () => {
    const { g, odd } = oddGrid();
    const p = plan(odd, [], g, 1000n);
    expect(p).toEqual({ periods: [P(1, 59, 1200n)], rest: [], held: [], carried: [] });
    expect(g.calls).toBeLessThanOrEqual(8 * odd.length);
    expect([judgeLn(g, lnZap(p.periods)).error, judgeLn(g, lnZap(p.periods)).refused]).toEqual([undefined, []]);
  });

  it("attack: an even period owing nothing but named by an issuer zap, settled or pending, splits the run", () => {
    for (const st of ["settled", "pending"] as const) {
      const { g, odd } = oddGrid();
      const p = plan(odd, [sentOf(lnZap([P(30, 1, 1n)]), 1, st)], g, 1000n);
      expect(spans(p.periods, 30), st).toBe(false);
    }
  });

  it("attack: a gap owing something (a period not listed) is never spanned and never held", () => {
    const { g, odd } = oddGrid();
    g.pay.set(30 * H, 1n << 40n);
    const p = plan(odd, [], g, 1000n, 1n << 30n);
    expect([spans(p.periods, 30), p.held]).toEqual([false, []]);
  });

  /** Periods 1..59, the odd ones owing 40, as an issuer's ledger listing only them. */
  function oddSettles() {
    const due: DueAt[] = Array.from({ length: 30 }, (_, k) => ({ receipt: id(2 * k + 2), period: 2 * k + 1, msat: 40n }));
    return { due, l: { ...dueLedger(due, OF), issuer: () => ISSUER, payee: () => PAYEE } };
  }
  const coversSettles = (ts: readonly S.Settles[], period: number) => ts.some((t) => t.last && t.first <= id(period + 1) && t.last >= id(period + 1));

  it("settles: odd-only due folds into one range of 1200 that judges clean", () => {
    const { due, l } = oddSettles();
    const p = S.planSettles(due, [], l, 1000n, S.MAX_ZAP_MSAT);
    expect([p.tags.length, p.tags[0]!.first, p.tags[0]!.last, sum(p.tags), p.rest.length + p.held.length + p.carried.length]).toEqual([1, id(2), id(60), 1200n, 0]);
    const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xa1), createdAt: 1, signer: ISSUER };
    const [v] = S.judgePayouts([paidZap(z, 1)], l);
    expect([v!.error, v!.refused, v!.paidMsat]).toEqual([undefined, [], 1200n]);
  });

  it("attack (settles): a not-final period in the gap, or one a pending zap names, is no fold", () => {
    const { due, l } = oddSettles();
    const notFinal = { ...l, allFinal: (s: S.Span) => !(s.from <= 30 && s.to >= 30) };
    expect(coversSettles(S.planSettles(due, [], notFinal, 1000n, S.MAX_ZAP_MSAT).tags, 30)).toBe(false);
    // a period owing nothing that a pending zap names (its outcome unknown)
    const withRef: S.Ledger = { ...l, receipt: (r) => (r === id(31) ? { offer: OF, pot: false, period: 30, final: true } : l.receipt(r)) };
    const pending = { ...S.payoutZap(PAYEE, OF, [{ first: id(31), msat: 5n }], ["wss://r.example"], 1), id: id(0xa2), createdAt: 1, signer: ISSUER };
    expect(coversSettles(S.planSettles(due, [sentOf(pending, 3, "pending")], withRef, 1000n, S.MAX_ZAP_MSAT).tags, 30)).toBe(false);
  });

  it("settles (Go TestPlanSettles72): an isolated oldest period before a run of 72 — gap 4…30 not final: two tags; final: one range of 73", () => {
    const owed = [3, ...Array.from({ length: 72 }, (_, k) => 31 + k)];
    const due: DueAt[] = owed.map((p) => ({ receipt: id(p + 1), period: p, msat: 1n }));
    const l = dueLedger(due, OF);
    const sparse = S.planSettles(due, [], gapsNotFinal(l, owed), undefined, S.MAX_ZAP_MSAT);
    expect(sparse.tags.map((t) => [t.first, t.last])).toEqual([
      [id(32), id(103)],
      [id(4), undefined],
    ]);
    const final = S.planSettles(due, [], l, undefined, S.MAX_ZAP_MSAT);
    expect([final.tags, final.rest]).toEqual([[{ first: id(4), msat: 73n, last: id(103) }], []]);
  });
});
