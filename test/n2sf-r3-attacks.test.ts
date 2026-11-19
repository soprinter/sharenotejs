// N2 SDK follow-up R3 fixes, JS side (go-sharenote n2/sdk-followup 56cbc57: snp05/n2sf_r3_test.go): an ln: ledger
// answers a span in one step (SNPS-0048; N2SF-17, N2SF-22), the ln: gift rule (SNPS-0049; N2SF-18), due lists every
// final unpaid period (SNPS-0050; N2SF-19) and held only by the destination (SNPS-0052; N2SF-21). The vectors
// (snp05.json plan_settles / plan_ln_periods / judge_ln_payouts) run in p3-vectors and snp05; these pin each rule and
// its attack.
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { type DueAt, SK, dueLedger, lnOwedBy, paidZap, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xf0000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const GUEST = "alice@ln.example";
const H = 3600;
const sum = (ts: readonly { msat: bigint }[]) => ts.reduce((s, t) => s + t.msat, 0n);

/**
 * An LnLedger as SNP-05 asks a reader to keep one (N2SF-17): the offer's period grid (created, length) up to its last
 * ended period, and the guest's pay in the few periods that owe something. `owed` answers by grid arithmetic and a
 * binary search over the periods with pay — never one step per period.
 */
function gridLedger(created: number, length: number, pay: Map<number, bigint>) {
  const g = {
    ended: 0, // the end of the last ended period
    pay,
    issuer: () => ISSUER,
    serverKey: () => true,
    owed(offer: string, start: number, end: number): bigint | undefined {
      if (offer !== OF || start >= end || start < created || end > g.ended || (start - created) % length !== 0 || (end - created) % length !== 0) return undefined;
      const starts = [...g.pay.keys()].sort((a, b) => a - b);
      let [lo, hi] = [0, starts.length];
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (starts[mid]! >= start) hi = mid;
        else lo = mid + 1;
      }
      let s = 0n;
      for (let i = lo; i < starts.length && starts[i]! < end; i++) s += g.pay.get(starts[i]!)!;
      return s;
    },
  };
  return g;
}

/** An ln: ledger of one offer from a table start → [end, msat] (a small test table: lnOwedBy walks it). */
const tableLedger = (periods: ReadonlyMap<number, readonly [number, bigint]>): S.LnLedger => ({
  issuer: () => ISSUER,
  serverKey: () => true,
  owed: lnOwedBy((o, s) => {
    const p = o === OF ? periods.get(s) : undefined;
    return p && { end: p[0], msat: p[1] };
  }),
});

let zapN = 0;
const lnZap = (...ps: S.LnPeriod[]) => ({ ...S.lnGuestPayout(GUEST, ps), id: id(0xf000 + ++zapN), createdAt: 1, signer: ISSUER });
const judgeLn = (l: S.LnLedger, ...zaps: ReturnType<typeof lnZap>[]) => S.judgeLnPayouts(zaps.map((z, i) => paidZap(z, i + 1)), GUEST, l).at(-1)!;
const settled = (z: ReturnType<typeof lnZap>, n: number): S.Sent => ({ zap: z, paymentHash: hash(n), state: "settled", settledAt: n });

/** Periods 0… owing `msats[k]`, final parts id(k + 1), as an issuer's ledger. */
function owing(msats: readonly bigint[]): { due: DueAt[]; l: S.Ledger } {
  const due = msats.map((msat, k) => ({ receipt: id(k + 1), period: k, msat }));
  return { due, l: dueLedger(due, OF) };
}
const periods = (ds: readonly S.Due[]) => ds.map((d) => d.period);

describe("SNP-05 §Settling: an ln: ledger answers a span in one step (SNPS-0048; N2SF-17, N2SF-22)", () => {
  it("attack: a paid issuer-signed range of 2^40 hourly periods is unknown while not ended, judged and planned around in one step once ended (< 1 s)", () => {
    const far = 2 ** 40;
    const g = gridLedger(0, H, new Map([[0, 30n], [5 * H, 40n]]));
    g.ended = 10 * H;
    const past = lnZap({ offer: OF, start: 0, end: far * H, msat: 70n });
    const t = performance.now();
    const v = judgeLn(g, past);
    expect([v.error, v.refused, v.paidMsat]).toEqual([undefined, [{ index: 0, reason: "unknown" }], 0n]);
    // the same range once all of it has ended: one sum, judged good, paid
    g.ended = far * H;
    const w = judgeLn(g, past);
    expect([w.error, w.refused, w.paidMsat]).toEqual([undefined, [], 70n]);
    // the issuer's books: that settled range keeps its periods out
    g.pay.set(far * H - H, 0n);
    const due: S.LnDue[] = [
      { offer: OF, start: 0, end: H },
      { offer: OF, start: 5 * H, end: 6 * H },
      { offer: OF, start: far * H - H, end: far * H },
    ];
    expect(S.planLnPeriods(due, [settled(past, 1)], GUEST, g, undefined, S.MAX_ZAP_MSAT)).toEqual({ periods: [], rest: [], held: [], carried: [] });
    expect(performance.now() - t).toBeLessThan(1000);
  });

  it("a due period whose bounds are not one ended period, or periods overlapping, is the caller's error", () => {
    const g = gridLedger(0, H, new Map([[0, 30n]]));
    g.ended = 4 * H;
    for (const due of [
      [{ offer: OF, start: 0, end: 5 * H }], // past the last ended period
      [{ offer: OF, start: H, end: H }], // empty
      [{ offer: OF, start: 1, end: H }], // off the grid
      [
        { offer: OF, start: 0, end: 2 * H },
        { offer: OF, start: H, end: 3 * H },
      ], // overlapping
    ])
      expect(() => S.planLnPeriods(due, [], GUEST, g, undefined, S.MAX_ZAP_MSAT), JSON.stringify(due)).toThrow(S.SettlesError);
    // a due entry may name a run of ended periods: it is one period of the plan, at the ledger's sum
    expect(S.planLnPeriods([{ offer: OF, start: 0, end: 4 * H }], [], GUEST, g, undefined, S.MAX_ZAP_MSAT).periods).toEqual([{ offer: OF, start: 0, end: 4 * H, msat: 30n }]);
  });
});

describe("SNP-05 §Settling: the ln: gift rule in the issuer's books (SNPS-0049; N2SF-18)", () => {
  it("B paid alone, then A..C settled: at its full pay the range is a gift, A and C never paid a third time; short or over, both owed again", () => {
    const l = tableLedger(new Map([[0, [H, 100n]], [H, [2 * H, 100n]], [2 * H, [3 * H, 100n]]] as const));
    const due: S.LnDue[] = [0, 1, 2].map((k) => ({ offer: OF, start: k * H, end: (k + 1) * H }));
    const b = lnZap({ offer: OF, start: H, end: 2 * H, msat: 100n });
    for (const [msat, open] of [
      [300n, []],
      [299n, [0, 2 * H]],
      [301n, [0, 2 * H]],
    ] as const) {
      const ac = lnZap({ offer: OF, start: 0, end: 3 * H, msat });
      expect(judgeLn(l, b, ac).refused, String(msat)).toEqual([{ index: 0, reason: "already-paid" }]);
      const p = S.planLnPeriods(due, [settled(b, 10), settled(ac, 11)], GUEST, l, undefined, S.MAX_ZAP_MSAT);
      expect([...p.periods, ...p.rest].map((x) => x.start), String(msat)).toEqual(open);
    }
  });
});

describe("SNP-05 §Settling: due lists every final unpaid period, those owing 0 included (SNPS-0050; N2SF-19)", () => {
  const odd = Array.from({ length: 59 }, (_, k) => ((k + 1) % 2 === 1 ? 40n : 0n)); // periods 1..59 → index 0..58

  it("40 msat in the odd periods at [1000, 10^8]: one range of 1200 that judges clean; without the 0-owing periods, all 30 carried", () => {
    const o = owing(odd);
    const p = S.planSettles(o.due, [], o.l, 1000n, 100_000_000n);
    expect([p.tags.length, p.tags[0]!.first, p.tags[0]!.last, sum(p.tags), p.rest.length + p.held.length + p.carried.length]).toEqual([1, id(1), id(59), 1200n, 0]);
    const z = { ...S.payoutZap(pk(SK.ALICE), OF, p.tags, ["wss://r.example"], 1), id: id(0xa1), createdAt: 1, signer: ISSUER };
    const [v] = S.judgePayouts([paidZap(z, 1)], { ...o.l, issuer: () => ISSUER, payee: () => pk(SK.ALICE) });
    expect([v!.error, v!.refused, v!.paidMsat]).toEqual([undefined, [], 1200n]);
    const q = S.planSettles(o.due.filter((d) => d.msat > 0n), [], o.l, 1000n, 100_000_000n);
    expect([q.tags.length, q.carried.length]).toEqual([0, 30]);
  });

  it("ln: every ended period listed, the even ones owing nothing: one range of 1200", () => {
    const l = tableLedger(new Map(odd.map((m, k) => [(k + 1) * H, [(k + 2) * H, m] as const])));
    const due = odd.map((_, k) => ({ offer: OF, start: (k + 1) * H, end: (k + 2) * H }));
    expect(S.planLnPeriods(due, [], GUEST, l, 1000n, 100_000_000n)).toEqual({ periods: [{ offer: OF, start: H, end: 60 * H, msat: 1200n }], rest: [], held: [], carried: [] });
  });
});

describe("SNP-05 §Settling: held only by the destination (SNPS-0052; N2SF-21)", () => {
  it("at [10^6, 1.5·10^6] a period of 600 000 is carried alone, beside a paid 1 200 000, and beside two: never held", () => {
    for (const msats of [[600_000n], [600_000n, 1_200_000n], [600_000n, 1_200_000n, 1_200_000n]]) {
      const o = owing(msats);
      const p = S.planSettles(o.due, [], o.l, 1_000_000n, 1_500_000n);
      expect([p.held, periods(p.carried).includes(0), p.tags.some((t) => t.first === id(1))], String(msats)).toEqual([[], true, false]);
    }
  });

  it("[600 000, 1 200 000, 400 000]: 600 000 and 400 000 reach the least together and go; 1 200 000 waits", () => {
    const o = owing([600_000n, 1_200_000n, 400_000n]);
    const p = S.planSettles(o.due, [], o.l, 1_000_000n, 1_500_000n);
    expect([sum(p.tags), periods(p.rest), p.held.length + p.carried.length]).toEqual([1_000_000n, [1], 0]);
  });

  it("min = max = 1000, periods of 600 and 500: both carried (the server takes zaps); 2000 beside them held over the most", () => {
    const o = owing([600n, 500n, 2000n]);
    const p = S.planSettles(o.due, [], o.l, 1000n, 1000n);
    expect([p.tags.length, periods(p.held), periods(p.carried)]).toEqual([0, [2], [0, 1]]);
  });

  it("a server taking no zap (no maxSendable, or minSendable over it) holds every period owing something", () => {
    const o = owing([600n, 0n, 2000n]);
    for (const [lo, hi] of [
      [undefined, undefined],
      [3000n, 2500n],
    ] as const) {
      const p = S.planSettles(o.due, [], o.l, lo, hi);
      expect([p.tags.length, periods(p.held), p.carried.length]).toEqual([0, [0, 2], 0]);
    }
  });
});
