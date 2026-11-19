// N2 SDK follow-up R1 fixes, JS side (go-sharenote n2/sdk-followup 4e33475: snp05/n2sf_test.go, snp06/n2sf_test.go):
// the payee server's minSendable and the held list (SNPS-0038/0040/0041, N2SF-1/3/4) and the provider's price bound
// (SNPS-0039, N2SF-2). The vectors (snp05.json plan_settles / plan_ln_periods with min_sendable and held, snp06.json
// payment_script refused "ask") run in p3-vectors and snp05; these pin each rule and its attack.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as snp03 from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import * as snp06 from "../src/snp06/index.js";
import { type DueAt, SK, dueLedger, pk, vector } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xd0000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);

/** Periods 0…n−1 owing `msat(k)`, final parts id(k + 1), as an issuer's ledger. */
function owing(msats: readonly bigint[]): { due: DueAt[]; l: S.Ledger } {
  const due = msats.map((m, k) => ({ receipt: id(k + 1), period: k, msat: m }));
  return { due, l: { ...dueLedger(due, OF), issuer: () => ISSUER, payee: () => PAYEE } };
}
const plan = (o: { due: DueAt[]; l: S.Ledger }, lo: bigint | undefined, hi: bigint | undefined, sent: S.Sent[] = []) => S.planSettles(o.due, sent, o.l, lo, hi);
const sum = (ts: readonly { msat: bigint }[]) => ts.reduce((s, t) => s + t.msat, 0n);
const periods = (ds: readonly S.Due[]) => ds.map((d) => d.period);
/** The periods a plan's tags name (a range every period between its ends). */
const named = (ts: readonly S.Settles[]): number[] =>
  ts.flatMap((t) => {
    const a = parseInt(t.first, 16) - 1;
    const b = t.last === undefined ? a : parseInt(t.last, 16) - 1;
    return Array.from({ length: b - a + 1 }, (_, i) => a + i);
  });

describe("SNP-05 §Settling: one zap carries at least the payee server's minSendable, in one linear pass (SNPS-0038, SNPS-0043, SNPS-0046; N2SF-1, N2SF-10, N2SF-14)", () => {
  it("[600 000, 1 200 000] at 1 000 000…1 500 000: planned again from period 1, which pays; period 0 held (no-pay-address)", () => {
    const p = plan(owing([600_000n, 1_200_000n]), 1_000_000n, 1_500_000n);
    expect(p).toEqual({ tags: [{ first: id(2), msat: 1_200_000n }], rest: [], held: [{ receipt: id(1), period: 0 }], carried: [] });
  });

  it("90 000 then five of 20 000 at 95 000…100 000: no period owes the least alone — everything held", () => {
    const p = plan(owing([90_000n, 20_000n, 20_000n, 20_000n, 20_000n, 20_000n]), 95_000n, 100_000n);
    expect([p.tags.length, p.rest.length, periods(p.held), p.carried.length]).toEqual([0, 0, [0, 1, 2, 3, 4, 5], 0]);
  });

  it("everything below minSendable: nothing planned, every period owing something carried (below-min), nothing held", () => {
    expect(plan(owing([10n, 0n, 20n]), 31n, 1000n)).toEqual({ tags: [], rest: [], held: [], carried: [{ receipt: id(1), period: 0 }, { receipt: id(3), period: 2 }] });
  });

  it("at minSendable exactly it pays; absent, 0 or negative is 1 msat; above maxSendable holds everything", () => {
    const o = owing([10n, 0n, 20n]);
    for (const lo of [30n, undefined, 0n, -5n]) {
      const p = plan(o, lo, 1000n);
      expect([p.tags.length, p.rest.length], String(lo)).toEqual([2, 0]);
    }
    expect(plan(o, 2000n, 1000n)).toEqual({ tags: [], rest: [], held: [{ receipt: id(1), period: 0 }, { receipt: id(3), period: 2 }], carried: [] });
  });
});

describe("SNP-05 §Settling: a period over the bound on its own is held and is a gap for the range (SNPS-0040, N2SF-3)", () => {
  it("a held head, then 48 × 1 at 100: one range 1…48, the head held", () => {
    const p = plan(owing([200n, ...Array<bigint>(48).fill(1n)]), undefined, 100n);
    expect(p).toEqual({ tags: [{ first: id(2), msat: 48n, last: id(49) }], rest: [], held: [{ receipt: id(1), period: 0 }], carried: [] });
  });

  it("the review's input (PAR-01): 10^9 then 99 × 30 at 1000…10^8 is one range of 2970 that judges clean, not 24 singles of 720", () => {
    const o = owing([1_000_000_000n, ...Array<bigint>(99).fill(30n)]);
    const p = plan(o, 1000n, 100_000_000n);
    expect(p.tags).toEqual([{ first: id(2), msat: 2970n, last: id(100) }]);
    expect([p.rest, periods(p.held)]).toEqual([[], [0]]);
    const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xa1), createdAt: 1, signer: ISSUER };
    const [v] = S.judgePayouts([{ zap: z, receiptId: id(0xb1), receiptCreatedAt: 1, receiptPubkey: pk(SK.BOB), paymentHash: hash(1) }], o.l);
    expect([v!.error, v!.refused]).toEqual([undefined, []]);
  });

  it("the mid-run variant: a held period splits its run; the longer side folds", () => {
    const msats = Array<bigint>(60).fill(1n);
    msats[20] = 1000n;
    const p = plan(owing(msats), undefined, 100n);
    expect(p.tags[0]).toEqual({ first: id(22), msat: 39n, last: id(60) });
    expect(periods(p.held)).toEqual([20]);
  });
});

describe("SNP-05 §Settling: the planners list the held periods (SNP-08 no-pay-address) (SNPS-0041, N2SF-4)", () => {
  it("E-SNP05-76's third guest: 2·10^8 beside 23 × 1000 at 10^8 — the 23 paid, the big one held, never in rest", () => {
    const o = owing([200_000_000n, ...Array<bigint>(23).fill(1000n)]);
    const p = plan(o, undefined, 100_000_000n);
    expect([p.tags.length, p.rest.length, periods(p.held)]).toEqual([23, 0, [0]]);
    // no maxSendable answered: everything held, the payee's action, not an issuer error
    const q = plan(o, undefined, undefined);
    expect([q.tags.length, q.rest.length, q.held.length]).toEqual([0, 0, 24]);
  });

  it("a period owing nothing is never held, even at bound 0", () => {
    expect(plan(owing([0n, 5n]), undefined, 0n)).toEqual({ tags: [], rest: [], held: [{ receipt: id(2), period: 1 }], carried: [] });
  });

  it("attack (tight server bounds, uneven periods): retrying never plans outside [min, max] or a period twice; ends paid, held or carried", () => {
    for (const [lo, hi] of [
      [1n, 30_000n],
      [25_000n, 30_000n],
      [29_000n, 30_000n],
      [30_000n, 30_000n],
    ] as const) {
      const msats = Array.from({ length: 120 }, (_, k) => BigInt((k % 11) + 1) * 1000n);
      msats[50] = 1_000_000_000n;
      msats[51] = 0n;
      const o = owing(msats);
      const sent: S.Sent[] = [];
      const paid = new Set<number>();
      let done = false;
      for (let round = 0; round <= 400 && !done; round++) {
        const p = plan(o, lo, hi, sent);
        expect(periods(p.held), `${lo}`).toContain(50);
        if (p.tags.length === 0) {
          // the end: nothing waits; what is left is carried (all of it below the least) or held (enough owed, no zap
          // within the range carries it, no open period owing the least alone)
          expect(p.rest, `${lo}: an empty plan leaves periods waiting`).toEqual([]);
          const owed = p.carried.reduce((s, d) => s + msats[d.period]!, 0n);
          expect(p.carried.length > 0 && owed >= lo, `${lo}: carried while the least is owed`).toBe(false);
          for (const d of p.held) if (d.period !== 50) expect(msats[d.period]! < lo, `${lo}: held period ${d.period} pays alone`).toBe(true);
          for (let k = 0; k < 120; k++)
            if (msats[k]! > 0n) expect(paid.has(k) || periods(p.held).includes(k) || periods(p.carried).includes(k), `${lo}: period ${k} neither paid, held nor carried`).toBe(true);
          done = true;
          break;
        }
        const s = sum(p.tags);
        expect(s >= lo && s <= hi, `${lo}: ${s} outside the bounds`).toBe(true);
        for (const k of named(p.tags)) {
          if (msats[k]! > 0n) expect(paid.has(k), `${lo}: period ${k} planned twice`).toBe(false);
          paid.add(k);
        }
        const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xd000 + round), createdAt: 1, signer: ISSUER };
        sent.push({ zap: z, paymentHash: hash(round), state: "settled", settledAt: round + 1 });
      }
      expect(done, `${lo}: no end`).toBe(true);
    }
  });

  it("property (Go FuzzPlanSettles, both bounds): a plan is within [min, max] and 24 tags or empty; every owed period once in tags, rest, held or carried", () => {
    fc.assert(
      fc.property(
        fc.array(fc.bigInt({ min: 0n, max: 1n << 20n }), { minLength: 1, maxLength: 70 }),
        fc.bigInt({ min: -2n, max: 1n << 21n }),
        fc.bigInt({ min: -2n, max: 1n << 23n }),
        (msats, lo, hi) => {
          const p = plan(owing(msats), lo, hi);
          const least = lo > 1n ? lo : 1n;
          const most = hi <= 0n || least > hi ? 0n : hi;
          if (p.tags.length > 0) {
            expect(sum(p.tags) >= least && sum(p.tags) <= most).toBe(true);
            expect(p.tags.length).toBeLessThanOrEqual(S.MAX_SETTLES);
            expect(S.parseSettles(p.tags.map(S.settlesTag), sum(p.tags))).toEqual(p.tags);
          }
          const owed = msats.flatMap((m, k) => (m > 0n ? [k] : []));
          const all = [...named(p.tags).filter((k) => msats[k]! > 0n), ...periods(p.rest), ...periods(p.held), ...periods(p.carried)].sort((a, b) => a - b);
          expect(all).toEqual(owed);
          const over = (k: number) => msats[k]! > most;
          const within = msats.reduce((s, m) => (m > most ? s : s + m), 0n);
          for (const k of owed.filter(over)) expect(periods(p.held)).toContain(k);
          // N2SF-10: carried only when all within the bound is below the least, and then all of it is
          expect(p.carried.length > 0 && within >= least).toBe(false);
          if (within < least) expect([p.tags.length, p.rest.length]).toEqual([0, 0]);
          // N2SF-14: a period held within the bound owes less than the least on its own
          for (const k of periods(p.held)) if (!over(k)) expect(msats[k]! < least).toBe(true);
          if (p.tags.length === 0) expect(p.rest).toEqual([]);
        },
      ),
      { numRuns: 300 },
    );
  });
});

describe("SNP-05 ln: guests: the same bounds and lists (N2SF-1/4/10/14)", () => {
  const owed = new Map<number, { end: number; msat: bigint }>([
    [0, { end: 3600, msat: 90_000n }],
    [3600, { end: 7200, msat: 20_000n }],
    [7200, { end: 10800, msat: 20_000n }],
    [10800, { end: 14400, msat: 20_000n }],
    [14400, { end: 18000, msat: 20_000n }],
    [18000, { end: 21600, msat: 20_000n }],
    [21600, { end: 25200, msat: 500_000_000n }],
    [25200, { end: 28800, msat: 96_000n }],
  ]);
  const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, owed: (o, s) => (o === OF ? owed.get(s) : undefined) };
  const due: S.LnDue[] = [...owed.keys()].map((start) => ({ offer: OF, start }));

  it("95 000…100 000: the oldest-first plan [90 000] is below the least; 25200 owes 96 000 alone and goes, every older one held; the zap builds", () => {
    const p = S.planLnPeriods(due, [], "alice@ln.example", ln, 95_000n, 100_000n);
    expect([p.periods.map((x) => x.start), p.rest.length, p.held.length, p.carried.length]).toEqual([[25200], 0, 7, 0]);
    expect(S.lnGuestPayout("alice@ln.example", p.periods).amountMsat).toBe(96_000n);
  });

  it("below minSendable however it is planned: nothing, everything carried", () => {
    expect(S.planLnPeriods(due.slice(0, 1), [], "alice@ln.example", ln, 95_000n, 100_000n)).toEqual({ periods: [], rest: [], held: [], carried: [{ offer: OF, start: 0, end: 3600, msat: 90_000n }] });
  });
});

describe("SNP-03 §Pay has no min (SNPS-0038): the module exports nothing of it", () => {
  it("no minDue, no Due of a Pay", () => {
    expect("minDue" in snp03).toBe(false);
  });
});

describe("SNP-06 step 1: the provider refuses a price past MAX_ZAP_MSAT as over the cap (SNPS-0039, N2SF-2)", () => {
  const c = vector("snp06.json").cases.find((x: { case: string }) => x.case.startsWith("payments: an unpriced service's price one past MaxZapMsat"));
  const book = () => {
    const p = snp03.parseProvider(c.announcement);
    if (!p.ok) throw new Error(p.reason);
    return new snp06.OrderBook({ pubkey: p.value.event.pubkey, services: new Map([[p.value.d, snp06.termsOf(p.value)]]), quoteTtl: 600 });
  };

  it("…581 and 2^64: PriceError, nothing sent, the order not held, no open slot spent; …580 is quoted and reads back", async () => {
    for (const ask of [S.MAX_ZAP_MSAT + 1n, 1n << 64n]) {
      const b = book();
      await expect(b.receive(c.order, c.now, () => ask)).rejects.toBeInstanceOf(snp06.PriceError);
      expect([b.get(c.order.id), b.open()]).toEqual([undefined, 0]);
    }
    const b = book();
    const out = await b.receive(c.order, c.now, () => S.MAX_ZAP_MSAT);
    expect(out.length).toBe(1);
    const m = out[0]!;
    if (m.type !== "quote") throw new Error(m.type);
    expect(snp06.parseQuote(snp06.messageTemplate(m))?.amountMsat).toBe(S.MAX_ZAP_MSAT);
  });
});
