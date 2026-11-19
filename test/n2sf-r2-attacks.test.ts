// N2 SDK follow-up R2 fixes, JS side (go-sharenote n2/sdk-followup b5a79f1: snp05/n2sf_test.go, snp05/books_test.go,
// snp07/n2sf_test.go): one linear planner frame with a fourth list, carried (SNPS-0043/0044/0046; N2SF-10, N2SF-14),
// ln: period tags naming a range (SNPS-0045; N2SF-11, N2SF-15) and identical SNP-07 calls one second apart
// (SNPS-0042; N2SF-13, N2SF-16). The vectors (snp05.json plan_settles / plan_ln_periods with carried, judge_ln_payouts
// ranges) run in p3-vectors and snp05; these pin each rule and its attack.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { signEvent } from "../src/nostr.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { type DueAt, SK, dueLedger, gapsNotFinal, paidZap, pk, sk, lnTable } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xe0000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const GUEST = "alice@ln.example";
const H = 3600;

/** Periods `p` owing `msat`, final parts id(p + 1), as an issuer's ledger (periods not listed are not due: gaps). */
function owing(m: ReadonlyMap<number, bigint>): { due: DueAt[]; l: S.Ledger } {
  const due = [...m].sort((a, b) => a[0] - b[0]).map(([p, msat]) => ({ receipt: id(p + 1), period: p, msat }));
  const owed = (sp: S.Span) => {
    let t = 0n;
    for (let q = sp.from; q <= sp.to; q++) t += m.get(q) ?? 0n;
    return t;
  };
  return { due, l: { ...dueLedger(due, OF), issuer: () => ISSUER, payee: () => PAYEE, owed } }; // O(span) owed: the attack times the planner, not the ledger
}
/** owing(m) where every period between the listed ones has no final part yet: a gap no run spans (N2SF-27). */
function sparse(m: ReadonlyMap<number, bigint>): { due: DueAt[]; l: S.Ledger } {
  const o = owing(m);
  return { due: o.due, l: gapsNotFinal(o.l, m.keys()) };
}
const sum = (ts: readonly { msat: bigint }[]) => ts.reduce((s, t) => s + t.msat, 0n);

/** An ln: ledger of one offer: start → [end, msat]. */
function lnLedger(periods: ReadonlyMap<number, readonly [number, bigint]>): S.LnLedger {
  return {
    issuer: () => ISSUER,
    serverKey: () => true,
    ...lnTable((o, s) => {
      const p = o === OF ? periods.get(s) : undefined;
      return p && { end: p[0], msat: p[1] };
    }),
  };
}
/** n consecutive hourly periods, the k-th owing msat(k). */
const hourly = (n: number, msat: (k: number) => bigint) => new Map(Array.from({ length: n }, (_, k) => [k * H, [(k + 1) * H, msat(k)] as const]));
const dueOf = (m: ReadonlyMap<number, readonly [number, bigint]>): S.LnDue[] => [...m.entries()].sort((a, b) => a[0] - b[0]).map(([start]) => ({ offer: OF, start }));
let zapN = 0;
const lnZap = (ps: readonly S.LnPeriod[]) => ({ ...S.lnGuestPayout(GUEST, ps), id: id(0xe000 + ++zapN), createdAt: 1, signer: ISSUER });
const judgeLn = (l: S.LnLedger, ...zaps: ReturnType<typeof lnZap>[]) => S.judgeLnPayouts(zaps.map((z, i) => paidZap(z, i + 1)), GUEST, l);
const sentOf = (z: ReturnType<typeof lnZap>, n: number, state: S.SentState, settledAt?: number): S.Sent => ({ zap: z, paymentHash: hash(n), state, settledAt });

describe("SNP-05 §Settling: one linear planner frame (SNPS-0043, SNPS-0044; N2SF-10, N2SF-14)", () => {
  it("N2SDKR2-ATT-02: past 24 the range pushes out an older period that fits alone; planned again without a range from it: 950 + five × 10", () => {
    const m = new Map<number, bigint>([[1, 950n]]);
    for (let k = 3; k <= 32; k++) m.set(k, 10n);
    const o = sparse(m); // period 2 not final yet: 950 is no part of the run (N2SF-27)
    const p = S.planSettles(o.due, [], o.l, 900n, 1000n);
    expect([p.tags.length, p.tags[0]!.first, sum(p.tags), p.rest.length, p.held.length, p.carried.length]).toEqual([6, id(2), 1000n, 25, 0, 0]);
    expect(p.tags.every((t) => t.last === undefined)).toBe(true);
    const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xa1), createdAt: 1, signer: ISSUER };
    const [v] = S.judgePayouts([paidZap(z)], o.l);
    expect([v!.error, v!.refused]).toEqual([undefined, []]);
  });

  it("N2SDKR2-ATT-01 attack: 10 000 periods of 999 at min = max = 1000 — both planners linear (< 2 s), everything carried (N2SF-21)", () => {
    const n = 10_000;
    const o = owing(new Map(Array.from({ length: n }, (_, k) => [k, 999n])));
    let t = performance.now();
    const p = S.planSettles(o.due, [], o.l, 1000n, 1000n);
    expect(performance.now() - t).toBeLessThan(2000);
    expect([p.tags.length, p.rest.length, p.held.length, p.carried.length]).toEqual([0, 0, 0, n]);
    const lm = hourly(n, () => 999n);
    const l = lnLedger(lm);
    t = performance.now();
    const q = S.planLnPeriods(dueOf(lm), [], GUEST, l, 1000n, 1000n);
    expect(performance.now() - t).toBeLessThan(2000);
    expect([q.periods.length, q.rest.length, q.held.length, q.carried.length]).toEqual([0, 0, 0, n]);
    // at [1998, 1998] two consecutive periods are one zap: the run folds, cut at two periods
    const r = S.planLnPeriods(dueOf(lm), [], GUEST, l, 1998n, 1998n);
    expect([r.periods.length, r.periods[0]!.msat, r.periods[0]!.end - r.periods[0]!.start, r.rest.length, r.held.length]).toEqual([1, 1998n, 2 * H, n - 2, 0]);
  });

  it("a period owing nothing is never in rest, held or carried, whichever list its neighbours land in", () => {
    for (const [lo, hi] of [
      [31n, 1000n],
      [1n, 0n],
      [15n, 15n],
      [1n, 1000n],
    ] as const) {
      const o = owing(new Map([[0, 10n], [1, 0n], [2, 20n]]));
      const p = S.planSettles(o.due, [], o.l, lo, hi);
      for (const xs of [p.rest, p.held, p.carried]) expect(xs.map((d) => d.period), `${lo}…${hi}`).not.toContain(1);
    }
  });
});

describe("SNP-05 ln: period tags may name a range of consecutive periods (SNPS-0045; N2SF-11, N2SF-15)", () => {
  const six = () => {
    const m = hourly(6, (k) => (k === 2 ? 0n : 30n)); // period 2 owes nothing: only ever inside a range
    return lnLedger(m);
  };
  const all: S.LnPeriod = { offer: OF, start: 0, end: 6 * H, msat: 150n };

  it("a range over six periods (one owing 0) settles as one tag", () => {
    const [v] = judgeLn(six(), lnZap([all]));
    expect([v!.error, v!.refused, v!.paidMsat]).toEqual([undefined, [], 150n]);
  });

  it("a range ending inside or past a period, starting inside one, another offer: unknown; 1 msat off: amount", () => {
    for (const [p, reason] of [
      [{ ...all, end: 6 * H - 1 }, "unknown"],
      [{ ...all, end: 7 * H }, "unknown"],
      [{ ...all, start: 1 }, "unknown"],
      [{ ...all, msat: 149n }, "amount"],
      [{ ...all, msat: 151n }, "amount"],
    ] as const) {
      const [v] = judgeLn(six(), lnZap([p]));
      expect([v!.error, v!.refused, v!.paidMsat], JSON.stringify(p, (_, x) => (typeof x === "bigint" ? String(x) : x))).toEqual([undefined, [{ index: 0, reason }], 0n]);
    }
    const other = { ...lnZap([all]) };
    const [v] = S.judgeLnPayouts([paidZap(other)], GUEST, { ...six(), owed: () => undefined });
    expect(v!.refused).toEqual([{ index: 0, reason: "unknown" }]);
  });

  it("a range over a period paid before is already-paid whole, and blocks nothing: its other periods stay owed", () => {
    const one = lnZap([{ offer: OF, start: 3 * H, end: 4 * H, msat: 30n }]);
    const [, v] = judgeLn(six(), one, lnZap([all]));
    expect(v!.refused).toEqual([{ index: 0, reason: "already-paid" }]);
    // the issuer's books: the single settled, the range failed — every other period still open
    const l = six();
    const r = S.planLnPeriods(dueOf(hourly(6, () => 0n)), [sentOf(one, 1, "settled", 1)], GUEST, l, undefined, S.MAX_ZAP_MSAT);
    expect(r.periods.map((p) => [p.start, p.end])).toEqual([[0, H], [H, 2 * H], [4 * H, 5 * H], [5 * H, 6 * H]]);
  });

  it("attack: two tags of one zap sharing a second name one period twice — refused at the zap level; adjacent tags read", () => {
    for (const tags of [
      [["period", OF, "0", "7200", "60"], ["period", OF, "3600", "10800", "30"]],
      [["period", OF, "0", "21600", "150"], ["period", OF, "7200", "10800", "1"]],
      [["period", OF, "0", "3600", "30"], ["period", OF, "0", "3600", "30"]],
      [["period", OF, "7200", "10800", "1"], ["period", OF, "0", "21600", "150"]], // out of order: sorted first
    ]) {
      const amount = tags.reduce((s, t) => s + BigInt(t[4]!), 0n);
      expect(() => S.parseLnPeriods([...tags, ["e", OF]], amount), JSON.stringify(tags)).toThrow(S.SettlesError);
      expect(S.payoutRead({ amountMsat: amount, tags: [["payee", `ln:${GUEST}`], ...tags, ["e", OF]] })).toBeInstanceOf(S.SettlesError);
    }
    expect(S.parseLnPeriods([["period", OF, "7200", "21600", "90"], ["period", OF, "0", "7200", "60"], ["e", OF]], 150n).length).toBe(2);
  });

  it("40 periods of 30 msat at minSendable 1000: one range of 1200 that judges clean; 24 of them are all carried", () => {
    const m = hourly(40, () => 30n);
    const l = lnLedger(m);
    const p = S.planLnPeriods(dueOf(m), [], GUEST, l, 1000n, S.MAX_ZAP_MSAT);
    expect(p).toEqual({ periods: [{ offer: OF, start: 0, end: 40 * H, msat: 1200n }], rest: [], held: [], carried: [] });
    const [v] = judgeLn(l, lnZap(p.periods));
    expect([v!.error, v!.refused]).toEqual([undefined, []]);
    expect(S.planLnPeriods(dueOf(m).slice(0, 24), [], GUEST, l, 1000n, S.MAX_ZAP_MSAT).carried.length).toBe(24);
    // the issuer's books: the range paid, nothing owed; a pending range keeps all of its periods out
    const paid = sentOf(lnZap([{ offer: OF, start: 0, end: 40 * H, msat: 1200n }]), 1, "settled", 1);
    const after = S.planLnPeriods(dueOf(m), [paid], GUEST, l, 1000n, S.MAX_ZAP_MSAT);
    expect([after.periods.length, after.rest.length, after.carried.length]).toEqual([0, 0, 0]);
    const pending = sentOf(lnZap([{ offer: OF, start: 0, end: 30 * H, msat: 900n }]), 2, "pending");
    const q = S.planLnPeriods(dueOf(m), [pending], GUEST, l, 1000n, S.MAX_ZAP_MSAT);
    expect([q.periods.length, q.carried.length, q.carried[0]!.start]).toEqual([0, 10, 30 * H]);
  });

  it("26 open periods (Go TestPlanLnPeriods): the run 5…29 folds into one range, 3 one tag; 2 settled short stays out (N2SF-24)", () => {
    const m = hourly(30, () => 100n);
    const l = lnLedger(m);
    const P = (k: number, msat = 100n): S.LnPeriod => ({ offer: OF, start: k * H, end: (k + 1) * H, msat });
    const sent = [
      sentOf(lnZap([P(0), P(1)]), 1, "settled", 1),
      sentOf(lnZap([P(2, 99n)]), 2, "settled", 2), // settled: 2 out, whatever its amount (N2SF-24)
      sentOf(lnZap([P(3)]), 3, "failed"), // failed: 3 open
      sentOf(lnZap([P(4)]), 4, "pending"), // pending: 4 out
      sentOf(lnZap([P(0)]), 5, "settled", 3), // already paid by the first
    ];
    const p = S.planLnPeriods(dueOf(m), sent, GUEST, l, undefined, S.MAX_ZAP_MSAT);
    expect(p.periods).toEqual([{ offer: OF, start: 5 * H, end: 30 * H, msat: 2500n }, P(3)]);
    expect(p.rest).toEqual([]);
    const [v] = judgeLn(l, lnZap(p.periods));
    expect([v!.error, v!.refused]).toEqual([undefined, []]);
  });

  it("property (Go FuzzPlanLnPeriods): within the bounds and 24 tags, judged clean, tags + rest + held + carried cover every period owing something", () => {
    fc.assert(
      fc.property(fc.array(fc.integer({ min: 0, max: 255 }), { maxLength: 80 }), fc.integer({ min: 0, max: 65535 }), fc.integer({ min: 0, max: 65535 }), (owed, cap, min) => {
        const m = new Map(owed.map((b, k) => [k * H, [(k + 1) * H, b >= 0xf0 ? 1n << 20n : BigInt(b)] as const]));
        const due = owed.flatMap((b, k) => (b % 7 !== 3 ? [{ offer: OF, start: k * H }] : [])); // some not due: gaps
        const some = due.filter((d) => m.get(d.start)![1] > 0n).length;
        const l = lnLedger(m);
        const max = cap > 0 ? BigInt(cap) : S.MAX_ZAP_MSAT;
        const p = S.planLnPeriods(due, [], GUEST, l, BigInt(min), max);
        if (p.periods.length > 0) {
          const z = lnZap(p.periods);
          expect(z.amountMsat <= max && z.amountMsat >= BigInt(Math.max(min, 1))).toBe(true);
          expect(p.periods.length).toBeLessThanOrEqual(S.MAX_SETTLES);
          const [v] = judgeLn(l, z);
          expect([v!.error, v!.refused]).toEqual([undefined, []]);
        }
        let covered = 0;
        for (const x of p.periods) for (let s = x.start; s < x.end; s += H) if (m.get(s)![1] > 0n) covered++;
        expect(covered + p.rest.length + p.held.length + p.carried.length).toBe(some);
      }),
      { numRuns: 300 },
    );
  });
});

describe("SNP-07 §Auth: identical calls one second apart (SNPS-0042; N2SF-13, N2SF-16)", () => {
  const URL = "https://nsp.example";
  const req = new Uint8Array([0x0a, 0x01, 0x67]);
  const check = (now: number): snp07.AuthCheck => ({ endpointUrl: URL, started: 0, replay: new snp07.ReplayGuard(), now: () => now });
  const call = (st: snp07.CallStamps, method: string, body: Uint8Array, clock: number) =>
    signEvent(snp07.authEvent(URL, method, body, st.stamp(method, body, clock)), sk(SK.ALICE));

  it("three identical ChainInfo / SubmitBlock calls and two identical ChainEvents opens on a frozen clock all authenticate", () => {
    const now = 1_731_000_000;
    const c = check(now);
    const st = new snp07.CallStamps();
    for (const [m, n] of [
      [snp07.METHODS.ChainInfo, 3],
      [snp07.METHODS.SubmitBlock, 3],
      [snp07.METHODS.ChainEvents, 2],
    ] as const) {
      for (let i = 0; i < n; i++) {
        const r = snp07.verifyAuth(c, call(st, m, req, now + 0.4), m, req);
        expect("key" in r, `${m} ${i}`).toBe(true);
      }
    }
  });

  it("distinct calls keep the clock's second; an identical call after the memory window is signed at the clock again", () => {
    const now = 1_731_000_000;
    const st = new snp07.CallStamps();
    for (let i = 0; i < 3; i++) expect(st.stamp(snp07.METHODS.ChainInfo, new Uint8Array([i]), now)).toBe(now);
    expect(st.stamp(snp07.METHODS.ChainInfo, req, now)).toBe(now);
    expect(st.stamp(snp07.METHODS.ChainInfo, req, now)).toBe(now + 1);
    expect(st.stamp(snp07.METHODS.ChainEvents, req, now)).toBe(now); // another method: another call
    expect(st.stamp(snp07.METHODS.ChainInfo, req, now + 10)).toBe(now + 10);
  });

  it("a client 2 min ahead or behind: refused clock-skew, then, with the offset set and forgotten, the identical retry authenticates (GO-SHARENOTE-0017)", () => {
    const now = 1_731_000_000;
    for (const lead of [120, -120]) {
      const c = check(now);
      const st = new snp07.CallStamps();
      const local = now + lead;
      const first = snp07.verifyAuth(c, call(st, snp07.METHODS.ChainInfo, req, local), snp07.METHODS.ChainInfo, req);
      expect("refusal" in first && [first.refusal.code, first.refusal.metadata.why], `lead ${lead}`).toEqual(["auth-invalid", "clock-skew"]);
      const serverMs = Number("refusal" in first ? first.refusal.metadata.server_time : NaN);
      const offset = snp07.clockOffset(serverMs, local * 1000, 0) / 1000;
      st.forget();
      for (let i = 0; i < 2; i++) {
        const r = snp07.verifyAuth(c, call(st, snp07.METHODS.ChainInfo, req, local + offset), snp07.METHODS.ChainInfo, req);
        expect("key" in r, `lead ${lead}, identical retry ${i}`).toBe(true);
      }
    }
  });

  it("attack (a flood of identical calls on a frozen clock): it ends at clock-skew or rate-limited, never one id accepted twice", () => {
    const now = 1_731_000_000;
    const c = check(now);
    const st = new snp07.CallStamps();
    const seen = new Set<string>();
    for (let i = 0; ; i++) {
      const ev = call(st, snp07.METHODS.ChainInfo, req, now);
      const r = snp07.verifyAuth(c, ev, snp07.METHODS.ChainInfo, req);
      if ("refusal" in r) {
        expect(i).toBeGreaterThan(60);
        expect([r.refusal.code === "auth-invalid" && r.refusal.metadata.why === "clock-skew", r.refusal.code === "rate-limited"]).toContain(true);
        break;
      }
      expect(seen.has(ev.id), `id accepted twice at ${i}`).toBe(false);
      seen.add(ev.id);
    }
  });
});
