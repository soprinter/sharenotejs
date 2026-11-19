// N2 SDK follow-up, JS side (sharenote-e2e reviews/n2/n2-sdk-port-list.md; go-sharenote p3fix14 tests): one test per
// new rule, beside the vectors the CLI and the vector tests already run (snp05.json plan_settles / plan_ln_periods at
// max_sendable, snp06.json quote edges and where_to_pay of a bad Pay, snp03.json payment_msat and min unit edges).
// Each names the rule it pins: SNPS-0001/0022 (P3R14-MON-01, P3R10-MON-02), P3R14-AUD-01, SNPS-0002 (P3R14-COR-01),
// SNPS-0003 (P3R14-EXT-01), GO-SHARENOTE-0002/0015 (P3R14-LAT-01/02).
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { type Rumor, type Tag, makeRumor, rumorSize, signEvent, tagSize } from "../src/nostr.js";
import { KIND_PAY, minDue, parsePay, payTemplate } from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import { KIND_QUOTE, parseQuote, quoteTemplate } from "../src/snp06/index.js";
import { KIND_REPORT, type Report, ReportItemSizeError, checkReport, parseReport, reportRumors } from "../src/snp08/index.js";
import { type DueAt, NOW, SK, dueLedger, pk, sk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xb0000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const SERVER = pk(SK.BOB);
const MAX = S.MAX_ZAP_MSAT;

/** Periods 0…n−1 owing `msat(k)`, final parts id(k + 1), as an issuer's ledger (the issuer signs its payouts). */
function owing(msats: readonly bigint[]): { due: DueAt[]; l: S.Ledger } {
  const due = msats.map((m, k) => ({ receipt: id(k + 1), period: k, msat: m }));
  return { due, l: { ...dueLedger(due, OF), issuer: () => ISSUER, payee: () => PAYEE } };
}
const plan = (o: { due: DueAt[]; l: S.Ledger }, cap: bigint, sent: S.Sent[] = []) => S.planSettles(o.due, sent, o.l, cap);
const sum = (ts: readonly { msat: bigint }[]) => ts.reduce((s, t) => s + t.msat, 0n);
/** The periods a plan's tags name (a range every period between its ends). */
const named = (ts: readonly S.Settles[]): number[] =>
  ts.flatMap((t) => {
    const a = parseInt(t.first, 16) - 1;
    const b = t.last === undefined ? a : parseInt(t.last, 16) - 1;
    return Array.from({ length: b - a + 1 }, (_, i) => a + i);
  });

// ---------------------------------------------------------------------------------------------- SNP-05 zap cap

describe("SNP-05 §Settling: one payout zap carries at most the payee server's maxSendable and MAX_ZAP_MSAT (SNPS-0001, P3R14-MON-01)", () => {
  it("two periods of 5·10^17: one planned, one left; the planned zap builds", () => {
    const o = owing([5n * 10n ** 17n, 5n * 10n ** 17n]);
    const p = plan(o, MAX);
    expect(p.tags).toEqual([{ first: id(1), msat: 5n * 10n ** 17n }]);
    expect(p.rest).toEqual([{ receipt: id(2), period: 1 }]);
    expect(S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1).amountMsat).toBe(5n * 10n ** 17n);
    // a maxSendable past MAX_ZAP_MSAT is capped at it
    expect(plan(o, 1n << 200n)).toEqual(p);
  });

  it("24 periods of 5 000 000: 20 / 4 at 100 000 000, 19 / 5 one msat below", () => {
    const o = owing(Array(24).fill(5_000_000n));
    const p = plan(o, 100_000_000n);
    expect([p.tags.length, sum(p.tags), p.rest.length, p.rest[0]!.period]).toEqual([20, 100_000_000n, 4, 20]);
    const q = plan(o, 99_999_999n);
    expect([q.tags.length, q.rest.length]).toEqual([19, 5]);
  });

  it("the range is cut at its last period within the cap: 72 × 2·10^16 → rid(0)…rid(45), 26 left; it judges clean", () => {
    const o = owing(Array(72).fill(2n * 10n ** 16n));
    const p = plan(o, MAX);
    expect(p.tags).toEqual([{ first: id(1), msat: 920000000000000000n, last: id(46) }]);
    expect(p.rest.length).toBe(26);
    expect(p.rest[0]!.period).toBe(46);
    const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xa1), createdAt: 1, signer: ISSUER };
    const [v] = S.judgePayouts([{ zap: z, receiptId: id(0xb1), receiptCreatedAt: 1, receiptPubkey: SERVER, paymentHash: hash(1) }], o.l);
    expect(v!.error).toBeUndefined();
    expect(v!.refused).toEqual([]);
    // a cap below two periods of the run: no range, one single that fits, 71 left
    const q = plan(o, 3n * 10n ** 16n);
    expect(q.tags).toEqual([{ first: id(1), msat: 2n * 10n ** 16n }]);
    expect(q.rest.length).toBe(71);
  });

  it("attack: a period past the cap on its own is left and never blocks the later, smaller ones", () => {
    const p = plan(owing([1000n, 10n, 10n, 10n]), 500n);
    expect(p.tags.map((t) => t.first)).toEqual([id(2), id(3), id(4)]);
    expect(p.rest).toEqual([{ receipt: id(1), period: 0 }]);
    // nothing fits at all: no tag, everything left (never an error)
    expect(plan(owing([1000n, 2000n]), 500n)).toEqual({ tags: [], rest: [{ receipt: id(1), period: 0 }, { receipt: id(2), period: 1 }] });
  });

  it("refused input: a maxSendable of 0, below 0, absent or not a bigint is the settles error", () => {
    const o = owing([5n, 5n]);
    for (const m of [0n, -1n, undefined, 100, "100"]) expect(() => S.planSettles(o.due, [], o.l, m as never), String(m)).toThrow(S.SettlesError);
  });

  it("attack (low-cap or malicious payee server): retrying after each payout pays every period that fits, never past the cap, never twice", () => {
    const msats = Array.from({ length: 100 }, (_, k) => BigInt((k % 7) + 1) * 1000n);
    msats[50] = 1_000_000_000n; // past the server's bound on its own
    const o = owing(msats);
    const cap = 30_000n;
    const sent: S.Sent[] = [];
    const paid = new Set<number>();
    for (let round = 0; round < 200; round++) {
      const p = plan(o, cap, sent);
      if (p.tags.length === 0) {
        expect(p.rest).toEqual([{ receipt: id(51), period: 50 }]);
        expect(paid.size).toBe(99);
        return;
      }
      expect(sum(p.tags) <= cap).toBe(true);
      for (const k of named(p.tags)) {
        expect(paid.has(k), `period ${k} planned twice`).toBe(false);
        paid.add(k);
      }
      const z = { ...S.payoutZap(PAYEE, OF, p.tags, ["wss://r.example"], 1), id: id(0xc000 + round), createdAt: 1, signer: ISSUER };
      sent.push({ zap: z, paymentHash: hash(round), state: "settled", settledAt: round + 1 });
    }
    throw new Error("no end");
  });

  it("property: within the cap and 24 tags; every owed period in the tags or left, once; an empty plan only when nothing fits alone", () => {
    fc.assert(
      fc.property(fc.array(fc.bigInt({ min: 0n, max: 1n << 40n }), { minLength: 1, maxLength: 80 }), fc.bigInt({ min: 1n, max: 1n << 44n }), (msats, cap) => {
        const o = owing(msats);
        const p = plan(o, cap);
        expect(sum(p.tags) <= cap).toBe(true);
        expect(p.tags.length).toBeLessThanOrEqual(S.MAX_SETTLES);
        const inTags = named(p.tags).filter((k) => msats[k]! > 0n);
        const left = p.rest.map((d) => d.period);
        const owed = msats.flatMap((m, k) => (m > 0n ? [k] : []));
        expect([...inTags, ...left].sort((a, b) => a - b)).toEqual(owed);
        for (const k of left) expect(msats[k]! > 0n).toBe(true);
        if (p.tags.length === 0) for (const k of owed) expect(msats[k]! > cap).toBe(true);
        if (p.tags.length > 0) expect(S.parseSettles(p.tags.map(S.settlesTag), sum(p.tags))).toEqual(p.tags);
      }),
      { numRuns: 200 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05 builders

describe("SNP-05 payout builders write only what a reader reads: a sum past MAX_ZAP_MSAT is refused (P3R14-AUD-01)", () => {
  const half = MAX >> 1n; // 461168601842738790
  it("payoutZap: …581 refused, …580 built", () => {
    expect(() => S.payoutZap(PAYEE, OF, [{ first: id(1), msat: half }, { first: id(2), msat: half + 1n }], ["wss://r.example"], 1)).toThrow(S.ZapAmountError);
    expect(S.payoutZap(PAYEE, OF, [{ first: id(1), msat: half }, { first: id(2), msat: half }], ["wss://r.example"], 1).amountMsat).toBe(MAX);
  });

  it("lnGuestPayout: …581 refused before its periods are parsed, …580 built", () => {
    const ps = [
      { offer: OF, start: 0, end: 3600, msat: half },
      { offer: OF, start: 3600, end: 7200, msat: half + 1n },
    ];
    const e = (() => {
      try {
        S.lnGuestPayout("alice@ln.example", ps);
      } catch (x) {
        return x;
      }
    })();
    expect(e).toBeInstanceOf(S.ZapAmountError);
    expect((e as S.ZapAmountError).reason).toBe("not exactly one amount, a positive number of msat at most 922337203685477580");
    expect(S.lnGuestPayout("alice@ln.example", [ps[0]!, { ...ps[1]!, msat: half }]).amountMsat).toBe(MAX);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05 ln: plan

describe("SNP-05 ln: guests: the plan takes end and msat from the ledger, drops 0, stays within maxSendable (SNPS-0022, P3R10-MON-02)", () => {
  const periods = new Map<number, { end: number; msat: bigint }>();
  for (let k = 0; k < 24; k++) periods.set(k * 3600, { end: (k + 1) * 3600, msat: 5_000_000n });
  periods.set(3 * 3600, { end: 4 * 3600, msat: 0n }); // owes nothing: dropped, no error
  const ln: S.LnLedger = { issuer: () => ISSUER, serverKey: () => true, owed: (o, s) => (o === OF ? periods.get(s) : undefined) };
  const due: S.LnDue[] = Array.from({ length: 24 }, (_, k) => ({ offer: OF, start: k * 3600 }));

  it("20 planned at 100 000 000, a period owing 0 neither planned nor left, the ledger's end and msat", () => {
    const p = S.planLnPeriods(due, [], "alice@ln.example", ln, 100_000_000n);
    expect([p.periods.length, p.rest.length]).toEqual([20, 3]);
    expect(p.periods[0]).toEqual({ offer: OF, start: 0, end: 3600, msat: 5_000_000n });
    expect(p.periods[3]!.start).toBe(4 * 3600);
    expect([...p.periods, ...p.rest].some((x) => x.start === 3 * 3600)).toBe(false);
    expect(S.lnGuestPayout("alice@ln.example", p.periods).amountMsat).toBe(100_000_000n);
  });

  it("attack: the caller's own end and msat are never read (a due entry carries none that counts)", () => {
    const forged = due.map((d) => ({ ...d, end: d.start + 1, msat: 1n }));
    expect(S.planLnPeriods(forged, [], "alice@ln.example", ln, 100_000_000n).periods[0]).toEqual({ offer: OF, start: 0, end: 3600, msat: 5_000_000n });
  });

  it("a period past the cap on its own waits; the others go", () => {
    const big = new Map(periods);
    big.set(0, { end: 3600, msat: 200_000_000n });
    const l2 = { ...ln, owed: (o: string, s: number) => (o === OF ? big.get(s) : undefined) };
    const p = S.planLnPeriods(due, [], "alice@ln.example", l2, 100_000_000n);
    expect([p.periods.length, p.periods[0]!.start, p.rest.length, p.rest[0]!.start]).toEqual([20, 3600, 3, 0]);
  });

  it("two periods of 5·10^17 at MAX_ZAP_MSAT: one planned, one left", () => {
    const l3: S.LnLedger = { ...ln, owed: (o, s) => (o === OF && (s === 0 || s === 3600) ? { end: s + 3600, msat: 5n * 10n ** 17n } : undefined) };
    const p = S.planLnPeriods(due.slice(0, 2), [], "alice@ln.example", l3, MAX);
    expect([p.periods.length, p.rest.length]).toEqual([1, 1]);
  });

  it("refused input: maxSendable 0 / absent, a start not the ledger's, a ledger msat below 0", () => {
    for (const m of [0n, undefined]) expect(() => S.planLnPeriods(due, [], "alice@ln.example", ln, m as never)).toThrow(S.SettlesError);
    expect(() => S.planLnPeriods([{ offer: OF, start: 5 }], [], "alice@ln.example", ln, MAX)).toThrow(S.SettlesError);
    const neg: S.LnLedger = { ...ln, owed: () => ({ end: 3600, msat: -1n }) };
    expect(() => S.planLnPeriods([{ offer: OF, start: 0 }], [], "alice@ln.example", neg, MAX)).toThrow(S.SettlesError);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-06 quote bound

describe("SNP-06 step 1: a quote amount past MAX_ZAP_MSAT is not a valid quote (SNPS-0002, P3R14-COR-01)", () => {
  const q = (amount: string) => ({ kind: KIND_QUOTE, tags: [["e", OF], ["amount", amount], ["expiration", String(NOW + 600)]] });
  it("…580 reads; …581, 2^64 and 20 nines do not; the template refuses them", () => {
    expect(parseQuote(q("922337203685477580"))?.amountMsat).toBe(MAX);
    for (const a of ["922337203685477581", "18446744073709551616", "99999999999999999999"]) expect(parseQuote(q(a)), a).toBeUndefined();
    expect(() => quoteTemplate({ order: OF, amountMsat: MAX + 1n, expiration: NOW + 600 }, NOW)).toThrow(TypeError);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 Pay min

describe("SNP-03 §Pay: min in msat or sat only; minDue takes a payment in msat (SNPS-0003, P3R14-EXT-01, deletion)", () => {
  const pay = (min: string[]) =>
    signEvent({ kind: KIND_PAY, created_at: NOW, tags: [["d", "lightning"], ["pay", "lightning", "alice@ln.example"], min], content: "" }, sk(SK.ALICE));
  it("msat and sat read; usd, btc, SAT, lightning-msat, an empty unit and no unit are not valid", () => {
    for (const u of ["msat", "sat"]) expect(parsePay(pay(["min", "2", u])).ok, u).toBe(true);
    for (const m of [["min", "2", "usd"], ["min", "2", "btc"], ["min", "2", "SAT"], ["min", "2", "lightning-msat"], ["min", "2", ""], ["min", "2"], ["min", "2", "toString"], ["min", "2", "__proto__"]])
      expect(parsePay(pay(m)), JSON.stringify(m)).toEqual({ ok: false, reason: "min" });
  });

  it("the builder refuses every other unit, so no signed announcement carries one", () => {
    for (const [unit, ok] of [["msat", true], ["sat", true], ["usd", false], ["SAT", false], ["lightning-msat", false], ["", false]] as const) {
      const build = () => payTemplate({ pay: [{ method: "lightning", destination: "alice@ln.example" }], min: { amount: 2n, unit }, relays: [] }, NOW);
      if (ok) expect(build, unit).not.toThrow();
      else expect(build, unit).toThrow(TypeError);
    }
  });

  it("minDue: carry below min × (1000 for sat, 1 for msat), pay at it, none for a payment ≤ 0", () => {
    const sat = { pay: [], relays: [], min: { amount: 2n, unit: "sat" } };
    expect([minDue(sat, 1999n), minDue(sat, 2000n), minDue(sat, 0n), minDue(sat, -5n)]).toEqual(["carry", "pay", "none", "none"]);
    const msat = { pay: [], relays: [], min: { amount: 2n, unit: "msat" } };
    expect([minDue(msat, 1n), minDue(msat, 2n)]).toEqual(["carry", "pay"]);
    expect(minDue({ pay: [], relays: [], min: { amount: 1n, unit: "usd" } }, 5n)).toBe("none"); // a min no reader reads pays nothing
    expect(minDue.length).toBe(2);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-08 linear split

/** The packer reportRumors had before P3R14-LAT-01, kept as the reference: greedy, each item tried by building the
 * part with it. Items are read off the unsplit rumor. Returns the item count of each part, or undefined when one fits
 * nowhere. */
function trialSplit(whole: Rumor, maxBytes: number): number[] | undefined {
  const first = whole.tags.findIndex((t) => t[0] === "worker" || t[0] === "found");
  const global = first < 0 ? whole.tags : whole.tags.slice(0, first);
  const items: Tag[][] = [];
  for (const t of first < 0 ? [] : whole.tags.slice(first)) {
    if (t[0] === "worker" || t[0] === "found") items.push([t]);
    else items[items.length - 1]!.push(t);
  }
  const fits = (g: Tag[][]) => rumorSize(makeRumor({ kind: KIND_REPORT, created_at: whole.created_at, tags: [...global, ...g.flat(), ["part", "99999", "99999"]], content: "" }, whole.pubkey)) <= maxBytes;
  if (!fits([])) return undefined;
  const sizes: number[] = [];
  let cur: Tag[][] = [];
  for (const it of items) {
    if (fits([...cur, it])) {
      cur = [...cur, it];
      continue;
    }
    if (!fits([it])) return undefined;
    if (cur.length > 0) sizes.push(cur.length);
    cur = [it];
  }
  return [...sizes, cur.length];
}
const itemsIn = (r: Rumor) => r.tags.filter((t) => t[0] === "worker" || t[0] === "found").length;

const bigReport = (n: number): Report => ({
  scope: "owner",
  e: "ee".repeat(32),
  state: "mining",
  since: 1,
  work: "usual",
  queue: 1,
  rates: [],
  workers: Array.from({ length: n }, (_, i) => ({ name: `rig-${i}`, algorithm: "scrypt-aux", rate: BigInt(i) * 1000n, lastShare: 1731000000, since: 1730000000, shares: { accepted: i, rejected: 1, stale: 2 } })),
});

describe("SNP-08 report split: linear, one build and one read-back per rumor (GO-SHARENOTE-0002, -0015; P3R14-LAT-01/02)", () => {
  it("tagSize adds: a rumor's size is its size without tags plus each tag's size and a comma between, escapes included", () => {
    const tags: Tag[] = [["e", "ee".repeat(32)], ["worker", 'a<b>&"\\\né  ', "x"], [], ["part", "1", "2"]];
    const empty = rumorSize(makeRumor({ kind: KIND_REPORT, created_at: 1, tags: [], content: "" }, PAYEE)) - 2;
    const got = rumorSize(makeRumor({ kind: KIND_REPORT, created_at: 1, tags, content: "" }, PAYEE));
    expect(got).toBe(empty + 2 + tags.length - 1 + tags.reduce((n, t) => n + tagSize(t), 0));
  });

  it("property: the linear packer splits exactly as the trial-build packer did, every part within the limit and reading back", () => {
    const worker = fc.record({
      algorithm: fc.constantFrom("scrypt-aux", "sha256d"),
      rate: fc.bigInt({ min: 0n, max: 10n ** 19n }),
      lastShare: fc.nat({ max: 2 ** 40 }),
      since: fc.option(fc.integer({ min: 1, max: 2 ** 40 }), { nil: undefined }),
      shares: fc.option(fc.record({ accepted: fc.nat(), rejected: fc.nat(), stale: fc.nat() }), { nil: undefined }),
    });
    fc.assert(
      fc.property(
        fc.uniqueArray(fc.string({ minLength: 1, maxLength: 40 }), { maxLength: 30 }),
        fc.array(worker, { minLength: 30, maxLength: 30 }),
        fc.uniqueArray(fc.bigInt({ min: 0n, max: (1n << 256n) - 1n }), { maxLength: 6 }),
        fc.integer({ min: 1, max: 6000 }),
        (names, ws, hashes, maxBytes) => {
          const rp: Report = {
            ...bigReport(0),
            workers: names.map((name, i) => ({ name, ...ws[i]!, ...(ws[i]!.since === undefined ? {} : { since: ws[i]!.since }), ...(ws[i]!.shares === undefined ? {} : { shares: ws[i]!.shares }) })),
            found: hashes.map((h) => ({ chain: "dogecoin", hash: h.toString(16).padStart(64, "0"), state: "accepted" as const })),
          };
          const [whole] = reportRumors(rp, PAYEE, 1);
          let out: Rumor[] | undefined;
          let err: unknown;
          try {
            out = reportRumors(rp, PAYEE, 1, maxBytes);
          } catch (e) {
            err = e;
          }
          if (rumorSize(whole!) <= maxBytes) {
            expect(out?.length).toBe(1);
            return;
          }
          const want = trialSplit(whole!, maxBytes);
          if (want === undefined) {
            expect(err).toBeInstanceOf(ReportItemSizeError);
            return;
          }
          expect(err).toBeUndefined();
          expect(out!.map(itemsIn)).toEqual(want);
          for (const r of out!) {
            expect(rumorSize(r)).toBeLessThanOrEqual(maxBytes);
            const back = parseReport(r, "owner");
            expect(back.ok && back.report.skipped).toEqual([]);
          }
        },
      ),
      { numRuns: 150 },
    );
  });

  it("scale: 10 000 workers split within a fixed multiple of the unsplit build (no trial build per worker)", () => {
    const rp = bigReport(10000);
    const time = (maxBytes: number) => {
      const ts: number[] = [];
      for (let i = 0; i < 3; i++) {
        const t0 = performance.now();
        reportRumors(rp, PAYEE, 1, maxBytes);
        ts.push(performance.now() - t0);
      }
      return ts.sort((a, b) => a - b)[1]!;
    };
    time(0); // warm-up
    const whole = time(0);
    const split = time(65536);
    expect(split).toBeLessThan(6 * whole + 50);
  });

  it("attack: a worker named twice or a block found twice across parts is refused, split or not", () => {
    const rp = bigReport(40);
    const dup = { ...rp, workers: [...rp.workers.slice(0, 39), { ...rp.workers[39]!, name: rp.workers[0]!.name }] };
    for (const maxBytes of [0, 1000]) expect(() => reportRumors(dup, PAYEE, 1, maxBytes), String(maxBytes)).toThrow(/two workers of one name/);
    expect(checkReport(dup)).toBe("two workers of one name");
    const fb = { chain: "dogecoin", hash: "ab".repeat(32), state: "accepted" as const };
    const twice = { ...rp, found: [fb, fb] };
    for (const maxBytes of [0, 1000]) expect(() => reportRumors(twice, PAYEE, 1, maxBytes), String(maxBytes)).toThrow(/a block found twice/);
    expect(checkReport(twice)).toBe("a block found twice");
  });

  it("a value no reader reads is the report error before any item-size error (Go's fuzz: a queue of 2^53 beside an oversize worker)", () => {
    const rp = { ...bigReport(3), queue: 2 ** 53 };
    const big = { ...rp, workers: [...rp.workers, { name: "x".repeat(5000), algorithm: "scrypt-aux", rate: 1n, lastShare: 1 }] };
    expect(() => reportRumors(big, PAYEE, 1, 1000)).toThrow(TypeError);
    expect(() => reportRumors(big, PAYEE, 1, 1000)).not.toThrow(ReportItemSizeError);
    expect(() => reportRumors({ ...big, queue: 1 }, PAYEE, 1, 1000)).toThrow(ReportItemSizeError);
  });
});
