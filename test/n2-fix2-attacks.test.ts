// N2 SDK fix 2 and fix 3, JS side (go-sharenote n2/sdk-fix3 4fe34ab: snp05/n2sf_fix2_test.go, snp05/books_test.go):
// the issuer's settles books never judge its own payments (SNPS-0057; N2SF-29, N2FX2-1), each tag in form is read on
// its own whatever the zap level (SNPS-0058; N2FX2-3), books the ledger cannot read refuse the plan with
// BooksBehindError (SNPS-0062, SNPS-0063; N2SF-32), the pot is planned alone (SNPS-0061) and the books carry no settle
// time (N2FX2-2). The vectors
// (snp05.json plan_settles / plan_ln_periods) run in p3-vectors and snp05; these pin each rule and its attack.
import { describe, expect, it } from "vitest";
import * as S from "../src/snp05/index.js";
import { SK, gridLnLedger, paidZap, pk } from "./helpers.js";

const id = (n: number) => n.toString(16).padStart(64, "0");
const hash = (n: number) => (0xf20000 + n).toString(16).padStart(64, "0");
const OF = "0f".repeat(32);
const OTHER = "0e".repeat(32);
const ISSUER = pk(SK.ISSUER);
const PAYEE = pk(SK.ALICE);
const STRANGER = pk(SK.BOB);
const GUEST = "alice@ln.example";
const H = 3600;
const POT = 50;

/** rid(k): period k's final part; rid(POT): the pot. */
const rid = (k: number) => id(0x1000 + k);

/** A mutable issuer's ledger of n periods of OF owing msat each, every one final, and the pot. */
function periods(n: number, msat: bigint) {
  const l = {
    refs: new Map<string, S.ReceiptRef>(Array.from({ length: n }, (_, k) => [rid(k), { offer: OF, pot: false, period: k, final: true }])),
    owed: new Map<number, bigint>(Array.from({ length: n }, (_, k) => [k, msat])),
    notFinal: new Set<number>(),
    pot: 0n,
  };
  const ledger: S.Ledger = {
    issuer: () => ISSUER,
    serverKey: () => true,
    payee: () => PAYEE,
    receipt: (r) => l.refs.get(r),
    allFinal: (s) => {
      for (const p of l.notFinal) if (p >= s.from && p <= s.to) return false;
      return true;
    },
    owed: (s) => {
      if (s.pot) return l.pot;
      let t = 0n;
      for (const [p, m] of l.owed) if (p >= s.from && p <= s.to) t += m;
      return t;
    },
  };
  return { l, ledger };
}
const dueAll = (n: number, from = 0): S.Due[] => Array.from({ length: n - from }, (_, k) => ({ receipt: rid(from + k), period: from + k }));

let zapN = 0;
const zap = (ss: readonly S.Settles[], signer = ISSUER): S.PayoutZap => ({ ...S.payoutZap(PAYEE, OF, ss, ["wss://r.example"], 1), id: id(0xf000 + ++zapN), createdAt: 1, signer });
const sentOf = (z: S.PayoutZap, n: number, state: S.SentState): S.Sent => ({ zap: z, paymentHash: hash(n), state });
const plan = (due: readonly S.Due[], sent: readonly S.Sent[], l: S.Ledger) => S.planSettles(due, sent, l, undefined, S.MAX_ZAP_MSAT);
const one = (k: number, msat = 100n): S.Settles => ({ first: rid(k), msat });
const STATES: S.SentState[] = ["settled", "pending"];

/** Runs `fn` and wants a BooksBehindError (never a SettlesError or SentError) naming exactly `receipts` and `payments`. */
function mustBehind(fn: () => unknown, receipts: readonly string[], payments: readonly string[], why = ""): void {
  let err: unknown;
  try {
    fn();
  } catch (e) {
    err = e;
  }
  expect(err, why).toBeInstanceOf(S.BooksBehindError);
  expect(err instanceof S.SettlesError || err instanceof S.SentError, why).toBe(false);
  const bb = err as S.BooksBehindError;
  expect([bb.receipts, bb.payments], why).toEqual([receipts, payments]);
}

describe("SNP-05 §Settling: the settles books never judge the issuer's own payments (SNPS-0057; N2SF-29, N2FX2-1)", () => {
  it("attack (Go TestSettlesLedgerBehindItsReceipts): a ledger behind the issuer's own receipts refuses the plan naming them (N2SF-32)", () => {
    const { l, ledger } = periods(40, 100n);
    const ss = plan(dueAll(40), [], ledger).tags;
    expect(ss.map((t) => [t.first, t.last, t.msat])).toEqual([[rid(0), rid(39), 4000n]]);
    for (const st of STATES) {
      const sent = [sentOf(zap(ss), 1, st)];
      const asPaid = plan(dueAll(40), sent, ledger);
      expect([asPaid.tags, asPaid.rest], st).toEqual([[], []]);
      // behind: never an empty plan like a paid-up payee, never 0..29 paid twice
      mustBehind(() => plan(dueAll(30), sent, periods(30, 100n).ledger), [rid(39)], [], `${st}: ledger behind`);
      const ahead = periods(41, 100n).ledger; // caught up, period 40 final: only it is planned
      expect(plan(dueAll(41), sent, ahead).tags, st).toEqual([one(40)]);
    }
    // a receipt that never returns (a restore re-minted the part): the refusal lasts, for every offer of the payee
    l.refs.set(rid(90), { offer: OTHER, pot: false, period: 0, final: true });
    const gone = zap([{ first: rid(1000), msat: 100n }]);
    for (let run = 0; run < 3; run++) {
      mustBehind(() => plan([{ receipt: rid(90), period: 0 }], [sentOf(gone, 2, "settled")], ledger), [rid(1000)], [], "another offer");
      mustBehind(() => plan(dueAll(3), [sentOf(gone, 2, "settled")], ledger), [rid(1000)], [], "its offer");
    }
    // a failed payment names nothing, held or not
    expect(plan([{ receipt: rid(90), period: 0 }], [sentOf(gone, 2, "failed")], ledger).tags.length).toBe(1);
    expect(plan(dueAll(3), [sentOf(gone, 2, "failed")], ledger).tags.length).toBe(3);
  });

  it("attack (Go TestBooksBehindWithoutETag): no e tag and an unheld receipt — refused, never planned again; a range end not 64-hex reads short", () => {
    const { ledger } = periods(30, 100n);
    const noE: S.PayoutZap = { ...zap([one(1), { first: rid(1000), msat: 100n }]) };
    const stripped: S.PayoutZap = { ...noE, tags: noE.tags.filter((t) => t[0] !== "e") };
    for (const st of STATES) mustBehind(() => plan(dueAll(30), [sentOf(stripped, 1, st)], ledger), [rid(1000)], [], st);
    const upper = zap([{ first: rid(0), msat: 3000n, last: rid(29) }]);
    const bad: S.PayoutZap = { ...upper, tags: upper.tags.map((t) => (t[0] === "settles" ? [t[0]!, t[1]!, t[2]!, "R39-UPPERCASE"] : t)) };
    mustBehind(() => plan(dueAll(30), [sentOf(bad, 2, "settled")], ledger), [], [hash(2)]);
    // upper-case hex is not in form either
    const upHex: S.PayoutZap = { ...upper, tags: upper.tags.map((t) => (t[0] === "settles" ? [t[0]!, t[1]!, t[2]!, t[3]!.toUpperCase()] : t)) };
    mustBehind(() => plan(dueAll(30), [sentOf(upHex, 3, "pending")], ledger), [], [hash(3)]);
  });

  it("re-expected (Go TestOwnPaymentsNeverJudged tail): refusal order SentError, then BooksBehindError, then SettlesError", () => {
    const { ledger } = periods(10, 100n);
    const behind = [sentOf(zap([{ first: rid(300), msat: 5n }]), 3, "settled")];
    mustBehind(() => plan(dueAll(10), behind, ledger), [rid(300)], []);
    mustBehind(() => plan([{ receipt: rid(500), period: 500 }], behind, ledger), [rid(300)], [], "before a due list not the ledger's");
    expect(() => plan(dueAll(10), [behind[0]!, behind[0]!], ledger)).toThrow(S.SentError);
    let e: unknown;
    try {
      plan(dueAll(10), [behind[0]!, behind[0]!], ledger);
    } catch (x) {
      e = x;
    }
    expect(e).not.toBeInstanceOf(S.BooksBehindError);
    // ln: the same order
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map([[0, 100n]]));
    g.ended = H;
    const lz: S.PayoutZap = { ...S.lnGuestPayout(GUEST, [{ offer: OF, start: 0, end: H, msat: 100n }]), id: id(0xe9), createdAt: 1, signer: ISSUER };
    const short: S.Sent = sentOf({ ...lz, amountMsat: 150n }, 7, "settled");
    mustBehind(() => S.planLnPeriods([{ offer: OF, start: 5 }], [short], GUEST, g, undefined, S.MAX_ZAP_MSAT), [], [hash(7)], "ln: before settles");
    expect(() => S.planLnPeriods([], [short, short], GUEST, g, undefined, S.MAX_ZAP_MSAT)).toThrow(S.SentError);
  });

  it("attack (Go TestSettlesOwnRangeNeverRejudged): a middle period not final, a range end owing nothing, a period owing more — never paid twice", () => {
    for (const [name, change] of [
      ["a middle period not final", (l: ReturnType<typeof periods>["l"]) => l.notFinal.add(12)],
      ["a range end owing nothing", (l: ReturnType<typeof periods>["l"]) => l.owed.set(29, 0n)],
      ["a period owing more", (l: ReturnType<typeof periods>["l"]) => l.owed.set(5, 41n)],
    ] as const) {
      const { l, ledger } = periods(30, 40n);
      const ss = plan(dueAll(30), [], ledger).tags;
      expect(ss.map((t) => t.msat)).toEqual([1200n]);
      const z = zap(ss);
      change(l);
      const [v] = S.judgePayouts([paidZap(z, 1)], ledger);
      expect([v!.error, v!.refused.length], `${name}: a reader still settles it`).toEqual([undefined, 1]);
      const open = dueAll(30).filter((d) => !l.notFinal.has(d.period) && l.owed.get(d.period)! > 0n);
      const p = plan(open, [sentOf(z, 1, "settled")], ledger);
      expect([p.tags, p.rest], `${name}: paid twice`).toEqual([[], []]);
    }
  });

  it("re-expected (Go TestOwnPaymentsNeverJudged): a settled tag a judge refuses already-paid, amount or not-final keeps its period out", () => {
    const { l, ledger } = periods(6, 100n);
    l.refs.set(id(0x2003), { offer: OF, pot: false, period: 3, final: false }); // a part of 3, not final
    const first = zap([one(1)]);
    for (const [why, z] of [
      ["already-paid", zap([one(1), one(2)])],
      ["amount", zap([one(2, 7n)])],
      ["short range over a paid period", zap([{ first: rid(1), msat: 150n, last: rid(2) }])],
    ] as const)
      expect(plan(dueAll(6), [sentOf(first, 1, "settled"), sentOf(z, 2, "settled")], ledger).tags, why).toEqual([0, 3, 4, 5].map((k) => one(k)));
    expect(plan(dueAll(6), [sentOf(zap([{ first: id(0x2003), msat: 100n }]), 3, "settled")], ledger).tags, "not-final part names its period").toEqual([0, 1, 2, 4, 5].map((k) => one(k)));
  });
});

describe("SNP-05 §Settling: each tag on its own, whatever the zap level (SNPS-0058; N2SF-29, N2FX2-3)", () => {
  it("attack (Go TestOwnZapOfANewerFormBlocks): >24 tags and no e tag still block; a later version's tag or a sum past the tags' refuses the plan (N2SF-32)", () => {
    const { ledger } = periods(30, 100n);
    const many: S.PayoutZap = { ...zap([one(4)]), amountMsat: 2500n, tags: [["payee", PAYEE], ["e", OF], ...Array.from({ length: 25 }, (_, k) => S.settlesTag(one(4 + k)))] };
    const noE: S.PayoutZap = { ...zap([one(29)]), tags: [["payee", PAYEE], S.settlesTag(one(29))] };
    for (const st of STATES) {
      const sent = [sentOf(zap([one(0), { first: rid(1), msat: 300n, last: rid(3) }]), 1, st), sentOf(many, 2, st), sentOf(noE, 3, st)];
      const p = plan(dueAll(30), sent, ledger);
      expect([p.tags, p.rest], st).toEqual([[], []]);
    }
    const base = zap([one(0), { first: rid(1), msat: 300n, last: rid(3) }]);
    const bonus: S.PayoutZap = { ...base, amountMsat: 450n, tags: [...base.tags, ["bonus", "50"]] };
    const b2 = zap([one(0)]);
    const settles2: S.PayoutZap = { ...b2, amountMsat: 300n, tags: [...b2.tags, ["settles2", rid(1), "200", rid(2)]] };
    const only2: S.PayoutZap = { ...b2, amountMsat: 300n, tags: [["payee", PAYEE], ["settles2", rid(0), "300", rid(2)]] };
    for (const [name, z] of [["bonus", bonus], ["settles2 beside settles", settles2], ["settles2 alone", only2]] as const) {
      const [v] = S.judgePayouts([paidZap(z, 1)], ledger);
      expect(v!.error !== undefined || v!.spans.length === 0, `${name}: a reader settles a zap whose sum is not its amount`).toBe(true);
      for (const st of STATES) mustBehind(() => plan(dueAll(30), [sentOf(z, 4, st), sentOf(noE, 3, st)], ledger), [], [hash(4)], `${name} ${st}`);
      expect(plan(dueAll(30), [sentOf(z, 4, "failed")], ledger).tags.length, `${name}: failed`).toBeGreaterThan(0);
    }
    expect(plan(dueAll(2), [sentOf({ ...bonus, signer: STRANGER }, 4, "settled")], ledger).tags.length, "another signer").toBe(2);
    // N2SF-34 (fix 4): a Sent without its signer is no wallet's list.
    expect(() => plan(dueAll(2), [sentOf({ ...bonus, signer: "" }, 4, "settled")], ledger), "no signer").toThrow(S.SentError);
    const otherPayee: S.PayoutZap = { ...bonus, tags: [["payee", STRANGER], ["e", OF], S.settlesTag(one(0))] };
    expect(plan(dueAll(2), [sentOf(otherPayee, 5, "settled")], ledger).tags.length, "another payee").toBe(2);
    const twoPayees: S.PayoutZap = { ...bonus, tags: [["payee", PAYEE], ["payee", PAYEE], ["e", OF], S.settlesTag(one(0))] };
    // N2SF-34 (fix 4): an own zap with two payee tags may have paid this payee: books-behind, never another payee's.
    mustBehind(() => plan(dueAll(2), [sentOf(twoPayees, 6, "settled")], ledger), [], [hash(6)], "two payee tags");
  });

  it("attack (ln:): a bonus tag or period2 refuses the plan naming the payment; a failed one reads nothing; its own good tag blocks its period", () => {
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map([[0, 100n], [H, 100n]]));
    g.ended = 2 * H;
    const p0: S.LnPeriod = { offer: OF, start: 0, end: H, msat: 100n };
    const lz: S.PayoutZap = { ...S.lnGuestPayout(GUEST, [p0]), id: id(0xe1), createdAt: 1, signer: ISSUER };
    const newer: S.PayoutZap = { ...lz, amountMsat: 150n, tags: [...lz.tags, ["bonus", "50"]] };
    expect(S.judgeLnPayouts([paidZap(newer, 1)], GUEST, g)[0]!.error).toBeInstanceOf(S.SettlesError);
    const period2: S.PayoutZap = { ...lz, tags: lz.tags.map((t) => (t[0] === "period" ? ["period2", ...t.slice(1)] : t)) };
    const due: S.LnDue[] = [{ offer: OF, start: 0 }, { offer: OF, start: H }];
    const planLn = (sent: S.Sent[]) => S.planLnPeriods(due, sent, GUEST, g, undefined, S.MAX_ZAP_MSAT);
    for (const z of [newer, period2]) for (const st of STATES) mustBehind(() => planLn([sentOf(z, 1, st)]), [], [hash(1)], st);
    expect(planLn([sentOf(newer, 1, "failed")]).periods.length).toBe(2);
    // a period tag without its msat is no longer in form for the books: the sum catches it
    const noMsat: S.PayoutZap = { ...lz, tags: lz.tags.map((t) => (t[0] === "period" ? t.slice(0, 4) : t)) };
    mustBehind(() => planLn([sentOf(noMsat, 2, "settled")]), [], [hash(2)], "no msat");
    const bad: S.PayoutZap = { ...lz, tags: [["payee", `ln:${GUEST}`], ["period", OF, "3600", "3600", "100"], ["period", "OFFER", "0", "3600", "100"], ["period", OF, "0"], ["period", OF, "0", String(2 ** 53), "100"]] };
    mustBehind(() => planLn([sentOf(bad, 3, "settled")]), [], [hash(3)], "tags not in form");
    expect(planLn([sentOf(lz, 4, "settled")]).periods.map((p) => p.start), "own good tag").toEqual([H]);
    // a settles tag beside a period tag adds no msat: the sum still adds up
    const mixed: S.PayoutZap = { ...lz, tags: [...lz.tags, ["settles", id(1), "1"]] };
    expect(planLn([sentOf(mixed, 5, "pending")]).periods.map((p) => p.start)).toEqual([H]);
  });

  it("fuzz (Go FuzzNamed, FuzzPlanSettlesBooks): any tags of the issuer's own zap — receipts lacking and a short sum refuse; else no period it names is planned; a stranger's blocks nothing", () => {
    let seed = 0x5eed;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let run = 0; run < 400; run++) {
      const { l, ledger } = periods(12, 10n);
      l.refs.set(rid(POT), { offer: OF, pot: true, period: 0, final: true });
      const tags: string[][] = [["payee", PAYEE]];
      const lacks = new Set<string>();
      let sum = 0n;
      const ref = (k: number) => {
        if (!l.refs.has(rid(k))) lacks.add(rid(k));
        return rid(k);
      };
      for (let i = 0, n = rnd(12); i < n; i++) {
        const b = rnd(256);
        switch (rnd(5)) {
          case 0:
            tags.push(["settles", ref(b % 64), "1"]);
            sum += 1n;
            break;
          case 1:
            tags.push(["settles", ref(b % 16), "1", ref(b >> 4)]);
            sum += 1n;
            break;
          case 2:
            tags.push(["e", b % 2 ? OF : OTHER]);
            break;
          case 3:
            tags.push(["settles2", rid(b % 64), "1"]);
            break;
          default:
            tags.push(["settles", rid(POT), String(b)]);
            sum += BigInt(b);
        }
      }
      // the amount: often the sum, else anything
      const amountMsat = rnd(2) ? sum : BigInt(rnd(1000));
      const z: S.PayoutZap = { id: id(run), createdAt: 1, signer: ISSUER, amountMsat, tags };
      const sent = [sentOf(z, run, run % 2 ? "settled" : "pending")];
      const short = sum !== amountMsat;
      if (lacks.size > 0 || short) {
        mustBehind(() => plan(dueAll(12), sent, ledger), [...lacks].sort(), short ? [hash(run)] : [], JSON.stringify(tags));
      } else {
        const namedPeriods = new Set<number>();
        for (const t of tags) {
          if (t[0] !== "settles") continue;
          const f = l.refs.get(t[1]!)!;
          const la = t.length > 3 ? l.refs.get(t[3]!)! : undefined;
          if (la && !f.pot && !la.pot) for (let p = Math.min(f.period, la.period); p <= Math.max(f.period, la.period); p++) namedPeriods.add(p);
          else for (const r of [f, la]) if (r && !r.pot) namedPeriods.add(r.period);
        }
        const p = plan(dueAll(12), sent, ledger);
        const planned = new Set<number>();
        for (const t of p.tags) {
          const a = l.refs.get(t.first)!.period;
          const b = t.last ? l.refs.get(t.last)!.period : a;
          for (let k = a; k <= b; k++) planned.add(k);
        }
        for (const d of p.rest) planned.add(d.period);
        for (let k = 0; k < 12; k++) expect(planned.has(k), `${JSON.stringify(tags)} ${k}`).toBe(!namedPeriods.has(k));
      }
      const stranger = plan(dueAll(12), [sentOf({ ...z, signer: STRANGER }, run, "settled")], ledger);
      expect(stranger.tags.length + stranger.rest.length, "a stranger's zap named something").toBe(12);
    }
  });
});

describe("SNP-05 §Settling: the pot is planned alone (SNPS-0061; N2SF-29)", () => {
  it("attack (Go TestPotIsPlannedAlone): a due list holding the pot and periods is refused, in either order", () => {
    const { l, ledger } = periods(26, 1n);
    l.refs.set(rid(POT), { offer: OF, pot: true, period: 0, final: true });
    l.pot = 445_000n;
    const ps = dueAll(26, 1);
    for (const [name, due] of [
      ["the pot first", [{ receipt: rid(POT), period: 0 }, ...ps]],
      ["the pot last", [...ps, { receipt: rid(POT), period: 26 }]],
      ["pot and one", [{ receipt: rid(POT), period: 0 }, { receipt: rid(1), period: 1 }]],
    ] as const)
      expect(() => plan(due, [], ledger), name).toThrow(S.SettlesError);
    expect(plan([{ receipt: rid(POT), period: 0 }], [], ledger).tags).toEqual([{ first: rid(POT), msat: 445_000n }]);
    expect(plan(ps, [], ledger).tags.map((t) => [t.first, t.last])).toEqual([[rid(1), rid(25)]]);
  });
});

describe("SNP-05 §Settling: a plain span merge at the bounds (Go TestDisjointAtTheBounds) and the books carry no settle time (N2FX2-2)", () => {
  it("spans touching 2^53 − 1 merge: the periods they name stay out, the others are planned; another offer stays open", () => {
    const top = Number.MAX_SAFE_INTEGER;
    const { l, ledger } = periods(0, 1n);
    const ps = [0, 1, 3, 7, top - 1, top];
    const ref = (p: number) => id(0x9000 + ps.indexOf(p));
    for (const p of ps) l.refs.set(ref(p), { offer: OF, pot: false, period: p, final: true });
    for (const p of ps) l.owed.set(p, 1n);
    l.refs.set(id(0x8000), { offer: OTHER, pot: false, period: 0, final: true });
    const sent = [sentOf(zap([{ first: ref(3), msat: 2n, last: ref(7) }]), 1, "settled"), sentOf(zap([{ first: ref(top - 1), msat: 2n, last: ref(top) }]), 2, "settled"), sentOf(zap([{ first: ref(top), msat: 1n }]), 3, "pending")];
    const due = [0, 1, 3, 7, top - 1, top].map((p) => ({ receipt: ref(p), period: p }));
    expect(plan(due, sent, ledger).tags).toEqual([{ first: ref(0), msat: 1n }, { first: ref(1), msat: 1n }]);
    expect(plan([{ receipt: id(0x8000), period: 0 }], sent, ledger).tags.length).toBe(1);
  });

  it("Sent has no settledAt: the CLI and the API ignore one; a settle-time refusal is gone", () => {
    const { ledger } = periods(3, 1n);
    const z = zap([one(0, 1n)]);
    const withTime = { ...sentOf(z, 1, "settled"), settledAt: 2 ** 60 } as S.Sent;
    expect(plan(dueAll(3), [withTime], ledger).tags.length).toBe(2);
  });
});
