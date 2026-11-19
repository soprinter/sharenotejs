// N2 SDK fix 2, JS side (go-sharenote n2/sdk-fix2 37e6164: snp05/n2sf_fix2_test.go): the issuer's settles books
// never judge its own payments (SNPS-0057; N2SF-29, N2FX2-1), each tag is read on its own whatever the zap level
// (SNPS-0058; N2FX2-3), the pot is planned alone (SNPS-0061) and the books carry no settle time (N2FX2-2). The vectors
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

describe("SNP-05 §Settling: the settles books never judge the issuer's own payments (SNPS-0057; N2SF-29, N2FX2-1)", () => {
  it("attack (Go TestSettlesLedgerBehindItsReceipts): a ledger behind the issuer's own receipts keeps the whole offer out", () => {
    const { l, ledger } = periods(40, 100n);
    const ss = plan(dueAll(40), [], ledger).tags;
    expect(ss.map((t) => [t.first, t.last, t.msat])).toEqual([[rid(0), rid(39), 4000n]]);
    for (const st of STATES) {
      const sent = [sentOf(zap(ss), 1, st)];
      const asPaid = plan(dueAll(40), sent, ledger);
      expect([asPaid.tags, asPaid.rest], st).toEqual([[], []]);
      const behind = periods(30, 100n).ledger;
      const p = plan(dueAll(30), sent, behind);
      expect([p.tags, p.rest], `${st}: ledger behind — paid twice`).toEqual([[], []]);
      const ahead = periods(41, 100n).ledger; // caught up, period 40 final: only it is planned
      expect(plan(dueAll(41), sent, ahead).tags, st).toEqual([one(40)]);
    }
    // the ledger never learns the receipt: the offer stays out, and another offer's periods are planned as ever
    l.refs.set(rid(90), { offer: OTHER, pot: false, period: 0, final: true });
    const gone = zap([{ first: rid(1000), msat: 100n }]);
    expect(plan([{ receipt: rid(90), period: 0 }], [sentOf(gone, 2, "settled")], ledger).tags).toEqual([{ first: rid(90), msat: 100n }]);
    expect(plan(dueAll(3), [sentOf(gone, 2, "settled")], ledger).tags).toEqual([]);
    expect(plan(dueAll(3), [sentOf(gone, 2, "failed")], ledger).tags.length).toBe(3);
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
  it("attack (Go TestOwnZapOfANewerFormBlocks): a future tag, a sum past the tags', 25 tags, no e tag — every tag in form still blocks", () => {
    const { ledger } = periods(30, 100n);
    const z: S.PayoutZap = { ...zap([one(0), { first: rid(1), msat: 300n, last: rid(3) }]), amountMsat: 450n };
    (z.tags as string[][]).push(["bonus", "50"]);
    expect(S.judgePayouts([paidZap(z, 1)], ledger)[0]!.error).toBeInstanceOf(S.SettlesError);
    const many: S.PayoutZap = { ...zap([one(4)]), tags: [["payee", PAYEE], ["e", OF], ...Array.from({ length: 25 }, (_, k) => S.settlesTag(one(4 + k)))] };
    const noE: S.PayoutZap = { ...zap([one(29)]), tags: [["payee", PAYEE], S.settlesTag(one(29))] };
    for (const st of STATES) {
      const p = plan(dueAll(30), [sentOf(z, 1, st), sentOf(many, 2, st), sentOf(noE, 3, st)], ledger);
      expect([p.tags, p.rest], st).toEqual([[], []]);
    }
    for (const signer of [STRANGER, ""]) expect(plan(dueAll(2), [sentOf({ ...zap([one(0)]), signer }, 4, "settled")], ledger).tags.length, "another signer").toBe(2);
    const otherPayee: S.PayoutZap = { ...zap([one(0)]), tags: [["payee", STRANGER], ["e", OF], S.settlesTag(one(0))] };
    expect(plan(dueAll(2), [sentOf(otherPayee, 5, "settled")], ledger).tags.length, "another payee").toBe(2);
    const twoPayees: S.PayoutZap = { ...zap([one(0)]), tags: [["payee", PAYEE], ["payee", PAYEE], ["e", OF], S.settlesTag(one(0))] };
    expect(plan(dueAll(2), [sentOf(twoPayees, 6, "settled")], ledger).tags.length, "two payee tags").toBe(2);
  });

  it("attack (ln:): a period tag beside a future tag at a sum past the tags' blocks its period; a failed one or a tag not in form names nothing", () => {
    const g = gridLnLedger(OF, ISSUER, 0, H, new Map([[0, 100n], [H, 100n]]));
    g.ended = 2 * H;
    const p0: S.LnPeriod = { offer: OF, start: 0, end: H, msat: 100n };
    const lz: S.PayoutZap = { ...S.lnGuestPayout(GUEST, [p0]), id: id(0xe1), createdAt: 1, signer: ISSUER };
    const newer: S.PayoutZap = { ...lz, amountMsat: 150n, tags: [...lz.tags, ["bonus", "50"]] };
    expect(S.judgeLnPayouts([paidZap(newer, 1)], GUEST, g)[0]!.error).toBeInstanceOf(S.SettlesError);
    const due: S.LnDue[] = [{ offer: OF, start: 0 }, { offer: OF, start: H }];
    for (const st of STATES) expect(S.planLnPeriods(due, [sentOf(newer, 1, st)], GUEST, g, undefined, S.MAX_ZAP_MSAT).periods.map((p) => p.start), st).toEqual([H]);
    expect(S.planLnPeriods(due, [sentOf(newer, 1, "failed")], GUEST, g, undefined, S.MAX_ZAP_MSAT).periods.length).toBe(2);
    const bad: S.PayoutZap = { ...lz, tags: [["payee", `ln:${GUEST}`], ["period", OF, "3600", "3600", "100"], ["period", "OFFER", "0", "3600", "100"], ["period", OF, "0"], ["period", OF, "0", String(2 ** 53)]] };
    expect(S.planLnPeriods(due, [sentOf(bad, 2, "settled")], GUEST, g, undefined, S.MAX_ZAP_MSAT).periods.length, "tags not in form").toBe(2);
    // a settles tag beside a period tag: the period tag still names its period (each on its own)
    const mixed: S.PayoutZap = { ...lz, tags: [...lz.tags, ["settles", id(1), "1"]] };
    expect(S.planLnPeriods(due, [sentOf(mixed, 3, "pending")], GUEST, g, undefined, S.MAX_ZAP_MSAT).periods.map((p) => p.start)).toEqual([H]);
  });

  it("fuzz (Go FuzzNamed, FuzzPlanSettlesBooks): any tags of the issuer's own zap — no period it names is planned, a stranger's blocks nothing", () => {
    let seed = 0x5eed;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let run = 0; run < 400; run++) {
      const { l, ledger } = periods(12, 10n);
      l.refs.set(rid(POT), { offer: OF, pot: true, period: 0, final: true });
      const tags: string[][] = [["payee", PAYEE]];
      for (let i = 0, n = rnd(12); i < n; i++) {
        const b = rnd(256);
        switch (rnd(4)) {
          case 0:
            tags.push(["settles", rid(b % 64), "1"]);
            break;
          case 1:
            tags.push(["settles", rid(b % 16), "1", rid(b >> 4)]);
            break;
          case 2:
            tags.push(["e", b % 2 ? OF : OTHER]);
            break;
          default:
            tags.push(["settles", rid(POT), String(b)]);
        }
      }
      const z: S.PayoutZap = { id: id(run), createdAt: 1, signer: ISSUER, amountMsat: BigInt(rnd(1000)), tags };
      const behind = tags.some((t) => t[0] === "settles" && (!l.refs.has(t[1]!) || (t.length > 3 && !l.refs.has(t[3]!))));
      const namedPeriods = new Set<number>();
      for (const t of tags) {
        if (t[0] !== "settles") continue;
        const f = l.refs.get(t[1]!);
        const la = t.length > 3 ? l.refs.get(t[3]!) : undefined;
        if (f && la && !f.pot && !la.pot) for (let p = Math.min(f.period, la.period); p <= Math.max(f.period, la.period); p++) namedPeriods.add(p);
        else for (const r of [f, la]) if (r && !r.pot) namedPeriods.add(r.period);
      }
      const p = plan(dueAll(12), [sentOf(z, run, run % 2 ? "settled" : "pending")], ledger);
      const planned = [...p.tags.flatMap((t) => (t.last ? [t.first, t.last] : [t.first])), ...p.rest.map((d) => d.receipt)];
      const offerNamed = behind && tags.some((t) => (t[0] === "e" && t[1] === OF) || (t[0] === "settles" && l.refs.has(t[1]!)) || (t.length > 3 && l.refs.has(t[3]!)));
      for (let k = 0; k < 12; k++) {
        const isPlanned = planned.includes(rid(k)) || p.tags.some((t) => t.last && t.first <= rid(k) && t.last >= rid(k));
        if (namedPeriods.has(k) || offerNamed) expect(isPlanned, `${JSON.stringify(tags)} ${k}`).toBe(false);
        else expect(isPlanned, `${JSON.stringify(tags)} ${k}`).toBe(true);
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

describe("SNP-05 §Settling: a whole offer blocks every period (Go TestDisjointWholeOffer) and the books carry no settle time (N2FX2-2)", () => {
  it("a ledger behind keeps periods at 2^53 − 1 out beside spans that touch it; another offer stays open", () => {
    const top = Number.MAX_SAFE_INTEGER;
    const { l, ledger } = periods(0, 1n);
    const ps = [0, 1, 3, 7, top - 1, top];
    const ref = (p: number) => id(0x9000 + ps.indexOf(p));
    for (const p of ps) l.refs.set(ref(p), { offer: OF, pot: false, period: p, final: true });
    for (const p of ps) l.owed.set(p, 1n);
    l.refs.set(id(0x8000), { offer: OTHER, pot: false, period: 0, final: true });
    const z = zap([{ first: ref(3), msat: 1n, last: ref(7) }, { first: id(0x7777), msat: 1n }]);
    const due = [0, 1, top - 1, top].map((p) => ({ receipt: ref(p), period: p }));
    expect(plan(due, [sentOf(z, 1, "settled")], ledger).tags).toEqual([]);
    expect(plan([{ receipt: id(0x8000), period: 0 }], [sentOf(z, 1, "settled")], ledger).tags.length).toBe(1);
  });

  it("Sent has no settledAt: the CLI and the API ignore one; a settle-time refusal is gone", () => {
    const { ledger } = periods(3, 1n);
    const z = zap([one(0, 1n)]);
    const withTime = { ...sentOf(z, 1, "settled"), settledAt: 2 ** 60 } as S.Sent;
    expect(plan(dueAll(3), [withTime], ledger).tags.length).toBe(2);
  });
});
