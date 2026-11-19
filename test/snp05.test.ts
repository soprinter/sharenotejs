// SNP-05 through the TypeScript API: pot receipts and their audit, per_note parts and the period audit, zaps
// (canonical serialization, invoice and received checks), settles and payout checks — each P3 case of
// snp05.json read with the library (the parity CLI test reads them through the CLI), plus attack and property
// cases.
import fc from "fast-check";
import { sha256 } from "@noble/hashes/sha2.js";
import { fromHex, toHex } from "../src/bytes.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type NostrEvent, readEvent, signEvent } from "../src/nostr.js";
import { type OfferEvent, contributions, validateOffer } from "../src/snp04/index.js";
import * as S from "../src/snp05/index.js";
import { FIXTURES, NOW, SK, dueLedger, vector, pk, sk } from "./helpers.js";
// @ts-expect-error -- a plain .mjs script without types
import { receiptTexts } from "../scripts/vectors-cli-p3.mjs";

const P = vector("snp05.json");
// a zap_receipt case's receipt as its text (P3R13-ATT-01): read by the strict SNP-01 reader, as a relay delivers it
const RECEIPT_TEXTS: (string | undefined)[] = receiptTexts(readFileSync(join(FIXTURES, "snp05.json"), "utf8"));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const cases = (kind: string): any[] => P.cases.filter((c: { kind: string }) => c.kind === kind);
const mustOffer = (e: unknown): OfferEvent => {
  const r = validateOffer(e);
  if (!r.ok) throw new Error(r.rule);
  return r.offer;
};
const receipt = (e: unknown, o: OfferEvent): S.Receipt => {
  const r = S.parseReceipt(e, o);
  if (!r.ok) throw new Error(r.reason);
  return r.receipt;
};
const potFound = (found: { record: string; shown: number | null }[]) => found.map((f) => (f.shown === null ? { record: fromHex(f.record) } : { record: fromHex(f.record), shown: f.shown }));

const base = cases("pot_audit")[0];
const potOffer = mustOffer(base.offer);
const full: NostrEvent = base.receipt;
const records = potFound(base.found).map((f) => f.record);
const resign = (tags: string[][], content = "", key: bigint = SK.ISSUER, kind = S.KIND_RECEIPT) => signEvent({ kind, created_at: NOW, tags, content }, sk(key));

describe("snp05 pot receipts (snp05.json)", () => {
  it.each(cases("receipt"))("$case", (c) => {
    expect(!S.parseReceipt(c.receipt, mustOffer(c.offer)).ok).toBe(c.expect.malformed);
  });

  it.each(cases("pot_audit"))("$case", (c) => {
    const o = mustOffer(c.offer);
    const r = receipt(c.receipt, o);
    expect(S.cutoff(o, r)).toBe(c.expect.cutoff);
    const a = S.audit({ offer: o, receipt: r, records: potFound(c.found) });
    expect(S.findingKinds(a)).toEqual(c.expect.findings);
    expect(a.provablyFalse).toBe(c.expect.findings.some((k: string) => k.startsWith("provably false")));
  });

  it.each(cases("pot_pair"))("$case", (c) => {
    const o = mustOffer(c.offer);
    const [a, b] = c.pair.map((e: unknown) => receipt(e, o)) as [S.Receipt, S.Receipt];
    expect(S.equivocates(a, b, o)).toBe(c.expect.equivocates);
    expect(S.equivocates(b, a, o)).toBe(c.expect.equivocates);
    const cut = S.latestCutoff(o, [a, b]);
    expect(cut).toBe(c.expect.cutoff);
    expect([a, b].map((r) => S.findingKinds(S.audit({ offer: o, receipt: r, records: potFound(c.found), cutoff: cut })))).toEqual(c.expect.findings);
  });

  it("the receipt template reproduces the issuer's counted-all receipt (closed before pay)", () => {
    const t = S.receiptTemplate(potOffer, contributions(potOffer, records), full.created_at);
    expect(signEvent(t, sk(SK.ISSUER)).id).toBe(full.id);
    const withClosed = S.receiptTemplate(potOffer, contributions(potOffer, records), NOW, NOW - 1);
    expect(withClosed.tags[2]).toEqual(["closed", String(NOW - 1)]);
    expect(S.receiptsFilter(potOffer.event.pubkey, potOffer.event.id)).toEqual({ kinds: [1727], authors: [potOffer.event.pubkey], "#e": [potOffer.event.id] });
  });

  it.each<[string, () => unknown, S.MalformedReason]>([
    ["bad signature", () => ({ ...full, sig: "00".repeat(64) }), "signature"],
    ["wrong kind", () => resign(full.tags, "", SK.ISSUER, 1), "kind"],
    ["not the issuer", () => resign(full.tags, "", SK.MALLORY), "issuer"],
    ["content", () => resign(full.tags, "hi"), "content"],
    ["e missing", () => resign(full.tags.filter((t) => t[0] !== "e")), "e"],
    ["e twice", () => resign([...full.tags, ["e", potOffer.event.id]]), "e"],
    ["a part's tag on a pot receipt (case confusion)", () => resign([...full.tags, ["part", "1"]]), "case"],
    ["a period tag on a pot receipt", () => resign([...full.tags, ["period", "1", "2"]]), "case"],
    ["final on a pot receipt", () => resign([...full.tags, ["final"]]), "case"],
    ["reward twice", () => resign([...full.tags, ["reward", "1000", "sat"]]), "reward"],
    ["n past 700", () => resign([...full.tags, ...Array.from({ length: 701 }, (_, i) => ["n", `sha256d:${i.toString(16).padStart(64, "0")}`])]), "n"],
  ])("malformed: %s (%s)", (_n, make, reason) => {
    expect(S.parseReceipt(make(), potOffer)).toEqual({ ok: false, reason });
  });

  it("an offer without pricing has no receipts", () => {
    const noPricing = mustOffer(signEvent({ kind: 1726, created_at: NOW, tags: [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]], content: "" }, sk(SK.ISSUER)));
    expect(S.parseReceipt(full, noPricing)).toEqual({ ok: false, reason: "offer" });
    expect(() => S.receiptTemplate(noPricing, new Map(), NOW)).toThrow(TypeError);
  });

  it("equivocation compares sets: reordering tags is not equivocation; the same event never is", () => {
    const a = receipt(full, potOffer);
    const reversed = signEvent({ kind: S.KIND_RECEIPT, created_at: full.created_at, tags: [...full.tags].reverse(), content: "" }, sk(SK.ISSUER));
    expect(S.equivocates(a, receipt(reversed, potOffer), potOffer)).toBe(false);
    expect(S.equivocates(a, receipt(resign([...full.tags].reverse()), potOffer), potOffer)).toBe(full.created_at !== NOW); // another cutoff
    expect(S.equivocates(a, a, potOffer)).toBe(false);
  });

  it("property: expected amounts add up to the reward", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: 1n << 80n }), (R) => {
        const r = { ...receipt(full, potOffer), reward: { amount: R, unit: "sat" } };
        expect(S.expectedAmounts(r)!.reduce((x, y) => x + y, 0n)).toBe(R);
      }),
    );
  });

  it("fuzz: parseReceipt never throws on arbitrary tags", () => {
    const val = fc.oneof(
      fc.constantFrom("e", "reward", "pay", "n", "period", "part", "final", "cap_applied", potOffer.event.id, "1000", "sat", pk(SK.ALICE), "ab".repeat(32), `sha256d:${"ab".repeat(32)}`),
      fc.string({ maxLength: 5 }),
    );
    fc.assert(
      fc.property(fc.array(fc.array(val, { minLength: 1, maxLength: 5 }), { maxLength: 8 }), (tags) => {
        const r = S.parseReceipt(resign(tags), potOffer);
        if (r.ok) expect(r.receipt.pay.length).toBeGreaterThan(0);
      }),
      { numRuns: 150 },
    );
  });
});

describe("snp05 per_note parts (snp05.json)", () => {
  it.each(cases("part"))("$case", (c) => {
    expect(!S.parseReceipt(c.receipt, mustOffer(c.offer)).ok).toBe(c.expect.malformed);
  });

  it.each(cases("audit_period"))("$case", (c) => {
    const o = mustOffer(c.offer);
    const parts = c.parts.map((e: unknown) => receipt(e, o));
    const found = c.found.map((f: { record: string; created_at: number | null; minted: boolean }) => ({ record: fromHex(f.record), ...(f.created_at === null ? {} : { createdAt: f.created_at }), minted: f.minted }));
    expect(S.auditPeriod(o, parts, found).map(S.reportKinds)).toEqual(c.expect.findings);
  });

  it.each(cases("equivocation"))("$case", (c) => {
    const o = mustOffer(c.offer);
    const [a, b] = c.pair.map((e: unknown) => receipt(e, o)) as [S.Receipt, S.Receipt];
    expect(S.equivocates(a, b, o)).toBe(c.expect.equivocates);
    expect(S.equivocates(b, a, o)).toBe(c.expect.equivocates);
  });

  it("partTemplate builds the vector's part 1, and refuses what is out of range", () => {
    const c = cases("audit_period")[0];
    const o = mustOffer(c.offer);
    const p1 = receipt(c.parts[0], o);
    const notes = p1.notes.map((k) => {
      const f = c.found.find((x: { record: string }) => {
        const n = S.listedNote(fromHex(x.record), 0);
        return n?.key === k;
      });
      return S.listedNote(fromHex(f.record), f.created_at)!;
    });
    const built = S.partTemplate(o, p1.period!.index, 1, p1.final, 0n, [...notes].reverse(), p1.event.created_at);
    expect(signEvent(built.template, sk(SK.ISSUER)).id).toBe(p1.event.id);
    expect(() => S.partTemplate(o, p1.period!.index, 0, false, 0n, notes, NOW)).toThrow(RangeError);
    expect(() => S.partTemplate(o, p1.period!.index, 1, false, 0n, [...notes, notes[0]!], NOW)).toThrow(RangeError); // listed twice
    expect(() => S.partTemplate(o, p1.period!.index, 1, false, 0n, [{ ...notes[0]!, createdAt: p1.period!.end }], NOW)).toThrow(RangeError); // outside
    expect(() => S.partTemplate(potOffer, 0, 1, false, 0n, notes, NOW)).toThrow(TypeError); // a pot offer has no parts
  });
});

describe("snp05 zaps (snp05.json)", () => {
  it.each(cases("canonical"))("canonical: $case", (c) => {
    const s = S.canonicalZapRequest(c.event);
    expect(s ?? null).toBe(c.expect.serialization);
    expect(S.descriptionHash(c.event) ?? null).toBe(c.expect.description_hash);
    if (s !== undefined) expect(toHex(sha256(new TextEncoder().encode(s)))).toBe(c.expect.description_hash);
  });

  it.each(cases("zap_request"))("zap request: $case", (c) => {
    const r = S.parseZapRequest(c.event);
    expect({ valid: r.ok, error: r.ok ? null : r.reason }).toEqual(c.expect);
  });

  it.each(cases("lnurl_callback"))("LNURL callback: $case", (c) => {
    expect({ usable: S.isUsableCallback(c.callback) }).toEqual(c.expect);
  });

  it.each(cases("check_invoice"))("$case", (c) => {
    const server = { minSendable: BigInt(c.server.min_sendable || 0), maxSendable: BigInt(c.server.max_sendable || 0), allowsNostr: c.server.allows_nostr, nostrPubkey: c.server.nostr_pubkey };
    const inv = { descriptionHash: c.invoice.description_hash, network: c.invoice.network, paymentHash: c.invoice.payment_hash ?? "", ...(c.invoice.amount === null ? {} : { amountMsat: BigInt(c.invoice.amount) }) };
    const check = c.payout ? S.checkPayoutInvoice : S.checkInvoice; // P3F11-4: "payout": true
    const err = check(c.zap_request, server, inv, c.network, (h) => (c.tried ?? []).includes(h));
    expect({ pay: err === undefined, error: err ?? null }).toEqual(c.expect);
  });

  const zr = cases("check_invoice")[0].zap_request as NostrEvent;
  const hash = S.descriptionHash(zr)!;

  it("attack: key order, whitespace and escaping on a relay never change the serialization", () => {
    const reordered = JSON.parse(JSON.stringify({ sig: zr.sig, content: zr.content, tags: zr.tags, kind: zr.kind, created_at: zr.created_at, pubkey: zr.pubkey, id: zr.id }));
    expect(S.descriptionHash(reordered)).toBe(hash);
    expect(S.canonicalZapRequest({ ...zr, content: "a\u0001b" })).toBeUndefined(); // a control without a NIP-01 escape
    expect(S.canonicalZapRequest({ ...zr, content: "\ud800" })).toBeUndefined(); // not valid Unicode
    expect(S.canonicalZapRequest({ ...zr, content: "\n\t\"\\é" })).toContain('"content":"\\n\\t\\"\\\\é"');
  });

  it("attack: a received payment counts only with the request's exact amount and description hash; a forged request never", () => {
    const amount = S.parseZapRequest(zr).ok ? (S.parseZapRequest(zr) as { zap: S.ZapRequest }).zap.amountMsat : 0n;
    const settled = { paymentHash: "ab".repeat(32), amountMsat: amount, receivedMsat: amount, descriptionHash: hash, settledAt: NOW };
    expect(S.received(zr, settled)).toMatchObject({ ok: true, excessMsat: 0n });
    // P3R2-MON-05: an overpaid invoice counts at the amount, the excess returned for refund; less, or none, never
    expect(S.received(zr, { ...settled, receivedMsat: amount + 7n })).toMatchObject({ ok: true, excessMsat: 7n });
    for (const receivedMsat of [amount - 1n, 0n, undefined, Number(amount)])
      expect(S.received(zr, { ...settled, receivedMsat } as unknown as S.Settled), String(receivedMsat)).toEqual({ ok: false, reason: "received amount missing or below the invoice amount" });
    expect(S.received(zr, { ...settled, amountMsat: settled.amountMsat + 1n })).toEqual({ ok: false, reason: "invoice amount is not the zap request's amount" });
    expect(S.received(zr, { ...settled, descriptionHash: "00".repeat(32) })).toEqual({ ok: false, reason: "invoice description hash is not the SHA-256 of the canonical serialization" });
    expect(S.received({ ...zr, content: "tampered" }, settled).ok).toBe(false);
    expect(S.received({ ...zr, tags: [...zr.tags, ["amount", "1"]] }, settled).ok).toBe(false);
  });

  it("attack: a settled payment without its payment hash (absent, zero, short, upper case) never counts", () => {
    const amountMsat = (S.parseZapRequest(zr) as { zap: S.ZapRequest }).zap.amountMsat;
    const base = { amountMsat, receivedMsat: amountMsat, descriptionHash: hash, settledAt: NOW };
    for (const paymentHash of ["", "00".repeat(32), "ab".repeat(31), "AB".repeat(32), "ab".repeat(33), "zz".repeat(32)])
      expect(S.received(zr, { ...base, paymentHash }), paymentHash).toEqual({ ok: false, reason: "a settled payment without its payment hash" });
    expect(S.received(zr, { ...base, paymentHash: `${"00".repeat(31)}01` }).ok).toBe(true);
  });

  it("zap relays: the payee's then at most 8 of the payer's, deduplicated, each wss", () => {
    const payee = ["wss://a.example"];
    const payer = Array.from({ length: 8 }, (_, i) => `wss://p${i}.example`);
    expect(S.zapRelays(payee, [...payer, "wss://a.example"])).toEqual([...payee, ...payer]);
    expect(S.zapRelays(payee, [...payer, "wss://p9.example"])).toBeUndefined();
    expect(S.zapRelays(payee, ["https://x.example"])).toBeUndefined();
    expect(S.zapRelays(Array.from({ length: 9 }, (_, i) => `wss://x${i}.example`), [])).toBeUndefined();
  });

  it("a built zap request reads back", () => {
    const z: S.ZapRequest = { payee: pk(SK.ALICE), amountMsat: 21_000n, relays: ["wss://r.example"], tags: [["e", "ab".repeat(32)]], content: "", createdAt: NOW };
    const e = signEvent(S.zapRequestTemplate(z), sk(SK.BOB));
    const r = S.parseZapRequest(e);
    expect(r).toEqual({ ok: true, zap: { ...z, signer: pk(SK.BOB), id: e.id } }); // the signer read, for the payout checks
  });

  it("property: an amount past 2^53 stays exact (bigint), never a float; past 20 digits it is refused by length (P3F11-1)", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 1n << 53n, max: 1n << 200n }), (a) => {
        const e = signEvent(S.zapRequestTemplate({ payee: pk(SK.ALICE), amountMsat: a, relays: ["wss://r.example"], tags: [], content: "", createdAt: NOW }), sk(SK.BOB));
        const r = S.parseZapRequest(e);
        if (a.toString().length <= 20) expect(r.ok && r.zap.amountMsat).toBe(a);
        else expect(r).toEqual({ ok: false, reason: "not exactly one amount, a positive number of msat at most 922337203685477580" });
      }),
      { numRuns: 25 },
    );
  });
});

describe("snp05 settles (snp05.json)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  type Case = any;
  const serverKey = (c: Case) => (k: string) => (c.server_keys ?? []).includes(k);
  const ledgerOf = (c: Case): S.Ledger => ({
    issuer: () => c.issuer ?? "",
    serverKey: serverKey(c),
    payee: () => c.payee ?? "",
    allFinal: (s) => !(c.not_final ?? []).some((p: number) => p >= s.from && p <= s.to),
    receipt: (id) => (Object.hasOwn(c.receipts ?? {}, id) ? c.receipts[id] : undefined),
    owed: (s) => (s.pot ? BigInt(c.pot_owed || 0) : Object.entries(c.period_owed ?? {}).reduce((sum, [k, v]) => (Number(k) >= s.from && Number(k) <= s.to ? sum + BigInt(v as string) : sum), 0n)),
  });
  const lnLedgerOf = (c: Case): S.LnLedger => ({
    issuer: () => c.issuer ?? "",
    serverKey: serverKey(c),
    // ln_owed: the ended periods [offer, start, end, msat], consecutive, the last ended last (N2SF-17)
    owed: (offer, start, end) => {
      let [sum, at, inside] = [0n, start, false];
      for (const o of (c.ln_owed ?? []) as unknown[][]) {
        if (o.length !== 4 || o[0] !== offer) continue;
        const [s, e] = [Number(o[1]), Number(o[2])];
        if (!inside && s !== start) continue;
        if (s !== at || e > end) return undefined;
        inside = true;
        sum += BigInt(o[3] as string);
        if ((at = e) === end) return sum;
      }
      return undefined;
    },
    // the end of the ln_owed period starting at start (N2SF-25)
    periodEnd: (offer, start) => {
      const o = ((c.ln_owed ?? []) as unknown[][]).find((o) => o.length === 4 && o[0] === offer && Number(o[1]) === start);
      return o ? Number(o[2]) : undefined;
    },
  });
  type Zap = { id: string; created_at: number; signer: string; p: string; amount: string; tags: string[][] };
  const zapOf = (z: Zap): S.PayoutZap => ({ id: z.id, createdAt: z.created_at, signer: z.signer, payee: z.p, amountMsat: BigInt(z.amount), tags: z.tags });
  // the issuer's own wallet payments (P3F8-1)
  const sentOf = (c: Case): S.Sent[] =>
    (c.sent ?? []).map((s: Zap & { payment_hash: string; state: S.SentState }) => ({ zap: zapOf(s), paymentHash: s.payment_hash, state: s.state }));
  // each payment with its zap receipt, which places it in the judging order (P3F7-4) and counts it (P3F8-2)
  const zapsOf = (c: Case): S.PaidZap[] =>
    c.zaps.map((z: Zap & { payment_hash: string; receipt_id: string; receipt_pubkey: string; receipt_created_at: number }) => ({
      zap: zapOf(z),
      paymentHash: z.payment_hash,
      receiptId: z.receipt_id,
      receiptPubkey: z.receipt_pubkey,
      receiptCreatedAt: z.receipt_created_at,
    }));
  const receiptOf = (v: { error?: Error }) => (v.error instanceof S.ReceiptError ? v.error.reason : null);

  // a planner's refusal of its input (P3F9-5): books not a wallet's, books the ledger cannot read (N2SF-32), or a due list not the ledger's; nothing owed is no error
  const planError = (e: unknown) => {
    if (e instanceof S.SentError) return { error: "sent" };
    if (e instanceof S.BooksBehindError) return { error: "books-behind", receipts: e.receipts, payments: e.payments };
    if (e instanceof S.SettlesError) return { error: "settles" };
    throw e;
  };

  // a server bound (N2SF-1/4): a decimal, or absent
  const bound = (s: string | undefined) => (s === undefined ? undefined : BigInt(s));

  it.each(cases("plan_settles"))("$case", (c) => {
    let out: unknown;
    try {
      const p = S.planSettles(c.owed, sentOf(c), ledgerOf(c), bound(c.min_sendable), bound(c.max_sendable));
      out = { tags: p.tags.map(S.settlesTag), rest: p.rest.map((d) => d.period), held: p.held.map((d) => d.period), carried: p.carried.map((d) => d.period) };
    } catch (e) {
      out = planError(e);
    }
    expect(out).toEqual(c.expect);
  });

  it.each(cases("plan_ln_periods"))("$case", (c) => {
    const due = c.ln_due.map((d: string[]) => ({ offer: d[0]!, start: Number(d[1]) })); // [offer, start]: the end and the msat are the ledger's (N2SF-25)
    const list = (xs: S.LnPeriod[]) => xs.map((p) => [p.offer, p.start, p.end, p.msat.toString()]);
    let out: unknown;
    try {
      const p = S.planLnPeriods(due, sentOf(c), c.guest, lnLedgerOf(c), bound(c.min_sendable), bound(c.max_sendable));
      out = { periods: list(p.periods), rest: list(p.rest), held: list(p.held), carried: list(p.carried) };
    } catch (e) {
      out = planError(e);
    }
    expect(out).toEqual(c.expect);
  });

  it.each(cases("zap_receipt"))("$case", (c) => {
    const t = readEvent(RECEIPT_TEXTS[P.cases.indexOf(c)]!);
    const r = t.ok ? S.readZapReceipt(t.event) : ({ ok: false, reason: "receipt-invalid" } as const);
    const z = r.ok ? r.paid.zap : undefined;
    const out = r.ok
      ? { paid: { id: z!.id, created_at: z!.createdAt, signer: z!.signer, p: z!.payee, amount: z!.amountMsat.toString(), tags: z!.tags, payment_hash: r.paid.paymentHash, receipt_id: r.paid.receiptId, receipt_pubkey: r.paid.receiptPubkey, receipt_created_at: r.paid.receiptCreatedAt }, error: null }
      : { paid: null, error: r.reason };
    expect(out).toEqual(c.expect);
  });

  it.each(cases("judge_payouts"))("$case", (c) => {
    // verdicts in the payment order (receipt created_at, receipt id), whatever order the file lists the zaps in (P3F7-4)
    const vs = S.judgePayouts(zapsOf(c), ledgerOf(c));
    const out = {
      verdicts: vs.map((v) => ({ id: v.paid.zap.id, receipt_id: v.paid.receiptId, receipt: receiptOf(v), ok: !v.error, spans: v.error ? null : v.spans.map((s) => [s.pot, s.from, s.to]), refused: v.error ? null : v.refused.map((r) => [r.index, r.reason]), paid_msat: v.paidMsat.toString() })),
      paid_msat: vs.reduce((sum, v) => sum + v.paidMsat, 0n).toString(),
    };
    expect(out).toEqual(c.expect);
  });

  it.each(cases("judge_ln_payouts"))("$case", (c) => {
    const vs = S.judgeLnPayouts(zapsOf(c), c.guest, lnLedgerOf(c));
    const out = {
      verdicts: vs.map((v) => ({ id: v.paid.zap.id, receipt_id: v.paid.receiptId, receipt: receiptOf(v), ok: !v.error, periods: v.error ? null : v.periods.map((p) => [p.offer, p.start, p.end, p.msat.toString()]), refused: v.error ? null : v.refused.map((r) => [r.index, r.reason]), paid_msat: v.paidMsat.toString() })),
      paid_msat: vs.reduce((sum, v) => sum + v.paidMsat, 0n).toString(),
    };
    expect(out).toEqual(c.expect);
  });

  const id = (n: number) => n.toString(16).padStart(64, "0");

  it("attack: a receipt named twice, two ranges, a sum off by one, past 24 tags", () => {
    expect(() => S.parseSettles([["settles", id(1), "5"], ["settles", id(1), "5"]], 10n)).toThrow(S.SettlesError);
    expect(() => S.parseSettles([["settles", id(1), "5", id(2)], ["settles", id(3), "5", id(4)]], 10n)).toThrow(S.SettlesError);
    expect(() => S.parseSettles([["settles", id(1), "5"]], 6n)).toThrow(S.SettlesError);
    expect(() => S.parseSettles(Array.from({ length: 25 }, (_, i) => ["settles", id(i + 1), "1"]), 25n)).toThrow(S.SettlesError);
    expect(() => S.parseSettles([["settles", id(1), "05"]], 5n)).toThrow(S.SettlesError);
    expect(S.parseSettles([["settles", id(1), "18446744073709551616"]], 18446744073709551616n)).toHaveLength(1); // past 2^64: exact
  });

  it("property: planSettles always fits 24 tags, its msat adding up to what is owed, and parses back", () => {
    fc.assert(
      // 80 periods of at most 2^53 msat stay within MAX_ZAP_MSAT, so the whole run folds (the cap: n2-attacks)
      fc.property(fc.array(fc.bigInt({ min: 0n, max: 1n << 53n }), { minLength: 1, maxLength: 80 }), (msats) => {
        const owed = msats.map((m, i) => ({ receipt: id(i + 1), period: i, msat: m }));
        if (msats.every((m) => m === 0n)) {
          expect(S.planSettles(owed, [], dueLedger(owed), undefined, S.MAX_ZAP_MSAT)).toEqual({ tags: [], rest: [], held: [], carried: [] }); // nothing owed: no error (P3F9-5)
          return;
        }
        const { tags: ss, rest } = S.planSettles(owed, [], dueLedger(owed), undefined, S.MAX_ZAP_MSAT);
        for (const t of ss) if (t.last === undefined) expect(t.msat > 0n).toBe(true); // a 0-msat period is never a single tag
        const total = msats.reduce((a, b) => a + b, 0n);
        expect(ss.length).toBeLessThanOrEqual(S.MAX_SETTLES);
        expect(rest).toEqual([]); // contiguous periods: the oldest fold into one range, nothing left
        expect(S.parseSettles(ss.map(S.settlesTag), total)).toEqual(ss);
      }),
      { numRuns: 60 },
    );
  });
});
