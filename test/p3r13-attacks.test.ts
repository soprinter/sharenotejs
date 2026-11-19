// P3 R13 attacks, JS side (P3F13-1 … P3F13-3, P3F13F-1…5 and the port items UX-L03, COR-02, AUD-02, MON-02, MON-03,
// ATT-01 / PAR-L01): one test per new rule, beside the vectors the CLI and the vector tests already run (snp03.json
// `tag_edges` d genesis / Lightning / empty, snp03-nsp.json `pay`, snp05.json `zap_request` and `check_invoice` at
// MaxZapMsat, `payout_destination` of a non-valid Pay, `zap_receipt` created_at text literals, snp08.json chain-sat
// unknown-flag skips). Each names the rule it pins.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import { KIND_PAY, LIGHTNING, parsePay, payFilter, payTemplate, selectPayAnnouncement } from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import { whereToPay } from "../src/snp06/index.js";
import { type Report, checkReport, parseReport, reportRumors } from "../src/snp08/index.js";
import { NOW, SK, pk, sk } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
const OF = id(0xf00);
const PH = "93".repeat(32);
const ISSUER_SK = sk(SK.ISSUER);
const SERVER = pk(SK.BOB);
const PAYEE = pk(SK.ALICE);
const GENESIS = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2";
const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

const payEvent = (d: string[] | undefined, extra: string[][] = [], key: (typeof SK)[keyof typeof SK] = SK.ALICE) =>
  signEvent({ kind: KIND_PAY, created_at: NOW, tags: [...(d ? [d] : []), ["pay", "lightning", "alice@ln.example"], ...extra], content: "" }, sk(key));

// ---------------------------------------------------------------------------------------------- SNP-03 Pay d (P3F13-3)

describe("SNP-03 Pay: d is lightning, exactly (P3F13-3, deletion)", () => {
  it("lightning reads; a genesis id, any case or padding variant, an empty d, a missing d, two d are d", () => {
    expect(parsePay(payEvent(["d", "lightning"])).ok).toBe(true);
    for (const d of [GENESIS, GENESIS.toUpperCase(), "Lightning", "LIGHTNING", " lightning", "lightning ", "lightning\u0000", "lightnin", "", "main", "lightning:main"])
      expect(parsePay(payEvent(["d", d])), JSON.stringify(d)).toEqual({ ok: false, reason: "d" });
    expect(parsePay(payEvent(undefined))).toEqual({ ok: false, reason: "d" });
    expect(parsePay(payEvent(["d", "lightning"], [["d", "lightning"]]))).toEqual({ ok: false, reason: "d" });
    expect(parsePay(payEvent(["d"]))).toEqual({ ok: false, reason: "d" });
  });

  it("the parsed Pay carries no d: a field that can hold one value carries nothing (P3F13F-1)", () => {
    const p = parsePay(payEvent(["d", "lightning"]));
    expect(p.ok && "d" in p.value).toBe(false);
  });

  it("payTemplate always writes d = lightning, whatever the object carries", () => {
    const t = payTemplate({ d: GENESIS, pay: [{ method: "lightning", destination: "alice@ln.example" }], relays: [] } as Any, NOW);
    expect(t.tags.filter((x) => x[0] === "d")).toEqual([["d", LIGHTNING]]);
  });

  it("payFilter takes the identity alone and asks for the lightning announcement only", () => {
    expect(payFilter(PAYEE)).toEqual({ kinds: [KIND_PAY], authors: [PAYEE], "#d": ["lightning"] });
    expect(payFilter.length).toBe(1);
  });

  it("attack: a newer per-chain Pay never stands in for, nor voids, the lightning one", () => {
    const ln = payEvent(["d", "lightning"]);
    const chain = signEvent({ kind: KIND_PAY, created_at: NOW + 50, tags: [["d", GENESIS], ["pay", "lightning", "mallory@ln.example"]], content: "" }, sk(SK.ALICE));
    expect(selectPayAnnouncement(PAYEE, [chain, ln])?.event).toBe(ln);
    expect(selectPayAnnouncement(PAYEE, [chain])).toBeUndefined();
    // an extra argument (the old chain) changes nothing
    expect((selectPayAnnouncement as Any)(PAYEE, [chain], GENESIS)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------- payout destination (MON-02/03)

describe("SNP-05 payoutDestination / SNP-06 whereToPay: the whole SNP-03 Pay rule first, no d compared (P3F13-3, P3R13-MON-02)", () => {
  const dest = (e: NostrEvent) => {
    const p = parsePay(e);
    return S.payoutDestination(PAYEE, p.ok ? p.value : undefined);
  };

  it("8 relay tags pays (a min tag ignored, N2SF-1); 9 relays, a chain d, two expiration tags are held (no valid Pay)", () => {
    const relays = (n: number) => Array.from({ length: n }, (_, i) => ["relay", `wss://r${i}.example`]);
    expect(dest(payEvent(["d", "lightning"], relays(8)))).toBe("alice@ln.example");
    expect(dest(payEvent(["d", "lightning"], relays(9)))).toBeUndefined();
    expect(dest(payEvent(["d", GENESIS]))).toBeUndefined();
    expect(dest(payEvent(["d", "lightning"], [["min", "0100", "sat"]]))).toBe("alice@ln.example");
    expect(dest(payEvent(["d", "lightning"], [["expiration", String(NOW + 10)], ["expiration", String(NOW + 20)]]))).toBeUndefined();
  });

  it("attack: a valid Pay by another key is no destination; a hand-built object with a chain d still pays (d is not compared)", () => {
    const p = parsePay(payEvent(["d", "lightning"], [], SK.MALLORY));
    expect(p.ok && S.payoutDestination(PAYEE, p.value)).toBeUndefined();
    const own = parsePay(payEvent(["d", "lightning"]));
    if (!own.ok) throw new Error("own Pay");
    expect(S.payoutDestination(PAYEE, { ...own.value, d: GENESIS } as Any)).toBe("alice@ln.example");
  });

  it("whereToPay: the provider key's own lightning Pay, its relays, its id", () => {
    const own = parsePay(payEvent(["d", "lightning"], [["relay", "wss://alice.example"]]));
    if (!own.ok) throw new Error("own Pay");
    const ann = { event: { pubkey: PAYEE, id: id(1) }, payment: [] } as Any;
    expect(whereToPay(ann, own.value)).toEqual({ payee: PAYEE, address: "alice@ln.example", relays: ["wss://alice.example"], announcement: own.value.event.id });
    const other = parsePay(payEvent(["d", "lightning"], [], SK.MALLORY));
    if (!other.ok) throw new Error("other Pay");
    expect(whereToPay(ann, other.value)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------- MaxZapMsat (P3F13-1)

describe("SNP-05 zap amount: at most MAX_ZAP_MSAT = ⌊(2^63 − 1) / 10⌋, compared as a bigint (P3F13-1)", () => {
  const REASON = "not exactly one amount, a positive number of msat at most 922337203685477580";
  const zr = (amount: string, tags: string[][] = []) =>
    signEvent({ kind: S.KIND_ZAP_REQUEST, created_at: 1700000000, tags: [["p", PAYEE], ["amount", amount], ["relays", "wss://relay.example.com"], ...tags], content: "" }, ISSUER_SK);

  it("the bound is ⌊(2^63 − 1) / 10⌋ and reads exactly", () => {
    expect(S.MAX_ZAP_MSAT).toBe((2n ** 63n - 1n) / 10n);
    const r = S.parseZapRequest(zr("922337203685477580"));
    expect(r.ok && r.zap.amountMsat).toBe(922337203685477580n);
  });

  it("attack: one past it, 2^63, 2^63 − 1, 20 nines, 10^19 are refused — values a double rounds to the bound's neighbourhood", () => {
    // 922337203685477581 and 922337203685477580 are one double: a Number comparison would let …581 through
    expect(Number("922337203685477581")).toBe(Number("922337203685477580"));
    for (const a of ["922337203685477581", "922337203685477590", (2n ** 63n).toString(), (2n ** 63n - 1n).toString(), "9".repeat(20), "10000000000000000000"])
      expect(S.parseZapRequest(zr(a)), a).toEqual({ ok: false, reason: REASON });
  });

  it("every amount refusal names the bound: 0, a leading zero, two amounts, 21 digits, 4400 digits", () => {
    for (const a of ["0", "0100", "1".padEnd(21, "0"), "1".repeat(4400)]) expect(S.parseZapRequest(zr(a)), a.slice(0, 22)).toEqual({ ok: false, reason: REASON });
    expect(S.parseZapRequest(zr("100", [["amount", "100"]]))).toEqual({ ok: false, reason: REASON });
  });

  it("checkPayoutInvoice at a server whose maxSendable is 2^63 − 1: the bound pays, one past it is held with the zap's reason", () => {
    const server = { minSendable: 1n, maxSendable: 2n ** 63n - 1n, allowsNostr: true, nostrPubkey: SERVER };
    const payout = (amount: bigint) => {
      const e = signEvent(
        S.zapRequestTemplate({ payee: SERVER, amountMsat: amount, relays: ["wss://relay.example.com"], tags: [["payee", PAYEE], ["e", OF], ["settles", id(1), amount.toString()]], content: "", createdAt: 1700000000 }),
        ISSUER_SK,
      );
      return S.checkPayoutInvoice(e, server, { amountMsat: amount, descriptionHash: S.descriptionHash(e)!, network: "lnbc", paymentHash: PH }, "lnbc");
    };
    expect(payout(S.MAX_ZAP_MSAT)).toBeUndefined();
    expect(payout(S.MAX_ZAP_MSAT + 1n)).toBe(REASON);
  });

  it("checkInvoice and received refuse a request past the bound too: no path counts it", () => {
    const e = zr("922337203685477581");
    const server = { minSendable: 1n, maxSendable: 2n ** 63n - 1n, allowsNostr: true, nostrPubkey: SERVER };
    const facts = { amountMsat: 922337203685477581n, descriptionHash: S.descriptionHash(e) ?? "", network: "lnbc", paymentHash: PH };
    expect(S.checkInvoice(e, server, facts, "lnbc")).toBe(REASON);
    expect(S.received(e, { paymentHash: PH, amountMsat: 922337203685477581n, receivedMsat: 922337203685477581n, descriptionHash: facts.descriptionHash, settledAt: 1700000001 })).toEqual({ ok: false, reason: REASON });
  });
});

// ---------------------------------------------------------------------------------------------- payment-hash reason (AUD-02)

describe("SNP-05 receipt reasons: payment-hash is deleted, the judges trust readZapReceipt's fields (P3R13-AUD-02, P3F13F-4)", () => {
  it("a hand-built PaidZap with a payment hash no reader reads is judged, never refused as payment-hash", () => {
    const ledger = { issuer: () => pk(SK.ISSUER), serverKey: (k: string) => k === SERVER, payee: () => PAYEE, receipt: () => undefined, allFinal: () => false } as Any;
    const zap = { id: id(100), createdAt: 1, signer: pk(SK.ISSUER), payee: SERVER, amountMsat: 100n, relays: [], content: "", tags: [["payee", PAYEE], ["e", OF], ["settles", id(1), "100"]] };
    for (const h of ["", "AB".repeat(32), "zz"]) {
      const vs = S.judgePayouts([{ zap, paymentHash: h, receiptId: id(0x901), receiptPubkey: SERVER, receiptCreatedAt: 5 }], ledger);
      expect(vs, h).toHaveLength(1);
      expect(vs[0]!.error instanceof S.ReceiptError, h).toBe(false);
    }
    const reasons: S.ReceiptReason[] = ["receipt-invalid", "receipt-signer", "receipt-duplicate"];
    expect(reasons).toHaveLength(3);
  });
});

// ---------------------------------------------------------------------------------------------- report builder (UX-L03, COR-02)

describe("SNP-08 report builder: it writes, then reads back by parseReport, nothing skipped (P3R13-UX-L03, COR-02, P3F13F-3)", () => {
  const E = "ee".repeat(32);
  const owner: Report = { scope: "owner", e: E, state: "mining", since: 1, work: "usual", queue: 0, rates: [{ algorithm: "scrypt-aux", rate: 5n }], workers: [{ name: "w1", algorithm: "scrypt-aux", rate: 5n, lastShare: NOW }] };
  const guest: Report = {
    scope: "guest",
    e: E,
    state: "mining",
    since: 1,
    rates: [],
    workers: [],
    balances: [{ offer: OF, unit: "chain-sat", chain: "dogecoin", earned: 3n, paid: 1n, unpaid: 2n, flags: ["no-pay-address"] }],
  };

  it("queue: 2^53 − 1 written, 2^53 the builder's error (COR-02: no second list of bounds)", () => {
    expect(reportRumors({ ...owner, queue: Number.MAX_SAFE_INTEGER }, PAYEE, NOW)).toHaveLength(1);
    expect(() => reportRumors({ ...owner, queue: 2 ** 53 }, PAYEE, NOW)).toThrow(TypeError);
    expect(checkReport({ ...owner, queue: 2 ** 53 })).toBe("queue");
  });

  it("created_at: the rumor reads back with its created_at; past 2^53 − 1 is the builder's error", () => {
    expect(reportRumors(owner, PAYEE, Number.MAX_SAFE_INTEGER)).toHaveLength(1);
    expect(() => reportRumors(owner, PAYEE, 2 ** 53)).toThrow(/created-at-range/);
  });

  it("attack: a flag or unit no reader knows (its tag would be skipped) is refused, never written", () => {
    expect(() => reportRumors({ ...guest, balances: [{ ...guest.balances![0]!, flags: ["frozen" as Any] }] }, PAYEE, NOW)).toThrow(/a value no reader knows/);
    expect(() => reportRumors({ ...guest, balances: [{ ...guest.balances![0]!, unit: "chain-zat" as Any }] }, PAYEE, NOW)).toThrow(/a value no reader knows/);
    expect(checkReport({ ...owner, work: "solo" as Any })).toMatch(/a value no reader knows/);
  });

  it("a balance past 40 digits and a guest's 257 workers: the reader's own refusals", () => {
    const big = 10n ** 40n;
    expect(checkReport({ ...guest, balances: [{ ...guest.balances![0]!, earned: big, paid: 0n, unpaid: big }] })).toMatch(/40 digits/);
    const ws = Array.from({ length: 257 }, (_, i) => ({ name: `w${i}`, algorithm: "scrypt-aux", rate: 1n, lastShare: NOW }));
    expect(checkReport({ ...guest, workers: ws })).toMatch(/256/);
  });

  it("every part of a split report reads back for its scope with nothing skipped", () => {
    const ws = Array.from({ length: 40 }, (_, i) => ({ name: `worker-${i}`, algorithm: "scrypt-aux", rate: BigInt(i), lastShare: NOW + i, since: NOW - i, shares: { accepted: i, rejected: 0, stale: 1 } }));
    const parts = reportRumors({ ...owner, workers: ws }, PAYEE, NOW, 1200);
    expect(parts.length).toBeGreaterThan(1);
    for (const p of parts) {
      const r = parseReport(p, "owner");
      expect(r.ok && r.report.skipped).toEqual([]);
    }
  });

  it("what the rumor cannot show stays a builder check: count below the workers, a guest's queue, an owner's balance, a bad since, a found reason", () => {
    expect(checkReport({ ...owner, count: 0 })).toBe("workers count");
    expect(checkReport({ ...guest, queue: 1 })).toMatch(/guest/);
    expect(checkReport({ ...owner, balances: guest.balances })).toMatch(/owner/);
    expect(checkReport({ ...owner, workers: [{ ...owner.workers[0]!, since: -5 }] })).toMatch(/since/);
    expect(checkReport({ ...guest, found: [{ chain: "dogecoin", hash: E, state: "pending", reason: "Not A Code" }] })).toBe("found: reason");
  });
});

// ---------------------------------------------------------------------------------------------- CLI receipt text (ATT-01, PAR-L01)

describe("vector CLI: a zap_receipt's created_at is read from its text, never from what JSON.parse made of it (P3R13-ATT-01, PAR-L01)", () => {
  it("-0, -1, 1.0, 1e3, 2^64 and 4400 digits are each that case's receipt-invalid, never a whole-file abort", () => {
    const body = (at: string) =>
      `{"case":"c${at.slice(0, 8)}","kind":"zap_receipt","receipt":{"id":"${"00".repeat(32)}","pubkey":"${SERVER}","created_at":${at},"kind":9735,"tags":[],"content":"","sig":"${"00".repeat(64)}"},"expect":{"paid":null,"error":"receipt-invalid"}}`;
    const ats = ["-0", "-1", "1.0", "1e3", "18446744073709551616", "1".repeat(4400)];
    const dir = mkdtempSync(join(tmpdir(), "p3r13-"));
    const f = join(dir, "snp05.json");
    writeFileSync(f, `{"snp":"SNP-05","about":"","cases":[${ats.map(body).join(",")}]}`);
    const r = spawnSync(process.execPath, [CLI, f], { encoding: "utf8" });
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    const got = JSON.parse(r.stdout).cases as Any[];
    expect(got.map((c) => c.error)).toEqual(ats.map(() => "receipt-invalid"));
  });
});
