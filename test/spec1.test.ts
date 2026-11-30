// SPEC-1 (SNP-07 §Heartbeat, §Status receipts, §Payment receipts, orders): the heartbeat's canonical bytes, a
// heartbeat that never changes work, the stale rules against an independent history model, status and payment
// receipts signed and verified, and an order paid twice.
import { schnorr } from "@noble/curves/secp256k1.js";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { defaultChainRegistry } from "../src/types/index.js";
import { sk } from "./helpers.js";

const errOf = (f: () => unknown) => {
  try {
    f();
    return null;
  } catch (e) {
    return snp07.errName(e);
  }
};

describe("SNP-07 heartbeat", () => {
  it("appendHeartbeat writes what pb.Template.encode writes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 128 }), fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }), fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.nat(2 ** 32 - 1), (id, height, tip, age) => {
        const h = { templateId: id, height, tip, tipAge: age };
        const m = pb.Template.create({ body: { case: "heartbeat", value: pb.Heartbeat.create(h) } });
        expect(Buffer.from(snp07.appendHeartbeat(h)).toString("hex")).toBe(Buffer.from(pb.Template.encode(m)).toString("hex"));
      }),
      { numRuns: 500 },
    );
  });

  it("apply refuses a heartbeat as not-template; read leaves the stream as it was", () => {
    const s = new snp07.Stream();
    expect(errOf(() => s.read(pb.Template.create({ body: { case: "heartbeat", value: pb.Heartbeat.create({ tip: new Uint8Array(32) }) } })))).toBe("first-not-full");
    const hb = pb.Template.create({ body: { case: "heartbeat", value: pb.Heartbeat.create({ templateId: new Uint8Array([1]), tip: new Uint8Array(32) }) } });
    expect(() => s.apply(hb)).toThrow(expect.objectContaining({ code: "not-template" }));
    expect(snp07.reopens(new snp07.Snp07Error("not-template"))).toBe(false);
  });
});

type Ev = { at: number; kind: 0 | 1 | 2 | 3; height: bigint; hash: number; age: number };

const CHAIN = { ...defaultChainRegistry().lookup("flokicoin-regtest" as never)!, targetInterval: 60 };
const b32 = (x: number) => new Uint8Array(32).fill(0).map((_, i) => (i === 0 ? x : 0));

/** The stale rules from the whole history (SNP-07 §Heartbeat), independently of Freshness's incremental state. */
function model(interval: number, opened: number, ev: readonly Ev[], now: number): snp07.StaleCode | null {
  let live = opened; // a heartbeat, a reopen, or a Full on a new tip (a fee refresh is no sign of life)
  {
    let served = 0n;
    let prev = -1;
    let first = true; // a new stream's first Full is life even on the served tip
    for (const e of ev) {
      if (e.kind === 1 || e.kind === 2 || (e.kind === 0 && (first || e.height !== served || e.hash !== prev))) live = e.at;
      if (e.kind === 0) [served, prev, first] = [e.height, e.hash, false];
      if (e.kind === 2) first = true;
    }
  }
  if (now - live >= snp07.STALE_AFTER_MS) return "stream-silent";
  const owedAfter = (k: number) => {
    let served = 0n;
    let prev = -1;
    let hb: Ev | undefined;
    for (const e of ev.slice(0, k + 1)) {
      if (e.kind === 0) {
        if (e.height !== served || e.hash !== prev) hb = undefined; // a fee refresh on the same tip keeps the heartbeat
        [served, prev] = [e.height, e.hash];
      }
      else if (e.kind === 1) hb = e;
    }
    return served > 0n && hb !== undefined && (hb.height + 1n !== served || hb.hash !== prev);
  };
  let since: number | undefined;
  for (let k = ev.length - 1; k >= 0 && owedAfter(k); k--) since = ev[k]!.at;
  if (since !== undefined && now - since >= snp07.STALE_AFTER_MS) return "stream-owed";
  const bound = snp07.tipAgeBound(interval);
  let last = -1;
  let open = -1;
  ev.forEach((e, k) => {
    if (e.kind === 1) last = k;
    if (e.kind === 2) open = k;
  });
  if (last >= 0 && ev[last]!.age > bound) {
    const h = ev[last]!.height;
    if (!ev.slice(last + 1).some((e) => e.kind === 0 && e.height > h + 1n)) return "tip-age";
  }
  void open;
  if (!modelUnproven(interval, ev)) return null;
  const clk = unprovenClock(interval, ev);
  return clk !== undefined && now - clk >= snp07.STALE_AFTER_MS ? "stream-unproven" : null;
}

/** Between events lo and hi (exclusive): a heartbeat within the bound or a template on another tip than the one served. */
function provenIn(interval: number, ev: readonly Ev[], lo: number, hi: number): boolean {
  let served = 0n;
  let prev = -1;
  for (const [k, e] of ev.slice(0, hi).entries()) {
    if (e.kind === 0) {
      if (k > lo && served !== 0n && (e.height !== served || e.hash !== prev)) return true;
      [served, prev] = [e.height, e.hash];
    }
    if (k > lo && e.kind === 1 && e.age <= snp07.tipAgeBound(interval)) return true;
  }
  return false;
}

/** The unproven clock: the first Full after the last reopen of a proven stream (or the open); a reopen while unproven keeps it. */
function unprovenClock(interval: number, ev: readonly Ev[]): number | undefined {
  let base = -1;
  let from = -1;
  ev.forEach((e, k) => {
    if (e.kind !== 2) return;
    if (provenIn(interval, ev, from, k)) base = k;
    from = k;
  });
  return ev.slice(base + 1).find((e) => e.kind === 0)?.at;
}

/** Since the last (re)open: no heartbeat within the bound and no template on another tip than the one served. */
function modelUnproven(interval: number, ev: readonly Ev[]): boolean {
  let open = -1;
  ev.forEach((e, k) => {
    if (e.kind === 2) open = k;
  });
  return !provenIn(interval, ev, open, ev.length);
}

/** Whether the own latest heartbeat after event k (inclusive) names another tip than the served template's parent. */
function owedAt(ev: readonly Ev[], k: number): boolean {
  let served = 0n;
  let prev = -1;
  let hb: Ev | undefined;
  for (const e of ev.slice(0, k + 1)) {
    if (e.kind === 0) {
      if (e.height !== served || e.hash !== prev) hb = undefined;
      [served, prev] = [e.height, e.hash];
    } else if (e.kind === 1) hb = e;
  }
  return served > 0n && hb !== undefined && (hb.height + 1n !== served || hb.hash !== prev);
}

/** Failback from the whole history: not stale, proven, owing nothing, max(interval, 60 s) past the end of a debt of 30 s. */
function modelClean(interval: number, opened: number, ev: readonly Ev[], now: number): boolean {
  if (model(interval, opened, ev, now) !== null || modelUnproven(interval, ev) || (ev.length > 0 && owedAt(ev, ev.length - 1))) return false;
  let held: number | undefined;
  for (let k = 1; k < ev.length; k++) {
    if (!owedAt(ev, k - 1) || owedAt(ev, k)) continue;
    let start = k - 1;
    while (start > 0 && owedAt(ev, start - 1)) start--;
    if (ev[k]!.at - ev[start]!.at >= snp07.STALE_AFTER_MS) held = ev[k]!.at;
  }
  return held === undefined || now - held >= Math.max(interval * 1000, 60_000);
}

/** Reopens since the last proof: none for 3, then 30 s doubling, at most 10 min. */
function modelBackoff(interval: number, ev: readonly Ev[]): number {
  let n = 0;
  let served = 0n;
  let prev = -1;
  for (const e of ev) {
    if (e.kind === 2) n++;
    else if (e.kind === 1 && e.age <= snp07.tipAgeBound(interval)) n = 0;
    else if (e.kind === 0 && served !== 0n && (e.height !== served || e.hash !== prev)) n = 0;
    if (e.kind === 0) [served, prev] = [e.height, e.hash];
  }
  return n < 3 ? 0 : Math.min(30_000 * 2 ** (n - 3), 600_000);
}

describe("SNP-07 stale rules", () => {
  it("Freshness agrees with the history model", () => {
    const ev = fc.record({ dt: fc.nat(16_000), kind: fc.constantFrom(0, 1, 2, 3) as fc.Arbitrary<0 | 1 | 2 | 3>, dh: fc.nat(3), hash: fc.nat(1), age: fc.oneof(fc.nat(60), fc.integer({ min: 590, max: 2500 })) });
    // long debts that end: two heights, one hash, mostly Fulls and heartbeats, young tips
    const narrow = fc.record({ dt: fc.nat(16_000), kind: fc.constantFrom(0, 1, 1, 1, 2) as fc.Arbitrary<0 | 1 | 2 | 3>, dh: fc.nat(1), hash: fc.constant(0), age: fc.nat(60) });
    fc.assert(
      fc.property(fc.constantFrom(1, 60, 150), fc.nat(4), fc.oneof(fc.array(ev, { minLength: 1, maxLength: 30 }), fc.array(narrow, { minLength: 1, maxLength: 30 })), fc.array(fc.nat(200_000), { minLength: 1, maxLength: 3 }), (interval, base, evs, asks) => {
        const opened = 1_800_000_000_000;
        const f = new snp07.Freshness({ ...CHAIN, targetInterval: interval }, opened);
        const hist: Ev[] = [];
        let at = opened;
        for (const x of evs) {
          at += x.dt;
          const e: Ev = { at, kind: x.kind, height: BigInt(100 + base + x.dh), hash: x.hash, age: x.age };
          hist.push(e);
          if (e.kind === 0) f.template(e.height, b32(e.hash), at);
          else if (e.kind === 1) f.heartbeat({ height: e.height, tip: b32(e.hash), tipAge: e.age }, at);
          else if (e.kind === 2) f.reopen(at);
          for (const d of [0, 29_999, 30_000, ...asks]) expect(f.stale(at + d)).toBe(model(interval, opened, hist, at + d));
          expect(f.unproven() !== null).toBe(modelUnproven(interval, hist));
          expect(f.reopenBackoff()).toBe(modelBackoff(interval, hist));
          for (const d of [0, 30_000, ...asks]) expect(f.clean(at + d)).toBe(modelClean(interval, opened, hist, at + d));
        }
      }),
      { numRuns: 3000 },
    );
  });

  it("an honest quiet stream is clean from its first heartbeat on", () => {
    let at = 1_800_000_000_000;
    const f = new snp07.Freshness(CHAIN, at);
    f.template(101n, b32(1), at);
    for (let i = 1; i <= 360; i++) {
      at += snp07.HEARTBEAT_EVERY_MS;
      f.heartbeat({ height: 100n, tip: b32(1), tipAge: i % 60 }, at);
      expect(f.stale(at + snp07.HEARTBEAT_EVERY_MS - 1)).toBeNull();
      expect(f.clean(at)).toBe(true);
    }
  });
});

const RSK = sk(0x5ec7n);
const RPK = schnorr.getPublicKey(RSK);
const AN = schnorr.getPublicKey(sk(0xa11n));
const KEY = schnorr.getPublicKey(sk(0xc11n));
const versions: snp07.AnnouncedVersion[] = [{ announcer: AN, service: "nsp1", id: "11".repeat(32), createdAt: 1_700_000_000n, groups: ["g"], receiptKeys: [RPK] }];

describe("SNP-07 status receipts", () => {
  it("a signed verdict verifies and counts; any signed field altered does not verify", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.bigInt({ min: 0n, max: (1n << 40n) - 1n }), fc.integer({ min: 1, max: 6 }), fc.constantFrom("", "untracked", "node-rejected"), fc.nat(4), (block, height, state, reason, which) => {
        const body = pb.StatusBody.create({ receiptPubkey: RPK, announcer: AN, group: "g", submitter: KEY, chain: "flokicoin-regtest", block, height, state, reason, recordedAt: 1_800_000_000_000n });
        const r = snp07.signStatus(body, RSK, new Uint8Array(32));
        expect(errOf(() => snp07.verifyStatus(r, versions))).toBeNull();
        const asked = { submitter: KEY, announcer: AN, group: "g", sentAt: 1_800_000_000_000n, answeredAt: 1_800_000_000_100n };
        expect(errOf(() => snp07.statusNames(r, body, asked))).toBeNull();
        const m = pb.StatusReceipt.decode(pb.StatusReceipt.encode(r));
        const b = m.body!;
        if (which === 0) b.height ^= 1n;
        else if (which === 1) b.state = (b.state % 6) + 1;
        else if (which === 2) b.recordedAt += 1n;
        else if (which === 3) b.block[0]! ^= 1;
        else b.reason = b.reason === "" ? "untracked" : "";
        expect(errOf(() => snp07.verifyStatus(m, versions))).toBe("receipt-sig");
      }),
      { numRuns: 100 },
    );
  });

  it("STATE_UNSPECIFIED never signs", () => {
    const body = pb.StatusBody.create({ receiptPubkey: RPK, announcer: AN, submitter: KEY, block: new Uint8Array(32), state: 0 });
    expect(errOf(() => snp07.signStatus(body, RSK))).toBe("receipt-shape");
  });
});

describe("SNP-07 orders and payment receipts", () => {
  it("an order paid twice: the receipts verify, count for the order, the second says surplus", () => {
    const book = { versions: [{ id: "v1", createdAt: 1n, effectiveAt: 1n, hourly: true, priceMsat: 50_000n, minHours: 1n }] };
    const order = snp07.newOrderId();
    expect(snp07.parseOrderId(Buffer.from(order).toString("hex"))).toEqual(order);
    const po: { key: Uint8Array; announcer: Uint8Array; group: string; orderId: Uint8Array; invoices: snp07.OrderInvoice[] } = { key: KEY, announcer: AN, group: "g", orderId: order, invoices: [] };
    let acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
    const now = 1_800_000_000n;
    for (const [i, want] of [false, true].entries()) {
      const p = { hash: new Uint8Array(32).fill(i + 1), order, msat: 24n * 50_000n, settledAt: now, version: "v1" };
      const out = snp07.credit(acc, p, book, now, 31n * 86400n);
      expect(out.error).toBeUndefined();
      expect(out.surplus).toBe(want);
      acc = out.account;
      po.invoices.push({ paymentHash: p.hash, announcement: p.version, msat: p.msat });
      const r = snp07.signPayment(snp07.paymentBodyOf(RPK, AN, KEY, "g", p, out, now * 1000n + 1n), RSK);
      expect(errOf(() => snp07.verifyPayment(r, versions))).toBeNull();
      expect(errOf(() => snp07.paymentNames(r, po))).toBeNull();
      expect(r.body!.surplus).toBe(want);
      expect(r.body!.seconds).toBe(86400n);
    }
  });
});
