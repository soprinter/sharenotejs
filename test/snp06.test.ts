import fc from "fast-check";
import { fromHex, utf8ToBytes } from "../src/bytes.js";
import { type Rumor, eventId, makeRumor } from "../src/nostr.js";
import { mineRecord, parseZBit, weight } from "../src/snp01/index.js";
import { parseProvider } from "../src/snp03/index.js";
import {
  type Order,
  type ProviderMessage,
  type Terms,
  Customer,
  DeliveryLedger,
  IssueError,
  KEEP,
  KIND_ORDER,
  KIND_QUOTE,
  KIND_STATUS,
  OrderBook,
  checkDeliveredNote,
  checkQuote,
  decide,
  invoiceMsat,
  messageTemplate,
  orderCap,
  orderCost,
  orderRumor,
  orderTemplate,
  parseNumber,
  parseOrder,
  parseQuote,
  parseStatus,
  quoteTemplate,
  statusRumors,
  statusTemplate,
  termsOf,
  termsForOrder,
  TermsVersionError,
  validateOrder,
  MemoryChecked,
  MemoryPhases,
  MemoryProviderStore,
  MemoryReceived,
  invoiceExpiry,
  mergeStatus,
  statusEnd,
  StatusMergeError,
} from "../src/snp06/index.js";
import { NOW, bolt11, SK, pk, pkBytes, vector } from "./helpers.js";

const V = vector("snp06.json");
const terms = (ev: unknown): Terms => {
  const r = parseProvider(ev);
  if (!r.ok) throw new Error(r.reason);
  return termsOf(r.value);
};
const MAIN = terms(V.announcement);
const FREE = terms(V.announcement_free);
const SERVICES = new Map([["main", MAIN], ["free", FREE]]);
const P: string = V.provider;
const O: Rumor = V.order;
const order: Order = (() => {
  const r = parseOrder(O);
  if (!r.ok) throw new Error(r.error);
  return r.order;
})();

/** A provider message as the vectors write it. */
function compact(m: ProviderMessage): Record<string, unknown> {
  if (m.type === "quote") return { kind: KIND_QUOTE, e: m.quote.order, invoice: m.quote.invoice, expiration: m.quote.expiration };
  return { kind: KIND_STATUS, e: m.status.order, state: m.status.state, notes: [...m.status.notes], ...(m.status.from ? { from: m.status.from } : {}), ...(m.status.reason ? { reason: m.status.reason } : {}) };
}

/** A delivery outcome as the vectors write it. */
const checkOf = (d: { failed?: number; filled?: boolean }) => d.failed ?? (d.filled ? "filled" : null);

describe("snp06 vectors", () => {
  it("the order: its id, valid, its cost", () => {
    expect(eventId(O)).toBe(V.order_id);
    expect(validateOrder(order, P, new Map([["main", MAIN]]))).toBeUndefined();
    expect(orderCap(MAIN, order)).toEqual({ amount: BigInt(V.cost.amount), unit: V.cost.unit });
    expect(signedRebuild()).toBe(V.order_id);
  });

  it.each<{ case: string; rumor: Rumor; now: number; expect: { action: string; reason: string | null } }>(V.decisions)("decision: $case", (c) => {
    const d = decide({ pubkey: P, services: SERVICES, quoteTtl: 600 }, false, c.rumor, c.now, 0);
    expect({ action: d.action, reason: d.reason ?? null }).toEqual(c.expect);
  });

  it("provider_script: every step's messages", async () => {
    const s = V.provider_script;
    const book = new OrderBook({ pubkey: P, services: SERVICES, maxOpen: s.max_open, quoteTtl: s.quote_ttl });
    for (const st of s.steps) {
      const i = st.input;
      let got: ProviderMessage[] = [];
      if (i.kind === "expired") {
        // the ids of the orders to look up, not messages
        expect(book.expired(i.now), st.case).toEqual(st.expect);
        continue;
      }
      if (i.kind === "order") got = await book.receive(i.rumor, i.now, () => i.invoice);
      else if (i.kind === "paid") got = book.paid(i.order, i.settled_at, i.now);
      else if (i.kind === "start") got = book.start(i.order, i.now);
      else if (i.kind === "mined") got = book.mined(i.order, i.record, i.now);
      else if (i.kind === "stop") got = book.stop(i.order, i.reason, i.now);
      else if (i.kind === "unpaid") got = book.unpaid(i.order, i.now);
      else book.forget(i.now);
      expect(got.map(compact), st.case).toEqual(st.expect);
      for (const m of got) expect(makeRumor(messageTemplate(m), P).kind).toBe(m.type === "quote" ? KIND_QUOTE : KIND_STATUS);
    }
  });

  it("provider_script: a book restarted from its store after every step answers the same", async () => {
    const s = V.provider_script;
    const store = new MemoryProviderStore();
    const make = () => new OrderBook({ pubkey: P, services: SERVICES, maxOpen: s.max_open, quoteTtl: s.quote_ttl, store });
    for (const st of s.steps) {
      const book = make();
      const i = st.input;
      let got: ProviderMessage[] = [];
      if (i.kind === "expired") {
        // the ids of the orders to look up, not messages
        expect(book.expired(i.now), st.case).toEqual(st.expect);
        continue;
      }
      if (i.kind === "order") got = await book.receive(i.rumor, i.now, () => i.invoice);
      else if (i.kind === "paid") got = book.paid(i.order, i.settled_at, i.now);
      else if (i.kind === "start") got = book.start(i.order, i.now);
      else if (i.kind === "mined") got = book.mined(i.order, i.record, i.now);
      else if (i.kind === "stop") got = book.stop(i.order, i.reason, i.now);
      else if (i.kind === "unpaid") got = book.unpaid(i.order, i.now);
      else book.forget(i.now);
      expect(got.map(compact), st.case).toEqual(st.expect);
      expect(make().entries(), st.case).toEqual(book.entries());
    }
  });

  it.each<{ case: string; invoice: string; now: number; quote_ttl: number; expiry: number | null; ok: boolean }>(V.provider_invoices)(
    "provider invoice: $case → $ok",
    async (c) => {
      expect(invoiceExpiry(c.invoice) ?? null).toBe(c.expiry);
      const book = new OrderBook({ pubkey: P, services: SERVICES, quoteTtl: c.quote_ttl });
      const r = orderRumor({ ...order, expiration: c.now + 3600 }, O.pubkey, c.now);
      const got = await book.receive(r, c.now, () => c.invoice).then(
        (m) => m,
        (e: unknown) => e,
      );
      if (c.ok) expect((got as ProviderMessage[]).map(compact)).toEqual([{ kind: KIND_QUOTE, e: r.id, invoice: c.invoice, expiration: c.now + c.quote_ttl }]);
      else {
        expect(got).toBeInstanceOf(IssueError);
        expect(book.get(r.id)).toBeUndefined();
      }
    },
  );

  it.each<{ case: string; order: Rumor; quote: Rumor; announcement: unknown; now: number; network: string; margin: number; paid_before: boolean; expect: { pay: boolean; reason: string | null } }>(V.quotes)(
    "quote: $case",
    (c) => {
      const po = parseOrder(c.order);
      if (!po.ok) throw new Error(po.error);
      const r = checkQuote({ quote: c.quote, order: po.order, orderId: eventId(c.order), terms: terms(c.announcement), now: c.now, network: c.network, margin: c.margin, paidBefore: c.paid_before });
      expect({ pay: r.pay, reason: r.pay ? null : r.reason }).toEqual(c.expect);
    },
  );

  it.each<{ case: string; rumor: Rumor; valid: boolean }>(V.statuses)("status: $case", (c) => {
    expect(parseStatus(c.rumor) !== undefined).toBe(c.valid);
  });

  it("customer_script: every step's result", () => {
    const s = V.customer_script;
    const ledger = new DeliveryLedger();
    const customers = new Map<string, Customer>();
    for (const [name, r] of Object.entries(s.orders as Record<string, Rumor>)) {
      const p = parseOrder(r);
      if (!p.ok) throw new Error(p.error);
      customers.set(name, new Customer({ order: p.order, orderId: eventId(r), terms: MAIN, ledger, network: s.network, margin: s.margin }));
    }
    for (const st of s.steps) {
      const c = customers.get(st.order)!;
      const i = st.input;
      let got: unknown;
      if (i.kind === "quote") {
        const q = c.quote(i.rumor, i.now);
        got = { pay: q.pay, state: c.phase, ...(q.pay ? {} : { reason: q.reason }) };
      } else if (i.kind === "paid") {
        c.paid();
        got = { state: c.phase };
      } else {
        const r = c.status(i.rumor);
        got = r === undefined ? null : { state: r.phase, checks: r.notes.map(checkOf), ...(r.reason ? { reason: r.reason } : {}), ...(r.resend ? { resend: true } : {}) };
      }
      expect(got, st.case).toEqual(st.expect);
    }
    expect(customers.get("O")!.counted().length).toBe(3);
  });

  it("customer_script: customers and a ledger restarted from their stores after every step answer the same", () => {
    const s = V.customer_script;
    const received = new MemoryReceived();
    const checked = new MemoryChecked();
    const phases = new MemoryPhases();
    const orders = new Map<string, { order: Order; id: string }>();
    for (const [name, r] of Object.entries(s.orders as Record<string, Rumor>)) {
      const p = parseOrder(r);
      if (!p.ok) throw new Error(p.error);
      orders.set(name, { order: p.order, id: eventId(r) });
    }
    for (const st of s.steps) {
      const ledger = new DeliveryLedger(undefined, { received, checked });
      const o = orders.get(st.order)!;
      const c = new Customer({ order: o.order, orderId: o.id, terms: MAIN, ledger, network: s.network, margin: s.margin, store: phases });
      const i = st.input;
      let got: unknown;
      if (i.kind === "quote") {
        const q = c.quote(i.rumor, i.now);
        got = { pay: q.pay, state: c.phase, ...(q.pay ? {} : { reason: q.reason }) };
      } else if (i.kind === "paid") {
        c.paid();
        got = { state: c.phase };
      } else {
        const r = c.status(i.rumor);
        got = r === undefined ? null : { state: r.phase, checks: r.notes.map(checkOf), ...(r.reason ? { reason: r.reason } : {}), ...(r.resend ? { resend: true } : {}) };
      }
      expect(got, st.case).toEqual(st.expect);
    }
    expect(new DeliveryLedger(undefined, { received, checked }).counted(orders.get("O")!.id).length).toBe(3);
  });

  it("delivered notes pass and count; rejected notes fail their check", () => {
    const ledger = new DeliveryLedger();
    const out = ledger.receive("o", order, V.delivered.map((d: { record: string }) => d.record));
    expect(out.map((d) => d.counted)).toEqual(V.delivered.map(() => true));
    expect(out.map((d) => d.key)).toEqual(V.delivered.map((d: { H: string }) => `sha256d:${d.H}`));
    V.rejected.forEach((r: { case: string; check: number; record: string }, i: number) =>
      expect(checkOf(ledger.receive(`r${i}`, { ...order, count: 10 }, [r.record])[0]!), r.case).toBe(r.check),
    );
  });
});

/** The order rebuilt from its parsed tags, under the same key and time, has the same id. */
function signedRebuild(): string {
  return orderRumor(order, O.pubkey, O.created_at).id;
}

describe("snp06 orders", () => {
  it("templates round-trip and refuse what would not parse", () => {
    const t = orderTemplate(order, NOW);
    expect(parseOrder(t)).toEqual({ ok: true, order });
    const unbound = { ...order, binding: undefined };
    delete (unbound as { binding?: string }).binding;
    expect(orderTemplate(unbound, NOW).tags.some((x) => x[0] === "b")).toBe(false);
    expect(() => orderTemplate({ ...order, version: "AB".repeat(32) }, NOW)).toThrow(TypeError);
    expect(() => orderTemplate({ ...order, count: 2 ** 53 }, NOW)).toThrow(TypeError);
    expect(() => orderTemplate({ ...order, z: "12z0" }, NOW)).toThrow(TypeError);
  });

  it("parse errors: kind, expiration, invalid-tag", () => {
    expect(parseOrder({ ...O, kind: 1 })).toEqual({ ok: false, error: "kind" });
    expect(parseOrder({ ...O, tags: O.tags.filter((t) => t[0] !== "expiration") })).toEqual({ ok: false, error: "expiration" });
    expect(parseOrder({ ...O, tags: O.tags.filter((t) => t[0] !== "identity") })).toEqual({ ok: false, error: "invalid-tag" });
    expect(parseOrder({ ...O, tags: [...O.tags, ["count"]] })).toEqual({ ok: false, error: "invalid-tag" });
  });

  it("an empty b is read, then refused invalid-binding (check 7), not invalid-tag", () => {
    const p = parseOrder({ ...O, tags: O.tags.map((t) => (t[0] === "b" ? ["b", ""] : t)) });
    expect(p).toMatchObject({ ok: true, order: { binding: "" } });
    if (p.ok) expect(validateOrder(p.order, P, SERVICES)).toBe("invalid-binding");
  });

  it("relays: wss:// as written, with a host", () => {
    for (const [r, ok] of [["wss://r.example/x", true], ["WSS://r.example", false], ["ws://r.example", false], ["wss://", false], ["", false]] as const)
      expect(validateOrder({ ...order, relays: [r] }, P, SERVICES), r).toBe(ok ? undefined : "invalid-relays");
  });

  it("numbers: decimals without leading zeros, at most 2^53 − 1", () => {
    expect(parseNumber("0")).toBe(0);
    expect(parseNumber(String(Number.MAX_SAFE_INTEGER))).toBe(Number.MAX_SAFE_INTEGER);
    for (const s of ["01", "-1", "1.0", "1e3", "", " 1", "9007199254740992", "9007199254740993", "1".repeat(400), undefined]) expect(parseNumber(s), String(s)).toBeUndefined();
  });

  it("an order received expired with invalid tags is dropped, not refused", () => {
    const r = makeRumor({ kind: KIND_ORDER, created_at: NOW, tags: [["count", "x"], ["expiration", String(NOW)]], content: "" }, pk(SK.ALICE));
    expect(decide({ pubkey: P, services: SERVICES, quoteTtl: 600 }, false, r, NOW, 0)).toEqual({ action: "drop" });
  });

  it("busy is checked after checks 1–8, and only with a bound", () => {
    const cfg = { pubkey: P, services: SERVICES, quoteTtl: 600, maxOpen: 1 };
    expect(decide(cfg, false, O, NOW, 1)).toMatchObject({ action: "refuse", reason: "busy" });
    const bad = makeRumor({ ...O, tags: O.tags.map((t) => (t[0] === "count" ? ["count", "0"] : t)) }, O.pubkey);
    expect(decide(cfg, false, bad, NOW, 1)).toMatchObject({ action: "refuse", reason: "count-out-of-range" });
    expect(decide({ ...cfg, maxOpen: 0 }, false, O, NOW, 99)).toMatchObject({ action: "quote", cap: { amount: 1n, unit: "sat" } });
    expect(decide(cfg, true, { ...O, kind: 1 }, NOW, 0)).toEqual({ action: "drop" });
  });

  it("the worked example's cost, and the cap is a ceiling", () => {
    const p = MAIN.prices.get("sha256d")!;
    expect(orderCost(p, parseZBit("12z00")!, 3)).toBe(1n);
    expect(orderCost(p, parseZBit("16z00")!, 3)).toBe(3n);
    expect(orderCost(p, parseZBit("17z00")!, 1)).toBe(2n);
    expect(orderCost({ ...p, amount: 0n }, parseZBit("20z00")!, 5)).toBe(0n);
    expect(orderCap({ ...MAIN, prices: new Map() }, order)).toBeUndefined();
  });

  it("property: the cost is the least integer at or above the exact cost", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: 10n ** 9n }), fc.integer({ min: 1, max: 60 }), fc.integer({ min: 0, max: 99 }), fc.integer({ min: 1, max: 1000 }), (amount, z, cc, count) => {
        const p = { amount, zbit: { z: 16, cc: 0 } };
        const c = orderCost(p, { z, cc }, count);
        const num = amount * BigInt(count) * weight({ z, cc });
        const den = weight(p.zbit);
        expect(c * den >= num).toBe(true);
        expect((c - 1n) * den < num || c === 0n).toBe(true);
      }),
    );
  });

  it("property: parseOrder and decide never throw", () => {
    const tag = fc.array(fc.oneof(fc.constantFrom("a", "e", "g", "z", "identity", "b", "count", "relay", "expiration", "12z00", "1", String(NOW + 9)), fc.string({ maxLength: 8 })), { minLength: 1, maxLength: 4 });
    fc.assert(
      fc.property(fc.array(tag, { maxLength: 10 }), (tags) => {
        const r = makeRumor({ kind: KIND_ORDER, created_at: NOW, tags, content: "" }, pk(SK.ALICE));
        parseOrder(r);
        decide({ pubkey: P, services: SERVICES, quoteTtl: 600 }, false, r, NOW, 0);
      }),
    );
  });
});

describe("snp06 quotes", () => {
  it("templates round-trip; invoices read from the HRP", () => {
    const q = { order: V.order_id, invoice: bolt11(), expiration: NOW + 600 };
    expect(parseQuote(quoteTemplate(q, NOW))).toEqual(q);
    expect(() => quoteTemplate({ ...q, invoice: "" }, NOW)).toThrow(TypeError);
    expect(parseQuote({ kind: KIND_STATUS, tags: quoteTemplate(q, NOW).tags })).toBeUndefined();
    expect(invoiceMsat(bolt11(), "lnbc")).toBe(1000n);
    expect(invoiceMsat("LNTBS25U1QQQ", "lntbs")).toBe(2_500_000n);
    expect(invoiceMsat(bolt11(), "bc")).toBeUndefined();
    expect(invoiceMsat("lnbc10n", "lnbc")).toBeUndefined();
  });

  it("the default margin is 60 s", () => {
    const q = makeRumor(quoteTemplate({ order: V.order_id, invoice: bolt11("lnbc10n", NOW, 60), expiration: NOW + 60 }, NOW), P);
    const c = { quote: q, order, orderId: V.order_id, terms: MAIN, network: "lnbc", paidBefore: false };
    expect(checkQuote({ ...c, now: NOW })).toEqual({ pay: false, reason: "expiring" });
    expect(checkQuote({ ...c, now: NOW - 1 })).toMatchObject({ pay: true });
  });
});

describe("snp06 statuses", () => {
  const n0 = V.delivered[0].record as string;

  it("templates round-trip and refuse what would not parse", () => {
    const s = { order: V.order_id, state: "failed" as const, reason: "stopped" as const, notes: [n0], part: { i: 1, n: 2 } };
    expect(parseStatus(statusTemplate(s, NOW))).toEqual(s);
    expect(() => statusTemplate({ order: V.order_id, state: "failed", notes: [] }, NOW)).toThrow(TypeError);
    expect(() => statusTemplate({ order: V.order_id, state: "done", reason: "stopped", notes: [] }, NOW)).toThrow(TypeError);
  });

  it("split for size: parts in order, each within the limit", () => {
    const notes = V.delivered.map((d: { record: string }) => d.record) as string[];
    const s = { order: V.order_id, state: "done" as const, notes };
    expect(statusRumors(s, P, NOW)).toHaveLength(1);
    const whole = statusRumors(s, P, NOW)[0]!;
    const limit = utf8ToBytes(JSON.stringify(whole)).length - 1;
    const parts = statusRumors(s, P, NOW, limit);
    expect(parts.length).toBeGreaterThan(1);
    const read = parts.map((r) => parseStatus(r)!);
    expect(read.flatMap((x) => x.notes)).toEqual(notes);
    read.forEach((x, i) => expect(x).toMatchObject({ order: V.order_id, state: "done", part: { i: i + 1, n: parts.length } }));
    for (const r of parts) expect(utf8ToBytes(JSON.stringify(r)).length).toBeLessThanOrEqual(limit);
    expect(() => statusRumors(s, P, NOW, 200)).toThrow(RangeError);
  });
});

describe("snp06 order book", () => {
  const cfg = { pubkey: P, services: { main: MAIN, free: FREE }, quoteTtl: 600 };

  it("refuses a bad config", () => {
    expect(() => new OrderBook({ ...cfg, pubkey: "x" })).toThrow(TypeError);
    expect(() => new OrderBook({ ...cfg, quoteTtl: -1 })).toThrow(TypeError);
    expect(() => new OrderBook({ ...cfg, quoteTtl: 0 })).toThrow(TypeError);
  });

  it("an issuer without an invoice leaves the order unheld; one that throws sends nothing and ends no order", async () => {
    const book = new OrderBook(cfg);
    expect(await book.receive(O, NOW, () => undefined)).toEqual([]);
    expect(book.get(V.order_id)).toBeUndefined();
    await book.receive(O, NOW, async () => bolt11());
    expect(book.get(V.order_id)).toMatchObject({ taken: true, quote: { invoice: bolt11(), expiration: NOW + 600 }, paid: false });
    const other = makeRumor({ ...O, created_at: NOW + 1 }, O.pubkey);
    const err = await book.receive(other, NOW + 600, () => {
      throw new Error("wallet down");
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(IssueError);
    expect(book.get(other.id)).toBeUndefined();
    expect(book.get(V.order_id)?.state).toBeUndefined(); // expired, not ended before its lookup
    expect(book.expired(NOW + 600)).toEqual([V.order_id]);
  });

  it("concurrent receives of one order make one order", async () => {
    const book = new OrderBook(cfg);
    let n = 0;
    const issue = async () => bolt11("lnbc10n", NOW, 600, "qpzry"[n++ % 5]);
    const [a, b] = await Promise.all([book.receive(O, NOW, issue), book.receive(O, NOW, issue)]);
    expect(a.map(compact)).toEqual(b.map(compact));
    expect(book.open()).toBe(1);
  });

  it("a resent quote keeps its rumor; a stop needs a taken order and a stop reason", async () => {
    const book = new OrderBook(cfg);
    const [q1] = await book.receive(O, NOW, () => bolt11());
    const [q2] = await book.receive(O, NOW + 5, () => bolt11("lnbc10n", NOW, 600, "z"));
    expect(makeRumor(messageTemplate(q2!), P).id).toBe(makeRumor(messageTemplate(q1!), P).id);
    expect(book.stop(V.order_id, "busy" as never, NOW + 6)).toEqual([]);
    expect(book.stop("00".repeat(32), "stopped", NOW + 6)).toEqual([]);
    expect(book.stop(V.order_id, "stopped", NOW + 6).map(compact)).toEqual([{ kind: KIND_STATUS, e: V.order_id, state: "failed", reason: "stopped", notes: [] }]);
    expect(book.paid(V.order_id, NOW + 7, NOW + 7)).toEqual([]);
    book.forget(NOW + 6 + KEEP - 1);
    expect(book.get(V.order_id)).toBeDefined();
    book.forget(Math.max(NOW + 6 + KEEP, order.expiration));
    expect(book.get(V.order_id)).toBeUndefined();
  });

  it("mined takes bytes too", async () => {
    const book = new OrderBook(cfg);
    const free = orderRumor({ ...order, service: `31724:${P}:free`, version: V.announcement_free.id, count: 1, expiration: NOW + 600 }, O.pubkey, NOW);
    await book.receive(free, NOW, () => undefined);
    book.start(free.id, NOW + 1);
    const done = book.mined(free.id, fromHex(V.delivered[0].record), NOW + 2);
    expect(done.map(compact)).toEqual([{ kind: KIND_STATUS, e: free.id, state: "done", notes: [V.delivered[0].record] }]);
  });
});

describe("snp06 customer", () => {
  it("needs the order's id and a provider service", () => {
    const ledger = new DeliveryLedger();
    expect(() => new Customer({ order, orderId: "x", terms: MAIN, ledger, network: "lnbc" })).toThrow(TypeError);
    expect(() => new Customer({ order: { ...order, service: "31725:x:main" }, orderId: V.order_id, terms: MAIN, ledger, network: "lnbc" })).toThrow(TypeError);
  });

  it("paid only after a quote was accepted; a failed status carries its reason", () => {
    const c = new Customer({ order, orderId: V.order_id, terms: MAIN, ledger: new DeliveryLedger(), network: "lnbc" });
    c.paid();
    expect(c.phase).toBe("placed");
    const st = makeRumor(statusTemplate({ order: V.order_id, state: "failed", reason: "unavailable", notes: [] }, NOW), P);
    expect(c.status(st)).toEqual({ phase: "failed", reason: "unavailable", notes: [] });
    expect(c.reason).toBe("unavailable");
    expect(c.status(makeRumor(statusTemplate({ order: V.order_id, state: "done", notes: [] }, NOW), P))).toMatchObject({ phase: "failed" });
  });
});

describe("snp06 delivery ledger", () => {
  const recs = V.delivered.map((d: { record: string }) => d.record) as string[];

  it("a note listed again by a later status of the same order is checked once", () => {
    const l = new DeliveryLedger();
    l.receive("o1", order, recs.slice(0, 1));
    expect(l.receive("o1", order, recs).map((d) => d.counted)).toEqual([true, true, true]);
    expect(l.counted("o1").length).toBe(3);
  });

  it("at most count passing notes count; the rest are filled", () => {
    const l = new DeliveryLedger();
    const out = l.receive("o1", { ...order, count: 2 }, recs);
    expect(out.map((d) => [d.counted, d.filled ?? false])).toEqual([[true, false], [true, false], [false, true]]);
    expect(l.has(order.identity, out[2]!.key!)).toBe(true);
  });

  it("received keys hold across orders, per identity; a note is received once it passes check 1", () => {
    const l = new DeliveryLedger();
    l.receive("o1", order, recs);
    const bob = { ...order, identity: pk(SK.BOB) };
    expect(l.receive("o2", bob, [recs[0]!])[0]).toMatchObject({ failed: 2 });
    expect(l.has(pk(SK.BOB), l.counted("o1")[0]!)).toBe(false);
    expect(l.has(order.identity, l.counted("o1")[0]!)).toBe(true);
    const fresh = mineRecord({ algorithm: "sha256d", identity: pkBytes(SK.ALICE), zbit: { z: 12, cc: 0 }, binding: fromHex(order.binding!) }, { start: 9n * 10n ** 6n });
    expect(l.receive("o3", order, [Buffer.from(fresh).toString("hex")])[0]).toMatchObject({ counted: true });
    expect(checkDeliveredNote(order, "zz", l).failed).toBe(1);
  });

  it("a note that failed checks 2 or 3 was still received: delivered again it fails check 4", () => {
    const l = new DeliveryLedger();
    expect(l.receive("o1", { ...order, z: "30z00" }, [recs[0]!])[0]).toMatchObject({ failed: 3, counted: false });
    expect(l.receive("o2", { ...order, identity: pk(SK.BOB) }, [recs[1]!])[0]).toMatchObject({ failed: 2 });
    const again = l.receive("o3", order, recs);
    expect(again.map((d) => [d.failed, d.counted])).toEqual([[4, false], [4, false], [undefined, true]]);
  });

  it("an unbound order wants an empty binding", () => {
    const { binding: _b, ...unbound } = order;
    expect(checkDeliveredNote(unbound, recs[0]!, new DeliveryLedger()).failed).toBe(2);
  });
});

// R3-A-09: terms carry the version and address they were read from; a customer refuses terms of another version or
// service than its order names, in the Customer and in checkQuote.
describe("R3-A-09 terms of the order's version", () => {
  it("termsOf sets version and address; Customer and checkQuote refuse others", () => {
    expect(MAIN.version).toBe(V.announcement.id);
    expect(MAIN.address).toBe(order.service);
    expect(termsForOrder(MAIN, order)).toBe(true);
    const others = V.quotes.filter((c: { announcement: { id: string } }) => c.announcement.id !== V.announcement.id);
    expect(others.length).toBeGreaterThan(0);
    for (const c of others) {
      const other = terms(c.announcement);
      expect(() => checkQuote({ quote: c.quote, order, orderId: V.order_id, terms: other, now: c.now, network: c.network, margin: c.margin, paidBefore: c.paid_before }), c.case).toThrow(TermsVersionError);
      expect(() => new Customer({ order, orderId: V.order_id, terms: other, ledger: new DeliveryLedger(), network: "lnbc" }), c.case).toThrow(TermsVersionError);
      const po = parseOrder(c.order);
      if (!po.ok) throw new Error(po.error);
      expect(() => new Customer({ order: po.order, orderId: eventId(c.order), terms: other, ledger: new DeliveryLedger(), network: "lnbc" })).not.toThrow();
    }
    for (const bad of [{ ...MAIN, version: undefined }, { ...MAIN, address: undefined }, { ...MAIN, address: `${order.service}x` }])
      expect(() => new Customer({ order, orderId: V.order_id, terms: bad, ledger: new DeliveryLedger(), network: "lnbc" })).toThrow(TermsVersionError);
  });
});

// R4-B-04: a status that is not final lists only the notes not yet listed (from); final statuses and answers list every
// note; the customer holds notes by index and a status past them is a gap that applies nothing and asks for a resend.
describe("R4-B-04 status deltas", () => {
  const notes: string[] = V.delivered.map((d: { record: string }) => d.record);
  it("the provider lists only the note mined; done and an answer list every note", async () => {
    const book = new OrderBook({ pubkey: P, services: SERVICES, quoteTtl: 600 });
    const free = orderRumor({ ...order, service: `31724:${P}:free`, version: V.announcement_free.id, count: 3, expiration: NOW + 600 }, O.pubkey, NOW);
    await book.receive(free, NOW, () => undefined);
    book.start(free.id, NOW + 1);
    const a = book.mined(free.id, notes[0]!, NOW + 2).map(compact);
    const b = book.mined(free.id, notes[1]!, NOW + 3).map(compact);
    const c = book.mined(free.id, notes[2]!, NOW + 4).map(compact);
    expect(a).toEqual([{ kind: KIND_STATUS, e: free.id, state: "mining", notes: [notes[0]] }]);
    expect(b).toEqual([{ kind: KIND_STATUS, e: free.id, state: "mining", notes: [notes[1]], from: 1 }]);
    expect(c).toEqual([{ kind: KIND_STATUS, e: free.id, state: "done", notes }]);
    expect((await book.receive(free, NOW + 5, () => undefined)).map(compact)).toEqual(c);
  });

  it("the customer holds notes by index; a gap applies nothing, across a restart", () => {
    const received = new MemoryReceived();
    const checked = new MemoryChecked();
    const phases = new MemoryPhases();
    const open = () => new Customer({ order, orderId: V.order_id, terms: MAIN, ledger: new DeliveryLedger(undefined, { received, checked }), network: "lnbc", store: phases });
    const st = (state: "mining" | "done", from: number, ns: string[]) => makeRumor(statusTemplate({ order: V.order_id, state, notes: ns, ...(from ? { from } : {}) }, NOW), P);
    expect(open().status(st("mining", 0, [notes[0]!]))?.resend).toBeUndefined();
    expect(open().held).toBe(1);
    const gap = open().status(st("mining", 2, [notes[2]!]));
    expect(gap).toEqual({ phase: "mining", notes: [], resend: true });
    expect(open().held).toBe(1);
    expect(open().counted().length).toBe(1);
    const c = open();
    expect(c.status(st("mining", 1, [notes[1]!, notes[2]!]))?.resend).toBeUndefined();
    expect(c.held).toBe(3);
    expect(open().held).toBe(3);
  });

  it("each part carries the from of its own first note; a final status or first part with another from is not valid", () => {
    const s = { order: V.order_id, state: "mining" as const, notes, from: 5 };
    const one = statusRumors(s, P, NOW);
    const parts = statusRumors(s, P, NOW, JSON.stringify(one[0]).length - 100);
    expect(parts.length).toBeGreaterThan(1);
    let want = 5;
    for (const r of parts) {
      const p = parseStatus(r)!;
      expect(p.from ?? 0).toBe(want);
      want = statusEnd(p);
    }
    expect(want).toBe(5 + notes.length);
    const t = (tags: string[][]) => ({ kind: KIND_STATUS, tags: [["e", V.order_id], ...tags] });
    expect(parseStatus(t([["state", "done"], ["note", notes[1]!], ["from", "1"]]))).toBeUndefined();
    expect(parseStatus(t([["state", "failed"], ["reason", "stopped"], ["from", "2"]]))).toBeUndefined();
    expect(parseStatus(t([["state", "done"], ["note", notes[1]!], ["from", "1"], ["part", "1", "2"]]))).toBeUndefined();
    expect(parseStatus(t([["state", "done"], ["note", notes[1]!], ["from", "1"], ["part", "2", "2"]]))?.from).toBe(1);
  });

  it("mergeStatus replaces an unsent status by a later one listing every note either lists", () => {
    const a = { order: "o", state: "mining" as const, notes: ["aa", "bb"], from: 3 };
    const b = { order: "o", state: "mining" as const, notes: ["cc"], from: 5 };
    expect(mergeStatus(a, b)).toEqual({ order: "o", state: "mining", notes: ["aa", "bb", "cc"], from: 3 });
    expect(mergeStatus(b, a)).toEqual({ order: "o", state: "mining", notes: ["aa", "bb", "cc"], from: 3 });
    expect(mergeStatus(a, { order: "o", state: "mining", notes: ["00", "11", "22", "aa", "bb", "cc"] })).toEqual({ order: "o", state: "mining", notes: ["00", "11", "22", "aa", "bb", "cc"] });
    expect(() => mergeStatus(a, { order: "o", state: "mining", notes: ["ee"], from: 6 })).toThrow(StatusMergeError);
    expect(() => mergeStatus(a, { ...b, order: "p" })).toThrow(StatusMergeError);
    expect(() => mergeStatus(a, { order: "o", state: "queued", notes: [], from: 5 })).toThrow(StatusMergeError);
  });
});

// R5-D-11: the replacement rule (mergeStatus) and the split (statusRumors, each part's from), as the vectors state.
describe("R5-D-11 status merge and split", () => {
  it.each<{ case: string; earlier: Rumor; later: Rumor; expect: { state: string; reason: string | null; from: number; notes: string[] } | null }>(V.status_merge)(
    "merge: $case",
    (c) => {
      const a = parseStatus(c.earlier)!;
      const b = parseStatus(c.later)!;
      if (c.expect === null) {
        expect(() => mergeStatus(a, b)).toThrow(StatusMergeError);
        return;
      }
      const m = mergeStatus(a, b);
      expect({ state: m.state, reason: m.reason ?? null, from: m.from ?? 0, notes: [...m.notes] }).toEqual(c.expect);
      expect(m.part).toBeUndefined();
    },
  );

  it.each<{ case: string; rumor: Rumor; max_bytes: number | null; expect: { from: number; part: [number, number] | null; notes: number }[] | null }>(V.status_split)(
    "split: $case",
    (c) => {
      const run = () => statusRumors(parseStatus(c.rumor)!, c.rumor.pubkey, c.rumor.created_at, c.max_bytes ?? undefined);
      if (c.expect === null) {
        expect(run).toThrow(RangeError);
        return;
      }
      const parts = run().map((r) => parseStatus(r)!);
      expect(parts.map((p) => ({ from: p.from ?? 0, part: p.part ? [p.part.i, p.part.n] : null, notes: p.notes.length }))).toEqual(c.expect);
    },
  );
});
