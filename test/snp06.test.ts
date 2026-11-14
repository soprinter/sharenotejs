import fc from "fast-check";
import { fromHex, sha256Hex } from "../src/bytes.js";
import { mineRecord, parseZBit, weight } from "../src/snp01/index.js";
import { type ProviderAnnouncement, parseProvider } from "../src/snp03/index.js";
import {
  type Order,
  DeliveryLedger,
  checkDeliveredNote,
  checkQuote,
  isOrderId,
  orderCost,
  orderRequest,
  orderStatusAuth,
  orderUrl,
  parseOrderResponse,
  parseOrderStatus,
  validateOrder,
} from "../src/snp06/index.js";
import { NOW, SK, pk, pkBytes, vector } from "./helpers.js";

const V = vector("snp06.json");
const provider: ProviderAnnouncement = (() => {
  const r = parseProvider(V.announcement);
  if (!r.ok) throw new Error(r.reason);
  return r.value;
})();
const order: Order = V.order;

describe("snp06 vectors", () => {
  it("the announcement and the order's cost", () => {
    expect(V.announcement_signature_valid).toBe(true);
    expect(validateOrder(JSON.stringify(order), provider)).toMatchObject({ ok: true });
    expect(orderCost(provider.prices[0]!, parseZBit(order.z)!, order.count)).toBe(BigInt(V.cost.amount));
  });

  it("three delivered notes pass and count", () => {
    const ledger = new DeliveryLedger();
    const out = ledger.receive("o1", order, V.delivered.map((d: { record: string }) => d.record));
    expect(out.map((d) => d.counted)).toEqual([true, true, true]);
    expect(out.map((d) => d.key)).toEqual(V.delivered.map((d: { H: string }) => `sha256d:${d.H}`));
  });

  it.each<{ case: string; check: number; record: string }>(V.rejected)("fails: $case (check $check)", (c) => {
    const received = new Set<string>(V.delivered.map((d: { H: string }) => `sha256d:${d.H}`));
    expect(checkDeliveredNote(order, c.record, received).failed).toBe(c.check);
  });

  it("the ledger refuses a re-delivery in a later order", () => {
    const ledger = new DeliveryLedger();
    ledger.receive("o1", order, V.delivered.map((d: { record: string }) => d.record));
    const again = ledger.receive("o2", order, [V.delivered[0].record]);
    expect(again[0]).toMatchObject({ counted: false, failed: 4 });
  });
});

describe("snp06 orders", () => {
  it.each<[string, Record<string, unknown>, string | undefined]>([
    ["not an object", null as never, undefined],
    ["unknown algorithm", { g: "scrypt" }, "unknown-algorithm"],
    ["z not a Z-bit", { z: "12z0" }, undefined],
    ["z above the announced", { z: "24z01" }, "z-too-large"],
    ["identity not x-only", { identity: "00".repeat(32) }, "invalid-identity"],
    ["binding uppercase", { binding: "AB" }, "invalid-binding"],
    ["binding odd", { binding: "abc" }, "invalid-binding"],
    ["binding over 1024 bytes", { binding: "00".repeat(1025) }, "invalid-binding"],
    ["count 0", { count: 0 }, "count-out-of-range"],
    ["count above max", { count: 101 }, "count-out-of-range"],
    ["count not an integer", { count: 1.5 }, "count-out-of-range"],
    ["relays not wss", { relays: ["https://r.example"] }, "invalid-relays"],
    ["relays not an array", { relays: "wss://r.example" }, "invalid-relays"],
    ["quote not a quote id", { quote: "a b" }, "unknown-quote"],
  ])("refuses %s (%s)", (_n, patch, code) => {
    const r = validateOrder(JSON.stringify(patch === null ? null : { ...order, ...patch }), provider);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.code).toBe(code);
  });

  it("vectors: order bodies as sent", () => {
    expect(V.order_bodies.length).toBeGreaterThan(0);
    for (const c of V.order_bodies as { case: string; body: string; valid: boolean }[]) expect(validateOrder(c.body, provider).ok, c.case).toBe(c.valid);
  });

  it("reads count only as a JSON integer as written", () => {
    const body = (count: string) => JSON.stringify({ ...order, count: 0 }).replace('"count":0', `"count":${count}`);
    expect(validateOrder(body("3"), provider).ok).toBe(true);
    expect(validateOrder(body(" 3 "), provider).ok).toBe(true);
    for (const c of ["3.0", "3e0", "0.3e1", "30e-1", '"3"', "-3"]) {
      const r = validateOrder(body(c), provider);
      expect(r.ok, c).toBe(false);
      if (!r.ok) expect(r.code, c).toBe("count-out-of-range");
    }
    expect(validateOrder("not json", provider)).toEqual({ ok: false, error: "the order is not a JSON object" });
    expect(validateOrder("[]", provider)).toEqual({ ok: false, error: "the order is not a JSON object" });
  });

  it("accepts the edges", () => {
    for (const patch of [{ z: "24z00" }, { count: 100 }, { binding: "" }, { binding: "00".repeat(1024) }, { relays: [] }, { relays: ["wss://r.example"] }, { quote: "q7" }])
      expect(validateOrder(JSON.stringify({ ...order, ...patch }), provider).ok, JSON.stringify(patch).slice(0, 40)).toBe(true);
  });

  it("the worked example's cost, and the cap is a ceiling", () => {
    const p = provider.prices[0]!;
    expect(orderCost(p, parseZBit("12z00")!, 3)).toBe(1n);
    expect(orderCost(p, parseZBit("16z00")!, 3)).toBe(3n);
    expect(orderCost(p, parseZBit("17z00")!, 1)).toBe(2n);
    expect(orderCost({ ...p, amount: 0n }, parseZBit("20z00")!, 5)).toBe(0n);
  });

  it("property: the cost is the least integer at or above the exact cost", () => {
    fc.assert(fc.property(fc.bigInt({ min: 0n, max: 10n ** 9n }), fc.integer({ min: 1, max: 60 }), fc.integer({ min: 0, max: 99 }), fc.integer({ min: 1, max: 1000 }), (amount, z, cc, count) => {
      const p = { amount, unit: "sat", algorithm: "sha256d", zbit: { z: 16, cc: 0 } };
      const c = orderCost(p, { z, cc }, count);
      const num = amount * BigInt(count) * weight({ z, cc });
      const den = weight(p.zbit);
      expect(c * den >= num).toBe(true);
      expect((c - 1n) * den < num || c === 0n).toBe(true);
    }));
  });

  it("order ids", () => {
    expect(isOrderId("a-B_9")).toBe(true);
    expect(isOrderId("x".repeat(64))).toBe(true);
    for (const s of ["", "x".repeat(65), "a b", "a/b", 7]) expect(isOrderId(s)).toBe(false);
    expect(() => orderUrl("https://prov.example", "../x")).toThrow(TypeError);
  });

  it("requests carry NIP-98 with payload for POST", () => {
    const r = orderRequest("https://prov.example", order, NOW);
    expect(r.url).toBe("https://prov.example/orders");
    expect(JSON.parse(r.body)).toEqual(order);
    expect(r.auth.tags).toEqual([["u", r.url], ["method", "POST"], ["payload", sha256Hex(r.body)]]);
    expect(orderStatusAuth("https://prov.example", "abc", NOW).tags).toEqual([["u", "https://prov.example/orders/abc"], ["method", "GET"]]);
  });
});

describe("snp06 responses and quotes", () => {
  it("reads each response", () => {
    expect(parseOrderResponse(202, JSON.stringify({ order: "o1" }))).toEqual({ kind: "accepted", order: "o1" });
    expect(parseOrderResponse(202, JSON.stringify({ order: "" }))).toBeUndefined();
    expect(parseOrderResponse(400, JSON.stringify({ error: "no", code: "z-too-large" }))).toEqual({ kind: "refused", error: "no", code: "z-too-large" });
    expect(parseOrderResponse(400, JSON.stringify({ error: "no" }))).toEqual({ kind: "refused", error: "no" });
    expect(parseOrderResponse(400, JSON.stringify({ error: "no", code: "nope" }))).toBeUndefined();
    expect(parseOrderResponse(400, JSON.stringify({}))).toBeUndefined();
    expect(parseOrderResponse(402, JSON.stringify({ amount: "1", unit: "sat", quote: "q7" }))).toEqual({ kind: "payment", amount: 1n, unit: "sat", quote: "q7" });
    expect(parseOrderResponse(402, JSON.stringify({ amount: "1", unit: "sat", quote: "q7", expires: 99 }))).toMatchObject({ expires: 99 });
    expect(parseOrderResponse(402, JSON.stringify({ amount: 1, unit: "sat", quote: "q7" }))).toBeUndefined();
    expect(parseOrderResponse(402, JSON.stringify({ amount: "01", unit: "sat", quote: "q7" }))).toBeUndefined();
    expect(parseOrderResponse(402, JSON.stringify({ amount: "1", unit: "sat", quote: "q7", expires: "99" }))).toBeUndefined();
    expect(parseOrderResponse(401, JSON.stringify(null))).toEqual({ kind: "unauthorized" });
    expect(parseOrderResponse(401, "")).toEqual({ kind: "unauthorized" });
    for (const e of ["99.0", "9.9e1", "990e-1"]) expect(parseOrderResponse(402, `{"amount": "1", "unit": "sat", "quote": "q7", "expires": ${e}}`), e).toBeUndefined();
    expect(parseOrderResponse(402, '{"amount": "1", "unit": "sat", "quote": "q7", "expires": 99}')).toMatchObject({ expires: 99 });
    expect(parseOrderResponse(500, JSON.stringify({}))).toBeUndefined();
  });

  it("checks a quote against the announced cap, unit and expiry", () => {
    const due = { kind: "payment" as const, amount: 1n, unit: "sat", quote: "q7" };
    expect(checkQuote(due, provider, order, NOW)).toEqual({ ok: true });
    expect(checkQuote({ ...due, amount: 2n }, provider, order, NOW)).toEqual({ ok: false, reason: "over-cap" });
    expect(checkQuote({ ...due, unit: "msat" }, provider, order, NOW)).toEqual({ ok: false, reason: "unit" });
    expect(checkQuote({ ...due, expires: NOW + 30 }, provider, order, NOW)).toEqual({ ok: false, reason: "expiring" });
    expect(checkQuote({ ...due, expires: NOW - 1 }, provider, order, NOW)).toEqual({ ok: false, reason: "expiring" });
    expect(checkQuote({ ...due, expires: NOW + 3600 }, provider, order, NOW)).toEqual({ ok: true });
    expect(checkQuote({ ...due, amount: 10n ** 9n }, { ...provider, prices: [] }, order, NOW)).toEqual({ ok: true });
  });

  it("reads order statuses", () => {
    const s = { ...order, status: "done", notes: V.delivered.map((d: { record: string }) => d.record) };
    expect(parseOrderStatus(JSON.stringify(s))).toEqual(s);
    expect(parseOrderStatus(JSON.stringify({ ...s, status: "paid" }))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify({ ...s, notes: ["ZZ"] }))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify({ ...s, error: 1 }))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify({ status: "mining", notes: [] }))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify(null))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify(s).replace('"count":3', '"count":3.0'))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify({ ...s, extra: 1 }))).toEqual(s);
    expect(parseOrderStatus(JSON.stringify({ ...s, relays: "wss://r.example" }))).toBeUndefined();
    expect(parseOrderStatus(JSON.stringify({ ...s, status: "failed", error: "out of hashrate" }))).toMatchObject({ error: "out of hashrate" });
  });
});

describe("snp06 delivery ledger", () => {
  const recs = V.delivered.map((d: { record: string }) => d.record);

  it("a note listed again by a later read of the same order is checked once", () => {
    const l = new DeliveryLedger();
    l.receive("o1", order, recs.slice(0, 1));
    const second = l.receive("o1", order, recs);
    expect(second.map((d) => d.counted)).toEqual([true, true, true]);
    expect(l.counted("o1").length).toBe(3);
  });

  it("at most count passing notes count", () => {
    const l = new DeliveryLedger();
    const out = l.receive("o1", { ...order, count: 2 }, recs);
    expect(out.map((d) => [d.counted, d.surplus ?? false])).toEqual([[true, false], [true, false], [false, true]]);
    expect(l.hasReceived(order.identity, out[2]!.key!)).toBe(true);
  });

  it("received keys hold across orders; a note is received once it passes check 1", () => {
    const l = new DeliveryLedger();
    l.receive("o1", order, recs);
    const bob = { ...order, identity: pk(SK.BOB) };
    expect(l.receive("o2", bob, [recs[0]])[0]).toMatchObject({ failed: 2 });
    expect(l.hasReceived(pk(SK.BOB), l.counted("o1")[0]!)).toBe(false);
    expect(l.hasReceived(order.identity, l.counted("o1")[0]!)).toBe(true);
    const fresh = mineRecord({ algorithm: "sha256d", identity: pkBytes(SK.ALICE), zbit: { z: 12, cc: 0 }, binding: fromHex(order.binding), }, { start: 9n * 10n ** 6n });
    const hex = Buffer.from(fresh).toString("hex");
    expect(l.receive("o3", order, [hex])[0]).toMatchObject({ counted: true });
    expect(checkDeliveredNote(order, "zz", new Set()).failed).toBe(1);
  });

  it("a note that failed checks 2 or 3 was still received: delivered again it fails check 4", () => {
    const l = new DeliveryLedger();
    const big = { ...order, z: "30z00" };
    expect(l.receive("o1", big, [recs[0]])[0]).toMatchObject({ failed: 3, counted: false });
    const bob = { ...order, identity: pk(SK.BOB) };
    expect(l.receive("o2", bob, [recs[1]])[0]).toMatchObject({ failed: 2 });
    const again = l.receive("o3", order, [recs[0], recs[1], recs[2]]);
    expect(again.map((d) => [d.failed, d.counted])).toEqual([[4, false], [4, false], [undefined, true]]);
  });

  it("checks run in order: a received note of another order fails check 2, not 4", () => {
    const l = new DeliveryLedger();
    l.receive("o1", order, recs);
    expect(l.receive("o2", { ...order, z: "30z00" }, [recs[0]])[0]).toMatchObject({ failed: 3 });
    expect(l.receive("o3", { ...order, binding: "00" }, [recs[1]])[0]).toMatchObject({ failed: 2 });
    expect(checkDeliveredNote(order, "00", new Set()).failed).toBe(1);
  });
});
