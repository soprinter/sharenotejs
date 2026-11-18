import fc from "fast-check";
import { fromHex, toHex } from "../src/bytes.js";
import { signEvent } from "../src/nostr.js";
import { decodeRecord, encodeRecord, mineRecord, parseZBit } from "../src/snp01/index.js";
import {
  type PriceList,
  type SessionStore,
  EPOCH_LIMIT,
  EpochClock,
  EpochRangeError,
  MAX_NUMBER,
  MAX_SESSION,
  MemorySpentSet,
  NO_PRICE_STATUS,
  answerCall,
  callerProofHeader,
  callerProofTemplate,
  checkPayment,
  formatPaymentHeader,
  formatPriceHeader,
  isMcpNoPriceError,
  isSessionToken,
  listElements,
  mcpNoPriceError,
  mcpPaymentError,
  mcpPaymentMeta,
  mcpPaymentNotes,
  mcpPayOrigin,
  parseMcpPaymentError,
  parsePaymentHeader,
  parsePriceHeader,
  paymentBinding,
  paymentDigest,
  refusalHeaders,
  sameService,
  serializeOrigin,
  validSchedule,
} from "../src/snp09/index.js";
import { NOW, SK, pkBytes, sk, vector } from "./helpers.js";

const V = vector("snp09.json");
const list = (() => {
  const r = parsePriceHeader(V.price_header);
  if (!r.ok) throw new Error(r.reason);
  return r.value;
})();
const ORIGIN = V.origin;
const mine = (z: number, epoch = 7, start = 0n, identity = pkBytes(SK.ALICE), origin = ORIGIN) =>
  mineRecord({ algorithm: "sha256d", identity, zbit: { z, cc: 0 }, binding: paymentBinding(origin, epoch) }, { start });

describe("snp09 vectors", () => {
  it("the price header", () => {
    expect(list).toEqual({ prices: [{ g: "sha256d", z: { z: 12, cc: 0 } }], service: { epoch: 7, until: 1731003600, period: 3600, max: 16 } });
    expect(formatPriceHeader(list)).toBe(V.price_header);
  });

  it("the payment binding", () => {
    expect(toHex(paymentBinding(V.binding.origin, V.binding.epoch))).toBe(V.binding.hex);
    expect(serializeOrigin("HTTPS://API.Example:443/v1/run?x=1")).toBe(ORIGIN);
  });

  it("service answers in order against one spent-set", async () => {
    const spent = new MemorySpentSet();
    for (const c of V.payments) {
      const prices = { ...list, service: { ...list.service, ...(c.size !== 256 ? { size: c.size } : {}) } };
      const r = await checkPayment({ notes: c.notes, prices, origin: ORIGIN, epochs: [c.now_epoch, c.now_epoch - 1], spent });
      expect(r.ok ? 200 : 402, c.case).toBe(c.status);
      if (!r.ok) expect([r.error, r.check], c.case).toEqual([c.error, c.check]);
    }
  });
});

describe("snp09 vectors: keyed calls and sessions", () => {
  const header = (h: string): PriceList => {
    const r = parsePriceHeader(h);
    if (!r.ok) throw new Error(r.reason);
    return r.value;
  };

  it("keyed calls in order on one spent-set, each by its caller proof", async () => {
    const prices = header(V.keyed.price_header);
    expect(prices.service.keyed).toBe(true);
    const spent = new MemorySpentSet();
    for (const c of V.keyed.calls) {
      const call = { ...(c.auth !== "" ? { auth: c.auth } : {}), requestTarget: c.target, method: c.method, now: c.now, ...(c.body !== null ? { body: fromHex(c.body) } : {}) };
      const r = await checkPayment({ notes: c.notes, prices, origin: ORIGIN, epochs: [7, 6], spent, call });
      expect(r.ok ? [200, null, null] : [402, r.error, r.check], c.case).toEqual([c.status, c.error, c.check]);
    }
  });

  it("a service with sessions: tokens issued, covering, expired, unknown", async () => {
    const prices = header(V.sessions.price_header);
    const spent = new MemorySpentSet();
    const live = new Map<string, number>();
    let n = 0;
    const sessions: SessionStore = {
      issue: (expiresAt) => {
        const t = `t${n++}`;
        live.set(t, expiresAt);
        return t;
      },
      valid: (token, now) => (live.get(token) ?? -1) > now,
    };
    const issued: (string | undefined)[] = [];
    for (const c of V.sessions.calls) {
      const token: string | undefined = c.token_from !== null ? issued[c.token_from] : (c.token ?? undefined);
      const a = await answerCall({ notes: c.notes, prices, origin: ORIGIN, epochs: [7, 6], spent, sessions, now: c.now, ...(token !== undefined ? { session: token } : {}) });
      const session = a.status === 200 ? a.session : undefined;
      issued.push(session);
      const error = a.status === 402 ? (a.error ?? null) : null;
      const covered = a.status === 200 && a.payment === undefined;
      expect([a.status, error, session !== undefined, covered], c.case).toEqual([c.status, c.error, c.issued, c.covered]);
    }
  });
});

describe("snp09 price header", () => {
  const base = "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16";
  it("whitespace, repeated lines, unknown keys, order, optional fields", () => {
    const two = parsePriceHeader([` g=sha256d ; z=12z00;epoch=7;until=1731003600;period=3600;max=16;foo=bar `, `max=16;period=3600;until=1731003600;epoch=7;z=10z00;g=scrypt`]);
    expect(two).toMatchObject({ ok: true, value: { prices: [{ g: "sha256d" }, { g: "scrypt", z: { z: 10, cc: 0 } }] } });
    const opt = parsePriceHeader(`${base};size=4096;keyed=1`);
    expect(opt).toMatchObject({ ok: true, value: { service: { size: 4096, keyed: true } } });
    if (opt.ok) expect(parsePriceHeader(formatPriceHeader(opt.value))).toEqual(opt);
    const sess = parsePriceHeader(`${base};session=600`);
    expect(sess).toMatchObject({ ok: true, value: { service: { session: 600 } } });
    if (sess.ok) expect(parsePriceHeader(formatPriceHeader(sess.value))).toEqual(sess);
    expect(parsePriceHeader(`${base};keyed=1;session=600`)).toEqual({ ok: false, reason: "keyed-session" }); // P3F7-3
    expect(parsePriceHeader(`g=sha256d-aux;z=12z00;epoch=7;until=1;period=1;max=16;size=2048`).ok).toBe(true);
  });

  it("empty parameters are skipped, unknown keys ignored even repeated, session 0 refused", () => {
    expect(parsePriceHeader(`g=sha256d;;z=12z00;epoch=7;until=1731003600;period=3600;max=16;`)).toEqual(parsePriceHeader(base));
    expect(parsePriceHeader(` ; ${base} ; ; `)).toEqual(parsePriceHeader(base));
    expect(parsePriceHeader(`${base};colour=blue;colour=red`)).toEqual(parsePriceHeader(base));
    expect(parsePriceHeader(`${base};session=0`)).toEqual({ ok: false, reason: "range" });
    expect(parsePriceHeader(`${base};=x`)).toEqual({ ok: false, reason: "syntax" });
  });

  it("service fields are compared after defaults; size 256 is never echoed", () => {
    const two = parsePriceHeader(`${base},${base.replace("g=sha256d", "g=scrypt")};size=256`);
    expect(two.ok).toBe(true);
    if (!two.ok) return;
    expect(two.value.service).not.toHaveProperty("size");
    expect(formatPriceHeader(two.value)).toBe(`${base},${base.replace("g=sha256d", "g=scrypt")}`);
    expect(mcpPaymentError(ORIGIN, two.value).data.prices.every((p) => !("size" in p))).toBe(true);
    const explicit = { ...two.value, service: { ...two.value.service, size: 256 } };
    expect(formatPriceHeader(explicit)).not.toContain("size");
    expect(mcpPaymentError(ORIGIN, explicit).data.prices[0]).not.toHaveProperty("size");
    expect(parsePriceHeader(`${base};size=4096`)).toMatchObject({ ok: true, value: { service: { size: 4096 } } });
    const svc = { epoch: 1, until: 2, period: 3, max: 16 };
    expect(sameService(svc, { ...svc, size: 256, keyed: false })).toBe(true);
    expect(sameService(svc, { ...svc, size: 512 })).toBe(false);
    expect(sameService(svc, { ...svc, keyed: true })).toBe(false);
    expect(sameService(svc, { ...svc, session: 60 })).toBe(false);
    expect(parsePriceHeader(`${base},${base.replace("g=sha256d", "g=scrypt")};session=60`)).toEqual({ ok: false, reason: "disagree" });
    expect(parsePriceHeader(`${base};keyed=1,${base.replace("g=sha256d", "g=scrypt")}`)).toEqual({ ok: false, reason: "disagree" });
  });

  it.each<[string, string | string[], string]>([
    ["empty", "", "missing"],
    ["keyed=2", `${base};keyed=2`, "range"],
    ["keyed=true", `${base};keyed=true`, "range"],
    ["two prices, size 256 and 512", `${base};size=256,${base.replace("sha256d", "scrypt")};size=512`, "disagree"],
    ["no z", "g=sha256d;epoch=7;until=1;period=1;max=16", "missing"],
    ["no epoch", "g=sha256d;z=1z00;until=1;period=1;max=16", "missing"],
    ["a field without =", `${base};keyed`, "syntax"],
    ["bad Z-bit", base.replace("12z00", "12z0"), "syntax"],
    ["bad algorithm", base.replace("sha256d", "SHA256D"), "syntax"],
    ["leading zero", base.replace("epoch=7", "epoch=07"), "number"],
    ["signed number", base.replace("max=16", "max=+16"), "number"],
    ["epoch 2^32", base.replace("epoch=7", "epoch=4294967296"), "range"],
    ["period 0", base.replace("period=3600", "period=0"), "range"],
    ["max 15", base.replace("max=16", "max=15"), "range"],
    ["size 255", `${base};size=255`, "range"],
    ["keyed=0", `${base};keyed=0`, "range"],
    ["session 0", `${base};session=0`, "range"],
    ["session 2^32", `${base};session=4294967296`, "range"],
    ["session 2^64", `${base};session=18446744073709551616`, "number"],
    ["session with a leading zero", `${base};session=060`, "number"],
    ["session of 40 digits", `${base};session=${"9".repeat(40)}`, "number"],
    ["max 2^53", base.replace("max=16", "max=9007199254740992"), "number"],
    ["until 2^53", base.replace(/until=\d+/, "until=9007199254740992"), "number"],
    ["period 2^53", base.replace("period=3600", "period=9007199254740992"), "number"],
    ["size 2^53", `${base};size=9007199254740992`, "number"],
    ["service fields disagree", `${base},${base.replace("sha256d", "scrypt").replace("max=16", "max=17")}`, "disagree"],
    ["size only in one price", `${base};size=300,${base.replace("sha256d", "scrypt")}`, "disagree"],
    ["the same key twice", `${base};max=16`, "duplicate"],
    ["the same algorithm twice", `${base},${base}`, "duplicate"],
    ["-aux without size", "g=scrypt-aux;z=12z00;epoch=7;until=1;period=1;max=16", "aux-size"],
    ["-aux with size below 2048", "g=scrypt-aux;z=12z00;epoch=7;until=1;period=1;max=16;size=2047", "aux-size"],
  ])("no usable price: %s (%s)", (_n, h, reason) => {
    expect(parsePriceHeader(h)).toEqual({ ok: false, reason });
  });

  it("the largest of each number parses: session 2^32 − 1, the others 2^53 − 1", () => {
    const h = base.replace(/until=\d+/, "until=9007199254740991").replace("period=3600", "period=9007199254740991").replace("max=16", "max=9007199254740991");
    const r = parsePriceHeader(`${h};size=9007199254740991;session=4294967295`);
    expect(r).toMatchObject({ ok: true, value: { service: { until: MAX_NUMBER, period: MAX_NUMBER, max: MAX_NUMBER, size: MAX_NUMBER, session: MAX_SESSION } } });
    expect(MAX_SESSION).toBe(4294967295);
  });

  it("formatting refuses what would not parse", () => {
    expect(() => formatPriceHeader({ ...list, service: { ...list.service, max: 3 } })).toThrow(TypeError);
    expect(() => formatPriceHeader({ ...list, service: { ...list.service, session: MAX_SESSION + 1 } })).toThrow(TypeError);
    expect(listElements(["a, ,b", "c"])).toEqual(["a", "b", "c"]);
  });

  it("fuzz: never throws; whatever parses formats back to an equal list", () => {
    const part = fc.oneof(fc.constantFrom("g=sha256d", "g=scrypt-aux", "z=12z00", "epoch=7", "until=9", "period=60", "max=16", "size=2048", "keyed=1", "session=5", " ", ";", ","), fc.string({ maxLength: 4 }));
    fc.assert(fc.property(fc.array(part, { maxLength: 14 }), (parts) => {
      const r = parsePriceHeader(parts.join(";"));
      if (r.ok) expect(parsePriceHeader(formatPriceHeader(r.value))).toEqual(r);
    }));
  });
});

describe("snp09 service checks", () => {
  const ctx = (notes: string[], extra: Partial<Parameters<typeof checkPayment>[0]> = {}) => ({ notes, prices: list, origin: ORIGIN, epochs: [7, 6], spent: new MemorySpentSet(), ...extra });
  const n12 = mine(12);

  it("checks hash no work before check 10, heaviest note first", async () => {
    const forged = (z: number) => {
      const p = decodeRecord(mine(1));
      if (!p.ok) throw new Error();
      return encodeRecord({ ...p.fields, zbit: { z, cc: 0 } });
    };
    const f30 = forged(30);
    const spent = new MemorySpentSet();
    // a genuine 12z00 note and a forged 30z00 one: the forged one is checked first and fails; nothing passed before it
    const r = await checkPayment(ctx([toHex(n12), toHex(f30)], { spent }));
    expect(r).toMatchObject({ ok: false, error: "proof", check: 10, spent: [] });
    expect(spent.size).toBe(0);
    // two genuine notes heavier than a forged lighter one: the genuine ones are recorded
    const g1 = mine(12, 7, 10n ** 6n);
    const f11 = forged(11);
    const r2 = await checkPayment(ctx([toHex(f11), toHex(g1)], { spent }));
    expect(r2).toMatchObject({ ok: false, error: "proof", check: 10 });
    expect(r2.spent.length).toBe(1);
    expect(spent.size).toBe(1);
    expect((await checkPayment(ctx([toHex(g1)], { spent }))).ok).toBe(false);
  });

  it("while recovering (no epoch accepted) a payment is refused at check 4, after checks 1-3", async () => {
    const recovering = (notes: string[]) => checkPayment(ctx(notes, { epochs: [] }));
    expect(await recovering([toHex(n12)])).toMatchObject({ ok: false, error: "binding", check: 4, spent: [] });
    expect(await recovering(Array(17).fill(toHex(n12)))).toMatchObject({ error: "count", check: 1 });
    expect(await recovering(["00".repeat(257)])).toMatchObject({ error: "size", check: 2 });
    expect(await recovering(["zz"])).toMatchObject({ error: "proof", check: 3 });
  });

  it("refusals 3 and 5: uppercase hex, SKIP, mixed algorithms", async () => {
    expect(await checkPayment(ctx([toHex(n12).toUpperCase()]))).toMatchObject({ error: "proof", check: 3 });
    const blake = fromHex(toHex(n12).replace("0007736861323536", "0007626c616b6533")); // "sha256d" -> "blake3d": SKIP
    expect(await checkPayment(ctx([toHex(blake)]))).toMatchObject({ error: "proof", check: 3 });
    const sc = mineRecord({ algorithm: "scrypt", identity: pkBytes(SK.ALICE), zbit: { z: 2, cc: 0 }, binding: paymentBinding(ORIGIN, 7) });
    const both = { ...list, prices: [...list.prices, { g: "scrypt", z: { z: 2, cc: 0 } }] };
    expect(await checkPayment(ctx([toHex(n12), toHex(sc)], { prices: both }))).toMatchObject({ error: "algorithm", check: 5 });
    await expect(checkPayment(ctx([]))).rejects.toThrow(TypeError); // unpaid, not a payment
  });

  it("a concurrent call that took a note fails the whole payment with spent", async () => {
    const racy = { has: () => false, add: () => false };
    expect(await checkPayment(ctx([toHex(n12)], { spent: racy }))).toMatchObject({ ok: false, error: "spent", check: 7 });
  });

  it("success records every note with its epoch", async () => {
    const spent = new MemorySpentSet();
    const old = mine(12, 6, 2n * 10n ** 6n);
    const r = await checkPayment(ctx([toHex(old)], { spent }));
    expect(r).toMatchObject({ ok: true, algorithm: "sha256d", spent: [{ epoch: 6 }] });
    spent.prune(8);
    expect(spent.size).toBe(0);
    expect(refusalHeaders(list, "spent")).toEqual({ "Sharenote-Price": V.price_header, "Sharenote-Error": "spent" });
    expect(refusalHeaders(list)).toEqual({ "Sharenote-Price": V.price_header });
  });

  describe("keyed", () => {
    const keyed: PriceList = { ...list, service: { ...list.service, keyed: true } };
    const call = (auth: string | undefined, over: Record<string, unknown> = {}) => ({ auth, requestTarget: "/v1/run?x=1", method: "POST", body: "{}", now: NOW, ...over });
    const proof = (recs: Uint8Array[], key: bigint = SK.ALICE, over: Partial<Parameters<typeof callerProofTemplate>[0]> = {}) =>
      callerProofHeader(signEvent(callerProofTemplate({ origin: ORIGIN, requestTarget: "/v1/run?x=1", method: "POST", records: recs, body: "{}", createdAt: NOW, ...over }), sk(key)));

    it("accepts a valid caller proof", async () => {
      const r = await checkPayment(ctx([toHex(n12)], { prices: keyed, call: call(proof([n12])) }));
      expect(r.ok).toBe(true);
    });

    it.each<[string, () => { notes: Uint8Array[]; auth: string | undefined; over?: Record<string, unknown> }]>([
      ["no Sharenote-Auth", () => ({ notes: [n12], auth: undefined })],
      ["signed by another key", () => ({ notes: [n12], auth: proof([n12], SK.BOB) })],
      ["notes of two identities", () => {
        const a = mine(11, 7, 3n * 10n ** 6n);
        const b = mine(11, 7, 0n, pkBytes(SK.BOB));
        return { notes: [a, b], auth: proof([a, b]) };
      }],
      ["the digest of other notes", () => ({ notes: [n12], auth: proof([mine(1)]) })],
      ["another request target", () => ({ notes: [n12], auth: proof([n12], SK.ALICE, { requestTarget: "/v1/other" }) })],
      ["another method", () => ({ notes: [n12], auth: proof([n12]), over: { method: "GET" } })],
      ["another body", () => ({ notes: [n12], auth: proof([n12]), over: { body: "{\"a\":1}" } })],
      ["too old", () => ({ notes: [n12], auth: proof([n12]), over: { now: NOW + 61 } })],
      ["not base64", () => ({ notes: [n12], auth: "%%%" })],
      ["a Nostr scheme prefix", () => ({ notes: [n12], auth: `Nostr ${proof([n12])}` })],
    ])("refuses %s (caller, check 9)", async (_n, make) => {
      const m = make();
      const r = await checkPayment(ctx(m.notes.map(toHex), { prices: keyed, call: call(m.auth, m.over) }));
      expect(r).toMatchObject({ ok: false, error: "caller", check: 9 });
    });

    it("the digest is SHA-256 of the records concatenated in header order", () => {
      const a = Uint8Array.of(1, 2);
      const b = Uint8Array.of(3);
      expect(paymentDigest([a, b])).not.toBe(paymentDigest([b, a]));
      expect(paymentDigest([a, b])).toBe(paymentDigest([Uint8Array.of(1, 2, 3)]));
    });
  });

  it("payment header", () => {
    expect(formatPaymentHeader([Uint8Array.of(1), Uint8Array.of(2)])).toBe("01,02");
    expect(parsePaymentHeader(["01 , 02", "03"])).toEqual(["01", "02", "03"]);
  });

  it("property: the amount check compares exact weights, not read-back Z-bits", async () => {
    // 2^k notes of z bits each are worth exactly z + k bits
    const four = [0, 1, 2, 3].map((i) => mine(10, 7, BigInt(i) * 10n ** 6n));
    expect(await checkPayment(ctx(four.map(toHex)))).toMatchObject({ ok: true });
    expect(await checkPayment(ctx(four.slice(1).map(toHex)))).toMatchObject({ error: "amount", check: 8 });
  });
});

describe("snp09 epochs", () => {
  const E0 = 1731000000 - 7 * 3600;
  it("epoch e runs from E0 + e·period to until", () => {
    const c = new EpochClock({ e0: E0, period: 3600 });
    expect(c.current(1731000000)).toBe(7);
    expect(c.advertised(1731000000)).toEqual({ epoch: 7, until: 1731003600 });
    expect(c.accepted(1731003599)).toEqual([7, 6]);
    expect(c.accepted(1731003600)).toEqual([8, 7]);
    expect(new EpochClock({ e0: E0, period: 3600 }).accepted(E0)).toEqual([0]);
  });

  it("never decreases when the clock steps back", () => {
    const c = new EpochClock({ e0: E0, period: 3600 });
    c.current(1731003600 + 10);
    expect(c.current(1731000000)).toBe(8);
    expect(c.highestIssued).toBe(8);
    expect(new EpochClock({ e0: E0, period: 3600, highest: 9 }).current(1731000000)).toBe(9);
  });

  it("after data loss: refuses until h + 2, advertising h + 2", () => {
    const c = new EpochClock({ e0: E0, period: 3600 });
    expect(c.recoveringFrom).toBeUndefined();
    c.lost(7);
    expect(c.recoveringFrom).toBe(7);
    expect(c.accepted(1731000000)).toEqual([]);
    expect(c.advertised(1731000000)).toEqual({ epoch: 9, until: E0 + 10 * 3600 });
    expect(c.accepted(E0 + 8 * 3600)).toEqual([]);
    expect(c.accepted(E0 + 9 * 3600)).toEqual([9, 8]);
    expect(c.recoveringFrom).toBeUndefined();
    expect(c.advertised(E0 + 9 * 3600)).toEqual({ epoch: 9, until: E0 + 10 * 3600 });
    expect(new EpochClock({ e0: E0, period: 3600, lostAfter: 7 }).accepted(1731000000)).toEqual([]);
    expect(() => new EpochClock({ e0: E0, period: 0 })).toThrow(RangeError);
  });

  it("validates the schedule at construction", () => {
    const bad: [number, number][] = [[-1, 3600], [E0, 0], [E0, -3600], [0.5, 3600], [E0, 1.5], [MAX_NUMBER + 1 - 3600, 3600], [0, MAX_NUMBER + 1], [NaN, 1], [0, Infinity]];
    for (const [e0, period] of bad) {
      expect(validSchedule(e0, period), `${e0} ${period}`).toBe(false);
      expect(() => new EpochClock({ e0, period })).toThrow(RangeError);
    }
    expect(validSchedule(MAX_NUMBER - 3600, 3600)).toBe(true);
    expect(validSchedule(0, MAX_NUMBER)).toBe(true);
    expect(() => new EpochClock({ e0: E0, period: 3600, highest: EPOCH_LIMIT })).toThrow(RangeError);
    expect(() => new EpochClock({ e0: E0, period: 3600, highest: -1 })).toThrow(RangeError);
    expect(() => new EpochClock({ e0: 0, period: 1, lostAfter: EPOCH_LIMIT - 2 })).toThrow(EpochRangeError);
    expect(new EpochClock({ e0: 0, period: 1, lostAfter: EPOCH_LIMIT - 3 }).advertised(0)).toEqual({ epoch: EPOCH_LIMIT - 1, until: EPOCH_LIMIT });
  });

  it("computes until exactly, refusing past 2^53 − 1 and 2^32 epochs", () => {
    const c = new EpochClock({ e0: 2 ** 52 - 1, period: 2 ** 20 });
    expect(c.until(EPOCH_LIMIT - 1)).toBe(MAX_NUMBER);
    const d = new EpochClock({ e0: 2 ** 52, period: 2 ** 20 });
    expect(d.until(EPOCH_LIMIT - 2)).toBe(2 ** 53 - 2 ** 20);
    expect(() => d.until(EPOCH_LIMIT - 1)).toThrow(EpochRangeError);
    expect(() => new EpochClock({ e0: 0, period: 1 }).until(EPOCH_LIMIT)).toThrow(EpochRangeError);
    // E0 + 2·period is 2^53 + 1, not representable as a number
    const f = new EpochClock({ e0: 3, period: 2 ** 52 - 1 });
    expect(f.until(0)).toBe(2 ** 52 + 2);
    expect(() => f.until(1)).toThrow(EpochRangeError);
    expect(() => c.until(-1)).toThrow(RangeError);
    expect(() => c.until(1.5)).toThrow(RangeError);
  });

  it("refuses an epoch it cannot advertise and changes nothing", () => {
    const c = new EpochClock({ e0: 0, period: 1 });
    expect(c.advertised(2 ** 32 - 2)).toEqual({ epoch: 2 ** 32 - 2, until: 2 ** 32 - 1 });
    for (const call of [() => c.current(2 ** 32), () => c.advertised(2 ** 32), () => c.accepted(2 ** 40), () => c.advertised(Infinity)]) expect(call).toThrow(RangeError);
    expect(c.highestIssued).toBe(2 ** 32 - 2);
    expect(() => c.lost(2 ** 32 - 2)).toThrow(EpochRangeError);
    expect(() => c.lost(2 ** 32 - 1)).toThrow(EpochRangeError);
    expect(c.accepted(2 ** 32 - 2)).toEqual([2 ** 32 - 2, 2 ** 32 - 3]);
    const d = new EpochClock({ e0: 2 ** 52, period: 2 ** 20 });
    expect(() => d.advertised(2 ** 53 - 2 ** 20)).toThrow(EpochRangeError);
    expect(d.highestIssued).toBe(0);
    expect(() => d.lost(2 ** 32 - 3)).toThrow(EpochRangeError);
    d.lost(2 ** 32 - 4);
    expect(d.advertised(2 ** 52)).toEqual({ epoch: 2 ** 32 - 2, until: 2 ** 53 - 2 ** 20 });
    expect(d.accepted(2 ** 52)).toEqual([]);
  });

  it("schedule_edges vectors", () => {
    expect(V.schedule_edges.length).toBeGreaterThan(0);
    for (const c of V.schedule_edges) {
      expect(validSchedule(c.e0, c.period), c.case).toBe(c.valid);
      if (!c.valid) {
        expect(() => new EpochClock({ e0: c.e0, period: c.period }), c.case).toThrow(RangeError);
        continue;
      }
      const clock = new EpochClock({ e0: c.e0, period: c.period });
      if (c.epoch !== undefined) {
        if (c.until === null) expect(() => clock.until(c.epoch), c.case).toThrow(EpochRangeError);
        else expect(clock.until(c.epoch), c.case).toBe(c.until);
        continue;
      }
      const run = () => {
        if (c.recover !== undefined) clock.lost(c.recover);
        return clock.advertised(c.now);
      };
      if (c.advertised === null) {
        expect(run, c.case).toThrow(EpochRangeError);
        continue;
      }
      expect(run(), c.case).toEqual({ epoch: c.advertised.epoch, until: c.advertised.until });
      expect(clock.accepted(c.now).length > 0, c.case).toBe(c.advertised.accepting);
    }
  });
});

describe("snp09 sessions", () => {
  const sessionList: PriceList = { ...list, service: { ...list.service, session: 600 } };
  class Store implements SessionStore {
    tokens = new Map<string, number>();
    issue(expiresAt: number) {
      const t = `tok${this.tokens.size}`;
      this.tokens.set(t, expiresAt);
      return t;
    }
    valid(t: string, now: number) {
      return (this.tokens.get(t) ?? 0) > now;
    }
  }

  it("a payment buys a session; a valid token is served without spending notes", async () => {
    const sessions = new Store();
    const spent = new MemorySpentSet();
    const base = { prices: sessionList, origin: ORIGIN, epochs: [7, 6], spent, sessions, now: NOW };
    const n = mine(12, 7, 7n * 10n ** 6n);
    const paid = await answerCall({ ...base, notes: [toHex(n)] });
    expect(paid).toMatchObject({ status: 200, session: "tok0" });
    const n2 = mine(12, 7, 8n * 10n ** 6n);
    expect(await answerCall({ ...base, notes: [toHex(n2)], session: "tok0" })).toEqual({ status: 200 });
    expect(spent.size).toBe(1); // n2 ignored, not spent
    expect(await answerCall({ ...base, notes: [], session: "tok0", now: NOW + 600 })).toEqual({ status: 402, error: "session" });
    expect(await answerCall({ ...base, notes: [], session: "nope" })).toEqual({ status: 402, error: "session" });
    expect(await answerCall({ ...base, notes: [] })).toEqual({ status: 402 });
    expect(await answerCall({ ...base, notes: [toHex(n2)], session: "expired" })).toMatchObject({ status: 200, session: "tok1" });
    expect(await answerCall({ ...base, notes: [toHex(n2)] })).toMatchObject({ status: 402, error: "spent" });
  });

  it("the longest session expires exactly that long after the payment; a session out of range throws", async () => {
    const sessions = new Store();
    const base = { origin: ORIGIN, epochs: [7, 6], spent: new MemorySpentSet(), sessions, now: NOW };
    const longest: PriceList = { ...list, service: { ...list.service, session: MAX_SESSION } };
    expect(await answerCall({ ...base, prices: longest, notes: [toHex(mine(12, 7, 11n * 10n ** 6n))] })).toMatchObject({ status: 200, session: "tok0" });
    expect(sessions.tokens.get("tok0")).toBe(NOW + MAX_SESSION);
    expect(Number.isSafeInteger((NOW + MAX_SESSION) * 1000)).toBe(true); // also exact in milliseconds
    for (const session of [0, 1.5, MAX_SESSION + 1, Number.MAX_SAFE_INTEGER]) {
      const prices: PriceList = { ...list, service: { ...list.service, session } };
      await expect(answerCall({ ...base, prices, notes: [toHex(mine(12, 7, 12n * 10n ** 6n))] })).rejects.toThrow(RangeError);
    }
    expect(sessions.tokens.size).toBe(1);
  });

  it("a call without notes is unpaid: 402 with the price, no Sharenote-Error", async () => {
    const base = { prices: list, origin: ORIGIN, epochs: [7, 6], spent: new MemorySpentSet(), notes: [], now: NOW };
    const r = await answerCall(base);
    expect(r).toEqual({ status: 402 });
    expect(refusalHeaders(list)).toEqual({ "Sharenote-Price": V.price_header });
    await expect(checkPayment(base)).rejects.toThrow(TypeError);
  });

  it("while recovering from a loss of spent entries, payments are refused with binding (check 4)", async () => {
    const clock = new EpochClock({ e0: 1731003600 - 8 * 3600, period: 3600, lostAfter: 7 });
    const r = await checkPayment({ prices: list, origin: ORIGIN, epochs: clock.accepted(NOW), spent: new MemorySpentSet(), notes: [toHex(mine(12, 7, 9n * 10n ** 6n))] });
    expect(r).toMatchObject({ ok: false, error: "binding", check: 4 });
  });

  it("without sessions a payment buys one call", async () => {
    const r = await answerCall({ prices: list, origin: ORIGIN, epochs: [7, 6], spent: new MemorySpentSet(), notes: [toHex(mine(12, 7, 9n * 10n ** 6n))], now: NOW });
    expect(r.status).toBe(200);
    expect("session" in r).toBe(false);
    expect(isSessionToken("abc~!")).toBe(true);
    expect(isSessionToken("a b")).toBe(false);
    expect(isSessionToken("")).toBe(false);
  });
});

describe("snp09 no price", () => {
  it("past the last epoch every call a session does not cover gets 503, paid or not; nothing is spent", async () => {
    const clock = new EpochClock({ e0: 0, period: 1 });
    expect(() => clock.advertised(EPOCH_LIMIT)).toThrow(EpochRangeError);
    const spent = new MemorySpentSet();
    const tokens = new Map([["live", NOW + 60], ["old", NOW]]);
    const sessions: SessionStore = { issue: () => "x", valid: (t, now) => (tokens.get(t) ?? 0) > now };
    const base = { prices: null, origin: ORIGIN, epochs: [], spent, sessions, now: NOW };
    const n = toHex(mine(12, 7, 13n * 10n ** 6n));
    expect(await answerCall({ ...base, notes: [] })).toEqual({ status: NO_PRICE_STATUS });
    expect(await answerCall({ ...base, notes: [n] })).toEqual({ status: 503 });
    expect(await answerCall({ ...base, notes: [n], session: "old" })).toEqual({ status: 503 });
    expect(await answerCall({ ...base, notes: [], session: "nope" })).toEqual({ status: 503 });
    expect(await answerCall({ ...base, notes: [n], session: "live" })).toEqual({ status: 200 });
    expect(await answerCall({ ...base, notes: [], session: "live", sessions: undefined })).toEqual({ status: 503 });
    expect(spent.size).toBe(0);
    expect(await answerCall({ ...base, prices: list, epochs: [7, 6], notes: [n] })).toMatchObject({ status: 200 });
  });

  it("no_price vectors: calls on one clock", async () => {
    const np = V.no_price;
    expect(np.status).toBe(NO_PRICE_STATUS);
    expect(mcpNoPriceError()).toEqual(np.mcp);
    const clock = new EpochClock({ e0: np.e0, period: np.period });
    const spent = new MemorySpentSet();
    for (const c of np.calls) {
      let prices: PriceList | null = null;
      let epochs: number[] = [];
      try {
        const { epoch, until } = clock.advertised(c.now);
        epochs = clock.accepted(c.now);
        prices = { prices: [{ g: np.price.g, z: parseZBit(np.price.z)! }], service: { epoch, until, period: np.period, max: np.price.max } };
      } catch (e) {
        if (!(e instanceof EpochRangeError)) throw e;
      }
      const a = await answerCall({ prices, origin: ORIGIN, epochs, spent, notes: c.notes, now: c.now });
      expect(a.status, c.case).toBe(c.status);
      expect(a.status === 402 && prices ? formatPriceHeader(prices) : null, c.case).toBe(c.price_header);
    }
  });

  it("vectors: MCP errors read from their text", () => {
    expect(V.mcp_errors.length).toBeGreaterThan(0);
    for (const c of V.mcp_errors as { case: string; json: string; no_price: boolean; price_header: string | null; error: string | null }[]) {
      const r = parseMcpPaymentError(c.json);
      expect(isMcpNoPriceError(c.json), c.case).toBe(c.no_price);
      expect(r ? formatPriceHeader(r.prices) : null, c.case).toBe(c.price_header);
      expect(r?.error ?? null, c.case).toBe(c.error);
    }
  });

  it("the MCP 503 error, recognised by its code", () => {
    expect(mcpNoPriceError()).toEqual({ code: 503, message: "Service Unavailable" });
    const j = (v: unknown) => JSON.stringify(v);
    expect(isMcpNoPriceError(j(mcpNoPriceError()))).toBe(true);
    expect(isMcpNoPriceError(j({ code: 503, message: "x", data: {} }))).toBe(true);
    expect(isMcpNoPriceError('{"code" :\n 503 }')).toBe(true);
    for (const e of [{ code: "503" }, { code: 402 }, {}, null, 503, "x"]) expect(isMcpNoPriceError(j(e))).toBe(false);
    for (const code of ["503.0", "5.03e2", "503e0", "5030e-1", "-503", '"503 "', "0503", "NaN"])
      expect(isMcpNoPriceError(`{"code": ${code}, "message": "Service Unavailable"}`), code).toBe(false);
    expect(isMcpNoPriceError("not json")).toBe(false);
    expect(parseMcpPaymentError(j(mcpNoPriceError()))).toBeUndefined();
  });
});

describe("snp09 MCP", () => {
  it("the 402 error carries the price fields except keyed and session, and reads back", () => {
    const l: PriceList = { ...list, service: { ...list.service, keyed: true, session: 60 } };
    const e = mcpPaymentError(ORIGIN, l, "amount");
    expect(e).toEqual({
      code: 402,
      message: "Payment Required",
      data: { origin: ORIGIN, prices: [{ g: "sha256d", z: "12z00", epoch: 7, until: 1731003600, period: 3600, max: 16 }], error: "amount" },
    });
    const j = (v: unknown) => JSON.stringify(v);
    expect(parseMcpPaymentError(j(e))).toEqual({ origin: ORIGIN, prices: list, error: "amount" });
    expect(parseMcpPaymentError(j({ ...e, code: 400 }))).toBeUndefined();
    expect(parseMcpPaymentError(j({ ...e, data: { ...e.data, error: "nope" } }))).toBeUndefined();
    expect(parseMcpPaymentError(j({ ...e, data: { ...e.data, error: null } }))).toBeUndefined();
    expect(parseMcpPaymentError(j({ ...e, data: { ...e.data, prices: [{ g: "a;b", z: "1z00", epoch: 1, until: 1, period: 1, max: 16 }] } }))).toBeUndefined();
    expect(parseMcpPaymentError(j({ ...e, data: { ...e.data, prices: [{ g: "a=b", z: "1z00", epoch: 1, until: 1, period: 1, max: 16 }] } }))).toBeUndefined();
    expect(parseMcpPaymentError(j({ ...e, data: { ...e.data, prices: [{ g: "sha256d", z: "1z00", epoch: "1", until: 1, period: 1, max: 16 }] } }))).toBeUndefined();
  });

  it("the error's numbers count only as JSON integers in digits (SNP-09 §MCP)", () => {
    const price = '{"g": "sha256d", "z": "12z00", "epoch": 7, "until": 1731003600, "period": 3600, "max": 16}';
    const err = (code: string, p = price) => `{"code": ${code}, "message": "Payment Required", "data": {"origin": "${ORIGIN}", "prices": [${p}]}}`;
    expect(parseMcpPaymentError(err(" 402 "))).toEqual({ origin: ORIGIN, prices: list });
    for (const code of ["402.0", "4.02e2", "-402", '"402"']) expect(parseMcpPaymentError(err(code)), code).toBeUndefined();
    for (const [from, to] of [
      ['"epoch": 7', '"epoch": 7.0'],
      ['"epoch": 7', '"epoch": 7e0'],
      ['"epoch": 7', '"epoch": -0'],
      ['"epoch": 7', '"epoch": null'],
      ['"epoch": 7,', ""],
      ['"epoch"', '"EPOCH"'],
      ['"until": 1731003600', '"until": 1.7310036e9'],
      ['"max": 16', '"max": 16.0'],
      ['"max": 16', '"max": 16, "size": 0'],
      ['"max": 16', '"max": 16, "size": 2048.0'],
      ['"max": 16', '"max": 16, "size": null'],
    ])
      expect(parseMcpPaymentError(err("402", price.replace(from, to))), to).toBeUndefined();
    expect(parseMcpPaymentError(err("402", price.replace('"max": 16', '"max": 16, "size": 256, "keyed": 1.5')))).toEqual({ origin: ORIGIN, prices: list });
    expect(parseMcpPaymentError(err("402", price.replace('"until": 1731003600', `"until": ${2 ** 53}`)))).toBeUndefined();
    expect(parseMcpPaymentError("[402]")).toBeUndefined();
    expect(mcpPaymentError(ORIGIN, { ...list, service: { ...list.service, size: 4096 } }).data.prices[0]).toMatchObject({ size: 4096 });
  });

  it("notes in params._meta.sharenote", () => {
    expect(mcpPaymentMeta([Uint8Array.of(0xab)])).toEqual({ sharenote: ["ab"] });
    expect(mcpPaymentNotes({ _meta: { sharenote: ["ab"] } })).toEqual(["ab"]);
    expect(mcpPaymentNotes({ _meta: { sharenote: [1] } })).toBeUndefined();
    expect(mcpPaymentNotes(undefined)).toBeUndefined();
  });

  it("a stdio client binds to its configured origin only", () => {
    expect(mcpPayOrigin("https://API.example/", ORIGIN)).toEqual({ ok: true, origin: ORIGIN });
    expect(mcpPayOrigin(undefined, ORIGIN)).toEqual({ ok: false, reason: "no-origin" });
    expect(mcpPayOrigin("https://other.example", ORIGIN)).toEqual({ ok: false, reason: "mismatch" });
    expect(() => serializeOrigin("ftp://x.example")).toThrow(TypeError);
    expect(serializeOrigin("https://bücher.example")).toBe("https://xn--bcher-kva.example");
  });

  it.each([
    ["https://api.example", "https://api.example"],
    ["HTTPS://API.Example:443/x?y", "https://api.example"],
    ["https://api.example:8443/", "https://api.example:8443"],
    ["https://api.example:0443", "https://api.example"],
    ["https://api.example:/x", "https://api.example"],
    ["https://api.example#frag", "https://api.example"],
    ["https://api.example?q=a@b", "https://api.example"],
    ["https://bücher.example/", "https://xn--bcher-kva.example"],
    ["https://BÜCHER.Example", "https://xn--bcher-kva.example"],
    ["https://faß.de", "https://xn--fa-hia.de"],
    ["https://a\u1E9Eb.example", "https://assb.example"], // Unicode 15.0 maps U+1E9E to "ss"
    ["https://例え.テスト", "https://xn--r8jz45g.xn--zckzah"],
    ["https://ПРИМЕР.рф:8443", "https://xn--e1afmkfd.xn--p1ai:8443"],
    ["https://a\uFF0Eexample", "https://a.example"],
    ["https://\uFB01.example", "https://fi.example"],
    ["https://xn--bcher-kva.example", "https://xn--bcher-kva.example"],
    ["https://1.example", "https://1.example"],
    ["https://example.0x7g", "https://example.0x7g"],
  ])("origin: %s → %s", (url, origin) => {
    expect(serializeOrigin(url)).toBe(origin);
  });

  it.each([
    "ftp://x.example", "http://api.example", "/relative", "https://", "https:api.example", "https:/api.example",
    "mailto:a@b", "::", "https://#x", "https://:443", "httpſ://api.example",
    "https://127.0.0.1", "https://127.0.0.1:8080", "https://127.1", "https://0x7f.1", "https://0X7F.1",
    "https://2130706433", "https://a.0x", "https://a.0x7F", "https://１２７.０.０.１", "https://[::1]",
    "https://[2001:db8::1]:443/", "https://[v1.x]", "https://user@api.example", "https://user:pw@api.example",
    "https://@api.example", "https://b%C3%BCcher.example", "https://api%2eexample", "https://api.example\\x",
    "https://api.example\tx", "https://api .example", "https://api.example/a b", "https://api.example\n",
    "https://api.example\u00a0", "https://api.example/\u3000", "https://api.example:65536",
    "https://api.example:-1", "https://api.example:+443", "https://api.example:1bb", "https://a:b:443",
    "https://under_score.example", "https://-lead.example", "https://ab--cd.example", "https://☃.example",
    "https://xn--n3h.example", "https://a..b", "https://api.example./", "https://api.example.:443",
    "https://\u{2EBF0}.example", "https://xn--8g0n.example", "https://\u{105C0}.example", "https://xn--zz.example",
    "https://a\u200Db.example", `https://${"a".repeat(64)}.example`,
  ])("not payable: %j", (url) => {
    expect(() => serializeOrigin(url)).toThrow(TypeError);
  });
});
