// P3 attack, bypass and property cases specific to this SDK (plan-nspd P3, Definition of done): JSON prototype
// pollution, duplicate keys, numbers past 2^53, Unicode tricks, nesting, crafted registries and groups, and
// arithmetic properties of the chain-tagged amounts.
import fc from "fast-check";
import { signEvent } from "../src/nostr.js";
import * as snp02 from "../src/snp02/index.js";
import * as snp03 from "../src/snp03/index.js";
import * as snp05 from "../src/snp05/index.js";
import * as snp06 from "../src/snp06/index.js";
import { MAX_DEPTH, ProtoJsonError, canonicalJson, parseStrictJson, strictDecode } from "../src/snp03/protojson.js";
import { checkUsername, parseUsername } from "../src/snp04/index.js";
import * as T from "../src/types/index.js";
import { NOW, SK, vector, sk } from "./helpers.js";

const BASE: string = vector("snp03-nsp.json").cases[0].event.content;
const sign = (content: string, tags?: string[][]) => {
  const t = tags ? { kind: snp03.KIND_NSP, created_at: NOW, tags, content } : snp03.nspContentTemplate("main", content, NOW);
  return signEvent(t, sk(SK.SERVICE));
};
const baseTags = sign(BASE).tags;
const parse = (content: string) => snp03.parseNsp(sign(content, baseTags));
const edit = (f: (o: Record<string, unknown>) => void) => {
  const o = JSON.parse(BASE);
  f(o);
  return JSON.stringify(o);
};

describe("protojson reader: JSON abuse", () => {
  it("__proto__ and constructor keys are data, never a prototype: unknown in a group, invalid at the top", () => {
    const polluted = BASE.replace('"id":"scrypt-main"', '"id":"scrypt-main","__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}');
    const r = parse(polluted);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(r.value.groups[0]!.terms)).toBeNull();
    expect(r.value.groups[0]!.unknowns.map((u) => u.path)).toEqual(["__proto__", "constructor"]);
    expect(snp03.usableGroups(r.value)).toEqual(["scrypt-main", "other"]); // an unknown in a group never breaks it
    const top = parse(BASE.replace("{", '{"__proto__":{"polluted":true},'));
    expect(top.ok && top.value.unknowns).toEqual([{ path: "__proto__", value: '{"polluted":true}' }]); // unknown in NspTerms itself: kept, ignored
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(top.ok && snp03.usableGroups(top.value)).toEqual(["scrypt-main", "other"]);
  });

  it("a duplicate key anywhere makes the content not protojson — two readers would disagree", () => {
    expect(parse(BASE.replace('"id":"scrypt-main"', '"id":"scrypt-main","id":"other"'))).toEqual({ ok: false, reason: "content" });
    expect(() => parseStrictJson('{"a":1,"a":1}')).toThrow(ProtoJsonError);
    expect(() => parseStrictJson('{"a":{"b":1,"b":2}}')).toThrow(ProtoJsonError);
    // two escapes of one lone surrogate decode to the same key (U+FFFD): a duplicate
    expect(() => parseStrictJson('{"\\ud800":1,"\\udbff":1}')).toThrow(ProtoJsonError);
    // an escaped key equal to a plain one is a duplicate too
    expect(() => parseStrictJson('{"id":1,"\\u0069d":2}')).toThrow(ProtoJsonError);
  });

  it("numbers keep their token: 2^64 + 1 is not 2^64; a non-integer literal anywhere is refused; a uint32 has one form", () => {
    expect(canonicalJson(parseStrictJson("[18446744073709551617, -5]"))).toBe("[18446744073709551617,-5]");
    for (const n of ["1.0", "1e2", "-0", "1E0", "0.5"]) expect(() => parseStrictJson(`[${n}]`), n).toThrow(ProtoJsonError);
    const big = (ppm: string) => BASE.replace('"ppm":10000', `"ppm":${ppm}`);
    const usable = (c: string) => {
      const r = parse(c);
      return r.ok ? snp03.usableGroups(r.value) : r.reason;
    };
    expect(usable(big("4294967296"))).toEqual(["other"]); // not a uint32: that group malformed
    expect(usable(big("9007199254740993"))).toEqual(["other"]);
    expect(usable(big('"10000"'))).toEqual(["scrypt-main", "other"]); // a uint32 may be a string holding exactly the literal
    expect(usable(big("1e4"))).toBe("content"); // P3R2-ATT-05: an exponent form is no integer literal: the whole content
    expect(usable(big("10000.0"))).toBe("content");
    for (const f of ['"1e4"', '"+10000"', '"010000"', '" 10000"', '"-0"', '"0x2710"', "-1"]) expect(usable(big(f)), f).toEqual(["other"]);
  });

  it("an hourly price is a decimal string of at most 40 digits, never a JSON number", () => {
    const priced = (v: string) => {
      const r = parse(BASE.replace('"value":"50000"', `"value":${v}`));
      return r.ok ? snp03.usableGroups(r.value) : r.reason;
    };
    expect(priced('"' + "9".repeat(40) + '"')).toEqual(["other"]); // a valid Amount, but past 2^64 − 1 msat: unusable
    expect(priced('"18446744073709551615"')).toEqual(["scrypt-main", "other"]); // 2^64 − 1, the most
    expect(priced('"' + "1" + "0".repeat(40) + '"')).toEqual(["other"]); // 41 digits
    expect(priced("50000")).toEqual(["other"]); // a number for a string field: malformed
    expect(priced('"050000"')).toEqual(["other"]);
  });

  it("nesting past the bound is refused at every depth the same; never a stack overflow", () => {
    const deep = (d: number) => BASE.replace('"id":"scrypt-main"', `"id":"scrypt-main","deep":${"[".repeat(d - 3)}${"]".repeat(d - 3)}`);
    expect(parse(deep(MAX_DEPTH)).ok).toBe(true);
    expect(parse(deep(MAX_DEPTH + 1))).toEqual({ ok: false, reason: "content" });
    expect(() => parseStrictJson("[".repeat(200_000) + "]".repeat(200_000))).toThrow(ProtoJsonError);
  });

  it("lowerCamel names are unknowns, never aliases of the proto names", () => {
    const r = parse(BASE.replace('"lightning_address"', '"lightningAddress"'));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.payment[0]!.unknowns.map((u) => u.path)).toEqual(["zap.lightningAddress"]);
      expect(snp03.usableGroups(r.value)).toEqual(["other"]); // hourly without a usable zap
    }
  });

  it("two cases of one oneof make the group malformed, not a guess", () => {
    const c = edit((o) => {
      const fees = (o.groups as { service: { fees: Record<string, unknown>[] } }[])[0]!.service.fees;
      fees[1]!.ppm_fee = { ppm: 1, script: fees[0]!.ppm_fee && (fees[0]!.ppm_fee as { script: string }).script };
    });
    const r = parse(c);
    expect(r.ok && r.value.groups[0]!.error).toBeTruthy();
  });

  it("unknowns compare as canonical JSON: key order and escaping do not matter, values do", () => {
    const a = strictDecode(parseStrictJson('{"id":"g","x":{"b":1,"a":"\\u00e9"}}'), "Group").unknowns;
    const b = strictDecode(parseStrictJson('{"x":{"a":"é","b":1},"id":"g"}'), "Group").unknowns;
    const c = strictDecode(parseStrictJson('{"id":"g","x":{"a":"é","b":2}}'), "Group").unknowns;
    expect(a).toEqual(b);
    expect(a).not.toEqual(c);
  });

  it("property: the strict reader never throws anything but ProtoJsonError, and canonical JSON reads back the same", () => {
    fc.assert(
      fc.property(fc.json(), (text) => {
        let v;
        try {
          v = parseStrictJson(text);
        } catch (e) {
          expect(e).toBeInstanceOf(ProtoJsonError); // fast-check may produce duplicate keys
          return;
        }
        expect(canonicalJson(parseStrictJson(canonicalJson(v)))).toBe(canonicalJson(v));
      }),
      { numRuns: 300 },
    );
    fc.assert(
      fc.property(fc.string({ maxLength: 40 }), (text) => {
        try {
          parseStrictJson(text);
        } catch (e) {
          expect(e).toBeInstanceOf(ProtoJsonError);
        }
      }),
      { numRuns: 300 },
    );
  });

  it("fuzz: parseNsp never throws on mutated content", () => {
    fc.assert(
      fc.property(fc.nat({ max: BASE.length - 1 }), fc.string({ maxLength: 6 }), (at, ins) => {
        const r = snp03.parseNsp(sign(BASE.slice(0, at) + ins + BASE.slice(at), baseTags));
        if (r.ok) snp03.usableGroups(r.value);
      }),
      { numRuns: 150 },
    );
  });
});

describe("Unicode tricks", () => {
  it("chain ids: homoglyphs, full-width, zero-width and bidi characters are never a chain id", () => {
    for (const s of ["dogecоin", "ｄｏｇｅ", "doge​coin", "‮dogecoin", "dogecoin\u0000", "DOGECOIN", "dogecoin\n"]) expect(T.isChainId(s), JSON.stringify(s)).toBe(false);
    expect(T.defaultChainRegistry().lookup("__proto__")).toBeUndefined();
    expect(T.defaultChainRegistry().lookup("constructor")).toBeUndefined();
  });

  it("usernames: no Unicode case folding; NFC and NFD forms are different names; bidi and controls refused", () => {
    expect(parseUsername("K@Example.com")).toMatchObject({ kind: "nip05", name: "k@example.com" });
    expect(parseUsername("Kelvin@example.com")).toBeUndefined(); // Kelvin sign never becomes k
    expect(parseUsername("İ@example.com")).toBeUndefined(); // dotted capital I never becomes i
    expect(parseUsername("alice@example.coK")).toBeUndefined();
    // a rig name is ASCII only: neither the NFC nor the NFD "café" is one, and neither folds into "cafe"
    expect(checkUsername("caf\u00e9")).toEqual({ ok: false, why: "rig-name" });
    expect(checkUsername("cafe\u0301")).toEqual({ ok: false, why: "rig-name" });
    expect(parseUsername("cafe")).toMatchObject({ kind: "rig", name: "cafe" });
    for (const s of ["al‮ice", "alice\u0007", "ali‏ce", "\ud800x"]) expect(parseUsername(s), JSON.stringify(s)).toBeUndefined();
  });

  it("addresses: a non-ASCII character is never base58 or bech32", () => {
    const floki = T.defaultChainRegistry().lookup("flokicoin")!;
    expect(() => T.parseAddress(floki, "FBsTSCu5Q8HDCboz4emX8iU7g5edvYX2dn".replace("Q", "Ｑ"))).toThrow(T.TypesError);
    expect(() => T.parseAddress(floki, "fc1qgfpyy" + "é")).toThrow(T.TypesError);
  });
});

describe("types: crafted registries and groups", () => {
  const reg = T.defaultChainRegistry();
  const base = reg.all();
  const crafted = (id: string, auxChainId: number, mask: number, p2pkh: number) => ({
    ...reg.lookup("dogecoin")!,
    id,
    name: id,
    genesis: auxChainId.toString(16).padStart(64, "7"),
    auxChainId,
    chainIdMask: mask,
    addresses: { p2pkh, segwitHrp: "", p2shVersions: [] },
  });

  it("a chain id reading as a member's under that member's mask is refused, in any order", () => {
    // bellscoin reads 5 bits (0x10); 0x30 reads as 0x10 under its mask
    const r = new T.ChainRegistry([...base, crafted("evil", 0x30, 0xffff0000, 99)]);
    for (const aux of [["bellscoin", "evil"], ["evil", "bellscoin"]]) {
      expect(() => T.checkGroup(r, "flokicoin", aux)).toThrow(expect.objectContaining({ code: "chain_id_alias" }));
    }
  });

  it("ids sharing their lowest 8 bits are refused at the cap; height 8 itself is accepted", () => {
    const r = new T.ChainRegistry([...base, crafted("x1", 0x0162, 0xffff0000, 98), crafted("x2", 0x0262, 0xffff0000, 97), crafted("x3", 0x80, 0xffff0000, 96)]);
    expect(() => T.checkGroup(r, "flokicoin", ["x1", "x2"])).toThrow(expect.objectContaining({ code: "aux_separation" }));
    expect(snp02.heightFor([0x534e, 0x00, 0x80], T.MAX_AUX_HEIGHT)).toBe(8);
    expect(() => snp02.heightFor([0x534e, 0x00, 0x100], T.MAX_AUX_HEIGHT)).toThrow(snp02.CollisionError);
  });

  it("the registry refuses inconsistent entries", () => {
    const d = reg.lookup("dogecoin")!;
    for (const bad of [
      { ...d, decimals: 6 },
      { ...d, id: "dogecoin-regtest" },
      { ...d, auxChainId: 0x534e },
      { ...d, auxChainId: 0x10000 },
      { ...d, algorithm: "scrypt-aux" },
      { ...d, roles: [2, 2] },
      { ...d, addresses: { ...d.addresses, p2shVersions: [30] } },
      { ...d, subsidy: [] },
      { ...d, headerFormat: 0 }, // HEADER_FORMAT_UNSPECIFIED
      { ...d, headerFormat: 2 }, // a format this reader does not know
      { ...d, network: T.Network.ANY }, // NETWORK_ANY is the z-chain's only
      { ...d, network: T.Network.UNSPECIFIED }, // unknown, never "every network"
    ]) {
      const others = base.filter((c) => c.id !== "dogecoin");
      expect(() => new T.ChainRegistry([...others, bad as T.Chain]), JSON.stringify(bad.id)).toThrow(expect.objectContaining({ code: "registry" }));
    }
    // the z-chain on one network, or with no network: refused (it is NETWORK_ANY)
    const z = reg.lookup("zchain")!;
    expect(z.network).toBe(T.Network.ANY);
    for (const network of [T.Network.UNSPECIFIED, T.Network.MAIN, T.Network.REGTEST])
      expect(() => new T.ChainRegistry([{ ...z, network }]), String(network)).toThrow(expect.objectContaining({ code: "registry" }));
  });

  it("P3 R1 EXT-14: address versions and segwit prefixes may be shared (an address is read for a named chain)", () => {
    // dingocoin uses dogecoin's P2PKH 0x1E: both in one registry, each address read only for its own chain
    const r = new T.ChainRegistry([...base, crafted("pepe2", 0x77, 0xffff0000, 56), { ...crafted("fc2", 0x78, 0xffff0000, 0x23), addresses: { p2pkh: 0x23, segwitHrp: "fc", p2shVersions: [0x05] } }]);
    expect(r.lookup("pepe2")!.addresses.p2pkh).toBe(r.lookup("pepecoin")!.addresses.p2pkh);
    expect(r.lookup("fc2")!.addresses.segwitHrp).toBe("fc");
    const addr = T.addressOf(r.lookup("pepecoin")!, T.p2pkhScript(new Uint8Array(20).fill(7)));
    expect(T.addressOf(r.lookup("pepe2")!, T.parseAddress(r.lookup("pepe2")!, addr))).toBe(addr);
  });

  it("P3 R1 EXT-05/06/10/11: the built-in records as protojson equal types.json's registry, and a drifted record differs", () => {
    const want = JSON.parse(JSON.stringify(T.registryRecords(reg)));
    expect(T.registryRecords(reg).length).toBe(13);
    for (const c of want) expect(c.header_format, c.id).toBe("HEADER_FORMAT_BITCOIN80");
    expect(want[0]).toEqual({ id: "zchain", name: "z-chain", network: "NETWORK_ANY", roles: ["ROLE_AUX"], aux_chain_id: 0x534e, merge_scheme: "MERGE_SCHEME_AUXPOW", block_hash: "BLOCK_HASH_SHA256D", header_format: "HEADER_FORMAT_BITCOIN80" });
    // P2SH versions (known only to refuse them) are part of the record; litecoin has two
    expect(want.find((c: { id: string }) => c.id === "litecoin").addresses.p2sh_versions).toEqual([5, 50]);
    // uint64 as decimal strings, a zero halving floor left out, a oneof member written even at 0
    expect(want.find((c: { id: string }) => c.id === "litecoin").subsidy).toEqual([{ halving: { base_sat: "5000000000", interval: "840000" } }]);
    const d = reg.lookup("dogecoin")!;
    expect(T.chainRecord({ ...d, subsidy: [{ from: 0n, kind: "fixed", sat: 0n }] }).subsidy).toEqual([{ fixed_sat: "0" }]);
    expect(T.chainRecord({ ...d, auxChainId: 0 }).aux_chain_id).toBe(0); // optional: written when set, even 0
    expect("aux_chain_id" in T.chainRecord({ ...d, auxChainId: undefined })).toBe(false);
    expect(T.chainRecord({ ...d, addresses: { ...d.addresses, p2shVersions: [22, 23] } })).not.toEqual(T.chainRecord(d));
  });

  it("errorCode: the stable code of a types refusal, \"\" for anything else", () => {
    expect(T.ERROR_CODES.length).toBe(16);
    const code = (f: () => unknown) => {
      try {
        f();
      } catch (e) {
        return T.errorCode(e);
      }
      return "none";
    };
    expect(code(() => T.parseAddress(reg.lookup("dogecoin")!, "x"))).toBe("address");
    expect(code(() => T.checkGroup(reg, "nochain", []))).toBe("unknown_chain");
    expect(code(() => new T.ChainRegistry([{ ...reg.lookup("dogecoin")!, decimals: 6 }]))).toBe(""); // registry: no code
    expect(code(() => T.blockHash(reg.lookup("dogecoin")!, new Uint8Array(79)))).toBe(""); // header_size: no code
    for (const e of [undefined, null, new Error("address"), { code: "address" }, "address"]) expect(T.errorCode(e)).toBe("");
  });

  it("a chain from the registry is frozen: a caller cannot reach another's copy", () => {
    const c = reg.lookup("dogecoin")!;
    expect(() => (c.roles as number[]).push(1)).toThrow(TypeError);
    expect(() => ((c.addresses as { p2pkh: number }).p2pkh = 0)).toThrow(TypeError);
    expect(reg.lookup("dogecoin")!.addresses.p2pkh).toBe(30);
  });

  it("property: an accepted group's mask is order-independent, inside BIP320, and no member's id moves under it", () => {
    const aux = ["dogecoin", "pepecoin", "bellscoin", "trumpow"];
    fc.assert(
      fc.property(fc.shuffledSubarray(aux), (sub) => {
        const g = T.checkGroup(reg, "flokicoin", sub);
        const g2 = T.checkGroup(reg, "flokicoin", [...sub].reverse());
        expect(g2.versionMask).toBe(g.versionMask);
        expect(g2.auxHeight).toBe(g.auxHeight);
        expect((g.versionMask & ~T.BIP320_VERSION_MASK) >>> 0).toBe(0);
        for (const m of [g.parent, ...g.aux]) {
          const v = T.versionField(m);
          expect(T.readChainId(m, (v | g.versionMask) >>> 0)).toBe(m.auxChainId);
        }
      }),
    );
  });

  it("property: payout scripts — any bytes are refused or exactly P2PKH/P2WPKH without the marker, and round-trip", () => {
    const floki = reg.lookup("flokicoin")!;
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 30 }), (b) => {
        try {
          T.checkPayoutScript(floki, b);
        } catch (e) {
          expect(e).toBeInstanceOf(T.TypesError);
          return;
        }
        expect([22, 25]).toContain(b.length);
        expect(T.parseAddress(floki, T.addressOf(floki, b))).toEqual(b);
      }),
      { numRuns: 300 },
    );
  });
});

describe("types: amounts", () => {
  const amt = fc.bigInt({ min: 0n, max: T.MAX_AMOUNT });
  it("property: add and sub are inverse, add commutes, cmp agrees with bigint, overflow refused", () => {
    fc.assert(
      fc.property(amt, amt, (a, b) => {
        const x = T.Amount.chainMsat("dogecoin", a);
        const y = T.Amount.chainMsat("dogecoin", b);
        expect(x.cmp(y)).toBe(a < b ? -1 : a > b ? 1 : 0);
        if (a + b <= T.MAX_AMOUNT) {
          expect(x.add(y).value).toBe(a + b);
          expect(x.add(y).sub(y).value).toBe(a);
          expect(y.add(x).value).toBe(x.add(y).value);
        } else expect(() => x.add(y)).toThrow(expect.objectContaining({ code: "amount_range" }));
        if (a < b) expect(() => x.sub(y)).toThrow(expect.objectContaining({ code: "amount_range" }));
        const { sat, remainder } = x.floorSat();
        expect(sat.value * 1000n + remainder.value).toBe(a);
      }),
      { numRuns: 300 },
    );
  });

  it("units and chains never mix; a value is never read through number", () => {
    const s = T.Amount.sat("dogecoin", 1n);
    expect(() => s.add(T.Amount.sat("dogecoin-regtest", 1n))).toThrow(expect.objectContaining({ code: "amount_mixed" }));
    expect(() => s.add(T.Amount.chainMsat("dogecoin", 1n))).toThrow(expect.objectContaining({ code: "amount_mixed" }));
    expect(() => T.Amount.lightningMsat(1n).toChainMsat()).toThrow(expect.objectContaining({ code: "amount_mixed" }));
    expect(T.parseAmount({ unit: 3, chain: "", value: "9007199254740993" }).value).toBe(9007199254740993n);
    for (const v of [9007199254740993, "1e3", "0x10", "+1", "１", "1 ", null]) expect(() => T.parseAmount({ unit: 1, chain: "dogecoin", value: v }), String(v)).toThrow(T.TypesError);
    expect(() => T.parseAmount({ unit: 1.5, chain: "dogecoin", value: "1" })).toThrow(T.TypesError);
    expect(() => T.parseAmount({ unit: 1, chain: "__proto__", value: "1" })).toThrow(T.TypesError);
  });
});

describe("snp06 payments: replay, lateness, wrong amounts, held for refund", () => {
  const c = vector("snp06.json").cases.find((x: { case: string }) => x.case.startsWith("payments: settled at the quote's expiration"));
  const book = async () => {
    const p = snp03.parseProvider(c.announcement);
    if (!p.ok) throw new Error(p.reason);
    const b = new snp06.OrderBook({ pubkey: p.value.event.pubkey, services: new Map([[p.value.d, snp06.termsOf(p.value)]]), quoteTtl: 600 });
    await b.receive(c.order, c.now, () => BigInt(c.price));
    return b;
  };
  const settle = (s: { zap_request: unknown; amount: string; settled_at: number; payment_hash?: string; received?: string }) => ({
    paymentHash: s.payment_hash ?? "ab".repeat(32),
    amountMsat: BigInt(s.amount),
    receivedMsat: BigInt(s.received ?? s.amount),
    descriptionHash: snp05.descriptionHash(s.zap_request as never) ?? "00".repeat(32),
    settledAt: s.settled_at,
  });
  type Step = { zap_request: unknown; amount: string; settled_at: number; now: number; payment_hash?: string; op?: string };

  it("a replayed paid zap is held, never takes the order twice; a held order is kept until each payment is refunded", async () => {
    const b = await book();
    const pays = (c.steps as Step[]).filter((s) => s.op === undefined);
    const outcomes = pays.map((s) => b.payment(s.zap_request, settle(s), s.now).outcome);
    expect(outcomes).toEqual(c.expect.outcomes.filter((_: unknown, i: number) => c.steps[i].op === undefined).map((o: [string, unknown]) => o[0]));
    const id = c.order.id;
    const held = b.heldFor(id);
    expect(held.length).toBeGreaterThan(0);
    b.stop(id, "stopped", NOW);
    b.forget(Number.MAX_SAFE_INTEGER);
    expect(b.get(id)).toBeDefined(); // held payments keep the entry
    for (const r of held.slice(1)) expect(b.refunded(r.paymentHash, NOW)).toBe("refunded");
    b.forget(Number.MAX_SAFE_INTEGER);
    expect(b.get(id)).toBeDefined(); // one payment still held: refunded one by one, never the order's all at once
    expect(b.refunded(held[0]!.paymentHash, NOW)).toBe("refunded");
    expect(b.refunded(held[0]!.paymentHash, NOW)).toBe("refunded"); // again: changes nothing
    expect(b.refunded("cd".repeat(32), NOW)).toBe("not-held");
    const T = 2_000_000_000; // past the order's expiration and KEEP after it ended
    b.forget(T);
    expect(b.get(id)).toBeUndefined();
    // P3F2-5: the hashes outlive the order: a refunded payment reported again is not held a second time
    for (const s of pays) expect(b.payment(s.zap_request, settle(s), T + 1).outcome).not.toBe("none");
    expect(b.held()).toEqual([]);
    b.forget(T + snp06.HASH_KEEP - 1);
    expect(b.paymentOf(held[0]!.paymentHash)).toBeDefined(); // kept HASH_KEEP after the order is forgotten
    b.forget(T + snp06.HASH_KEEP);
    expect(b.paymentOf(held[0]!.paymentHash)).toBeUndefined(); // then dropped: bounded memory
  });

  it("a payment naming an unknown order is held whole by the provider; an overpayment's excess is held under the same hash (P3R2-MON-01, MON-05)", async () => {
    const b = await book();
    const s = c.steps[1];
    const other = c.order.id.replace(/^./, (ch: string) => (ch === "0" ? "1" : "0"));
    const zr = signEvent({ ...s.zap_request, tags: s.zap_request.tags.map((t: string[]) => (t[0] === "e" ? ["e", other] : t)) }, sk(SK.ALICE));
    expect(b.payment(zr, settle({ ...s, zap_request: zr, payment_hash: "e1".repeat(32) }), s.now).outcome).toBe("unknown");
    expect(b.held()).toEqual([expect.objectContaining({ order: other, outcome: "unknown", heldMsat: BigInt(s.amount) })]);
    const over = b.payment(s.zap_request, settle({ ...s, payment_hash: "f1".repeat(32), received: String(BigInt(s.amount) + 5n) }), s.now);
    expect(over.outcome).toBe("taken");
    expect(b.paymentOf("f1".repeat(32))).toMatchObject({ outcome: "taken", heldMsat: 5n, refunded: false });
    expect(b.heldFor(c.order.id).map((r) => r.heldMsat)).toEqual([5n]);
  });

  it("a zap receipt alone, a request naming two orders, or an amount off the invoice credits nothing", async () => {
    const b = await book();
    const s = c.steps[1];
    expect(b.payment({ ...s.zap_request, kind: 9735 }, settle(s), s.now).outcome).toBe("none");
    expect(b.payment(s.zap_request, { ...settle(s), amountMsat: 1n }, s.now).outcome).toBe("none");
    expect(b.held()).toEqual([]);
  });
});

describe("JS-1: created_at above 2^53 − 1 is refused everywhere (created-at-range)", () => {
  const big = 2 ** 53;
  it("announcements, offers, receipts, zap requests and rumors", async () => {
    const { validateOffer } = await import("../src/snp04/index.js");
    const { parseOrder, parseQuote, parseStatus, decide } = await import("../src/snp06/index.js");
    const rumors = await import("../src/snp08/rumors.js");
    const e = (kind: number) => ({ kind, created_at: big, tags: [] as string[][], content: "", pubkey: "00".repeat(32), id: "00".repeat(32), sig: "00".repeat(64) });
    expect(snp03.parseNsp(e(31725))).toEqual({ ok: false, reason: "created-at-range" });
    expect(snp03.parseProvider(e(31724))).toEqual({ ok: false, reason: "created-at-range" });
    expect(snp03.parsePay(e(31726))).toEqual({ ok: false, reason: "created-at-range" });
    expect(snp03.isVersion(e(31725), `31725:${"00".repeat(32)}:`)).toBe(false);
    expect(validateOffer(e(1726))).toEqual({ ok: false, rule: "created-at-range" });
    expect(validateOffer(e(1))).toEqual({ ok: false, rule: "signed" });
    expect(snp05.parseZapRequest(e(9734))).toEqual({ ok: false, reason: "created-at-range" });
    expect(parseOrder({ ...e(1724), tags: [["expiration", String(NOW)]] })).toEqual({ ok: false, error: "created-at-range" });
    expect(decide({ pubkey: "00".repeat(32), services: new Map(), quoteTtl: 1 }, false, e(1724), NOW, 0)).toEqual({ action: "drop" });
    expect(parseQuote(e(1725))).toBeUndefined();
    expect(parseStatus(e(1731))).toBeUndefined();
    expect(rumors.parseStatus(e(1731) as never)).toBeUndefined();
    expect(signEvent({ kind: 1, created_at: big - 1, tags: [], content: "" }, sk(SK.ALICE)).created_at).toBe(big - 1);
  });
});
