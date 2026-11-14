import fc from "fast-check";
import * as B from "../src/bytes.js";
import {
  base64Decode,
  base64Encode,
  authorizationHeader,
  checkHttpAuth,
  decodeHttpAuth,
  encodeHttpAuth,
  httpAuthTemplate,
} from "../src/nip98.js";
import {
  countTags,
  eventId,
  getPublicKey,
  isHttpsUrl,
  isWssUrl,
  isXOnly,
  isXOnlyHex,
  makeRumor,
  signEvent,
  single,
  tagsNamed,
  verifyEvent,
} from "../src/nostr.js";
import { JsonNumber, parseJson } from "../src/json.js";
import { NOW, SK, pk, sk } from "./helpers.js";

describe("bytes", () => {
  it("strict lowercase hex", () => {
    expect(B.isLowerHex("")).toBe(true);
    expect(B.isLowerHex("0a")).toBe(true);
    for (const s of ["0A", "a", "0g", " 00"]) expect(B.isLowerHex(s), s).toBe(false);
    expect(B.isLowerHexOf("00ff", 2)).toBe(true);
    expect(B.isLowerHexOf("00ff", 3)).toBe(false);
    expect(() => B.fromHex("0A")).toThrow(TypeError);
  });

  it("fixed-width integers", () => {
    expect(B.toHex(B.u16be(0x1234))).toBe("1234");
    expect(B.toHex(B.u32be(7))).toBe("00000007");
    expect(B.toHex(B.u32le(7))).toBe("07000000");
    expect(B.readU32le(B.u32le(0xdeadbeef), 0)).toBe(0xdeadbeef);
    expect(B.readU32be(B.u32be(0xdeadbeef), 0)).toBe(0xdeadbeef);
    expect(() => B.u16be(65536)).toThrow(RangeError);
    expect(() => B.u32be(-1)).toThrow(RangeError);
    expect(() => B.bigIntToBytes(256n, 1)).toThrow(RangeError);
    expect(() => B.bigIntToBytes(-1n, 1)).toThrow(RangeError);
  });

  it("decimal forms", () => {
    expect(B.isDecimal("0")).toBe(true);
    expect(B.isDecimal("01")).toBe(false);
    expect(B.isPositiveDecimal("0")).toBe(false);
    expect(B.isPositiveDecimal("10")).toBe(true);
    expect(B.isPositiveDecimal("+1")).toBe(false);
  });

  it("occurrences", () => {
    expect(B.occurrences(B.fromHex("00fabe6d6d00fabe6d6d"), B.fromHex("fabe6d6d"))).toEqual({ count: 2, first: 1 });
    expect(B.occurrences(B.fromHex("00"), B.fromHex("fabe6d6d"))).toEqual({ count: 0, first: -1 });
  });

  it("property: hex and big-endian integers round-trip", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 64 }), (b) => {
      expect(B.bytesEqual(B.fromHex(B.toHex(b)), b)).toBe(true);
      expect(B.bytesEqual(B.bigIntToBytes(B.bytesToBigInt(b), b.length), b)).toBe(true);
      expect(B.bytesEqual(B.reversed(B.reversed(b)), b)).toBe(true);
    }));
  });
});

describe("nostr", () => {
  const tpl = { kind: 1, created_at: NOW, tags: [["e", "00".repeat(32)], ["e", "11".repeat(32)], ["p", "x"]], content: "hi" };

  it("signs and verifies; any change breaks it", () => {
    const ev = signEvent(tpl, sk(SK.ALICE), new Uint8Array(32));
    expect(ev.pubkey).toBe(pk(SK.ALICE));
    expect(verifyEvent(ev)).toBe(true);
    expect(verifyEvent({ ...ev, content: "ho" })).toBe(false);
    expect(verifyEvent({ ...ev, sig: "00".repeat(64) })).toBe(false);
    expect(verifyEvent({ ...ev, sig: ev.sig.toUpperCase() })).toBe(false);
    expect(verifyEvent({ ...ev, tags: [[1]] })).toBe(false);
    expect(verifyEvent({ ...ev, pubkey: "00".repeat(32) })).toBe(false);
    expect(verifyEvent(null)).toBe(false);
    expect(verifyEvent({ ...ev, kind: "1" })).toBe(false);
  });

  it("rumors carry an id and no signature", () => {
    const r = makeRumor(tpl, pk(SK.BOB));
    expect(r.id).toBe(eventId(r));
    expect("sig" in r).toBe(false);
    expect(getPublicKey(sk(SK.BOB))).toBe(pk(SK.BOB));
  });

  it("tag helpers", () => {
    expect(tagsNamed(tpl.tags, "e")).toEqual([["00".repeat(32)], ["11".repeat(32)]]);
    expect(countTags(tpl.tags, "e")).toBe(2);
    expect(single(tpl.tags, "e")).toBeUndefined();
    expect(single(tpl.tags, "p")).toBe("x");
    expect(single(tpl.tags, "q")).toBeUndefined();
  });

  it("x-only keys", () => {
    expect(isXOnlyHex(pk(SK.ALICE))).toBe(true);
    expect(isXOnlyHex("00".repeat(32))).toBe(false); // x = 0 is not on the curve
    expect(isXOnlyHex("ff".repeat(32))).toBe(false); // x ≥ p
    expect(isXOnlyHex(pk(SK.ALICE).toUpperCase())).toBe(false);
    expect(isXOnly(new Uint8Array(31))).toBe(false);
  });

  it("URLs", () => {
    expect(isHttpsUrl("https://api.example")).toBe(true);
    expect(isHttpsUrl("https://api.example/v1")).toBe(true);
    expect(isHttpsUrl("https://api.example/")).toBe(false);
    expect(isHttpsUrl("http://api.example")).toBe(false);
    expect(isHttpsUrl("https://")).toBe(false);
    expect(isWssUrl("wss://relay.example")).toBe(true);
    expect(isWssUrl("ws://relay.example")).toBe(false);
    expect(isWssUrl("relay.example")).toBe(false);
  });
});

describe("nip98", () => {
  const body = '{"a":1}';
  const ev = signEvent(httpAuthTemplate({ url: "https://p.example/orders", method: "POST", body, created_at: NOW, tags: [["x", "y"]] }), sk(SK.ALICE));
  const expectReq = { url: "https://p.example/orders", method: "POST", body, now: NOW };

  it("builds u, method, payload and extra tags", () => {
    expect(ev.kind).toBe(27235);
    expect(ev.tags).toEqual([["u", "https://p.example/orders"], ["method", "POST"], ["payload", B.sha256Hex(body)], ["x", "y"]]);
    expect(authorizationHeader(ev)).toBe(`Nostr ${encodeHttpAuth(ev)}`);
    expect(decodeHttpAuth(encodeHttpAuth(ev))).toEqual(ev);
  });

  it("accepts the matching request and names each mismatch", () => {
    expect(checkHttpAuth(ev, expectReq)).toMatchObject({ ok: true });
    expect(checkHttpAuth({ ...ev, sig: "00".repeat(64) }, expectReq)).toEqual({ ok: false, reason: "signature" });
    expect(checkHttpAuth(signEvent({ ...ev, kind: 1 }, sk(SK.ALICE)), expectReq)).toEqual({ ok: false, reason: "kind" });
    expect(checkHttpAuth(ev, { ...expectReq, now: NOW + 61 })).toEqual({ ok: false, reason: "time" });
    expect(checkHttpAuth(ev, { ...expectReq, now: NOW - 61 })).toEqual({ ok: false, reason: "time" });
    expect(checkHttpAuth(ev, { ...expectReq, now: NOW + 100, window: 100 })).toMatchObject({ ok: true });
    expect(checkHttpAuth(ev, { ...expectReq, url: "https://p.example/orders/" })).toEqual({ ok: false, reason: "url" });
    expect(checkHttpAuth(ev, { ...expectReq, method: "GET" })).toEqual({ ok: false, reason: "method" });
    expect(checkHttpAuth(ev, { ...expectReq, body: "{}" })).toEqual({ ok: false, reason: "payload" });
  });

  it("a kind or created_at written with a fraction or exponent is no NIP-01 integer", () => {
    const json = JSON.stringify(ev);
    const enc = (t: string) => base64Encode(new TextEncoder().encode(t));
    for (const [from, to] of [['"kind":27235', '"kind":27235.0'], [`"created_at":${NOW}`, `"created_at":${NOW}e0`]]) {
      const d = decodeHttpAuth(enc(json.replace(from, to)));
      expect(d, to).toBeDefined();
      expect(checkHttpAuth(d, expectReq), to).toEqual({ ok: false, reason: "signature" });
    }
    expect(checkHttpAuth(decodeHttpAuth(enc(json)), expectReq)).toMatchObject({ ok: true });
  });

  it("base64: canonical padded only", () => {
    expect(base64Encode(new TextEncoder().encode("foob"))).toBe("Zm9vYg==");
    expect(base64Decode("Zm9vYg==")).toEqual(new TextEncoder().encode("foob"));
    for (const s of ["Zm9vYg", "Zm9vYh==", "Zm9v Yg==", "Zm9vYg=a"]) expect(base64Decode(s), s).toBeUndefined();
    expect(decodeHttpAuth("!!!!")).toBeUndefined();
    expect(decodeHttpAuth(base64Encode(new TextEncoder().encode("not json")))).toBeUndefined();
  });

  it("property: base64 round-trips and matches Node's encoder", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 100 }), (b) => {
      const s = base64Encode(b);
      expect(s).toBe(Buffer.from(b).toString("base64"));
      expect(base64Decode(s)).toEqual(b);
    }));
  });

  it("fuzz: decoding arbitrary strings never throws", () => {
    fc.assert(fc.property(fc.string({ maxLength: 40 }), (s) => {
      decodeHttpAuth(s);
      const d = base64Decode(s);
      if (d) expect(base64Encode(d)).toBe(s);
    }));
  });
});

describe("JSON read as sent", () => {
  it("parses as JSON.parse does, keeping how each number is written", () => {
    for (const t of ['{"a":[1,-2,{"b":null}],"c":"x\\u00e9\\n","d":true,"e":false}', "[]", "{}", ' \t\n"s" ', "0", '{"a":1,"a":2}', '{"__proto__":1}'])
      expect(parseJson(t), t).toEqual(JSON.parse(t));
    expect(Object.keys(parseJson('{"__proto__":1}') as object)).toEqual(["__proto__"]);
    expect(parseJson("[3, 3.0, 3e0, -0, 1e400, 99999999999999999999]")).toEqual([3, new JsonNumber("3.0"), new JsonNumber("3e0"), -0, new JsonNumber("1e400"), 1e20]);
    expect(parseJson("[503, 503.0, -0]", "tokens")).toEqual([new JsonNumber("503"), new JsonNumber("503.0"), new JsonNumber("-0")]);
  });

  it("refuses what JSON.parse refuses", () => {
    for (const t of ["", "01", "1.", ".5", "-", "+1", "1e", "NaN", "Infinity", "[1,]", "{,}", '{"a"}', '{"a":1,}', "'x'", '"\u0001"', '"\\x"', '"abc', "[1] 2", "tru", "nul", "{a:1}", "[1 2]"]) {
      expect(() => JSON.parse(t), t).toThrow(SyntaxError);
      expect(() => parseJson(t), t).toThrow(SyntaxError);
    }
    expect(() => parseJson("[".repeat(100000))).toThrow(SyntaxError);
  });

  it("property: agrees with JSON.parse on any JSON value", () => {
    fc.assert(fc.property(fc.json(), (t) => {
      const v = parseJson(t, "tokens");
      const back = (x: unknown): unknown =>
        x instanceof JsonNumber ? Number(x.source) : Array.isArray(x) ? x.map(back) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, y]) => [k, back(y)])) : x;
      expect(back(v)).toEqual(JSON.parse(t));
    }));
  });
});
