// P3 R5 attack tests (P3F4-11, P3F5-1…10, P3F5S7-*, P3F5O-*): the JS-side checks of each new rule, beside the shared
// vectors (snps p3/integration 1056399 = go-sharenote testdata/vectors at e191a1c).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { bech32Decode, bech32Encode } from "../src/bech32.js";
import { fromHex as fromHexStrict, utf8ToBytes } from "../src/bytes.js";
import { isAuthority, isHostUrl } from "../src/hostrule.js";
import { base64Encode, readBase64Event } from "../src/nip98.js";
import { type NostrEvent, isWssUrl, signEvent } from "../src/nostr.js";
import { MAX_LNURL, decodeLnurl, isLightningDestination } from "../src/snp03/index.js";
import { NIP05_ROOT_HELP, POOL_USERNAME_HELP, isStratumUrl } from "../src/snp04/index.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { RumorTextError, wrap, wrapWith, secretKeySealer } from "../src/snp08/index.js";
import { MAX_CALLER_AUTH, readCallerAuth } from "../src/snp09/index.js";
import { NOW, SK, paidZaps, pk, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

// every access payment has an order (SPEC1-15)
const ANY_ORDER = new Uint8Array(16).fill(0x0f);
const fixedHex = (s: string, n: number) => {
  const b = fromHexStrict(s);
  if (b.length !== n) throw new Error(`want ${n} bytes`);
  return b;
};
const versionsOf = (js: Any[]): snp07.AnnouncedVersion[] =>
  js.map((v) => ({ announcer: fixedHex(v.announcer, 32), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map((k: string) => fixedHex(k, 32)) }));

const lnurl = (url: string) => bech32Encode("lnurl", utf8ToBytes(url));

// ---------------------------------------------------------------------------------------------- hosts (P3F4-11, P3F5-10)

describe("one host rule for relays, stratum servers and LNURLs (P3F4-11, P3F5-10, P3F5O-4/5)", () => {
  it.each([
    ["wss://relay.example", true],
    ["wss://relay.example/", true], // a trailing slash (P3F5O-5)
    ["wss://relay.example/nostr/v1", true],
    ["wss://relay.example:7777", true],
    ["wss://192.0.2.1", true], // a dotted quad
    ["wss://[2001:db8::1]:443/x", true],
    ["wss://localhost", true], // single-label hosts, as endpoints
    ["wss://0x7f.1", false], // IPv4 shorthand
    ["wss://2130706433", false],
    ["wss://example.123", false],
    ["wss://127.1", false],
    ["wss://Relay.example", false], // upper case
    ["WSS://relay.example", false],
    ["wss://u@relay.example", false], // user info
    ["wss://relay.example?x=1", false], // query
    ["wss://relay.example/#f", false], // fragment
    ["wss://relay.example/a b", false],
    ["wss://relay.example/ü", false], // non-ASCII
    ["wss://relay.example\\x", false], // backslash
    ["wss://[2001:0db8::1]", false], // non-canonical IPv6
    ["wss://[::ffff:127.0.0.1]", false], // embedded IPv4
    ["wss://relay.example:0", false],
    ["wss://relay.example:07777", false],
    ["wss://relay.example.", false], // trailing dot
    ["wss://", false],
    ["https://relay.example", false],
  ])("relay %s: %s", (u, ok) => {
    expect(isWssUrl(u)).toBe(ok);
  });

  it.each([
    ["stratum+tcp://pool.example:3333", true],
    ["stratum+ssl://192.0.2.1:3333", true],
    ["stratum+tcp://[2001:db8::1]:3333", true],
    ["stratum+tcp://pool.example", false], // the port is required
    ["STRATUM+TCP://pool.example:3333", false], // the scheme as SNP-04 writes it
    ["stratum+tcp://0x7f.1:3333", false],
    ["stratum+tcp://Pool.example:3333", false],
    ["stratum+tcp://[2001:0db8::1]:3333", false],
    ["stratum+tcp://pool.example:03333", false],
    ["stratum+tcp://u@pool.example:3333", false],
    ["stratum+tcp://pool.example:3333/", false],
  ])("stratum %s: %s", (u, ok) => {
    expect(isStratumUrl(u)).toBe(ok);
  });

  it("the path and query alphabets: RFC 3986 pchar and %HH only", () => {
    expect(isHostUrl("https://a.example/p%2Fq?x=%41&y=b?c", "https", false, true)).toBe(true);
    for (const bad of ["https://a.example/%4", "https://a.example/%zz", "https://a.example/\"", "https://a.example/<", "https://a.example/a\tb"])
      expect(isHostUrl(bad, "https", false, true), bad).toBe(false);
    expect(isHostUrl("https://a.example/?q", "https", false, false)).toBe(false); // no query where none is allowed
  });

  it("property: an authority that passes is never read apart — lowercase, no shorthand, port in range", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 40 }), (s) => {
        if (!isAuthority(s, false)) return;
        expect(s).toBe(s.toLowerCase());
        expect(s).not.toMatch(/[@/?#\\\s%]/);
      }),
      { numRuns: 2000 },
    );
  });
});

describe("bech32 and LNURL (P3F5O-4)", () => {
  it("round trip; any length up to the bound, past BIP-173's 90 characters", () => {
    const long = `https://ln.example/lnurlp/${"a".repeat(400)}`;
    const enc = lnurl(long);
    expect(enc.length).toBeGreaterThan(90);
    expect(decodeLnurl(enc)).toBe(long);
    expect(decodeLnurl(enc.toUpperCase())).toBe(long);
    expect(isLightningDestination(enc)).toBe(true);
  });

  it("past 2048 characters, mixed case, another hrp, a bad checksum, bech32m: not an LNURL", () => {
    const big = lnurl(`https://ln.example/${"a".repeat(1400)}`);
    expect(big.length).toBeGreaterThan(MAX_LNURL);
    expect(decodeLnurl(big)).toBeUndefined();
    const ok = lnurl("https://ln.example/p");
    expect(decodeLnurl(ok[0]!.toUpperCase() + ok.slice(1))).toBeUndefined();
    expect(decodeLnurl(bech32Encode("lnbc", utf8ToBytes("https://ln.example/p")))).toBeUndefined();
    expect(decodeLnurl(ok.slice(0, -1) + (ok.endsWith("q") ? "p" : "q"))).toBeUndefined();
    expect(bech32Decode("a1lqfn3a", 90)).toBeUndefined(); // the BIP-350 bech32m test vector: not bech32
  });

  it("an LNURL whose bytes are not UTF-8, or whose URL breaks the host rule, is no destination", () => {
    expect(isLightningDestination(bech32Encode("lnurl", Uint8Array.of(0x68, 0xff, 0x74)))).toBe(false);
    for (const url of [
      "http://ln.example/p",
      "https://0x7f.1/p",
      "https://u@ln.example/p",
      "https://ln.example/p#f",
      "https://ln.example/p?secret=1",
      "https://ln.example/p?x=SECRET=1",
      "https://LN.example/p",
      "https://ln.example/ü",
      "https://ln.example:0/p",
    ])
      expect(isLightningDestination(lnurl(url)), url).toBe(false);
    for (const url of ["https://ln.example", "https://ln.example:8443/p?x=%41"]) expect(isLightningDestination(lnurl(url)), url).toBe(true);
    // an LNURL host is a DNS name: never an IP literal (P3F6-2, amends P3F5O-4)
    for (const url of ["https://192.0.2.1/p", "https://[2001:db8::1]:8443/p?x=%41"]) expect(isLightningDestination(lnurl(url)), url).toBe(false);
  });

  it("a Lightning address: its domain a DNS name, never an IP host or upper case", () => {
    for (const a of ["alice@127.0.0.1", "alice@0x7f.1", "alice@[::1]", "alice@localhost", "Alice@ln.example", "alice@LN.example", "a@b@ln.example", "nostr+walletconnect://x"])
      expect(isLightningDestination(a), a).toBe(false);
    expect(isLightningDestination("alice@ln.example")).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------- the base64 bytes paths (P3F5-1, P3F5-8)

describe("Sharenote-Auth and the authorization value: one strict reader (P3F5-1, P3F5-8, P3F5O-6)", () => {
  const ev = signEvent({ kind: 27235, created_at: NOW, tags: [["u", "https://s.example/x"], ["method", "GET"]], content: "" }, sk(SK.ALICE));
  const text = JSON.stringify(ev);
  const b64 = base64Encode(utf8ToBytes(text));

  it("the canonical value reads; every other spelling of the same bytes is unread", () => {
    expect(readCallerAuth(b64)?.pubkey).toBe(ev.pubkey);
    const padded = base64Encode(utf8ToBytes(`${text} `)); // one byte more: padding written
    expect(padded.endsWith("=")).toBe(true);
    expect(readCallerAuth(padded.replace(/=+$/, ""))).toBeUndefined(); // unpadded
    const bad = [
      `${b64.slice(0, 10)}\n${b64.slice(10)}`,
      `${b64.slice(0, 10)}\r\n${b64.slice(10)}`,
      ` ${b64}`,
      b64.replace(/\+/g, "-").replace(/\//g, "_"), // base64url (when the text has either)
      `Nostr ${b64}`, // the SNP-07 scheme is no part of Sharenote-Auth
      "",
    ];
    for (const v of bad) if (v !== b64) expect(readCallerAuth(v), JSON.stringify(v.slice(0, 20))).toBeUndefined();
  });

  it("non-zero pad bits: the value decodes but does not re-encode to itself", () => {
    // the text's length mod 3 decides the padding; append bytes until one "=" is written, then flip a pad bit
    let t = text;
    while (utf8ToBytes(t).length % 3 !== 2) t = t.replace(/}$/, ' }');
    const v = base64Encode(utf8ToBytes(t));
    expect(v.endsWith("=") && !v.endsWith("==")).toBe(true);
    const c = v[v.length - 2]!;
    const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const flipped = v.slice(0, -2) + alpha[alpha.indexOf(c) ^ 1] + "=";
    expect(readBase64Event(flipped, MAX_CALLER_AUTH)).toBeUndefined();
  });

  it("the bound: 16 384 characters read, 16 385 refused before decoding", () => {
    const fill = (n: number) => {
      // grow the content until the base64 is exactly n characters (n a multiple of 4)
      const e = { ...ev, content: "x".repeat(Math.max(0, (n / 4) * 3 - text.length)) };
      return base64Encode(utf8ToBytes(JSON.stringify(e)));
    };
    const at = fill(MAX_CALLER_AUTH);
    expect(at.length).toBe(MAX_CALLER_AUTH);
    expect(readBase64Event(at, MAX_CALLER_AUTH)).toBeDefined(); // read (its signature is not this reader's concern)
    expect(readBase64Event(`${at}AAAA`, MAX_CALLER_AUTH)).toBeUndefined();
  });

  it("a key twice, a case-variant key, an FF byte: unread (never the last key or U+FFFD)", () => {
    for (const t of [text.replace(/}$/, ',"content":"x"}'), text.replace(/}$/, ',"Content":"x"}')]) expect(readCallerAuth(base64Encode(utf8ToBytes(t)))).toBeUndefined();
    const ff = utf8ToBytes(text.replace('"content":""', '"content":"\u0001"'));
    ff[ff.indexOf(1)] = 0xff;
    expect(readCallerAuth(base64Encode(ff))).toBeUndefined();
  });

  it("SNP-07: no value, an unread value → why header; a readable event with a forged signature stays bad-sig", () => {
    const H = { endpointUrl: "https://nsp.example", started: 0, now: () => NOW };
    const why = (e: unknown) => {
      const r = snp07.verifyAuth(H, e, "/x.y/Z", new Uint8Array());
      return "refusal" in r ? r.refusal.metadata.why : undefined;
    };
    expect(why(undefined)).toBe("header");
    expect(why(null)).toBe("header");
    expect(why(snp07.readAuthHeader("nostr " + b64))).toBe("header");
    expect(why(snp07.readAuthHeader(`Nostr ${b64.slice(0, 8)}\n${b64.slice(8)}`))).toBe("header");
    const forged = { ...ev, sig: "00".repeat(64) };
    expect(why(snp07.readAuthHeader(`Nostr ${base64Encode(utf8ToBytes(JSON.stringify(forged)))}`))).toBe("bad-sig");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 standings (P3F5-2/3, P3F5S7-1…3)

describe("block report standings: the first that applies, the strongest kept (P3F5S7-1)", () => {
  const claims = ["withheld", "late", "false-refusal"] as const;
  const states = [snp07.State.PENDING, snp07.State.ACCEPTED];
  const views: snp07.Landed[] = ["yes", "no", "unknown"];
  const ref = (c: { claim: string; state: number; delivered: boolean; stillHeld: boolean }, v: snp07.Landed): snp07.Standing => {
    if (c.claim === "false-refusal") return "accusation";
    if (v === "yes") return "landed";
    if (c.state !== snp07.State.PENDING || c.delivered) return "handed-on";
    if (!c.stillHeld) return "unconfirmed";
    if (v === "unknown") return "unverified";
    return "accusation";
  };

  it("every combination of claim, answer, later receipt and view gives the spec table's standing", () => {
    for (const claim of claims)
      for (const state of states)
        for (const delivered of [false, true])
          for (const stillHeld of [false, true])
            for (const v of views) {
              const c = { chain: "x", block: new Uint8Array(32), claim, state, delivered, stillHeld };
              expect(snp07.standing(c, () => v), JSON.stringify({ claim, state, delivered, stillHeld, v })).toBe(ref(c, v));
            }
  });

  it("no view is unknown for every block: never an accusation for withheld or late", () => {
    const c = { chain: "x", block: new Uint8Array(32), claim: "withheld" as const, state: snp07.State.PENDING, delivered: false, stillHeld: true };
    expect(snp07.standing(c)).toBe("unverified");
  });

  it("one display text per standing", () => {
    const t = (claim: snp07.Claim, state: number, s: snp07.Standing) => snp07.standingText({ claim, state }, s);
    const { PENDING, ACCEPTED } = snp07.State;
    expect(t("withheld", PENDING, "accusation")).toBe("received it and never sent it");
    expect(t("late", PENDING, "accusation")).toBe("sent it too late");
    expect(t("false-refusal", PENDING, "accusation")).toBe("refused a valid block");
    expect(t("withheld", ACCEPTED, "handed-on")).toBe("its node accepted the block"); // P3F7-9: only what the receipt proves
    expect(t("withheld", PENDING, "handed-on")).toBe("said it delivered the block");
    expect(t("late", PENDING, "unconfirmed")).toBe("pending once, not confirmed by a second receipt"); // P3F6S7-4
    expect(t("late", PENDING, "unverified")).toBe("not yet seen out of the main chain");
    expect(t("late", PENDING, "landed")).toBe("the block is in the main chain");
  });

  it("property: judge keeps each block's strongest standing, whatever order and duplicates (P3F4S7-1, P3F6-3)", () => {
    const an = new Uint8Array(32).fill(7);
    const rank: Record<snp07.Standing, number> = { landed: 1, "handed-on": 2, unconfirmed: 3, unverified: 4, accusation: 5 };
    const claim = fc.record({
      block: fc.integer({ min: 0, max: 3 }),
      claim: fc.constantFrom(...claims),
      state: fc.constantFrom(...states),
      delivered: fc.boolean(),
      stillHeld: fc.boolean(),
      view: fc.constantFrom(...views),
    });
    fc.assert(
      fc.property(fc.array(claim, { maxLength: 12 }), (cs) => {
        const reports = cs.map((c) => {
          const block = new Uint8Array(32).fill(c.block);
          return { claims: [{ chain: "x", block, claim: c.claim, state: c.state, delivered: c.delivered, stillHeld: c.stillHeld }], unknown: [], receiptDigest: new Uint8Array(32).fill(c.block + 1), announcer: an, author: "", authorIsSubmitter: false };
        });
        // one view per block: the view of a claim is the block's (a view answers per block, never per report)
        const viewOf = new Map(cs.map((c) => [c.block, c.view] as const));
        const best = new Map<number, snp07.Standing>();
        for (const c of cs) {
          const st = ref(c, viewOf.get(c.block)!);
          const was = best.get(c.block);
          if (!was || rank[st] > rank[was]) best.set(c.block, st);
        }
        const view = (_chain: string, block: Uint8Array) => viewOf.get(block[0]!)!;
        const j = snp07.judge(reports, view);
        const want = (st: snp07.Standing) => [...best.values()].filter((x) => x === st).length;
        for (const st of ["accusation", "landed", "handed-on", "unconfirmed", "unverified"] as const) expect(snp07.countStanding(j, an, st), st).toBe(want(st));
        expect(snp07.judge([...reports].reverse(), view)).toEqual(j); // order-free
      }),
      { numRuns: 300 },
    );
  });

  it("willCount is judge on the one signed report; an invalid report throws, never \"will count\" (P3F6-3)", () => {
    const V = vector("snp07.json");
    const ok = V.reports.find((c: Any) => c.input?.event && c.expect.valid);
    const vs = versionsOf(ok.input.versions);
    const ev = ok.input.event as NostrEvent;
    const r = snp07.verifyBlockReport(ev, vs);
    for (const view of [undefined, () => "yes" as const, () => "no" as const]) expect(snp07.willCount(ev, vs, undefined, view)).toEqual(snp07.judge([r], view));
    expect(snp07.willCount(ev, vs, undefined, () => "yes")[0]!.text).toBe("the block is in the main chain");
    expect(() => snp07.willCount({ ...ev, sig: "00".repeat(64) }, vs)).toThrow(snp07.ReportError);
    expect(() => snp07.willCount(ev, [])).toThrow(snp07.ReportError); // the receipt key unlisted
  });
});

describe("later_receipt: signed bytes, read strictly (P3F5S7-2)", () => {
  const V = vector("snp07.json");
  const C = V.reports.find((c: Any) => c.input?.event && c.expect.valid && c.input.event.content.includes('"later_receipt"'));
  const content = JSON.parse(C.input.event.content);

  it("a vector report carrying a later receipt decodes it", () => {
    const rep = snp07.decodeReportContent(C.input.event.content);
    expect(rep.laterReceipt?.body?.chains.length).toBeGreaterThan(0);
  });

  it("an unknown key, a lowerCamel key or a key twice inside later_receipt: report; an unknown tag: receipt-version", () => {
    const why = (c: Any) => {
      try {
        snp07.decodeReportContent(typeof c === "string" ? c : JSON.stringify(c));
        return null;
      } catch (e) {
        return snp07.errName(e);
      }
    };
    const k = structuredClone(content);
    k.later_receipt.body.extra = 1;
    expect(why(k)).toBe("report");
    const camel = structuredClone(content);
    camel.later_receipt.body.receivedAt = camel.later_receipt.body.received_at;
    delete camel.later_receipt.body.received_at;
    expect(why(camel)).toBe("report");
    const twice = JSON.stringify(content).replace('"later_receipt":{', '"later_receipt":{"tag":"","tag":"",');
    expect(why(twice)).toBe("report");
    const tag = structuredClone(content);
    tag.later_receipt.tag = "snp07-receipt-v2";
    expect(why(tag)).toBe("receipt-version");
    const chains = structuredClone(content);
    chains.later_receipt.body.chains = Array.from({ length: 256 }, () => ({}));
    expect(why(chains)).toBe("report"); // the list cap counts later_receipt's chains too
  });
});

// ---------------------------------------------------------------------------------------------- step 1 on the wire (P3F5-6)

describe("step 1 on the wire: canonical form and list bounds before any message is built (P3F5-6)", () => {
  const hash = () => new Uint8Array(32).fill(0xab);
  const aux = (chain: string, branches = 0) => pb.AuxCommit.create({ chain, slot: 1, height: 5n, header: new Uint8Array(80).fill(1), coinbase: Uint8Array.of(1, 2), coinbaseBranch: Array.from({ length: branches }, hash) });
  const sub = (o: { aux?: number; branch?: number; auxBranch?: number } = {}) =>
    pb.BlockSubmission.create({
      templateId: Uint8Array.of(1),
      group: "g",
      token: Uint8Array.of(2),
      announcement: "a",
      header: new Uint8Array(80).fill(3),
      coinbase: Uint8Array.of(4),
      coinbaseBranch: Array.from({ length: o.branch ?? 0 }, hash),
      zchainLeaf: hash(),
      aux: Array.from({ length: o.aux ?? 1 }, (_, i) => aux(`c${i}`, i === 0 ? (o.auxBranch ?? 0) : 0)),
    });
  const bytes = (m: Any) => pb.BlockSubmission.canonical(m);

  it("at the bounds: 255 AuxCommits and 30 branch hashes (submission and AuxCommit) pass; one more is block-malformed", () => {
    expect(snp07.canonicalSubmissionWire(bytes(sub({ aux: 255 })))).toBe(true);
    expect(snp07.canonicalSubmissionWire(bytes(sub({ aux: 256 })))).toBe(false);
    expect(snp07.canonicalSubmissionWire(bytes(sub({ branch: 30, auxBranch: 30 })))).toBe(true);
    expect(snp07.canonicalSubmissionWire(bytes(sub({ branch: 31 })))).toBe(false);
    expect(snp07.canonicalSubmissionWire(bytes(sub({ auxBranch: 31 })))).toBe(false);
    const r = snp07.readSubmission(bytes(sub({ aux: 256 })));
    expect("refusal" in r && [r.refusal.code, r.refusal.signable()]).toEqual(["block-malformed", false]);
  });

  it("a field twice, out of order, a default written, an overlong tag or length, an unknown field or group: refused", () => {
    const ok = bytes(sub());
    expect(snp07.canonicalSubmissionWire(ok)).toBe(true);
    const g = Uint8Array.of(0x12, 0x01, 0x67); // group "g"
    const cases: [string, Uint8Array][] = [
      ["group twice", Uint8Array.of(...ok.subarray(0, 3), ...g, ...ok.subarray(3))],
      ["group before template_id", Uint8Array.of(...g, ...ok)],
      ["an empty announcement written", Uint8Array.of(...ok, 0x22, 0x00)],
      ["an overlong tag (0x92 0x00)", Uint8Array.of(0x0a, 0x01, 0x01, 0x92, 0x00, 0x01, 0x67)],
      ["an overlong length (0x81 0x00)", Uint8Array.of(0x0a, 0x81, 0x00, 0x01)],
      ["an unknown field 100", Uint8Array.of(...ok, 0xa2, 0x06, 0x00)],
      ["an unknown group 101", Uint8Array.of(...ok, 0xab, 0x06, 0xac, 0x06)],
      ["a varint past 64 bits", Uint8Array.of(0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)],
      ["a truncated length", Uint8Array.of(0x0a, 0x05, 0x01)],
      ["invalid UTF-8 in group", Uint8Array.of(0x0a, 0x01, 0x01, 0x12, 0x01, 0xff)],
    ];
    for (const [n, b] of cases) expect(snp07.canonicalSubmissionWire(b), n).toBe(false);
  });

  it("property: the wire pass agrees with decode + re-encode (its oracle) on mutated bytes within the bounds", () => {
    const base = bytes(sub({ aux: 2, branch: 2, auxBranch: 1 }));
    fc.assert(
      fc.property(fc.array(fc.tuple(fc.nat(base.length - 1), fc.integer({ min: 0, max: 255 })), { minLength: 1, maxLength: 3 }), (muts) => {
        const b = base.slice();
        for (const [i, v] of muts) b[i] = v;
        let oracle = false;
        try {
          oracle = snp07.isCanonicalSubmission(pb.BlockSubmission.decode(b), b);
        } catch {
          oracle = false;
        }
        expect(snp07.canonicalSubmissionWire(b)).toBe(oracle);
      }),
      { numRuns: 3000 },
    );
  });

  it("64 KiB of empty AuxCommits is refused in linear time (well under 50 ms)", () => {
    const b = new Uint8Array(64 << 10);
    for (let i = 0; i + 1 < b.length; i += 2) [b[i], b[i + 1]] = [0x52, 0x00];
    const t = performance.now();
    expect(snp07.canonicalSubmissionWire(b)).toBe(false);
    expect(performance.now() - t).toBeLessThan(50);
  });

  it("a false-refusal report over a submission past the bounds is backed by nothing (P3F5S7-6)", () => {
    expect(snp07.decodeCanonicalSubmission(bytes(sub({ aux: 256 })))).toBeUndefined();
    expect(snp07.decodeCanonicalSubmission(bytes(sub({ aux: 255 })))).toBeDefined();
  });
});

// ---------------------------------------------------------------------------------------------- receipts, credits (P3F5-7, P3F5-9)

describe("v1 receipts hold v1 states and reasons only (P3F5-9)", () => {
  const body = (o: Partial<snp07.ChainResult>) => pb.ReceiptBody.create({ receiptPubkey: new Uint8Array(32), announcer: new Uint8Array(32), submitter: new Uint8Array(32), tokenDigest: new Uint8Array(32), templateDigest: new Uint8Array(32), submissionDigest: new Uint8Array(32), chains: [pb.ChainResult.create({ chain: "x", block: new Uint8Array(32), ...o })] });
  it.each([
    ["state -1", { state: -1 }],
    ["state 7", { state: 7 }],
    ["state 2^31 − 1", { state: 0x7fffffff }],
    ["reason future-reason", { reason: "future-reason" }],
    ["reason target-not-met", { reason: "target-not-met" }],
    ["reason in upper case", { reason: "UNTRACKED" }],
  ])("%s: receipt-shape, never signed", (_n, o) => {
    expect(() => snp07.receiptBytes(body(o))).toThrow(snp07.Snp07Error);
    expect(() => snp07.signReceipt(body(o), sk(0x5ec7n))).toThrow(/no canonical encoding/);
  });
  it("every v1 state and reason has its encoding", () => {
    for (let s = 0; s <= 6; s++) expect(() => snp07.receiptBytes(body({ state: s }))).not.toThrow();
    for (const r of ["", ...snp07.reasonCodes()]) expect(() => snp07.receiptBytes(body({ reason: r }))).not.toThrow();
  });
});

describe("credits: one refusal order; an unmappable payment held at what arrived (P3F5-7, P3F5S7-4)", () => {
  const v = { id: "c".repeat(64), createdAt: 100n, effectiveAt: 100n, hourly: true, priceMsat: 60_000n, minHours: 1n };
  const book: snp07.Book = { versions: [v] };
  const acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
  const pay = { order: ANY_ORDER, hash: new Uint8Array(32).fill(1), msat: 60_000n, settledAt: 1000n, version: "d".repeat(64) }; // unmappable
  const D = 86400n;

  it("received short and unmappable: unmappable, held whole at what arrived, no excess", () => {
    const o = snp07.credit(acc, { ...pay, receivedMsat: 59_999n }, book, 1000n, 31n * D);
    expect([snp07.errName(o.error), o.held?.msat, o.held?.whole, o.excess]).toEqual(["unmappable", 59_999n, true, undefined]);
  });

  it("property: an unmappable hold never exceeds what arrived nor the request; an excess is never negative", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 1n, max: 10n ** 12n }), fc.bigInt({ min: 1n, max: 10n ** 12n }), (msat, received) => {
        const o = snp07.credit(acc, { ...pay, msat, receivedMsat: received }, book, 1000n, 31n * D);
        expect(snp07.errName(o.error)).toBe("unmappable");
        expect(o.held!.msat).toBe(received < msat ? received : msat);
        expect(o.excess === undefined || o.excess.msat > 0n).toBe(true);
        expect((o.held!.msat + (o.excess?.msat ?? 0n))).toBe(received);
      }),
      { numRuns: 300 },
    );
  });

  it("re-delivered unmappable: held once, then duplicate (never listed for refund twice)", () => {
    const first = snp07.credit(acc, pay, book, 1000n, 31n * D);
    expect(snp07.errName(first.error)).toBe("unmappable");
    const again = snp07.credit(first.account, pay, book, 1000n, 31n * D);
    expect([snp07.errName(again.error), again.held]).toEqual(["duplicate", undefined]);
  });

  it("cap-range before overflow: a cap of 0 over an out-of-range payment is cap-range", () => {
    expect(snp07.errName(snp07.credit(acc, { ...pay, msat: -1n }, book, 1000n, 0n).error)).toBe("cap-range");
    expect(snp07.errName(snp07.credit(acc, { ...pay, msat: -1n }, book, 1000n, 31n * D).error)).toBe("overflow");
  });
});

// ---------------------------------------------------------------------------------------------- payouts (P3F5-4/5)

describe("payouts in two levels: a refused tag settles nothing and blocks nothing (P3F5-4, P3F5-5)", () => {
  const ISSUER = "e1".repeat(32);
  const PAYEE = "ab".repeat(32);
  const id = (n: number) => n.toString(16).padStart(64, "0");
  const OF = id(0xf00); // P3F10-5: offers are 64 hex, every payout carries its e
  const ledger = (owed: Record<number, bigint>): S.Ledger => ({
    issuer: () => ISSUER,
    serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => {
      const n = parseInt(r, 16);
      return n >= 1 && n <= 40 ? { offer: OF, pot: false, period: n, final: true } : undefined;
    },
    owed: (s) => Object.entries(owed).reduce((sum, [k, v]) => (Number(k) >= s.from && Number(k) <= s.to ? sum + v : sum), 0n),
  });
  let seq = 0;
  const zap = (tags: string[][]): { id: string; createdAt: number; signer: string; amountMsat: bigint; tags: string[][] } => {
    seq++;
    return { id: id(seq), createdAt: seq, signer: ISSUER, amountMsat: tags.reduce((s, t) => (t[0] === "settles" ? s + BigInt(t[2]!) : s), 0n), tags: [["payee", PAYEE], ...(tags.some((t) => t[0] === "e") ? [] : [["e", OF]]), ...tags] };
  };
  // the verdict of the last zap, judged after the earlier ones (P3F6-4: what is paid follows from the zaps)
  const last = (zs: S.PayoutZap[], l: S.Ledger) => {
    const v = S.judgePayouts(paidZaps(zs), l).at(-1)!;
    return { spans: v.spans, refused: v.refused };
  };

  it("the index counts settles tags only, whatever other tags sit between them", () => {
    const l = ledger({ 1: 10n, 2: 10n });
    const z = zap([["e", OF], ["settles", id(1), "10"], ["relays", "wss://r"], ["settles", id(2), "9"]]);
    z.amountMsat = 19n;
    expect(last([z], l)).toEqual({ spans: [{ offer: OF, pot: false, from: 1, to: 1 }], refused: [{ index: 1, reason: "amount" }] });
  });

  it("a short tag leaves its period open: a later zap settles it; a retry of a settled one is refused already-paid", () => {
    const l = ledger({ 1: 10n, 2: 10n });
    const first = zap([["settles", id(1), "10"], ["settles", id(2), "9"]]);
    expect(last([first], l).spans.map((s) => s.from)).toEqual([1]);
    const later = zap([["settles", id(2), "10"]]);
    expect(last([first, later], l)).toEqual({ spans: [{ offer: OF, pot: false, from: 2, to: 2 }], refused: [] });
    expect(last([first, later, zap([["settles", id(1), "10"]])], l).refused).toEqual([{ index: 0, reason: "already-paid" }]);
  });

  it("already-paid before amount: a retry with a changed amount still says already-paid (P3F5O-2)", () => {
    const l = ledger({ 1: 10n });
    expect(last([zap([["settles", id(1), "10"]]), zap([["settles", id(1), "11"]])], l).refused).toEqual([{ index: 0, reason: "already-paid" }]);
  });

  it("property: <paid> is exactly the good tags' msat; never two good tags over one period", () => {
    const owed = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [i + 1, BigInt(i + 1)]));
    fc.assert(
      fc.property(fc.uniqueArray(fc.integer({ min: 1, max: 12 }), { minLength: 1, maxLength: 6 }), fc.array(fc.integer({ min: -1, max: 1 }), { minLength: 6, maxLength: 6 }), fc.uniqueArray(fc.integer({ min: 1, max: 10 }), { maxLength: 4 }), (periods, skew, paid) => {
        const l = ledger(owed);
        const earlier = paid.map((p) => zap([["settles", id(p), String(p)]]));
        const tags = periods.map((p, i) => ["settles", id(p), String(BigInt(p) + BigInt(skew[i]!) > 0n ? BigInt(p) + BigInt(skew[i]!) : 1n)]);
        const vs = S.judgePayouts(paidZaps([...earlier, zap(tags)]), l);
        const v = vs.at(-1)!;
        const good = tags.filter((_, i) => !v.refused.some((r) => r.index === i));
        expect(v.paidMsat).toBe(good.reduce((s, t) => s + BigInt(t[2]!), 0n));
        const froms = v.spans.map((s) => s.from);
        expect(new Set(froms).size).toBe(froms.length);
        for (const f of froms) expect(paid.includes(f)).toBe(false);
      }),
      { numRuns: 500 },
    );
  });

  it("ln: period tags of two offers are refused whole (zap level, P3F5-5)", () => {
    const tags = [["payee", "ln:a@b.example"], ["period", "aa".repeat(32), "0", "3600", "5"], ["period", "bb".repeat(32), "0", "3600", "5"]];
    expect(() => S.parseLnPeriods(tags, 10n)).toThrow(/two offers/);
  });
});

// ---------------------------------------------------------------------------------------------- the sender side (PAR-02)

describe("wrap refuses a rumor every reader would drop (P3R5-PAR-02)", () => {
  const SKA = sk(SK.ALICE);
  const to = pk(SK.BOB);
  it.each([
    ["U+FFFD in content", { content: "a�b", tags: [] }],
    ["U+FFFD in a tag", { content: "", tags: [["d", "�"]] }],
    ["a lone high surrogate", { content: "a\uD800", tags: [] }],
    ["a lone low surrogate in a tag", { content: "", tags: [["x", "\uDC00b"]] }],
  ])("%s", async (_n, t) => {
    const tmpl = { kind: 1729, created_at: NOW, ...t };
    expect(() => wrap(tmpl, SKA, to)).toThrow(RumorTextError);
    await expect(wrapWith(tmpl, secretKeySealer(SKA), to)).rejects.toThrow(RumorTextError);
  });
  it("a surrogate pair (an emoji) is text and wraps", () => {
    expect(wrap({ kind: 1729, created_at: NOW, tags: [["d", "\u{1F600}"]], content: "\u{1F600}" }, SKA, to).kind).toBe(1059);
  });
});

// ---------------------------------------------------------------------------------------------- latency, texts, descriptors

describe("LAT-01: a 1 MiB invalid report content is refused in linear time", () => {
  it.each([
    ["an unterminated string", `{"aux":[{"chain":"${"a".repeat((1 << 20) - 40)}`],
    ["escapes, then a bad one", `{"aux":[{"chain":"${"\\n".repeat((1 << 19) - 30)}\\q"}]}`],
    ["deep nesting", `${"[".repeat((1 << 20) - 10)}`],
    ["many small values", `{"aux":[${"{},".repeat(349_000)}x]}`],
  ])("%s", (_n, content) => {
    const t = performance.now();
    expect(() => snp07.decodeReportContent(content)).toThrow();
    expect(performance.now() - t).toBeLessThan(1000);
  });
});

describe("SNP-04 help texts are the spec's, word for word (P3R5-UX-L02)", () => {
  const snps = process.env.SNPS_DIR ?? join(__dirname, "..", "..", "snps");
  let spec: string | undefined;
  try {
    spec = readFileSync(join(snps, "SNP-04.md"), "utf8").split(/\s+/).join(" ");
  } catch {
    spec = undefined;
  }
  it.skipIf(spec === undefined)("pool-username and nip05-root", () => {
    for (const h of [POOL_USERNAME_HELP, NIP05_ROOT_HELP]) expect(spec!.includes(`"${h}"`), h).toBe(true);
  });
});

describe("descriptors: BlockReport.later_receipt is field 6", () => {
  it("in the SDK's own message table", () => {
    const f = pb.BlockReport.def.fields.find((x) => x.proto === "later_receipt");
    expect([f?.no, f?.kind, f?.repeated ?? false, f?.msg?.().name]).toEqual([6, "message", false, "sharenote.snp07.v1.SubmitReceipt"]);
  });
});
