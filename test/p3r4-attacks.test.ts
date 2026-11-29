// P3 R4 rules attacked from this SDK (P3F4-1…10, P3F4S7-1…7, P3F4O-1…5): what a JS reader must refuse beyond the
// vectors — U+FFFD in a seal or rumor plaintext (a remote signer's replacement), numeric last labels in NIP-05 and
// Lightning-address domains, bare domains as usernames (nip05-root), bech32 read as ASCII only, <paid> counting a
// range once, the strict NIP-98 header reader, canonical submission bytes, report claims carrying the receipt's
// answer and counting by it, the claim-tag arity, parent.chain against template.chain, list caps before any entry,
// the report verdict order, credit refusals in order (cap-range first) and stored state out of range, and the
// SNP-07 error-code table.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { chacha20 } from "@noble/ciphers/chacha.js";
import { expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import fc from "fast-check";
import { getConversationKey, v2 } from "nostr-tools/nip44";
import { describe, expect, it } from "vitest";
import { fromHex, toHex, utf8ToBytes } from "../src/bytes.js";
import { base64Encode } from "../src/nip98.js";
import { type NostrEvent, getPublicKey, makeRumor, readEvent, readPlaintext, signEvent } from "../src/nostr.js";
import { isDomain, isLightningAddress } from "../src/snp03/index.js";
import { checkUsername, isBech32, NIP05_ROOT_HELP } from "../src/snp04/index.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { KIND_GIFT_WRAP, KIND_SEAL, type Sealer, secretKeySealer, unwrap, unwrapWith } from "../src/snp08/index.js";
import { NOW, SK, paidZaps, sk, vector, lnTable } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

// ---------------------------------------------------------------------------------------------- SNP-01 plaintexts

// every access payment has an order (SPEC1-15)
const ANY_ORDER = new Uint8Array(16).fill(0x0f);
describe("a seal or rumor plaintext holding U+FFFD is malformed, however written (P3F4-10)", () => {
  const ev = signEvent({ kind: 1728, created_at: NOW, tags: [["d", "askZ"]], content: "x" }, sk(SK.ALICE));
  const text = JSON.stringify(ev);

  it.each([
    ["raw U+FFFD (EF BF BD)", "ask�"],
    ["the escape \\ufffd", "ask\\ufffd"],
    ["the escape \\uFFFD", "ask\\uFFFD"],
    ["a lone high surrogate escape", "ask\\ud800"],
    ["a lone low surrogate escape", "ask\\udfff"],
    ["a reversed pair", "ask\\udc00\\ud800"],
  ])("%s in d: event_read reads it, plaintext_read refuses it", (_n, d) => {
    const t = text.replace('"askZ"', `"${d}"`);
    expect(readEvent(t).ok).toBe(true);
    expect(readPlaintext(t)).toEqual({ ok: false, error: "malformed" });
    expect(readPlaintext(utf8ToBytes(t))).toEqual({ ok: false, error: "malformed" });
  });

  it("in content, in a tag name, in a later tag element: malformed; a surrogate pair, U+FFFE and U+FFFC are text", () => {
    expect(readPlaintext(text.replace('"content":"x"', '"content":"fee \\ufffd"')).ok).toBe(false);
    expect(readPlaintext(text.replace('[["d","askZ"]]', '[["d","askZ"],["�"]]')).ok).toBe(false);
    expect(readPlaintext(text.replace('[["d","askZ"]]', '[["d","askZ","a","b�"]]')).ok).toBe(false);
    for (const ok of ["ask\\ud83d\\ude00", "ask￾￼", "aské"]) expect(readPlaintext(text.replace('"askZ"', `"${ok}"`)).ok, ok).toBe(true);
  });

  it("U+FFFD is decided before the created_at bound: 2^64 with it is malformed, without it created-at-range", () => {
    const far = text.replace(`"created_at":${NOW}`, '"created_at":18446744073709551616');
    expect(readPlaintext(far)).toMatchObject({ ok: false, error: "created-at-range" });
    expect(readPlaintext(far.replace('"askZ"', '"ask\\ufffd"'))).toEqual({ ok: false, error: "malformed" });
  });

  it("property: any string holding U+FFFD in content or a tag makes the plaintext malformed", () => {
    fc.assert(
      fc.property(fc.string(), fc.string(), fc.boolean(), (a, b, inContent) => {
        const s = `${a}�${b}`;
        const t = JSON.stringify({ ...ev, content: inContent ? s : "x", tags: inContent ? [["d", "a"]] : [["d", s]] });
        expect(readPlaintext(t).ok).toBe(false);
      }),
      { numRuns: 200 },
    );
  });
});

/** NIP-44 v2 over plaintext bytes (bytes that are not UTF-8 included). */
function encryptBytes(plain: Uint8Array, key: Uint8Array): string {
  const nonce = new Uint8Array(32).fill(9);
  const k = expand(sha256, key, nonce, 76);
  const padded = new Uint8Array(2 + v2.utils.calcPaddedLen(plain.length));
  new DataView(padded.buffer).setUint16(0, plain.length);
  padded.set(plain, 2);
  const ct = chacha20(k.subarray(0, 32), k.subarray(32, 44), padded);
  const mac = hmac(sha256, k.subarray(44, 76), concatBytes(nonce, ct));
  return Buffer.from(concatBytes(Uint8Array.of(2), nonce, ct, mac)).toString("base64");
}

describe("unwrap: a remote signer's replaced plaintext and the local bytes drop the same wraps (P3F4-10, E-SNP01-09)", () => {
  const sender = sk(SK.ALICE);
  const recipient = sk(SK.BOB);
  const R = getPublicKey(recipient);
  /** A NIP-46 bunker: decrypts to text with WHATWG replacement (U+FFFD for bad bytes), no bytes API. */
  const bunker = (): Sealer => {
    const s = secretKeySealer(recipient);
    return {
      getPublicKey: s.getPublicKey,
      signEvent: s.signEvent,
      nip44Encrypt: s.nip44Encrypt,
      nip44Decrypt: async (peer, c) => new TextDecoder().decode(await s.nip44DecryptBytes!(peer, c)),
    };
  };
  const wrapRumorBytes = (d: number[], sealExtra?: number[]): NostrEvent => {
    // no id: the rumor's bytes alone decide (an id over other bytes would drop it whatever the rule)
    const { id: _id, ...rumor } = makeRumor({ kind: 1728, created_at: NOW, tags: [["d", "askXX"]], content: "" }, getPublicKey(sender));
    const enc = utf8ToBytes(JSON.stringify(rumor));
    const at = enc.indexOf(0x58);
    const rumorBytes = concatBytes(enc.subarray(0, at), Uint8Array.from(d), enc.subarray(at + 2));
    const seal = signEvent({ kind: KIND_SEAL, created_at: NOW, tags: [], content: encryptBytes(rumorBytes, getConversationKey(sender, R)) }, sender);
    let sealBytes = utf8ToBytes(JSON.stringify(seal));
    if (sealExtra) sealBytes = concatBytes(sealBytes.subarray(0, sealBytes.length - 1), utf8ToBytes(',"tags":[["x","'), Uint8Array.from(sealExtra), utf8ToBytes('"]]}'));
    const eph = sk(0xe9n);
    return signEvent({ kind: KIND_GIFT_WRAP, created_at: NOW, tags: [["p", R]], content: encryptBytes(sealBytes, getConversationKey(eph, R)) }, eph);
  };

  it.each([
    ["E2 82", [0xe2, 0x82]],
    ["80", [0x80]],
    ["F0 9F 98", [0xf0, 0x9f, 0x98]],
    ["ED A0 80", [0xed, 0xa0, 0x80]],
    ["U+FFFD itself (EF BF BD)", [0xef, 0xbf, 0xbd]],
  ])("a rumor whose d holds %s: dropped by the local key, the bytes Sealer and the bunker alike", async (_n, bad) => {
    const w = wrapRumorBytes(bad);
    expect(unwrap(w, recipient)).toEqual({ ok: false, reason: "rumor" });
    expect(await unwrapWith(w, secretKeySealer(recipient))).toEqual({ ok: false, reason: "rumor" });
    expect(await unwrapWith(w, bunker())).toEqual({ ok: false, reason: "rumor" }); // before P3F4-10 it opened with U+FFFD
  });

  it("a clean rumor and one with a non-BMP character open everywhere with one id", async () => {
    for (const d of [
      [0x58, 0x58],
      [0xf0, 0x9f, 0x98, 0x80],
    ]) {
      const w = wrapRumorBytes(d);
      const a = unwrap(w, recipient);
      const b = await unwrapWith(w, bunker());
      expect([a.ok, b.ok], JSON.stringify([a, b])).toEqual([true, true]);
      expect(a.ok && b.ok && a.rumor.id === b.rumor.id).toBe(true);
    }
  });

  it("a seal holding U+FFFD in a tag (bytes or replaced by the bunker) is dropped (seal)", async () => {
    for (const extra of [[0xef, 0xbf, 0xbd], [0x80]]) {
      const w = wrapRumorBytes([0x58, 0x58], extra);
      expect(unwrap(w, recipient)).toEqual({ ok: false, reason: "seal" });
      expect(await unwrapWith(w, bunker())).toEqual({ ok: false, reason: "seal" });
    }
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03/04 domains

describe("a NIP-05 or Lightning-address domain never ends in a numeric label (P3F4-6, P3F4O-2)", () => {
  it.each(["0x7f.1", "example.123", "169.254.169.254", "127.0.0.1", "0x7f.0.0.1", "example.0x1f", "example.0x", "a.0"])("%s: no domain", (d) => {
    expect(isDomain(d)).toBe(false);
    expect(isLightningAddress(`a@${d}`)).toBe(false);
    expect(checkUsername(`alice@${d}`)).toEqual({ ok: false, why: "nip05-domain" });
    expect(checkUsername(`ln:a@${d}`)).toEqual({ ok: false, why: "ln-address" });
  });

  it.each(["example.com", "a.b1", "1a.2b", "example.0xg", "xn--bcher-kva.example"])("%s: a domain", (d) => {
    expect(isDomain(d)).toBe(true);
    expect(checkUsername(`alice@${d}`).ok).toBe(true);
  });
});

describe("a bare domain as username is nip05-root, before pool-username (P3F4-6, P3F4O-1, E-SNP04-09)", () => {
  const why = (s: string) => {
    const r = checkUsername(s);
    return r.ok ? r.username.kind : r.why;
  };

  it.each(["example.com", "example.com/asic1", "bob.rig1", "bob.rig1/asic1", "Example.COM", "alice.rig1", "a-b.c-d"])("%s: nip05-root", (s) => {
    expect(why(s)).toBe("nip05-root");
  });

  it("a coin-address <user>, a non-DNS label, a numeric last label stay pool-username; _@ is a NIP-05 name", () => {
    expect(why("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.rig1")).toBe("pool-username");
    expect(why("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.rig1")).toBe("pool-username");
    expect(why("Rig_7.b")).toBe("pool-username"); // "_" is no DNS letter
    expect(why("rig.123")).toBe("pool-username"); // a numeric last label is no DNS name
    expect(why("_@example.com/asic1")).toBe("nip05");
    expect(NIP05_ROOT_HELP).toContain("_@example.com");
  });

  it("bech32 is read as ASCII only: the BIP173 example with U+212A KELVIN SIGN is no address (UX-L02)", () => {
    expect(isBech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")).toBe(true);
    const kelvin = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7Kv8f3t4";
    expect(isBech32(kelvin)).toBe(false);
    expect(why(kelvin)).toBe("rig-name");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05 <paid>

describe("paid_msat: a range counts once, a refused payout adds nothing (P3F4-7)", () => {
  const issuer = "a".repeat(64);
  const payee = "b".repeat(64);
  const id = (n: number) => n.toString(16).padStart(64, "0");
  const OF = id(0xf00); // P3F10-5: offers are 64 hex, every payout carries its e
  const ledger = (owed: Record<number, bigint>): S.Ledger => ({
    issuer: () => issuer,
    serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
    payee: () => payee,
    allFinal: () => true,
    receipt: (r) => {
      const n = parseInt(r, 16);
      return n >= 1 && n <= 30 ? { offer: OF, pot: false, period: n, final: true } : undefined;
    },
    owed: (s) => Object.entries(owed).reduce((sum, [k, v]) => (Number(k) >= s.from && Number(k) <= s.to ? sum + v : sum), 0n),
  });
  const zap = (amount: bigint, tags: string[][]): S.PayoutZap => ({ id: id(1), createdAt: 1, signer: issuer, amountMsat: amount, tags: [["payee", payee], ["e", OF], ...tags] });
  const one = (z: S.PayoutZap, l: S.Ledger) => S.judgePayouts(paidZaps([z]), l)[0]!;

  it("one range over 30 periods: <paid> is its msat once, never 30 times", () => {
    const owed = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [i + 1, 100n]));
    expect(one(zap(3000n, [["settles", id(1), "3000", id(30)]]), ledger(owed)).paidMsat).toBe(3000n);
  });

  it("a range 1 msat short settles none of its periods; singles and a range sum each tag once", () => {
    const l = ledger({ 1: 100n, 2: 100n, 3: 100n, 5: 7n });
    const short = one(zap(299n, [["settles", id(1), "299", id(3)]]), l);
    expect([short.spans, short.refused, short.paidMsat]).toEqual([[], [{ index: 0, reason: "amount" }], 0n]);
    expect(one(zap(307n, [["settles", id(5), "7"], ["settles", id(1), "300", id(3)]]), l).paidMsat).toBe(307n);
  });

  it("ln: the period tags' msat, each once", () => {
    const l: S.LnLedger = { issuer: () => issuer, serverKey: () => true, ...lnTable((_o, s) => (s === 1 ? { end: 2, msat: 5n } : s === 2 ? { end: 3, msat: 7n } : undefined)) };
    const off = "ab".repeat(32);
    const z = { ...S.lnGuestPayout("g@example.com", [{ offer: off, start: 1, end: 2, msat: 5n }, { offer: off, start: 2, end: 3, msat: 7n }]), signer: issuer, id: id(1), createdAt: 1 };
    expect(S.judgeLnPayouts(paidZaps([z]), "g@example.com", l)[0]!.paidMsat).toBe(12n);
    expect(S.judgeLnPayouts(paidZaps([{ ...z, signer: payee }]), "g@example.com", l)[0]!.paidMsat).toBe(0n); // refused whole: nothing
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 auth header

const V7 = vector("snp07.json");
const caseOf = (section: string, name: string): Any => {
  const c = V7[section].find((x: { case: string }) => x.case === name);
  if (!c) throw new Error(`no case ${section}/${name}`);
  return c;
};

describe("the authorization header is read strictly, never by a lenient NIP-98 parser (P3F4-5, E-SNP07-105)", () => {
  const H = caseOf("auth", "header: the event as base64 of its text: accepted").input;
  const header: string = H.header;
  const b64 = header.slice(6);
  const text = Buffer.from(b64, "base64").toString("utf8");

  it("the vector's header reads to its event", () => {
    const e = snp07.readAuthHeader(header);
    expect(e?.pubkey).toBe(JSON.parse(text).pubkey);
  });

  it.each([
    ["the scheme in lower case", `nostr ${b64}`],
    ["the scheme in upper case", `NOSTR ${b64}`],
    ["two spaces", `Nostr  ${b64}`],
    ["no space", `Nostr${b64}`],
    ["the scheme alone", "Nostr "],
    ["unpadded base64", `Nostr ${b64.replace(/=+$/, "")}`],
    ["a URL-safe character", `Nostr -${b64.slice(1)}`],
    ["a trailing space", `Nostr ${b64} `],
    ["a line break inside", `Nostr ${b64.slice(0, 8)}\n${b64.slice(8)}`],
    ["a duplicate key", `Nostr ${base64Encode(utf8ToBytes(text.replace(/}$/, ',"content":""}')))}`],
    ["a case-variant key", `Nostr ${base64Encode(utf8ToBytes(text.replace(/}$/, ',"Content":""}')))}`],
    ["a byte FF", `Nostr ${base64Encode(concatBytes(utf8ToBytes(text.slice(0, -1)), Uint8Array.of(0x2c, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d)))}`],
    ["created_at past 2^53", `Nostr ${base64Encode(utf8ToBytes(text.replace(/"created_at":\d+/, '"created_at":9007199254740992')))}`],
  ])("%s: no event (auth-invalid, why header, P3F5-8)", (_n, h) => {
    expect(snp07.readAuthHeader(h)).toBeUndefined();
    const r = snp07.verifyAuth({ endpointUrl: H.endpoint, started: H.started, now: () => H.now }, snp07.readAuthHeader(h), H.method, fromHex(H.request));
    expect("refusal" in r && [r.refusal.code, r.refusal.metadata.why]).toEqual(["auth-invalid", "header"]);
  });

  it("the whole value is at most 16 KiB: 16 382 bytes read, 16 386 refused", () => {
    const at = (n: number) => {
      const e = signEvent({ kind: 27235, created_at: NOW, tags: [], content: "a".repeat(n) }, sk(SK.ALICE));
      return `Nostr ${base64Encode(utf8ToBytes(JSON.stringify(e)))}`;
    };
    let n = 10000;
    while (at(n).length < snp07.MAX_AUTH_HEADER - 2) n++;
    expect(at(n).length).toBe(snp07.MAX_AUTH_HEADER - 2);
    expect(snp07.readAuthHeader(at(n))).toBeDefined();
    let m = n;
    while (at(m).length <= snp07.MAX_AUTH_HEADER) m++;
    expect(at(m).length).toBe(snp07.MAX_AUTH_HEADER + 2);
    expect(snp07.readAuthHeader(at(m))).toBeUndefined();
  });

  it("property: arbitrary strings never throw out of the reader", () => {
    fc.assert(
      fc.property(fc.string(), (s) => {
        snp07.readAuthHeader(`Nostr ${s}`);
        snp07.readAuthHeader(s);
      }),
      { numRuns: 500 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 submissions

describe("submission bytes must be the canonical protobuf (P3F4-1, P3F4S7-2, E-SNP07-100)", () => {
  const raw = fromHex(caseOf("block_checks", "honest: the parent and the aux chain, both to submit").input.submission);
  const m = pb.BlockSubmission.decode(raw);
  const field = (no: number, b: Uint8Array) => concatBytes(Uint8Array.of((no << 3) | 2, b.length), b);
  const refused = (b: Uint8Array) => {
    const r = snp07.readSubmission(b);
    return "refusal" in r && r.refusal.code === "block-malformed" && !r.refusal.signable();
  };

  it("the honest bytes read, and are what submissionBytes writes", () => {
    const r = snp07.readSubmission(raw);
    expect("submission" in r).toBe(true);
    expect(snp07.submissionBytes(m)).toEqual(raw);
    expect(snp07.isCanonicalSubmission(m, raw)).toBe(true);
  });

  it.each([
    ["an unknown varint field", concatBytes(raw, Uint8Array.of(0x78, 0x01))],
    ["an unknown field 19000 twice", concatBytes(raw, Uint8Array.of(0xc0, 0xa3, 0x09, 0x01, 0xc0, 0xa3, 0x09, 0x01))],
    ["an unknown varint above 64 bits", concatBytes(raw, Uint8Array.of(0x78, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02))],
    ["a group nested 100 deep", concatBytes(raw, new Uint8Array(100).fill(0x7b), new Uint8Array(100).fill(0x7c))],
    ["a group nested 150 deep", concatBytes(raw, new Uint8Array(150).fill(0x7b), new Uint8Array(150).fill(0x7c))],
    ["the header twice", concatBytes(raw, field(5, m.header))],
    ["the coinbase twice, a broken one last", concatBytes(raw, field(6, Uint8Array.of(1, 2, 3)))],
    ["an empty bytes field written (a default)", concatBytes(raw, Uint8Array.of(0x42, 0x00))],
    ["a bool-like overlong length", Uint8Array.from([raw[0]!, raw[1]! | 0x80, 0x00, ...raw.subarray(2)])],
    ["truncated", raw.subarray(0, raw.length - 1)],
  ])("%s: block-malformed at step 1, never signed", (_n, b) => {
    expect(refused(b)).toBe(true);
  });

  it("fields out of number order: the same message, refused", () => {
    // template_id (1) moved after group (2)
    const tid = field(1, m.templateId);
    const rest = raw.subarray(tid.length);
    const g = 2 + rest[1]!;
    const swapped = concatBytes(rest.subarray(0, g), tid, rest.subarray(g));
    expect(pb.BlockSubmission.decode(swapped)).toEqual(m);
    expect(refused(swapped)).toBe(true);
  });

  it("a message carrying unknown fields has no canonical bytes: submissionDigest throws, ownCheck is block-malformed", () => {
    const u = pb.BlockSubmission.decode(concatBytes(raw, Uint8Array.of(0x78, 0x01)));
    expect(() => snp07.submissionBytes(u)).toThrow(snp07.SubmissionFormError);
    expect(() => snp07.submissionDigest(u)).toThrow(snp07.SubmissionFormError);
    expect(snp07.ownCheck({} as Any, "x", u)).toEqual({ blocks: [], refusal: "block-malformed" });
  });

  it("fuzz: any bytes either read canonically or are refused block-malformed; never a throw", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 300 }), fc.nat(raw.length), (junk, at) => {
        for (const b of [junk, concatBytes(raw.subarray(0, at), junk, raw.subarray(at))]) {
          const r = snp07.readSubmission(b);
          if ("submission" in r) expect(snp07.submissionBytes(r.submission)).toEqual(b);
          else expect(r.refusal.code).toBe("block-malformed");
        }
      }),
      { numRuns: 500 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 reports

const fixedHex = (s: string, n: number) => {
  const out = new Uint8Array(n);
  out.set(fromHex(s).subarray(0, n));
  return out;
};
const versionsOf = (js: Any[]): snp07.AnnouncedVersion[] =>
  js.map((v) => ({ announcer: fixedHex(v.announcer, 32), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map((k: string) => fixedHex(k, 32)) }));
const MINER = sk(0x3141n);
const resign = (ev: NostrEvent, content: string, tags = ev.tags) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags, content }, MINER, new Uint8Array(32));
const whyOf = (f: () => unknown) => {
  try {
    f();
    return null;
  } catch (e) {
    return snp07.errName(e);
  }
};

describe("block reports: the receipt's answer, the claim arity, parent.chain, list caps, the verdict order (P3F4-3/8/9)", () => {
  const FR = caseOf("reports", "false-refusal on the parent: a coinbase-mismatch over the very bytes received, the re-run passes: valid").input;
  const fev = FR.event as NostrEvent;
  const fvs = versionsOf(FR.versions);
  const W = caseOf("reports", "withheld on both chains, signed by the submitter key: valid, names the miner").input;
  const wev = W.event as NostrEvent;
  const wvs = versionsOf(W.versions);
  const forged = (ev: NostrEvent) => ({ ...ev, sig: "00".repeat(64) });

  it("each claim carries the receipt's state and delivered; withheld or late is an accusation only over pending, not delivered, still held, seen lost (P3F5-2/3)", () => {
    const r = snp07.verifyBlockReport(wev, wvs);
    const no = () => "no" as const;
    for (const c of r.claims) expect([c.state, c.delivered, c.stillHeld, snp07.standing(c, no)]).toEqual([snp07.State.ACCEPTED, true, false, "handed-on"]);
    const base = { chain: "flokicoin-regtest", block: new Uint8Array(32), stillHeld: true };
    for (const claim of ["withheld", "late"] as const) {
      expect(snp07.standing({ ...base, claim, state: snp07.State.PENDING, delivered: false }, no)).toBe("accusation");
      expect(snp07.standing({ ...base, claim, state: snp07.State.PENDING, delivered: true }, no)).toBe("handed-on");
      expect(snp07.standing({ ...base, claim, state: snp07.State.ACCEPTED, delivered: true }, no)).toBe("handed-on");
    }
    expect(snp07.standing({ ...base, claim: "false-refusal", state: snp07.State.REJECTED, delivered: false })).toBe("accusation");
  });

  it("a claim tag of 2 or 4 elements is report, before any signature", () => {
    const claims = wev.tags.filter((t) => t[0] === "claim");
    const others = wev.tags.filter((t) => t[0] !== "claim");
    for (const bad of [
      ["claim", claims[0]![1]!],
      ["claim", claims[0]![1]!, "withheld", ""],
    ])
      expect(whyOf(() => snp07.verifyBlockReport(forged(resign(wev, wev.content, [...others, bad, claims[1]!])), wvs))).toBe("report");
  });

  it("parent.chain other than template.chain is report, a cheap check (forged signature: still report)", () => {
    const c = JSON.parse(fev.content);
    c.template.chain = c.aux?.[0]?.chain ?? "dogecoin-regtest";
    expect(whyOf(() => snp07.verifyBlockReport(forged(resign(fev, JSON.stringify(c))), fvs))).toBe("report");
  });

  it.each([
    ["aux", (c: Any) => (c.aux = Array.from({ length: 256 }, () => ({})))],
    ["receipt.body.chains", (c: Any) => (c.receipt.body.chains = Array.from({ length: 256 }, () => ({})))],
    ["template.aux", (c: Any) => (c.template.aux = Array.from({ length: 256 }, () => ({})))],
    ["template.coinbase_branch", (c: Any) => (c.template.coinbase_branch = Array.from({ length: 33 }, () => ""))],
    ["template.aux_branch", (c: Any) => (c.template.aux_branch = Array.from({ length: 33 }, () => ""))],
    ["template.aux[0].coinbase_branch", (c: Any) => (c.template.aux[0].coinbase_branch = Array.from({ length: 33 }, () => ""))],
  ])("%s past its cap: refused by decodeReportContent before any entry is read", (path, mutate) => {
    const c = JSON.parse(fev.content);
    mutate(c);
    expect(() => snp07.decodeReportContent(JSON.stringify(c))).toThrow(new RegExp(`${path.replace(/[.[\]]/g, "\\$&")} holds`));
    expect(whyOf(() => snp07.verifyBlockReport(forged(resign(fev, JSON.stringify(c))), fvs))).toBe("report");
  });

  it("at the caps: 255 aux headers and a 30-hash branch pass the cheap check (refused later, never by the cap); 31 is refused (P3R6-COR-06)", () => {
    const c = JSON.parse(fev.content);
    c.aux = Array.from({ length: 255 }, () => ({}));
    c.template.coinbase_branch = Array.from({ length: 30 }, () => "");
    expect(() => snp07.decodeReportContent(JSON.stringify(c))).not.toThrow();
    c.template.coinbase_branch.push("");
    expect(() => snp07.decodeReportContent(JSON.stringify(c))).toThrow(/at most 30/);
  });

  it("E-SNP07-106: a 32 760-entry aux list is refused in under 30 ms (median of 7)", () => {
    const c = JSON.parse(fev.content);
    c.aux = Array.from({ length: 32760 }, () => ({}));
    const ev = forged(resign(fev, JSON.stringify(c)));
    whyOf(() => snp07.verifyBlockReport(ev, fvs));
    const ms: number[] = [];
    for (let i = 0; i < 7; i++) {
      const t = performance.now();
      expect(whyOf(() => snp07.verifyBlockReport(ev, fvs))).toBe("report");
      ms.push(performance.now() - t);
    }
    ms.sort((a, b) => a - b);
    expect(ms[3]!).toBeLessThan(30);
  });

  it("verdict order: a claim off the receipt is report before any unbacked claim, in either tag order", () => {
    const claims = wev.tags.filter((t) => t[0] === "claim");
    const others = wev.tags.filter((t) => t[0] !== "claim");
    const unbacked = ["claim", claims[0]![1]!, "false-refusal"];
    const off = ["claim", "litecoin-regtest", "late"];
    for (const order of [
      [unbacked, off],
      [off, unbacked],
    ])
      expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, [...others, ...order]), wvs))).toBe("report");
    const offNewer = ["claim", "litecoin-regtest", "lost"];
    for (const order of [
      [unbacked, offNewer],
      [offNewer, unbacked],
    ])
      expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, [...others, ...order]), wvs))).toBe("report");
  });

  it("property: counts never depend on the order a reader meets reports (P3F4S7-1, P3F5S7-1, 200 shuffles)", () => {
    const C = caseOf("reports", "an engineered orphan (accepted at tip + 1, the rival block pushed first) reported withheld, then the same block withheld over a pending, undelivered receipt and its later one: one accusation, nothing left handed on");
    const vs = versionsOf(C.input.versions);
    const lv = new Map((C.input.chain_view as { chain: string; block: string; landed: snp07.Landed }[]).map((l) => [`${l.chain}/${l.block}`, l.landed]));
    const view = (chain: string, block: Uint8Array) => lv.get(`${chain}/${toHex(block)}`) ?? "unknown";
    const reports = (C.input.events as NostrEvent[]).map((e) => snp07.verifyBlockReport(e, vs));
    const an = fixedHex(C.input.against, 32);
    fc.assert(
      fc.property(fc.shuffledSubarray(reports, { minLength: reports.length, maxLength: reports.length }), fc.array(fc.nat(reports.length - 1), { maxLength: 4 }), (order, dups) => {
        // judge is pure (P3F6-3): any order, any duplicates, one judgement
        const j = snp07.judge([...order, ...dups.map((i) => reports[i]!)], view);
        expect([snp07.against(j, an), snp07.countStanding(j, an, "handed-on")]).toEqual([C.expect.against, C.expect.handed_on]);
        expect(j).toEqual(snp07.judge(reports, view));
      }),
      { numRuns: 200 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 credits

describe("credits: cap-range first, duplicate before the horizon, stored state as uint64 (P3F4-4, P3F4S7-4, P3R4-MON-03)", () => {
  const v = { id: "c".repeat(64), createdAt: 100n, effectiveAt: 100n, hourly: true, priceMsat: 60_000n, minHours: 1n };
  const book: snp07.Book = { versions: [v] };
  const acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
  const pay = { order: ANY_ORDER, hash: new Uint8Array(32).fill(1), msat: 60_000n, settledAt: 1000n, version: v.id };
  const D = 86400n;

  it("a cap of 0, 31 d − 1 s, 400 d + 1 s or 2^64 − 1 is cap-range, the account unchanged; 31 d and 400 d credit", () => {
    for (const cap of [0n, 31n * D - 1n, 400n * D + 1n, (1n << 64n) - 1n]) {
      const o = snp07.credit(acc, pay, book, 1000n, cap);
      expect([o.credited, snp07.errName(o.error), o.account], String(cap)).toEqual([false, "cap-range", acc]);
    }
    for (const cap of [31n * D, 400n * D]) expect(snp07.credit(acc, pay, book, 1000n, cap).credited, String(cap)).toBe(true);
  });

  it("one refusal order (P3F5-7): cap-range, duplicate, payment-horizon, then received", () => {
    const first = snp07.credit(acc, pay, book, 1000n, 31n * D);
    const short = { ...pay, receivedMsat: 1n };
    expect(snp07.errName(snp07.credit(first.account, short, book, 1000n + 40n * D, 0n).error)).toBe("cap-range");
    expect(snp07.errName(snp07.credit(first.account, short, book, 1000n + 40n * D, 31n * D).error)).toBe("duplicate");
    const other = { ...short, hash: new Uint8Array(32).fill(3) };
    expect(snp07.errName(snp07.credit(first.account, other, book, 1000n + 40n * D, 31n * D).error)).toBe("payment-horizon");
    expect(snp07.errName(snp07.credit(first.account, other, book, 1000n, 31n * D).error)).toBe("received");
    // re-delivered at T0 + 36 d under a 31-d cap: past the horizon, but the hash is held: duplicate
    expect(snp07.errName(snp07.credit(first.account, pay, book, 1000n + 36n * D, 31n * D).error)).toBe("duplicate");
    expect(snp07.errName(snp07.credit(first.account, { ...pay, hash: new Uint8Array(32).fill(2) }, book, 1000n + 36n * D, 31n * D).error)).toBe("payment-horizon");
  });

  it.each([
    ["a negative grace_used", { graceUsed: { [v.id]: -(10n ** 9n) } }],
    ["a grace_used past 2^64 − 1", { graceUsed: { [v.id]: 1n << 64n } }],
    ["a negative zap seconds", { zaps: [{ settledAt: 900n, seconds: -1n }] }],
    ["a zap settled_at past 2^64 − 1", { zaps: [{ settledAt: 1n << 64n, seconds: 1n }] }],
    ["a negative paid_until", { entitlement: { announcement: v.id, paidUntil: -1n } }],
    ["a next.from past 2^64 − 1", { entitlement: { announcement: v.id, paidUntil: 2000n, next: { announcement: v.id, from: 1n << 64n } } }],
    ["a payment record settled_at of −1", { payments: [{ hash: new Uint8Array(32).fill(9), settledAt: -1n }] }],
    ["a carry of −1", { carry: -1n }],
    ["a credit_seq of 2^64", { creditSeq: 1n << 64n }],
    ["a carry that is no bigint", { carry: 1 as unknown as bigint }],
  ])("%s: overflow, the account unchanged", (_n, patch) => {
    const bad = { ...acc, ...patch } as snp07.Account;
    const o = snp07.credit(bad, pay, book, 1000n, 31n * D);
    expect([o.credited, snp07.errName(o.error), o.account]).toEqual([false, "overflow", bad]);
  });

  it("a payment's msat, received msat or settled_at out of range is overflow too (never a throw)", () => {
    for (const p of [{ ...pay, msat: -1n }, { ...pay, receivedMsat: 1n << 64n }, { ...pay, settledAt: -5n }]) expect(snp07.errName(snp07.credit(acc, p, book, 1000n, 31n * D).error)).toBe("overflow");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07 error codes

describe("the error-code table is SNP-07 §Error codes, both ways (P3F4S7-5, P3R4-PAR-04/05)", () => {
  const snps = process.env.SNPS_DIR ?? join(__dirname, "..", "..", "snps");
  let text: string | undefined;
  try {
    text = readFileSync(join(snps, "SNP-07.md"), "utf8");
  } catch {
    text = undefined;
  }

  it.skipIf(text === undefined)("every code returned is listed, every code listed is returned", () => {
    const i = text!.indexOf("### Error codes");
    const j = text!.indexOf("\n## ", i);
    expect(i).toBeGreaterThan(0);
    const listed = new Set<string>();
    for (const line of text!.slice(i, j).split("\n")) {
      const cols = line.split("|");
      if (cols.length < 4 || cols[1]!.trim().startsWith("Where") || cols[1]!.trim().startsWith("---")) continue;
      for (const m of cols[2]!.matchAll(/`([a-z0-9-]+)`/g)) listed.add(m[1]!);
    }
    const returned = new Set(snp07.ERROR_CODES);
    expect([...returned].filter((c) => !listed.has(c)), "returned, not listed").toEqual([]);
    expect([...listed].filter((c) => !returned.has(c)), "listed, never returned").toEqual([]);
    for (const c of ["version-field", "adjust-mismatch", "adjust-delta"]) expect(returned.has(c), c).toBe(false);
    for (const c of ["time-roll", "delta-parent", "cap-range"]) expect(returned.has(c), c).toBe(true);
  });
});

