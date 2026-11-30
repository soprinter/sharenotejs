// P3 R3 rules attacked from this SDK (P3F3-1…10): what a JS reader must refuse beyond the vectors — bytes that are
// not UTF-8 on every path (the strict reader, NIP-44 plaintexts, a BOM), the 65 536-value budget, event objects
// with keys or values no strict text gives, numeric IPv4 hosts and punycode labels, pool usernames, zaps naming no
// single order, the private paid path, receipts binding the submission bytes, withheld backing, claims of a newer
// version, the 64 KiB submission bound, hash memory over 400 days, the snp-features header and status tags without
// values.
import { chacha20 } from "@noble/ciphers/chacha.js";
import { expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { encrypt, getConversationKey, v2 } from "nostr-tools/nip44";
import { describe, expect, it } from "vitest";
import { fromHex, sha256Hex, utf8ToBytes } from "../src/bytes.js";
import { MAX_VALUES, decodeUtf8, parseStrictJson } from "../src/json.js";
import { decryptBytes } from "../src/nip44.js";
import { type NostrEvent, getPublicKey, isEventShape, makeRumor, readEvent, signEvent, verifyEvent } from "../src/nostr.js";
import { isEndpointUrl } from "../src/snp03/index.js";
import { defaultChainRegistry } from "../src/types/index.js";
import { checkUsername, isBase58Address, isBech32, looksLikePoolUsername } from "../src/snp04/index.js";
import { descriptionHash, zapRequestTemplate } from "../src/snp05/index.js";
import { OrderBook } from "../src/snp06/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { KIND_GIFT_WRAP, KIND_SEAL, parseStatus, secretKeySealer, unwrap, unwrapWith } from "../src/snp08/index.js";
import { NOW, SK, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

// ---------------------------------------------------------------------------------------------- SNP-01 reading

// every access payment has an order (SPEC1-15)
const ANY_ORDER = new Uint8Array(16).fill(0x0f);
describe("strict reading: bytes that are not UTF-8 are malformed, never U+FFFD (P3F3-4)", () => {
  const good = signEvent({ kind: 1, created_at: NOW, tags: [["d", "ask"]], content: "hi" }, sk(SK.ALICE));
  const text = JSON.stringify(good);
  const withBytes = (bad: number[]) => {
    const b = utf8ToBytes(text.replace('"hi"', '"hiXX"'));
    const at = b.indexOf(0x58); // the first X
    return concatBytes(b.subarray(0, at), Uint8Array.from(bad), b.subarray(at + 2));
  };

  it("valid UTF-8 given as bytes reads as the text does", () => {
    const r = readEvent(utf8ToBytes(text));
    expect(r.ok && r.event.id).toBe(good.id);
  });

  it.each([
    ["a lone continuation byte", [0x80]],
    ["a truncated 3-byte sequence (one U+FFFD in WHATWG, two in Go)", [0xe2, 0x82]],
    ["a truncated 4-byte sequence", [0xf0, 0x9f, 0x98]],
    ["an encoded surrogate", [0xed, 0xa0, 0x80]],
    ["an overlong NUL", [0xc0, 0x80]],
    ["a byte past F4", [0xf5, 0x80]],
  ])("%s: malformed", (_n, bad) => {
    expect(readEvent(withBytes(bad))).toEqual({ ok: false, error: "malformed" });
    expect(decodeUtf8(Uint8Array.from(bad))).toBeUndefined();
    expect(() => parseStrictJson(withBytes(bad))).toThrow(/not UTF-8/);
  });

  it("a leading BOM is kept, so the text is not JSON (TextDecoder would drop it silently)", () => {
    const bom = concatBytes(Uint8Array.of(0xef, 0xbb, 0xbf), utf8ToBytes(text));
    expect(decodeUtf8(bom)!.charCodeAt(0)).toBe(0xfeff);
    expect(readEvent(bom)).toEqual({ ok: false, error: "malformed" });
  });

  it("an unpaired surrogate escape in the text still reads as U+FFFD (the escape is ASCII)", () => {
    const r = readEvent(text.replace('"hi"', '"h\\ud800i"'));
    expect(r.ok && r.event.content).toBe("h�i");
  });
});

describe("strict reading: at most 65 536 JSON values per text (P3F3-7)", () => {
  const arr = (n: number) => `[${Array(n - 1).fill("0").join(",")}]`; // n values: the array and n − 1 numbers

  it("65 536 values read, 65 537 refuse — scalars, containers and the outermost value alike; keys do not count", () => {
    expect(() => parseStrictJson(arr(MAX_VALUES))).not.toThrow();
    expect(() => parseStrictJson(arr(MAX_VALUES + 1))).toThrow(/65536 values/);
    expect(() => parseStrictJson(`[${Array(MAX_VALUES).fill("[]").join(",")}]`)).toThrow(/values/); // empty arrays count
    const keys = (n: number) => `{${Array.from({ length: n }, (_, i) => `"k${i}":0`).join(",")}}`; // n + 1 values
    expect(() => parseStrictJson(keys(MAX_VALUES - 1))).not.toThrow();
    expect(() => parseStrictJson(keys(MAX_VALUES))).toThrow(/values/);
  });

  it("an event with 65 528 empty tags and a value budget past it is malformed before any id is computed", () => {
    const base = { kind: 1, created_at: NOW, content: "", pubkey: getPublicKey(sk(SK.ALICE)) };
    // object + 4 scalars + tags array = 6 values; each empty tag one more
    const at = (n: number) => JSON.stringify({ ...base, tags: Array(n).fill([]) });
    expect(readEvent(at(MAX_VALUES - 6)).ok).toBe(true);
    expect(readEvent(at(MAX_VALUES - 5))).toEqual({ ok: false, error: "malformed" });
  });
});

describe("event objects: verifyEvent / isEventShape hold what a strict text holds (P3F3-4, ATT-03)", () => {
  const good = signEvent({ kind: 1, created_at: NOW, tags: [["t", "x"]], content: "fee 0%" }, sk(SK.ALICE));

  it("the canonical object verifies; any own key outside the seven refuses it, case variants and relay hints included", () => {
    expect(verifyEvent(good)).toBe(true);
    for (const k of ["Content", "ID", "relay", "seenOn", "__proto__x", "0"]) expect(verifyEvent({ ...good, [k]: "x" }), k).toBe(false);
    // __proto__ as an own key (JSON.parse makes one): refused like any other
    expect(verifyEvent(JSON.parse(JSON.stringify(good).replace("{", '{"__proto__":{"content":"x"},')))).toBe(false);
    // a symbol key is no JSON key
    expect(verifyEvent({ ...good, [Symbol("relay")]: "x" })).toBe(false);
    // an inherited key is not the object's
    expect(verifyEvent(Object.assign(Object.create({ relay: "wss://r" }), good))).toBe(true);
  });

  it("kind 0…65535 integers, created_at 0…2^53 − 1 — never a value no text reader gives", () => {
    for (const kind of [-1, 65536, 1.5, Number.NaN, Infinity]) expect(isEventShape({ ...good, kind }), String(kind)).toBe(false);
    for (const created_at of [-1, 2 ** 53, 1.5]) expect(isEventShape({ ...good, created_at }), String(created_at)).toBe(false);
    expect(isEventShape({ ...good, kind: 65535 })).toBe(true);
    expect(isEventShape({ ...good, created_at: 2 ** 53 - 1 })).toBe(true);
  });

  it("strings must be valid Unicode: a lone surrogate in content, a tag, pubkey or id is not UTF-8", () => {
    expect(isEventShape({ ...good, content: "a\ud800" })).toBe(false);
    expect(isEventShape({ ...good, tags: [["t", "\udc00x"]] })).toBe(false);
    expect(isEventShape({ ...good, pubkey: `${good.pubkey.slice(1)}\ud800` })).toBe(false);
    expect(isEventShape({ ...good, content: "a😀" })).toBe(true); // a pair is fine
  });

  it("an array, a missing sig, a sig of another type: never an event", () => {
    expect(verifyEvent(Object.assign([], good))).toBe(false);
    const { sig: _s, ...unsigned } = good;
    expect(verifyEvent(unsigned)).toBe(false);
    expect(verifyEvent({ ...good, sig: 1 })).toBe(false);
    expect(isEventShape(unsigned)).toBe(true); // a rumor's shape
  });
});

// ---------------------------------------------------------------------------------------------- NIP-44 to bytes

/** NIP-44 v2 over plaintext bytes (what nostr-tools' string API cannot write: bytes that are not UTF-8). */
function encryptBytes(plain: Uint8Array, key: Uint8Array, nonce = new Uint8Array(32).fill(7), lenPrefix?: number): string {
  const k = expand(sha256, key, nonce, 76);
  const len = plain.length;
  const padded = new Uint8Array(2 + v2.utils.calcPaddedLen(len));
  new DataView(padded.buffer).setUint16(0, lenPrefix ?? len);
  padded.set(plain, 2);
  const ct = chacha20(k.subarray(0, 32), k.subarray(32, 44), padded);
  const mac = hmac(sha256, k.subarray(44, 76), concatBytes(nonce, ct));
  return Buffer.from(concatBytes(Uint8Array.of(2), nonce, ct, mac)).toString("base64");
}

describe("NIP-44: plaintexts are bytes, read strictly (P3R3-PAR-01)", () => {
  const sender = sk(SK.ALICE);
  const recipient = sk(SK.BOB);
  const R = getPublicKey(recipient);

  it("decryptBytes opens what nostr-tools encrypts, and refuses a changed MAC, version or padding", () => {
    const key = getConversationKey(sender, R);
    const payload = encrypt("héllo", key);
    expect(new TextDecoder().decode(decryptBytes(payload, key))).toBe("héllo");
    const raw = Buffer.from(payload, "base64");
    const flip = (i: number) => {
      const b = Buffer.from(raw);
      b[i]! ^= 1;
      return b.toString("base64");
    };
    expect(() => decryptBytes(flip(raw.length - 1), key)).toThrow(/MAC/);
    expect(() => decryptBytes(flip(40), key)).toThrow(/MAC/);
    expect(() => decryptBytes(flip(0), key)).toThrow(/version/);
    expect(() => decryptBytes(payload.slice(0, 100), key)).toThrow();
    expect(() => decryptBytes(`#${payload.slice(1)}`, key)).toThrow();
    // a length prefix that does not fit its padding (the plaintext claims 40 bytes inside a 32-byte pad)
    expect(() => decryptBytes(encryptBytes(new Uint8Array(32), key, undefined, 40), key)).toThrow(/padding/);
    expect(() => decryptBytes(encryptBytes(new Uint8Array(32), key, undefined, 0), key)).toThrow(/padding/);
  });

  // a gift wrap whose rumor plaintext carries `bad` inside its d tag
  function wrapWithBytes(bad: number[], where: "rumor" | "seal"): NostrEvent {
    const rumor = makeRumor({ kind: 1728, created_at: NOW, tags: [["d", "askXX"]], content: "" }, getPublicKey(sender));
    const enc = utf8ToBytes(JSON.stringify(rumor));
    const at = enc.indexOf(0x58);
    const rumorBytes = where === "rumor" ? concatBytes(enc.subarray(0, at), Uint8Array.from(bad), enc.subarray(at + 2)) : enc;
    const seal = signEvent({ kind: KIND_SEAL, created_at: NOW, tags: [], content: encryptBytes(rumorBytes, getConversationKey(sender, R)) }, sender);
    let sealBytes = utf8ToBytes(JSON.stringify(seal));
    if (where === "seal") sealBytes = concatBytes(sealBytes.subarray(0, sealBytes.length - 1), utf8ToBytes(',"x":"'), Uint8Array.from(bad), utf8ToBytes('"}'));
    const eph = sk(0xe9n);
    return signEvent({ kind: KIND_GIFT_WRAP, created_at: NOW, tags: [["p", R]], content: encryptBytes(sealBytes, getConversationKey(eph, R)) }, eph);
  }

  it.each([[[0x80]], [[0xe2, 0x82]], [[0xf0, 0x9f, 0x98]], [[0xed, 0xa0, 0x80]]])("a rumor with %j inside is dropped (rumor), by key and by Sealer", async (bad) => {
    const w = wrapWithBytes(bad, "rumor");
    expect(unwrap(w, recipient)).toEqual({ ok: false, reason: "rumor" });
    expect(await unwrapWith(w, secretKeySealer(recipient))).toEqual({ ok: false, reason: "rumor" });
  });

  it("valid bytes open; a seal holding invalid UTF-8 is dropped (seal)", async () => {
    const ok = wrapWithBytes([0x58, 0x58], "rumor");
    const r = unwrap(ok, recipient);
    expect(r.ok && r.rumor.tags[0]).toEqual(["d", "askXX"]);
    expect((await unwrapWith(ok, secretKeySealer(recipient))).ok).toBe(true);
    expect(unwrap(wrapWithBytes([0xe2, 0x82], "seal"), recipient)).toEqual({ ok: false, reason: "seal" });
  });

  it("a Sealer's string decryption refuses invalid UTF-8 too, so a text API never hands U+FFFD on", async () => {
    const s = secretKeySealer(recipient);
    const key = getConversationKey(sender, R);
    await expect(s.nip44Decrypt(getPublicKey(sender), encryptBytes(Uint8Array.of(0x61, 0x80), key))).rejects.toThrow(/not UTF-8/);
    await expect(s.nip44Decrypt(getPublicKey(sender), encryptBytes(utf8ToBytes("ok"), key))).resolves.toBe("ok");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 hosts

describe("endpoint hosts: a host ending in a number is a dotted quad, xn-- labels LDH only (P3F3-5)", () => {
  it.each([
    ["https://1.2.3.4", true],
    ["https://0.0.0.0:1", true],
    ["https://0", false],
    ["https://00.1.2.3", false],
    ["https://1.2.3.4.", false],
    ["https://0x", false],
    ["https://0x0.0.0.0", false],
    ["https://a.b.0x1f", false],
    ["https://1e3", true], // not all digits nor 0x: a DNS label
    ["https://a.08", false],
    ["https://256.0.0.0", false],
    ["https://4294967295", false],
    ["https://sub.0xg1", true],
    ["https://xn--", false],
    ["https://xn--ls8h.example", true],
    ["https://xn--a-.com", false],
  ])("%s: %s", (u, ok) => {
    expect(isEndpointUrl(u)).toBe(ok);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-04 usernames

describe("pool usernames: user.worker and coin addresses by checksum (P3F3-8, P3F3M-1)", () => {
  const why = (s: string) => {
    const r = checkUsername(s);
    return r.ok ? r.username.kind : r.why;
  };

  it.each([
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "base58check P2PKH"],
    ["3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "base58check P2SH"],
    ["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bech32"],
    ["BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ", "bech32, upper case"],
    ["bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297", "bech32m"],
    ["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "testnet bech32"],
    [".x", "a dot first"],
  ])("%s (%s): pool-username", (s) => {
    expect(why(s)).toBe("pool-username");
    expect(why(`${s}/w1`)).toBe("pool-username");
  });

  it("one character off fails the checksum and reads as a rig name; mixed-case bech32 is no bech32", () => {
    expect(why("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")).toBe("rig");
    expect(why("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdp")).toBe("rig");
    expect(isBech32("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")).toBe(true);
    expect(isBech32("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdQ")).toBe(false);
    expect(why("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdQ")).toBe("rig");
    expect(isBase58Address(`1${"1".repeat(33)}`)).toBe(false); // all zeros: 25 bytes? no checksum
    expect(looksLikePoolUsername("Rig_7-a")).toBe(false);
  });

  it("a non-ASCII look-alike is no address, and no rig name either (rig-name)", () => {
    expect(why("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\u200b")).toBe("rig-name");
    expect(why("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdé")).toBe("rig-name");
  });
});

// ---------------------------------------------------------------------------------------------- SNP-06 payments

describe("payments naming no single order are held whole as no-order; paid is private (P3F3-6, P3F3M-2/3)", () => {
  const P = getPublicKey(sk(0x70n));
  const payer = sk(0x5c41n);
  const zap = (tags: string[][], amount = 1000n) => signEvent(zapRequestTemplate({ payee: P, amountMsat: amount, relays: ["wss://r.example"], tags, content: "", createdAt: NOW }), payer);
  const settle = (zr: NostrEvent, n: number, received = 1000n) => ({ paymentHash: sha256Hex(`h${n}`), amountMsat: 1000n, receivedMsat: received, descriptionHash: descriptionHash(zr)!, settledAt: NOW });
  const book = () => new OrderBook({ pubkey: P, services: new Map(), quoteTtl: 600 });

  it.each([
    ["no e", []],
    ["an empty e", [["e", ""]]],
    ["an e without a value", [["e"]]],
    ["two e", [["e", "aa".repeat(32)], ["e", "bb".repeat(32)]]],
  ])("%s: held whole (excess included), its record's order empty, listed by heldFor('')", (_n, tags) => {
    const b = book();
    const zr = zap(tags as string[][]);
    expect(b.payment(zr, settle(zr, 1, 1300n), NOW).outcome).toBe("no-order");
    expect(b.heldFor("").map((r) => [r.order, r.outcome, r.heldMsat])).toEqual([["", "no-order", 1300n]]);
    // the same hash again: the first outcome, nothing held twice
    expect(b.payment(zr, settle(zr, 1, 1300n), NOW + 1)).toEqual({ messages: [], outcome: "no-order" });
    expect(b.held()).toHaveLength(1);
    // refunded by hash, then forgotten once its until has come
    expect(b.refunded(sha256Hex("h1"), NOW + 2)).toBe("refunded");
    b.forget(NOW + 2 + 40 * 86400);
    expect(b.paymentOf(sha256Hex("h1"))).toBeUndefined();
  });

  it("a forged or short zap stays none: nothing recorded", () => {
    const b = book();
    const zr = zap([]);
    expect(b.payment({ ...zr, sig: "00".repeat(64) }, settle(zr, 2), NOW).outcome).toBe("none");
    expect(b.payment(zr, settle(zr, 3, 999n), NOW).outcome).toBe("none");
    expect(b.held()).toEqual([]);
  });

  it("the hash is looked up before the e check: a replay of a taken hash under another zap request changes nothing", () => {
    const b = book();
    const zr = zap([]);
    b.payment(zr, settle(zr, 4), NOW);
    const other = zap([["e", "cc".repeat(32)]]);
    expect(b.payment(other, { ...settle(other, 4) }, NOW).outcome).toBe("no-order");
    expect(b.held()).toHaveLength(1);
  });

  it("no public paid: an order is paid only through payment", () => {
    expect((book() as Any).paid).toBeUndefined();
  });

  it("forget touches only a forgotten order's records: 2 000 held payments of other orders do not slow it", () => {
    const b = book();
    for (let i = 0; i < 2000; i++) {
      const zr = zap([["e", sha256Hex(`o${i}`)]]);
      b.payment(zr, settle(zr, 1000 + i), NOW);
    }
    const t = performance.now();
    for (let i = 0; i < 200; i++) b.heldFor(sha256Hex(`o${i}`));
    expect(performance.now() - t).toBeLessThan(500);
    expect(b.heldFor(sha256Hex("o7"))).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07

const V7 = vector("snp07.json");
const caseOf = (section: string, name: string): Any => {
  const c = V7[section].find((x: { case: string }) => x.case === name);
  if (!c) throw new Error(`no case ${section}/${name}`);
  return c;
};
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

describe("receipts bind the submission bytes (P3F3-1)", () => {
  const c = caseOf("receipts", "valid, naming the submission").input;
  const body = () => {
    const j = c.receipt;
    return pb.ReceiptBody.create({
      instanceId: j.instance_id,
      receiptPubkey: fromHex(j.receipt_pubkey),
      announcer: fromHex(j.announcer),
      group: j.group,
      submitter: fromHex(j.submitter),
      templateId: fromHex(j.template_id),
      tokenDigest: fromHex(j.token_digest),
      receivedAt: BigInt(j.received_at),
      chains: j.chains.map((x: Any) => pb.ChainResult.create({ chain: x.chain, block: fromHex(x.block), height: BigInt(x.height), state: x.state, reason: x.reason, delivered: x.delivered, tipHeight: BigInt(x.tip_height) })),
      journalSeq: BigInt(j.journal_seq),
      templateDigest: fromHex(j.template_digest),
      submissionDigest: fromHex(j.submission_digest),
    });
  };

  it("submission_digest is 32 bytes after template_digest: 31 or 33 bytes, or none, have no encoding", () => {
    const b = body();
    const enc = snp07.receiptBytes(b);
    expect(enc.subarray(enc.length - 32)).toEqual(b.submissionDigest);
    for (const n of [0, 31, 33]) expect(whyOf(() => snp07.receiptBytes({ ...b, submissionDigest: new Uint8Array(n) })), String(n)).toBe("receipt-shape");
  });

  it("a receipt for other bytes of the same submission names another submission", () => {
    const sk7 = sk(0x5ec7n);
    const b = { ...body(), receiptPubkey: getPublicKeyBytes(sk7) };
    const r = snp07.signReceipt(b, sk7, new Uint8Array(32));
    const s = c.submitted;
    const sub = (digest: Uint8Array): snp07.Submitted => ({
      receiptPubkey: b.receiptPubkey,
      submitter: b.submitter,
      announcer: b.announcer,
      group: b.group,
      templateId: b.templateId,
      templateDigest: b.templateDigest,
      submissionDigest: digest,
      token: fromHex(s.token),
      blocks: b.chains.map((x) => ({ chain: x.chain, block: x.block, height: x.height, reason: "" })),
      refusal: "",
      sentAt: b.receivedAt - 10n,
      answeredAt: b.receivedAt + 10n,
    });
    expect(whyOf(() => snp07.receiptNames(r, sub(b.submissionDigest)))).toBeNull();
    const other = b.submissionDigest.slice();
    other[31]! ^= 1;
    expect(whyOf(() => snp07.receiptNames(r, sub(other)))).toBe("receipt-other");
  });
});

function getPublicKeyBytes(k: Uint8Array): Uint8Array {
  return fromHex(getPublicKey(k));
}

describe("block reports: false refusals re-run on the bound bytes, withheld backing, claims of a newer version", () => {
  const FR = caseOf("reports", "false-refusal on the parent: a coinbase-mismatch over the very bytes received, the re-run passes: valid").input;
  const ev = FR.event as NostrEvent;
  const vs = versionsOf(FR.versions);
  const content = () => JSON.parse(ev.content);

  it("the vector verifies re-signed by anyone; a submission with one more byte (an unknown field) is not the bound one", () => {
    expect(snp07.verifyBlockReport(resign(ev, ev.content), vs).claims.map((x) => x.claim)).toContain("false-refusal");
    const c = content();
    c.submission = Buffer.concat([Buffer.from(c.submission, "base64"), Buffer.of(0x98, 0x06, 0x01)]).toString("base64");
    expect(whyOf(() => snp07.verifyBlockReport(resign(ev, JSON.stringify(c)), vs))).toBe("report-claim");
  });

  it("garbage bytes as the submission are not backed and never throw out of the reader", () => {
    const c = content();
    c.submission = Buffer.from([0xff, 0xff, 0xff, 0xff]).toString("base64");
    expect(whyOf(() => snp07.verifyBlockReport(resign(ev, JSON.stringify(c)), vs))).toBe("report-claim");
  });

  it("a submission past 64 KiB is refused before any signature (forged signature: still report)", () => {
    const c = content();
    c.submission = Buffer.alloc(snp07.MAX_SUBMISSION + 1).toString("base64");
    const forged = { ...resign(ev, JSON.stringify(c)), sig: "00".repeat(64) };
    expect(whyOf(() => snp07.verifyBlockReport(forged, vs))).toBe("report");
    c.submission = Buffer.alloc(snp07.MAX_SUBMISSION).toString("base64");
    expect(whyOf(() => snp07.verifyBlockReport(resign(ev, JSON.stringify(c)), vs))).toBe("report-claim"); // the bound passed: not the bound bytes
  });

  it("refusalDisproved needs the template, the submission and a refused chain; never throws on junk", () => {
    const rep = snp07.decodeReportContent(ev.content);
    const chain = rep.receipt!.body!.chains.find((x) => x.chain === rep.parent!.chain)!;
    const alg = `${defaultChainRegistry().lookup(rep.parent!.chain)!.algorithm}-aux`;
    expect(snp07.refusalDisproved(rep, chain, alg)).toBe(true);
    expect(snp07.refusalDisproved(rep, chain, "no-such-aux")).toBe(false); // an unknown algorithm: no re-run, never a throw
    expect(snp07.refusalDisproved(rep, { ...chain, height: chain.height + 1n }, alg)).toBe(false);
    expect(snp07.refusalDisproved({ ...rep, template: undefined }, chain, alg)).toBe(false);
    expect(snp07.refusalDisproved({ ...rep, submission: new Uint8Array() }, chain, alg)).toBe(false);
    expect(snp07.refusalDisproved({ ...rep, template: { ...rep.template!, prevBlock: new Uint8Array(3) } }, chain, alg)).toBe(false);
    expect(snp07.refusalDisproved({ ...rep, receipt: undefined }, chain, alg)).toBe(false);
    expect(snp07.refusalDisproved({ ...rep, parent: { ...rep.parent!, header: new Uint8Array(80) } }, chain, alg)).toBe(false);
  });

  it("claims: a newer-version value is listed, never counted, still bound to a receipt chain and one per chain", () => {
    const W = caseOf("reports", "withheld on both chains, signed by the submitter key: valid, names the miner").input;
    const wev = W.event as NostrEvent;
    const wvs = versionsOf(W.versions);
    const claims = wev.tags.filter((t) => t[0] === "claim");
    const [c0, c1] = [claims[0]![1]!, claims[1]![1]!];
    const with2 = (t1: string[], t2: string[]) => wev.tags.filter((t) => t[0] !== "claim").concat([t1, t2]);
    // a claim tag of four elements is not valid (P3F4-9: exactly three)
    expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "withheld"], ["claim", c1, "lost", "extra"])), wvs))).toBe("report");
    const r = snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "withheld"], ["claim", c1, "lost"])), wvs);
    expect([r.claims.map((x) => x.chain), r.unknown.map((x) => [x.chain, x.claim])]).toEqual([[c0], [[c1, "lost"]]]);
    const j = snp07.judge([r]);
    // the unknown claim is not counted; the known withheld one is over an accepted, delivered answer: handed on
    expect([snp07.against(j, r.announcer), snp07.countStanding(j, r.announcer, "handed-on")]).toEqual([0, 1]);
    expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "lost"], ["claim", c1, "stolen"])), wvs))).toBe("claim-version");
    expect(snp07.isUnknownVersion((() => {
      try {
        snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "lost"], ["claim", c1, "stolen"])), wvs);
      } catch (e) {
        return e;
      }
    })())).toBe(true);
    expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "withheld"], ["claim", "litecoin-regtest", "lost"])), wvs))).toBe("report");
    expect(whyOf(() => snp07.verifyBlockReport(resign(wev, wev.content, with2(["claim", c0, "withheld"], ["claim", c0, "lost"])), wvs))).toBe("report");
    // all claims unknown is decided from the tags alone: no content read, no signature checked
    expect(whyOf(() => snp07.verifyBlockReport({ ...resign(wev, "not json", with2(["claim", c0, "lost"], ["claim", c1, "lost"])), sig: "00".repeat(64) }, wvs))).toBe("claim-version");
  });

  it("withheld: pending or accepted, no reason, at tip + 1 — never at a tip that wraps 2^64 − 1", () => {
    const sk7 = sk(0x5ec7n);
    const pk7 = getPublicKeyBytes(sk7);
    const U64 = (1n << 64n) - 1n;
    const backs = (o: Partial<snp07.ChainResult>) => {
      const b = pb.ReceiptBody.create({ receiptPubkey: pk7, announcer: new Uint8Array(32), submitter: new Uint8Array(32), tokenDigest: new Uint8Array(32), templateDigest: new Uint8Array(32), submissionDigest: new Uint8Array(32), group: "g", chains: [pb.ChainResult.create({ chain: "x", block: new Uint8Array(32), state: snp07.State.PENDING, height: 121n, tipHeight: 120n, ...o })] });
      const r = snp07.signReceipt(b, sk7, new Uint8Array(32));
      const t = snp07.newBlockReport(r, pb.ChainHeader.create({ chain: "x", header: new Uint8Array(80) }), [], { x: "withheld" }, 1);
      try {
        snp07.verifyBlockReport(signEvent(t, MINER), [{ announcer: b.announcer, service: "s", id: "11".repeat(32), createdAt: 0n, groups: ["g"], receiptKeys: [pk7] }]);
        return true;
      } catch (e) {
        return !(e instanceof snp07.ReportClaimError);
      }
    };
    expect(backs({})).toBe(true);
    expect(backs({ state: snp07.State.ACCEPTED, delivered: true })).toBe(true);
    for (const state of [snp07.State.UNSPECIFIED, snp07.State.STALE, snp07.State.REJECTED, snp07.State.MATURED, snp07.State.ORPHANED]) expect(backs({ state }), String(state)).toBe(false);
    expect(backs({ reason: "untracked" })).toBe(false);
    // a reason not of v1 has no v1 receipt encoding at all (P3F5-9): nothing is signed to back a claim
    expect(() => backs({ reason: "future-code" })).toThrow(/receipt body has no canonical encoding/);
    expect(backs({ tipHeight: 121n })).toBe(false);
    expect(backs({ height: 0n, tipHeight: U64 })).toBe(false);
    expect(backs({ height: U64, tipHeight: U64 - 1n })).toBe(true);
  });
});

describe("credits: hash memory over 400 days, the excess of an unmappable payment (P3F3-6)", () => {
  const book: snp07.Book = { versions: [{ id: "c".repeat(64), createdAt: 100n, effectiveAt: 100n, hourly: true, priceMsat: 60_000n, minHours: 1n }] };
  const acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
  const pay = { order: ANY_ORDER, hash: new Uint8Array(32).fill(1), msat: 60_000n, settledAt: 1000n, version: "c".repeat(64) };
  const cap31 = 31n * 86400n;

  it("a payment credited under a 31-d cap is refused duplicate under a 400-d cap 36 d later, and 1 s before 400 d", () => {
    const first = snp07.credit(acc, pay, book, 1000n, cap31);
    expect(snp07.errName(snp07.credit(first.account, pay, book, 1000n + 36n * 86400n, snp07.MAX_CAP_SECONDS).error)).toBe("duplicate");
    const other = { ...pay, hash: new Uint8Array(32).fill(2), settledAt: 1000n + snp07.MAX_CAP_SECONDS - 1n };
    const kept = snp07.credit(first.account, other, book, 1000n + snp07.MAX_CAP_SECONDS - 1n, cap31);
    expect(kept.account.payments!.map((p) => p.hash[0])).toEqual([1, 2]);
  });

  it("a cap above 400 d is cap-range (P3F4S7-4): no hash outlives the 400-d memory", () => {
    const first = snp07.credit(acc, pay, book, 1000n, cap31);
    const big = 500n * 86400n;
    const later = snp07.credit(first.account, { ...pay, hash: new Uint8Array(32).fill(3), settledAt: 1000n + 450n * 86400n }, book, 1000n + 450n * 86400n, big);
    expect([snp07.errName(later.error), later.account]).toEqual(["cap-range", first.account]);
  });

  it("unmappable keeps its excess overpaid (unlisted) and returns the account holding the hash, to store", () => {
    const u = snp07.credit(acc, { ...pay, version: "d".repeat(64), receivedMsat: 3n * pay.msat }, book, 1000n, cap31);
    expect(snp07.errName(u.error)).toBe("unmappable");
    expect(u.excess).toEqual({ reason: snp07.HeldReason.OVERPAID, msat: 2n * pay.msat, capSeconds: 0n, listed: false, whole: false });
    expect(u.held?.whole).toBe(true);
    expect(snp07.errName(snp07.credit(u.account, { ...pay, version: "d".repeat(64) }, book, 1001n, cap31).error)).toBe("duplicate");
  });

  it("a negative or past-u64 price is overflow, the account unchanged", () => {
    for (const priceMsat of [-1n, 1n << 64n]) {
      const b: snp07.Book = { versions: [{ ...book.versions[0]!, priceMsat }] };
      const o = snp07.credit(acc, pay, b, 1000n, cap31);
      expect([snp07.errName(o.error), o.account]).toEqual(["overflow", acc]);
    }
  });
});

describe("snp-features: the first 32 raw elements, as the signed list (P3F3-9)", () => {
  it("skipped, empty and repeated elements count; a name in the 33rd is never granted", () => {
    expect(snp07.parseFeatures(`${",".repeat(32)}snp07.a`)).toEqual([]);
    expect(snp07.parseFeatures(`${"snp07.a,".repeat(31)}snp07.b,snp07.c`)).toEqual(["snp07.a", "snp07.b"]);
    expect(snp07.parseFeatures(`${"X,".repeat(31)} snp07.a\t`)).toEqual(["snp07.a"]);
    // a huge header is split no further than 32 elements
    expect(snp07.parseFeatures(`${"snp07.a,".repeat(100_000)}`)).toEqual(["snp07.a"]);
  });
});

describe("error codes (P3F3-8)", () => {
  it("every SNP-07 error has its stable code; a refusal its wire code; anything else none", () => {
    expect(snp07.errorCode(new snp07.Snp07Error("checked-template"))).toBe("checked-template");
    expect(snp07.errorCode(new snp07.ReportClaimError("x"))).toBe("report-claim");
    expect(snp07.errorCode(new snp07.ClaimVersionReport())).toBe("claim-version");
    expect(snp07.errorCode(new snp07.Refusal("rate-limited", "slow down"))).toBe("rate-limited");
    expect(snp07.errorCode(new snp07.Snp07Error("job"))).toBe(""); // no code in SNP-07 §Error codes
    expect(snp07.errorCode(new Error("x"))).toBe("");
    expect(snp07.errorCode(undefined)).toBe("");
    for (const c of ["event-shape", "version-mask", "aux-root-marker", "extranonce-marker", "bits-target", "key-quota", "nearly-full", "time-roll", "delta-parent", "cap-range"] as const)
      expect(snp07.errorCode(new snp07.Snp07Error(c)), c).toBe(c);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-08 status

describe("status tags without their value are malformed (P3R3-PAR-04)", () => {
  const E = "ab".repeat(32);
  const st = (tags: string[][]) => parseStatus(makeRumor({ kind: 1729, created_at: NOW, tags, content: "" }, getPublicKey(sk(SK.ALICE))));
  const base = [["d", "a"], ["e", E], ["state", "done"]];

  it("a valid done status; each value-less tag refuses it; an empty d stays valid", () => {
    expect(st(base)).toBeDefined();
    expect(st([["d", ""], ["e", E], ["state", "done"]])).toBeDefined();
    for (const name of ["d", "e", "state", "g", "z", "queue", "rate", "reason"]) expect(st([...base.filter((t) => t[0] !== name), [name]]), name).toBeUndefined();
    expect(st([...base, ["progress"]])).toBeUndefined();
    expect(st([...base, ["progress", "3"]])).toBeUndefined();
    expect(st([...base, ["rate"]])).toBeUndefined(); // never "rate left out"
  });
});
