// P3 R7 attacks, JS side (P3F7-1 … P3F7-11 and the JS lows): one test per new rule, beside the vectors the CLI and
// the vector tests already run. Each names the rule it pins.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { fromHex, sha256Hex, utf8ToBytes } from "../src/bytes.js";
import { type NostrEvent, getPublicKey, signEvent } from "../src/nostr.js";
import { MAX_PAYER_REDIRECTS, MAX_PAY_DESTINATION, PayerDialError, checkPayerRedirect, guardLookup, isSecretDestination, parsePay, payerFetch, publicAddr } from "../src/snp03/index.js";
import type { LookupAddress, Resolver } from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { answerCall, callerProofHeader, callerProofTemplate, formatPriceHeader, parsePriceHeader, verifyCallerProof } from "../src/snp09/index.js";
import { NOW, SK, paidZap, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");
// P3F10-5: offers are 64 hex (the vectors' %064x of 0xf00 / 0xf01), and every payout zap carries its e
const OF = id(0xf00);
const OP = id(0xf01);

// ---------------------------------------------------------------------------------------------- SNP-03 Pay (P3F7-1)

describe("Pay destinations: every element after the method at most 2048 bytes, escapes decoded once (P3F7-1)", () => {
  const D = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2";
  const pay = (...tags: string[][]) => parsePay(signEvent({ kind: 31726, created_at: NOW, tags: [["d", D], ["pay", "lightning", "alice@ln.example"], ...tags], content: "" }, sk(SK.ALICE)));

  it("the bound counts UTF-8 bytes, under any method, before any decoding", () => {
    expect(pay(["pay", "ecash", "a".repeat(MAX_PAY_DESTINATION)]).ok).toBe(true);
    expect(pay(["pay", "ecash", "a".repeat(MAX_PAY_DESTINATION + 1)]).ok).toBe(false);
    // 1025 two-byte characters: 1025 UTF-16 units, 2050 bytes — past the bound
    expect(pay(["pay", "ecash", "é".repeat(1024)]).ok).toBe(true);
    expect(pay(["pay", "ecash", "é".repeat(1025)]).ok).toBe(false);
    // a 4th element is bounded too
    expect(pay(["pay", "ecash", "x", "a".repeat(MAX_PAY_DESTINATION + 1)]).ok).toBe(false);
  });

  it("a 64 KiB %2525…41 destination is refused in linear time, never decoded", () => {
    const big = `${"%25".repeat((64 << 10) / 3)}41`;
    const t0 = performance.now();
    for (let i = 0; i < 20; i++) expect(pay(["pay", "ecash", big]).ok).toBe(false);
    expect((performance.now() - t0) / 20).toBeLessThan(50);
    // and isSecretDestination alone (no bound in front of it) still does one pass, not one per layer
    const t1 = performance.now();
    expect(isSecretDestination(big)).toBe(true);
    expect(performance.now() - t1).toBeLessThan(50);
  });

  it("one pass: an escape left after decoding is a secret; one escape is decoded, never twice", () => {
    expect(isSecretDestination("lno1%41")).toBe(false);
    expect(isSecretDestination("lno1%2541")).toBe(true); // %41 left after one pass
    expect(isSecretDestination("x?%73ecret=1")).toBe(true); // decoded once: secret=
    expect(isSecretDestination("%%41")).toBe(false); // "%A": no escape left
    expect(isSecretDestination("%2")).toBe(false); // a lone % is no escape
    expect(pay(["pay", "ecash", "lno1%41"]).ok).toBe(true);
    expect(pay(["pay", "ecash", "lno1%2541"]).ok).toBe(false);
  });

  it("another method is skipped whatever its shape; a 4th element carrying a secret still refuses the announcement", () => {
    const ok = pay(["pay", "ecash"], ["pay", "onchain", ""], ["pay"]);
    expect(ok.ok && ok.value.pay).toEqual([{ method: "lightning", destination: "alice@ln.example" }]);
    expect(pay(["pay", "ecash", "tok", "secret=1"]).ok).toBe(false);
    expect(pay(["pay", "ecash", "tok", "x", "%2573"]).ok).toBe(false);
    // a lightning tag without its destination is not valid
    expect(pay(["pay", "lightning"]).ok).toBe(false);
    expect(pay(["pay", "lightning", ""]).ok).toBe(false);
  });

  it("property: the verdict never depends on more than one decoding pass", () => {
    const piece = fc.constantFrom("%25", "%41", "%73", "ecret=", "a", "%", "2", "5");
    fc.assert(
      fc.property(fc.array(piece, { maxLength: 12 }), (ps) => {
        const d = ps.join("");
        const once = d.replace(/%([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
        const left = /%[0-9A-Fa-f]{2}/.test(once);
        const want = left || [d, once].some((x) => x.toLowerCase().includes("secret=") || x.toLowerCase().startsWith("nostr+walletconnect:"));
        expect(isSecretDestination(d), d).toBe(want);
      }),
      { numRuns: 500 },
    );
  });

  it("publicAddr: ::/96 (IPv4-compatible) is never public", () => {
    for (const ip of ["::8.8.8.8", "::0808:0808", "::1.2.3.4"]) expect(publicAddr(ip), ip).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- dial guard (P3F7-2)

describe("the payer's dial guard: every connection of a payout public, https redirects only, at dial time (P3F7-2)", () => {
  const fake =
    (answers: string[][]): Resolver =>
    (_h, _o, cb) => {
      const a = answers.shift() ?? [];
      cb(null, a.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })));
    };
  const lookupOnce = (r: Resolver, all: boolean) =>
    new Promise<{ err: Error | null; address: string | LookupAddress[]; family?: number }>((res) => guardLookup(r)("ln.example", { all }, (err, address, family) => res({ err, address, family })));

  it("keeps only public addresses, in both lookup shapes Node asks for", async () => {
    const both = await lookupOnce(fake([["10.0.0.5", "8.8.8.8", "::1", "2001:4860:4860::8888"]]), true);
    expect(both.err).toBeNull();
    expect(both.address).toEqual([{ address: "8.8.8.8", family: 4 }, { address: "2001:4860:4860::8888", family: 6 }]);
    const one = await lookupOnce(fake([["169.254.169.254", "8.8.8.8"]]), false);
    expect([one.err, one.address, one.family]).toEqual([null, "8.8.8.8", 4]);
  });

  it("a name with no public address fails not-public; a rebinding name is checked again on every connection", async () => {
    const none = await lookupOnce(fake([["127.0.0.1", "::ffff:10.0.0.1", "fd00::1"]]), true);
    expect(none.err).toBeInstanceOf(PayerDialError);
    expect((none.err as PayerDialError).reason).toBe("not-public");
    const r = fake([["8.8.8.8"], ["127.0.0.1"]]); // public when checked, internal when dialled again
    expect((await lookupOnce(r, false)).err).toBeNull();
    expect(((await lookupOnce(r, false)).err as PayerDialError).reason).toBe("not-public");
  });

  it("redirects: only to https, at most 5", () => {
    expect(checkPayerRedirect(new URL("https://ln.example/x"), 0)).toBe(true);
    expect(checkPayerRedirect(new URL("https://ln.example/x"), MAX_PAYER_REDIRECTS - 1)).toBe(true);
    expect(checkPayerRedirect(new URL("https://ln.example/x"), MAX_PAYER_REDIRECTS)).toBe(false);
    for (const u of ["http://ln.example/x", "ftp://ln.example/x", "file:///etc/passwd", "lnurlp://ln.example/x"]) expect(checkPayerRedirect(new URL(u), 0), u).toBe(false);
  });

  it.each([
    ["http", "http://ln.example/cb", "scheme"],
    ["a private IP literal", "https://10.0.0.5/cb", "not-public"],
    ["cloud metadata", "https://169.254.169.254/latest/meta-data/", "not-public"],
    ["loopback IPv6", "https://[::1]:8443/cb", "not-public"],
    ["user info", "https://u:p@ln.example/cb", "scheme"],
  ])("payerFetch refuses %s before connecting", async (_n, url, reason) => {
    await expect(payerFetch(url, { timeoutMs: 2000 })).rejects.toMatchObject({ name: "PayerDialError", reason });
  });

  it("payerFetch checks a name when dialling: localhost resolves to loopback and is never reached", async () => {
    await expect(payerFetch("https://localhost:1/cb", { timeoutMs: 2000 })).rejects.toMatchObject({ reason: "not-public" });
    // a resolver answering an internal address for a public-looking name is refused the same way
    await expect(payerFetch("https://ln.example/cb", { timeoutMs: 2000, resolve: fake([["192.168.1.1"]]) })).rejects.toMatchObject({ reason: "not-public" });
  });
});

describe("LNURL-pay callback: an exact https grammar, never new URL() (P3F7-2)", () => {
  it.each([
    "https://ln.example/cb?k=1",
    "https://ln.example",
    "https://ln.example:443/cb",
    "https://ln.example?q",
    "https://169.254.169.254/latest", // a literal passes the grammar; the dial guard refuses it (P3F7O-8)
    "https://[2001:db8::1]:8443/cb",
    "https://[::ffff:1.2.3.4]",
  ])("usable: %s", (cb) => expect(S.isUsableCallback(cb)).toBe(true));

  it.each([
    "http://ln.example/cb",
    "HTTPS://ln.example/cb",
    "lnurlp://ln.example/cb",
    "https://u:p@ln.example/cb",
    "https:///cb",
    "https://ln.example:/cb",
    "https://ln.example:123456/cb",
    "https://ln.example/c b",
    "https://ln.example/é",
    "https://ln_example/cb",
    "https://ln.example/cb#frag",
    "https://ln.example\\@evil.example/",
    "https://[]/cb",
    "https://[::1/cb",
    "https://[::1]x/cb",
    "https://[::1]:/cb",
    "https://ln.example\t/cb",
    "",
  ])("refused: %j", (cb) => expect(S.isUsableCallback(cb)).toBe(false));

  it("every vector case agrees with the grammar", () => {
    const cs = vector("snp05.json").cases.filter((c: Any) => c.kind === "lnurl_callback");
    expect(cs.length).toBeGreaterThan(20);
    for (const c of cs) expect(S.isUsableCallback(c.callback), c.case).toBe(c.expect.usable);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-05 (P3F7-4/5/8)

describe("payouts in payment order, keyed by (offer, period), O(n log n) (P3F7-4, P3F7-8)", () => {
  const ISSUER = "e1".repeat(32);
  const PAYEE = "cd".repeat(32);
  // offer "o": id(k) the final part of period k (1..20000); offer "p": id(100000 + k) of its period k
  const ledger: S.Ledger = {
    issuer: () => ISSUER,
    serverKey: () => true, // every receipt signer the payee's server (P3F9-1 is tested in p3r9-attacks)
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => {
      const k = parseInt(r, 16);
      if (k >= 0 && k <= 20000) return { offer: OF, pot: false, period: k, final: true };
      if (k >= 100000 && k <= 100010) return { offer: OP, pot: false, period: k - 100000, final: true };
      return undefined;
    },
    owed: (s) => (s.pot ? 0n : BigInt(s.to - s.from + 1) * 10n),
  };
  const request = (n: number, createdAt: number, tags: string[][]): S.PayoutZap => ({ id: id(n), createdAt, signer: ISSUER, amountMsat: tags.reduce((s, t) => s + BigInt(t[2]!), 0n), tags: [["payee", PAYEE], ["e", ledger.receipt(tags[0]![1]!)?.offer ?? OF], ...tags] });
  const view = (vs: S.PayoutVerdict[]) => vs.map((v) => [v.paid.zap.id, v.paid.receiptId, v.refused.map((r) => r.reason), v.paidMsat]);

  it("an earlier zap request paid late comes after the retry it was replaced by: the retry settles", () => {
    const failed = request(1, 10, [["settles", id(2), "10"]]); // its invoice failed, then was paid anyway
    const retry = request(2, 20, [["settles", id(2), "10"]]);
    const vs = S.judgePayouts([paidZap(failed, 50, id(901)), paidZap(retry, 30, id(902))], ledger);
    expect(view(vs)).toEqual([
      [id(2), id(902), [], 10n],
      [id(1), id(901), ["already-paid"], 0n],
    ]);
  });

  it("one zap request paid twice is two payments: the second receipt's tags are already-paid", () => {
    const z = request(1, 10, [["settles", id(3), "10"]]);
    const vs = S.judgePayouts([paidZap(z, 40, id(950)), paidZap(z, 40, id(940))], ledger);
    expect(view(vs)).toEqual([
      [id(1), id(940), [], 10n],
      [id(1), id(950), ["already-paid"], 0n],
    ]);
  });

  it("a refused tag blocks nothing: the period is repaid in full by a later payment", () => {
    const short = request(1, 1, [["settles", id(4), "9"]]);
    const full = request(2, 2, [["settles", id(4), "10"]]);
    expect(view(S.judgePayouts([paidZap(full, 2, id(2)), paidZap(short, 1, id(1))], ledger))).toEqual([
      [id(1), id(1), ["amount"], 0n],
      [id(2), id(2), [], 10n],
    ]);
  });

  it("paid-ness is per (offer, period): period 0 of two offers, one zap each, both settle", () => {
    const a = request(1, 1, [["settles", id(0), "10"]]);
    const b = request(2, 1, [["settles", id(100000), "10"]]);
    expect(view(S.judgePayouts([paidZap(a, 1, id(1)), paidZap(b, 2, id(2))], ledger)).map((v) => v[3])).toEqual([10n, 10n]);
  });

  it("the request's own created_at and id order nothing", () => {
    fc.assert(
      fc.property(fc.array(fc.tuple(fc.nat(5), fc.nat(5), fc.integer({ min: 1, max: 3 })), { minLength: 2, maxLength: 6 }), fc.nat(), (zs, salt) => {
        const paid = zs.map(([reqAt, payAt, p], i) => paidZap(request(i + 1, reqAt, [["settles", id(p), "10"]]), payAt, id(1000 + i)));
        const moved = paid.map((x, i) => ({ ...x, zap: { ...x.zap, createdAt: (i * 31 + salt) % 7 } }));
        expect(view(S.judgePayouts(moved, ledger)).map((v) => v.slice(1))).toEqual(view(S.judgePayouts(paid, ledger)).map((v) => v.slice(1)));
      }),
      { numRuns: 300 },
    );
  });

  it("property: the sorted settled set agrees with a linear scan of every earlier good span", () => {
    const tag = fc.oneof(
      fc.integer({ min: 1, max: 12 }).map((p) => ["settles", id(p), "10"]),
      fc.tuple(fc.integer({ min: 1, max: 10 }), fc.integer({ min: 1, max: 3 })).map(([a, n]) => ["settles", id(a), String(10 * (n + 1)), id(a + n)]),
    );
    fc.assert(
      fc.property(fc.array(fc.uniqueArray(tag, { minLength: 1, maxLength: 3, selector: (t) => t[1]! }), { minLength: 1, maxLength: 10 }), (zs) => {
        const vs = S.judgePayouts(zs.map((tags, i) => paidZap(request(i + 1, 1, tags), i, id(i))), ledger);
        // reference: a tag is already-paid iff it overlaps a span settled by an earlier verdict (a linear scan)
        const seen: S.Span[] = [];
        for (const v of vs) {
          if (v.error) continue;
          for (const sp of v.spans) expect(seen.some((x) => x.offer === sp.offer && sp.from <= x.to && x.from <= sp.to), JSON.stringify(sp)).toBe(false);
          seen.push(...v.spans);
        }
      }),
      { numRuns: 300 },
    );
  });

  it("10k payments judged in O(n log n) (LAT-01: no quadratic scan or copy)", () => {
    const paid = Array.from({ length: 10000 }, (_, i) => paidZap(request(i + 1, 1, [["settles", id(i + 1), "10"]]), 10000 - i, id(i + 1)));
    const t0 = performance.now();
    const vs = S.judgePayouts(paid, ledger);
    const ms = performance.now() - t0;
    expect(vs.reduce((s, v) => s + v.paidMsat, 0n)).toBe(100000n);
    expect(ms).toBeLessThan(1500);
  });

  it("a range end through a non-final part of a period a single tag names is not-final, the zap judged (P3F7-5)", () => {
    const l: S.Ledger = { ...ledger, receipt: (r) => (r === id(19999) ? { offer: OF, pot: false, period: 4, final: false } : ledger.receipt(r)) };
    const [v] = S.judgePayouts([paidZap(request(1, 1, [["settles", id(4), "10"], ["settles", id(2), "30", id(19999)]]), 1, id(1))], l);
    expect([v!.error, v!.refused, v!.paidMsat]).toEqual([undefined, [{ index: 1, reason: "not-final" }], 10n]);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-09 (P3F7-3, P3F7-11)

describe("SNP-09: keyed with a session is no usable price; a 0-byte body is no body (P3F7-3, P3F7-11, PAR-06)", () => {
  const base = "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16";

  it("keyed=1 with session= is refused by the reader, the writer and the charge, even with a live token", async () => {
    expect(parsePriceHeader(`${base};keyed=1;session=600`)).toEqual({ ok: false, reason: "keyed-session" });
    expect(parsePriceHeader([`${base};keyed=1`, `${base.replace("sha256d", "scrypt")};keyed=1;session=600`]).ok).toBe(false); // disagree first
    const list = { prices: [{ g: "sha256d", z: { z: 12, cc: 0 } }], service: { epoch: 7, until: 1731003600, period: 3600, max: 16, keyed: true, session: 600 } } as Any;
    expect(() => formatPriceHeader(list)).toThrow(TypeError);
    const sessions = { issue: () => "tok", valid: () => true };
    await expect(answerCall({ notes: [], prices: list, origin: "https://svc.example", epochs: [7], spent: {} as Any, session: "tok", sessions, now: NOW })).rejects.toThrow(RangeError);
    // without keyed, the live token still covers the call
    await expect(answerCall({ notes: [], prices: { ...list, service: { ...list.service, keyed: undefined } }, origin: "https://svc.example", epochs: [7], spent: {} as Any, session: "tok", sessions, now: NOW })).resolves.toEqual({ status: 200 });
  });

  const V = vector("snp09.json");
  const ok = V.keyed.calls.find((c: Any) => c.status === 200);
  const records = ok.notes.map(fromHex);
  const proof = (body: Uint8Array | string | undefined, extra: string[][] = []) => {
    const t = callerProofTemplate({ origin: V.origin, requestTarget: ok.target, method: ok.method, records, createdAt: ok.now, ...(body !== undefined ? { body } : {}) });
    return { t, auth: callerProofHeader(signEvent({ ...t, tags: [...t.tags, ...extra] }, sk(SK.ALICE))) };
  };
  const verify = (auth: string, body: Uint8Array | string | undefined) => verifyCallerProof({ auth, origin: V.origin, requestTarget: ok.target, method: ok.method, records, now: ok.now, ...(body !== undefined ? { body } : {}) });

  it("a 0-byte body reads as none on both sides, whether the framework gives empty bytes, an empty string or nothing", () => {
    for (const sent of [undefined, new Uint8Array(), ""]) {
      const p = proof(sent);
      expect(p.t.tags.some((t) => t[0] === "payload"), String(sent)).toBe(false); // the caller sends no payload
      for (const read of [undefined, new Uint8Array(), ""]) expect(verify(p.auth, read), `${String(sent)}/${String(read)}`).toBe(true);
    }
    // the empty body's payload, written by a caller that hashes every body, is accepted too; another body's is not
    const withEmpty = proof(undefined, [["payload", sha256Hex(new Uint8Array())]]);
    expect(verify(withEmpty.auth, new Uint8Array())).toBe(true);
    const other = proof(undefined, [["payload", sha256Hex(utf8ToBytes("x"))]]);
    expect(verify(other.auth, new Uint8Array())).toBe(false);
  });

  it("the sharenote tag has exactly two elements", () => {
    const p = proof(undefined);
    const ev = signEvent({ ...p.t, tags: p.t.tags.map((t) => (t[0] === "sharenote" ? [...t, "x"] : t)) }, sk(SK.ALICE));
    expect(verify(callerProofHeader(ev), undefined)).toBe(false);
    expect(verify(p.auth, undefined)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07

const V7 = vector("snp07.json");
const caseOf = (section: string, name: string): Any => {
  const c = V7[section].find((x: { case: string }) => x.case === name);
  if (!c) throw new Error(`no case ${section}/${name}`);
  return c;
};

describe("SNP-07 auth: one NIP-98 tag rule, the payload byte for byte, whole seconds (P3R7-COR-05, ATT-04, ATT-07)", () => {
  const H = caseOf("auth", "NIP-98 over the exact request bytes").input;
  const ev = H.event as NostrEvent;
  const why = (e: unknown, now: number = H.now) => {
    const r = snp07.verifyAuth({ endpointUrl: H.endpoint, started: H.started, now: () => now }, e, H.method, fromHex(H.request));
    return "refusal" in r ? [r.refusal.code, r.refusal.metadata.why ?? null] : ["ok", null];
  };
  const resign = (o: Partial<NostrEvent>) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags: ev.tags, content: ev.content, ...o }, sk(SK.ALICE));
  const tag = (n: string) => ev.tags.find((t) => t[0] === n)!;
  const others = ev.tags.filter((t) => !["u", "method", "payload"].includes(t[0]!));

  it.each([
    ["u of three elements", () => [[...tag("u"), "x"], tag("method"), tag("payload"), ...others]],
    ["method of three elements", () => [tag("u"), [...tag("method"), "x"], tag("payload"), ...others]],
    ["payload of three elements", () => [tag("u"), tag("method"), [...tag("payload"), "x"], ...others]],
    ["payload twice, the same value", () => [tag("u"), tag("method"), tag("payload"), tag("payload"), ...others]],
    ["payload twice, one of them wrong", () => [tag("u"), tag("method"), tag("payload"), ["payload", "00".repeat(32)], ...others]],
    ["a payload without a value", () => [tag("u"), tag("method"), ["payload"], ...others]],
  ])("%s: shape, before the signature", (_n, tags) => {
    expect(why(resign({ tags: tags() }))).toEqual(["auth-invalid", "shape"]);
    expect(why({ ...resign({ tags: tags() }), sig: "00".repeat(64) })).toEqual(["auth-invalid", "shape"]);
  });

  it("the payload is compared byte for byte: upper-case hex or no payload is payload-mismatch", () => {
    expect(why(resign({}))).toEqual(["ok", null]);
    expect(why(resign({ tags: [tag("u"), tag("method"), ["payload", tag("payload")[1]!.toUpperCase()], ...others] }))).toEqual(["auth-invalid", "payload-mismatch"]);
    expect(why(resign({ tags: [tag("u"), tag("method"), ...others] }))).toEqual(["auth-invalid", "payload-mismatch"]);
  });

  it("a fractional now never moves the window: the boundary is whole seconds, as Go's now.Unix()", () => {
    const edge = resign({ created_at: H.now - snp07.AUTH_WINDOW });
    expect(why(edge, H.now + 0.7)).toEqual(["ok", null]);
    expect(why(resign({ created_at: H.now + snp07.AUTH_WINDOW }), H.now + 0.7)).toEqual(["ok", null]);
    expect(why(resign({ created_at: H.now - snp07.AUTH_WINDOW - 1 }), H.now + 0.7)).toEqual(["auth-invalid", "clock-skew"]);
  });
});

describe("SNP-07 receipts: only the called endpoint's key names a submission (P3F7-7)", () => {
  const C = caseOf("receipts", "valid, naming the submission").input;
  const KEY = sk(0x5ec7n);
  const OTHER = sk(0x5ec8n);
  const keyOf = (k: Uint8Array) => fromHex(getPublicKey(k));
  const body = (key: Uint8Array): snp07.ReceiptBody => {
    const j = C.receipt;
    return pb.ReceiptBody.create({
      instanceId: j.instance_id,
      receiptPubkey: keyOf(key),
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
  const submitted = (b: snp07.ReceiptBody, called: Uint8Array, over: Partial<snp07.Submitted> = {}): snp07.Submitted => ({
    receiptPubkey: keyOf(called),
    submitter: b.submitter,
    announcer: b.announcer,
    group: b.group,
    templateId: b.templateId,
    templateDigest: b.templateDigest,
    submissionDigest: b.submissionDigest,
    token: fromHex(C.submitted.token),
    blocks: b.chains.map((x) => ({ chain: x.chain, block: x.block, height: x.height, reason: "" })),
    refusal: "",
    sentAt: b.receivedAt - 10n,
    answeredAt: b.receivedAt + 10n,
    ...over,
  });
  const whyOf = (f: () => unknown) => {
    try {
      f();
      return null;
    } catch (e) {
      return snp07.errName(e);
    }
  };

  it("signed by the endpoint called: names it; by another endpoint's key (both valid in the version): receipt-other", () => {
    const mine = snp07.signReceipt(body(KEY), KEY, new Uint8Array(32));
    const theirs = snp07.signReceipt(body(OTHER), OTHER, new Uint8Array(32));
    expect(whyOf(() => snp07.receiptNames(mine, submitted(mine.body!, KEY)))).toBeNull();
    expect(whyOf(() => snp07.receiptNames(theirs, submitted(theirs.body!, KEY)))).toBe("receipt-other");
    expect(whyOf(() => snp07.receiptNames(mine, submitted(mine.body!, OTHER)))).toBe("receipt-other");
    expect(whyOf(() => snp07.receiptNames(theirs, submitted(theirs.body!, OTHER)))).toBeNull();
  });

  it("the key check runs first: another key over a receipt outside the time window is receipt-other, not receipt-time", () => {
    const theirs = snp07.signReceipt(body(OTHER), OTHER, new Uint8Array(32));
    const far = submitted(theirs.body!, KEY, { sentAt: theirs.body!.receivedAt + 100_000n, answeredAt: theirs.body!.receivedAt + 100_000n });
    expect(whyOf(() => snp07.receiptNames(theirs, far))).toBe("receipt-other");
    expect(whyOf(() => snp07.receiptNames(theirs, { ...far, receiptPubkey: keyOf(OTHER) }))).toBe("receipt-time");
  });
});

describe("SNP-07 checkBlock: step 2 before step 3's sizes, as the wire path (P3R7-COR-06)", () => {
  const C = caseOf("block_checks", "honest: the parent and the aux chain, both to submit");
  const sub = pb.BlockSubmission.decode(fromHex(C.input.submission));
  const t = { id: sub.templateId, token: sub.token, announcement: sub.announcement, aux: sub.aux.map(() => ({})), chain: "flokicoin-regtest" } as unknown as snp07.Template;

  it("a wrong template with a short header is template-unknown, not block-malformed", () => {
    const m = { ...sub, templateId: Uint8Array.of(...sub.templateId.slice(0, -1), sub.templateId.at(-1)! ^ 1), header: sub.header.slice(0, 79) };
    expect(snp07.checkBlock(t, "scrypt", m as snp07.BlockSubmission).refusal?.code).toBe("template-unknown");
    expect(snp07.checkBlock(t, "scrypt", { ...sub, zchainLeaf: new Uint8Array(31), token: Uint8Array.of(9) } as snp07.BlockSubmission).refusal?.code).toBe("template-unknown");
  });

  it("more AuxCommits than the template has, with a short header, is step 2's block-malformed", () => {
    const r = snp07.checkBlock({ ...t, aux: [] } as unknown as snp07.Template, "scrypt", { ...sub, header: sub.header.slice(0, 79) } as snp07.BlockSubmission);
    expect([r.refusal?.code, r.refusal?.signable()]).toEqual(["block-malformed", false]);
  });

  it("the right template with a short header is step 3's block-malformed", () => {
    expect(snp07.checkBlock(t, "scrypt", { ...sub, header: sub.header.slice(0, 79) } as snp07.BlockSubmission).refusal?.code).toBe("block-malformed");
  });
});

describe("SNP-07 report standings: handed-on states only what the receipt proves (P3F7-9)", () => {
  it("the texts and the standing name", () => {
    expect(snp07.STANDING_TEXT.accepted).toBe("its node accepted the block");
    expect(snp07.STANDING_TEXT.saidDelivered).toBe("said it delivered the block");
    const c = { chain: "x", block: new Uint8Array(32), claim: "withheld" as const, state: snp07.State.ACCEPTED, delivered: true, stillHeld: false };
    expect(snp07.standing(c, () => "no")).toBe("handed-on");
    expect(snp07.standingText(c, "handed-on")).toBe("its node accepted the block");
    expect(snp07.standingText({ ...c, state: snp07.State.PENDING }, "handed-on")).toBe("said it delivered the block");
  });

});
