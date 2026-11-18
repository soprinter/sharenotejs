// P3 R6 attacks, JS side (P3F6-1 … P3F6-7): one test per new rule, beside the vectors the CLI and the vector tests
// already run. Each names the rule it pins.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { bech32Encode } from "../src/bech32.js";
import { fromHex, sha256Hex, toHex, utf8ToBytes } from "../src/bytes.js";
import { base64Encode } from "../src/nip98.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import { decodeLnurl, isLightningDestination, isSecretDestination, parseIpAddr, publicAddr } from "../src/snp03/index.js";
import * as S from "../src/snp05/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { verifyCallerProof } from "../src/snp09/index.js";
import { SK, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const id = (n: number) => n.toString(16).padStart(64, "0");

// ---------------------------------------------------------------------------------------------- SNP-05 (P3F6-4)

describe("judgePayouts: one pure function in (created_at, id) order (P3F6-4)", () => {
  const ISSUER = "e1".repeat(32);
  const PAYEE = "cd".repeat(32);
  // periods 1..8 of offer "o", 10 msat each; id(k) the final part of period k, id(100 + k) a non-final part of it
  const ledger: S.Ledger = {
    issuer: () => ISSUER,
    payee: () => PAYEE,
    allFinal: () => true,
    receipt: (r) => {
      const k = parseInt(r, 16);
      if (k >= 1 && k <= 8) return { offer: "o", pot: false, period: k, final: true };
      if (k >= 101 && k <= 108) return { offer: "o", pot: false, period: k - 100, final: false };
      return undefined;
    },
    owed: (s) => (s.pot ? 0n : BigInt(s.to - s.from + 1) * 10n),
  };
  const zap = (n: number, createdAt: number, tags: string[][]): S.PayoutZap => ({
    id: id(n),
    createdAt,
    signer: ISSUER,
    amountMsat: tags.reduce((s, t) => s + BigInt(t[2]!), 0n),
    tags: [["payee", PAYEE], ...tags],
  });
  const view = (vs: S.PayoutVerdict[]) => vs.map((v) => [v.zap.id, !v.error, v.spans, v.refused, v.paidMsat]);

  it("property: the verdicts and <paid> never depend on the order the zaps arrive in", () => {
    const tag = fc.oneof(
      fc.integer({ min: 1, max: 8 }).map((p) => ["settles", id(p), "10"]),
      fc.integer({ min: 1, max: 8 }).map((p) => ["settles", id(100 + p), "10"]),
      fc.tuple(fc.integer({ min: 1, max: 4 }), fc.integer({ min: 1, max: 4 })).map(([a, n]) => ["settles", id(a), String(10 * (n + 1)), id(a + n)]),
    );
    const zaps = fc.array(fc.tuple(fc.integer({ min: 1, max: 4 }), fc.uniqueArray(tag, { minLength: 1, maxLength: 3, selector: (t) => t[1]! })), { minLength: 1, maxLength: 6 });
    fc.assert(
      fc.property(zaps, fc.nat(), (zs, seed) => {
        const all = zs.map(([at, tags], i) => zap(i + 1, at, tags));
        const shuffled = [...all].sort((a, b) => ((parseInt(a.id!, 16) * 7919 + seed) % 13) - ((parseInt(b.id!, 16) * 7919 + seed) % 13));
        const one = S.judgePayouts(all, ledger);
        expect(view(S.judgePayouts(shuffled, ledger))).toEqual(view(one));
        expect(view(S.judgePayouts([...all].reverse(), ledger))).toEqual(view(one));
        // never one period settled twice across every zap
        const periods = one.flatMap((v) => v.spans.flatMap((s) => Array.from({ length: s.to - s.from + 1 }, (_, k) => s.from + k)));
        expect(new Set(periods).size).toBe(periods.length);
      }),
      { numRuns: 400 },
    );
  });

  it("the judging order is (created_at, id): a later zap request never takes a period an earlier one settled", () => {
    const early = zap(9, 1, [["settles", id(2), "10"]]);
    const late = zap(1, 2, [["settles", id(2), "10"]]); // a lower id, but a later created_at
    const vs = S.judgePayouts([late, early], ledger);
    expect(vs.map((v) => [v.zap.id, v.refused])).toEqual([[id(9), []], [id(1), [{ index: 0, reason: "paid" }]]]);
    // equal created_at: the lower id first
    expect(S.judgePayouts([zap(5, 1, [["settles", id(3), "10"]]), zap(4, 1, [["settles", id(3), "10"]])], ledger).map((v) => v.zap.id)).toEqual([id(4), id(5)]);
  });

  it("a single tag names a period only through its final part: a non-final part is not-final, never 'named twice' (COR-03)", () => {
    const [v] = S.judgePayouts([zap(1, 1, [["settles", id(103), "10"], ["settles", id(3), "10"]])], ledger);
    expect(v!.error).toBeUndefined();
    expect([v!.spans, v!.refused]).toEqual([[{ offer: "o", pot: false, from: 3, to: 3 }], [{ index: 0, reason: "not-final" }]]);
    // and never cut out of a range: the range still settles its period 3
    const [r] = S.judgePayouts([zap(1, 1, [["settles", id(103), "10"], ["settles", id(2), "30", id(4)]])], ledger);
    expect([r!.spans, r!.refused, r!.paidMsat]).toEqual([[{ offer: "o", pot: false, from: 2, to: 4 }], [{ index: 0, reason: "not-final" }], 30n]);
  });

  it("a range end whose period a single tag also names makes the whole zap invalid (AUD-03)", () => {
    // ParseSettles already refuses one id twice; a single tag on the end's period through another id of the same
    // final part (a re-signed part) is the case: the ledger resolves id(14) to period 4's final part too
    const l: S.Ledger = { ...ledger, receipt: (r) => (r === id(14) ? { offer: "o", pot: false, period: 4, final: true } : r === id(12) ? { offer: "o", pot: false, period: 2, final: true } : ledger.receipt(r)) };
    for (const single of [id(14), id(12)]) {
      const [v] = S.judgePayouts([zap(1, 1, [["settles", single, "10"], ["settles", id(2), "30", id(4)]])], l);
      expect(v!.error, single).toBeInstanceOf(S.SettlesError);
      expect([v!.spans, v!.refused, v!.paidMsat]).toEqual([[], [], 0n]);
    }
    // through a part that is not final it names nothing: the range is judged on its own
    const [nf] = S.judgePayouts([zap(1, 1, [["settles", id(104), "10"], ["settles", id(2), "30", id(4)]])], l);
    expect([nf!.error, nf!.refused, nf!.paidMsat]).toEqual([undefined, [{ index: 0, reason: "not-final" }], 30n]);
    const [inside] = S.judgePayouts([zap(1, 1, [["settles", id(3), "10"], ["settles", id(2), "20", id(4)]])], ledger);
    expect(inside!.error).toBeUndefined(); // an inner period is cut out, not an end
    expect(inside!.spans).toEqual([{ offer: "o", pot: false, from: 3, to: 3 }, { offer: "o", pot: false, from: 2, to: 2 }, { offer: "o", pot: false, from: 4, to: 4 }]);
  });

  it("not-final is checked before range-end (COR-05)", () => {
    const l: S.Ledger = { ...ledger, allFinal: (s) => !(s.from <= 3 && 3 <= s.to), owed: (s) => (s.from === s.to && s.from === 2 ? 0n : ledger.owed(s)) };
    const [v] = S.judgePayouts([zap(1, 1, [["settles", id(2), "20", id(4)]])], l);
    expect(v!.refused).toEqual([{ index: 0, reason: "not-final" }]);
  });

  it("ln: payouts are judged the same way: in order, the earlier zap request keeps the period", () => {
    const OFFER = "ab".repeat(32);
    const ln: S.LnLedger = { issuer: () => ISSUER, owed: (o, s) => (o === OFFER && s % 10 === 0 && s < 100 ? { end: s + 10, msat: 5n } : undefined) };
    const lz = (n: number, at: number, starts: number[]): S.PayoutZap => ({ ...S.lnGuestPayout("g@example.com", starts.map((s) => ({ offer: OFFER, start: s, end: s + 10, msat: 5n }))), signer: ISSUER, id: id(n), createdAt: at });
    const zs = [lz(1, 3, [0, 10]), lz(2, 1, [10]), lz(3, 2, [20, 0])];
    const a = S.judgeLnPayouts(zs, "g@example.com", ln);
    const b = S.judgeLnPayouts([...zs].reverse(), "g@example.com", ln);
    expect(a.map((v) => [v.zap.id, v.refused, v.paidMsat])).toEqual(b.map((v) => [v.zap.id, v.refused, v.paidMsat]));
    expect(a.map((v) => [v.zap.id, v.paidMsat])).toEqual([[id(2), 5n], [id(3), 10n], [id(1), 0n]]);
    expect(a.reduce((s, v) => s + v.paidMsat, 0n)).toBe(15n);
  });

  it("parseZapRequest reads the id the judging order needs", () => {
    const e = signEvent(S.zapRequestTemplate({ payee: "ab".repeat(32), amountMsat: 10n, relays: ["wss://r.example"], tags: [], content: "", createdAt: 5 }), sk(SK.ISSUER));
    const r = S.parseZapRequest(e);
    expect(r.ok && [r.zap.id, r.zap.createdAt]).toEqual([e.id, 5]);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-03 (P3F6-2)

describe("Pay destinations: LNURL hosts are DNS names; payers dial only public addresses (P3F6-2)", () => {
  const lnurl = (url: string) => bech32Encode("lnurl", utf8ToBytes(url));

  it.each([
    "https://127.0.0.1/p",
    "https://192.0.2.1/p",
    "https://[::1]/p",
    "https://localhost/p",
    "https://a.0x/p",
    "https://a.0x7f/p",
    "https://ln.example/p?%73ecret=1",
    "https://ln.example/p?%2573ecret=1",
    "https://ln.example/p?%252573ecret=1",
    "https://ln.example/p?secret%3D1",
    "https://ln.example/SeCrEt=/p",
  ])("%s: not a lightning destination", (url) => {
    expect(isLightningDestination(lnurl(url))).toBe(false);
  });

  it("an LNURL with a port or another escape stays valid", () => {
    for (const url of ["https://ln.example:8443/p", "https://ln.example/p?x=%41", "https://ln.example/p?secrets%3Dx"]) expect(isLightningDestination(lnurl(url)), url).toBe(true);
  });

  it("decodeLnurl refuses data that is not ASCII (PAR-04)", () => {
    expect(decodeLnurl(bech32Encode("lnurl", utf8ToBytes("https://ln.example/é")))).toBeUndefined();
    expect(decodeLnurl(bech32Encode("lnurl", utf8ToBytes("https://ln.example/e")))).toBe("https://ln.example/e");
  });

  it("isSecretDestination decodes %HH repeatedly, also for any method", () => {
    for (const d of ["%6Eostr+walletconnect://x", "x?%2573%2565cret=1", "SECRET%3d"]) expect(isSecretDestination(d), d).toBe(true);
    expect(isSecretDestination("x?secre%74")).toBe(false);
  });

  it("publicAddr: every non-public form, also mapped, embedded or tunnelled", () => {
    for (const ip of ["169.254.169.254", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe", "64:ff9b::a9fe:a9fe", "::a9fe:a9fe", "fe80::1%eth0", "ff01::1", "100.127.255.255", "198.19.255.255", "2002::1", "2001::1"])
      expect(publicAddr(ip), ip).toBe(false);
    for (const ip of ["8.8.8.8", "2001:4860:4860::8888", "64:ff9b::8.8.8.8", "198.20.0.0"]) expect(publicAddr(ip), ip).toBe(true);
    expect(publicAddr(Uint8Array.of(10, 0, 0, 1))).toBe(false);
  });

  it("publicAddr: what does not parse is never public", () => {
    for (const ip of ["", "8.8.8", "08.8.8.8", "8.8.8.8.8", "256.1.1.1", "0x08.8.8.8", "::g", "1:2:3:4:5:6:7:8:9", "1::2::3", "fe80::1%", "8.8.8.8:53", "dns.google"]) {
      expect(parseIpAddr(ip), ip).toBeUndefined();
      expect(publicAddr(ip), ip).toBe(false);
    }
    expect(publicAddr(new Uint8Array(5))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-09 (P3F6-1)

describe("caller proof: exactly one u and method, at most one payload, byte for byte (P3F6-1)", () => {
  const V = vector("snp09.json");
  const ok = V.keyed.calls.find((c: Any) => c.status === 200);
  const ev = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(ok.auth), (c) => c.charCodeAt(0)))) as NostrEvent;
  const body = fromHex(ok.body);
  const check = (tags: string[][], b: Uint8Array | null = body) => {
    const e = signEvent({ kind: ev.kind, created_at: ev.created_at, tags, content: ev.content }, sk(SK.ALICE));
    return verifyCallerProof({ auth: base64Encode(utf8ToBytes(JSON.stringify(e))), origin: V.origin, requestTarget: ok.target, method: ok.method, ...(b ? { body: b } : {}), records: ok.notes.map(fromHex), now: ok.now });
  };
  const u = ev.tags.find((t) => t[0] === "u")!;
  const m = ev.tags.find((t) => t[0] === "method")!;
  const sn = ev.tags.find((t) => t[0] === "sharenote")!;
  const pl = ev.tags.find((t) => t[0] === "payload")!;

  it("the vector's proof re-signed is accepted", () => {
    expect(check([u, m, sn, pl])).toBe(true);
  });

  it.each([
    ["u twice", () => [u, u, m, sn, pl]],
    ["a second, short u", () => [u, ["u"], m, sn, pl]],
    ["u with three elements", () => [[...u, "x"], m, sn, pl]],
    ["method twice", () => [u, m, m, sn, pl]],
    ["method in lower case", () => [u, ["method", "post"], sn, pl]],
    ["no payload with a body", () => [u, m, sn]],
    ["payload twice", () => [u, m, sn, pl, pl]],
    ["payload in upper case", () => [u, m, sn, ["payload", pl[1]!.toUpperCase()]]],
    ["a short payload", () => [u, m, sn, ["payload"]]],
    ["u for another service", () => [["u", "https://other.example/v1/run?q=1"], m, sn, pl]],
  ])("%s: refused", (_n, tags) => {
    expect(check(tags())).toBe(false);
  });

  it("a payload without a body must be the empty body's hash", () => {
    expect(check([u, m, sn], null)).toBe(true);
    expect(check([u, m, sn, ["payload", sha256Hex(new Uint8Array())]], null)).toBe(true);
    expect(check([u, m, sn, pl], null)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- SNP-07

const V7 = vector("snp07.json");
const caseOf = (section: string, name: string): Any => {
  const c = V7[section].find((x: { case: string }) => x.case === name);
  if (!c) throw new Error(`no case ${section}/${name}`);
  return c;
};

describe("auth: a readable event of another kind or without one u and one method is why shape, before the signature (P3F6-6)", () => {
  const H = caseOf("auth", "NIP-98 over the exact request bytes").input;
  const verify = (e: unknown) => snp07.verifyAuth({ endpointUrl: H.endpoint, started: H.started, now: () => H.now }, e, H.method, fromHex(H.request));
  const why = (e: unknown) => {
    const r = verify(e);
    return "refusal" in r ? [r.refusal.code, r.refusal.metadata.why ?? null] : ["ok", null];
  };
  const ev = H.event as NostrEvent;
  const resign = (o: Partial<NostrEvent>) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags: ev.tags, content: ev.content, ...o }, sk(SK.ALICE));
  const u = ev.tags.find((t) => t[0] === "u")!;
  const m = ev.tags.find((t) => t[0] === "method")!;
  const rest = ev.tags.filter((t) => t[0] !== "u" && t[0] !== "method");

  it("the vector's event passes", () => {
    expect(why(ev)).toEqual(["ok", null]);
  });

  it.each([
    ["kind 1", { kind: 1 }],
    ["kind 27234", { kind: 27234 }],
    ["no u", { tags: [m, ...rest] }],
    ["no method", { tags: [u, ...rest] }],
    ["u twice", { tags: [u, u, m, ...rest] }],
    ["method twice", { tags: [u, m, m, ...rest] }],
    ["u without a value", { tags: [["u"], m, ...rest] }],
    ["method without a value", { tags: [u, ["method"], ...rest] }],
  ])("%s: shape", (_n, o) => {
    expect(why(resign(o as Partial<NostrEvent>))).toEqual(["auth-invalid", "shape"]);
    // checked before the signature: a broken signature on the same shape is still shape
    expect(why({ ...resign(o as Partial<NostrEvent>), sig: "00".repeat(64) })).toEqual(["auth-invalid", "shape"]);
  });

  it("a right shape with a broken signature is still bad-sig", () => {
    expect(why({ ...ev, sig: "00".repeat(64) })).toEqual(["auth-invalid", "bad-sig"]);
  });
});

describe("step 2 on the wire: readSubmissionHead and templateAdmits (P3F6-5)", () => {
  const C = caseOf("block_checks", "honest: the parent and the aux chain, both to submit");
  const raw = fromHex(C.input.submission);
  const sub = pb.BlockSubmission.decode(raw);
  const tpl = (aux: number) =>
    ({ id: sub.templateId, token: sub.token, announcement: sub.announcement, aux: Array.from({ length: aux }, () => ({})) }) as unknown as snp07.Template;

  it("the head is read from the wire as received, without a parse", () => {
    const h = snp07.readSubmissionHead(raw)!;
    expect([toHex(h.templateId), toHex(h.token), new TextDecoder().decode(h.announcement), new TextDecoder().decode(h.group), h.aux]).toEqual([
      toHex(sub.templateId),
      toHex(sub.token),
      sub.announcement,
      sub.group,
      sub.aux.length,
    ]);
    expect(h.templateId.buffer).toBe(raw.buffer); // a view, not a copy
    expect(snp07.readSubmissionHead(raw.subarray(0, raw.length - 1))).toBeUndefined();
  });

  it("more AuxCommits than the template has is block-malformed, never signable; a wrong token is template-unknown", () => {
    const h = snp07.readSubmissionHead(raw)!;
    expect(snp07.templateAdmits(tpl(h.aux), h)).toBeUndefined();
    const r = snp07.templateAdmits(tpl(h.aux - 1), h)!;
    expect([r.code, r.signable()]).toEqual(["block-malformed", false]);
    const t = { ...tpl(h.aux), token: new Uint8Array(sub.token.length) } as snp07.Template;
    expect(snp07.templateAdmits(t, h)!.code).toBe("template-unknown");
  });

  it("readSubmission runs the admit hook before decoding: a refused head is never parsed", () => {
    let seen = 0;
    const refused = snp07.readSubmission(raw, (h) => {
      seen = h.aux;
      return snp07.templateAdmits(tpl(0), h);
    });
    expect(seen).toBe(sub.aux.length);
    expect("refusal" in refused && refused.refusal.code).toBe("block-malformed");
    expect("submission" in snp07.readSubmission(raw, (h) => snp07.templateAdmits(tpl(h.aux), h))).toBe(true);
  });

  it("checkBlock runs the same bound on the message", () => {
    const t = { ...tpl(0), chain: "flokicoin-regtest" } as snp07.Template;
    const r = snp07.checkBlock(t, "scrypt", sub);
    expect([r.refusal?.code, r.refusal?.signable(), r.check.chains]).toEqual(["block-malformed", false, []]);
  });
});

describe("block reports: pure judge, late backed like withheld, later_receipt from the same server (P3F6-3)", () => {
  const C = V7.reports.find((c: Any) => c.input?.events && c.expect.blocks.length > 0);
  const fixed = (s: string) => fromHex(s);
  const versions: snp07.AnnouncedVersion[] = C.input.versions.map((v: Any) => ({ announcer: fixed(v.announcer), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map(fixed) }));
  const reports = (C.input.events as NostrEvent[]).flatMap((e) => {
    try {
      return [snp07.verifyBlockReport(e, versions)];
    } catch {
      return [];
    }
  });

  it("a reorg is a new view, judged again: an accusation is taken back once the view says landed", () => {
    const no = snp07.judge(reports, () => "no");
    const yes = snp07.judge(reports, () => "yes");
    expect(yes.every((b) => b.standing === "landed" && b.text === snp07.STANDING_TEXT.landed)).toBe(true);
    expect(yes.map((b) => [toHex(b.announcer), b.claim.chain, toHex(b.claim.block)])).toEqual(no.map((b) => [toHex(b.announcer), b.claim.chain, toHex(b.claim.block)]));
    expect(snp07.against(yes, reports[0]!.announcer)).toBe(0);
  });

  it("property: any order and any duplicates give one judgement", () => {
    fc.assert(
      fc.property(fc.shuffledSubarray(reports, { minLength: reports.length, maxLength: reports.length }), fc.array(fc.nat(Math.max(0, reports.length - 1)), { maxLength: 4 }), fc.constantFrom<snp07.Landed>("yes", "no", "unknown"), (order, dups, v) => {
        expect(snp07.judge([...order, ...dups.map((i) => reports[i]!)], () => v)).toEqual(snp07.judge(reports, () => v));
      }),
      { numRuns: 100 },
    );
  });

  it("the standing texts are one frozen table", () => {
    expect(Object.isFrozen(snp07.STANDING_TEXT)).toBe(true);
    expect(snp07.STANDING_TEXT.unconfirmed).toBe("pending once, not confirmed by a second receipt");
    expect(() => {
      (snp07.STANDING_TEXT as Any).landed = "x";
    }).toThrow();
  });
});

describe("v1 receipt reasons are frozen apart from the display list (P3F6-7)", () => {
  it("reasonCodes() is a copy: changing it widens neither display nor receipt validity", () => {
    const list = snp07.reasonCodes();
    list.push("future-reason");
    expect(snp07.reasonCodes()).not.toContain("future-reason");
    expect(snp07.reasonKnown("future-reason")).toBe(false);
    const body = pb.ReceiptBody.create({ receiptPubkey: new Uint8Array(32), announcer: new Uint8Array(32), submitter: new Uint8Array(32), tokenDigest: new Uint8Array(32), templateDigest: new Uint8Array(32), submissionDigest: new Uint8Array(32), chains: [pb.ChainResult.create({ chain: "x", block: new Uint8Array(32), reason: "future-reason" })] });
    expect(() => snp07.receiptBytes(body)).toThrow(snp07.Snp07Error);
    for (const r of ["", ...snp07.reasonCodes()]) expect(() => snp07.receiptBytes({ ...body, chains: [{ ...body.chains[0]!, reason: r }] }), r).not.toThrow();
  });

  it("a state past the v1 range (7 and up) has no v1 encoding", () => {
    const body = pb.ReceiptBody.create({ receiptPubkey: new Uint8Array(32), announcer: new Uint8Array(32), submitter: new Uint8Array(32), tokenDigest: new Uint8Array(32), templateDigest: new Uint8Array(32), submissionDigest: new Uint8Array(32), chains: [pb.ChainResult.create({ chain: "x", block: new Uint8Array(32), state: 7 })] });
    expect(() => snp07.receiptBytes(body)).toThrow(snp07.Snp07Error);
  });
});
