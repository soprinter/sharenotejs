// SNP-07 P3 R1 rules, attacked from this SDK: forged and replayed inputs, boundaries ±1, overflow, unknown fields —
// receipts (unknown fields, tip_height, the 2 s window, the newest-version key rule), block reports (AuxPoW over the
// parent, backed claims, counting), outputs (segwit zero-value outputs, the subsidy floor), client check 1's
// script-sig bound and check 7's height, decode bounds (255 aux / 32 features / 255 chains per stream), the
// feature-name grammar, refusal reactions, the order fit's pending next, adjustment deltas and the tip memory.
import { schnorr } from "@noble/curves/secp256k1.js";
import fc from "fast-check";
import { concatBytes, fromHex, toHex } from "../src/bytes.js";
import { type NostrEvent, getPublicKey, signEvent } from "../src/nostr.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
// every access payment has an order (SPEC1-15)
const ANY_ORDER = new Uint8Array(16).fill(0x0f);
const V = vector("snp07.json");
const caseOf = (section: string, name: string) => {
  const c = V[section].find((x: { case: string }) => x.case === name);
  if (!c) throw new Error(`no case ${section}/${name}`);
  return c;
};
const errOf = (f: () => unknown) => {
  try {
    f();
    return null;
  } catch (e) {
    return snp07.errName(e);
  }
};
const fixedHex = (s: string, n: number) => {
  const out = new Uint8Array(n);
  out.set(fromHex(s).subarray(0, n));
  return out;
};
const U64 = (1n << 64n) - 1n;

// ---------------------------------------------------------------------------------------------- fixtures

const VALID = caseOf("receipts", "valid, naming the submission").input;
const RSK = sk(0x5ec7n);
const RPK = schnorr.getPublicKey(RSK);

function body(over: Partial<snp07.ReceiptBody> = {}): snp07.ReceiptBody {
  const j = VALID.receipt;
  return pb.ReceiptBody.create({
    instanceId: j.instance_id,
    receiptPubkey: RPK,
    announcer: fromHex(j.announcer),
    group: j.group,
    submitter: fromHex(j.submitter),
    templateId: fromHex(j.template_id),
    tokenDigest: fromHex(j.token_digest),
    receivedAt: BigInt(j.received_at),
    chains: j.chains.map((c: Any) =>
      pb.ChainResult.create({ chain: c.chain, block: fromHex(c.block), height: BigInt(c.height), state: c.state, reason: c.reason, delivered: c.delivered, tipHeight: BigInt(c.tip_height) }),
    ),
    journalSeq: BigInt(j.journal_seq),
    templateDigest: fromHex(j.template_digest),
    submissionDigest: fromHex(j.submission_digest),
    ...over,
  });
}
const sign = (b: snp07.ReceiptBody) => snp07.signReceipt(b, RSK, new Uint8Array(32));
const version = (b: snp07.ReceiptBody, createdAt: bigint, keys: Uint8Array[] = [RPK], service = "nsp1", id = "11".repeat(32)): snp07.AnnouncedVersion => ({
  announcer: b.announcer,
  service,
  id,
  createdAt,
  groups: [b.group],
  receiptKeys: keys,
});
const sub = (b: snp07.ReceiptBody, over: Partial<snp07.Submitted> = {}): snp07.Submitted => ({
  receiptPubkey: b.receiptPubkey,
  submitter: b.submitter,
  announcer: b.announcer,
  group: b.group,
  templateId: b.templateId,
  templateDigest: b.templateDigest,
  submissionDigest: b.submissionDigest,
  token: fromHex(VALID.submitted.token),
  blocks: b.chains.map((c) => ({ chain: c.chain, block: c.block, height: c.height, reason: "" })),
  refusal: "",
  sentAt: b.receivedAt - 10n,
  answeredAt: b.receivedAt + 10n,
  ...over,
});

// ---------------------------------------------------------------------------------------------- receipts

describe("receipts: unknown fields, tip_height, the key rule", () => {
  const field99 = Uint8Array.of(0x98, 0x06, 0x01); // field 99, varint 1

  it("an unknown field on the body or on a chain, decoded from the wire, has no v1 encoding", () => {
    const r = sign(body());
    const wire = pb.SubmitReceipt.encode(r);
    expect(errOf(() => snp07.verifyReceipt(pb.SubmitReceipt.decode(wire), [version(r.body!, 0n)]))).toBeNull();
    // the body with field 99 appended inside it (re-wrapped as field 1 of SubmitReceipt)
    const b = concatBytes(pb.ReceiptBody.encode(r.body!), field99);
    const forged = pb.SubmitReceipt.decode(concatBytes(Uint8Array.of(0x0a, ...varint(b.length)), b, Uint8Array.of(0x12, 64), r.sig));
    expect(forged.body!.$unknown?.length).toBe(3);
    expect(errOf(() => snp07.receiptBytes(forged.body))).toBe("receipt-shape");
    expect(errOf(() => snp07.verifyReceipt(forged, [version(r.body!, 0n)]))).toBe("receipt-shape");
    const c = { ...r.body!.chains[0]!, $unknown: field99 };
    expect(errOf(() => snp07.receiptBytes({ ...r.body!, chains: [c, r.body!.chains[1]!] }))).toBe("receipt-shape");
    // an empty unknown-field set is no unknown field
    expect(errOf(() => snp07.receiptBytes({ ...r.body!, $unknown: new Uint8Array() }))).toBeNull();
    // and signing never launders one: the signer refuses a body without an encoding
    expect(errOf(() => sign({ ...r.body!, $unknown: field99 }))).toBe("receipt-shape");
  });

  it("tip_height is signed: ±1 breaks the signature; 2^64 − 1 encodes, 2^64 and −1 do not", () => {
    const b = body();
    const r = sign(b);
    const vs = [version(b, 0n)];
    for (const d of [1n, -1n]) {
      const c = { ...b.chains[0]!, tipHeight: b.chains[0]!.tipHeight + d };
      expect(errOf(() => snp07.verifyReceipt({ ...r, body: { ...b, chains: [c, b.chains[1]!] } }, vs))).toBe("receipt-sig");
    }
    const at = (tipHeight: bigint) => ({ ...b, chains: [{ ...b.chains[0]!, tipHeight }, b.chains[1]!] });
    expect(errOf(() => snp07.receiptBytes(at(U64)))).toBeNull();
    expect(errOf(() => snp07.receiptBytes(at(U64 + 1n)))).toBe("receipt-shape");
    expect(errOf(() => snp07.receiptBytes(at(-1n)))).toBe("receipt-shape");
    // the canonical encoding carries tip_height right after delivered: 8 more bytes per chain than without it
    const enc = snp07.receiptBytes(b);
    expect(toHex(enc)).toBe(caseOf("receipts", "valid, naming the submission").expect.canonical.replace(VALID.receipt.receipt_pubkey, toHex(RPK)));
  });

  it("the key rule: the newest version per service at received_at, the lower id winning a tie, ±1 ms", () => {
    const b = body({ receivedAt: 1_800_000_000_000n });
    const r = sign(b);
    expect(errOf(() => snp07.verifyReceipt(r, [version(b, 1_800_000_000n)]))).toBeNull();
    expect(errOf(() => snp07.verifyReceipt(sign({ ...b, receivedAt: 1_799_999_999_999n }), [version(b, 1_800_000_000n)]))).toBe("receipt-key");
    // dropped by a newer version of the same service, one second before received_at: the key no longer counts
    const drop = [version(b, 1_700_000_000n), version(b, 1_799_999_999n, [], "nsp1", "22".repeat(32))];
    expect(errOf(() => snp07.verifyReceipt(r, drop))).toBe("receipt-key");
    // a receipt back-dated before the drop still counts (that is what the window of receiptNames guards)
    expect(errOf(() => snp07.verifyReceipt(sign({ ...b, receivedAt: 1_799_999_998_999n }), drop))).toBeNull();
    // another service of the same announcer listing the key keeps it valid
    expect(errOf(() => snp07.verifyReceipt(r, [...drop, version(b, 1_600_000_000n, [RPK], "nsp2")]))).toBeNull();
    // a tie at one created_at: the lower event id is the newer, whatever the list order
    const hi = version(b, 1_799_000_000n, [RPK], "nsp1", "bb".repeat(32));
    const lo = version(b, 1_799_000_000n, [], "nsp1", "aa".repeat(32));
    expect(errOf(() => snp07.verifyReceipt(r, [hi, lo]))).toBe("receipt-key");
    expect(errOf(() => snp07.verifyReceipt(r, [lo, hi]))).toBe("receipt-key");
    // another announcer listing the key never counts; the key rule runs before any signature check
    expect(errOf(() => snp07.verifyReceipt(r, [{ ...version(b, 0n), announcer: new Uint8Array(32) }]))).toBe("receipt-key");
    expect(errOf(() => snp07.verifyReceipt({ ...r, sig: new Uint8Array(64) }, []))).toBe("receipt-key");
    expect(errOf(() => snp07.verifyReceipt({ ...r, sig: new Uint8Array(64) }, [version(b, 0n)]))).toBe("receipt-sig");
  });

  it("property: a key counts exactly when the newest version of some service at received_at lists it", () => {
    fc.assert(
      fc.property(
        fc.array(fc.record({ service: fc.constantFrom("a", "b"), at: fc.integer({ min: 0, max: 20 }), id: fc.constantFrom("01", "02", "03"), lists: fc.boolean() }), { maxLength: 6 }),
        fc.integer({ min: 0, max: 20_999 }),
        (vs, receivedMs) => {
          const b = body();
          const list = vs.map((v) => version(b, BigInt(v.at), v.lists ? [RPK] : [], v.service, v.id));
          const want = ["a", "b"].some((s) => {
            const live = vs.filter((v) => v.service === s && v.at * 1000 <= receivedMs);
            if (live.length === 0) return false;
            const newest = live.reduce((x, y) => (y.at > x.at || (y.at === x.at && y.id < x.id) ? y : x));
            return vs.filter((v) => v.service === s && v.at === newest.at && v.id === newest.id).some((v) => v.lists) && newest.lists;
          });
          const got = snp07.receiptKeyListed(list, b.announcer, b.group, RPK, BigInt(receivedMs));
          // equal (at, id) duplicates are ambiguous: only check lists without them
          const keys = vs.map((v) => `${v.service}|${v.at}|${v.id}`);
          if (new Set(keys).size === keys.length) expect(got).toBe(want);
        },
      ),
    );
  });
});

describe("receipts: naming the submission and the 2 s window", () => {
  const b = body();
  const r = sign(b);
  const at = b.receivedAt;

  it("announcer, group, a duplicated or missing chain: receipt-other", () => {
    expect(errOf(() => snp07.receiptNames(r, sub(b)))).toBeNull();
    expect(errOf(() => snp07.receiptNames(r, sub(b, { announcer: new Uint8Array(32) })))).toBe("receipt-other");
    expect(errOf(() => snp07.receiptNames(r, sub(b, { group: `${b.group} ` })))).toBe("receipt-other");
    const s = sub(b);
    expect(errOf(() => snp07.receiptNames(r, { ...s, blocks: [s.blocks[0]!, s.blocks[0]!] }))).toBe("receipt-other");
    const twice = { ...r, body: { ...b, chains: [b.chains[0]!, b.chains[0]!] } }; // no encoding, so never signed: named apart
    expect(errOf(() => snp07.receiptNames(twice, s))).toBe("receipt-other");
  });

  it("received_at in [sent − 2 s, answered + 2 s], ±1 ms on both edges", () => {
    const w = (sentAt: bigint, answeredAt: bigint) => errOf(() => snp07.receiptNames(r, sub(b, { sentAt, answeredAt })));
    expect(w(at + 2000n, at + 3000n)).toBeNull();
    expect(w(at + 2001n, at + 3000n)).toBe("receipt-time");
    expect(w(at - 3000n, at - 2000n)).toBeNull();
    expect(w(at - 3000n, at - 2001n)).toBe("receipt-time");
    // answered before sent (a clock that went back) is an empty window
    expect(w(at + 2001n, at - 2001n)).toBe("receipt-time");
  });

  it("the window at the edges of uint64: no wrap below 0, no wrap past 2^64 − 1", () => {
    const early = sign({ ...b, receivedAt: 0n });
    expect(errOf(() => snp07.receiptNames(early, sub(b, { sentAt: 1999n, answeredAt: 1999n })))).toBeNull();
    expect(errOf(() => snp07.receiptNames(early, sub(b, { sentAt: 2000n, answeredAt: 2000n })))).toBeNull();
    expect(errOf(() => snp07.receiptNames(early, sub(b, { sentAt: 2001n, answeredAt: 2001n })))).toBe("receipt-time");
    const late = sign({ ...b, receivedAt: U64 });
    expect(errOf(() => snp07.receiptNames(late, sub(b, { sentAt: U64 - 1n, answeredAt: U64 - 1n })))).toBeNull();
    expect(errOf(() => snp07.receiptNames(late, sub(b, { sentAt: U64 - 2001n, answeredAt: U64 - 2001n })))).toBe("receipt-time");
  });

  it("a replayed receipt — valid, but for another submission — never counts", () => {
    const vs = [version(b, 0n)];
    expect(errOf(() => snp07.answerCounts(r, vs, sub(b)))).toBeNull();
    expect(errOf(() => snp07.answerCounts(r, vs, sub(b, { token: Uint8Array.of(9) })))).toBe("receipt-other");
    expect(errOf(() => snp07.answerCounts(r, vs, sub(b, { sentAt: at + 60_000n, answeredAt: at + 60_100n })))).toBe("receipt-time");
  });
});

function varint(n: number): number[] {
  const out: number[] = [];
  while (n >= 0x80) {
    out.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  out.push(n);
  return out;
}

// ---------------------------------------------------------------------------------------------- block reports

describe("block reports: AuxPoW over the parent, backed claims, counting", () => {
  const BOTH = caseOf("reports", "withheld on both chains, signed by the submitter key: valid, names the miner").input;
  const ev = BOTH.event as NostrEvent;
  const vs: snp07.AnnouncedVersion[] = BOTH.versions.map((v: Any) => ({
    announcer: fixedHex(v.announcer, 32),
    service: v.service,
    id: v.id,
    createdAt: BigInt(v.created_at),
    groups: v.groups ?? [],
    receiptKeys: v.receipt_keys.map((k: string) => fixedHex(k, 32)),
  }));
  const MINER = sk(0x3141n);
  const content = () => JSON.parse(ev.content);
  const resign = (c: Any, tags = ev.tags) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags, content: typeof c === "string" ? c : JSON.stringify(c) }, MINER, new Uint8Array(32));

  it("the vector verifies; the aux evidence must be an AuxPoW over the report's own parent header", () => {
    expect(snp07.verifyBlockReport(ev, vs).claims.map((c) => c.claim)).toEqual(["withheld", "withheld"]);
    const noProof = content();
    delete noProof.aux[0].auxpow;
    expect(errOf(() => snp07.verifyBlockReport(resign(noProof), vs))).toBe("report");
    // a proof whose last 80 bytes (its parent header) are not the report's parent
    const stray = content();
    const proof = Buffer.from(stray.aux[0].auxpow, "base64");
    proof[proof.length - 1]! ^= 1;
    stray.aux[0].auxpow = proof.toString("base64");
    expect(errOf(() => snp07.verifyBlockReport(resign(stray), vs))).toBe("report");
    // a trailing byte after the parent header: not an AuxPoW
    const trailing = content();
    trailing.aux[0].auxpow = Buffer.concat([Buffer.from(trailing.aux[0].auxpow, "base64"), Buffer.of(0)]).toString("base64");
    expect(errOf(() => snp07.verifyBlockReport(resign(trailing), vs))).toBe("report");
  });

  it("claims: one per chain, on chains of the receipt, withheld or late only; a malformed claim tag", () => {
    const tags = (f: (t: string[][]) => string[][]) => errOf(() => snp07.verifyBlockReport(resign(ev.content, f(ev.tags.map((t) => [...t]))), vs));
    expect(tags((t) => t)).toBeNull();
    expect(tags((t) => t.filter((x) => x[0] !== "claim"))).toBe("report");
    expect(tags((t) => [...t, ["claim", t.find((x) => x[0] === "claim")![1]!, "late"]])).toBe("report");
    expect(tags((t) => t.map((x) => (x[0] === "claim" ? [x[0], x[1]!] : x)))).toBe("report"); // the old one-value form
    // a claim value this reader does not know is of a newer version: every claim unknown is claim-version (P3F3-9)
    expect(tags((t) => t.map((x) => (x[0] === "claim" ? [x[0], x[1]!, "Withheld"] : x)))).toBe("claim-version");
    expect(tags((t) => [...t, ["claim", "litecoin-regtest", "late"]])).toBe("report");
  });

  it("a claim the receipt does not back is refused before any signature is checked", () => {
    const c = ev.tags.find((x) => x[0] === "claim")![1]!;
    const late = ev.tags.map((t) => (t[0] === "claim" && t[1] === c ? ["claim", c, "late"] : t));
    // the honest receipt has every chain at tip + 1: late is backed
    expect(errOf(() => snp07.verifyBlockReport(resign(ev.content, late), vs))).toBeNull();
    // an event with a forged signature over an unbacked claim: ReportClaimError, the signature never looked at
    const refused = content();
    for (const x of refused.receipt.body.chains) x.reason = "coinbase-mismatch";
    const forged = { ...resign(refused), sig: "00".repeat(64) };
    let err: unknown;
    try {
      snp07.verifyBlockReport(forged, vs);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(snp07.ReportClaimError);
    expect(snp07.codeOf(err)).toBe("report");
    expect(snp07.errName(err)).toBe("report-claim");
  });

  it("late at the edges: height = tip_height + 1 only, never wrapping at 2^64 − 1", () => {
    const chain = (o: Partial<snp07.ChainResult>) => pb.ChainResult.create({ chain: "x", block: new Uint8Array(32), state: snp07.State.PENDING, ...o });
    const backsLate = (height: bigint, tipHeight: bigint) => {
      const b = body({ chains: [chain({ height, tipHeight })] });
      const r = sign(b);
      const t = snp07.newBlockReport(r, pb.ChainHeader.create({ chain: "x", header: new Uint8Array(80) }), [], { x: "late" }, 1);
      try {
        snp07.verifyBlockReport(signEvent(t, MINER), [version(b, 0n)]);
        return true;
      } catch (e) {
        return !(e instanceof snp07.ReportClaimError);
      }
    };
    expect(backsLate(121n, 120n)).toBe(true);
    expect(backsLate(120n, 120n)).toBe(false);
    expect(backsLate(122n, 120n)).toBe(false);
    expect(backsLate(0n, U64)).toBe(false);
    expect(backsLate(U64, U64 - 1n)).toBe(true);
  });

  it("content past 1 MiB is refused before it is parsed", () => {
    const big = `${ev.content.slice(0, -1)},"pad":"${"a".repeat(snp07.MAX_REPORT_CONTENT)}"}`;
    expect(errOf(() => snp07.verifyBlockReport(resign(big), vs))).toBe("report");
    // multi-byte characters count in bytes: 2^19 two-byte characters pass 1 MiB
    const wide = `${ev.content.slice(0, -1)},"pad":"${"é".repeat(snp07.MAX_REPORT_CONTENT / 2)}"}`;
    expect(errOf(() => snp07.verifyBlockReport(resign(wide), vs))).toBe("report");
  });

  it("counting: re-signed or replayed reports of one receipt count once per (receipt, chain, block)", () => {
    const r1 = snp07.verifyBlockReport(ev, vs);
    // withheld over accepted, delivered answers: "its node accepted the block" (handed on), never an accusation (P3F4-3), still once
    // per block
    expect(r1.claims.map((c) => [c.claim, c.state, c.delivered, snp07.standing(c)])).toEqual([
      ["withheld", snp07.State.ACCEPTED, true, "handed-on"],
      ["withheld", snp07.State.ACCEPTED, true, "handed-on"],
    ]);
    // the same event replayed and re-signed by anyone: one judged block per (announcer, chain, block)
    const j = snp07.judge([r1, r1, snp07.verifyBlockReport(resign(ev.content), vs)]);
    expect(j).toHaveLength(2);
    expect([snp07.against(j, r1.announcer), snp07.countStanding(j, r1.announcer, "handed-on")]).toEqual([0, 2]);
    expect([snp07.against(j, new Uint8Array(32)), snp07.countStanding(j, new Uint8Array(32), "handed-on")]).toEqual([0, 0]);
  });

  it("newBlockReport refuses no claim, an unknown claim, a claim on a chain outside the receipt; sorts claims by chain", () => {
    const rep = snp07.fromProtoJson(pb.BlockReport.def, ev.content) as unknown as snp07.BlockReportMsg;
    const mk = (claims: Any) => errOf(() => snp07.newBlockReport(rep.receipt!, rep.parent!, rep.aux, claims, 1));
    expect(mk({})).toBe("report");
    expect(mk({ "flokicoin-regtest": "lost" })).toBe("report");
    expect(mk({ "litecoin-regtest": "late" })).toBe("report");
    const t = snp07.newBlockReport(rep.receipt!, rep.parent!, rep.aux, new Map([["flokicoin-regtest", "late"], ["dogecoin-regtest", "withheld"]]), 1);
    expect(t.tags.filter((x) => x[0] === "claim").map((x) => x[1])).toEqual(["dogecoin-regtest", "flokicoin-regtest"]);
  });
});

// ---------------------------------------------------------------------------------------------- outputs

describe("outputs: segwit zero-value outputs and the subsidy floor", () => {
  const pay = Uint8Array.of(0x51);
  const fee = { ppm: 10_000, script: Uint8Array.of(0x52) };
  const honest = [
    { value: 990n, script: pay },
    { value: 10n, script: fee.script },
  ];
  const wc = concatBytes(snp07.WITNESS_COMMITMENT_PREFIX, new Uint8Array(32).fill(0x5c));
  const out = (extra: { value: bigint; script: Uint8Array }[], r: Partial<snp07.OutputRule> = {}) =>
    errOf(() => snp07.checkOutputs([...honest, ...extra], { payout: pay, fee, parent: false, ...r }));

  it("one witness commitment, zero-valued, on a segwit chain only; 37, 39 bytes or another tag are not one", () => {
    expect(out([{ value: 0n, script: wc }], { segwit: true })).toBeNull();
    expect(out([{ value: 0n, script: wc }])).toBe("zero-output");
    expect(out([{ value: 0n, script: wc }, { value: 0n, script: wc }], { segwit: true })).toBe("zero-output");
    expect(out([{ value: 0n, script: wc.subarray(0, 37) }], { segwit: true })).toBe("zero-output");
    expect(out([{ value: 0n, script: concatBytes(wc, Uint8Array.of(0)) }], { segwit: true })).toBe("zero-output");
    const tag = wc.slice();
    tag[5] ^= 1;
    expect(out([{ value: 0n, script: tag }], { segwit: true })).toBe("zero-output");
    expect(out([{ value: 0n, script: Uint8Array.of(0x6a) }], { segwit: true })).toBe("zero-output");
    // a non-zero third output stays extra-output, before the zero-output rule
    expect(out([{ value: 1n, script: wc }], { segwit: true })).toBe("payee");
  });

  it("the floor: V = floor passes, floor − 1 is under-claimed; at 2^64 − 1 without wrap", () => {
    expect(out([], { floor: 1000n })).toBeNull();
    expect(out([], { floor: 1001n })).toBe("under-claimed");
    expect(out([], { floor: 0n })).toBeNull();
    const f = snp07.feeOf(U64, fee.ppm);
    const top = [
      { value: U64 - f, script: pay },
      { value: f, script: fee.script },
    ];
    expect(errOf(() => snp07.checkOutputs(top, { payout: pay, fee, parent: false, floor: U64 }))).toBeNull();
    // a sum past 2^64 − 1 is value, never a sum that wrapped under the floor
    expect(errOf(() => snp07.checkOutputs([...top, { value: 1n, script: pay }], { payout: pay, fee, parent: false, floor: U64 }))).toBe("value");
  });

  it("check 4 reads the registry: the vectors' parent at its subsidy, the aux coinbase one below", () => {
    expect(caseOf("checks", "4: the parent coinbase worth its subsidy − 1: under-claimed").expect).toEqual({ check: 4, error: "under-claimed", version: null });
    expect(caseOf("checks", "4: a witness commitment on the aux chain (no segwit): zero-output").expect.error).toBe("zero-output");
  });
});

// ---------------------------------------------------------------------------------------------- client check 1 and 7

describe("client checks: the script-sig bound and the height on the viewed tip", () => {
  it("heightPush: CScript() << h — OP_0, OP_1…OP_16, else the minimal script number; none from 2^63 (P3F2-3)", () => {
    const hex = (h: bigint) => {
      const p = snp07.heightPush(h);
      return p === undefined ? undefined : Buffer.from(p).toString("hex");
    };
    expect(hex(0n)).toBe("00");
    expect(hex(1n)).toBe("51");
    expect(hex(16n)).toBe("60");
    expect(hex(17n)).toBe("0111");
    expect(hex(127n)).toBe("017f");
    expect(hex(128n)).toBe("028000"); // the top bit set: a 0x00 appended (a positive script number)
    expect(hex(255n)).toBe("02ff00");
    expect(hex(256n)).toBe("020001");
    expect(hex(0x7fffffn)).toBe("03ffff7f");
    expect(hex(0x800000n)).toBe("0400008000");
    expect(hex((1n << 63n) - 1n)).toBe("08ffffffffffffff7f");
    expect(hex(1n << 63n)).toBeUndefined();
    expect(hex(-1n)).toBeUndefined();
    expect(snp07.MAX_COINBASE_FREE).toBe(16);
  });

  it("the vectors' boundary: 16 free bytes pass, 17 are script-sig at check 1", () => {
    expect(caseOf("checks", "1: 16 bytes of the NSP's own in the first input's script: allowed").expect.error).toBeNull();
    expect(caseOf("checks", "1: 17 bytes of the NSP's own in the first input's script: script-sig").expect).toEqual({ check: 1, error: "script-sig", version: null });
  });

  it("TipTracker.nextHeight: the viewed tip's height + 1, nothing on another block or before a height is known", () => {
    const k = new snp07.TipTracker("flokicoin-regtest", "scrypt-aux");
    const blk = (n: number) => new Uint8Array(32).fill(n);
    expect(k.nextHeight("flokicoin-regtest", blk(1))).toBeUndefined();
    k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.CONNECTED, height: 119n, block: blk(2), prevBlock: blk(1) }), 0);
    expect(k.nextHeight("flokicoin-regtest", blk(2))).toBe(120n);
    expect(k.nextHeight("flokicoin-regtest", blk(1))).toBeUndefined();
    k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.DISCONNECTED, height: 119n, block: blk(2), prevBlock: blk(1) }), 1);
    expect(k.nextHeight("flokicoin-regtest", blk(1))).toBe(119n);
    // a disconnect at height 0 leaves no height to tell
    k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.DISCONNECTED, height: 0n, block: blk(1), prevBlock: blk(0) }), 2);
    expect(k.nextHeight("flokicoin-regtest", blk(0))).toBeUndefined();
  });

  it("TipTracker memory: KNOWN_BLOCKS per chain, the oldest forgotten first (a forgotten block is mineable)", () => {
    const k = new snp07.TipTracker("flokicoin-regtest", "scrypt-aux");
    const blk = (n: number) => {
      const b = new Uint8Array(32);
      new DataView(b.buffer).setUint32(0, n);
      return b;
    };
    for (let i = 1; i <= snp07.KNOWN_BLOCKS; i++)
      k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.CONNECTED, height: BigInt(i), block: blk(i), prevBlock: blk(i - 1) }), i);
    // 1025 blocks learned (0…1024): block 0 already forgotten, block 1 the oldest kept
    expect(k.mineable("flokicoin-regtest", blk(0))).toBe(true);
    expect(k.mineable("flokicoin-regtest", blk(1))).toBe(false);
    expect(k.mineable("flokicoin-regtest", blk(snp07.KNOWN_BLOCKS))).toBe(true); // the tip
    // a chain the registry lacks takes no memory
    k.apply(pb.ChainEvent.create({ chain: "newcoin-regtest", kind: snp07.EventKind.CONNECTED, height: 1n, block: blk(1), prevBlock: blk(0) }), 0);
    expect(k.mineable("newcoin-regtest", blk(0))).toBe(true);
  });

  it("TipTracker checks a tip's header lazily: an unconfirmable tip reopens only after 10 s", () => {
    const k = new snp07.TipTracker("flokicoin-regtest", "scrypt-aux");
    k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.CONNECTED, height: 5n, block: new Uint8Array(32).fill(7), prevBlock: new Uint8Array(32), header: new Uint8Array(80) }), 0);
    expect(k.needsReopen(snp07.UNCONFIRMED_REOPEN_MS - 1)).toBe(false);
    expect(k.needsReopen(snp07.UNCONFIRMED_REOPEN_MS)).toBe(true);
    expect(k.needsReopen(snp07.UNCONFIRMED_REOPEN_MS + 1)).toBe(true); // the verdict is kept
  });
});

// ---------------------------------------------------------------------------------------------- decode bounds

describe("decode bounds: 255 aux entries, 32 features, 255 omitted, 255 chains per stream", () => {
  const full = (f: Partial<snp07.Full>, id = "tpl-x") => pb.Template.create({ id: new TextEncoder().encode(id), token: Uint8Array.of(1), body: { case: "full", value: pb.Full.create(f) } });
  const refs = (n: number) => Array.from({ length: n }, (_, i) => pb.AuxEntry.create({ entry: { case: "ref", value: pb.AuxRef.create({ chain: `c${i}` }) } }));
  const first = (m: snp07.TemplateMsg) => errOf(() => new snp07.Stream().apply(m));

  it("counted before any entry is decoded: 255 reach the entries, 256 are too-many", () => {
    expect(first(full({ aux: refs(255) }))).not.toBe("too-many");
    expect(first(full({ aux: refs(256) }))).toBe("too-many");
    expect(first(full({ features: Array.from({ length: 32 }, (_, i) => `snp07.f${i}`) }))).not.toBe("too-many");
    expect(first(full({ features: Array.from({ length: 33 }, (_, i) => `snp07.f${i}`) }))).toBe("too-many");
    const om = (n: number) => Array.from({ length: n }, (_, i) => pb.Omitted.create({ chain: `c${i}`, code: "degraded", reason: "node-down" }));
    expect(first(full({ omitted: om(255) }))).not.toBe("too-many");
    expect(first(full({ omitted: om(256) }))).toBe("too-many");
    expect(snp07.reopens(new snp07.Snp07Error("too-many"))).toBe(false);
  });

  it("an AuxDelta's upsert + removed past 255 is too-many; a stream past 255 chains is stream-chains (reopen)", () => {
    const honest = vector("snp07.json").decode[0].input.messages[0] as string;
    const s = new snp07.Stream();
    const t = s.apply(pb.Template.decode(fromHex(honest)));
    const delta = (removed: number) =>
      pb.Template.create({ id: Uint8Array.of(9), token: Uint8Array.of(1), body: { case: "auxDelta", value: pb.AuxDelta.create({ baseId: t.id, tree: pb.AuxTree.create({ ...t.tree }), removed: Array.from({ length: removed }, (_, i) => `c${i}`) }) } });
    expect(errOf(() => s.apply(delta(256)))).toBe("too-many");
    // 255 reach the entries: the first unknown removal is delta-chain, not a bound
    s.apply(pb.Template.decode(fromHex(honest)));
    expect(errOf(() => s.apply(delta(255)))).toBe("delta-chain");

    // 255 chains written over a stream pass; the 256th is stream-chains, a delivery error
    const enc = new snp07.Encoder();
    const st = new snp07.Stream();
    const base = t.aux[0]!;
    const many = (from: number, n: number, id: string) => ({
      ...t,
      id: new TextEncoder().encode(id),
      aux: Array.from({ length: n }, (_, j) => ({ ...base, chain: `x${from + j}` })),
    });
    expect(errOf(() => st.apply(enc.full(many(0, 200, "a"))))).toBeNull();
    expect(errOf(() => st.apply(enc.full(many(200, 55, "b"))))).toBeNull();
    expect(errOf(() => st.apply(enc.full(many(0, 255, "c"))))).toBeNull(); // the same 255 again: no new chain
    let e: unknown;
    try {
      st.apply(enc.full(many(255, 1, "d")));
    } catch (x) {
      e = x;
    }
    expect(snp07.errName(e)).toBe("stream-chains");
    expect(snp07.reopens(e)).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------- negotiation

describe("feature names and the account unknowns", () => {
  it("the grammar: snpNN.<a-z>[a-z0-9-]{0,31}, ASCII only, case-sensitive", () => {
    const ok = ["snp07.a", "snp00.z9-", `snp07.${"a".repeat(32)}`, "snp99.client-tree"];
    const bad = [
      "",
      "snp07.",
      "snp7.a",
      "snp007.a",
      "SNP07.a",
      "snp07.A",
      "snp07.1a",
      "snp07.-a",
      "snp07.a_b",
      "snp07.a.b",
      `snp07.${"a".repeat(33)}`,
      "snp07.a ",
      "snp07.а", // Cyrillic a
      "snp０7.a", // a full-width digit
      "snp07.a\u0000",
      "snp07.ǅ",
    ];
    for (const s of ok) expect(snp07.featureName(s), s).toBe(true);
    for (const s of bad) expect(snp07.featureName(s), JSON.stringify(s)).toBe(false);
  });

  it("parseFeatures: ASCII spaces and tabs trimmed only, a repeat once, only the first 32 raw elements read (P3F3-9)", () => {
    expect(snp07.parseFeatures("")).toEqual([]);
    expect(snp07.parseFeatures(" \tsnp07.a\t ,snp07.a,\nsnp07.b,snp07.c\r, snp07.d")).toEqual(["snp07.a"]);
    const names = Array.from({ length: 40 }, (_, i) => `snp07.f${i}`);
    expect(snp07.parseFeatures(names.join(","))).toEqual(names.slice(0, 32));
    // repeats and malformed names use up the 32 too: the header reads as the signed list does (P3F3-9)
    expect(snp07.parseFeatures([...Array(50).fill("bad"), ...Array(50).fill("snp07.a"), ...names].join(","))).toEqual([]);
    expect(snp07.parseFeatures([...Array(31).fill("snp07.a"), ...names].join(","))).toEqual(["snp07.a", names[0]]);
    expect(snp07.parseFeatures([...Array(31).fill(""), ...names].join(","))).toEqual([names[0]]);
  });

  it("entitlement, credit source, held reason, credit reasons, block reasons", () => {
    expect(snp07.entitlementReaction(pb.AccountInfo.decode(Uint8Array.of(0x4a, 0)))).toBe("needs-newer-client"); // field 9
    expect(snp07.entitlementReaction(pb.AccountInfo.create())).toBe("needs-newer-client");
    expect(snp07.entitlementReaction(pb.AccountInfo.decode(Uint8Array.of(0x2a, 0)))).toBe("accept"); // fee_only
    expect(snp07.creditSourceReaction(pb.CreditEntry.decode(Uint8Array.of(0x42, 0)))).toBe("show-unknown-not-paid");
    for (const r of [0, 4, 6, -1]) expect(snp07.heldReasonReaction(r), String(r)).toBe("show-unknown-not-paid");
    for (const r of [1, 2, 3, 5]) expect(snp07.heldReasonReaction(r), String(r)).toBe("accept"); // 5: OVERPAID (P3R2-MON-05)
    expect(snp07.creditReasonReaction("own", false)).toBe("accept");
    expect(snp07.creditReasonReaction("own", true)).toBe("display-only");
    expect(snp07.creditReasonReaction("Outage", false)).toBe("display-only");
    expect(snp07.blockReasonReaction("")).toBe("accept");
    expect(snp07.blockReasonReaction("untracked")).toBe("accept");
    expect(snp07.blockReasonReaction("bad-txns-inputs-missingorspent")).toBe("show-unknown");
    expect(snp07.blockReasonReaction("__proto__")).toBe("show-unknown");
  });
});

// ---------------------------------------------------------------------------------------------- refusals

describe("refusal reactions per method", () => {
  it("the request class: final for this request, never a resubmit", () => {
    for (const c of ["block-malformed", "coinbase-mismatch", "target-not-met", "block-unknown", "block-expired", "refused-request"]) {
      expect(snp07.classOf(c), c).toBe("request");
      expect(snp07.reactionOf("SubmitBlock", c), c).toEqual({ class: "request", resubmit: false, retryAfter: 0n });
    }
    expect(snp07.downgrade("refused-request", [])).toBe("refused-request");
    expect(new snp07.Refusal("refused-request", "x").grpcCode()).toBe(snp07.GrpcCode.FAILED_PRECONDITION);
  });

  it("retry_after: malformed, negative or past 2^64 − 1 reads as 1; capped at 60 on WorkStream and for draining", () => {
    const ra = (method: string, code: string, v?: string) => snp07.reactionOf(method, code, v === undefined ? {} : { retry_after: v }).retryAfter;
    expect(ra("ChainInfo", "rate-limited")).toBe(1n);
    for (const v of ["", "abc", "-1", "+5", " 5", "5 ", "1e3", "0x10", "18446744073709551616"]) expect(ra("ChainInfo", "rate-limited", v), JSON.stringify(v)).toBe(1n);
    expect(ra("ChainInfo", "rate-limited", "18446744073709551615")).toBe(U64);
    expect(ra("ChainInfo", "rate-limited", "0")).toBe(0n);
    expect(ra("WorkStream", "rate-limited", "60")).toBe(60n);
    expect(ra("WorkStream", "rate-limited", "61")).toBe(60n);
    expect(ra("ChainInfo", "draining", "61")).toBe(60n);
    expect(ra(snp07.METHODS.WorkStream, "rate-limited", "300")).toBe(60n); // the full method name
    // __proto__ metadata is data, not a prototype
    expect(snp07.reactionOf("ChainInfo", "rate-limited", JSON.parse('{"__proto__":{"retry_after":"7"}}')).retryAfter).toBe(1n);
  });

  it("SubmitBlock: a fault, template-unknown and an unknown code resubmit, retry_after ignored", () => {
    expect(snp07.reactionOf("SubmitBlock", "rate-limited", { retry_after: "30" })).toEqual({ class: "fault", resubmit: true, retryAfter: 0n });
    expect(snp07.reactionOf("SubmitBlock", "template-unknown")).toEqual({ class: "fault", resubmit: true, retryAfter: 0n });
    expect(snp07.reactionOf("SubmitBlock", "quota-moved")).toEqual({ class: "fault", resubmit: true, retryAfter: 0n });
    expect(snp07.reactionOf("WorkStream", "quota-moved")).toEqual({ class: "fault", resubmit: false, retryAfter: 0n });
  });
});

// ---------------------------------------------------------------------------------------------- access

describe("order fit with a pending next, adjustment deltas, a payment that fits nothing", () => {
  const DAY = 86_400n;
  const o = { now: 1_000_000n, capSeconds: 31n * DAY, paidUntil: 1_000_000n + DAY, expected: 0n, priceMsat: 1000n, minHours: 1n, msat: 1000n, version: "v2", next: "v3" };

  it("next-pending while next.from > now, ±1 s; paying at the next's own version fits; the cap check comes first", () => {
    expect(snp07.orderFit({ ...o, nextFrom: o.now + 1n })).toEqual({ kind: "next-pending", paid: 0n, hours: 0n, renewFrom: o.now + 1n });
    expect(snp07.orderFit({ ...o, nextFrom: o.now }).kind).toBe("pay");
    expect(snp07.orderFit({ ...o, nextFrom: o.now + 1n, version: "v3" }).kind).toBe("pay");
    expect(snp07.orderFit({ ...o, nextFrom: o.now + 1n, next: "" }).kind).toBe("pay");
    expect(snp07.orderFit({ ...o, nextFrom: o.now + 1n, capSeconds: 0n }).kind).toBe("cap-unknown");
    expect(() => snp07.orderFit({ ...o, nextFrom: U64 + 1n })).toThrow(RangeError);
  });

  it("deltaFits: seconds = paid_until − previous exactly, within int64; a decrease negative, a transfer non-zero; no other reason (P3R2-AUD-07)", () => {
    const I63 = (1n << 63n) - 1n;
    expect(snp07.deltaFits(100n, 50n, 50n, "transfer")).toBe(true);
    expect(snp07.deltaFits(100n, 50n, 49n, "transfer")).toBe(false);
    expect(snp07.deltaFits(100n, 50n, 50n, "decrease")).toBe(false);
    expect(snp07.deltaFits(50n, 100n, -50n, "decrease")).toBe(true);
    expect(snp07.deltaFits(50n, 50n, 0n, "transfer")).toBe(false);
    for (const reason of ["", "outage", "Decrease", "decrease ", "refund"]) expect(snp07.deltaFits(100n, 50n, 50n, reason), JSON.stringify(reason)).toBe(false);
    expect(snp07.deltaFits(I63, 0n, I63, "transfer")).toBe(true);
    expect(snp07.deltaFits(I63 + 1n, 0n, I63 + 1n, "transfer")).toBe(false); // past int64
    expect(snp07.deltaFits(0n, I63 + 1n, -(I63 + 1n), "decrease")).toBe(true);
    expect(snp07.deltaFits(0n, I63 + 2n, -(I63 + 2n), "decrease")).toBe(false);
    expect(snp07.deltaFits(U64, 0n, U64, "transfer")).toBe(false);
  });

  it("adjustmentBytes refuses a body whose seconds do not match, and the sint64 wire form round-trips negative seconds", () => {
    const mk = (paidUntil: bigint, previousPaidUntil: bigint, seconds: bigint, reason = "decrease") =>
      pb.AdjustmentBody.create({ adjustId: "a", key: new Uint8Array(32), group: "g", entitlement: { case: "prepaid", value: pb.Prepaid.create({ announcement: "v", paidUntil }) }, creditSeq: 1n, reason, previousPaidUntil, seconds });
    expect(errOf(() => snp07.adjustmentBytes(mk(1000n, 4600n, -3600n)))).toBeNull();
    expect(errOf(() => snp07.adjustmentBytes(mk(1000n, 4600n, -3599n)))).toBe("adjust-body");
    expect(errOf(() => snp07.adjustmentBytes(mk(1000n, 0n, 0n)))).toBe("adjust-body"); // a decrease without its previous
    const back = pb.AdjustmentBody.decode(snp07.adjustmentBytes(mk(1000n, 4600n, -3600n)));
    expect([back.previousPaidUntil, back.seconds]).toEqual([4600n, -3600n]);
  });

  it("the cap reached: the payment held whole at its own msat, the carry untouched", () => {
    const book: snp07.Book = { versions: [{ id: "v1", createdAt: 1n, effectiveAt: 1n, hourly: true, priceMsat: 3600n, minHours: 1n }] };
    const cap = 31n * DAY;
    const acc = { entitlement: { announcement: "v1", paidUntil: 1000n + cap }, creditSeq: 1n, carry: 77n, zaps: [], graceUsed: {} };
    const r = snp07.credit(acc, { order: ANY_ORDER, hash: new Uint8Array(32), msat: 5000n, settledAt: 1000n, version: "v1" }, book, 1000n, cap);
    expect(r.credited).toBe(false);
    expect(r.held).toMatchObject({ msat: 5000n, whole: true, capSeconds: cap });
    expect(r.account.carry).toBe(77n);
    // 1 s under the cap: credited 1 s, the rest held (not whole), carry the remainder
    const r2 = snp07.credit({ ...acc, entitlement: { announcement: "v1", paidUntil: 999n + cap } }, { order: ANY_ORDER, hash: new Uint8Array(32), msat: 5000n, settledAt: 1000n, version: "v1" }, book, 1000n, cap);
    expect([r2.credited, r2.seconds, r2.held?.whole]).toEqual([true, 1n, false]);
  });
});

describe("V1-XFER transfer request", () => {
  it("round-trips, binds the new key and windows created_at", () => {
    const oldK = sk(0x51n), newK = sk(0x52n);
    const to = getPublicKey(newK);
    const ann = "50db6ced48946673cea8802d704fe3bf1e84e8e20ff9789e4af24d7a8298b47d";
    const ev = signEvent(snp07.newTransferRequestEvent(to, ann, 1_800_000_000), oldK);
    const r = snp07.verifyTransferRequest(ev, ann, 1_800_000_000);
    expect([r.from, r.to, r.id]).toEqual([getPublicKey(oldK), to, ev.id]);
    expect(() => snp07.verifyTransferRequest(ev, ann, 1_800_000_000 + snp07.TRANSFER_MAX_AGE + 1)).toThrow(/transfer request created_at/);
    const swapped = signEvent({ ...ev, tags: ev.tags.map((t) => (t[0] === "p" ? ["p", getPublicKey(oldK)] : t)) }, oldK);
    expect(() => snp07.verifyTransferRequest(swapped, ann, 1_800_000_000)).toThrow();
  });
  it("a transfer body needs a counterpart other than its own key", () => {
    const key = new Uint8Array(32).fill(1);
    const mk = (reason: string, counterpart: Uint8Array) =>
      pb.AdjustmentBody.create({ adjustId: "a", key, group: "g", entitlement: { case: "prepaid", value: pb.Prepaid.create({ announcement: "x", paidUntil: 5n }) },
        creditSeq: 9n, reason, previousPaidUntil: 10n, seconds: -5n, counterpart });
    expect(() => snp07.adjustmentBytes(mk("transfer", new Uint8Array(32).fill(2)))).not.toThrow();
    expect(() => snp07.adjustmentBytes(mk("transfer", key))).toThrow();
    expect(() => snp07.adjustmentBytes(mk("transfer", new Uint8Array()))).toThrow();
    expect(() => snp07.adjustmentBytes(mk("decrease", new Uint8Array(32).fill(2)))).toThrow();
  });
});
