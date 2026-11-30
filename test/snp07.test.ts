// SNP-07 v1 Template Service: every vector of snp07.json through the source (the CLI test runs the built package),
// then the JS-specific attacks (bigint precision, Uint8Array aliasing, signature malleability, JSON duplicate keys),
// the canonical protobuf re-sort (D7-1) and property tests.
import { schnorr } from "@noble/curves/secp256k1.js";
import fc from "fast-check";
import { bytesEqual, concatBytes, fromHex, sha256Bytes, toHex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { SK, sk, vector } from "./helpers.js";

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
const fixedHex = (s: string, n: number) => {
  const out = new Uint8Array(n);
  out.set(fromHex(s).subarray(0, n));
  return out;
};

function template(j: Any): snp07.Template {
  return {
    id: fromHex(j.id),
    token: fromHex(j.token),
    announcement: j.announcement,
    chain: j.chain,
    handle: fromHex(j.handle),
    height: BigInt(j.height),
    version: j.version | 0,
    prevBlock: fixedHex(j.prev_block, 32),
    time: j.time,
    bits: j.bits,
    versionMask: j.version_mask,
    clean: j.clean,
    coinbaseHead: fromHex(j.coinbase_head),
    coinbaseMiddle: fromHex(j.coinbase_middle),
    coinbaseTail: fromHex(j.coinbase_tail),
    extranonceSize: j.extranonce_size,
    coinbaseBranch: (j.coinbase_branch ?? []).map(fromHex),
    tree: { treeSize: j.tree.tree_size, merkleNonce: j.tree.merkle_nonce, slot: j.tree.slot, auxBranch: (j.tree.aux_branch ?? []).map(fromHex) },
    aux: (j.aux ?? []).map((a: Any) => ({
      chain: a.chain,
      scheme: a.scheme,
      slot: a.slot,
      height: BigInt(a.height),
      header: fixedHex(a.header, 80),
      coinbase: fromHex(a.coinbase),
      coinbaseBranch: (a.coinbase_branch ?? []).map(fromHex),
      handle: fromHex(a.handle),
    })),
    omitted: (j.omitted ?? []).map((o: Any) => ({ chain: o.chain, code: o.code, reason: o.reason, since: BigInt(o.since) })),
    features: j.features ?? [],
  };
}

function versionTerms(j: Any): snp07.VersionTerms {
  return { id: j.id, parent: j.parent, aux: j.aux ?? [], fees: new Map(Object.entries(j.fees ?? {}).map(([c, f]: [string, Any]) => [c, { ppm: f.ppm, script: fromHex(f.script) }])) };
}

function terms(j: Any): snp07.Terms {
  const auto = new Map((j.auto_accept ?? []).map((a: Any) => [a.id, versionTerms(a)]));
  const tips = j.tips ?? {};
  return {
    accepted: versionTerms(j.accepted),
    autoAccept: (id) => auto.get(id) as snp07.VersionTerms | undefined,
    payouts: new Map(Object.entries(j.payouts ?? {}).map(([c, s]) => [c, fromHex(s as string)])),
    tips: {
      mineable: (chain, prev) => !tips[chain] || toHex(prev) === tips[chain].tip || !(tips[chain].known ?? []).includes(toHex(prev)),
      nextHeight: (chain, prev) => (tips[chain]?.height !== undefined && toHex(prev) === tips[chain].tip ? BigInt(tips[chain].height) + 1n : undefined),
    },
  };
}

const withUnknown = <T extends { $unknown?: Uint8Array }>(m: T, hex?: string): T => {
  if (hex) m.$unknown = fromHex(hex);
  return m;
};

function receipt(j: Any): snp07.SubmitReceipt {
  return pb.SubmitReceipt.create({
    body: withUnknown(pb.ReceiptBody.create({
      instanceId: j.instance_id,
      receiptPubkey: fromHex(j.receipt_pubkey),
      announcer: fromHex(j.announcer),
      group: j.group,
      submitter: fromHex(j.submitter),
      templateId: fromHex(j.template_id),
      tokenDigest: fromHex(j.token_digest),
      receivedAt: BigInt(j.received_at),
      chains: (j.chains ?? []).map((c: Any) =>
        withUnknown(pb.ChainResult.create({ chain: c.chain, block: fromHex(c.block), height: BigInt(c.height), state: c.state, reason: c.reason, delivered: c.delivered, tipHeight: BigInt(c.tip_height) }), c.unknown),
      ),
      journalSeq: BigInt(j.journal_seq),
      templateDigest: fromHex(j.template_digest ?? ""),
      submissionDigest: fromHex(j.submission_digest ?? ""),
    }), j.unknown),
    sig: fromHex(j.sig),
  });
}
function statusReceipt(j: Any): snp07.StatusReceipt {
  return pb.StatusReceipt.create({
    body: withUnknown(pb.StatusBody.create({
      receiptPubkey: fromHex(j.receipt_pubkey), announcer: fromHex(j.announcer), group: j.group, submitter: fromHex(j.submitter),
      chain: j.chain, block: fromHex(j.block), height: BigInt(j.height), state: j.state, reason: j.reason, recordedAt: BigInt(j.recorded_at),
    }), j.unknown),
    sig: fromHex(j.sig),
    tag: j.tag ?? "",
  });
}
const versions = (js: Any[]): snp07.AnnouncedVersion[] =>
  (js ?? []).map((v) => ({ announcer: fixedHex(v.announcer, 32), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map((k: string) => fixedHex(k, 32)) }));
const submitted = (s: Any): snp07.Submitted => ({
  receiptPubkey: fixedHex(s.receipt_pubkey ?? "", 32),
  submitter: fixedHex(s.submitter, 32),
  announcer: fixedHex(s.announcer, 32),
  group: s.group,
  templateId: fromHex(s.template_id),
  templateDigest: fixedHex(s.template_digest ?? "", 32),
  submissionDigest: fixedHex(s.submission_digest ?? "", 32),
  token: fromHex(s.token),
  blocks: s.blocks.map((b: Any) => ({ chain: b.chain, block: fixedHex(b.block, 32), height: BigInt(b.height ?? 0), reason: b.reason ?? "" })),
  refusal: s.refusal ?? "",
  sentAt: BigInt(s.sent_at),
  answeredAt: BigInt(s.answered_at),
});
/** A State value's protobuf name. */
const stateName = (n: number) => {
  const e = Object.entries(snp07.State).find(([, v]) => v === n);
  return e ? `STATE_${e[0]}` : String(n);
};

/** A report's outcome as the vectors state it. */
function reportOutcome(ev: NostrEvent, vs: snp07.AnnouncedVersion[], view?: snp07.MainChainView): [Any, snp07.VerifiedReport | undefined] {
  try {
    const r = snp07.verifyBlockReport(ev, vs);
    return [
      {
        valid: true,
        why: null,
        claim_backed: true,
        // each claim with the receipt's answer for its chain, whether the later receipt still holds it, and its standing
        // under the reader's chain view (P3F4-3, P3F5-2/3)
        claims: r.claims.map((c) => ({ chain: c.chain, block: toHex(c.block), claim: c.claim, state: stateName(c.state), delivered: c.delivered, still_held: c.stillHeld, standing: snp07.standing(c, view), text: snp07.standingText(c, snp07.standing(c, view)) })),
        unknown_claims: r.unknown.map((c) => ({ chain: c.chain, block: toHex(c.block), claim: c.claim })),
        receipt_digest: toHex(r.receiptDigest),
        author_is_submitter: r.authorIsSubmitter,
        unknown_version: false,
      },
      r,
    ];
  } catch (e) {
    expect(e).toBeInstanceOf(snp07.ReportError);
    return [
      { valid: false, why: snp07.errName(e), claim_backed: !(e instanceof snp07.ReportClaimError), claims: null, unknown_claims: null, receipt_digest: null, author_is_submitter: null, unknown_version: snp07.isUnknownVersion(e) },
      undefined,
    ];
  }
}

const errOf = (f: () => unknown) => {
  try {
    f();
    return null;
  } catch (e) {
    return snp07.errName(e);
  }
};

// ---------------------------------------------------------------------------------------------- vectors (source)

const REPORT_BOTH = "withheld on both chains, signed by the submitter key: valid, names the miner";

describe("snp07 vectors through the source", () => {
  it("checks: every case's check, error and version", () => {
    for (const c of V.checks) {
      let got: Any;
      try {
        got = { check: null, error: null, version: snp07.check(template(c.input.template), terms(c.input.terms)).id };
      } catch (e) {
        got = { check: snp07.checkOf(e), error: snp07.errName(e), version: null };
      }
      expect(got, c.case).toEqual(c.expect);
    }
  });

  it("outputs and fee_of", () => {
    for (const c of V.outputs) {
      const outs = c.input.outputs.map((o: Any) => ({ value: BigInt(o.value), script: fromHex(o.script) }));
      const rule = { payout: fromHex(c.input.payout), fee: { ppm: c.input.fee.ppm, script: fromHex(c.input.fee.script) }, parent: c.input.parent, segwit: c.input.segwit, floor: BigInt(c.input.floor) };
      expect(errOf(() => snp07.checkOutputs(outs, rule)), c.case).toBe(c.expect.error);
    }
    for (const c of V.fee_of) expect(snp07.feeOf(BigInt(c.input.value), c.input.ppm).toString(), c.case).toBe(c.expect.fee);
  });

  it("can_move and proven (H5-EV-1)", () => {
    for (const c of V.can_move) expect(snp07.canMove(c.input.from, c.input.to), c.case).toBe(c.expect.allowed);
    for (const c of V.proven) {
      const p = snp07.proven(c.input.verdicts.map((v: Any) => ({ state: v.state, reason: v.reason, at: BigInt(v.at) })));
      expect({ ...p, at: p.at.toString() }, c.case).toEqual(c.expect);
    }
  });

  it("block_rows: a RowError's code, index and, for the claim, the proven state", () => {
    for (const c of V.block_rows) {
      const j = c.input.row;
      const row: snp07.BlockRow = {
        chain: j.chain, block: fixedHex(j.block, 32), height: BigInt(j.height), announcer: fixedHex(j.announcer, 32), group: j.group,
        submitter: fixedHex(j.submitter, 32), submissionDigest: fixedHex(j.submission_digest, 32), claimSigned: j.claim_signed,
        claimState: j.claim_state, claimReason: j.claim_reason,
        receipts: (j.receipts ?? []).map((x: Any) => ({ submit: x.submit ? receipt(x.submit) : undefined, status: x.status ? statusReceipt(x.status) : undefined })),
      };
      try {
        const p = snp07.verifyBlockRow(row, versions(c.input.versions), BigInt(c.input.exported_at));
        expect(c.expect.error, c.case).toBeNull();
        expect({ ...p, at: p.at.toString() }, c.case).toEqual(c.expect.proven);
      } catch (e) {
        expect(e, c.case).toBeInstanceOf(snp07.RowError);
        const re = e as snp07.RowError;
        expect([snp07.errName(re), re.index], c.case).toEqual([c.expect.error, c.expect.index]);
        if (re.index < 0) expect({ ...re.proven!, at: re.proven!.at.toString() }, c.case).toEqual(c.expect.proven);
        else expect(re.proven, c.case).toBeUndefined();
      }
    }
  });

  it("jcs: the canonical text, SHA-256(tag ‖ canonical), jcs-number, a text that is no JSON (H5S5F1)", () => {
    for (const c of V.jcs) {
      let canonical: string;
      try {
        canonical = snp07.jcs(c.input.json);
      } catch (e) {
        const code = snp07.errName(e);
        expect(code === "other" ? "jcs-json" : code, c.case).toBe(c.expect.error);
        if (code === "other") expect(e, c.case).toBeInstanceOf(SyntaxError);
        continue;
      }
      expect(c.expect.error, c.case).toBeNull();
      expect(canonical, c.case).toBe(c.expect.canonical);
      expect(toHex(sha256Bytes(new TextEncoder().encode(c.input.tag + canonical))), c.case).toBe(c.expect.digest);
    }
  });

  it("jcs: strict JSON, last duplicate wins, lone surrogates as U+FFFD, -0, numbers checked after the syntax", () => {
    const bad = (t: string) => expect(() => snp07.jcs(t), t).toThrow(SyntaxError);
    for (const t of ["", "01", "[1,]", '{"a":1,}', "1 x", "{} {}", '"\u0001"', '"\\x"', '"\\u12"', "tru", "-", "+1", ".5", "[1.]", '{"x":1.5,'])
      bad(t);
    expect(snp07.jcs('{"a":1,"a":2}')).toBe('{"a":2}');
    expect(snp07.jcs('"\\ud83d"')).toBe('"\uFFFD"');
    expect(snp07.jcs('"\\ud83d\\ud83d\\ude00"')).toBe('"\uFFFD😀"');
    expect(snp07.jcs("-0")).toBe("0");
    expect(snp07.jcs(" [ ] ")).toBe("[]");
    expect(snp07.jcs('"\\u007f\\u001f"')).toBe('"\u007f\\u001f"');
    for (const t of ["-9007199254740993", "1E3", "1e-0", "0.0", "123456789012345678901234567890"])
      expect(snp07.errName((() => { try { snp07.jcs(t); } catch (e) { return e; } })()), t).toBe("jcs-number");
    // Deeper than the bound: a SyntaxError, never a stack overflow.
    bad("[".repeat(10002) + "]".repeat(10002));
    expect(snp07.jcs("[".repeat(1000) + "]".repeat(1000))).toBe("[".repeat(1000) + "]".repeat(1000));
  });

  it("proven / verifyBlockRow: times saturate at 2^64 − 1; firstReceived (H5S5F1)", () => {
    const M = (1n << 64n) - 1n;
    const p = snp07.proven([{ state: snp07.State.ACCEPTED, reason: "", at: M - 100n }, { state: snp07.State.PENDING, reason: "", at: M - 2000n }]);
    expect([p.conflicts, p.ignored]).toEqual([[], [1]]);
    const q = snp07.proven([{ state: snp07.State.ACCEPTED, reason: "", at: M - 3000n }, { state: snp07.State.PENDING, reason: "", at: M }]);
    expect(q.conflicts).toEqual([{ index: 1, from: snp07.State.ACCEPTED, to: snp07.State.PENDING }]);
    const sub = (at: bigint) => ({ submit: pb.SubmitReceipt.create({ body: pb.ReceiptBody.create({ receivedAt: at }) }) });
    const st = { status: pb.StatusReceipt.create({ body: pb.StatusBody.create({ recordedAt: 1n }) }) };
    expect(snp07.firstReceived([])).toBeUndefined();
    expect(snp07.firstReceived([st])).toBeUndefined();
    expect(snp07.firstReceived([st, sub(9n), sub(4n), sub(7n)])).toBe(4n);
    expect(snp07.firstReceived([sub(0n)])).toBe(0n);
  });

  it("verifyBlockRow: a row naming no announcer verifies no receipt (receipt-key at the first; none: the claim)", () => {
    const z = new Uint8Array(32);
    const row: snp07.BlockRow = { chain: "flc", block: z, height: 1n, announcer: z, group: "g", submitter: z, submissionDigest: z, receipts: [{}], claimSigned: false, claimState: 0, claimReason: "" };
    try {
      snp07.verifyBlockRow(row, [], 0n);
      expect.unreachable();
    } catch (e) {
      expect([snp07.errName(e), (e as snp07.RowError).index]).toEqual(["receipt-key", 0]);
    }
    expect(snp07.verifyBlockRow({ ...row, receipts: [] }, [], 0n).signed).toBe(false);
  });

  it("receipts: canonical encoding, digest, validity, naming", () => {
    for (const c of V.receipts) {
      const r = receipt(c.input.receipt);
      const sub = submitted(c.input.submitted);
      let canonical: string | null = null;
      let digest: string | null = null;
      try {
        canonical = toHex(snp07.receiptBytes(r.body));
        digest = toHex(snp07.receiptDigest(r.body));
      } catch (e) {
        expect(snp07.errName(e)).toBe("receipt-shape");
      }
      const got = { canonical, digest, valid: errOf(() => snp07.verifyReceipt(r, versions(c.input.versions))), names: errOf(() => snp07.receiptNames(r, sub)) };
      expect(got, c.case).toEqual(c.expect);
    }
  });

  it("reports, adjustments, order fit, zaps, refusals", () => {
    for (const c of V.reports) {
      const vs = versions(c.input.versions);
      // the reader's main-chain view: a block not listed is unknown
      const lv = new Map<string, snp07.Landed>((c.input.chain_view ?? []).map((l: Any) => [`${l.chain}/${l.block}`, l.landed]));
      const view = (chain: string, block: Uint8Array) => lv.get(`${chain}/${toHex(block)}`) ?? "unknown";
      if (!c.input.events) {
        expect(reportOutcome(c.input.event, vs, view)[0], c.case).toEqual(c.expect);
        continue;
      }
      const reps: snp07.VerifiedReport[] = [];
      const valid = c.input.events.map((ev: NostrEvent) => {
        const r = reportOutcome(ev, vs, view)[1];
        if (r) reps.push(r);
        return r !== undefined;
      });
      const j = snp07.judge(reps, view); // pure: re-run whenever the view changes (P3F6-3)
      expect(snp07.judge([...reps].reverse(), view), c.case).toEqual(j); // order-free
      const an = fixedHex(c.input.against, 32);
      const n = (st: snp07.Standing) => snp07.countStanding(j, an, st);
      const blocks = j.map((b) => ({ announcer: toHex(b.announcer), chain: b.claim.chain, block: toHex(b.claim.block), claim: b.claim.claim, receipt_digest: toHex(b.receiptDigest), standing: b.standing, text: b.text }));
      expect({ valid, blocks, against: snp07.against(j, an), handed_on: n("handed-on"), unconfirmed: n("unconfirmed"), unverified: n("unverified"), landed: n("landed") }, c.case).toEqual(c.expect);
    }
    for (const c of V.adjust) {
      let got: Any;
      try {
        const b = snp07.verifyAdjustment(c.input.event, fromHex(c.input.body), c.input.announcer, c.input.operators ?? []);
        got = { error: null, adjust_id: b.adjustId, credit_seq: Number(b.creditSeq) };
      } catch (e) {
        got = { error: snp07.errName(e), adjust_id: null, credit_seq: null };
      }
      expect(got, c.case).toEqual(c.expect);
    }
    for (const c of V.order_fit) {
      const i = c.input;
      const f = snp07.orderFit({ now: BigInt(i.now), capSeconds: BigInt(i.cap_seconds), paidUntil: BigInt(i.paid_until), expected: BigInt(i.expected), priceMsat: BigInt(i.price_msat), minHours: BigInt(i.min_hours), msat: BigInt(i.msat), version: i.version, next: i.next, nextFrom: BigInt(i.next_from) });
      expect({ kind: f.kind, paid: String(f.paid), hours: String(f.hours), renew_from: String(f.renewFrom) }, c.case).toEqual(c.expect);
    }
    for (const c of V.refusals) {
      const r = new snp07.Refusal(c.input.code, "x", { ...(c.input.metadata ?? {}) });
      const back = snp07.parseRefusal(r.statusBytes())!;
      const got: Any = { class: snp07.classOf(c.input.code, c.input.metadata ?? {}), grpc: r.grpcCode(), downgrade: snp07.downgrade(c.input.code, c.input.features ?? []), round_trip: back.code === c.input.code };
      if (c.input.method) {
        const re = c.input.own !== undefined ? snp07.submitReactionOf(c.input.code, c.input.metadata ?? {}, c.input.own) : snp07.reactionOf(c.input.method, c.input.code, c.input.metadata ?? {});
        got.reaction = { class: re.class, resubmit: re.resubmit, retry_after: Number(re.retryAfter) };
      }
      expect(got, c.case).toEqual(c.expect);
    }
  });

  it("decode: a stream's messages in order, each resolved or refused as the vector says", () => {
    for (const c of V.decode) {
      const s = new snp07.Stream(c.input.requested ?? []);
      c.input.messages.forEach((m: string, k: number) => {
        const want = c.expect[k];
        let msg: snp07.TemplateMsg;
        try {
          msg = pb.Template.decode(fromHex(m));
        } catch {
          expect(want.error, `${c.case} #${k}`).toBe("wire");
          return;
        }
        try {
          const t = s.apply(msg);
          expect(want.error, `${c.case} #${k}`).toBeNull();
          expect(toHex(t.id), `${c.case} #${k}`).toBe(want.template.id);
          expect(t.aux.map((a) => a.chain)).toEqual(want.template.aux.map((a: Any) => a.chain));
        } catch (e) {
          expect(snp07.errName(e), `${c.case} #${k}`).toBe(want.error);
          expect(snp07.reopens(e)).toBe(want.reopen);
        }
      });
    }
  });

  it("the block report Go wrote is the protojson this SDK writes, byte for byte", () => {
    const ev = caseOf("reports", REPORT_BOTH).input.event as NostrEvent;
    const rep = snp07.fromProtoJson(pb.BlockReport.def, ev.content) as unknown as snp07.BlockReportMsg;
    const claims = Object.fromEntries(rep.receipt!.body!.chains.map((c) => [c.chain, "withheld" as const]));
    const t = snp07.newBlockReport(rep.receipt!, rep.parent!, rep.aux, claims, ev.created_at);
    expect(t.content).toBe(ev.content);
    expect(t.tags).toEqual(ev.tags);
  });
});

// ---------------------------------------------------------------------------------------------- fixtures for attacks

const honest = caseOf("checks", "honest: every check passes").input;
const HT = () => template(honest.template);
const HTERMS = () => terms(honest.terms);
const validReceiptCase = caseOf("receipts", "valid, naming the submission").input;
const RSK = sk(0x5ec7n); // a receipt key of these tests

function signed(body: snp07.ReceiptBody, key = RSK): snp07.SubmitReceipt {
  return snp07.signReceipt(body, key, new Uint8Array(32));
}
function freshBody(over: Partial<snp07.ReceiptBody> = {}): snp07.ReceiptBody {
  const b = receipt(validReceiptCase.receipt).body!;
  return { ...b, receiptPubkey: schnorr.getPublicKey(RSK), ...over };
}
const myKeys = (b: snp07.ReceiptBody): snp07.AnnouncedVersion[] => [{ announcer: b.announcer, service: "nsp1", id: "11".repeat(32), createdAt: b.receivedAt / 1000n, groups: [b.group], receiptKeys: [b.receiptPubkey] }];

// ---------------------------------------------------------------------------------------------- wire, canonical (D7-1)

describe("snp07 protobuf codec and canonical encoding (D7-1)", () => {
  it("a submission round-trips; fields written out of number order decode and re-sort at every depth", () => {
    const sub = pb.BlockSubmission.decode(fromHex(V.job[0].expect.submission));
    expect(toHex(pb.BlockSubmission.encode(sub))).toBe(V.job[0].expect.submission);
    // AdjustmentBody with its Prepaid's fields reversed, and the body's own fields reversed
    const body = pb.AdjustmentBody.create({
      adjustId: "adj",
      key: new Uint8Array(32).fill(7),
      group: "g",
      entitlement: { case: "prepaid", value: pb.Prepaid.create({ announcement: "a", paidUntil: 99n, next: pb.NextVersion.create({ announcement: "b", from: 5n }) }) },
      creditSeq: 65536n,
      reason: "decrease",
      createdAt: 1n,
    });
    const canon = pb.AdjustmentBody.canonical(body);
    const shuffled = reverseFields(canon, (no) => (no === 4 ? (inner) => reverseFields(inner, (n) => (n === 3 ? (x) => reverseFields(x) : undefined)) : undefined));
    expect(bytesEqual(shuffled, canon)).toBe(false);
    const back = pb.AdjustmentBody.decode(shuffled);
    expect(bytesEqual(pb.AdjustmentBody.canonical(back), canon)).toBe(true);
    // the oneof case sits at its own number (4), before credit_seq (5): not where Go's encoder would put it
    const fields = topFields(canon).map((f) => f.no);
    expect(fields).toEqual([...fields].sort((a, b) => a - b));
  });

  it("unknown fields are kept by encode, refused by canonical, at any depth", () => {
    const p = pb.Prepaid.create({ announcement: "a", paidUntil: 1n });
    const withUnknown = concatBytes(pb.Prepaid.encode(p), Uint8Array.of(0xf8, 0x06, 0x01)); // field 99, varint 1
    const d = pb.Prepaid.decode(withUnknown);
    expect(toHex(pb.Prepaid.encode(d))).toBe(toHex(withUnknown));
    expect(() => pb.Prepaid.canonical(d)).toThrow(snp07.UnknownFieldsError);
    const nested = pb.AdjustmentBody.create({ entitlement: { case: "prepaid", value: d } });
    expect(() => pb.AdjustmentBody.canonical(nested)).toThrow(snp07.UnknownFieldsError);
    expect(errOf(() => snp07.adjustmentBytes(nested))).toBe("adjust-body");
    expect(errOf(() => snp07.entryHash(new Uint8Array(32), "g", d))).toBe("adjust-body");
  });

  it("protobuf-go decoding rules: last scalar wins, messages merge, wrong wire type kept unknown, packed and unpacked", () => {
    // credit_seq (5) twice: last wins
    const twice = concatBytes(Uint8Array.of(0x28, 0x01), Uint8Array.of(0x28, 0x02));
    expect(pb.Prepaid.decode(twice).creditSeq).toBe(2n);
    // next (3) twice: merged
    const n1 = pb.NextVersion.encode(pb.NextVersion.create({ announcement: "x" }));
    const n2 = pb.NextVersion.encode(pb.NextVersion.create({ from: 9n }));
    const merged = pb.Prepaid.decode(concatBytes(Uint8Array.of(0x1a, n1.length), n1, Uint8Array.of(0x1a, n2.length), n2));
    expect([merged.next!.announcement, merged.next!.from]).toEqual(["x", 9n]);
    // paid_until (2) as a length-delimited field: unknown, the field stays unset
    const wrong = pb.Prepaid.decode(Uint8Array.of(0x12, 0x01, 0x00));
    expect(wrong.paidUntil).toBe(0n);
    expect(wrong.$unknown).toBeDefined();
    // ChainInfoRequest.heights packed and unpacked
    const packed = pb.ChainInfoRequest.decode(Uint8Array.of(0x12, 0x02, 0x01, 0x02));
    const unpacked = pb.ChainInfoRequest.decode(Uint8Array.of(0x10, 0x01, 0x10, 0x02));
    expect(packed.heights).toEqual([1n, 2n]);
    expect(unpacked.heights).toEqual([1n, 2n]);
    expect(toHex(pb.ChainInfoRequest.encode(unpacked))).toBe("12020102");
    // a oneof switched mid-message: the last case wins
    const tm = pb.Template.decode(concatBytes(Uint8Array.of(0x1a, 0x00), Uint8Array.of(0x22, 0x00)));
    expect(tm.body?.case).toBe("auxDelta");
  });

  it("malformed wire is refused: varint past 64 bits or 10 bytes, truncation, field 0, bad wire type, invalid UTF-8, end group", () => {
    const bad = [
      [0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02], // 10th byte > 1
      [0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01], // 11 bytes
      [0x0a, 0x05, 0x61], // length past the end
      [0x00, 0x01], // field number 0
      [0x0f], // wire type 7
      [0x0a, 0x02, 0xc3, 0x28], // invalid UTF-8 in a string field
      [0x0c], // a stray end group
      [0x0b, 0x10, 0x01], // an unterminated group
    ];
    for (const b of bad) expect(() => pb.WorkRequest.decode(Uint8Array.from(b)), toHex(Uint8Array.from(b))).toThrow(snp07.WireError);
    // a well-formed group is skipped as an unknown field (as protobuf-go does)
    expect(pb.WorkRequest.decode(Uint8Array.from([0x5b, 0x08, 0x01, 0x5c])).$unknown).toBeDefined();
    // uint32 keeps the low 32 bits of a 64-bit varint, as Go does
    expect(pb.AuxTree.decode(Uint8Array.from([0x08, 0xff, 0xff, 0xff, 0xff, 0x1f])).treeSize).toBe(0xffffffff);
  });

  it("encode refuses values the wire cannot carry (bigint out of range, a number for a uint64, a lone surrogate)", () => {
    expect(() => pb.Prepaid.encode(pb.Prepaid.create({ paidUntil: 1n << 64n }))).toThrow(RangeError);
    expect(() => pb.Prepaid.encode(pb.Prepaid.create({ paidUntil: -1n }))).toThrow(RangeError);
    expect(() => pb.Prepaid.encode(pb.Prepaid.create({ paidUntil: 5 as unknown as bigint }))).toThrow(RangeError);
    expect(() => pb.AuxTree.encode(pb.AuxTree.create({ treeSize: 2 ** 32 }))).toThrow(RangeError);
    expect(() => pb.Prepaid.encode(pb.Prepaid.create({ announcement: "\ud800" }))).toThrow(TypeError);
  });

  it("property: canonical(decode(canonical(x))) = canonical(x), and any field order decodes to the same canonical bytes", () => {
    const arbPrepaid = fc.record({
      announcement: fc.string(),
      paidUntil: fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }),
      creditSeq: fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }),
      carry: fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }),
      seconds: fc.bigInt({ min: -(1n << 63n), max: (1n << 63n) - 1n }),
      hash: fc.uint8Array({ maxLength: 40 }),
      next: fc.option(fc.record({ announcement: fc.string(), from: fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }) }), { nil: undefined }),
    });
    fc.assert(
      fc.property(arbPrepaid, fc.integer(), (a, seed) => {
        const p = pb.Prepaid.create({
          announcement: a.announcement,
          paidUntil: a.paidUntil,
          creditSeq: a.creditSeq,
          carry: a.carry,
          next: a.next ? pb.NextVersion.create(a.next) : undefined,
          credits: [pb.CreditEntry.create({ creditSeq: 1n, seconds: a.seconds, source: { case: "zap", value: pb.ZapCredit.create({ paymentHash: a.hash }) } })],
        });
        const c = pb.Prepaid.canonical(p);
        expect(bytesEqual(pb.Prepaid.canonical(pb.Prepaid.decode(c)), c)).toBe(true);
        const shuffled = shuffleFields(c, seed);
        expect(bytesEqual(pb.Prepaid.canonical(pb.Prepaid.decode(shuffled)), c)).toBe(true);
      }),
    );
  });

  it("fuzz: random bytes never crash the decoders beyond a WireError", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 200 }), (b) => {
        for (const t of [pb.Template, pb.BlockSubmission, pb.AdjustmentBody, pb.Status]) {
          try {
            const m = t.decode(b);
            t.encode(m as never);
          } catch (e) {
            expect(e).toBeInstanceOf(snp07.WireError);
          }
        }
      }),
      { numRuns: 500 },
    );
  });
});

/** The top-level fields of an encoding: number and raw bytes (tag + value). */
function topFields(b: Uint8Array): { no: number; raw: Uint8Array; value?: Uint8Array }[] {
  const out: { no: number; raw: Uint8Array; value?: Uint8Array }[] = [];
  let i = 0;
  const varint = () => {
    let v = 0n;
    for (let k = 0; ; k++) {
      const c = b[i++]!;
      v |= BigInt(c & 0x7f) << BigInt(7 * k);
      if (c < 0x80) return v;
    }
  };
  while (i < b.length) {
    const start = i;
    const t = varint();
    const wt = Number(t & 7n);
    let value: Uint8Array | undefined;
    if (wt === 0) varint();
    else if (wt === 2) {
      const n = Number(varint());
      value = b.subarray(i, i + n);
      i += n;
    } else throw new Error("unexpected wire type");
    out.push({ no: Number(t >> 3n), raw: b.subarray(start, i), value });
  }
  return out;
}

const encLen = (n: number) => {
  const out: number[] = [];
  while (n >= 0x80) {
    out.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  out.push(n);
  return Uint8Array.from(out);
};

/** The encoding with its top-level fields reversed; `inner(no)` rewrites a length-delimited field's value. */
function reverseFields(b: Uint8Array, inner?: (no: number) => ((v: Uint8Array) => Uint8Array) | undefined): Uint8Array {
  const fs = topFields(b).reverse();
  return concatBytes(
    ...fs.map((f) => {
      const g = inner?.(f.no);
      if (!g || !f.value) return f.raw;
      const v = g(f.value);
      return concatBytes(Uint8Array.of(f.raw[0]!), encLen(v.length), v);
    }),
  );
}

/** The encoding with its top-level fields in a seeded order (repeated fields keep their relative order). */
function shuffleFields(b: Uint8Array, seed: number): Uint8Array {
  const fs = topFields(b);
  const groups = new Map<number, Uint8Array[]>();
  for (const f of fs) groups.set(f.no, [...(groups.get(f.no) ?? []), f.raw]);
  const order = [...groups.keys()].sort((x, y) => ((x * 2654435761 + seed) >>> 0) - ((y * 2654435761 + seed) >>> 0));
  return concatBytes(...order.flatMap((no) => groups.get(no)!));
}

// ---------------------------------------------------------------------------------------------- bigint precision

describe("snp07 bigint precision (no float anywhere)", () => {
  const U64 = (1n << 64n) - 1n;

  it("fee and outputs at 2^64 − 1; a sum one past it is refused", () => {
    expect(snp07.feeOf(U64, 1_000_000)).toBe(U64);
    expect(snp07.feeOf(U64, 1)).toBe(U64 / 1_000_000n);
    expect(snp07.feeOf(9007199254740993n, 3)).toBe((9007199254740993n * 3n) / 1_000_000n); // 2^53 + 1 stays exact
    const script = Uint8Array.of(1);
    const fee = { ppm: 10_000, script: Uint8Array.of(2) };
    const f = snp07.feeOf(U64, 10_000);
    expect(() => snp07.checkOutputs([{ value: U64 - f, script }, { value: f, script: fee.script }], { payout: script, fee, parent: false, floor: U64 })).not.toThrow();
    expect(errOf(() => snp07.checkOutputs([{ value: U64, script }, { value: 1n, script: fee.script }], { payout: script, fee, parent: false }))).toBe("value");
    expect(() => snp07.feeOf(U64 + 1n, 1)).toThrow(RangeError);
  });

  it("credit with 2^64 − 1 msat conserves every 1/3600 msat", () => {
    const book: snp07.Book = { versions: [{ id: "v1", createdAt: 1n, effectiveAt: 1n, hourly: true, priceMsat: 7n, minHours: 1n }] };
    const acc: snp07.Account = { creditSeq: 0n, carry: 3599n, zaps: [], graceUsed: {} };
    const r = snp07.credit(acc, { order: ANY_ORDER, hash: new Uint8Array(32), msat: U64, settledAt: 10n, version: "v1" }, book, 10n, 400n * 86400n);
    const h = r.held!;
    expect(h.reason).toBe(snp07.HeldReason.OVER_CAP);
    expect(r.seconds * 7n + h.msat * 3600n + r.account.carry).toBe(U64 * 3600n + 3599n);
  });

  it("protojson integers (P3R2-ATT-05): a uint64 is an exact decimal string only, never rounded; a uint32 a number or an exact string", () => {
    const j = (v: string) => `{"receipt":{"body":{"received_at":${v}}}}`;
    const read = (v: string) => (snp07.fromProtoJson(pb.BlockReport.def, j(v)) as Any).receipt.body.receivedAt;
    expect(read('"9007199254740993"')).toBe(9007199254740993n);
    expect(read('"18446744073709551615"')).toBe(U64);
    for (const bad of ["9007199254740993", "1800", "1.8e3", '"1e2"', '"18446744073709551616"', '"-1"', '"+5"', '"05"', '"-0"', '" 1"', '"0x10"', "true", "1.5"]) expect(() => read(bad), bad).toThrow(snp07.ProtoJsonError);
    const j32 = (v: string) => `{"template":{"time":${v}}}`;
    const time = (v: string) => (snp07.fromProtoJson(pb.BlockReport.def, j32(v)) as Any).template.time;
    expect(time("4294967295")).toBe(4294967295);
    expect(time('"4294967295"')).toBe(4294967295);
    for (const bad of ["4294967296", '"4294967296"', "-1", '"+1"', '"01"', "1e3", "1.0"]) expect(() => time(bad), bad).toThrow(snp07.ProtoJsonError);
  });

  it("order fit compares exactly at cap − 60 s with prices past 2^53", () => {
    const price = 9007199254740993n;
    const cap = 31n * 86400n;
    const room = cap - 60n;
    const o = { now: 0n, capSeconds: cap, paidUntil: 0n, expected: 0n, priceMsat: price, minHours: 1n };
    // msat × 3600 ≤ room × price exactly at the edge
    const edge = (room * price) / 3600n;
    expect(snp07.orderFit({ ...o, msat: edge }).kind).toBe("pay");
    expect(snp07.orderFit({ ...o, msat: edge + 1n }).kind).toBe("offer");
  });
});

// ---------------------------------------------------------------------------------------------- aliasing

describe("snp07 Uint8Array aliasing", () => {
  it("decoded messages copy their bytes: mutating the input buffer changes nothing decoded", () => {
    const buf = fromHex(V.job[0].expect.submission);
    const sub = pb.BlockSubmission.decode(buf);
    const before = toHex(pb.BlockSubmission.encode(sub));
    buf.fill(0);
    expect(toHex(pb.BlockSubmission.encode(sub))).toBe(before);
  });

  it("a stream keeps its own AuxCommits: a caller mutating a template cannot poison a later AuxRef", () => {
    const first = caseOf("decode", V.decode[0].case).input.messages.map((m: string) => pb.Template.decode(fromHex(m)));
    const s = new snp07.Stream();
    const t0 = s.apply(first[0]);
    const header = toHex(t0.aux[0]!.header);
    t0.aux[0]!.header.fill(0xee); // the caller scribbles on what it got
    t0.aux[0]!.coinbase = new Uint8Array();
    const enc = new snp07.Encoder();
    const tpl = template(V.checks[0].input.template);
    enc.full(tpl);
    const again = enc.full({ ...tpl, id: Uint8Array.of(9) }); // the aux commit as an AuxRef
    expect(again.body?.case === "full" && again.body.value.aux[0]!.entry?.case).toBe("ref");
    const s2 = new snp07.Stream();
    const a = s2.apply(enc.full === undefined ? first[0] : pb.Template.decode(pb.Template.encode(new snp07.Encoder().full(tpl))));
    a.aux[0]!.header.fill(0);
    const b = s2.apply(pb.Template.decode(pb.Template.encode(again)));
    expect(toHex(b.aux[0]!.header)).toBe(toHex(tpl.aux[0]!.header));
    expect(header).toHaveLength(160);
  });

  it("Encoder: a caller writing into a message's bytes and lists does not reach the template or other messages", () => {
    // go-sharenote 3163576 (snp07.Encoder clips every shared template slice): in JS every field is copied.
    const tpl = template(V.checks[0].input.template);
    expect(tpl.aux.length).toBeGreaterThan(0);
    const want = toHex(pb.Template.encode(new snp07.Encoder().full(tpl)));
    const dump = (t: snp07.Template) => JSON.stringify(t, (_k, v) => (v instanceof Uint8Array ? toHex(v) : typeof v === "bigint" ? v.toString() : v));
    const snap = dump(tpl);
    for (let i = 0; i < 4; i++) {
      const m = new snp07.Encoder().full(tpl);
      const body = m.body;
      if (body?.case !== "full") throw new Error("not a full");
      const f = body.value;
      for (const b of [m.id, m.token, f.handle, f.prevBlock, f.coinbaseHead, f.coinbaseMiddle, f.coinbaseTail, ...f.coinbaseBranch]) b.fill(0xee);
      f.coinbaseBranch.push(new Uint8Array(32));
      f.features.push("injected");
      for (const b of f.tree?.auxBranch ?? []) b.fill(0xee);
      for (const e of f.aux) {
        if (e.entry?.case !== "commit") continue;
        const c = e.entry.value;
        for (const b of [c.header, c.coinbase, c.handle, ...c.coinbaseBranch]) b.fill(0xee);
        c.coinbaseBranch.push(new Uint8Array(32));
      }
    }
    expect(dump(tpl)).toBe(snap);
    expect(toHex(pb.Template.encode(new snp07.Encoder().full(tpl)))).toBe(want);
  });

  it("a job holds its own template: mutating the template after building the job changes no coinbase", () => {
    const i = V.job[0].input;
    const t = template(i.template);
    const job = new snp07.Job(t, { algorithm: i.record.algorithm, identity: fromHex(i.record.identity), zbit: { z: 1, cc: 0 }, binding: fromHex(i.record.binding) });
    const cb = toHex(job.coinbase(fromHex(i.extranonce)));
    t.coinbaseHead.fill(0);
    t.tree.auxBranch[0]?.fill(0);
    expect(toHex(job.coinbase(fromHex(i.extranonce)))).toBe(cb);
    expect(cb).toBe(V.job[0].expect.coinbase);
  });

  it("a receipt body changed after signing no longer verifies (the signature covers the bytes, not the object)", () => {
    const r = signed(freshBody());
    expect(() => snp07.verifyReceipt(r, myKeys(r.body!))).not.toThrow();
    r.body!.chains[0]!.block[0]! ^= 1;
    expect(errOf(() => snp07.verifyReceipt(r, myKeys(r.body!)))).toBe("receipt-sig");
  });
});

// ---------------------------------------------------------------------------------------------- signatures

describe("snp07 receipt signatures: malleability and forgery", () => {
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const P = 2n ** 256n - 2n ** 32n - 977n;
  const be32 = (v: bigint) => fromHex(v.toString(16).padStart(64, "0"));

  it("s → n − s, s = n, s = 2^256 − 1, r ≥ p, a high bit flipped, 63 or 65 bytes: all receipt-sig", () => {
    const r = signed(freshBody());
    const ks = myKeys(r.body!);
    const rr = r.sig.subarray(0, 32);
    const s = BigInt(`0x${toHex(r.sig.subarray(32))}`);
    const variants = [concatBytes(rr, be32(N - s)), concatBytes(rr, be32(N)), concatBytes(rr, be32((1n << 256n) - 1n)), concatBytes(be32(P + 1n), r.sig.subarray(32)), r.sig.subarray(0, 63), concatBytes(r.sig, Uint8Array.of(0))];
    const flipped = r.sig.slice();
    flipped[0]! ^= 0x80;
    variants.push(flipped);
    for (const sig of variants) expect(errOf(() => snp07.verifyReceipt({ ...r, sig }, ks)), toHex(sig)).toBe("receipt-sig");
  });

  it("a receipt_pubkey off the curve, or a valid signature by another key, is receipt-sig", () => {
    const r = signed(freshBody());
    const off = new Uint8Array(32).fill(0xff); // x ≥ p
    const offBody = { ...r.body!, receiptPubkey: off };
    expect(errOf(() => snp07.verifyReceipt({ ...r, body: offBody }, myKeys(offBody)))).toBe("receipt-sig");
    expect(errOf(() => snp07.verifyReceipt({ ...r, body: offBody }, myKeys(r.body!)))).toBe("receipt-key"); // the key rule first
    const other = signed(freshBody({ receiptPubkey: schnorr.getPublicKey(sk(SK.MALLORY)) }), sk(SK.MALLORY));
    expect(errOf(() => snp07.verifyReceipt({ ...r, sig: other.sig }, myKeys(r.body!)))).toBe("receipt-sig");
  });

  it("signReceipt refuses a body naming another key; the key rule is created_at × 1000 ≤ received_at, ±1 ms", () => {
    expect(errOf(() => snp07.signReceipt(freshBody({ receiptPubkey: new Uint8Array(32) }), RSK))).toBe("receipt-shape");
    const b = freshBody({ receivedAt: 1_800_000_000_000n });
    const r = signed(b);
    const at = (createdAt: bigint): snp07.AnnouncedVersion[] => [{ announcer: b.announcer, service: "nsp1", id: "11".repeat(32), createdAt, groups: [b.group], receiptKeys: [b.receiptPubkey] }];
    expect(errOf(() => snp07.verifyReceipt(r, at(1_800_000_000n)))).toBeNull();
    expect(errOf(() => snp07.verifyReceipt(signed({ ...b, receivedAt: 1_799_999_999_999n }), at(1_800_000_000n)))).toBe("receipt-key");
    expect(errOf(() => snp07.verifyReceipt(r, [{ ...at(0n)[0]!, announcer: new Uint8Array(32) }]))).toBe("receipt-key");
  });

  it("chains are sorted in the canonical encoding (a reordered receipt verifies); a chain twice has none", () => {
    const b = freshBody();
    const r = signed(b);
    const reordered = { ...r, body: { ...b, chains: [...b.chains].reverse() } };
    expect(errOf(() => snp07.verifyReceipt(reordered, myKeys(b)))).toBeNull();
    expect(errOf(() => snp07.receiptBytes({ ...b, chains: [b.chains[0]!, b.chains[0]!] }))).toBe("receipt-shape");
    expect(errOf(() => snp07.receiptBytes({ ...b, instanceId: "x".repeat(65) }))).toBe("receipt-shape");
    expect(errOf(() => snp07.receiptBytes({ ...b, instanceId: "é".repeat(33) }))).toBe("receipt-shape"); // 66 bytes of UTF-8
    expect(errOf(() => snp07.receiptBytes({ ...b, tokenDigest: new Uint8Array(31) }))).toBe("receipt-shape");
  });

  it("answerCounts: a missing receipt, a valid one for another submission, a valid one for this one", () => {
    const b = freshBody();
    const r = signed(b);
    const s = { ...submitted(validReceiptCase.submitted), receiptPubkey: b.receiptPubkey }; // the endpoint called signs with RSK
    expect(errOf(() => snp07.answerCounts(undefined, myKeys(b), s))).toBe("receipt-other");
    expect(errOf(() => snp07.answerCounts(r, myKeys(b), s))).toBeNull();
    expect(errOf(() => snp07.answerCounts(r, myKeys(b), { ...s, token: Uint8Array.of(1) }))).toBe("receipt-other");
  });
});

// ---------------------------------------------------------------------------------------------- JSON duplicate keys

describe("snp07 block report content: JSON duplicate keys and spellings", () => {
  const ev = caseOf("reports", REPORT_BOTH).input.event as NostrEvent;
  const ks = versions(caseOf("reports", REPORT_BOTH).input.versions);
  const MINER = sk(0x3141n);
  const resign = (content: string) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags: ev.tags, content }, MINER, new Uint8Array(32));
  const claimOf = (content: string) => {
    try {
      return snp07.verifyBlockReport(resign(content), ks).claims[0]!.claim;
    } catch (e) {
      return snp07.errName(e);
    }
  };

  it("re-signed by another key the report still verifies, but no longer names the miner", () => {
    expect(claimOf(ev.content)).toBe("withheld");
    expect(snp07.verifyBlockReport(ev, ks).authorIsSubmitter).toBe(true);
    expect(snp07.verifyBlockReport(resign(ev.content), ks).authorIsSubmitter).toBe(false);
  });

  it("a field named twice is refused at any depth; a JSON (lowerCamel) name inside the signed receipt makes the content invalid (P3R2-EXT-01)", () => {
    const c = ev.content;
    expect(claimOf(c.replace('{"receipt":', '{"parent":{"chain":"x"},"receipt":'))).toBe("report");
    expect(claimOf(c.replace('"group":"scrypt-regtest"', '"group":"scrypt-regtest","group":"other"'))).toBe("report");
    expect(claimOf(c.replace('"journal_seq":"42"', '"journal_seq":"42","journalSeq":"42"'))).toBe("report");
    expect(claimOf(c.replace('"instance_id":"nsp1-a"', '"instanceId":"nsp1-a"'))).toBe("report"); // an unknown key in the receipt
  });

  it("outside the receipt unknown keys are ignored; one value form each: uint64 a string, canonical base64, enums by name (P3R2-ATT-05)", () => {
    const c = ev.content;
    expect(claimOf(c.replace('{"receipt":', '{"extra":{"a":[1,{"b":null}]},"receipt":'))).toBe("withheld");
    expect(claimOf(c.replace('{"receipt":', '{"extra":1.5,"receipt":'))).toBe("report"); // a number not an integer literal, anywhere
    expect(claimOf(c.replace('"journal_seq":"42"', '"journal_seq":42'))).toBe("report");
    expect(claimOf(c.replaceAll('"state":"STATE_ACCEPTED"', '"state":2'))).toBe("report");
    expect(claimOf(c.replaceAll('"state":"STATE_ACCEPTED"', '"state":"STATE_FROM_THE_FUTURE"'))).toBe("report"); // unknown inside the receipt
    const urlSafe = c.replace(/"sig":"([^"]+)"/, (_, s: string) => `"sig":"${s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}"`);
    if (urlSafe !== c) expect(claimOf(urlSafe)).toBe("report");
    const unpadded = c.replace(/"sig":"([^"]+)"/, (_, s: string) => `"sig":"${s.replace(/=+$/, "")}"`);
    if (unpadded !== c) expect(claimOf(unpadded)).toBe("report");
    expect(claimOf(c.replace('"journal_seq":"42"', '"journal_seq":"43"'))).toBe("receipt-sig"); // a signed field altered: the receipt's own code
    expect(claimOf(`${c} x`)).toBe("report");
    expect(claimOf(c.replace(/"sig":"([^"]+)"/, '"sig":"a+b_"'))).toBe("report"); // mixed base64 alphabets
  });

  it("the report's own signature, kind, p and x tags", () => {
    expect(claimOf(ev.content)).toBe("withheld");
    expect(errOf(() => snp07.verifyBlockReport({ ...ev, kind: 1 }, ks))).toBe("report");
    expect(errOf(() => snp07.verifyBlockReport({ ...ev, sig: "00".repeat(64) }, ks))).toBe("report");
    const upperP = signEvent({ ...ev, tags: ev.tags.map((t) => (t[0] === "p" ? ["p", t[1]!.toUpperCase()] : t)) }, MINER);
    expect(errOf(() => snp07.verifyBlockReport(upperP, ks))).toBe("report");
  });
});

// ---------------------------------------------------------------------------------------------- client checks: attacks

describe("snp07 client checks: attack variants beyond the vectors", () => {
  it("a coinbase output summing past 2^64 − 1 on the aux chain is check 4 value", () => {
    const t = HT();
    const a = t.aux[0]!;
    // rewrite the aux coinbase's first output value to 2^64 − 1 (the second output keeps its value)
    const cb = a.coinbase.slice();
    const p = snp07.check(t, HTERMS());
    expect(p.id).toBe(honest.terms.accepted.id);
    const outStart = cb.length - 4 - 1 - 25 - 8; // one output: value, script length 25, script, lock time
    cb.set(new Uint8Array(8).fill(0xff), outStart);
    t.aux[0] = { ...a, coinbase: cb };
    expect(errOf(() => snp07.check(t, HTERMS()))).not.toBeNull();
  });

  it("a version mask widened into the AuxPoW flag or a chain-id bit fails check 6; one bit inside the group's mask passes", () => {
    const t = HT();
    expect(errOf(() => snp07.check({ ...t, versionMask: t.versionMask | 0x100 }, HTERMS()))).toBe("mask");
    expect(errOf(() => snp07.check({ ...t, versionMask: t.versionMask | 0x10000 }, HTERMS()))).toBe("mask");
    expect(errOf(() => snp07.check({ ...t, versionMask: 0x2000 }, HTERMS()))).toBeNull();
  });

  it("property: checkOutputs accepts exactly V − f′, f′ for f′ = f (and f − 1 on the parent)", () => {
    const pay = Uint8Array.of(0x51);
    const feeScript = Uint8Array.of(0x52);
    fc.assert(
      fc.property(fc.bigInt({ min: 1n, max: (1n << 64n) - 1n }), fc.integer({ min: 0, max: 1_000_000 }), fc.boolean(), fc.bigInt({ min: -2n, max: 2n }), (v, ppm, parent, d) => {
        const f = snp07.feeOf(v, ppm);
        const fp = f + d;
        if (fp < 0n || fp > v) return;
        const outs = fp > 0n ? [{ value: v - fp, script: pay }, { value: fp, script: feeScript }] : [{ value: v, script: pay }];
        const ok = d === 0n || (parent && d === -1n && f > 0n);
        expect(errOf(() => snp07.checkOutputs(outs, { payout: pay, fee: { ppm, script: feeScript }, parent })) === null).toBe(ok);
      }),
    );
  });

  it("property: feeOf is the floor of V × ppm / 10⁶", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }), fc.integer({ min: 0, max: 1_000_000 }), (v, ppm) => {
        const f = snp07.feeOf(v, ppm);
        expect(f * 1_000_000n <= v * BigInt(ppm) && v * BigInt(ppm) < (f + 1n) * 1_000_000n).toBe(true);
      }),
    );
  });

  it("markerEdge finds a partial marker on either side of the extra-nonce, k = 1 to 3", () => {
    const en = new Uint8Array(4);
    for (let k = 1; k <= 3; k++) {
      expect(snp07.markerEdge(concatBytes(Uint8Array.of(0xfa, 0xbe, 0x6d).subarray(0, k), en), k, k + 4)).toBe(true);
      expect(snp07.markerEdge(concatBytes(en, Uint8Array.of(0xbe, 0x6d, 0x6d).subarray(3 - k)), 0, 4)).toBe(true);
    }
    expect(snp07.markerEdge(concatBytes(Uint8Array.of(0x6d), en, Uint8Array.of(0xfa)), 1, 5)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- delivery round trip

describe("snp07 delivery: Encoder and Stream agree", () => {
  it("property: a Full, its repeat with AuxRefs, an AuxDelta upserting, an AuxDelta removing, all resolve to the templates sent", () => {
    const base = HT();
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 80, maxLength: 80 }), fc.integer({ min: 0, max: 3 }), (newHeader, removeAt) => {
        const enc = new snp07.Encoder();
        const s = new snp07.Stream();
        const send = (m: snp07.TemplateMsg) => s.apply(pb.Template.decode(pb.Template.encode(m)));
        const t1 = { ...base, id: Uint8Array.of(1) };
        expect(eq(send(enc.full(t1)), t1)).toBe(true);
        const t2 = { ...base, id: Uint8Array.of(2) };
        const m2 = enc.full(t2);
        expect(m2.body?.case === "full" && m2.body.value.aux.every((e) => e.entry?.case === "ref")).toBe(true);
        expect(eq(send(m2), t2)).toBe(true);
        const t3 = { ...t2, id: Uint8Array.of(3), clean: false, aux: [{ ...base.aux[0]!, header: newHeader }] };
        const m3 = enc.delta(t3);
        expect(m3.body?.case).toBe("auxDelta");
        expect(eq(send(m3), t3)).toBe(true);
        const t4 = { ...t3, id: Uint8Array.of(4), aux: removeAt % 2 === 0 ? [] : t3.aux };
        expect(eq(send(enc.delta(t4)), t4)).toBe(true);
      }),
      { numRuns: 25 },
    );
  });

  it("a delta changing the parent is refused by the encoder (delta-parent)", () => {
    const enc = new snp07.Encoder();
    expect(errOf(() => enc.delta(HT()))).toBe("delta-parent"); // a code of SNP-07 §Error codes (P3F4S7-5)
    enc.full(HT());
    expect(() => enc.delta({ ...HT(), time: HT().time + 1 })).toThrow(snp07.Snp07Error);
  });
});

function eq(a: snp07.Template, b: snp07.Template): boolean {
  const norm = (t: snp07.Template) => JSON.stringify(t, (_, v) => (v instanceof Uint8Array ? toHex(v) : typeof v === "bigint" ? v.toString() : v));
  return norm(a) === norm(b);
}

// ---------------------------------------------------------------------------------------------- access properties

describe("snp07 access: properties", () => {
  const book: snp07.Book = {
    versions: [
      { id: "a".repeat(64), createdAt: 100n, effectiveAt: 100n, hourly: true, priceMsat: 50_000n, minHours: 24n },
      { id: "b".repeat(64), createdAt: 200n, effectiveAt: 10_000n, hourly: true, priceMsat: 60_000n, minHours: 24n },
    ],
  };

  it("property: crediting conserves value — s × price + held × 3600 + carry′ = msat × 3600 + carry", () => {
    fc.assert(
      fc.property(
        fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }),
        fc.bigInt({ min: 0n, max: 3599n }),
        fc.bigInt({ min: 0n, max: 40n * 86400n }),
        fc.boolean(),
        fc.bigInt({ min: 0n, max: 20_000n }),
        (msat, carry, cap, older, settled) => {
          const e = book.versions[older ? 0 : 1]!;
          const acc = { creditSeq: 0n, carry, zaps: [{ settledAt: 0n, seconds: 3600n }], graceUsed: {} };
          const r = snp07.credit(acc, { order: ANY_ORDER, hash: new Uint8Array(32), msat, settledAt: settled, version: e.id }, book, settled, cap);
          if (r.error) {
            expect(r.account).toBe(acc); // refused (a cap of 0 s: the payment past its own horizon): the account unchanged
            expect(r.credited).toBe(false);
            return;
          }
          if (r.held?.whole && !r.credited && r.account.carry === carry) return; // held whole before any seconds
          const held = r.held ? r.held.msat : 0n;
          expect(r.seconds * e.priceMsat + held * 3600n + r.account.carry).toBe(msat * 3600n + carry);
          if (r.credited) expect(r.account.entitlement!.paidUntil <= settled + cap).toBe(true);
        },
      ),
    );
  });

  it("property: orderFit pays only when paid + msat × 3600 / price ≤ cap − 60 s, exactly", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: 1n << 40n }), fc.bigInt({ min: 1n, max: 1n << 40n }), fc.bigInt({ min: 0n, max: 400n * 86400n }), fc.bigInt({ min: 0n, max: 400n * 86400n }), (msat, price, cap, paid) => {
        const f = snp07.orderFit({ now: 1_000_000n, capSeconds: cap, paidUntil: 1_000_000n + paid, expected: 0n, priceMsat: price, minHours: 1n, msat });
        if (f.kind === "pay") expect(paid * price + msat * 3600n <= (cap - 60n) * price).toBe(true);
        if (f.kind === "offer") expect(f.hours * 3600n <= cap - 60n - paid).toBe(true);
      }),
    );
  });

  it("property: the state digest is order-independent and remove undoes add", () => {
    fc.assert(
      fc.property(fc.array(fc.uint8Array({ minLength: 32, maxLength: 32 }), { maxLength: 8 }), (hs) => {
        const a = new snp07.StateDigest();
        const b = new snp07.StateDigest();
        hs.forEach((h) => a.add(h));
        [...hs].reverse().forEach((h) => b.add(h));
        expect(toHex(a.bytes())).toBe(toHex(b.bytes()));
        hs.forEach((h) => a.remove(h));
        expect(toHex(a.bytes())).toBe("00".repeat(32));
      }),
    );
  });

  it("money math never wraps: now + cap, paid_until, credit_seq past 2^64 − 1 are refused `overflow`, the account unchanged", () => {
    const U64 = (1n << 64n) - 1n;
    const v = book.versions[0]!;
    const pay = (msat: bigint) => ({ order: ANY_ORDER, hash: new Uint8Array(32), msat, settledAt: 200n, version: v.id });
    const acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
    const alone = { ...book, versions: [v] }; // no newer version to supersede a payment settled at U64 − 20
    const horizon = snp07.credit(acc, { ...pay(50_000n), settledAt: U64 - 20n }, alone, U64 - 10n, 400n * 86400n); // now + cap past 2^64 − 1
    expect([horizon.credited, snp07.errName(horizon.error), horizon.account]).toEqual([false, "overflow", acc]);
    // a cap outside 31…400 d is cap-range before any other refusal (P3F4S7-4)
    const capped = snp07.credit(acc, pay(50_000n), book, U64 - 10n, U64 - 100n);
    expect([capped.credited, snp07.errName(capped.error), capped.account]).toEqual([false, "cap-range", acc]);
    // P3R2-MON-03: a version priced above 2^64 − 1 msat is refused, never a carry no Prepaid can encode
    const pricey = { ...book, versions: book.versions.map((x, i) => (i === 0 ? { ...x, priceMsat: U64 + 1n } : x)) };
    const huge = snp07.credit(acc, { ...pay(10n ** 19n) }, pricey, 200n, 40n * 86400n);
    expect([huge.credited, snp07.errName(huge.error), huge.account]).toEqual([false, "overflow", acc]);
    const most = { ...book, versions: book.versions.map((x, i) => (i === 0 ? { ...x, priceMsat: U64 } : x)) };
    const atMost = snp07.credit(acc, { ...pay(10n ** 19n) }, most, 200n, 40n * 86400n);
    expect(atMost.error).toBeUndefined();
    expect(atMost.account.carry <= U64).toBe(true);
    const seq = snp07.credit({ ...acc, creditSeq: U64 }, pay(50_000n), book, 200n, 31n * 86400n);
    expect([seq.credited, snp07.errName(seq.error), seq.account.creditSeq]).toEqual([false, "overflow", U64]);
    const ok = snp07.credit({ ...acc, creditSeq: U64 - 1n }, pay(50_000n), book, 200n, 31n * 86400n);
    expect([ok.credited, ok.account.creditSeq]).toEqual([true, U64]);
  });

  it("order fit: a cap of 0 or outside 31…400 days is cap-unknown (never paid), the bounds themselves are known", () => {
    const o = { now: 0n, paidUntil: 0n, expected: 0n, priceMsat: 50_000n, minHours: 24n, msat: 1_200_000n };
    for (const cap of [0n, snp07.MIN_CAP_SECONDS - 1n, snp07.MAX_CAP_SECONDS + 1n, (1n << 64n) - 1n]) expect(snp07.orderFit({ ...o, capSeconds: cap }).kind, String(cap)).toBe("cap-unknown");
    for (const cap of [snp07.MIN_CAP_SECONDS, snp07.MAX_CAP_SECONDS]) expect(snp07.orderFit({ ...o, capSeconds: cap }).kind).toBe("pay");
  });

  it("adjustment credit_seq refuses overflow; the fold window is now + 60 s inclusive", () => {
    expect(snp07.adjustmentCreditSeq(5n)).toBe(5n + 65536n);
    expect(snp07.adjustmentCreditSeq((1n << 64n) - 65536n)).toBeUndefined();
    const held = pb.Prepaid.create({ announcement: "a", paidUntil: 10n, creditSeq: 3n, next: pb.NextVersion.create({ announcement: "b", from: 160n }) });
    const entry = pb.Prepaid.create({ announcement: "b", paidUntil: 10n, creditSeq: 3n });
    expect(snp07.isFold(held, entry, 100n)).toBe(true);
    expect(snp07.isFold(held, entry, 99n)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------- auth, refusals

describe("snp07 auth and refusals", () => {
  const ok = caseOf("auth", "NIP-98 over the exact request bytes").input;
  const check = (over: Partial<snp07.AuthCheck> = {}): snp07.AuthCheck => ({ endpointUrl: ok.endpoint, started: ok.started, replay: new snp07.ReplayGuard(), now: () => ok.now, ...over });

  it("an accepted event is spent once; the second use is auth-replayed; a re-encoded request is payload-mismatch", () => {
    const c = check();
    const req = fromHex(ok.request);
    expect("key" in snp07.verifyAuth(c, ok.event, ok.method, req)).toBe(true);
    const again = snp07.verifyAuth(c, ok.event, ok.method, req);
    expect("refusal" in again && again.refusal.code).toBe("auth-replayed");
    const reenc = snp07.verifyAuth(check(), ok.event, ok.method, concatBytes(req, Uint8Array.of(0xf8, 0x06, 0x00)));
    expect("refusal" in reenc && [reenc.refusal.code, reenc.refusal.metadata.why, reenc.refusal.metadata.server_time]).toEqual(["auth-invalid", "payload-mismatch", String(ok.now * 1000)]);
  });

  it("a full replay memory answers rate-limited, never accepts unchecked", () => {
    const replay = new snp07.ReplayGuard({ capacity: 2, reserve: 1, priority: () => true });
    replay.use("k1", "x".repeat(64), ok.now + 1000, ok.now);
    replay.use("k2", "y".repeat(64), ok.now + 1000, ok.now);
    const r = snp07.verifyAuth(check({ replay }), ok.event, ok.method, fromHex(ok.request));
    expect("refusal" in r && [r.refusal.code, r.refusal.message]).toEqual(["rate-limited", "auth replay cache full"]);
  });

  it("the client's event over its exact bytes verifies; signed by a client key it names that key", () => {
    const req = pb.WorkRequest.encode(pb.WorkRequest.create({ group: "g", announcement: "a" }));
    const ev = signEvent(snp07.authEvent("https://nsp", snp07.METHODS.WorkStream, req, 1000), sk(SK.ALICE));
    const r = snp07.verifyAuth({ endpointUrl: "https://nsp", started: 0, now: () => 1000 }, ev, snp07.METHODS.WorkStream, req);
    expect("key" in r && r.key).toBe(ev.pubkey);
    const upper = { ...ev, pubkey: ev.pubkey.toUpperCase() };
    const u = snp07.verifyAuth({ endpointUrl: "https://nsp", started: 0, now: () => 1000 }, upper, snp07.METHODS.WorkStream, req);
    expect("refusal" in u && u.refusal.metadata.why).toBe("bad-sig");
  });

  it("refusals: unknown codes are faults on UNAVAILABLE; metadata.class never read; a receipt detail round-trips", () => {
    const r = new snp07.Refusal("brand-new-code", "?", { class: "config" });
    expect([r.grpcCode(), snp07.classOf(r.code, r.metadata), snp07.downgrade(r.code, ["snp07.x"])]).toEqual([14, "fault", "refused-fault"]);
    expect(snp07.classOf("auth-invalid", { class: "fault" })).toBe("config");
    expect(snp07.classOf("group-unknown", { why: "served-elsewhere" })).toBe("fault");
    const cm = new snp07.Refusal("coinbase-mismatch", "m");
    cm.receipt = signed(freshBody());
    const back = snp07.parseRefusal(cm.statusBytes())!;
    expect(back.code).toBe("coinbase-mismatch");
    expect(back.metadata.class).toBeUndefined();
    expect(toHex(pb.SubmitReceipt.encode(back.receipt!))).toBe(toHex(pb.SubmitReceipt.encode(cm.receipt)));
    expect(snp07.parseRefusal(Uint8Array.of(0xff))).toBeUndefined();
    expect(snp07.parseRefusal(pb.Status.create({ code: 3, message: "no detail" }))).toBeUndefined();
    expect(snp07.parseFeatures(" snp07.a, bad, snp07.a ,x.y,  .z,snp03.b")).toEqual(["snp07.a", "snp03.b"]);
  });

  it("the reopen budget: the fourth reopen within 10 minutes is a fault, the window slides", () => {
    const b = new snp07.ReopenBudget();
    expect([b.reopen(0), b.reopen(1), b.reopen(2), b.reopen(3)]).toEqual([false, false, false, true]);
    const c = new snp07.ReopenBudget();
    expect([c.reopen(0), c.reopen(1), c.reopen(2), c.reopen(600_000)]).toEqual([false, false, false, false]);
  });

  it("the block check never signs a refusal before the proof of work", () => {
    for (const c of V.block_checks) if (c.expect.code && ["template-unknown", "target-not-met"].includes(c.expect.code)) expect(c.expect.signable, c.case).toBe(false);
    const big = snp07.checkSubmissionSize(snp07.MAX_SUBMISSION + 1)!;
    expect([big.code, big.signable()]).toEqual(["block-malformed", false]);
    expect(snp07.checkSubmissionSize(snp07.MAX_SUBMISSION)).toBeUndefined();
    expect(sha256Bytes(new Uint8Array()).length).toBe(32);
  });
});

// ---------------------------------------------------------------------------------------------- P3 R2: attacks (this SDK)

describe("snp07 P3 R2 attacks: coinbase shape, height push, template digest, false refusals, receipt versions, credits by hash", () => {
  it("check 1: a non-null prevout, a lock time or a height push off the template's is refused before any output is read (P3F2-2, P3F2-3)", () => {
    expect(errOf(() => snp07.check(HT(), HTERMS()))).toBeNull();
    const prevout = HT();
    prevout.coinbaseHead = prevout.coinbaseHead.slice();
    prevout.coinbaseHead[5] = 1; // the first prevout byte (version 4, input count 1)
    expect(errOf(() => snp07.check(prevout, HTERMS()))).toBe("coinbase-shape");
    const index = HT();
    index.coinbaseHead = index.coinbaseHead.slice();
    index.coinbaseHead[37] = 0xfe; // the prevout index, ffffffff for a coinbase
    expect(errOf(() => snp07.check(index, HTERMS()))).toBe("coinbase-shape");
    const lock = HT();
    lock.coinbaseTail = lock.coinbaseTail.slice();
    lock.coinbaseTail[lock.coinbaseTail.length - 1] = 1;
    expect(errOf(() => snp07.check(lock, HTERMS()))).toBe("coinbase-shape");
    for (const d of [1n, -1n]) {
      const h = HT();
      h.height += d; // the push no longer the template's height: a lied subsidy floor would read it
      expect(errOf(() => snp07.check(h, HTERMS())), String(d)).toBe("height-push");
    }
    const aux = HT();
    aux.aux[0] = { ...aux.aux[0]!, height: aux.aux[0]!.height + 1n };
    expect(errOf(() => snp07.check(aux, HTERMS()))).toBe("height-push");
    const auxLock = HT();
    const cb = auxLock.aux[0]!.coinbase.slice();
    cb[cb.length - 1] = 1;
    auxLock.aux[0] = { ...auxLock.aux[0]!, coinbase: cb };
    expect(errOf(() => snp07.check(auxLock, HTERMS()))).toBe("coinbase-shape");
  });

  it("property: heightPush is the minimal positive script number of h, read back exactly", () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 17n, max: (1n << 63n) - 1n }), (h) => {
        const p = snp07.heightPush(h)!;
        const n = p[0]!;
        expect(p.length).toBe(1 + n);
        let v = 0n;
        for (let i = n; i >= 1; i--) v = (v << 8n) | BigInt(p[i]!);
        expect(v).toBe(h);
        expect(p[n]! & 0x80).toBe(0); // positive
        if (n > 1) expect(p[n] !== 0 || (p[n - 1]! & 0x80) !== 0).toBe(true); // minimal: no needless 0x00
      }),
    );
  });

  it("template digest: binds every field of the checked template, the tree and the AuxCommits included; malformed ones have none", () => {
    const t = HT();
    const d = toHex(snp07.templateDigestOf(t));
    const tp = snp07.checkedTemplateOf(t);
    for (const [k, v] of [["height", tp.height + 1n], ["time", tp.time + 1], ["bits", tp.bits ^ 1], ["versionMask", tp.versionMask ^ 4], ["merkleNonce", tp.merkleNonce + 1], ["treeSize", tp.treeSize * 2], ["chain", "dogecoin-regtest"], ["slot", tp.slot + 1]] as const)
      expect(toHex(snp07.templateDigest({ ...tp, [k]: v })), k).not.toBe(d);
    expect(toHex(snp07.templateDigest({ ...tp, coinbaseTail: concatBytes(tp.coinbaseTail, Uint8Array.of(0)) }))).not.toBe(d);
    expect(toHex(snp07.templateDigest({ ...tp, auxBranch: [...tp.auxBranch, new Uint8Array(32)] }))).not.toBe(d);
    if (tp.aux.length > 0) {
      const a = tp.aux[0]!;
      expect(toHex(snp07.templateDigest({ ...tp, aux: [{ ...a, coinbase: concatBytes(a.coinbase, Uint8Array.of(0)) }, ...tp.aux.slice(1)] }))).not.toBe(d);
      expect(toHex(snp07.templateDigest({ ...tp, aux: tp.aux.slice(1) }))).not.toBe(d);
      expect(errOf(() => snp07.templateDigest({ ...tp, aux: [...tp.aux, a] }))).toBe("checked-template"); // a chain twice
      expect(errOf(() => snp07.templateDigest({ ...tp, aux: [{ ...a, header: new Uint8Array(79) }] }))).toBe("checked-template");
    }
    for (const bad of [{ prevBlock: new Uint8Array(31) }, { extranonceSize: 3 }, { extranonceSize: 17 }, { coinbaseBranch: Array.from({ length: 31 }, () => new Uint8Array(32)) }, { coinbaseBranch: [new Uint8Array(33)] }, { auxBranch: [new Uint8Array(31)] }, { $unknown: Uint8Array.of(0x78, 0x01) }])
      expect(errOf(() => snp07.templateDigest({ ...tp, ...bad } as snp07.CheckedTemplate)), JSON.stringify(Object.keys(bad))).toBe("checked-template");
    expect(errOf(() => snp07.templateDigest(undefined))).toBe("checked-template");
  });

  it("false refusals: a refusal the client's own check does not reproduce is a fault with the resubmit rule (P3F2-4)", () => {
    for (const code of ["block-malformed", "coinbase-mismatch", "target-not-met"]) {
      expect(snp07.falseRefusal(code, ""), code).toBe(true);
      expect(snp07.falseRefusal(code, code), code).toBe(false);
      expect(snp07.submitReactionOf(code, {}, "")).toEqual({ class: "fault", resubmit: true, retryAfter: 0n });
      expect(snp07.submitReactionOf(code, {}, code)).toEqual(snp07.reactionOf("SubmitBlock", code, {}));
    }
    for (const code of ["template-unknown", "rate-limited", "auth-invalid"]) expect(snp07.falseRefusal(code, ""), code).toBe(false);
  });

  it("receiptNames: a signed refusal the own check does not give is false-refusal, checked after every naming rule", () => {
    const b = freshBody();
    const r = signed(b);
    const s = { ...submitted(validReceiptCase.submitted), receiptPubkey: b.receiptPubkey }; // the endpoint called signs with RSK
    expect(errOf(() => snp07.receiptNames(r, s))).toBeNull();
    const refused = signed({ ...b, chains: b.chains.map((c, i) => (i === 0 ? { ...c, reason: "coinbase-mismatch" } : c)) });
    expect(errOf(() => snp07.receiptNames(refused, s))).toBe("false-refusal");
    expect(errOf(() => snp07.receiptNames(refused, { ...s, refusal: "coinbase-mismatch" }))).toBeNull(); // the own check agrees
    expect(errOf(() => snp07.receiptNames(refused, { ...s, sentAt: s.answeredAt + 10_000n }))).toBe("receipt-time"); // naming first
    // AUD-05: each height the template's, tip_height ≥ height − 1
    const lower = signed({ ...b, chains: b.chains.map((c, i) => (i === 0 ? { ...c, height: c.height - 1n } : c)) });
    expect(errOf(() => snp07.receiptNames(lower, s))).toBe("receipt-other");
    const tip = signed({ ...b, chains: b.chains.map((c, i) => (i === 0 ? { ...c, tipHeight: c.height - 2n } : c)) });
    expect(errOf(() => snp07.receiptNames(tip, s))).toBe("receipt-other");
    expect(errOf(() => snp07.receiptNames(r, { ...s, templateDigest: new Uint8Array(32).fill(9) }))).toBe("receipt-other");
  });

  it("receipt tag: \"\" and snp07-receipt-v1 are v1; any other is receipt-version before the shape or the signature (EXT-01)", () => {
    const b = freshBody();
    const r = signed(b);
    expect(errOf(() => snp07.verifyReceipt(r, myKeys(b)))).toBeNull();
    expect(errOf(() => snp07.verifyReceipt({ ...r, tag: "snp07-receipt-v1" }, myKeys(b)))).toBeNull();
    for (const tag of ["snp07-receipt-v2", "SNP07-RECEIPT-V1", " snp07-receipt-v1", "x"]) {
      expect(errOf(() => snp07.verifyReceipt({ ...r, tag }, myKeys(b))), tag).toBe("receipt-version");
      expect(errOf(() => snp07.verifyReceipt({ ...r, tag, body: { ...r.body!, $unknown: Uint8Array.of(0x78, 1) } }, []))).toBe("receipt-version");
    }
  });

  it("receipt keys count only via a service whose newest version holds the receipt's group (ATT-10)", () => {
    const b = freshBody();
    const r = signed(b);
    const other = myKeys(b).map((v) => ({ ...v, groups: ["another-group"] }));
    expect(errOf(() => snp07.verifyReceipt(r, other))).toBe("receipt-key");
    expect(errOf(() => snp07.verifyReceipt(r, [...other, { ...myKeys(b)[0]!, service: "nsp2", receiptKeys: [] }]))).toBe("receipt-key");
  });

  it("credits: a payment is taken once by hash; past its horizon or short-paid it is refused, the account unchanged; an overpayment's excess is held OVERPAID (MON-02/04/05)", () => {
    const book: snp07.Book = { versions: [{ id: "c".repeat(64), createdAt: 100n, effectiveAt: 100n, hourly: true, priceMsat: 60_000n, minHours: 1n }] };
    const v = book.versions[0]!;
    const acc: snp07.Account = { creditSeq: 0n, carry: 0n, zaps: [], graceUsed: {} };
    const pay = { order: ANY_ORDER, hash: new Uint8Array(32).fill(1), msat: 50_000n, settledAt: 1000n, version: v.id };
    const cap = 31n * 86400n;
    const first = snp07.credit(acc, pay, book, 1000n, cap);
    expect(first.error).toBeUndefined();
    expect(first.account.payments).toHaveLength(1);
    const again = snp07.credit(first.account, pay, book, 1001n, cap);
    expect([again.credited, snp07.errName(again.error), again.account]).toEqual([false, "duplicate", first.account]);
    const old = snp07.credit(acc, { ...pay, hash: new Uint8Array(32).fill(2) }, book, 1000n + cap, cap);
    expect([old.credited, snp07.errName(old.error), old.account]).toEqual([false, "payment-horizon", acc]);
    const short = snp07.credit(acc, { ...pay, receivedMsat: pay.msat - 1n }, book, 1000n, cap);
    expect([short.credited, snp07.errName(short.error), short.account]).toEqual([false, "received", acc]);
    const over = snp07.credit(acc, { ...pay, receivedMsat: pay.msat + v.priceMsat }, book, 1000n, cap);
    expect(over.excess).toEqual({ reason: snp07.HeldReason.OVERPAID, msat: v.priceMsat, capSeconds: 0n, listed: true, whole: false });
    expect(over.seconds).toBe(first.seconds); // credited at the zap request's amount, never at what was received
    // a hash stays 400 d (MAX_CAP_SECONDS) whatever the current cap (P3F3-6): a cap raised later never reopens a replay
    const later = snp07.credit(first.account, { ...pay, hash: new Uint8Array(32).fill(3), settledAt: 1000n + cap }, book, 1000n + cap, cap);
    expect(later.account.payments!.map((p) => p.hash[0])).toEqual([1, 3]);
    const max = snp07.MAX_CAP_SECONDS;
    const gone = snp07.credit(first.account, { ...pay, hash: new Uint8Array(32).fill(4), settledAt: 1000n + max }, book, 1000n + max, cap);
    expect(gone.account.payments!.map((p) => p.hash[0])).toEqual([4]);
  });

  it("tips: a churn of fabricated tips still ages into the lazy check — the timer runs from the first unchecked tip (LAT-06)", () => {
    const k = new snp07.TipTracker("flokicoin-regtest", "scrypt-aux");
    for (let i = 0; i < 30; i++) {
      const block = new Uint8Array(32).fill(i + 1);
      const prev = new Uint8Array(32).fill(i);
      k.apply(pb.ChainEvent.create({ chain: "flokicoin-regtest", kind: snp07.EventKind.CONNECTED, height: BigInt(100 + i), block, prevBlock: prev, header: new Uint8Array(80) }), i * 1000);
      if (i * 1000 >= snp07.UNCONFIRMED_REOPEN_MS) {
        expect(k.needsReopen(i * 1000), `at ${i} s`).toBe(true); // a fabricated tip never confirms: reopen
        break;
      }
      expect(k.needsReopen(i * 1000)).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------------------------- P3 R8 attacks (this SDK)

describe("snp07 P3 R8 attacks: a coinbase lock time below its height (P3F8-6)", () => {
  /** The template with its parent coinbase's sequence byte and lock time set (the tail opens with the sequence, ends with the lock). */
  const locked = (lock: number, seq = 0xfe, height?: bigint) => {
    const t = HT();
    t.coinbaseTail = t.coinbaseTail.slice();
    t.coinbaseTail[0] = seq;
    new DataView(t.coinbaseTail.buffer, t.coinbaseTail.byteOffset).setUint32(t.coinbaseTail.length - 4, lock, true);
    if (height !== undefined) t.height = height;
    return t;
  };
  const auxLocked = (lock: number) => {
    const t = HT();
    const cb = t.aux[0]!.coinbase.slice();
    new DataView(cb.buffer, cb.byteOffset).setUint32(cb.length - 4, lock, true);
    t.aux[0] = { ...t.aux[0]!, coinbase: cb };
    return t;
  };

  it("lock time 0 and every lock below the height pass; the height and above are coinbase-shape, whatever the sequence", () => {
    const h = Number(HT().height);
    for (const lock of [0, 1, h - 2, h - 1]) for (const seq of [0xff, 0xfe, 0x00]) expect(errOf(() => snp07.check(locked(lock, seq), HTERMS())), `${lock}/${seq}`).toBeNull();
    for (const lock of [h, h + 1, 0xffffffff]) expect(errOf(() => snp07.check(locked(lock), HTERMS())), String(lock)).toBe("coinbase-shape");
  });

  it("a lock of 500000000 or more is a time lock, refused even below a (claimed) height past it; the height compare is exact past 2^32", () => {
    expect(snp07.MAX_HEIGHT_LOCK).toBe(500_000_000);
    // the height push no longer matches such a height, but the shape is checked first: the lock decides
    expect(errOf(() => snp07.check(locked(snp07.MAX_HEIGHT_LOCK, 0xfe, 600_000_000n), HTERMS()))).toBe("coinbase-shape");
    expect(errOf(() => snp07.check(locked(snp07.MAX_HEIGHT_LOCK - 1, 0xfe, 600_000_000n), HTERMS()))).toBe("height-push");
    expect(errOf(() => snp07.check(locked(0xffffffff, 0xfe, 1n << 40n), HTERMS()))).toBe("coinbase-shape");
  });

  it("an aux coinbase is measured against its own AuxCommit height, not the parent's", () => {
    const ah = Number(HT().aux[0]!.height);
    const good = caseOf("checks", "1: the aux coinbase's lock time its AuxCommit height − 1: every check passes").input;
    expect(errOf(() => snp07.check(template(good.template), terms(good.terms)))).toBeNull();
    // the shape passes (the aux root, re-checked later, no longer holds the edited coinbase)
    expect(errOf(() => snp07.check(auxLocked(ah - 1), HTERMS()))).toBe("aux-merkle");
    expect(errOf(() => snp07.check(auxLocked(Number(HT().height) - 1), HTERMS()))).toBe(Number(HT().height) - 1 >= ah ? "coinbase-shape" : "aux-merkle");
    expect(errOf(() => snp07.check(auxLocked(ah), HTERMS()))).toBe("coinbase-shape");
    expect(errOf(() => snp07.check(auxLocked(snp07.MAX_HEIGHT_LOCK), HTERMS()))).toBe("coinbase-shape");
  });

  it("the error text is the reference's (Go ErrCoinbaseShape)", () => {
    expect(() => snp07.check(locked(Number(HT().height)), HTERMS())).toThrow(
      "a coinbase has not exactly one input with a null prevout (32 zero bytes, index ffffffff) and a lock time below its height",
    );
  });
});

// GO-SHARENOTE-0026: the pair rules are exported (backs, laterOf, isStillHeld), so a client judging its own kept
// receipts never mirrors them.
describe("the exported pair rules", () => {
  it("laterOf: the same server's receipt at least LATER_RECEIPT_GAP later", () => {
    const first = freshBody({ receivedAt: 1_000n });
    expect(snp07.laterOf(first, { ...first, receivedAt: 1_000n + BigInt(snp07.LATER_RECEIPT_GAP) })).toBe(true);
    expect(snp07.laterOf(first, { ...first, receivedAt: 999n + BigInt(snp07.LATER_RECEIPT_GAP) })).toBe(false);
    expect(snp07.laterOf(first, { ...first, group: "other", receivedAt: 1_000n + BigInt(snp07.LATER_RECEIPT_GAP) })).toBe(false);
    expect(snp07.laterOf(first, undefined)).toBe(false);
  });
  it("backs and isStillHeld", () => {
    const c = pb.ChainResult.create({ chain: "flc", height: 120n, tipHeight: 119n, state: snp07.State.PENDING });
    expect(snp07.backs(c, "withheld")).toBe(true);
    expect(snp07.backs({ ...c, tipHeight: 118n }, "withheld")).toBe(false);
    expect(snp07.isStillHeld(c)).toBe(true);
    expect(snp07.isStillHeld({ ...c, delivered: true })).toBe(false);
    expect(snp07.isStillHeld({ ...c, reason: "untracked" })).toBe(false);
    expect(snp07.isStillHeld({ ...c, state: snp07.State.ACCEPTED })).toBe(false);
  });
});

// HASHUB-2004: the start-second rule (L1) and the highest accepted created_at kept across a restart (M1).
describe("auth across a restart", () => {
  const req = pb.ChainInfoRequest.encode(pb.ChainInfoRequest.create({}));
  const m = snp07.METHODS.ChainInfo;
  const at = (t: number) => signEvent(snp07.authEvent("https://nsp", m, req, t), sk(SK.ALICE));
  const T = 1_800_000_000;

  it("a fractional start refuses its own second: the start rounded up", () => {
    for (const [started, createdAt, replayed] of [
      [T + 0.4, T, true],
      [T + 0.999999, T, true],
      [T + 0.4, T + 1, false],
      [T, T, false],
      [T, T - 1, true],
    ] as const) {
      const r = snp07.verifyAuth({ endpointUrl: "https://nsp", started, now: () => started + 0.5, replay: new snp07.ReplayGuard() }, at(createdAt), m, req);
      expect([started, createdAt, "refusal" in r ? r.refusal.code : "ok"]).toEqual([started, createdAt, replayed ? "auth-replayed" : "ok"]);
    }
  });

  it("an event dated ahead, accepted before a restart, is auth-replayed after it (startAfter)", () => {
    const ev = at(T + 30); // a client clock 30 s ahead: honest, in the window
    let hw = 0;
    const run1 = snp07.verifyAuth({ endpointUrl: "https://nsp", started: T - 3600, now: () => T, replay: new snp07.ReplayGuard(), accepted: (_k, c) => { hw = Math.max(hw, c); } }, ev, m, req);
    expect("key" in run1).toBe(true);
    expect(hw).toBe(T + 30);
    const restart = T + 2.4;
    const run2 = { endpointUrl: "https://nsp", started: snp07.startAfter(restart, hw), now: () => restart + 1, replay: new snp07.ReplayGuard() };
    const r = snp07.verifyAuth(run2, ev, m, req);
    expect("refusal" in r && r.refusal.code).toBe("auth-replayed");
    expect("key" in snp07.verifyAuth(run2, at(hw + 1), m, req)).toBe(true);
    expect([snp07.startAfter(restart, 0), snp07.startAfter(restart, T - 10), snp07.startAfter(restart, T + 2), snp07.startAfter(restart, 2 ** 62)]).toEqual([restart, restart, T + 3, restart]);
  });

  it("an accept the NSP could not keep is refused rate-limited, retry_after 1", () => {
    const r = snp07.verifyAuth({ endpointUrl: "https://nsp", started: 0, now: () => T, replay: new snp07.ReplayGuard(), accepted: () => { throw new Error("disk"); } }, at(T), m, req);
    expect("refusal" in r && [r.refusal.code, r.refusal.metadata.retry_after]).toEqual(["rate-limited", "1"]);
  });
});
