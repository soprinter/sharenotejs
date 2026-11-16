import fc from "fast-check";
import { concatBytes, fromHex, reversed, sha256Hex, toHex } from "../src/bytes.js";
import { formatZBit, parseZBit, target, verifyRecord } from "../src/snp01/index.js";
import { MARKER, REGISTRY, decodeHeader, encodeCompactSize } from "../src/snp02/index.js";
import {
  type ClientContext,
  type Template,
  ChainEventType,
  ChainTip,
  MAX_TIME_ROLL,
  MarkerError,
  TimeRollError,
  clampZBit,
  inRollingRange,
  maxZBitForBits,
  assembleCoinbase,
  bitsToTarget,
  buildJob,
  callAuthTemplate,
  callUrl,
  checkSubmission,
  checkTemplate,
  classifyHeader,
  headerHash,
  shareTarget,
  isBlock,
  parseBlock,
} from "../src/snp07/index.js";
import { NOW, vector } from "./helpers.js";

const V = vector("snp07.json");

// the vectors carry bytes as hex; the SDK's Template carries Uint8Array (protobuf bytes)
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function template(j: any): Template {
  return {
    id: j.id,
    announcement: j.announcement,
    height: BigInt(j.height),
    version: j.version,
    prevBlock: fromHex(j.prev_block),
    time: j.time,
    bits: j.bits,
    versionMask: j.version_mask,
    clean: j.clean,
    coinbaseHead: fromHex(j.coinbase_head),
    coinbaseMiddle: fromHex(j.coinbase_middle),
    coinbaseTail: fromHex(j.coinbase_tail),
    extranonceSize: j.extranonce_size,
    coinbaseBranch: j.coinbase_branch.map(fromHex),
    treeSize: j.tree_size,
    merkleNonce: j.merkle_nonce,
    slot: j.slot,
    auxBranch: j.aux_branch.map(fromHex),
  };
}

const T = template(V.template);
const ctx: ClientContext = {
  payoutScript: fromHex(V.payout_script),
  accepted: { id: V.accepted_announcement, fee: V.announcement_fee_ppm },
  tip: V.tip, // display order, as ChainEvents gives it
};
const J = V.job;

describe("snp07 vectors", () => {
  it("the template passes the client checks", () => {
    expect(checkTemplate(T, ctx)).toBeUndefined();
  });

  it("the vector tip is display order: the raw prev_block as tip is stale", () => {
    expect(V.tip).toBe(toHex(reversed(fromHex(V.template.prev_block))));
    expect(checkTemplate(T, { ...ctx, tip: V.template.prev_block })).toEqual({ check: 4, reason: "stale" });
  });

  it.each<{ case: string; check: number; template: unknown }>(V.dropped)("dropped: $case (check $check)", (c) => {
    expect(checkTemplate(template(c.template), ctx)?.check).toBe(c.check);
  });

  // R4-C-10: check 3 against the version the client accepted for the stream, never another one the template names
  it.each<{ case: string; accepted: string; fee_ppm: number; template: unknown; check: number | null }>(V.versions)("R4-C-10 versions: $case", (c) => {
    const got = checkTemplate(template(c.template), { ...ctx, accepted: { id: c.accepted, fee: c.fee_ppm } });
    expect(got?.check ?? null).toBe(c.check);
    if (c.check === 3 && (c.template as { announcement: string }).announcement !== c.accepted) expect(got?.reason).toBe("version");
  });

  // R4-A-08: bits that encode no target fail check 1, so no template with them reaches shareTarget or classifyHeader
  it("R4-A-08: bits with no target are dropped at check 1", () => {
    const bits = V.dropped.filter((c: { check: number }) => c.check === 1);
    expect(bits).toHaveLength(5);
    for (const c of bits) expect(checkTemplate(template(c.template), ctx)).toEqual({ check: 1, reason: "bits" });
  });

  it("the job rebuilds from the template", () => {
    const job = buildJob(T, { algorithm: J.algorithm, identity: fromHex(J.identity), zbit: { z: 8, cc: 0 }, binding: fromHex(J.binding) }, fromHex(J.extranonce));
    expect(toHex(job.zchainHash)).toBe(J.zchain_hash);
    expect(toHex(job.auxRoot)).toBe(J.aux_root);
    expect(toHex(job.commitment)).toBe(J.commitment);
    expect(toHex(job.coinbase)).toBe(J.coinbase);
    expect(toHex(job.merkleRoot)).toBe(J.merkle_root);
    const header = job.header(decodeHeader(fromHex(J.header)).nonce);
    expect(toHex(header)).toBe(J.header);
    const note = job.note(header);
    expect(toHex(note)).toBe(V.note.record);
    const v = verifyRecord(note, REGISTRY);
    expect(v.verdict).toBe(V.note.verdict);
    expect(toHex(v.hash!)).toBe(V.note.H);
    expect(isBlock(v.hash!, T.bits)).toBe(V.note.is_block);
    expect(toHex(headerHash(J.algorithm, header))).toBe(V.note.H);
  });
});

describe("snp07 client checks", () => {
  const withTail = (outputs: [bigint, Uint8Array][]) => {
    const enc = outputs.map(([v, s]) => {
      const b = new Uint8Array(8);
      for (let i = 0, x = v; i < 8; i++, x >>= 8n) b[i] = Number(x & 0xffn);
      return concatBytes(b, encodeCompactSize(s.length), s);
    });
    return { ...T, coinbaseTail: concatBytes(fromHex("ffffffff"), encodeCompactSize(outputs.length), ...enc, new Uint8Array(4)) };
  };
  const PAY = fromHex(V.payout_script);
  const NSP = fromHex(V.nsp_script);

  it.each<[string, Template, number, string]>([
    ["a branch hash of 31 bytes", { ...T, auxBranch: [new Uint8Array(31)] }, 1, "hash-size"],
    ["31 coinbase branch hashes", { ...T, coinbaseBranch: Array.from({ length: 31 }, () => new Uint8Array(32)) }, 1, "branch-length"],
    ["extra-nonce of 3 bytes", { ...T, extranonceSize: 3 }, 1, "extranonce-size"],
    ["extra-nonce of 17 bytes", { ...T, extranonceSize: 17 }, 1, "extranonce-size"],
    ["coinbase that does not parse", { ...T, coinbaseTail: T.coinbaseTail.subarray(1) }, 1, "coinbase"],
    ["the extra-nonce outside the first input's script", { ...T, coinbaseMiddle: concatBytes(T.coinbaseMiddle, T.coinbaseTail.subarray(0, 4)), coinbaseTail: T.coinbaseTail.subarray(4) }, 1, "outside-script"],
    ["a marker in an output script", withTail([[5000000000n, concatBytes(MARKER, PAY)]]), 2, "marker"],
    ["tree size 1 with a branch", { ...T, treeSize: 1 }, 2, "tree-size"],
    ["two NSP outputs", withTail([[4900000000n, PAY], [50000000n, NSP], [50000000n, NSP]]), 3, "outputs"],
    ["another announcement version than the accepted one", { ...T, announcement: "ff".repeat(32) }, 3, "version"],
    ["a stale previous block", { ...T, prevBlock: new Uint8Array(32) }, 4, "stale"],
  ])("drops %s (check %d, %s)", (_n, t, check, reason) => {
    expect(checkTemplate(t, ctx)).toEqual({ check, reason });
  });

  it("zero-value outputs to anyone, an NSP output at exactly the fee, and no NSP output at all are fine", () => {
    expect(checkTemplate(withTail([[4950000000n, PAY], [50000000n, NSP], [0n, fromHex("6a00")]]), ctx)).toBeUndefined();
    expect(checkTemplate(withTail([[5000000000n, PAY]]), ctx)).toBeUndefined();
    expect(checkTemplate(withTail([[4950000000n, PAY], [50000001n, NSP]]), ctx)).toEqual({ check: 3, reason: "fee" });
  });

  it("without a fee the NSP gets nothing", () => {
    const noFee = { ...ctx, accepted: { id: V.accepted_announcement } };
    expect(checkTemplate(T, noFee)).toEqual({ check: 3, reason: "fee" });
    expect(checkTemplate(withTail([[5000000000n, PAY]]), noFee)).toBeUndefined();
  });

  it("the tip is compared in display order", () => {
    const prev = Uint8Array.from({ length: 32 }, (_, i) => i);
    const t = { ...T, prevBlock: prev };
    expect(checkTemplate(t, { ...ctx, tip: toHex(reversed(prev)) })).toBeUndefined();
    expect(checkTemplate(t, { ...ctx, tip: toHex(prev) })).toEqual({ check: 4, reason: "stale" });
  });

  it("jobs: version rolling only within the mask, extra-nonce size, -aux only, no extra marker", () => {
    const f = { algorithm: "sha256d-aux", identity: fromHex(J.identity), zbit: { z: 8, cc: 0 }, binding: fromHex(J.binding) };
    const job = buildJob(T, f, fromHex(J.extranonce));
    expect(decodeHeader(job.header(1, { version: T.version | 0x2000 })).version).toBe(T.version | 0x2000);
    expect(() => job.header(1, { version: T.version | 1 })).toThrow(RangeError);
    expect(decodeHeader(job.header(1, { time: T.time + 5 })).time).toBe(T.time + 5);
    expect(() => buildJob(T, f, new Uint8Array(7))).toThrow(TypeError);
    expect(() => buildJob(T, { ...f, algorithm: "sha256d" }, fromHex(J.extranonce))).toThrow(TypeError);
    expect(() => buildJob(T, f, concatBytes(MARKER, new Uint8Array(4)))).toThrow(MarkerError);
    expect(() => assembleCoinbase(T, new Uint8Array(43), fromHex(J.extranonce))).toThrow(TypeError);
  });

  it("property: a job on a checked template mines notes whose proof verifies up to the work", () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 8, maxLength: 8 }), fc.uint8Array({ maxLength: 40 }), fc.nat(), (en, binding, nonce) => {
      let job;
      try {
        job = buildJob(T, { algorithm: "sha256d-aux", identity: fromHex(J.identity), zbit: { z: 1, cc: 0 }, binding }, en);
      } catch {
        return; // an extra-nonce that forms a marker is refused
      }
      const v = verifyRecord(job.note(job.header(nonce)), REGISTRY);
      expect(v.verdict === "ATTRIBUTED" || v.reason === "5.4").toBe(true);
    }), { numRuns: 60 });
  });
});

describe("snp07 time rolling, markers, block Z-bits", () => {
  const f = { algorithm: "sha256d-aux", identity: fromHex(J.identity), zbit: { z: 8, cc: 0 }, binding: fromHex(J.binding) };

  it("the header time rolls from time to time + 600", () => {
    expect(MAX_TIME_ROLL).toBe(600);
    const job = buildJob(T, f, fromHex(J.extranonce));
    for (const [d, ok] of [[-1, false], [0, true], [1, true], [599, true], [600, true], [601, false]] as const) {
      expect([d, inRollingRange(T, T.time + d)]).toEqual([d, ok]);
      if (ok) expect(decodeHeader(job.header(7, { time: T.time + d })).time).toBe(T.time + d);
      else expect(() => job.header(7, { time: T.time + d })).toThrow(TimeRollError);
    }
    expect(decodeHeader(job.header(7)).time).toBe(T.time);
    expect(inRollingRange({ time: 0xffffff00 }, 0xffffffff)).toBe(true);
    expect(inRollingRange({ time: 0xfffffda6 }, 0xffffffff)).toBe(false);
    expect(inRollingRange(T, T.time + 0.5)).toBe(false);
  });

  it("refuses an extra-nonce or an aux root that adds a commitment marker", () => {
    const n = T.extranonceSize;
    const refused = (t: typeof T, en: Uint8Array, fields = f) => {
      try {
        buildJob(t, fields, en);
      } catch (e) {
        return e instanceof MarkerError ? e.part : "other";
      }
      return undefined;
    };
    expect(refused(T, concatBytes(MARKER, new Uint8Array(n - 4)))).toBe("extranonce");
    expect(refused(T, concatBytes(new Uint8Array(n - 4), MARKER))).toBe("extranonce");
    expect(refused(T, concatBytes(new Uint8Array(2), MARKER, new Uint8Array(n - 6)))).toBe("extranonce");
    expect(refused(T, concatBytes(new Uint8Array(n - 3), Uint8Array.of(0xfa, 0xbe, 0x6d)))).toBeUndefined();
    // across the extra-nonce's edges
    expect(refused({ ...T, coinbaseTail: concatBytes(Uint8Array.of(0x6d, 0x6d), T.coinbaseTail) }, concatBytes(new Uint8Array(n - 2), Uint8Array.of(0xfa, 0xbe)))).toBe("extranonce");
    expect(refused({ ...T, coinbaseMiddle: concatBytes(T.coinbaseMiddle, Uint8Array.of(0xfa, 0xbe)) }, concatBytes(Uint8Array.of(0x6d, 0x6d), new Uint8Array(n - 2)))).toBe("extranonce");
    // the root's last committed byte FA followed by tree_size BE 6D 6D: a marker across the root's end
    const t = { ...T, treeSize: 0x006d6dbe };
    let hit = 0;
    for (let b = 0; b < 4096 && hit < 2; b++) {
      const binding = Uint8Array.of(b >> 8, b & 0xff);
      let commitment: Uint8Array | undefined;
      try {
        commitment = buildJob({ ...T }, { ...f, binding }, new Uint8Array(n)).commitment;
      } catch {
        continue;
      }
      if (commitment[35] !== 0xfa) {
        expect(refused(t, new Uint8Array(n), { ...f, binding })).not.toBe("aux-root");
        continue;
      }
      expect(refused(t, new Uint8Array(n), { ...f, binding })).toBe("aux-root");
      hit++;
    }
    expect(hit).toBe(2);
  });

  it("the largest Z-bit whose target reaches the parent's, and clamping to it", () => {
    for (const [bits, want] of [
      [0x207fffff, "1z00"], [0x1d00ffff, "32z00"], [0x17034219, "78z29"], [0x1903a30c, "62z13"],
      [0x20008000, "9z00"], [0x21008000, "1z00"], [0x01010000, "255z99"],
    ] as const) {
      const m = maxZBitForBits(bits)!;
      expect([bits, formatZBit(m)]).toEqual([bits, want]);
      const t = bitsToTarget(bits);
      expect(target(m) >= t).toBe(true);
      const next = m.cc === 99 ? { z: m.z + 1, cc: 0 } : { z: m.z, cc: m.cc + 1 };
      if (m.z !== 255 || m.cc !== 99) expect(target(next) < t).toBe(true);
    }
    for (const bits of [0, 0x1d80ffff, 0x2100ffff, 0x21010000, 0xff7fffff]) expect(maxZBitForBits(bits)).toBeUndefined();
    const z = (s: string) => parseZBit(s)!;
    expect(clampZBit(z("20z00"), 0x207fffff)).toEqual(z("1z00"));
    expect(clampZBit(z("1z00"), 0x207fffff)).toEqual(z("1z00"));
    expect(clampZBit(z("20z00"), 0x17034219)).toEqual(z("20z00"));
    expect(clampZBit(z("33z00"), 0x1d00ffff)).toEqual(z("32z00"));
    expect(clampZBit(z("20z00"), 0)).toBeUndefined();
    expect(() => clampZBit({ z: 0, cc: 0 }, 0x207fffff)).toThrow(RangeError);
  });
});

describe("snp07 transport, blocks, tips", () => {
  it("call URLs and auth", () => {
    expect(callUrl("https://nsp.example", "WorkStream")).toBe("https://nsp.example/snp07.v1.Templates/WorkStream");
    const msg = Uint8Array.of(1, 2, 3);
    expect(callAuthTemplate("https://nsp.example", "SubmitBlock", NOW, msg).tags).toEqual([
      ["u", "https://nsp.example/snp07.v1.Templates/SubmitBlock"],
      ["method", "POST"],
      ["payload", sha256Hex(msg)],
    ]);
    expect(callAuthTemplate("https://nsp.example", "ChainEvents", NOW).tags.length).toBe(2);
    expect(() => callAuthTemplate("https://nsp.example", "WorkStream", NOW)).toThrow(TypeError);
  });

  it("compact bits", () => {
    expect(bitsToTarget(0x1e0fffff)).toBe(0x0fffffn << (8n * 27n));
    expect(bitsToTarget(0x207fffff)).toBe(0x7fffffn << (8n * 29n));
    expect(bitsToTarget(0x03123456)).toBe(0x123456n);
    expect(bitsToTarget(0x02123456)).toBe(0x1234n);
    expect(() => bitsToTarget(0x1e800000)).toThrow(RangeError);
    expect(() => bitsToTarget(0x22010000)).toThrow(RangeError);
    expect(isBlock(new Uint8Array(32), 0x1d00ffff)).toBe(true);
    expect(isBlock(new Uint8Array(32).fill(0xff), 0x207fffff)).toBe(false);
    expect(() => headerHash("sha256d", new Uint8Array(80))).toThrow(TypeError);
  });

  it("tracks the tip through connects and disconnects", () => {
    const tip = new ChainTip();
    expect(tip.tip).toBeUndefined();
    tip.apply({ type: ChainEventType.CONNECTED, height: 1n, block: "b1", prevBlock: "b0" });
    tip.apply({ type: ChainEventType.CONNECTED, height: 2n, block: "b2", prevBlock: "b1" });
    expect(tip.tip).toBe("b2");
    tip.apply({ type: ChainEventType.DISCONNECTED, height: 2n, block: "b2", prevBlock: "b1" });
    expect(tip.tip).toBe("b1");
    tip.apply({ type: ChainEventType.DISCONNECTED, height: 9n, block: "zz", prevBlock: "yy" });
    expect(tip.tip).toBe("b1");
    tip.apply({ type: ChainEventType.TYPE_UNSPECIFIED, height: 0n, block: "x", prevBlock: "y" });
    expect(tip.tip).toBe("b1");
  });
});

describe("snp07 NSP answers (R2-A-01, -02, -03)", () => {
  it("answers each submission: every header clearing bits is a block, share or not; a block sent again answers its earlier result", () => {
    const n = V.nsp;
    const ids = n.streams.flatMap((st: { templates: string[] }) => st.templates);
    expect(new Set(ids).size).toBe(ids.length);
    const submitted = new Set<string>();
    let noShare = false;
    for (const c of n.submissions) {
      const rec = fromHex(c.record);
      let got: { answer: string; block: string | null; share: boolean | null } = { answer: "INVALID_ARGUMENT", block: null, share: null };
      const p = parseBlock(rec);
      if (p.ok && submitted.has(p.block.id)) got = { answer: "earlier", block: p.block.id, share: p.block.share };
      else if (p.ok && (!c.served.includes(c.template_id) || !n.templates[c.template_id])) got = { ...got, answer: "NOT_FOUND" };
      else if (p.ok) {
        const r = checkSubmission(template(n.templates[c.template_id]), rec);
        if (r.ok) {
          submitted.add(r.block.id);
          got = { answer: "submit", block: r.block.id, share: r.block.share };
          if (!r.block.share) noShare = true;
        }
      }
      expect(got, c.case).toEqual({ answer: c.expect, block: c.block, share: c.share });
    }
    expect(noShare).toBe(true);
  });

  it("refuses records that are not merged ones, and bits that encode no target", () => {
    expect(parseBlock(new Uint8Array([1, 2, 3])).ok).toBe(false);
    expect(checkSubmission({ bits: 0x01800000, time: T.time }, fromHex(V.note.record)).ok).toBe(false);
    expect(checkSubmission(T, fromHex(V.note.record))).toMatchObject({ ok: true, block: { share: true } });
  });
});

// R3-A-16: a job's share target is the easier of T(z) and the parent target of bits; a client submits every header
// that clears bits, a block that is no share included (SNP-07 §Blocks).
describe("R3-A-16 share targets and headers", () => {
  const hex64 = (n: bigint) => n.toString(16).padStart(64, "0");
  it("share_targets, headers and the job's share target", () => {
    expect(V.share_targets.length).toBeGreaterThan(0);
    for (const c of V.share_targets) {
      expect(hex64(shareTarget(parseZBit(c.zbit)!, c.bits)), c.case).toBe(c.share_target);
      expect(hex64(bitsToTarget(c.bits)), c.case).toBe(c.block_target);
    }
    expect(V.headers.length).toBeGreaterThan(0);
    for (const c of V.headers) expect(classifyHeader(fromHex(c.H), parseZBit(c.zbit)!, c.bits), c.case).toEqual({ share: c.share, block: c.block, submit: c.submit });
    const j = V.job;
    const job = buildJob(template(V.template), { algorithm: j.algorithm, identity: fromHex(j.identity), zbit: parseZBit(j.zbit)!, binding: fromHex(j.binding) }, fromHex(j.extranonce));
    expect(hex64(job.shareTarget())).toBe(j.share_target);
    expect(() => shareTarget(parseZBit("8z00")!, 0)).toThrow(RangeError);
    expect(() => classifyHeader(new Uint8Array(32), { z: 0, cc: 0 }, 0x207fffff)).toThrow(RangeError);
  });
});

// R5-D-12: check 3 drops a template whose outputs sum past 2^64 - 1, and every template under a fee above 10^6 ppm,
// as go-sharenote and sharenotelib do; a fee that is no non-negative integer is a caller error.
describe("R5-D-12 check 3 bounds", () => {
  it("outputs summing past 2^64 - 1 are dropped (value)", () => {
    const c = V.dropped.find((d: { case: string }) => d.case === "outputs summing past 2^64 - 1, all to the client");
    expect(checkTemplate(template(c.template), ctx)).toEqual({ check: 3, reason: "value" });
  });

  it("a fee above 1000000 ppm drops every template (fee-terms)", () => {
    const over = V.versions.filter((v: { fee_ppm: number }) => v.fee_ppm > 1_000_000);
    expect(over).toHaveLength(2);
    for (const v of over) expect(checkTemplate(template(v.template), { ...ctx, accepted: { id: v.accepted, fee: v.fee_ppm } })).toEqual({ check: 3, reason: "fee-terms" });
  });

  it("a fee that is not a non-negative integer throws", () => {
    for (const fee of [-1, 0.5, Number.NaN]) expect(() => checkTemplate(T, { ...ctx, accepted: { ...ctx.accepted, fee } })).toThrow(TypeError);
  });
});
