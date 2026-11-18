import fc from "fast-check";
import { bytesEqual, concatBytes, fromHex, toHex, u32le } from "../src/bytes.js";
import { type RecordFields, decodeRecord, sha256d, verifyRecord, weight } from "../src/snp01/index.js";
import {
  CollisionError,
  MAX_AUX_HEIGHT,
  MAX_BRANCH,
  MARKER,
  REGISTRY,
  SHA256D_AUX,
  type Proof,
  branchRoot,
  buildAuxTree,
  buildMergedNote,
  commitment,
  decodeHeader,
  encodeCompactSize,
  encodeHeader,
  estimateHashrate,
  heightFor,
  isAuxAlgorithm,
  merkleBranch,
  merkleRoot,
  packProof,
  parseCoinbase,
  readCommitment,
  readCompactSize,
  slot,
  splitCoinbase,
  unpackProof,
  zchainHash,
  zchainHeader,
} from "../src/snp02/index.js";
import { SK, pkBytes, vector } from "./helpers.js";

const V = vector("snp02-merged.json");

describe("snp02 vectors", () => {
  for (const vec of V.vectors) {
    describe(vec.algorithm, () => {
      const rec = fromHex(vec.record);
      const f = (decodeRecord(rec) as { fields: RecordFields }).fields;
      const proof = unpackProof(f.nonce)!;

      it("the valid note is ATTRIBUTED with its H", () => {
        const v = verifyRecord(rec, REGISTRY);
        expect(v.verdict).toBe(vec.verdict);
        expect(toHex(v.hash!)).toBe(vec.H);
        expect(rec.length).toBe(vec.size);
      });

      it("z-chain hash, slot and aux root", () => {
        expect(toHex(zchainHash(f))).toBe(vec.zchain_hash);
        expect(slot(1, proof.auxBranch.length)).toBe(vec.slot);
        expect(proof.auxMask).toBe(vec.slot);
        expect(toHex(branchRoot(zchainHash(f), proof.auxBranch, proof.auxMask))).toBe(vec.aux_root);
        const c = readCommitment(parseCoinbase(proof.coinbase)!.inputs[0]!.script)!;
        expect(toHex(c.auxRoot)).toBe(vec.aux_root);
        expect([c.treeSize, c.merkleNonce]).toEqual([4, 1]);
      });

      it("proof unpacks and the note rebuilds byte for byte", () => {
        expect(toHex(packProof(proof))).toBe(toHex(f.nonce));
        const { nonce: _n, ...head } = f;
        expect(toHex(buildMergedNote({ fields: head, proof }))).toBe(vec.record);
      });

      it.each<{ case: string; check: string; record: string }>(vec.rejects)("rejects: $case ($check)", (c) => {
        const v = verifyRecord(fromHex(c.record), REGISTRY);
        expect([v.verdict, v.check, v.reason]).toEqual(["REJECT", 5, c.check]);
      });
    });
  }

  it("an unknown -aux algorithm is SKIP", () => {
    expect(verifyRecord(fromHex(V.skip.record), REGISTRY)).toMatchObject({ verdict: V.skip.verdict, check: 3 });
  });

  it("the spec's example: H is a share for 4z00 but not a block for bits 1e0fffff", () => {
    const vec = V.vectors.find((v: { algorithm: string }) => v.algorithm === "scrypt-aux");
    expect(vec.H).toBe("0ac77cf95931e11f2c628dff19e6928cd1ff355fe7fcd67cb1260bc2c84126ad");
    const parentTarget = 0x0fffffn << (8n * (0x1en - 3n));
    expect(BigInt("0x" + vec.H) > parentTarget).toBe(true);
  });

  it("SNP-01 alone does not know -aux algorithms", () => {
    expect(verifyRecord(fromHex(V.vectors[0].record))).toMatchObject({ verdict: "SKIP", check: 3 });
  });
});

describe("snp02 slot and trees", () => {
  it("the spec's slot example and h = 0", () => {
    expect(slot(1, 2)).toBe(1);
    expect(slot(12345, 0)).toBe(0);
    expect(() => slot(1, 31)).toThrow(RangeError);
    expect(() => slot(1, -1)).toThrow(RangeError);
  });

  it("the z-chain's lowest bits are …1001110", () => {
    expect((0x534e & 0x7f).toString(2)).toBe("1001110");
  });

  it("property: two chains share a slot exactly when their ids agree in the lowest h bits", () => {
    fc.assert(fc.property(fc.nat(), fc.nat({ max: 0xffff }), fc.nat({ max: 0xffff }), fc.integer({ min: 0, max: 16 }), (n, a, b, h) => {
      const same = slot(n, h, a) === slot(n, h, b);
      expect(same).toBe((a & (2 ** h - 1)) === (b & (2 ** h - 1)));
    }));
  });

  it("the spec's branch example: [#3, #2] with mask 0b01", () => {
    const leaves = [0, 1, 2, 3].map((i) => sha256d(Uint8Array.of(i)));
    const n1 = sha256d(concatBytes(leaves[0]!, leaves[1]!));
    const n2 = sha256d(concatBytes(leaves[2]!, leaves[3]!));
    const root = sha256d(concatBytes(n1, n2));
    expect(merkleBranch(leaves, 1)).toEqual([leaves[0], n2]);
    expect(branchRoot(leaves[1]!, [leaves[0]!, n2], 0b01)).toEqual(root);
    expect(merkleRoot(leaves)).toEqual(root);
    expect(branchRoot(leaves[1]!, [n2, leaves[0]!], 0b01)).not.toEqual(root); // order matters
    expect(() => merkleRoot(leaves.slice(0, 3))).toThrow(RangeError);
    expect(() => merkleBranch(leaves, 4)).toThrow(RangeError);
  });

  it("property: every leaf's branch climbs to the root", () => {
    fc.assert(fc.property(fc.integer({ min: 0, max: 5 }), fc.nat(), (h, seed) => {
      const leaves = Array.from({ length: 2 ** h }, (_, i) => sha256d(u32le((seed + i) >>> 0)));
      const root = merkleRoot(leaves);
      leaves.forEach((l, i) => expect(branchRoot(l, merkleBranch(leaves, i), i)).toEqual(root));
    }));
  });

  it("buildAuxTree: alone, h = 0 and the hash is the root", () => {
    const zh = sha256d(Uint8Array.of(1));
    const t = buildAuxTree([{ chainId: 0x534e, hash: zh }], 7);
    expect([t.h, t.treeSize]).toEqual([0, 1]);
    expect(t.root).toEqual(zh);
    expect(t.branches.get(0x534e)).toEqual([]);
    expect(() => buildAuxTree([])).toThrow(RangeError);
    expect(() => buildAuxTree([{ chainId: 1, hash: zh }, { chainId: 1, hash: zh }])).toThrow(RangeError);
    // 0x534e and 0x534e + 2^30 agree in the lowest 30 bits: no height separates them
    expect(() => buildAuxTree([{ chainId: 0x534e, hash: zh }, { chainId: 0x534e + 2 ** 30, hash: zh }], 0, undefined, MAX_BRANCH)).toThrow(RangeError);
  });

  it("heightFor: today's chains need height 4; the cap of 8 refuses ids equal in their lowest 8 bits, naming both (§17)", () => {
    const registry = [0x534e, 0x62, 0x3f, 0x10, 0xa8, 0x21];
    expect(heightFor(registry, MAX_AUX_HEIGHT)).toBe(4);
    expect(heightFor([0x534e], MAX_AUX_HEIGHT)).toBe(0);
    let err: unknown;
    try {
      heightFor([0x544e, 0x534e], MAX_AUX_HEIGHT);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(CollisionError);
    expect([(err as CollisionError).a, (err as CollisionError).b, (err as CollisionError).max]).toEqual([0x534e, 0x544e, 8]);
    expect(heightFor([0x544e, 0x534e], 9)).toBe(9); // separated one level above the cap
    expect(() => heightFor([1, 1], 8)).toThrow(CollisionError);
    expect(() => heightFor([1, 1 | (1 << 8)], 8)).toThrow(CollisionError);
    expect(() => heightFor([], 8)).toThrow(RangeError);
    expect(() => heightFor([1], 31)).toThrow(RangeError);
    expect(() => buildAuxTree([{ chainId: 0x534e, hash: new Uint8Array(32) }, { chainId: 0x544e, hash: new Uint8Array(32) }])).toThrow(CollisionError);
  });

  it("property: heightFor is the smallest height whose low bits separate the ids, for every nonce", () => {
    fc.assert(
      fc.property(fc.uniqueArray(fc.nat({ max: 0xffff }), { minLength: 1, maxLength: 8 }), fc.nat(), (ids, nonce) => {
        let h: number;
        try {
          h = heightFor(ids, MAX_AUX_HEIGHT);
        } catch (e) {
          expect(e).toBeInstanceOf(CollisionError);
          expect(new Set(ids.map((id) => slot(nonce, MAX_AUX_HEIGHT, id))).size).toBeLessThan(ids.length);
          return;
        }
        expect(new Set(ids.map((id) => slot(nonce, h, id))).size).toBe(ids.length);
        if (h > 0) expect(new Set(ids.map((id) => slot(nonce, h - 1, id))).size).toBeLessThan(ids.length);
      }),
    );
  });

  it("property: buildAuxTree separates chains and each branch reaches the root at its slot", () => {
    fc.assert(fc.property(fc.uniqueArray(fc.nat({ max: 0xffff }), { minLength: 1, maxLength: 6 }), fc.nat(), (ids, nonce) => {
      const chains = ids.map((chainId) => ({ chainId, hash: sha256d(u32le(chainId)) }));
      const t = buildAuxTree(chains, nonce, undefined, MAX_BRANCH);
      expect(new Set(t.slots.values()).size).toBe(chains.length);
      for (const c of chains) {
        expect(t.slots.get(c.chainId)).toBe(slot(nonce, t.h, c.chainId));
        expect(branchRoot(c.hash, t.branches.get(c.chainId)!, t.slots.get(c.chainId)!)).toEqual(t.root);
      }
      if (t.h > 0) {
        const lower = new Set(ids.map((id) => slot(nonce, t.h - 1, id)));
        expect(lower.size).toBeLessThan(ids.length); // the smallest height that separates them
      }
    }));
  });

  it("commitment: marker, root reversed, size and nonce little-endian; read back", () => {
    const root = sha256d(Uint8Array.of(9));
    const c = commitment(root, 4, 1);
    expect(c.length).toBe(44);
    expect(toHex(c)).toBe("fabe6d6d" + toHex(root.slice().reverse()) + "04000000" + "01000000");
    expect(readCommitment(concatBytes(Uint8Array.of(3, 1, 0, 0, 44), c))).toEqual({ auxRoot: root, treeSize: 4, merkleNonce: 1 });
    expect(readCommitment(c.subarray(0, 43))).toBeUndefined(); // root etc. not within the script
    expect(readCommitment(concatBytes(c, MARKER))).toBeUndefined(); // marker twice
    expect(readCommitment(new Uint8Array(50))).toBeUndefined();
    expect(() => commitment(new Uint8Array(31), 1, 0)).toThrow(TypeError);
  });
});

describe("snp02 coinbase and proof", () => {
  const vec = V.vectors[0];
  const proof = unpackProof((decodeRecord(fromHex(vec.record)) as { fields: RecordFields }).fields.nonce)!;

  it("parses the vector coinbase", () => {
    const cb = parseCoinbase(proof.coinbase)!;
    expect(cb.inputs.length).toBe(1);
    expect(cb.outputs).toEqual([{ value: 5000000000n, script: Uint8Array.of(0x51) }]);
    expect(cb.lockTime).toBe(0);
    expect(cb.version).toBe(1);
  });

  it("refuses coinbases that do not parse", () => {
    const cb = proof.coinbase;
    expect(parseCoinbase(concatBytes(cb, Uint8Array.of(0)))).toBeUndefined(); // trailing
    expect(parseCoinbase(cb.subarray(0, cb.length - 1))).toBeUndefined(); // cut short
    expect(parseCoinbase(concatBytes(cb.subarray(0, 4), Uint8Array.of(0), cb.subarray(5)))).toBeUndefined(); // 0 inputs
    expect(parseCoinbase(new Uint8Array(3))).toBeUndefined();
  });

  it("splitCoinbase: a coinbase at the start of longer data, and the bytes after it", () => {
    const cb = proof.coinbase;
    const tail = Uint8Array.of(1, 2, 3);
    const s = splitCoinbase(concatBytes(cb, tail))!;
    expect(toHex(s.coinbase)).toBe(toHex(cb));
    expect(toHex(s.rest)).toBe(toHex(tail));
    expect(splitCoinbase(cb)!.rest.length).toBe(0);
    expect(splitCoinbase(cb.subarray(0, cb.length - 1))).toBeUndefined(); // lock time cut short
    expect(splitCoinbase(concatBytes(cb.subarray(0, 4), Uint8Array.of(0), cb.subarray(5)))).toBeUndefined(); // 0 inputs
    expect(splitCoinbase(new Uint8Array(3))).toBeUndefined();
  });

  it("compact sizes: minimal only", () => {
    expect(toHex(encodeCompactSize(0xfc))).toBe("fc");
    expect(toHex(encodeCompactSize(0xfd))).toBe("fdfd00");
    expect(toHex(encodeCompactSize(0x10000))).toBe("fe00000100");
    expect(toHex(encodeCompactSize(0x100000000n))).toBe("ff0000000001000000");
    expect(readCompactSize(fromHex("fdfc00"), 0)).toBeUndefined();
    expect(readCompactSize(fromHex("feffff0000"), 0)).toBeUndefined();
    expect(readCompactSize(fromHex("ffffffffff00000000"), 0)).toBeUndefined();
    expect(readCompactSize(fromHex("fd00"), 0)).toBeUndefined();
    expect(readCompactSize(new Uint8Array(), 0)).toBeUndefined();
    expect(() => encodeCompactSize(-1)).toThrow(RangeError);
  });

  it("property: compact sizes round-trip", () => {
    fc.assert(fc.property(fc.bigInt({ min: 0n, max: (1n << 64n) - 1n }), (v) => {
      const e = encodeCompactSize(v);
      expect(readCompactSize(e, 0)).toEqual({ value: v, next: e.length });
    }));
  });

  it("fuzz: parseCoinbase never throws, and what parses re-serializes to the input", () => {
    const ser = (c: NonNullable<ReturnType<typeof parseCoinbase>>) =>
      concatBytes(
        u32le(c.version),
        encodeCompactSize(c.inputs.length),
        ...c.inputs.flatMap((i) => [i.prevout, encodeCompactSize(i.script.length), i.script, u32le(i.sequence)]),
        encodeCompactSize(c.outputs.length),
        ...c.outputs.flatMap((o) => {
          const v = new Uint8Array(8);
          for (let k = 0, x = o.value; k < 8; k++, x >>= 8n) v[k] = Number(x & 0xffn);
          return [v, encodeCompactSize(o.script.length), o.script];
        }),
        u32le(c.lockTime),
      );
    fc.assert(fc.property(fc.uint8Array({ maxLength: 160 }), fc.nat({ max: 200 }), (b, cut) => {
      for (const x of [b, concatBytes(proof.coinbase.subarray(0, cut), b)]) {
        const c = parseCoinbase(x);
        if (c) expect(toHex(ser(c))).toBe(toHex(x));
      }
    }));
  });

  it("proof: refuses what does not unpack", () => {
    const n = packProof(proof);
    expect(unpackProof(concatBytes(n, Uint8Array.of(0)))).toBeUndefined();
    expect(unpackProof(n.subarray(0, n.length - 1))).toBeUndefined();
    expect(unpackProof(n.subarray(0, 81))).toBeUndefined();
    const big: Proof = { ...proof, auxBranch: Array.from({ length: 31 }, () => new Uint8Array(32)) };
    expect(() => packProof(big)).toThrow(RangeError);
    expect(() => packProof({ ...proof, header: new Uint8Array(79) })).toThrow(TypeError);
    expect(() => packProof({ ...proof, auxBranch: [new Uint8Array(31)] })).toThrow(TypeError);
    expect(() => packProof({ ...proof, coinbase: new Uint8Array(65500) })).toThrow(RangeError);
  });

  const arbProof = fc.record({
    header: fc.uint8Array({ minLength: 80, maxLength: 80 }),
    coinbase: fc.uint8Array({ maxLength: 300 }),
    coinbaseBranch: fc.array(fc.uint8Array({ minLength: 32, maxLength: 32 }), { maxLength: 30 }),
    auxBranch: fc.array(fc.uint8Array({ minLength: 32, maxLength: 32 }), { maxLength: 30 }),
    auxMask: fc.nat({ max: 0xffffffff }),
  });

  it("property: unpack inverts pack", () => {
    fc.assert(fc.property(arbProof, (p) => {
      expect(unpackProof(packProof(p))).toEqual(p);
    }));
  });

  it("fuzz: unpackProof never throws and only accepts what it re-packs exactly", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 400 }), (b) => {
      const p = unpackProof(b);
      if (p) expect(toHex(packProof(p))).toBe(toHex(b));
    }));
  });

  it("parent headers round-trip", () => {
    const h = decodeHeader(proof.header);
    expect(toHex(encodeHeader(h))).toBe(toHex(proof.header));
    expect(h.bits).toBe(0x1e0fffff);
    expect(h.version).toBe(0x20000000);
    expect(() => decodeHeader(new Uint8Array(79))).toThrow(TypeError);
    expect(() => encodeHeader({ ...h, prevBlock: new Uint8Array(1) })).toThrow(TypeError);
  });
});

/** Builds a sha256d-aux merged note from scratch as SNP-02 §Building does; `tweak` breaks one piece. */
function build(z: number, tweak: (s: Steps) => void = () => {}) {
  const fields = { algorithm: "sha256d-aux", identity: pkBytes(SK.ALICE), zbit: { z, cc: 0 }, binding: fromHex("ab".repeat(32)) };
  const s: Steps = { fields, merkleNonce: 5, other: [{ chainId: 0x0001, hash: sha256d(Uint8Array.of(7)) }], extraScript: new Uint8Array(), sizeOverride: undefined, maskOverride: undefined, cbBranchOverride: undefined, nonceStart: 0, firstHeader: false };
  tweak(s);
  const tree = buildAuxTree([{ chainId: 0x534e, hash: zchainHash(s.fields) }, ...s.other], s.merkleNonce);
  const script = concatBytes(Uint8Array.of(3, 1, 0, 0, 44), commitment(tree.root, s.sizeOverride ?? tree.treeSize, s.merkleNonce), Uint8Array.of(4, 0, 0, 0, 0), s.extraScript);
  const coinbase = concatBytes(u32le(1), Uint8Array.of(1), new Uint8Array(32), fromHex("ffffffff"), encodeCompactSize(script.length), script, fromHex("ffffffff"), Uint8Array.of(1), fromHex("00f2052a01000000"), Uint8Array.of(1, 0x51), u32le(0));
  const tx2 = sha256d(Uint8Array.of(2));
  const merkleRootHash = sha256d(concatBytes(sha256d(coinbase), tx2));
  for (let nonce = s.nonceStart; ; nonce++) {
    const header = encodeHeader({ version: 0x20000000, prevBlock: new Uint8Array(32).fill(0x11), merkleRoot: merkleRootHash, time: 1731000000, bits: 0x207fffff, nonce });
    const proof: Proof = { header, coinbase, coinbaseBranch: s.cbBranchOverride ?? [tx2], auxBranch: tree.branches.get(0x534e)!, auxMask: s.maskOverride ?? tree.slots.get(0x534e)! };
    const rec = buildMergedNote({ fields: s.fields, proof });
    const v = verifyRecord(rec, REGISTRY);
    if (s.firstHeader || v.verdict === "ATTRIBUTED" || v.reason !== "5.4") return { rec, v, tree };
  }
}
interface Steps {
  fields: Omit<RecordFields, "nonce">;
  merkleNonce: number;
  other: { chainId: number; hash: Uint8Array }[];
  extraScript: Uint8Array;
  sizeOverride: number | undefined;
  maskOverride: number | undefined;
  cbBranchOverride: Uint8Array[] | undefined;
  nonceStart: number;
  firstHeader: boolean;
}

describe("snp02 building and verification", () => {
  it("builds a merged note beside another merged chain that verifies ATTRIBUTED", () => {
    const { rec, v, tree } = build(6);
    expect(v.verdict).toBe("ATTRIBUTED");
    expect(tree.h).toBeGreaterThan(0);
    // the z-chain header is the record with an empty nonce
    expect(toHex(zchainHeader(v.fields!)).endsWith("0000")).toBe(true);
    expect(rec.length).toBeGreaterThan(300);
  });

  it.each<[string, (s: Steps) => void, string]>([
    ["side mask not the slot", (s) => (s.maskOverride = 3), "5.3"],
    ["tree size not 2^h", (s) => (s.sizeOverride = 8), "5.3"],
    ["a second marker in the script", (s) => (s.extraScript = concatBytes(Uint8Array.of(4), MARKER)), "5.3"],
    ["wrong coinbase branch", (s) => (s.cbBranchOverride = [new Uint8Array(32)]), "5.2"],
    ["empty coinbase branch", (s) => (s.cbBranchOverride = []), "5.2"],
  ])("%s → REJECT %s", (_n, tweak, reason) => {
    expect(build(1, tweak).v).toMatchObject({ verdict: "REJECT", check: 5, reason });
  });

  it("relabelling any z-chain header field after mining fails 5.3", () => {
    const { rec } = build(1);
    const f = (decodeRecord(rec) as { fields: RecordFields }).fields;
    const proof = unpackProof(f.nonce)!;
    const relabel = (g: Partial<RecordFields>) => verifyRecord(buildMergedNote({ fields: { ...f, ...g }, proof }), REGISTRY);
    expect(relabel({ identity: pkBytes(SK.BOB) })).toMatchObject({ verdict: "REJECT", reason: "5.3" });
    expect(relabel({ binding: new Uint8Array() })).toMatchObject({ verdict: "REJECT", reason: "5.3" });
    expect(relabel({ zbit: { z: 1, cc: 1 } })).toMatchObject({ verdict: "REJECT", reason: "5.3" });
    expect(relabel({ algorithm: "scrypt-aux" })).toMatchObject({ verdict: "REJECT", reason: "5.3" });
  });

  it("a proof or coinbase that does not unpack fails 5.1", () => {
    const { rec } = build(1);
    const f = (decodeRecord(rec) as { fields: RecordFields }).fields;
    const p = unpackProof(f.nonce)!;
    expect(SHA256D_AUX.work(rec, { ...f, nonce: concatBytes(f.nonce, Uint8Array.of(0)) })).toEqual({ ok: false, reason: "5.1" });
    expect(SHA256D_AUX.work(rec, { ...f, nonce: packProof({ ...p, coinbase: new Uint8Array(10) }) })).toEqual({ ok: false, reason: "5.1" });
  });

  it("5.4: the parent hash above the note's own target", () => {
    let res;
    for (let start = 0; !res; start++) {
      const r = build(2, (s) => {
        s.nonceStart = start;
        s.firstHeader = true;
      });
      if (r.v.verdict === "REJECT") res = r;
    }
    expect(res.v).toMatchObject({ verdict: "REJECT", check: 5, reason: "5.4" });
    expect(res.v.hash).toBeDefined();
  });

  it("buildMergedNote needs an -aux algorithm", () => {
    const { rec } = build(1);
    const f = (decodeRecord(rec) as { fields: RecordFields }).fields;
    expect(() => buildMergedNote({ fields: { ...f, algorithm: "sha256d" }, proof: unpackProof(f.nonce)! })).toThrow(TypeError);
    expect(isAuxAlgorithm("scrypt-aux")).toBe(true);
    expect(isAuxAlgorithm("scrypt")).toBe(false);
  });
});

describe("snp02 hashrate", () => {
  it("sums each share once over the window, divided by t", () => {
    const a = build(1).v;
    const b = build(1, (s) => (s.nonceStart = 1000)).v;
    const inWindow = (prev: Uint8Array) => bytesEqual(prev, new Uint8Array(32).fill(0x11));
    const w1 = Number(weight({ z: 1, cc: 0 }) >> 128n); // 2^1
    expect(estimateHashrate([a, a, b], { algorithm: "sha256d-aux", inWindow, seconds: 2 })).toBe((2 * w1) / 2);
    expect(estimateHashrate([a], { algorithm: "scrypt-aux", inWindow, seconds: 2 })).toBe(0);
    expect(estimateHashrate([a], { algorithm: "sha256d-aux", inWindow: () => false, seconds: 2 })).toBe(0);
    expect(() => estimateHashrate([a], { algorithm: "sha256d-aux", inWindow, seconds: 0 })).toThrow(RangeError);
  });
});
