/**
 * Jobs (SNP-07 §Templates, Building a job), Z-bits against parent targets and headers as shares or blocks
 * (§Blocks).
 *
 * @module
 */
import { bytesToBigInt, concatBytes, occurrences, u32le } from "../bytes.js";
import { type RecordFields, type ZBit, encodeRecord, isZBit, sha256d, target, verifyRecord } from "../snp01/index.js";
import { COMMITMENT_SIZE, MARKER, REGISTRY, branchRoot, commitment, compactTarget, isAuxAlgorithm, packProof } from "../snp02/index.js";
import { isXOnly } from "../nostr.js";
import { Snp07Error } from "./errors.js";
import { type Template, assembleCoinbase, checkTime, cloneTemplate } from "./template.js";

/** The z-chain header fields of a job: an `-aux` algorithm, identity, Z-bit, binding. */
export type JobRecord = Omit<RecordFields, "nonce">;

/**
 * A template turned into work for one identity, Z-bit and binding: the z-chain header's hash climbed up aux_branch
 * with the slot as side mask to the aux root, and the commitment carrying it. A new identity, Z-bit or binding
 * needs a new Job, not a new template. It holds its own copy of the template.
 */
export class Job {
  readonly template: Template;
  readonly record: JobRecord;
  readonly zchainHash: Uint8Array;
  readonly auxRoot: Uint8Array;
  readonly commitment: Uint8Array;

  /**
   * Builds the job for `rec` (an `-aux` algorithm) on `t`, a template that passed the checks. Throws `job` for a
   * record it cannot carry (not -aux, an identity off the curve, a field too long) and `aux-root-marker` for an aux
   * root that adds a commitment marker (another binding or Z-bit gives another root).
   */
  constructor(t: Template, rec: JobRecord, zchainHash?: Uint8Array) {
    if (!isAuxAlgorithm(rec.algorithm)) throw new Snp07Error("job", `${JSON.stringify(rec.algorithm)} is not an -aux algorithm`);
    if (!isXOnly(rec.identity)) throw new Snp07Error("job", "identity is not a BIP-340 x-only key");
    let header: Uint8Array;
    try {
      header = encodeRecord({ ...rec, nonce: new Uint8Array() });
    } catch (e) {
      throw new Snp07Error("job", (e as Error).message);
    }
    this.template = cloneTemplate(t);
    this.record = { algorithm: rec.algorithm, identity: rec.identity.slice(), zbit: { ...rec.zbit }, binding: rec.binding.slice() };
    this.zchainHash = zchainHash ? zchainHash.slice() : sha256d(header);
    this.auxRoot = branchRoot(this.zchainHash, this.template.tree.auxBranch, this.template.tree.slot);
    this.commitment = commitment(this.auxRoot, this.template.tree.treeSize, this.template.tree.merkleNonce);
    // The root (32 bytes after the marker) with the bytes around it must not form a marker.
    const around = concatBytes(this.commitment, this.template.coinbaseMiddle);
    if (occurrences(around.subarray(1, Math.min(around.length, 4 + 32 + 3)), MARKER).count > 0) throw new Snp07Error("aux-root-marker");
  }

  /** The coinbase for an extra-nonce of the template's size; `extranonce-marker` for one holding a second marker. */
  coinbase(extranonce: Uint8Array): Uint8Array {
    const cb = assembleCoinbase(this.template, this.commitment, extranonce);
    const at = this.template.coinbaseHead.length + COMMITMENT_SIZE + this.template.coinbaseMiddle.length;
    if (occurrences(cb.subarray(Math.max(at - 3, 0), Math.min(at + extranonce.length + 3, cb.length)), MARKER).count > 0) throw new Snp07Error("extranonce-marker");
    return cb;
  }

  /** The header's merkle root: the coinbase id climbed up coinbase_branch with side mask 0. */
  merkleRoot(coinbase: Uint8Array): Uint8Array {
    return branchRoot(sha256d(coinbase), this.template.coinbaseBranch, 0);
  }

  /**
   * The 80-byte parent header at `time` (default the template's; rolled up to + 600 s, else `time-roll`); `version`
   * (a signed 32-bit integer) may differ from the template's only in version_mask bits (`version-mask`).
   */
  header(merkleRoot: Uint8Array, version: number, nonce: number, time = this.template.time): Uint8Array {
    const t = this.template;
    if (((version ^ t.version) & ~t.versionMask) >>> 0 !== 0) throw new Snp07Error("version-mask");
    checkTime(t, time);
    if (merkleRoot.length !== 32) throw new RangeError("snp07: a merkle root is 32 bytes");
    return concatBytes(u32le(version >>> 0), t.prevBlock, merkleRoot, u32le(time >>> 0), u32le(t.bits), u32le(nonce >>> 0));
  }

  /** The merged record for a header found on this job with `coinbase` (SNP-02 §Building step 5). */
  note(coinbase: Uint8Array, header: Uint8Array): Uint8Array {
    const t = this.template;
    const nonce = packProof({ header, coinbase, coinbaseBranch: t.coinbaseBranch, auxBranch: t.tree.auxBranch, auxMask: t.tree.slot });
    return encodeRecord({ ...this.record, nonce });
  }

  /** Whether the note of a header verifies (SNP-01 checks 1–5); a header clearing bits is a block either way. */
  noteValid(note: Uint8Array): boolean {
    return verifyRecord(note, REGISTRY).verdict === "ATTRIBUTED";
  }

  /** The job's share target: {@link shareTarget} of its Z-bit and its template's bits. */
  shareTarget(): bigint {
    return shareTarget(this.record.zbit, this.template.bits);
  }
}

const MAX_ZBIT: ZBit = { z: 255, cc: 99 };

/**
 * The largest Z-bit whose target is at least the parent target of `bits`: mining at it or below, every block is also
 * a share. `1z00` on regtest; `undefined` for bits whose target no Z-bit reaches.
 */
export function maxZBitForBits(bits: number): ZBit | undefined {
  const t = compactTarget(bits);
  if (t <= 0n) return undefined;
  const z = 256 - t.toString(2).length + ((t & (t - 1n)) === 0n ? 1 : 0);
  if (z < 1) return undefined;
  if (z > 255) return { ...MAX_ZBIT };
  for (let cc = 99; cc > 0; cc--) if (target({ z, cc }) >= t) return { z, cc };
  return { z, cc: 0 };
}

/**
 * `z` when its target is at least the parent target of `bits`, else {@link maxZBitForBits}: the Z-bit to mine at
 * for a Z-bit the client chooses itself (never an ask's or order's `z`). `undefined` when no Z-bit reaches the
 * target; a `RangeError` for an invalid `z`.
 */
export function clampZBit(z: ZBit, bits: number): ZBit | undefined {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const m = maxZBitForBits(bits);
  if (m === undefined) return undefined;
  return target(z) < target(m) ? m : z;
}

function blockTarget(bits: number): bigint {
  const t = compactTarget(bits);
  if (t <= 0n) throw new Snp07Error("bits-target");
  return t;
}

/** A job's share target: the larger of `T(z)` and the parent target of `bits` (`bits-target` when none). */
export function shareTarget(z: ZBit, bits: number): bigint {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const parent = blockTarget(bits);
  const t = target(z);
  return t > parent ? t : parent;
}

/** What one header of a job is (SNP-07 §Blocks). */
export interface HeaderOutcome {
  /** `H ≤ T(z)`: a note. */
  readonly share: boolean;
  /** `H` at most the parent target of `bits`. */
  readonly block: boolean;
  /** Every header that clears `bits` MUST be submitted, a block that is no share included. */
  readonly submit: boolean;
}

/** Tests a header's proof of work `hash` (big-endian) of a job of Z-bit `z` under `bits` against both targets. */
export function classifyHeader(hash: Uint8Array, z: ZBit, bits: number): HeaderOutcome {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const h = bytesToBigInt(hash);
  const block = h <= blockTarget(bits);
  return { share: h <= target(z), block, submit: block };
}
