/**
 * SNP-07 Node Service Providers, the client's side: the `snp07.v1.Templates` message types (proto/snp07.proto),
 * call auth, building a job from a template, the normative client checks 1–4, block detection and tip tracking.
 * No gRPC client: any gRPC stack can carry these types.
 *
 * @module
 */
import { bytesToBigInt, concatBytes, occurrences, reversed, toHex } from "../bytes.js";
import { type EventTemplate } from "../nostr.js";
import { httpAuthTemplate } from "../nip98.js";
import { type RecordFields, type ZBit, isZBit, sha256d, target, verifyRecord } from "../snp01/index.js";
import {
  COMMITMENT_SIZE,
  MARKER,
  MAX_BRANCH,
  PARENT_POW,
  REGISTRY,
  branchRoot,
  buildMergedNote,
  isAuxAlgorithm,
  commitment,
  encodeHeader,
  parentHash,
  parseCoinbase,
  readCompactSize,
  slot,
  unpackProof,
  zchainHash,
} from "../snp02/index.js";
import type { Nsp } from "../snp03/index.js";

// ---------------------------------------------------------------------------------------------- messages

/** `snp07.v1.WorkRequest`. */
export interface WorkRequest {
  /** Genesis block id, 64 lowercase hex, display order. */
  readonly chain: string;
  /** An SNP-02 algorithm id, e.g. `scrypt-aux`. */
  readonly algorithm: string;
  /** The script every non-fee, non-zero output pays. */
  readonly payoutScript: Uint8Array;
}

/** `snp07.v1.Template`. Hashes in raw byte order. */
export interface Template {
  /** Unique across all the NSP's streams, never reused (SNP-07 §Blocks). */
  readonly id: string;
  /** Event id of the `kind:31725` version in effect. */
  readonly announcement: string;
  readonly height: bigint;
  readonly version: number;
  readonly prevBlock: Uint8Array;
  readonly time: number;
  readonly bits: number;
  readonly versionMask: number;
  readonly clean: boolean;
  readonly coinbaseHead: Uint8Array;
  readonly coinbaseMiddle: Uint8Array;
  readonly coinbaseTail: Uint8Array;
  readonly extranonceSize: number;
  readonly coinbaseBranch: readonly Uint8Array[];
  readonly treeSize: number;
  readonly merkleNonce: number;
  readonly slot: number;
  readonly auxBranch: readonly Uint8Array[];
}

/** `snp07.v1.BlockSubmission`. */
export interface BlockSubmission {
  readonly templateId: string;
  /** The SN4U merged record: a block, and a share only when `H ≤ T(z)`. */
  readonly note: Uint8Array;
}

/** `snp07.v1.ChainResult`. */
export interface ChainResult {
  readonly chain: string;
  readonly accepted: boolean;
  /** Block id, display order. */
  readonly block: string;
  readonly error: string;
}

/** `snp07.v1.BlockResult`. */
export interface BlockResult {
  /** Parent block id, display order. */
  readonly block: string;
  readonly accepted: boolean;
  readonly error: string;
  readonly merged: readonly ChainResult[];
}

/** `snp07.v1.ChainEventsRequest`. */
export interface ChainEventsRequest {
  readonly chain: string;
}

/** `snp07.v1.ChainEvent.Type`. */
export enum ChainEventType {
  TYPE_UNSPECIFIED = 0,
  CONNECTED = 1,
  DISCONNECTED = 2,
}

/** `snp07.v1.ChainEvent`. Ids in display order. */
export interface ChainEvent {
  readonly type: ChainEventType;
  readonly height: bigint;
  readonly block: string;
  readonly prevBlock: string;
}

// ---------------------------------------------------------------------------------------------- transport

/** The gRPC service name. */
export const SERVICE = "snp07.v1.Templates";
/** The service's methods. */
export const METHODS = ["WorkStream", "SubmitBlock", "ChainEvents"] as const;
/** One of {@link METHODS}. */
export type Method = (typeof METHODS)[number];

/** The NIP-98 `u` of a call: the announcement's `url` followed by `/<service>/<method>`. */
export function callUrl(url: string, method: Method): string {
  return `${url}/${SERVICE}/${method}`;
}

/**
 * The NIP-98 event a call carries in `authorization: Nostr <base64 event>`, with `method` = `POST`; a
 * `WorkRequest` or `BlockSubmission` passes its serialized message as `payload`.
 */
export function callAuthTemplate(url: string, method: Method, createdAt: number, serializedMessage?: Uint8Array): EventTemplate {
  if (serializedMessage === undefined && method !== "ChainEvents") throw new TypeError(`${method} carries its message as payload`);
  return httpAuthTemplate({ url: callUrl(url, method), method: "POST", created_at: createdAt, ...(serializedMessage ? { body: serializedMessage } : {}) });
}

// ---------------------------------------------------------------------------------------------- jobs

/** The coinbase: `coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail`. */
export function assembleCoinbase(t: Template, commitmentBytes: Uint8Array, extranonce: Uint8Array): Uint8Array {
  if (commitmentBytes.length !== COMMITMENT_SIZE) throw new TypeError("a commitment is 44 bytes");
  if (extranonce.length !== t.extranonceSize) throw new TypeError(`the extra-nonce is ${t.extranonceSize} bytes`);
  return concatBytes(t.coinbaseHead, commitmentBytes, t.coinbaseMiddle, extranonce, t.coinbaseTail);
}

/**
 * A job part that would put a second `FA BE 6D 6D` in the coinbase — a note mined on it would fail SNP-02
 * §Verification: the aux root (another binding or Z-bit gives another root) or the extra-nonce (skip it).
 */
export class MarkerError extends TypeError {
  constructor(readonly part: "aux-root" | "extranonce") {
    super(`the ${part === "aux-root" ? "aux root" : "extra-nonce"} puts a second FA BE 6D 6D in the coinbase`);
    this.name = "MarkerError";
  }
}

/** How far past the template's `time` a client may roll the header time, in seconds (SNP-07 §Templates). */
export const MAX_TIME_ROLL = 600;

/** A header time outside the template's rolling range, `time` to `time` + 600. */
export class TimeRollError extends RangeError {
  constructor(readonly time: number) {
    super(`header time ${time} outside the template's rolling range (time to time + ${MAX_TIME_ROLL} s)`);
    this.name = "TimeRollError";
  }
}

/**
 * Whether a header time lies in the template's rolling range, `time` to `time` + {@link MAX_TIME_ROLL}: a client
 * rolls only within it, and an NSP accepts every block within it.
 */
export function inRollingRange(t: Pick<Template, "time">, time: number): boolean {
  return Number.isInteger(time) && time >= t.time && time <= t.time + MAX_TIME_ROLL && time <= 0xffffffff;
}

/** What a client mines on a template: its z-chain header fields. */
export type JobFields = Omit<RecordFields, "nonce">;

/** A job built from a template for one identity, Z-bit and binding (SNP-07 §Templates, Building a job). */
export interface Job {
  readonly template: Template;
  readonly fields: JobFields;
  readonly zchainHash: Uint8Array;
  readonly auxRoot: Uint8Array;
  readonly commitment: Uint8Array;
  readonly extranonce: Uint8Array;
  readonly coinbase: Uint8Array;
  readonly merkleRoot: Uint8Array;
  /**
   * The 80-byte header for a nonce; `time` and `version` default to the template's; `time` may be rolled up to
   * `time` + 600 s ({@link TimeRollError} outside); `version` may differ only in `version_mask` bits.
   */
  header(nonce: number, opts?: { time?: number; version?: number }): Uint8Array;
  /** The merged note for a header of this job. */
  note(header: Uint8Array): Uint8Array;
  /** The job's share target: {@link shareTarget} of its Z-bit and the template's `bits`. */
  shareTarget(): bigint;
}

/**
 * Builds a job: climbs `aux_branch` from the z-chain hash with `slot` as the side mask to the aux root, writes the
 * commitment, assembles the coinbase with the extra-nonce, and climbs `coinbase_branch` to the merkle root. Throws a
 * {@link MarkerError} when the aux root or the extra-nonce puts a second commitment marker in the coinbase.
 */
export function buildJob(t: Template, fields: JobFields, extranonce: Uint8Array): Job {
  if (!PARENT_POW.has(fields.algorithm)) throw new TypeError("a job is mined in an -aux algorithm");
  const zh = zchainHash(fields);
  const auxRoot = branchRoot(zh, t.auxBranch, t.slot);
  const c = commitment(auxRoot, t.treeSize, t.merkleNonce);
  // A marker overlapping the root starts after the commitment marker's first byte and ends before the root's end + 3.
  const around = concatBytes(c, t.coinbaseMiddle);
  if (occurrences(around.subarray(1, Math.min(around.length, 4 + 32 + 3)), MARKER).count !== 0) throw new MarkerError("aux-root");
  const coinbase = assembleCoinbase(t, c, extranonce);
  const at = t.coinbaseHead.length + COMMITMENT_SIZE + t.coinbaseMiddle.length;
  if (occurrences(coinbase.subarray(Math.max(at - 3, 0), Math.min(at + extranonce.length + 3, coinbase.length)), MARKER).count !== 0)
    throw new MarkerError("extranonce");
  const cb = parseCoinbase(coinbase);
  if (!cb || occurrences(cb.inputs[0]!.script, MARKER).count !== 1 || occurrences(coinbase, MARKER).count !== 1)
    throw new TypeError("the template's coinbase does not carry the commitment once: check it first");
  const merkleRoot = branchRoot(sha256d(coinbase), t.coinbaseBranch, 0);
  const proofParts = { coinbase, coinbaseBranch: t.coinbaseBranch, auxBranch: t.auxBranch, auxMask: t.slot };
  return {
    template: t,
    fields,
    zchainHash: zh,
    auxRoot,
    commitment: c,
    extranonce: extranonce.slice(),
    coinbase,
    merkleRoot,
    header(nonce, opts = {}) {
      const version = opts.version ?? t.version;
      if (((version ^ t.version) & ~t.versionMask) !== 0) throw new RangeError("version differs outside version_mask");
      const time = opts.time ?? t.time;
      if (!inRollingRange(t, time)) throw new TimeRollError(time);
      return encodeHeader({ version, prevBlock: t.prevBlock, merkleRoot, time, bits: t.bits, nonce });
    },
    note(header) {
      return buildMergedNote({ fields, proof: { header, ...proofParts } });
    },
    shareTarget() {
      return shareTarget(fields.zbit, t.bits);
    },
  };
}

// ---------------------------------------------------------------------------------------------- client checks

/** What the client checks a template against. */
export interface ClientContext {
  /** The payout script of the `WorkRequest`. */
  readonly payoutScript: Uint8Array;
  /**
   * The NSP announcement version the client accepted for the stream — the one it subscribed under, or a newer version
   * it has since accepted: its event `id` and its `fee`. A template naming any other version is dropped (check 3).
   */
  readonly accepted: Pick<Nsp, "fee"> & { readonly id: string };
  /** The tip the client knows from `ChainEvents`, display order (64 lowercase hex). */
  readonly tip: string;
}

/** A template a client must drop: the check it fails (SNP-07 §Client checks) and why. */
export interface Dropped {
  readonly check: 1 | 2 | 3 | 4;
  readonly reason: string;
}

/**
 * The client checks, in order (SNP-07 §Client checks):
 * 1. it is well-formed — every field has its size (32-byte hashes, branches ≤ 30, extra-nonce 4–16 bytes), `bits`
 *    encodes a target above zero ({@link bitsToTarget}: not negative, not past 256 bits, not 0), and the assembled coinbase (any commitment, any extra-nonce) parses as in SNP-02 §Commitment with the commitment and
 *    the extra-nonce inside the first input's script;
 * 2. `FA BE 6D 6D` occurs only in the commitment — once in the whole coinbase, inside the first input's script —
 *    with `tree_size = 2^len(aux_branch)` and `slot` the z-chain's slot for `merkle_nonce`;
 * 3. the template names the version the client accepted (`ctx.accepted.id`, else `version`, whatever it pays), and
 *    the outputs pay as the NSP must against it: every non-zero output
 *    pays `payout_script`, except at most one — the NSP output, no NSP script needed — worth at most `fee` ppm of the
 *    sum of all outputs. The outputs' values sum to at most 2^64 − 1 (else `value`), and the accepted `fee` is at most
 *    1000000 (else `fee-terms`, whatever the template pays); a `fee` that is not a non-negative integer throws a
 *    `TypeError`;
 * 4. `prev_block` is the client's tip (`ChainEvents` ids are display order: compared after byte-reversing).
 * Returns `undefined` when the template may be mined.
 */
export function checkTemplate(t: Template, ctx: ClientContext): Dropped | undefined {
  const drop = (check: Dropped["check"], reason: string): Dropped => ({ check, reason });
  const is32 = (b: Uint8Array) => b.length === 32;
  if (!is32(t.prevBlock) || !t.coinbaseBranch.every(is32) || !t.auxBranch.every(is32)) return drop(1, "hash-size");
  if (t.coinbaseBranch.length > MAX_BRANCH || t.auxBranch.length > MAX_BRANCH) return drop(1, "branch-length");
  if (!Number.isInteger(t.extranonceSize) || t.extranonceSize < 4 || t.extranonceSize > 16) return drop(1, "extranonce-size");
  if (!hasTarget(t.bits)) return drop(1, "bits");
  const probe = concatBytes(MARKER, new Uint8Array(COMMITMENT_SIZE - MARKER.length));
  const coinbase = assembleCoinbase(t, probe, new Uint8Array(t.extranonceSize));
  const cb = parseCoinbase(coinbase);
  if (!cb) return drop(1, "coinbase");
  const script = firstScriptRange(coinbase);
  const commitAt = t.coinbaseHead.length;
  const extraAt = commitAt + COMMITMENT_SIZE + t.coinbaseMiddle.length;
  if (commitAt < script.start || extraAt + t.extranonceSize > script.end) return drop(1, "outside-script");

  const h = t.auxBranch.length;
  if (occurrences(coinbase, MARKER).count !== 1 || occurrences(cb.inputs[0]!.script, MARKER).count !== 1) return drop(2, "marker");
  if (t.treeSize !== 2 ** h) return drop(2, "tree-size");
  if (t.slot !== slot(t.merkleNonce, h)) return drop(2, "slot");

  if (t.announcement !== ctx.accepted.id) return drop(3, "version");
  const ann = ctx.accepted;
  const fee = ann.fee ?? 0;
  if (!Number.isSafeInteger(fee) || fee < 0) throw new TypeError("accepted.fee is a non-negative integer, parts per million");
  if (fee > 1_000_000) return drop(3, "fee-terms");
  const total = cb.outputs.reduce((s, o) => s + o.value, 0n);
  if (total > 0xffff_ffff_ffff_ffffn) return drop(3, "value");
  const payout = toHex(ctx.payoutScript);
  const others = cb.outputs.filter((o) => o.value > 0n && toHex(o.script) !== payout);
  if (others.length > 1) return drop(3, "outputs");
  if (others.length === 1 && others[0]!.value * 1_000_000n > total * BigInt(fee)) return drop(3, "fee");

  if (toHex(reversed(t.prevBlock)) !== ctx.tip) return drop(4, "stale");
  return undefined;
}

/** The byte range of the first input's script in a coinbase that parses. */
function firstScriptRange(cb: Uint8Array): { start: number; end: number } {
  const nin = readCompactSize(cb, 4)!;
  const len = readCompactSize(cb, nin.next + 36)!;
  return { start: len.next, end: len.next + Number(len.value) };
}

// ---------------------------------------------------------------------------------------------- blocks and tips

/** Whether compact `bits` encode a target above zero: {@link bitsToTarget} neither throws nor gives 0. */
function hasTarget(bits: number): boolean {
  try {
    return bitsToTarget(bits) > 0n;
  } catch {
    return false;
  }
}

/** The parent target of compact `bits`; throws on a negative or overflowing encoding. */
export function bitsToTarget(bits: number): bigint {
  const exp = bits >>> 24;
  const mant = bits & 0x007fffff;
  if (bits & 0x00800000) throw new RangeError("negative compact target");
  const t = exp <= 3 ? BigInt(mant >>> (8 * (3 - exp))) : BigInt(mant) << BigInt(8 * (exp - 3));
  if (t >> 256n) throw new RangeError("compact target overflows 256 bits");
  return t;
}

/**
 * The largest Z-bit whose target is at least the parent target of compact `bits`: mining at it or below, every block
 * is also a share. SNP-07 §Blocks lets a client that chooses its own Z-bit lower it so; a job whose Z-bit is fixed —
 * an ask's or an order's `z` — is not clamped, and every header that clears `bits` is still a block, share or not.
 * `1z00` on regtest (`0x207fffff`); `undefined` for bits whose target no Z-bit reaches (zero, negative,
 * overflowing, or above `T(1z00) = 2^255`).
 */
export function maxZBitForBits(bits: number): ZBit | undefined {
  let t: bigint;
  try {
    t = bitsToTarget(bits);
  } catch {
    return undefined;
  }
  if (t <= 0n) return undefined;
  // T(z, 0) = 2^(256 - z): z = 256 - bitlen(t), plus one when t is a power of two, then the largest cc
  const z = 256 - t.toString(2).length + ((t & (t - 1n)) === 0n ? 1 : 0);
  if (z < 1) return undefined;
  if (z > 255) return { z: 255, cc: 99 };
  for (let cc = 99; cc > 0; cc--) if (target({ z, cc }) >= t) return { z, cc };
  return { z, cc: 0 };
}

/**
 * `z` when its target is at least the parent target of `bits`, else {@link maxZBitForBits}: the Z-bit to mine at
 * for a Z-bit the client chooses itself (never an ask's or order's `z`). On regtest every wanted Z-bit above `1z00`
 * clamps to `1z00`; on mainnet-like bits it is kept.
 * `undefined` when no Z-bit reaches the target; throws a `RangeError` for an invalid `z`.
 */
export function clampZBit(z: ZBit, bits: number): ZBit | undefined {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const m = maxZBitForBits(bits);
  if (m === undefined) return undefined;
  return target(z) < target(m) ? m : z;
}

/** The parent target of `bits`, throwing a `RangeError` for bits that encode no target (zero, negative, overflowing). */
function blockTarget(bits: number): bigint {
  const t = bitsToTarget(bits);
  if (t <= 0n) throw new RangeError("compact bits encode no target");
  return t;
}

/**
 * A job's share target (SNP-07 §Blocks): the easier — the larger — of `T(z)` and the parent target of compact
 * `bits`. A client tests every header against both and keeps every header at or below it: a share, a block or both
 * ({@link classifyHeader}). Throws a `RangeError` for an invalid `z` or bits that encode no target.
 */
export function shareTarget(z: ZBit, bits: number): bigint {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const parent = blockTarget(bits);
  const t = target(z);
  return t > parent ? t : parent;
}

/** What one header of a job is (SNP-07 §Blocks): a share, a block, each independently, and whether to submit it. */
export interface HeaderOutcome {
  /** `H` is at most `T(z)`: a note. */
  readonly share: boolean;
  /** `H` is at most the parent target of `bits`. */
  readonly block: boolean;
  /** The client MUST submit it: every header that clears `bits`, whatever the job's Z-bit — a block that is no share included. */
  readonly submit: boolean;
}

/**
 * Tests a header's proof of work `hash` (big-endian) of a job of Z-bit `z` under compact `bits` against both targets
 * (SNP-07 §Blocks). Throws a `RangeError` for an invalid `z` or bits that encode no target.
 */
export function classifyHeader(hash: Uint8Array, z: ZBit, bits: number): HeaderOutcome {
  if (!isZBit(z)) throw new RangeError(`not a Z-bit: z=${z.z} cc=${z.cc}`);
  const h = bytesToBigInt(hash);
  const block = h <= blockTarget(bits);
  return { share: h <= target(z), block, submit: block };
}

/** Whether a merged record's `H` (big-endian) clears the parent's `bits`: a block, to submit at once, share or not. */
export function isBlock(hash: Uint8Array, bits: number): boolean {
  return bytesToBigInt(hash) <= bitsToTarget(bits);
}

/**
 * A `BlockSubmission`'s record as the NSP checks it (SNP-07 §Blocks): a merged record that passes SNP-02
 * §Verification checks 1–3, its parent header, its block id and `H`. A client submits every header that clears
 * `bits`, whatever its job's Z-bit, so a block is a share — a note at its Z-bit — only when `share`.
 */
export interface Block {
  readonly fields: RecordFields;
  /** The 80-byte parent header. */
  readonly header: Uint8Array;
  /** The parent proof of work, big-endian. */
  readonly hash: Uint8Array;
  /** The parent block id, SHA-256d of the header, display order (64 lowercase hex). */
  readonly id: string;
  /** Whether `H ≤ T(z)` of the record's Z-bit: the block is also a share. */
  readonly share: boolean;
}

/** A submission the NSP refuses: `INVALID_ARGUMENT`, with why. */
export type SubmissionCheck = { readonly ok: true; readonly block: Block } | { readonly ok: false; readonly code: "INVALID_ARGUMENT"; readonly reason: string };

/**
 * A `BlockSubmission`'s record checked without its template: SNP-01 record checks 1–4 and SNP-02 §Verification
 * checks 1–3 in an `-aux` algorithm, `H` computed but not compared with the record's target. An NSP finds a block
 * it already submitted by its `id` before it looks the template up: a repeated `SubmitBlock` answers the block's
 * earlier result, whether or not its template is still known.
 */
export function parseBlock(record: Uint8Array): SubmissionCheck {
  const v = verifyRecord(record, REGISTRY);
  const structural = v.verdict === "ATTRIBUTED" || (v.verdict === "REJECT" && v.reason === "5.4");
  if (!structural || !v.fields || !v.hash) return { ok: false, code: "INVALID_ARGUMENT", reason: `not a merged record: ${v.reason ?? v.verdict}` };
  if (!isAuxAlgorithm(v.fields.algorithm)) return { ok: false, code: "INVALID_ARGUMENT", reason: `not a merged record (${v.fields.algorithm})` };
  const header = unpackProof(v.fields.nonce)!.header; // checked by verifyRecord
  return { ok: true, block: { fields: v.fields, header, hash: v.hash, id: toHex(reversed(sha256d(header))), share: v.verdict === "ATTRIBUTED" } };
}

/**
 * The NSP's check of a `BlockSubmission`'s record for the template `t` it names (SNP-07 §Blocks): {@link parseBlock},
 * the header clears `t.bits`, and its time lies in `t`'s rolling range, where the NSP MUST accept a block. The
 * record need not be a share: the NSP checks the parent's proof of work against `bits`, not `H ≤ T(z)`. An unknown or
 * expired template (`NOT_FOUND`) is the caller's lookup.
 */
export function checkSubmission(t: Pick<Template, "bits" | "time">, record: Uint8Array): SubmissionCheck {
  const p = parseBlock(record);
  if (!p.ok) return p;
  let parent: bigint;
  try {
    parent = bitsToTarget(t.bits);
  } catch {
    parent = 0n; // bits that encode no target: nothing clears them
  }
  if (parent <= 0n || bytesToBigInt(p.block.hash) > parent) return { ok: false, code: "INVALID_ARGUMENT", reason: "the header does not clear bits" };
  const time = new DataView(p.block.header.buffer, p.block.header.byteOffset).getUint32(68, true);
  if (!inRollingRange(t, time)) return { ok: false, code: "INVALID_ARGUMENT", reason: "header time outside the template's rolling range" };
  return p;
}

/** The parent proof-of-work `H` of a header in an `-aux` algorithm (byte-reversed, big-endian). */
export function headerHash(algorithm: string, header: Uint8Array): Uint8Array {
  const pow = PARENT_POW.get(algorithm);
  if (!pow) throw new TypeError("not an -aux algorithm");
  return parentHash(pow, header);
}

/** The client's view of one chain's tip, from `ChainEvents`. */
export class ChainTip {
  private current?: string;

  /** Applies an event: `connected` moves the tip to its block, `disconnected` back to its previous block. */
  apply(e: ChainEvent): void {
    if (e.type === ChainEventType.CONNECTED) this.current = e.block;
    else if (e.type === ChainEventType.DISCONNECTED && this.current === e.block) this.current = e.prevBlock;
  }

  /** The tip, display order; `undefined` before the first event. */
  get tip(): string | undefined {
    return this.current;
  }
}
