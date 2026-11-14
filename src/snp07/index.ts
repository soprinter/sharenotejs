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
import { type RecordFields, sha256d } from "../snp01/index.js";
import {
  COMMITMENT_SIZE,
  MARKER,
  MAX_BRANCH,
  PARENT_POW,
  branchRoot,
  buildMergedNote,
  commitment,
  encodeHeader,
  parentHash,
  parseCoinbase,
  readCompactSize,
  slot,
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
  /** The SN4U merged note record. */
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
  /** The 80-byte header for a nonce; `time` and `version` default to the template's; `version` may differ only in `version_mask` bits. */
  header(nonce: number, opts?: { time?: number; version?: number }): Uint8Array;
  /** The merged note for a header of this job. */
  note(header: Uint8Array): Uint8Array;
}

/**
 * Builds a job: climbs `aux_branch` from the z-chain hash with `slot` as the side mask to the aux root, writes the
 * commitment, assembles the coinbase with the extra-nonce, and climbs `coinbase_branch` to the merkle root.
 */
export function buildJob(t: Template, fields: JobFields, extranonce: Uint8Array): Job {
  if (!PARENT_POW.has(fields.algorithm)) throw new TypeError("a job is mined in an -aux algorithm");
  const zh = zchainHash(fields);
  const auxRoot = branchRoot(zh, t.auxBranch, t.slot);
  const c = commitment(auxRoot, t.treeSize, t.merkleNonce);
  const coinbase = assembleCoinbase(t, c, extranonce);
  const cb = parseCoinbase(coinbase);
  if (!cb || occurrences(cb.inputs[0]!.script, MARKER).count !== 1 || occurrences(coinbase, MARKER).count !== 1)
    throw new TypeError("this extra-nonce breaks the commitment");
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
      return encodeHeader({ version, prevBlock: t.prevBlock, merkleRoot, time: opts.time ?? t.time, bits: t.bits, nonce });
    },
    note(header) {
      return buildMergedNote({ fields, proof: { header, ...proofParts } });
    },
  };
}

// ---------------------------------------------------------------------------------------------- client checks

/** What the client checks a template against. */
export interface ClientContext {
  /** The payout script of the `WorkRequest`. */
  readonly payoutScript: Uint8Array;
  /** The NSP announcement version a template names, by event id; `undefined` when the client does not hold it. */
  readonly announcement: (eventId: string) => Pick<Nsp, "fee"> | undefined;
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
 * 1. it is well-formed — every field has its size (32-byte hashes, branches ≤ 30, extra-nonce 4–16 bytes), and the
 *    assembled coinbase (any commitment, any extra-nonce) parses as in SNP-02 §Commitment with the commitment and
 *    the extra-nonce inside the first input's script;
 * 2. `FA BE 6D 6D` occurs only in the commitment — once in the whole coinbase, inside the first input's script —
 *    with `tree_size = 2^len(aux_branch)` and `slot` the z-chain's slot for `merkle_nonce`;
 * 3. the outputs pay as the NSP must, against the announcement version the template names: every non-zero output
 *    pays `payout_script`, except at most one — the NSP output, no NSP script needed — worth at most `fee` ppm of the
 *    sum of all outputs;
 * 4. `prev_block` is the client's tip (`ChainEvents` ids are display order: compared after byte-reversing).
 * Returns `undefined` when the template may be mined.
 */
export function checkTemplate(t: Template, ctx: ClientContext): Dropped | undefined {
  const drop = (check: Dropped["check"], reason: string): Dropped => ({ check, reason });
  const is32 = (b: Uint8Array) => b.length === 32;
  if (!is32(t.prevBlock) || !t.coinbaseBranch.every(is32) || !t.auxBranch.every(is32)) return drop(1, "hash-size");
  if (t.coinbaseBranch.length > MAX_BRANCH || t.auxBranch.length > MAX_BRANCH) return drop(1, "branch-length");
  if (!Number.isInteger(t.extranonceSize) || t.extranonceSize < 4 || t.extranonceSize > 16) return drop(1, "extranonce-size");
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

  const ann = ctx.announcement(t.announcement);
  if (!ann) return drop(3, "announcement");
  const total = cb.outputs.reduce((s, o) => s + o.value, 0n);
  const payout = toHex(ctx.payoutScript);
  const others = cb.outputs.filter((o) => o.value > 0n && toHex(o.script) !== payout);
  if (others.length > 1) return drop(3, "outputs");
  if (others.length === 1 && others[0]!.value * 1_000_000n > total * BigInt(ann.fee ?? 0)) return drop(3, "fee");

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

/** The parent target of compact `bits`; throws on a negative or overflowing encoding. */
export function bitsToTarget(bits: number): bigint {
  const exp = bits >>> 24;
  const mant = bits & 0x007fffff;
  if (bits & 0x00800000) throw new RangeError("negative compact target");
  const t = exp <= 3 ? BigInt(mant >>> (8 * (3 - exp))) : BigInt(mant) << BigInt(8 * (exp - 3));
  if (t >> 256n) throw new RangeError("compact target overflows 256 bits");
  return t;
}

/** Whether a merged note's `H` (big-endian) also clears the parent's `bits`: a block, to submit at once. */
export function isBlock(hash: Uint8Array, bits: number): boolean {
  return bytesToBigInt(hash) <= bitsToTarget(bits);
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
