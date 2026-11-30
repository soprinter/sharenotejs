/**
 * Templates as a client mines them, and delivery (SNP-07 §Templates): a stream's Full, AuxRef and AuxDelta messages
 * resolved into templates ({@link Stream}) and written ({@link Encoder}).
 *
 * @module
 */
import { bytesEqual, concatBytes } from "../bytes.js";
import { COMMITMENT_SIZE, HEADER_SIZE, MAX_AUX_HEIGHT, MAX_BRANCH } from "../snp02/index.js";
import { type ChainId, isChainId } from "../types/index.js";
import { Snp07Error } from "./errors.js";
import type { Heartbeat } from "./heartbeat.js";
import type { AuxCommitMsg, AuxDelta, AuxTreeMsg, Full, OmittedMsg, TemplateMsg } from "./messages.js";
import { pb } from "./messages.js";

/** Size bounds of a template (SNP-07 §Templates, client check 1). */
export const MIN_EXTRANONCE = 4;
export const MAX_EXTRANONCE = 16;
export const MAX_TEMPLATE_ID = 128;
export const MAX_TOKEN = 64;
/** How far past the template's time a header's time may roll, in seconds. */
export const MAX_TIME_ROLL = 600;
/** The highest aux tree a template may carry: tree_size ≤ 2^8. */
export const MAX_AUX_TREE_HEIGHT = MAX_AUX_HEIGHT;
/**
 * Bounds a Full's aux entries, a delta's upsert + removed and a stream's chains: the 2^8 slots of the largest tree
 * less the z-chain's. Counted before any entry is decoded.
 */
export const MAX_AUX_ENTRIES = 2 ** MAX_AUX_TREE_HEIGHT - 1;
/** Bounds a template's omitted list. */
export const MAX_OMITTED = MAX_AUX_ENTRIES;
/** Bounds a template's features (and the distinct names a snp-features header is read for). */
export const MAX_FEATURES = 32;
/** The largest Template message a client takes, in bytes: its receive limit, so no message past it is decoded. */
export const MAX_TEMPLATE_MESSAGE = 1 << 20;

/** A template's aux tree: its size, merkle nonce, the z-chain's slot and the z-chain leaf's siblings. */
export interface AuxTree {
  treeSize: number;
  merkleNonce: number;
  slot: number;
  /** 32-byte hashes, from the leaf up. */
  auxBranch: Uint8Array[];
}

/** One aux chain's block in a template. */
export interface AuxCommit {
  chain: ChainId;
  scheme: number;
  slot: number;
  height: bigint;
  /** 80 bytes. */
  header: Uint8Array;
  coinbase: Uint8Array;
  coinbaseBranch: Uint8Array[];
  handle: Uint8Array;
}

/** A chain the template leaves out, with why. */
export interface Omitted {
  chain: ChainId;
  code: string;
  reason: string;
  since: bigint;
}

/** The Omitted codes and reasons a v1 reader knows; any other is read as "mine on without that chain". */
export const OMITTED_CODES: readonly string[] = Object.freeze(["degraded", "chain-withdrawn"]);
export const OMITTED_REASONS: readonly string[] = Object.freeze(["no-peers", "minority-fork", "tip-stale", "node-down", "self-check", "proposal-failed", "withdrawn"]);

/** One template of a stream, every AuxCommit resolved. Hashes in raw byte order. */
export interface Template {
  id: Uint8Array;
  token: Uint8Array;
  announcement: string;
  /** The parent. */
  chain: ChainId;
  handle: Uint8Array;
  height: bigint;
  /** The header version, as a signed 32-bit integer. */
  version: number;
  prevBlock: Uint8Array;
  time: number;
  bits: number;
  versionMask: number;
  clean: boolean;
  coinbaseHead: Uint8Array;
  coinbaseMiddle: Uint8Array;
  coinbaseTail: Uint8Array;
  extranonceSize: number;
  coinbaseBranch: Uint8Array[];
  tree: AuxTree;
  aux: AuxCommit[];
  omitted: Omitted[];
  features: string[];
}

const copy = (b: Uint8Array) => b.slice();
const copies = (bs: readonly Uint8Array[]) => bs.map(copy);

/** A deep copy of an AuxCommit: nothing aliases the original's bytes. */
export function cloneAux(a: AuxCommit): AuxCommit {
  return { ...a, header: copy(a.header), coinbase: copy(a.coinbase), coinbaseBranch: copies(a.coinbaseBranch), handle: copy(a.handle) };
}

/** A deep copy of a template. */
export function cloneTemplate(t: Template): Template {
  return {
    ...t,
    id: copy(t.id),
    token: copy(t.token),
    handle: copy(t.handle),
    prevBlock: copy(t.prevBlock),
    coinbaseHead: copy(t.coinbaseHead),
    coinbaseMiddle: copy(t.coinbaseMiddle),
    coinbaseTail: copy(t.coinbaseTail),
    coinbaseBranch: copies(t.coinbaseBranch),
    tree: { ...t.tree, auxBranch: copies(t.tree.auxBranch) },
    aux: t.aux.map(cloneAux),
    omitted: t.omitted.map((o) => ({ ...o })),
    features: [...t.features],
  };
}

/** The template's AuxCommit for `chain`. */
export function auxOf(t: Pick<Template, "aux">, chain: ChainId): AuxCommit | undefined {
  return t.aux.find((a) => a.chain === chain);
}

const branchesEqual = (a: readonly Uint8Array[], b: readonly Uint8Array[]) => a.length === b.length && a.every((x, i) => bytesEqual(x, b[i]!));

/** Whether a and b are the same AuxCommit, field for field. */
export function auxEqual(a: AuxCommit, b: AuxCommit): boolean {
  return (
    a.chain === b.chain &&
    a.scheme === b.scheme &&
    a.slot === b.slot &&
    a.height === b.height &&
    bytesEqual(a.header, b.header) &&
    bytesEqual(a.coinbase, b.coinbase) &&
    branchesEqual(a.coinbaseBranch, b.coinbaseBranch) &&
    bytesEqual(a.handle, b.handle)
  );
}

// ---------------------------------------------------------------------------------------------- decoding

function branch(hs: readonly Uint8Array[]): Uint8Array[] {
  if (hs.length > MAX_BRANCH) throw new Snp07Error("branch-length");
  if (hs.some((h) => h.length !== 32)) throw new Snp07Error("branch-hash");
  return copies(hs);
}

function chainId(s: string): ChainId {
  if (!isChainId(s)) throw new Snp07Error("chain-name", JSON.stringify(s));
  return s;
}

function decodeTree(m: AuxTreeMsg | undefined): AuxTree {
  if (!m) throw new Snp07Error("no-tree");
  return { treeSize: m.treeSize, merkleNonce: m.merkleNonce, slot: m.slot, auxBranch: branch(m.auxBranch) };
}

const treeMsg = (a: AuxTree): AuxTreeMsg => pb.AuxTree.create({ treeSize: a.treeSize, merkleNonce: a.merkleNonce, slot: a.slot, auxBranch: copies(a.auxBranch) });

/** Decodes an AuxCommit, checking its shapes (client check 1). */
export function decodeAuxCommit(m: AuxCommitMsg): AuxCommit {
  const c = chainId(m.chain);
  if (m.header.length !== HEADER_SIZE) throw new Snp07Error("aux-header");
  const coinbaseBranch = branch(m.coinbaseBranch);
  return { chain: c, scheme: m.scheme, slot: m.slot, height: m.height, header: copy(m.header), coinbase: copy(m.coinbase), coinbaseBranch, handle: copy(m.handle) };
}

/** An AuxCommit as a message. */
export function auxCommitMsg(a: AuxCommit): AuxCommitMsg {
  return pb.AuxCommit.create({
    chain: a.chain,
    scheme: a.scheme,
    slot: a.slot,
    height: a.height,
    header: copy(a.header),
    coinbase: copy(a.coinbase),
    coinbaseBranch: copies(a.coinbaseBranch),
    handle: copy(a.handle),
  });
}

function decodeOmitted(ms: readonly OmittedMsg[]): Omitted[] {
  return ms.map((m) => ({ chain: chainId(m.chain), code: m.code, reason: m.reason, since: m.since }));
}

const omittedMsgs = (os: readonly Omitted[]) => os.map((o) => pb.Omitted.create({ chain: o.chain, code: o.code, reason: o.reason, since: o.since }));

/** A Full's parent fields (not its aux entries). */
function decodeParent(m: TemplateMsg, f: Full): Template {
  const c = chainId(f.chain);
  if (f.prevBlock.length !== 32) throw new Snp07Error("prev-block");
  if (f.extranonceSize < MIN_EXTRANONCE || f.extranonceSize > MAX_EXTRANONCE) throw new Snp07Error("extranonce-size");
  const coinbaseBranch = branch(f.coinbaseBranch);
  const tree = decodeTree(f.tree);
  const omitted = decodeOmitted(f.omitted);
  return {
    id: copy(m.id),
    token: copy(m.token),
    announcement: f.announcement,
    chain: c,
    handle: copy(f.handle),
    height: f.height,
    version: f.version | 0,
    prevBlock: copy(f.prevBlock),
    time: f.time,
    bits: f.bits,
    versionMask: f.versionMask,
    clean: f.clean,
    coinbaseHead: copy(f.coinbaseHead),
    coinbaseMiddle: copy(f.coinbaseMiddle),
    coinbaseTail: copy(f.coinbaseTail),
    extranonceSize: f.extranonceSize,
    coinbaseBranch,
    tree,
    aux: [],
    omitted,
    features: [...f.features],
  };
}

function checkIdToken(m: TemplateMsg): void {
  if (m.id.length > MAX_TEMPLATE_ID) throw new Snp07Error("id");
  if (m.token.length < 1 || m.token.length > MAX_TOKEN) throw new Snp07Error("token");
}

/** Whether a delivery error asks the client to discard the template and reopen the stream. */
export function reopens(err: unknown): boolean {
  return err instanceof Snp07Error && ["unknown-case", "unknown-base", "unknown-ref", "first-not-full", "delta-chain", "stream-chains", "features", "repeat", "heartbeat"].includes(err.code);
}

/** Bounds a feature's part after "snpNN.". */
export const MAX_FEATURE_NAME = 32;

/**
 * Whether `s` is a feature name (SNP-07 §Negotiation): "snp", two digits, ".", then a lowercase ASCII letter and at
 * most 31 more of [a-z0-9-] — case-sensitive, ASCII only.
 */
export function featureName(s: string): boolean {
  return s.length <= 6 + MAX_FEATURE_NAME && /^snp[0-9]{2}\.[a-z][a-z0-9-]*$/.test(s);
}


/**
 * A client's view of one WorkStream (SNP-07 §Templates, Delivery): the template last written on it and, per chain,
 * the AuxCommit last written, which an AuxRef or an AuxDelta builds on. A delivery error ({@link reopens}) asks the
 * client to discard the template and reopen the stream with a new Stream; a shape error drops the template only.
 * The stream keeps its own copies: a caller mutating a returned template changes nothing it later resolves.
 */
export class Stream {
  private last: Template | undefined;
  /** The id of the template message last written, decoded or not; undefined before the first. */
  private lastId: Uint8Array | undefined;
  private written: Map<ChainId, AuxCommit> | undefined;
  private inEffect: string[] = [];

  /**
   * `requested`: the features the stream's WorkRequest listed, as `parseFeatureList` reads them; absent for a v1
   * client. The first Full may name only these (Template.features), and only it; the client applies {@link features}.
   */
  constructor(private readonly requested: readonly string[] = []) {}

  /** The features in effect on the stream: those the request and the stream's first Full both name; empty before it and for a v1 stream. */
  features(): string[] {
    return [...this.inEffect];
  }

  /** SNP-07 §Negotiation on Template.features: only on the stream's first Full, each a name of the grammar the request listed, none twice. */
  private checkFeatures(first: boolean, list: readonly string[]): void {
    if (list.length === 0) return;
    if (!first) throw new Snp07Error("features", "on a Full that is not the stream's first");
    list.forEach((f, i) => {
      if (!featureName(f) || !this.requested.includes(f) || list.slice(0, i).includes(f)) throw new Snp07Error("features", JSON.stringify(f));
    });
  }

  /** The template last written on the stream, undefined before the first or after one that did not decode. */
  lastTemplate(): Template | undefined {
    return this.last && cloneTemplate(this.last);
  }

  /**
   * Decodes the next message into the template it carries (a copy), or throws; the result still has to pass Check.
   * A heartbeat is no template: `not-template`, the stream unchanged ({@link read} reads it). A template with the id
   * of the template last written is `repeat` (every template is new work).
   */
  apply(m: TemplateMsg): Template {
    if (m.body?.case === "heartbeat") throw new Snp07Error("not-template");
    try {
      this.last = this.resolve(m);
    } catch (e) {
      this.last = undefined;
      throw e;
    }
    return cloneTemplate(this.last);
  }

  /**
   * Reads the next message: a template ({@link apply}) or a heartbeat, checked against the template last written
   * (SNP-07 §Heartbeat). A heartbeat changes nothing of the stream; a delivery error ({@link reopens}) asks for a reopen.
   */
  read(m: TemplateMsg): { template: Template; heartbeat?: undefined } | { template?: undefined; heartbeat: Heartbeat } {
    if (m.body?.case !== "heartbeat") return { template: this.apply(m) };
    const b = m.body.value;
    try {
      if (this.lastId === undefined) throw new Snp07Error("first-not-full");
      if (m.id.length > 0 || m.token.length > 0 || b.tip.length !== 32 || !bytesEqual(b.templateId, this.lastId)) throw new Snp07Error("heartbeat");
    } catch (e) {
      this.last = undefined;
      throw e;
    }
    return { heartbeat: { templateId: b.templateId.slice(), height: b.height, tip: b.tip.slice(), tipAge: b.tipAge } };
  }

  private resolve(m: TemplateMsg): Template {
    checkIdToken(m);
    if (this.lastId !== undefined && bytesEqual(m.id, this.lastId)) throw new Snp07Error("repeat");
    this.lastId = m.id.slice(); // a copy: the message's bytes may be reused by the caller
    const b = m.body;
    if (b?.case === "full") {
      const f = b.value;
      if (f.aux.length > MAX_AUX_ENTRIES || f.omitted.length > MAX_OMITTED || f.features.length > MAX_FEATURES) throw new Snp07Error("too-many");
      return this.full(m, f);
    }
    if (b?.case === "auxDelta") {
      const d = b.value;
      if (d.upsert.length + d.removed.length > MAX_AUX_ENTRIES || d.omitted.length > MAX_OMITTED) throw new Snp07Error("too-many");
      return this.delta(m, d);
    }
    throw new Snp07Error("unknown-case");
  }

  /** Records the AuxCommits a message wrote, the stream holding at most {@link MAX_AUX_ENTRIES} chains. */
  private remember(written: readonly AuxCommit[]): void {
    const w = (this.written ??= new Map());
    let n = w.size;
    const fresh = new Set<ChainId>();
    for (const a of written) if (!w.has(a.chain) && !fresh.has(a.chain)) fresh.add(a.chain), n++;
    if (n > MAX_AUX_ENTRIES) throw new Snp07Error("stream-chains");
    for (const a of written) w.set(a.chain, cloneAux(a));
  }

  private full(m: TemplateMsg, f: Full): Template {
    const first = this.written === undefined;
    this.checkFeatures(first, f.features);
    const t = decodeParent(m, f);
    const written: AuxCommit[] = [];
    const seen = new Set<ChainId>();
    for (const e of f.aux) {
      let a: AuxCommit;
      if (e.entry?.case === "commit") {
        a = decodeAuxCommit(e.entry.value);
        written.push(a);
      } else if (e.entry?.case === "ref") {
        if (first) throw new Snp07Error("first-not-full");
        const w = this.written!.get(e.entry.value.chain);
        if (!w) throw new Snp07Error("unknown-ref", JSON.stringify(e.entry.value.chain));
        a = cloneAux(w);
      } else throw new Snp07Error("unknown-case");
      if (seen.has(a.chain)) throw new Snp07Error("aux-duplicate", a.chain);
      seen.add(a.chain);
      t.aux.push(a);
    }
    this.remember(written);
    if (first) this.inEffect = [...t.features];
    return t;
  }

  private delta(m: TemplateMsg, d: AuxDelta): Template {
    if (this.written === undefined) throw new Snp07Error("first-not-full");
    if (!this.last || !bytesEqual(d.baseId, this.last.id)) throw new Snp07Error("unknown-base");
    const base = this.last;
    const tree = decodeTree(d.tree);
    const omitted = decodeOmitted(d.omitted);
    const inBase = new Set<ChainId>(base.aux.map((a) => a.chain));
    const removed = new Set<ChainId>();
    for (const r of d.removed) {
      if (!inBase.has(r) || removed.has(r)) throw new Snp07Error("delta-chain", JSON.stringify(r));
      removed.add(r);
    }
    const upserted: AuxCommit[] = [];
    const byChain = new Map<ChainId, AuxCommit>();
    for (const u of d.upsert) {
      const a = decodeAuxCommit(u);
      if (removed.has(a.chain)) throw new Snp07Error("delta-chain", a.chain);
      if (byChain.has(a.chain)) throw new Snp07Error("aux-duplicate", a.chain);
      byChain.set(a.chain, a);
      upserted.push(a);
    }
    // The base's chains in order, each replaced by its upsert or dropped when removed, then the new chains in the
    // delta's order: linear over maps, whatever the counts.
    const aux: AuxCommit[] = [];
    for (const a of base.aux) {
      if (removed.has(a.chain)) continue;
      aux.push(byChain.get(a.chain) ?? cloneAux(a));
    }
    for (const a of upserted) if (!inBase.has(a.chain)) aux.push(a);
    this.remember(upserted);
    return { ...cloneTemplate(base), id: copy(m.id), token: copy(m.token), clean: false, tree, omitted, aux };
  }
}

/**
 * Writes a stream's templates on the NSP's side, as Delivery requires: the first message a Full with every
 * AuxCommit in full, then an AuxCommit equal to the one last written for its chain as an AuxRef, and an aux-only
 * change as an AuxDelta against the template last written.
 */
export class Encoder {
  private last: Template | undefined;
  private written: Map<ChainId, AuxCommit> | undefined;

  /** `t` as a Full, with references for AuxCommits already written. */
  full(t: Template): TemplateMsg {
    const f = pb.Full.create({
      announcement: t.announcement,
      chain: t.chain,
      handle: copy(t.handle),
      height: t.height,
      version: t.version >>> 0,
      prevBlock: copy(t.prevBlock),
      time: t.time,
      bits: t.bits,
      versionMask: t.versionMask,
      clean: t.clean,
      coinbaseHead: copy(t.coinbaseHead),
      coinbaseMiddle: copy(t.coinbaseMiddle),
      coinbaseTail: copy(t.coinbaseTail),
      extranonceSize: t.extranonceSize,
      coinbaseBranch: copies(t.coinbaseBranch),
      tree: treeMsg(t.tree),
      omitted: omittedMsgs(t.omitted),
      features: [...t.features],
    });
    const first = this.written === undefined;
    this.written ??= new Map();
    for (const a of t.aux) {
      const w = this.written.get(a.chain);
      if (!first && w && auxEqual(w, a)) {
        f.aux.push(pb.AuxEntry.create({ entry: { case: "ref", value: pb.AuxRef.create({ chain: a.chain }) } }));
        continue;
      }
      f.aux.push(pb.AuxEntry.create({ entry: { case: "commit", value: auxCommitMsg(a) } }));
      this.written.set(a.chain, cloneAux(a));
    }
    this.last = cloneTemplate(t);
    return pb.Template.create({ id: copy(t.id), token: copy(t.token), body: { case: "full", value: f } });
  }

  /**
   * `t` as an AuxDelta against the template last written; `t` must equal it outside aux, tree, omitted, id, token
   * and clean (`delta-parent` otherwise, and before any Full).
   */
  delta(t: Template): TemplateMsg {
    if (!this.last || !sameParent(this.last, t)) throw new Snp07Error("delta-parent");
    const d = pb.AuxDelta.create({ baseId: copy(this.last.id), tree: treeMsg(t.tree), omitted: omittedMsgs(t.omitted) });
    for (const a of t.aux) {
      const old = auxOf(this.last, a.chain);
      if (old && auxEqual(old, a)) continue;
      d.upsert.push(auxCommitMsg(a));
      this.written!.set(a.chain, cloneAux(a));
    }
    for (const a of this.last.aux) if (!auxOf(t, a.chain)) d.removed.push(a.chain);
    this.last = cloneTemplate(t);
    return pb.Template.create({ id: copy(t.id), token: copy(t.token), body: { case: "auxDelta", value: d } });
  }
}

function sameParent(a: Template, b: Template): boolean {
  return (
    a.announcement === b.announcement &&
    a.chain === b.chain &&
    bytesEqual(a.handle, b.handle) &&
    a.height === b.height &&
    a.version === b.version &&
    bytesEqual(a.prevBlock, b.prevBlock) &&
    a.time === b.time &&
    a.bits === b.bits &&
    a.versionMask === b.versionMask &&
    bytesEqual(a.coinbaseHead, b.coinbaseHead) &&
    bytesEqual(a.coinbaseMiddle, b.coinbaseMiddle) &&
    bytesEqual(a.coinbaseTail, b.coinbaseTail) &&
    a.extranonceSize === b.extranonceSize &&
    branchesEqual(a.coinbaseBranch, b.coinbaseBranch) &&
    a.features.length === b.features.length &&
    a.features.every((f, i) => f === b.features[i])
  );
}

// ---------------------------------------------------------------------------------------------- coinbase, time

/** Whether a header time lies in the template's rolling range, `time` to `time` + 600 s. */
export function inRollingRange(templateTime: number, time: number): boolean {
  return time >= templateTime && time <= templateTime + MAX_TIME_ROLL;
}

/** Throws `time-roll` for a header time outside the template's rolling range. */
export function checkTime(t: Pick<Template, "time">, time: number): void {
  if (!inRollingRange(t.time, time)) throw new Snp07Error("time-roll");
}

/** `coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail`; the extra-nonce exactly its size. */
export function assembleCoinbase(t: Template, commitment: Uint8Array, extranonce: Uint8Array): Uint8Array {
  if (commitment.length !== COMMITMENT_SIZE) throw new RangeError("snp07: a commitment is 44 bytes");
  if (extranonce.length !== t.extranonceSize) throw new RangeError(`snp07: extra-nonce is ${extranonce.length} bytes, the template wants ${t.extranonceSize}`);
  return concatBytes(t.coinbaseHead, commitment, t.coinbaseMiddle, extranonce, t.coinbaseTail);
}

/** Where the commitment starts in the assembled coinbase. */
export const commitAt = (t: Template) => t.coinbaseHead.length;
/** Where the extra-nonce starts in the assembled coinbase. */
export const extraAt = (t: Template) => t.coinbaseHead.length + COMMITMENT_SIZE + t.coinbaseMiddle.length;
/** The assembled coinbase's length. */
export const coinbaseLen = (t: Template) => extraAt(t) + t.extranonceSize + t.coinbaseTail.length;

/** A raw hash in display order hex (byte-reversed), as tags carry block hashes. */
export function displayHex(raw: Uint8Array): string {
  let s = "";
  for (let i = raw.length - 1; i >= 0; i--) s += raw[i]!.toString(16).padStart(2, "0");
  return s;
}
