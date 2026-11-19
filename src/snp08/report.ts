/**
 * SNP-08 reports (`kind:1730` with `e`), read and written in a scope: an owner's (the whole rig, its work, queue and
 * its own running ask's `d`) or a guest's (its own workers, balances in sharenote.types.v1 units, its blocks).
 *
 * @module
 */
import { isDecimal, isLowerHexOf, parseBig, parseNumber } from "../bytes.js";
import { MALFORMED, type Rumor, type Tag, createdAtOutOfRange, isCreatedAt, makeRumor, rumorSize, tagSize } from "../nostr.js";
import { type ZBit, formatZBit, isLowercaseAscii, parseZBit } from "../snp01/index.js";
import { MAX_AMOUNT_DIGITS, isChainId } from "../types/index.js";
import { KIND_REPORT } from "./rumors.js";

/** The longest interval of its own a rig may answer a guest's live request at, in seconds. */
export const MAX_GUEST_EVERY = 300;
/** How long, in seconds, a guest may have no connection before the rig ends its live request. */
export const GUEST_IDLE = 600;
/** The most workers a guest's report lists. */
export const MAX_GUEST_WORKERS = 256;

const MAX = Number.MAX_SAFE_INTEGER;

/** An algorithm id as a report names one: lowercase visible ASCII (empty allowed where a rule does not refuse it). */
const algorithmId = (s: unknown): s is string => typeof s === "string" && isLowercaseAscii(s);

/** Whom a report is for: an owner sees the whole rig, a guest only its own workers. */
export type Scope = "owner" | "guest";
/** A report's `state`: whether the rig's work has a parent chain. */
export type RigState = "mining" | "standby";
/** A report's `work` (owners only). */
export type Work = "ask" | "usual";
/**
 * Why some of a balance is not paid yet (SNP-08 §Amounts): `no-pay-address` — every payout SNP-05 §Zaps, Paying holds
 * at the guest's destination (P3F13-2): no lightning Pay announcement that is valid, or its first lightning destination
 * fails a check of Paying — the server (or one taking no zap of a period: the `held` list of `planSettles` /
 * `planLnPeriods`, N2SF-4, N2SF-21), the callback or the invoice it answers
 * (amount, range, description hash, network, a payment hash answered again); its pay waits until its destination
 * answers a usable invoice — its announcement, its address or its server fixed — and only a request the payer itself
 * refuses — not valid by SNP-05 §Zaps, or `payout-unreadable` — carries no flag (P3R14-COR-03); `cap-reached` — the current period's cap is
 * spent, notes until its end are not paid (SNP-04 §Per note); `below-min` — some unpaid amount is in periods each
 * owing less than the guest's server's `minSendable` that no zap carries now (SNP-05 §Settling, N2SF-10, N2SF-21: the
 * `carried` list of `planSettles` / `planLnPeriods`); it waits for a later zap of at least `minSendable`. It is not a
 * failed payment. A lower `minSendable` on the guest's Lightning server pays it sooner, and a server whose
 * `maxSendable` is below twice its `minSendable` may never take one (N2SF-26); `period-open` — some unpaid amount is from a period not yet
 * ended, or whose final part is not yet published: it is paid after that part (SNP-05 §Settling) — routine settlement
 * lag, never money owed late.
 */
export type Flag = "no-pay-address" | "cap-reached" | "below-min" | "period-open";
/** A balance's unit, as the `balance` tag spells a sharenote.types.v1 Amount unit. */
export type UnitName = "lightning-msat" | "chain-sat" | "chain-msat";
/** A found block's state. */
export type BlockState = "pending" | "accepted" | "stale" | "rejected" | "matured" | "orphaned";

export const UNIT_NAMES: readonly UnitName[] = Object.freeze(["lightning-msat", "chain-sat", "chain-msat"]);
export const FLAGS: readonly Flag[] = Object.freeze(["no-pay-address", "cap-reached", "below-min", "period-open"]);
/** SNP-07's reason for a block the NSP never sent: with `stale`, shown as "not sent by the NSP", never as a lost race. */
export const REASON_NOT_DELIVERED = "not-delivered";
/** SNP-07's block reasons, as a `found` tag carries them (closed and append-only there). */
export const FOUND_REASONS: readonly string[] = Object.freeze(["aux-root-mismatch", "not-delivered", "untracked", "node-rejected", "block-malformed", "coinbase-mismatch"]);
/** Whether `s` is a reason code: one or more of `a-z 0-9 -` (one this reader may not know: shown as unknown). */
export const isFoundReason = (s: unknown): s is string => typeof s === "string" && /^[a-z0-9-]+$/.test(s);
export const BLOCK_STATES: readonly BlockState[] = Object.freeze(["pending", "accepted", "stale", "rejected", "matured", "orphaned"]);

const isUnitName = (s: unknown): s is UnitName => typeof s === "string" && (UNIT_NAMES as readonly string[]).includes(s);
const isFlag = (s: unknown): s is Flag => typeof s === "string" && (FLAGS as readonly string[]).includes(s);
const isBlockState = (s: unknown): s is BlockState => typeof s === "string" && (BLOCK_STATES as readonly string[]).includes(s);

/** The total rate in one algorithm of the workers a report covers, hashes per second. */
export interface AlgorithmRate {
  readonly algorithm: string;
  readonly rate: bigint;
}

/** A worker's shares since it connected. */
export interface Shares {
  readonly accepted: number;
  readonly rejected: number;
  readonly stale: number;
}

/** A worker's shares or connections refused for `reason` since it connected. */
export interface Reject {
  readonly reason: string;
  readonly count: number;
}

/** One miner of a report. */
export interface Worker {
  readonly name: string;
  readonly algorithm: string;
  readonly rate: bigint;
  /** Unix seconds of its last share. */
  readonly lastShare: number;
  /** When it connected; absent or 0: not stated. */
  readonly since?: number;
  readonly shares?: Shares;
  readonly rejects?: readonly Reject[];
  /** Its current share target. */
  readonly diff?: ZBit;
}

/**
 * A guest's pay under one offer in one (unit, chain): earned, paid and unpaid (= earned − paid) over every period of
 * that offer since the guest's identity first worked under it at any rig of the offer — issuer-wide, as the offer's
 * SNP-05 receipts and payouts know no rig (SNP-08 §Amounts) —, and why some is not paid yet. Amounts of different (unit, chain) are never added. `chain` is `""` for lightning-msat.
 */
export interface Balance {
  /** The SNP-04 offer's event id, 64 lowercase hex. */
  readonly offer: string;
  readonly unit: UnitName;
  readonly chain: string;
  readonly earned: bigint;
  readonly paid: bigint;
  readonly unpaid: bigint;
  readonly flags: readonly Flag[];
}

/** The `found` tag of a block: chain, hash, state, and the reason when there is one. */
function foundTag(f: FoundBlock): Tag {
  return f.reason !== undefined ? ["found", f.chain, f.hash, f.state, f.reason] : ["found", f.chain, f.hash, f.state];
}

/** A report's `found` tag: a block found by the workers the report covers. */
export interface FoundBlock {
  readonly chain: string;
  /** 64 lowercase hex, the chain's display order. */
  readonly hash: string;
  readonly state: BlockState;
  /**
   * The block's SNP-07 BlockState reason the rig copied (SNP-08 §Found reasons): absent for none, else a code of
   * `a-z 0-9 -` — one this reader may not know, shown as unknown. A value that is not a code is dropped when read.
   */
  readonly reason?: string;
}

/**
 * A rig's answer to a report request. An owner's report carries `work`, `queue` and, when the running ask is the
 * requester's own, `d`; a guest's carries none of them, may carry `balances`, and lists at most 256 workers. When read,
 * `state` and `work` are absent for a value this reader does not know (the tag is then in `skipped`).
 */
export interface Report {
  readonly scope: Scope;
  /** Rumor id of the request answered. */
  readonly e: string;
  readonly state?: RigState;
  /** When the rig entered `state`. */
  readonly since: number;
  readonly work?: Work;
  readonly d?: string;
  readonly queue?: number;
  readonly rates: readonly AlgorithmRate[];
  /** The `workers` tag: across all parts (written as `workers.length`). */
  readonly count?: number;
  readonly workers: readonly Worker[];
  readonly balances?: readonly Balance[];
  readonly found?: readonly FoundBlock[];
  /** The tags this reader skipped (SNP-08 §Extension): unknown, or holding a value it does not know. */
  readonly skipped?: readonly Tag[];
  /** Part `i` of `n` (1-based), on one of several reports split for size. */
  readonly part?: { readonly i: number; readonly n: number };
}

/** A report parsed, or why not. */
export type ReportResult = { ok: true; report: Report } | { ok: false; reason: string };

const num = (v: unknown, min = 0): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= MAX;
const hex64 = (s: unknown): s is string => typeof s === "string" && isLowerHexOf(s, 32);

/** Whether `s` is a refusal code of the rig: lowercase a-z0-9-, not empty. */
export function isRejectReason(s: unknown): s is string {
  return typeof s === "string" && /^[a-z0-9-]+$/.test(s);
}

/** The reader's rule on a balance whose amounts it parsed (at most 40 digits each, not negative) and flags it knows. */
function checkBalance(b: Balance): string | undefined {
  if (b.unit === "lightning-msat") {
    if (b.chain !== "") return "balance: lightning-msat names no chain";
  } else if (!isChainId(b.chain)) return "balance: a chain unit names a ChainId";
  if (b.paid + b.unpaid !== b.earned) return "balance: unpaid is earned less paid";
  if (new Set(b.flags).size !== b.flags.length) return "balance: flag";
  return undefined;
}

/** Why rumor `r` does not read back by {@link parseReport} for `scope` with nothing skipped, or `undefined`. */
function readsBack(r: { kind: number; tags: Tag[]; created_at?: number }, scope: Scope): string | undefined {
  const got = parseReport(r, scope);
  if (!got.ok) return got.reason;
  const skipped = got.report.skipped ?? [];
  return skipped.length > 0 ? `a value no reader knows: ${JSON.stringify(skipped[0])}` : undefined;
}

/**
 * Why `rp` cannot be written as SNP-08 defines it for its scope, or `undefined` when it can (P3R13-UX-L03, COR-02:
 * one list of bounds, the reader's): its pre-checks ({@link precheck}), then the whole report, written as one rumor,
 * must read back by {@link parseReport} for its scope with nothing skipped (every value one a reader knows: a builder
 * writes only what every reader reads, so no report a rig writes is one a reader refuses or drops a tag of).
 */
export function checkReport(rp: Report): string | undefined {
  const pre = precheck(rp);
  if (typeof pre === "string") return pre;
  return readsBack({ kind: KIND_REPORT, tags: [...pre.global, ...pre.items.flat()] }, rp.scope);
}

/**
 * What a written rumor cannot show, and what no single part of a split report shows (P3R14-LAT-02: so
 * {@link reportRumors} reads back only the rumors it writes): a workers count below the workers listed; for a guest no
 * work, d or queue; for an owner no balance; no worker `since` that is not a number of at least 0; no found reason
 * that is not a code; no worker name and no found block (chain, hash) twice across the whole report. Else the global
 * tags and each worker's and block's tags.
 */
function precheck(rp: Report): string | { global: Tag[]; items: Tag[][] } {
  if (typeof rp !== "object" || rp === null || !Array.isArray(rp.workers)) return "report";
  const count = rp.count ?? rp.workers.length;
  if (typeof count !== "number" || count < rp.workers.length) return "workers count";
  if (rp.scope === "guest" && (rp.work !== undefined || (rp.d !== undefined && rp.d !== "") || (rp.queue ?? 0) !== 0)) return "a guest's report: no work, d or queue";
  if (rp.scope === "owner" && (rp.balances ?? []).length > 0) return "an owner's report: no balance";
  try {
    const items: Tag[][] = [];
    const names = new Set<unknown>();
    for (const w of rp.workers) {
      if (w?.since !== undefined && !num(w.since)) return `worker ${JSON.stringify(w.name)}: since`; // 0 and NaN are not written
      if (names.has(w.name)) return "two workers of one name";
      names.add(w.name);
      items.push(workerTags(w));
    }
    const blocks = new Set<string>();
    for (const f of rp.found ?? []) {
      if (f?.reason !== undefined && !isFoundReason(f.reason)) return "found: reason"; // a reader drops it silently, keeping the state alone
      const k = JSON.stringify([f.chain, f.hash]);
      if (blocks.has(k)) return "a block found twice";
      blocks.add(k);
      items.push([foundTag(f)]);
    }
    return { global: globalTags(rp, count), items };
  } catch {
    return "report"; // a shape no tag can be written from (a list that is not one, an object that is no ZBit)
  }
}

function globalTags(rp: Report, count: number): Tag[] {
  const tags: Tag[] = [["e", rp.e], ["state", rp.state!, String(rp.since)]];
  if (rp.scope === "owner") {
    tags.push(["work", rp.work!]);
    if (rp.d) tags.push(["d", rp.d]);
    tags.push(["queue", String(rp.queue ?? 0)]);
  }
  for (const r of rp.rates) tags.push(["rate", r.algorithm, r.rate.toString()]);
  tags.push(["workers", String(count)]);
  if (rp.scope === "guest") for (const b of rp.balances ?? []) tags.push(["balance", b.offer, b.unit, b.chain, b.earned.toString(), b.paid.toString(), b.unpaid.toString(), ...b.flags]);
  return tags;
}

function workerTags(w: Worker): Tag[] {
  const tags: Tag[] = [["worker", w.name, w.algorithm, w.rate.toString(), String(w.lastShare)]];
  if (w.since) tags.push(["since", w.name, String(w.since)]);
  if (w.shares) tags.push(["shares", w.name, String(w.shares.accepted), String(w.shares.rejected), String(w.shares.stale)]);
  for (const r of w.rejects ?? []) tags.push(["reject", w.name, r.reason, String(r.count)]);
  if (w.diff) tags.push(["diff", w.name, formatZBit(w.diff)]);
  return tags;
}

/**
 * The report as `kind:1730` rumors from `rig`, in the tag order e, state, work, d, queue, rate…, workers, balance…,
 * then each worker's tags (worker, since, shares, reject…, diff), then found…. The `workers` count is the number of
 * workers. When one rumor's JSON would exceed `maxBytes` (absent or 0: no limit), the workers and found blocks are
 * spread over several reports with the same `e`, each carrying `["part", i, n]` and the other tags repeated, every tag
 * of a worker in the part of its worker tag; no part exceeds `maxBytes`. Throws a TypeError for a report
 * {@link checkReport}'s pre-checks refuse or for a rumor that does not read back by {@link parseReport} (its
 * `created_at` included, P3R13-UX-L03), and a {@link ReportItemSizeError} (`report-item-size`) when one worker or
 * block fits in no part alone, in any position. A report that fits is built and read back once (P3R14-LAT-02); a
 * split one is read back whole first, then each part. Packing is linear (P3R14-LAT-01): a rumor's size is its
 * envelope's plus each tag's JSON and its comma ({@link tagSize}), so each item is sized once and parts are filled by
 * a running sum, never by trial builds.
 */
export function reportRumors(rp: Report, rig: string, createdAt: number, maxBytes = 0): Rumor[] {
  const pre = precheck({ ...rp, count: undefined });
  if (typeof pre === "string") throw new TypeError(`snp08: malformed report: ${pre}`);
  const { global, items } = pre;
  const readBack = (r: Rumor): Rumor => {
    const why = readsBack(r, rp.scope); // each rumor as a reader reads it, created_at included
    if (why) throw new TypeError(`snp08: malformed report: ${why}`);
    return r;
  };
  const build = (group: readonly Tag[][], part: number, parts: number): Rumor => {
    const tags: Tag[] = global.map((t) => [...t]);
    for (const it of group) for (const t of it) tags.push([...t]);
    if (parts > 1) tags.push(["part", String(part), String(parts)]);
    return makeRumor({ kind: KIND_REPORT, created_at: createdAt, tags, content: "" }, rig);
  };
  const whole = build(items, 1, 1);
  if (maxBytes <= 0 || rumorSize(whole) <= maxBytes) return [readBack(whole)];
  // split: the whole report reads back first, so a value no reader reads is refused before any size question
  readBack(whole);
  // the envelope: the global tags and the widest part tag (part numbers are written once the count is known, and the
  // 99999 sized here is never shorter); every item adds its tags' JSON and one comma each
  const baseSize = rumorSize(build([], 99999, 99999));
  const groups: Tag[][][] = [];
  let [start, sum] = [0, baseSize];
  items.forEach((it, i) => {
    const size = it.reduce((n, t) => n + tagSize(t) + 1, 0);
    if (baseSize + size > maxBytes) throw new ReportItemSizeError(maxBytes); // it fits in no part, wherever it stands
    if (sum + size > maxBytes) {
      groups.push(items.slice(start, i));
      [start, sum] = [i, baseSize];
    }
    sum += size;
  });
  groups.push(items.slice(start));
  const out = groups.map((g, i) => build(g, i + 1, groups.length));
  for (const r of out) if (rumorSize(r) > maxBytes) throw new ReportItemSizeError(maxBytes);
  return out.map(readBack);
}

/** The stable name of {@link ReportItemSizeError}. */
export const REPORT_ITEM_SIZE = "report-item-size";

/** Thrown by {@link reportRumors} when one worker (with its tags) or one found block fits in no part of `maxBytes` on its own, wherever it stands. */
export class ReportItemSizeError extends RangeError {
  readonly code = REPORT_ITEM_SIZE;
  constructor(readonly maxBytes: number) {
    super(`snp08: ${REPORT_ITEM_SIZE}: one worker or block does not fit in ${maxBytes} bytes`);
    this.name = "ReportItemSizeError";
  }
}

const at = (t: Tag, i: number): string => (i < t.length && typeof t[i] === "string" ? t[i]! : "");

/**
 * Reads `["balance", offer, unit, chain, earned, paid, unpaid, flag…]`: `skip` for an unknown unit or flag, else the
 * balance or why not — a malformed offer id makes the report invalid whatever the unit.
 */
function parseBalance(t: Tag): { skip: true } | { skip: false; balance?: Balance; reason?: string } {
  if (t.length < 7) return { skip: false, reason: "balance: offer, unit, chain, earned, paid, unpaid" };
  if (!hex64(t[1])) return { skip: false, reason: "balance: the offer is an event id, 64 lowercase hex" };
  const unit = t[2];
  if (!isUnitName(unit)) return { skip: true };
  const flags: Flag[] = [];
  for (const f of t.slice(7)) {
    if (!isFlag(f)) return { skip: true };
    flags.push(f);
  }
  const amounts: bigint[] = [];
  for (let i = 4; i < 7; i++) {
    // SNP-08: an amount is at most the 40 digits of a sharenote.types.v1 Amount (SNP-01 §Decimals, P3F11-1).
    const v = parseBig(t[i], MAX_AMOUNT_DIGITS);
    if (v === undefined) return { skip: false, reason: "balance: amounts are numbers of at most 40 digits" };
    amounts.push(v);
  }
  const b: Balance = { offer: t[1]!, unit, chain: t[3]!, earned: amounts[0]!, paid: amounts[1]!, unpaid: amounts[2]!, flags };
  const why = checkBalance(b);
  return why ? { skip: false, reason: why } : { skip: false, balance: b };
}

/**
 * Reads a report rumor as a reader of `scope` reads it (an owner of the rig, or a guest on its stratum): one `e`; one
 * `state` (mining or standby, and a number since); for an owner one `work`, one `queue` and at most one `d` (64
 * lowercase hex, only with work ask), and no `balance`; for a guest no work, d or queue and at most 256 workers;
 * `rate` tags (algorithm, decimal), one per algorithm; one `workers` count; `worker` tags (a name unique in the
 * report, algorithm, decimal rate, number last share); per-worker `since`, `shares`, `reject` and `diff` tags, each
 * naming a worker of this report (part), one each per worker — reject one per worker and reason; `balance` tags (a
 * known unit, a ChainId for a chain unit and none for lightning-msat, unpaid = earned − paid, distinct known flags),
 * one per unit and chain; `found` tags (a ChainId, 64 lowercase hex, distinct); an optional `part` i of n.
 *
 * SNP-08 §Extension: an unknown tag is skipped; so is a tag whose state, work, unit, flag, block state or reason is a
 * value this reader does not know (a reason outside a-z0-9-), keeping the rest — both land in `skipped`. A tag whose
 * numbers, hashes or chain ids are malformed makes the report not valid. A `created_at` past 2^53 − 1 is refused.
 */
export function parseReport(r: { kind: number; tags: Tag[]; created_at?: number }, scope: Scope): ReportResult {
  const bad = (reason: string): ReportResult => ({ ok: false, reason });
  if (typeof r !== "object" || r === null || r.kind !== KIND_REPORT) return bad("kind");
  if (createdAtOutOfRange(r)) return bad("created-at-range");
  if (r.created_at !== undefined && !isCreatedAt(r.created_at)) return bad(MALFORMED); // -1, 1.5, NaN: no text read gives it (P3R12-PAR-L02)
  if (scope !== "owner" && scope !== "guest") return bad("scope");
  if (!Array.isArray(r.tags)) return bad("tags");
  const skipped: Tag[] = [];
  const count = new Map<string, number>();
  const algs = new Set<string>();
  const workerAt = new Map<string, number>();
  const perWorker: Tag[] = [];
  const balanceTags = new Set<string>();
  const blocks = new Set<string>();
  let e = "";
  let state: RigState | undefined;
  let since = 0;
  let work: Work | undefined;
  let d: string | undefined;
  let queue = 0;
  let workersCount = 0;
  let part: { i: number; n: number } | undefined;
  const rates: AlgorithmRate[] = [];
  const workers: { name: string; algorithm: string; rate: bigint; lastShare: number; since?: number; shares?: Shares; rejects: Reject[]; diff?: ZBit }[] = [];
  const balances: Balance[] = [];
  const found: FoundBlock[] = [];
  for (const t of r.tags) {
    if (!Array.isArray(t) || !t.every((x) => typeof x === "string")) return bad("tag");
    if (t.length === 0) continue;
    const name = t[0]!;
    count.set(name, (count.get(name) ?? 0) + 1);
    switch (name) {
      case "e":
        if (t.length < 2 || !hex64(t[1])) return bad("e");
        e = t[1];
        break;
      case "state":
        if (t.length < 2) return bad("state");
        if (t[1] === "mining" || t[1] === "standby") {
          if (t.length < 3) return bad("state since");
          const s = parseNumber(t[2]);
          if (s === undefined) return bad("state since");
          state = t[1];
          since = s;
        } else skipped.push([...t]);
        break;
      case "work":
        if (t.length < 2) return bad("work");
        if (t[1] === "ask" || t[1] === "usual") work = t[1];
        else skipped.push([...t]);
        break;
      case "d":
        if (t.length < 2 || !hex64(t[1])) return bad("d");
        d = t[1];
        break;
      case "queue": {
        const q = parseNumber(at(t, 1));
        if (q === undefined) return bad("queue");
        queue = q;
        break;
      }
      case "rate":
        if (t.length < 3 || t[1] === "" || !algorithmId(t[1]) || !isDecimal(t[2]!) || algs.has(t[1]!)) return bad("rate");
        algs.add(t[1]!);
        rates.push({ algorithm: t[1]!, rate: BigInt(t[2]!) });
        break;
      case "workers": {
        const n = parseNumber(at(t, 1));
        if (n === undefined) return bad("workers");
        workersCount = n;
        break;
      }
      case "worker": {
        if (t.length < 5 || t[1] === "" || !algorithmId(t[2]) || !isDecimal(t[3]!)) return bad("worker");
        if (workerAt.has(t[1]!)) return bad("two workers of one name");
        const last = parseNumber(t[4]);
        if (last === undefined) return bad("worker last share");
        workerAt.set(t[1]!, workers.length);
        workers.push({ name: t[1]!, algorithm: t[2]!, rate: BigInt(t[3]!), lastShare: last, rejects: [] });
        break;
      }
      case "since":
      case "shares":
      case "reject":
      case "diff":
        perWorker.push(t);
        break;
      case "balance": {
        const b = parseBalance(t);
        if (b.skip) {
          skipped.push([...t]);
          break;
        }
        if (!b.balance) return bad(b.reason!);
        const k = `${b.balance.offer}\u0000${b.balance.unit}\u0000${b.balance.chain}`;
        if (balanceTags.has(k)) return bad("two balances of one offer, unit and chain");
        balanceTags.add(k);
        balances.push(b.balance);
        break;
      }
      case "found": {
        if (t.length < 4 || !isChainId(t[1]) || !hex64(t[2])) return bad("found");
        const k = `${t[1]}\u0000${t[2]}`;
        if (blocks.has(k)) return bad("a block found twice");
        blocks.add(k);
        if (!isBlockState(t[3])) skipped.push([...t]);
        // a 5th element that is a reason code is the block's reason; any other value is dropped (the state shown alone)
        else found.push({ chain: t[1]!, hash: t[2]!, state: t[3], ...(isFoundReason(t[4]) ? { reason: t[4] } : {}) });
        break;
      }
      case "part": {
        const i = parseNumber(at(t, 1));
        const n = parseNumber(at(t, 2));
        if (i === undefined || n === undefined || i < 1 || i > n) return bad("part");
        part = { i, n };
        break;
      }
      default:
        skipped.push([...t]);
    }
  }
  const c = (n: string) => count.get(n) ?? 0;
  for (const n of ["e", "state", "workers"]) if (c(n) !== 1) return bad(`exactly one ${n}`);
  if (c("part") > 1) return bad("part repeated");
  if (scope === "owner") {
    if (c("work") !== 1 || c("queue") !== 1 || c("d") > 1 || c("balance") > 0) return bad("an owner's report: one work, one queue, at most one d, no balance");
    if (d !== undefined && work === "usual") return bad("d with no ask running");
  } else {
    if (c("work") + c("d") + c("queue") > 0) return bad("a guest's report has no work, d or queue");
    if (workersCount > MAX_GUEST_WORKERS) return bad("a guest's report lists at most 256 workers");
  }
  const once = new Set<string>();
  const reasons = new Set<string>();
  for (const t of perWorker) {
    const i = workerAt.get(at(t, 1));
    if (i === undefined) return bad(`${t[0]} names no worker of this report`);
    const w = workers[i]!;
    if (t[0] !== "reject") {
      const k = `${t[0]}\u0000${w.name}`;
      if (once.has(k)) return bad(`${t[0]} repeated for a worker`);
      once.add(k);
    }
    switch (t[0]) {
      case "since": {
        const v = parseNumber(at(t, 2));
        if (v === undefined) return bad("since");
        w.since = v;
        break;
      }
      case "shares": {
        const [a, rj, s] = [parseNumber(at(t, 2)), parseNumber(at(t, 3)), parseNumber(at(t, 4))];
        if (a === undefined || rj === undefined || s === undefined) return bad("shares");
        w.shares = { accepted: a, rejected: rj, stale: s };
        break;
      }
      case "reject": {
        const n = parseNumber(at(t, 3));
        if (t.length < 4 || n === undefined) return bad("reject");
        if (!isRejectReason(t[2])) {
          skipped.push([...t]);
          continue;
        }
        const k = `${t[2]}\u0000${w.name}`;
        if (reasons.has(k)) return bad("reject repeated for a worker and reason");
        reasons.add(k);
        w.rejects.push({ reason: t[2], count: n });
        break;
      }
      case "diff": {
        const z = parseZBit(at(t, 2));
        if (!z) return bad("diff");
        w.diff = z;
        break;
      }
    }
  }
  const parts = part?.n ?? 0;
  if ((parts <= 1 && workersCount !== workers.length) || (parts > 1 && workersCount < workers.length)) return bad("workers count does not match the worker tags");
  const report: Report = {
    scope,
    e,
    ...(state !== undefined ? { state } : {}),
    since,
    ...(work !== undefined ? { work } : {}),
    ...(d !== undefined ? { d } : {}),
    ...(scope === "owner" ? { queue } : {}),
    rates,
    count: workersCount,
    workers: workers.map(({ rejects, ...w }) => ({ ...w, ...(rejects.length > 0 ? { rejects } : {}) })),
    balances,
    found,
    skipped,
    ...(part ? { part } : {}),
  };
  return { ok: true, report };
}
