/**
 * The rig's side of SNP-08 reports: who it takes a rumor from (owners ask and request, guests only request), the
 * interval it answers a live request at, the held requests ({@link Subscriptions}) and the report it builds from what
 * it knows ({@link rigReport}).
 *
 * @module
 */
import { type Tag, createdAtOutOfRange, eventId } from "../nostr.js";
import { type AlgorithmRate, type Balance, type FoundBlock, type Report, type RigState, type Scope, type Work, type Worker, GUEST_IDLE, MAX_GUEST_EVERY, MAX_GUEST_WORKERS, checkReport } from "./report.js";
import { KIND_ASK, KIND_REPORT, parseReportRequest } from "./rumors.js";

/** The rig's owners: a map or record of key → rank, or a set of keys. */
export type Owners = ReadonlyMap<string, number> | ReadonlySet<string> | Readonly<Record<string, number>>;

function isOwner(owners: Owners, key: unknown): boolean {
  if (typeof key !== "string") return false;
  if (owners instanceof Map || owners instanceof Set) return owners.has(key);
  return Object.hasOwn(owners, key); // own keys only: "__proto__", "constructor" are no owner
}

/**
 * Whether the rig takes a received rumor, and in which scope (SNP-08 §Transport): an ask (`kind:1728`) only from an
 * owner; a report request (`kind:1730` without `e`) from an owner, else from a guest — a key `guest` says has a live
 * connection on a stratum listed under the rig's key. Every other message (an ask from a guest, a request from
 * neither, a status, a report) is dropped without answer: `undefined`. A key that is both is an owner.
 */
export function authorize(owners: Owners, rumor: { kind: number; pubkey: string; tags: Tag[] }, guest?: (key: string) => boolean): Scope | undefined {
  if (typeof rumor !== "object" || rumor === null) return undefined;
  const owner = isOwner(owners, rumor.pubkey);
  if (rumor.kind === KIND_ASK && owner) return "owner";
  if (rumor.kind !== KIND_REPORT || !Array.isArray(rumor.tags) || rumor.tags.some((t) => Array.isArray(t) && t[0] === "e")) return undefined;
  if (owner) return "owner";
  if (guest && typeof rumor.pubkey === "string" && guest(rumor.pubkey)) return "guest";
  return undefined;
}

/**
 * How often the rig answers a live request asking `every` seconds: `every`, or for a guest the rig's own longer
 * interval `own`, at most 300 s (SNP-08 §The report). It never shortens `every`.
 */
export function interval(every: number, scope: Scope, own: number): number {
  if (scope === "guest" && own > every) return Math.max(every, Math.min(own, MAX_GUEST_EVERY));
  return every;
}

/** A report request as the rig holds it: its author, rumor id and `created_at` with its tags. */
export interface HeldRequest {
  readonly from: string;
  readonly id: string;
  readonly createdAt: number;
  readonly expiration: number;
  /** Absent: answer once. */
  readonly every?: number;
}

/** Why a report request is not taken: malformed, or received at or after its expiration. */
export type RequestResult = { ok: true; request: HeldRequest } | { ok: false; reason: "invalid" | "expired" };

/**
 * Reads a report request rumor as received at `now` ({@link parseReportRequest}): its id is computed from the rumor.
 * A request received at or after its expiration is `expired`, dropped without answer.
 */
export function readReportRequest(r: { pubkey: string; created_at: number; kind: number; tags: Tag[]; content: string }, now: number): RequestResult {
  if (typeof r !== "object" || r === null || createdAtOutOfRange(r)) return { ok: false, reason: "invalid" };
  const q = parseReportRequest(r);
  if (!q || typeof r.pubkey !== "string" || !Number.isSafeInteger(r.created_at) || typeof r.content !== "string") return { ok: false, reason: "invalid" };
  if (q.expiration <= now) return { ok: false, reason: "expired" };
  return { ok: true, request: { from: r.pubkey, id: eventId(r), createdAt: r.created_at, ...q } };
}

/** Whether request `q` replaces the same key's earlier request `p`: newer by created_at, ties to the larger id. */
export function replaces(q: HeldRequest, p: HeldRequest): boolean {
  if (q.from !== p.from) return false;
  if (q.createdAt !== p.createdAt) return q.createdAt > p.createdAt;
  return q.id > p.id;
}

/** A held report request: answered at `next`, then every `interval` seconds until it expires. */
export interface Subscription {
  readonly request: HeldRequest;
  readonly scope: Scope;
  /** 0: answered once. */
  readonly interval: number;
  readonly next: number;
}

/**
 * The latest report request of each key (SNP-08 §The report): a newer request from a key replaces its older one, an
 * older one (or a replay) is ignored, a live request is answered at its interval until it expires, and a guest's ends
 * once the guest has had no connection for 600 s.
 */
export class Subscriptions {
  private readonly held = new Map<string, Subscription>();

  /** @param guestEvery the rig's own interval for guests' live requests (0: none); capped at 300 s. */
  constructor(readonly guestEvery = 0) {}

  /**
   * Holds a request the rig took ({@link authorize}, then {@link readReportRequest} at `now`) and reports whether it
   * is answered now: false for a request the key's held one replaces (an older version, or a replayed one).
   */
  add(q: HeldRequest, scope: Scope, now: number): boolean {
    const h = this.held.get(q.from);
    if (h && !replaces(q, h.request)) return false;
    const every = q.every ?? 0;
    const iv = every > 0 ? interval(every, scope, this.guestEvery) : 0;
    // a once request is held too, until it expires, so a replay of an older one stays ignored
    this.held.set(q.from, { request: q, scope, interval: iv, next: iv > 0 ? now + iv : 0 });
    return true;
  }

  /**
   * Ends the requests that expired at or before `now` and the guests' requests whose guest's last live connection
   * (`lastSeen`: `now` while connected, below 0 or undefined when never) is 600 s or more before `now`; returns the
   * live requests due at `now`, sorted by key, each moved to its next answer.
   */
  due(now: number, lastSeen: (key: string) => number | undefined): Subscription[] {
    const out: Subscription[] = [];
    const keys = [...this.held.keys()].sort(byBytes);
    for (const k of keys) {
      const sub = this.held.get(k)!;
      if (sub.request.expiration <= now) {
        this.held.delete(k);
        continue;
      }
      if (sub.scope === "guest") {
        const seen = lastSeen(k);
        if (seen === undefined || seen < 0 || now - seen >= GUEST_IDLE) {
          this.held.delete(k);
          continue;
        }
      }
      if (sub.interval === 0 || sub.next > now) continue;
      let next = sub.next;
      while (next <= now) next += sub.interval;
      const moved = { ...sub, next };
      this.held.set(k, moved);
      out.push(moved);
    }
    return out;
  }

  /** The key's held request, if any. */
  get(key: string): Subscription | undefined {
    return this.held.get(key);
  }
}

/** Orders strings by their UTF-8 bytes (Go's sort.Strings). */
function byBytes(a: string, b: string): number {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

/** One worker as the rig knows it: the identity its username credits (`""` or the rig's own key for its own miners). */
export interface RigWorker extends Worker {
  readonly identity: string;
}

/** A block the rig found, with the identities of the workers that found it. */
export interface RigFound extends FoundBlock {
  readonly identities: readonly string[];
}

/** What a rig knows when it answers a report request. */
export interface RigView {
  readonly state: RigState;
  readonly since: number;
  readonly work: Work;
  /** The running ask's owner, when `work` is `ask`. */
  readonly askOwner?: string;
  readonly askD?: string;
  readonly queue: number;
  readonly workers: readonly RigWorker[];
  /** Each guest's balances, by identity. */
  readonly balances?: ReadonlyMap<string, readonly Balance[]> | Readonly<Record<string, readonly Balance[]>>;
  readonly found?: readonly RigFound[];
}

function balancesOf(v: RigView, key: string): readonly Balance[] {
  const b = v.balances;
  if (!b) return [];
  if (b instanceof Map) return b.get(key) ?? [];
  return Object.hasOwn(b, key) ? ((b as Record<string, readonly Balance[]>)[key] ?? []) : [];
}

/**
 * The answer to request `e` from `requester` in `scope` (SNP-08 §The report): an owner sees every worker, the work,
 * the queue, and `d` only when the running ask is its own; a guest sees only its own workers — those whose identity
 * is its key, the first 256 in the rig's order — its own balances and the blocks its workers found, and none of
 * work, d or queue. Rates are the covered workers' totals per algorithm, sorted by algorithm id. Throws a TypeError
 * when the view makes a report {@link checkReport} refuses.
 */
export function rigReport(v: RigView, e: string, requester: string, scope: Scope): Report {
  if (scope !== "owner" && scope !== "guest") throw new TypeError("snp08: unknown report scope");
  const owner = scope === "owner";
  const mine = (ids: readonly string[]) => owner || ids.includes(requester);
  const workers: Worker[] = [];
  const totals = new Map<string, bigint>();
  for (const w of v.workers) {
    if (!mine([w.identity])) continue;
    if (!owner && workers.length === MAX_GUEST_WORKERS) break;
    const { identity: _identity, ...worker } = w;
    workers.push(worker);
    totals.set(w.algorithm, (totals.get(w.algorithm) ?? 0n) + (typeof w.rate === "bigint" ? w.rate : 0n));
  }
  const rates: AlgorithmRate[] = [...totals.keys()].sort(byBytes).map((algorithm) => ({ algorithm, rate: totals.get(algorithm)! }));
  const found: FoundBlock[] = (v.found ?? []).filter((f) => mine(f.identities)).map(({ chain, hash, state, reason }) => ({ chain, hash, state, ...(reason !== undefined ? { reason } : {}) }));
  const rp: Report = {
    scope,
    e,
    state: v.state,
    since: v.since,
    ...(owner ? { work: v.work, queue: v.queue, ...(v.work === "ask" && v.askOwner === requester && v.askD ? { d: v.askD } : {}) } : { balances: [...balancesOf(v, requester)] }),
    rates,
    count: workers.length,
    workers,
    found,
  };
  const why = checkReport(rp);
  if (why) throw new TypeError(`snp08: rig view: ${why}`);
  return rp;
}
