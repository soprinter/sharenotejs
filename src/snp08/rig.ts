/**
 * SNP-08 at the rig: versions, the lifecycle, the queue and the statuses it sends — the state machine of the
 * snps reference model (`vectors/ref/ask.py`), with the spec's rules where the model is silent.
 *
 * @module
 */
import { isLowerHexOf } from "../bytes.js";
import { type UnsignedEvent, eventId, tagsNamed } from "../nostr.js";
import { type ZBit, formatZBit, parseZBit, weight, zbitOfWeight } from "../snp01/index.js";
import { type Ask, type AskReason, type AskState, type Status, KIND_ASK, parseAsk, parseExpiration, parseReportRequest } from "./rumors.js";

/** A rig's configuration, set by its operator. */
export interface RigConfig {
  /** Owner keys and their rank (higher first). */
  readonly owners: ReadonlyMap<string, number> | Readonly<Record<string, number>>;
  /** The algorithms the rig mines. */
  readonly algorithms: readonly string[];
  /** The rig's share size: the Z-bit of each note when an ask has no `z`. */
  readonly defaultZ: string;
  /**
   * Most asks queued or running; a new ask past it is refused `queue-full` (SNP-08 §Queue). Absent, 0 or less: no
   * bound, the queue is unbounded (as go-sharenote and sharenotelib).
   */
  readonly maxQueue?: number;
  /**
   * Furthest `expiration` ahead the rig accepts, in seconds; further is refused `over-limit` (SNP-08 §Expiration).
   * Absent, 0 or less: no bound, any expiration (as go-sharenote and sharenotelib).
   */
  readonly maxAhead?: number;
  /** Where the rig keeps its asks; absent ⇒ a fresh {@link MemoryRigStore}. */
  readonly store?: RigStore;
}

/** An ask as the rig holds it. */
export interface HeldAsk {
  readonly owner: string;
  readonly d: string;
  readonly state: AskState;
  /** `created_at` and rumor id of the version applied. */
  readonly version: readonly [number, string];
  /** The resolved ask; absent for a refused first version. */
  readonly ask?: Ask & { readonly g: string; readonly z: ZBit; readonly identity: string };
  readonly reason?: AskReason;
  /** When the ask ends; the rig keeps it until then — a refused first version too. */
  readonly expiration: number;
  /** Total SNP-01 weight mined for it, each proof once (the caller's duty). */
  readonly progress: bigint;
  readonly notes: number;
}

/** The weight of 1z00, the smallest note (SNP-01: z ≥ 1). */
const MIN_NOTE_WEIGHT = weight({ z: 1, cc: 0 });

const FINAL: readonly AskState[] = ["done", "expired", "failed", "refused"];
const LIVE: readonly AskState[] = ["queued", "running"];

interface Held {
  owner: string;
  d: string;
  arrival: number;
  state: AskState;
  version: [number, string];
  ask?: Ask & { g: string; z: ZBit; identity: string };
  want?: bigint;
  reason?: AskReason;
  expiration: number;
  progress: bigint;
  notes: number;
}

/**
 * An ask as a {@link RigStore} keeps it: everything the rig needs to resume it — its state (the `running` one is the
 * head), the version applied, the resolved ask, its `want` weight, progress and its arrival (0 for a refused first
 * version), which orders the queue.
 */
export interface RigEntry {
  readonly owner: string;
  readonly d: string;
  readonly arrival: number;
  readonly state: AskState;
  readonly version: readonly [number, string];
  readonly ask?: Ask & { readonly g: string; readonly z: ZBit; readonly identity: string };
  readonly want?: bigint;
  readonly reason?: AskReason;
  readonly expiration: number;
  readonly progress: bigint;
  readonly notes: number;
}

/**
 * Where a rig keeps its asks, so a new {@link Rig} over the same store resumes where the old one stopped (SNP-08
 * §Expiration: a replayed wrap of an older version still does nothing). Synchronous: `save` is called after every
 * change of an ask, `delete` when it is forgotten.
 */
export interface RigStore {
  /** Every ask, read once when the rig is made. */
  load(): Iterable<RigEntry>;
  save(e: RigEntry): void;
  delete(owner: string, d: string): void;
}

/** An in-memory {@link RigStore}, the default. */
export class MemoryRigStore implements RigStore {
  private readonly asks = new Map<string, RigEntry>();
  load(): RigEntry[] {
    return [...this.asks.values()].map(entryOf);
  }
  save(e: RigEntry): void {
    this.asks.set(`${e.owner}:${e.d}`, entryOf(e));
  }
  delete(owner: string, d: string): void {
    this.asks.delete(`${owner}:${d}`);
  }
}

function entryOf(a: RigEntry | Held): RigEntry {
  return {
    owner: a.owner,
    d: a.d,
    arrival: a.arrival,
    state: a.state,
    version: [a.version[0], a.version[1]],
    ...(a.ask ? { ask: a.ask } : {}),
    ...(a.want !== undefined ? { want: a.want } : {}),
    ...(a.reason ? { reason: a.reason } : {}),
    expiration: a.expiration,
    progress: a.progress,
    notes: a.notes,
  };
}

/**
 * The rig's ask state machine. Each input returns the statuses the rig sends, in order; before handling any input
 * at `now` the rig ends the asks whose expiration has passed (never starting an expired ask). Rumors arrive already
 * unwrapped (NIP-59) with their seal checked.
 */
export class Rig {
  private readonly owners: ReadonlyMap<string, number>;
  private readonly asks = new Map<string, Held>();
  private readonly store: RigStore;
  private readonly dirty = new Set<Held>();
  private arrivals = 0;
  private head?: Held;

  /** A rig for `cfg`, resuming from `cfg.store` when given. */
  constructor(private readonly cfg: RigConfig) {
    this.owners = cfg.owners instanceof Map ? cfg.owners : new Map(Object.entries(cfg.owners));
    if (!parseZBit(cfg.defaultZ)) throw new TypeError("defaultZ must be a Z-bit");
    this.store = cfg.store ?? new MemoryRigStore();
    for (const e of this.store.load()) {
      const h: Held = { ...entryOf(e), version: [e.version[0], e.version[1]] } as Held;
      this.asks.set(`${h.owner}:${h.d}`, h);
      this.arrivals = Math.max(this.arrivals, h.arrival);
      if (h.state === "running") this.head = h;
    }
  }

  /** Every ask the rig holds, as its store keeps it, in arrival order. */
  entries(): RigEntry[] {
    return [...this.asks.values()].sort((x, y) => x.arrival - y.arrival).map(entryOf);
  }

  private touch(a: Held): void {
    this.dirty.add(a);
  }

  private flush<T>(out: T): T {
    for (const a of this.dirty) if (this.asks.get(`${a.owner}:${a.d}`) === a) this.store.save(entryOf(a));
    this.dirty.clear();
    return out;
  }

  /** A `kind:1728` rumor received at `now`. A version lowering `want` to or below the progress ends the ask `done`. */
  ask(r: UnsignedEvent, now: number): Status[] {
    return this.flush(this.apply(r, now));
  }

  private apply(r: UnsignedEvent, now: number): Status[] {
    const out = this.expire(now); // expired asks end before any message
    if (r.kind !== KIND_ASK || !this.owners.has(r.pubkey)) return out; // not an owner: silence
    const d = tagsNamed(r.tags, "d")[0]?.[0];
    if (d === undefined || !isLowerHexOf(d, 32)) return out; // no valid d: no status could name it, dropped
    const exp = parseExpiration(tagsNamed(r.tags, "expiration")[0]?.[0]);
    if (exp === undefined) return out; // no valid expiration: nothing would bound keeping it, dropped
    const vid = eventId(r);
    const key = `${r.pubkey}:${d}`;
    const a = this.asks.get(key);
    if (exp <= now && !a) return out; // received expired: dropped
    if (a && FINAL.includes(a.state)) return [...out, this.status(a, a.version[1], a.state, a.reason)]; // final: answered again, with its reason
    if (a && !newer([r.created_at, vid], a.version)) return out; // older or the same version: ignored

    const refuse = (reason: AskReason): Status[] => {
      if (a) return [...out, this.status(a, vid, "refused", reason)]; // a refused later version leaves the ask as it was
      const s: Status = { d, e: vid, state: "refused", reason }; // names the refused rumor
      if (reason !== "queue-full") {
        // a refused first version is final until its expiration, except queue-full: not kept, so the owner may send it again
        const h: Held = { owner: r.pubkey, d, arrival: 0, state: "refused", version: [r.created_at, vid], reason, expiration: exp, progress: 0n, notes: 0 };
        this.asks.set(key, h);
        this.touch(h);
      }
      return [...out, s];
    };

    const p = parseAsk(r);
    if (!p.ok) return refuse("invalid-tag");
    let g = p.ask.g;
    if (g === undefined) {
      if (this.cfg.algorithms.length !== 1) return refuse("ambiguous-algorithm");
      g = this.cfg.algorithms[0]!;
    }
    if (!this.cfg.algorithms.includes(g)) return refuse("unsupported-algorithm");
    const resolved = { ...p.ask, g, z: p.ask.z ?? parseZBit(this.cfg.defaultZ)!, identity: p.ask.identity ?? r.pubkey };
    if (a?.ask && (resolved.b !== a.ask.b || resolved.g !== a.ask.g || resolved.identity !== a.ask.identity)) return refuse("immutable");
    const ahead = this.cfg.maxAhead ?? 0;
    if (ahead > 0 && resolved.expiration - now > ahead) return refuse("over-limit");

    let held = a;
    if (!held) {
      const max = this.cfg.maxQueue ?? 0;
      if (max > 0 && this.queue().length >= max) return refuse("queue-full");
      held = { owner: r.pubkey, d: p.ask.d, arrival: ++this.arrivals, state: "queued", version: [r.created_at, vid], expiration: exp, progress: 0n, notes: 0 };
      this.asks.set(key, held);
    }
    this.touch(held);
    held.version = [r.created_at, vid];
    held.ask = resolved;
    held.expiration = resolved.expiration;
    held.want = resolved.want ? weight(resolved.want) : undefined;
    if (resolved.expiration <= now) {
      this.end(held, "expired", out); // cancelled
      return out;
    }
    if (held.want !== undefined && held.progress >= held.want) {
      this.end(held, "done", out); // want at or below the progress made: done at once, running or queued
      return out;
    }
    out.push(this.status(held, vid, held.state));
    this.reschedule(out);
    return out;
  }

  /**
   * Time passes: asks at their expiration end — `done` without `want`, `expired` with it — all of them, in arrival
   * order, and only then the queue's head runs, so an expired ask is never started or resumed.
   */
  tick(now: number): Status[] {
    return this.flush(this.expire(now));
  }

  private expire(now: number): Status[] {
    const out: Status[] = [];
    let ended = false;
    for (const a of [...this.asks.values()].sort((x, y) => x.arrival - y.arrival))
      if (LIVE.includes(a.state) && a.expiration <= now) {
        this.finish(a, a.want === undefined ? "done" : "expired", out);
        ended = true;
      }
    if (ended) this.reschedule(out);
    return out;
  }

  /**
   * The running ask's new notes add their SNP-01 weight (each proof once); it is `done` when the sum reaches `want`.
   * `notes` notes weigh at least `notes` × 1z00's weight (SNP-01: z ≥ 1); less is no notes and adds nothing.
   */
  mined(w: bigint, now: number, notes = 1): Status[] {
    const out = this.expire(now); // an expired ask never gains work
    const a = this.head;
    if (!a || !Number.isSafeInteger(notes) || notes < 1 || w < BigInt(notes) * MIN_NOTE_WEIGHT) return this.flush(out);
    a.progress += w;
    a.notes += notes;
    this.touch(a);
    if (a.want !== undefined && a.progress >= a.want) this.end(a, "done", out);
    return this.flush(out);
  }

  /** The operator stops an ask: `failed`, `stopped`. */
  stop(owner: string, d: string, now: number): Status[] {
    return this.fail(owner, d, "stopped", now);
  }

  /** The rig can no longer mine an ask (`unavailable`), or its operator stopped it (`stopped`). */
  fail(owner: string, d: string, reason: "unavailable" | "stopped", now: number): Status[] {
    const out = this.expire(now);
    const a = this.asks.get(`${owner}:${d}`);
    if (a && LIVE.includes(a.state)) this.end(a, "failed", out, reason);
    return this.flush(out);
  }

  /** The running ask, if any. */
  get running(): HeldAsk | undefined {
    return this.head ? view(this.head) : undefined;
  }

  /** The queue order: rank, then priority, then arrival; the head runs. */
  queued(): HeldAsk[] {
    return this.queue().map(view);
  }

  /** An ask the rig holds. */
  get(owner: string, d: string): HeldAsk | undefined {
    const a = this.asks.get(`${owner}:${d}`);
    return a ? view(a) : undefined;
  }

  /** The progress tag of an ask: notes mined and their total read back as a Z-bit (none before the first note). */
  progress(owner: string, d: string): { notes: number; zbit: ZBit } | undefined {
    const a = this.asks.get(`${owner}:${d}`);
    return a ? progressOf(a) : undefined;
  }

  /**
   * The periodic status of the running ask (SNP-08 §Status): `running` with its `g` and `z`, and, like every status,
   * `progress` once it has notes; `undefined` when nothing runs. The caller adds `rate`, its own measure.
   */
  progressStatus(): Status | undefined {
    const a = this.head;
    return a ? this.status(a, a.version[1], "running") : undefined;
  }

  /** Forgets final asks whose expiration has come (at or before `now`): the rig keeps each ask's state until its expiration and may forget it from then on. */
  forget(now: number): void {
    for (const [k, a] of this.asks)
      if (FINAL.includes(a.state) && a.expiration <= now) {
        this.asks.delete(k);
        this.store.delete(a.owner, a.d);
      }
  }

  private rank(a: Held): number {
    return this.owners.get(a.owner) ?? 0;
  }

  private queue(): Held[] {
    return [...this.asks.values()]
      .filter((a) => LIVE.includes(a.state))
      .sort((x, y) => this.rank(y) - this.rank(x) || y.ask!.priority - x.ask!.priority || x.arrival - y.arrival);
  }

  private status(a: Held, e: string, state: AskState, reason?: AskReason): Status {
    const s: { -readonly [K in keyof Status]: Status[K] } = { d: a.d, e, state };
    if (reason) s.reason = reason;
    if (state === "queued" || state === "running") {
      s.g = a.ask!.g;
      s.z = formatZBit(a.ask!.z);
    }
    if (state === "queued") s.queue = this.queue().indexOf(a) + 1;
    const progress = progressOf(a); // once it has notes, every status carries progress
    if (progress) s.progress = progress;
    return s;
  }

  private reschedule(out: Status[]): void {
    const next = this.queue()[0];
    if (next === this.head) return;
    if (this.head && this.head.state === "running") {
      this.touch(this.head);
      this.head.state = "queued";
      out.push(this.status(this.head, this.head.version[1], "queued"));
    }
    this.head = next;
    if (next) {
      this.touch(next);
      next.state = "running";
      out.push(this.status(next, next.version[1], "running"));
    }
  }

  private end(a: Held, state: AskState, out: Status[], reason?: AskReason): void {
    this.finish(a, state, out, reason);
    this.reschedule(out);
  }

  /** Ends an ask without moving the queue. */
  private finish(a: Held, state: AskState, out: Status[], reason?: AskReason): void {
    this.touch(a);
    a.state = state;
    out.push(this.status(a, a.version[1], state, reason));
    if (a.reason === undefined && reason) a.reason = reason;
    if (this.head === a) this.head = undefined;
  }
}

function progressOf(a: Held): { notes: number; zbit: ZBit } | undefined {
  return a.notes > 0 ? { notes: a.notes, zbit: zbitOfWeight(a.progress) } : undefined;
}

function newer(v: readonly [number, string], than: readonly [number, string]): boolean {
  return v[0] > than[0] || (v[0] === than[0] && v[1] > than[1]);
}

function view(a: Held): HeldAsk {
  return {
    owner: a.owner,
    d: a.d,
    state: a.state,
    version: [a.version[0], a.version[1]],
    ...(a.ask ? { ask: a.ask } : {}),
    ...(a.reason ? { reason: a.reason } : {}),
    expiration: a.expiration,
    progress: a.progress,
    notes: a.notes,
  };
}


/** A report request the rig is answering. */
export interface ReportSubscription {
  readonly owner: string;
  /** Rumor id of the request: the reports' `e`. */
  readonly request: string;
  readonly createdAt: number;
  readonly expiration: number;
  readonly every?: number;
  /** When the next report is due. */
  readonly next: number;
}

/**
 * The rig's report requests (SNP-08 §The report): one per owner, a newer request replacing an older one; a request
 * received expired, or not from an owner, is dropped without answer. Without `every` the rig answers once; with
 * it, every `every` seconds until `expiration`.
 */
export class ReportSchedule {
  private readonly subs = new Map<string, ReportSubscription>();

  constructor(private readonly owners: ReadonlySet<string>) {}

  /** A `kind:1730` request rumor received at `now`; returns whether the rig takes it (and answers now). */
  receive(r: UnsignedEvent, now: number): boolean {
    if (!this.owners.has(r.pubkey)) return false;
    const req = parseReportRequest(r);
    if (!req || req.expiration <= now) return false;
    const id = eventId(r);
    const cur = this.subs.get(r.pubkey);
    if (cur && !newer([r.created_at, id], [cur.createdAt, cur.request])) return false;
    this.subs.set(r.pubkey, { owner: r.pubkey, request: id, createdAt: r.created_at, expiration: req.expiration, ...(req.every !== undefined ? { every: req.every } : {}), next: now });
    return true;
  }

  /** The reports due at `now`, each marked sent; finished requests are dropped. */
  due(now: number): ReportSubscription[] {
    const out: ReportSubscription[] = [];
    for (const [owner, s] of this.subs) {
      if (now >= s.expiration) {
        this.subs.delete(owner);
        continue;
      }
      if (now < s.next) continue;
      out.push(s);
      if (s.every === undefined) this.subs.delete(owner);
      else this.subs.set(owner, { ...s, next: now + s.every });
    }
    return out;
  }
}
