/**
 * Call authentication (SNP-07 §Auth): NIP-98 kind:27235 over the exact request bytes sent — the protobuf inside the
 * gRPC frame, never a re-encoding — checked by the NSP with its replay memory and last start.
 *
 * @module
 */
import { sha256Hex } from "../bytes.js";
import { readBase64Event } from "../nip98.js";
import { type EventTemplate, type NostrEvent, readEvent, verifyEvent } from "../nostr.js";
import { Refusal } from "./refusal.js";

/** Metadata keys of an SNP-07 call. */
export const METADATA_AUTH = "authorization";
export const METADATA_FEATURES = "snp-features";
/** How long an NSP remembers an accepted auth event id, at least, in seconds. */
export const REPLAY_MEMORY = 150;
/** How far an auth event's created_at may be from the NSP's clock, either way, in seconds. */
export const AUTH_WINDOW = 60;
/** The NIP-98 HTTP auth kind. */
export const KIND_HTTP_AUTH = 27235;

/** The NIP-98 `u` of a call: the endpoint's url followed by the full method name. */
export function callUrl(endpointUrl: string, fullMethod: string): string {
  return endpointUrl + fullMethod;
}

/** The payload tag of a call over request bytes: SHA-256, lowercase hex. */
export function payloadHash(request: Uint8Array): string {
  return sha256Hex(request);
}

/** The unsigned kind:27235 event of one call: u = callUrl, method POST, payload = SHA-256 of the exact bytes sent. */
export function authEvent(endpointUrl: string, fullMethod: string, request: Uint8Array, createdAt: number): EventTemplate {
  return {
    kind: KIND_HTTP_AUTH,
    created_at: createdAt,
    tags: [
      ["u", callUrl(endpointUrl, fullMethod)],
      ["method", "POST"],
      ["payload", payloadHash(request)],
    ],
    content: "",
  };
}

/** The scheme of an authorization value: `Nostr ` (case-sensitive), then the base64. */
export const AUTH_SCHEME = "Nostr ";
/** The largest authorization value read, in bytes, scheme included (16 KiB). */
export const MAX_AUTH_HEADER = 16 << 10;

/**
 * Reads a call's authorization value the one way every SDK reads it (SNP-01 §Reading JSON, P3F4-5): {@link AUTH_SCHEME}
 * (case-sensitive), the whole at most {@link MAX_AUTH_HEADER} bytes, then canonical padded standard base64 (no line
 * break, no other alphabet), whose bytes are read as an event text ({@link readEvent}: strict UTF-8, each key once and
 * spelled exactly, the value budget) — never by a lenient decoder that folds key case, keeps the last of two keys or
 * reads an invalid byte as U+FFFD ({@link readBase64Event}, the reader SNP-09's `Sharenote-Auth` shares). Anything
 * else is `undefined`: no event, so the call is auth-invalid with why `header` by {@link verifyAuth} (P3F5-8) — the
 * encoding is at fault, never `bad-sig`.
 */
export function readAuthHeader(v: string): NostrEvent | undefined {
  if (!v.startsWith(AUTH_SCHEME)) return undefined;
  return readBase64Event(v.slice(AUTH_SCHEME.length), MAX_AUTH_HEADER - AUTH_SCHEME.length);
}

/** The `why` values of auth-invalid. */
export type Why = "header" | "shape" | "clock-skew" | "payload-mismatch" | "bad-sig" | "url" | "method";

// ---------------------------------------------------------------------------------------------- replay guard

/** A key holds at most this many live auth ids (SNP-07 §Auth). */
export const DEFAULT_PER_KEY_IDS = 64;
/** Once the live ids are within this of the capacity, only priority keys take a new one. */
export const DEFAULT_PRIORITY_RESERVE = 1 << 16;
/** The most live ids a replay guard holds. */
export const DEFAULT_REPLAY_CAPACITY = 1 << 20;
/** How many expired ids one call deletes at most: the live count is exact at every call, the memory freed a batch at a time. */
export const SWEEP_BATCH = 256;

/** What {@link ReplayGuard.use} decides: spent now, or why not. */
export type ReplayUse = "ok" | "replayed" | "key-quota" | "nearly-full" | "full";

/** A binary min-heap of numbers. */
class MinHeap {
  private readonly a: number[] = [];
  get size(): number {
    return this.a.length;
  }
  peek(): number | undefined {
    return this.a[0];
  }
  push(x: number): void {
    const a = this.a;
    a.push(x);
    for (let i = a.length - 1; i > 0; ) {
      const p = (i - 1) >> 1;
      if (a[p]! <= a[i]!) break;
      [a[p], a[i]] = [a[i]!, a[p]!];
      i = p;
    }
  }
  pop(): number | undefined {
    const a = this.a;
    const top = a[0];
    const last = a.pop();
    if (a.length > 0 && last !== undefined) {
      a[0] = last;
      for (let i = 0; ; ) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < a.length && a[l]! < a[m]!) m = l;
        if (r < a.length && a[r]! < a[m]!) m = r;
        if (m === i) break;
        [a[m], a[i]] = [a[i]!, a[m]!];
        i = m;
      }
    }
    return top;
  }
}

type ReplayEntry = { readonly key: string; readonly id: string; readonly sec: number };

/** A replay guard's bounds and its view of the keys the NSP serves. */
export interface ReplayGuardOptions {
  /** The most live ids held; past it every call is `full`. Default {@link DEFAULT_REPLAY_CAPACITY}. */
  readonly capacity?: number;
  /** The live ids a key may hold. Default {@link DEFAULT_PER_KEY_IDS}. */
  readonly perKey?: number;
  /** The room kept for priority keys, at most half the capacity. Default {@link DEFAULT_PRIORITY_RESERVE}. */
  readonly reserve?: number;
  /** Whether a key is one the NSP serves now (a session, an entitlement, a block in flight); absent: none is. */
  readonly priority?: (pubkey: string) => boolean;
}

/**
 * The NSP's memory of accepted auth event ids (SNP-07 §Auth): a set per key — an event id commits to its pubkey, so a
 * replay is always found in its own key's set — with a per-key quota, a reserve kept for priority keys and a global
 * capacity, all measured on **live** ids. Ids expire by whole seconds from a time-bucketed queue: a call costs O(1)
 * amortised (O(per-key quota) at most), never a scan of the memory, and a mass expiry is freed {@link SWEEP_BATCH}
 * ids per call. Call {@link use} only for an event whose every other check passed, so a forged event never takes a
 * place. Times are Unix seconds.
 */
export class ReplayGuard {
  private readonly capacity: number;
  private readonly perKey: number;
  private readonly reserve: number;
  private readonly priority?: (pubkey: string) => boolean;
  private readonly keys = new Map<string, Map<string, number>>();
  private readonly buckets = new Map<number, ReplayEntry[]>();
  private readonly order = new MinHeap();
  /** Expired buckets whose ids are still in `keys`, each with how far it was swept. */
  private sweep: { b: ReplayEntry[]; at: number }[] = [];
  private live_ = 0;

  constructor(o: ReplayGuardOptions = {}) {
    const pos = (v: number | undefined, d: number) => (v !== undefined && Number.isSafeInteger(v) && v > 0 ? v : d);
    this.capacity = pos(o.capacity, DEFAULT_REPLAY_CAPACITY);
    this.perKey = pos(o.perKey, DEFAULT_PER_KEY_IDS);
    this.reserve = Math.min(pos(o.reserve, DEFAULT_PRIORITY_RESERVE), Math.floor(this.capacity / 2));
    if (o.priority) this.priority = o.priority;
  }

  /**
   * Records `id` of `key` as spent until `forgetAt` (rounded up to a whole second, at least `now` + 1): `replayed`
   * for an id seen and not yet forgotten, `key-quota` for a key holding its quota of live ids, `full` at the capacity,
   * `nearly-full` for a key that is not a priority key once the live ids reach the capacity less the reserve.
   */
  use(key: string, id: string, forgetAt: number, now: number): ReplayUse {
    const nowSec = Math.floor(now);
    this.expire(nowSec);
    const ids = this.keys.get(key);
    let n = 0;
    if (ids) {
      for (const [i, sec] of ids) {
        if (sec <= nowSec) ids.delete(i); // expired: already off the live count
        else n++;
      }
      const sec = ids.get(id);
      if (sec !== undefined && sec > nowSec) return "replayed";
    }
    if (n >= this.perKey) return "key-quota";
    if (this.live_ >= this.capacity) return "full";
    if (this.live_ >= this.capacity - this.reserve && !this.priority?.(key)) return "nearly-full";
    let set = ids;
    if (!set) {
      set = new Map();
      this.keys.set(key, set);
    }
    const sec = Math.max(Math.ceil(forgetAt), nowSec + 1);
    set.set(id, sec);
    let b = this.buckets.get(sec);
    if (!b) {
      b = [];
      this.buckets.set(sec, b);
      this.order.push(sec);
    }
    b.push({ key, id, sec });
    this.live_++;
    return "ok";
  }

  /** Takes every bucket whose second has come off the live count, and deletes up to {@link SWEEP_BATCH} expired ids. */
  private expire(nowSec: number): void {
    for (let top = this.order.peek(); top !== undefined && top <= nowSec; top = this.order.peek()) {
      this.order.pop();
      const b = this.buckets.get(top)!;
      this.buckets.delete(top);
      this.live_ -= b.length;
      this.sweep.push({ b, at: 0 }); // the bucket itself: O(1) however many ids expire at once
    }
    let n = 0;
    while (n < SWEEP_BATCH && this.sweep.length > 0) {
      const s = this.sweep[0]!;
      const end = Math.min(s.b.length, s.at + SWEEP_BATCH - n);
      for (let j = s.at; j < end; j++) {
        const e = s.b[j]!;
        const ids = this.keys.get(e.key);
        if (!ids) continue;
        if (ids.get(e.id) === e.sec) ids.delete(e.id);
        if (ids.size === 0) this.keys.delete(e.key);
      }
      n += end - s.at;
      s.at = end;
      if (end === s.b.length) this.sweep.shift();
    }
  }

  /** The number of keys with ids held (metrics, tests). */
  keyCount(): number {
    return this.keys.size;
  }

  /** The number of live ids as of the last call (metrics, tests). */
  live(): number {
    return this.live_;
  }
}

/** The NSP's view of the auth of calls to one endpoint. */
export interface AuthCheck {
  /** The endpoint's url, exactly as announced. */
  readonly endpointUrl: string;
  /**
   * The NSP's last start (Unix seconds, a fraction allowed): an event created before it is auth-replayed — a
   * created_at of the start's own second too when the start has a fraction, the start rounded up (HASHUB-2004). An
   * NSP passes {@link startAfter}(its start, the highest created_at it accepted before). 0: none.
   */
  readonly started: number;
  /** Accepted event ids, a quota per key; absent checks no replay (tests only). */
  readonly replay?: ReplayGuard;
  /** The NSP's clock, Unix seconds. */
  readonly now: () => number;
  /**
   * Called with each accepted event's key and created_at, after its id is recorded and before the call is answered: the NSP
   * keeps each key's highest past its stop across a restart (HASHUB-2004, SPEC1-16: per key). A throw refuses the call rate-limited, retry_after 1.
   */
  readonly accepted?: (key: string, createdAt: number) => void;
  /**
   * The highest created_at the NSP accepted from `key` before its last start (0: none): that key's start bound is
   * {@link startAfter}(started, it), so a key that sent an event dated ahead holds back only itself (SPEC1-16).
   */
  readonly highestBefore?: (key: string) => number;
}

/**
 * The started of an NSP that starts at start (Unix seconds) after accepting events up to created_at highest before
 * it: the later of start and highest + 1 (SNP-07 §Auth). An event dated ahead of the NSP's clock, inside the window,
 * accepted before a restart is then auth-replayed after it. highest <= 0 is none kept.
 */
export function startAfter(start: number, highest: number): number {
  if (!(highest > 0) || highest >= 2 ** 62) return start;
  return Math.max(start, highest + 1);
}

const MAX_UNIX = 2 ** 62 - 1;

function lowerHex64(s: string): boolean {
  return /^[0-9a-f]{64}$/.test(s);
}

/**
 * Whether a readable event has the shape of a call's NIP-98 event (SNP-07 §Auth, P3F6-6, P3R7-COR-05 — the one NIP-98
 * tag rule SNP-09's caller proof states too): kind 27235, exactly one `u` and exactly one `method` tag and at most one
 * `payload` tag, each of exactly two elements. A repeated tag is refused, never read first-wins, so every reader checks
 * the one `u`, `method` and `payload` the signer wrote. Checked before the signature.
 */
function authShape(e: NostrEvent): boolean {
  if (e.kind !== KIND_HTTP_AUTH || !Array.isArray(e.tags)) return false;
  let u = 0;
  let m = 0;
  let p = 0;
  for (const t of e.tags) {
    if (!Array.isArray(t) || t.length === 0) continue;
    if (t[0] === "u") u++;
    else if (t[0] === "method") m++;
    else if (t[0] === "payload") p++;
    else continue;
    if (t.length !== 2) return false;
  }
  return u === 1 && m === 1 && p <= 1;
}

/**
 * Checks one call's auth event over the exact request bytes received and returns the client key, or the refusal:
 * auth-invalid (why: header for no event — no value, or one {@link readAuthHeader} does not read — shape for a
 * readable event of another kind, without exactly one `u` and one `method` tag, or with more than one `payload` tag,
 * each of exactly two elements (P3F6-6, P3R7-COR-05), then bad-sig for an id or signature that fails, clock-skew, url
 * and method in their tags' order, and last payload-mismatch — no payload tag, or one not byte for byte the lowercase
 * hex SHA-256 of the received bytes, a 0-byte body included (P3R7-ATT-04, P3R8-COR-06); the body is hashed once, only
 * when every other check passed (P3R8-LAT-01)) or auth-replayed — each with server_time
 * in Unix ms — or rate-limited when the key holds its quota of live ids, the replay memory is nearly full for a key
 * the NSP does not serve, or full. The checks run in the reference's order; the id is recorded (for
 * {@link REPLAY_MEMORY} seconds) only once every other check passed, so a forged event never takes a place.
 */
export function verifyAuth(a: AuthCheck, ev: unknown, fullMethod: string, received: Uint8Array): { key: string } | { refusal: Refusal } {
  const now = a.now();
  const refuse = (code: string, why?: Why) => {
    const md: Record<string, string> = { server_time: String(BigInt(Math.trunc(now)) * 1000n) };
    if (why) md.why = why;
    return { refusal: new Refusal(code, "NIP-98 auth", md) };
  };
  // no authorization value, or one readAuthHeader does not read: why header (P3F5-8, P3F5S7-5)
  if (typeof ev !== "object" || ev === null) return refuse("auth-invalid", "header");
  const e = ev as NostrEvent;
  if (!authShape(e)) return refuse("auth-invalid", "shape");
  const createdAt = e.created_at;
  if (a.started !== 0 && typeof createdAt === "number" && createdAt <= 2 ** 62) {
    const bound = a.highestBefore && typeof e.pubkey === "string" ? startAfter(a.started, a.highestBefore(e.pubkey)) : a.started;
    if (createdAt < bound) return refuse("auth-replayed");
  }
  // 1. kind 27235 from a key in its one spelling; 2. the signature
  if (e.kind !== KIND_HTTP_AUTH || typeof e.pubkey !== "string" || !lowerHex64(e.pubkey) || !verifyEvent(e)) return refuse("auth-invalid", "bad-sig");
  // 3. the window, in whole seconds as Go's now.Unix() (P3R7-ATT-07: a fractional now never moves the boundary)
  const sec = Math.floor(now);
  if (!Number.isSafeInteger(createdAt) || createdAt < 0 || createdAt > MAX_UNIX || createdAt < sec - AUTH_WINDOW || createdAt > sec + AUTH_WINDOW) return refuse("auth-invalid", "clock-skew");
  // 4. the tags
  let payload: string | undefined;
  const want = callUrl(a.endpointUrl, fullMethod);
  for (const t of e.tags) {
    if (t.length < 2) continue;
    if (t[0] === "u") {
      if (t[1] !== want) return refuse("auth-invalid", "url");
    } else if (t[0] === "method") {
      if (t[1] !== "POST") return refuse("auth-invalid", "method");
    } else if (t[0] === "payload") payload = t[1]!; // at most one (authShape)
  }
  // 5. the payload, over the exact bytes received: byte for byte with the lowercase hex hash, never case-folded
  if (payload !== payloadHash(received)) return refuse("auth-invalid", "payload-mismatch");
  // 6. once only
  if (a.replay) {
    const u = a.replay.use(e.pubkey, e.id, now + REPLAY_MEMORY, now);
    if (u === "replayed") return refuse("auth-replayed");
    const limited = (message: string) => ({ refusal: new Refusal("rate-limited", message, { retry_after: "1" }) });
    if (u === "full") return limited("auth replay cache full");
    if (u === "key-quota") return limited("this key's auth quota is used up");
    if (u === "nearly-full") return limited("auth replay memory nearly full: only keys this NSP serves get in until ids expire");
  }
  if (a.accepted) {
    try {
      a.accepted(e.pubkey, createdAt);
    } catch {
      return { refusal: new Refusal("rate-limited", "auth accept not kept", { retry_after: "1" }) };
    }
  }
  return { key: e.pubkey };
}

/**
 * A client's per-endpoint clock offset after a clock-skew or auth-replayed refusal, in ms: server_time − local time
 * + half the round trip. It signs every later call to that endpoint at local + offset.
 */
export function clockOffset(serverTimeMs: number, localMs: number, rttMs: number): number {
  return serverTimeMs - localMs + rttMs / 2;
}

/** How long a client remembers the `created_at` it signed a call at, in seconds: past it the clock has moved on. */
export const SIGNED_MEMORY = 5;

/**
 * A client's memory of the `created_at` it signed each call at (SNP-07 §Auth, "Identical calls", N2SF-13): an event id
 * covers `created_at` in whole seconds, so two identical calls — the same method and request bytes, the same auth
 * event but for its `created_at` — signed in one second would be one event, the second answered `auth-replayed`.
 * {@link CallStamps.stamp} gives the `created_at` to pass {@link authEvent}: the clock's second, or one second past the
 * one the same call was last signed at when that is not earlier. Only identical calls are moved: every other call keeps
 * its clock's second. Keep one per client (per key and endpoint), and call {@link CallStamps.forget} whenever that
 * endpoint's clock offset changes.
 */
export class CallStamps {
  readonly #signed = new Map<string, number>();
  #swept = Number.NEGATIVE_INFINITY;

  /**
   * The `created_at` to sign a call to `fullMethod` over `request` at, where `at` is the client's clock plus its
   * endpoint offset ({@link clockOffset}), Unix seconds (the fraction dropped). Entries older than
   * {@link SIGNED_MEMORY} seconds are swept at most once a second, so a call costs O(1) amortized.
   */
  stamp(fullMethod: string, request: Uint8Array, at: number): number {
    let sec = Math.floor(at);
    const m = new TextEncoder().encode(fullMethod);
    const b = new Uint8Array(m.length + 1 + request.length);
    b.set(m);
    b.set(request, m.length + 1);
    const k = sha256Hex(b);
    const last = this.#signed.get(k);
    if (last !== undefined && last >= sec) sec = last + 1;
    if (sec > this.#swept) {
      this.#swept = sec;
      for (const [q, s] of this.#signed) if (s < sec - SIGNED_MEMORY) this.#signed.delete(q);
    }
    this.#signed.set(k, sec);
    return sec;
  }

  /**
   * Forget every `created_at` signed so far. Call it when the endpoint's clock offset changes ({@link clockOffset}):
   * those seconds were on the old clock, and a client ahead of the NSP, refused `clock-skew`, would otherwise sign its
   * retry of the same call one second past the refused one — ahead again, for as long as it retries
   * (GO-SHARENOTE-0017, N2SF-PY-1; go-sharenote `Client.SetClockOffset`, sharenotelib `Client.set_clock_offset`).
   */
  forget(): void {
    this.#signed.clear();
    this.#swept = Number.NEGATIVE_INFINITY;
  }
}
