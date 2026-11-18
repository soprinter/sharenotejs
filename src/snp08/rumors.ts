/**
 * SNP-08 rumors: the ask (`kind:1728`), the status (`kind:1729`), the report request and report (`kind:1730`).
 *
 * @module
 */
import { isDecimal, isLowerHex, isLowerHexOf, parseNumber } from "../bytes.js";
import { type EventTemplate, type Tag, createdAtOutOfRange, isWssUrl, isXOnlyHex, tagsNamed } from "../nostr.js";
import { type ZBit, formatZBit, isAlgorithmId, parseZBit } from "../snp01/index.js";

/** The ask kind. */
export const KIND_ASK = 1728;
/** The status kind. */
export const KIND_STATUS = 1729;
/** The report request and report kind. */
export const KIND_REPORT = 1730;
/** Shortest report interval, in seconds. */
export const MIN_EVERY = 60;

/** The largest valid `expiration`, of an ask or a report request: 2^53 − 1, which every common integer type holds exactly (SNP-08 §Expiration). */
export const MAX_EXPIRATION = Number.MAX_SAFE_INTEGER;

/** An `expiration` tag value: unix seconds as a decimal without leading zeros, at most {@link MAX_EXPIRATION}; else undefined. */
export function parseExpiration(s: string | undefined): number | undefined {
  return parseNumber(s);
}

/** The longest binding an ask may carry, in bytes: a record's binding length is a u16 (SNP-01). */
export const MAX_ASK_BINDING = 65_535;

/** An ask's tags (SNP-08 §The ask). */
export interface Ask {
  /** Ask id: 64 lowercase hex. */
  readonly d: string;
  /** Unix seconds at which the ask ends. */
  readonly expiration: number;
  /** The binding, lowercase hex of even length, at most {@link MAX_ASK_BINDING} bytes; empty for unbound notes. */
  readonly b: string;
  readonly relays: readonly string[];
  /** Total work wanted. */
  readonly want?: ZBit;
  /** The Z-bit of each note. */
  readonly z?: ZBit;
  /** An SNP-01 or SNP-02 algorithm id. */
  readonly g?: string;
  /** The key the notes credit (x-only hex). */
  readonly identity?: string;
  /** Order among the owner's own asks, higher first: 0 to 2^53 − 1; default 0. */
  readonly priority: number;
}

/** The unsigned ask rumor template. Throws on a field the ask cannot carry. */
export function askTemplate(a: Ask, createdAt: number): EventTemplate {
  const tags: Tag[] = [
    ["d", a.d],
    ["expiration", String(a.expiration)],
    ["b", a.b],
    ...a.relays.map((r) => ["relay", r]),
  ];
  if (a.want) tags.push(["want", formatZBit(a.want)]);
  if (a.z) tags.push(["z", formatZBit(a.z)]);
  if (a.g !== undefined) tags.push(["g", a.g]);
  if (a.identity !== undefined) tags.push(["identity", a.identity]);
  if (a.priority !== 0) tags.push(["priority", String(a.priority)]);
  const t = { kind: KIND_ASK, created_at: createdAt, tags, content: "" };
  if (!parseAsk(t).ok) throw new TypeError("invalid ask");
  return t;
}

/**
 * Reads an ask's tags. Each listed tag appears at most once (`relay` any number of times) and is well-formed; `d`,
 * `expiration` and `b` are required. Otherwise `invalid-tag`. Unlisted tags are ignored.
 */
export function parseAsk(r: { kind: number; tags: Tag[] }): { ok: true; ask: Ask } | { ok: false } {
  const bad = { ok: false as const };
  if (r.kind !== KIND_ASK || createdAtOutOfRange(r)) return bad;
  const one = (n: string): string | undefined | null => {
    const t = tagsNamed(r.tags, n);
    if (t.length > 1) return null;
    return t.length === 1 ? (t[0]![0] ?? null) : undefined;
  };
  const d = one("d");
  const exp = one("expiration");
  const b = one("b");
  if (typeof d !== "string" || !isLowerHexOf(d, 32)) return bad;
  const expiration = parseExpiration(exp ?? undefined);
  if (expiration === undefined) return bad;
  if (typeof b !== "string" || !isLowerHex(b) || b.length > 2 * MAX_ASK_BINDING) return bad;
  const relays = tagsNamed(r.tags, "relay").map((t) => t[0] ?? "");
  if (!relays.every(isWssUrl)) return bad;
  const [want, z, g, identity, priority] = ["want", "z", "g", "identity", "priority"].map(one);
  if (want === null || z === null || g === null || identity === null || priority === null) return bad;
  const wantZ = want === undefined ? undefined : parseZBit(want);
  const zZ = z === undefined ? undefined : parseZBit(z);
  if (want !== undefined && !wantZ) return bad;
  if (z !== undefined && !zZ) return bad;
  if (g !== undefined && !isAlgorithmId(g)) return bad;
  if (identity !== undefined && !isXOnlyHex(identity)) return bad;
  const prio = priority === undefined ? 0 : parseNumber(priority);
  if (prio === undefined) return bad;
  return {
    ok: true,
    ask: {
      d,
      expiration,
      b,
      relays,
      ...(wantZ ? { want: wantZ } : {}),
      ...(zZ ? { z: zZ } : {}),
      ...(g !== undefined ? { g } : {}),
      ...(identity !== undefined ? { identity } : {}),
      priority: prio,
    },
  };
}

/** An ask's state (SNP-08 §Lifecycle). */
export type AskState = "queued" | "running" | "done" | "expired" | "failed" | "refused";

/** Why an ask was refused or failed. */
export type AskReason =
  | "unsupported-algorithm"
  | "ambiguous-algorithm"
  | "immutable"
  | "invalid-tag"
  | "created-at-range"
  | "queue-full"
  | "over-limit"
  | "unavailable"
  | "stopped";

/**
 * A status, as the rig decides it: the core of a `kind:1729` rumor. `g` and `z` are set exactly while queued or
 * running, `queue` exactly while queued, `reason` exactly when refused or failed (SNP-08 §Status).
 */
export interface Status {
  /** The ask id; empty when the refused rumor had none. */
  readonly d: string;
  /**
   * Rumor id of the version applied; for a refused version, the refused rumor. `""` (no `e` tag) exactly for a
   * `created-at-range` refusal: SNP-01 computes no id over such a created_at, so that refusal names no rumor.
   */
  readonly e: string;
  readonly state: AskState;
  /** Resolved algorithm, when queued or running. */
  readonly g?: string;
  /** Resolved Z-bit, when queued or running. */
  readonly z?: string;
  /** Place in the queue order when queued, the running ask being 1. */
  readonly queue?: number;
  /** Notes mined so far (at least one), each proof once, and their total read back as a Z-bit; on every status once the ask has notes. */
  readonly progress?: { readonly notes: number; readonly zbit: ZBit };
  readonly reason?: AskReason;
}

/** What a status adds beyond the rig's decision. */
export interface StatusExtras {
  /** @deprecated The rig now decides progress: set {@link Status.progress}. When given, it replaces that. */
  readonly progress?: { readonly notes: number; readonly zbit: ZBit };
  /** Hashes per second, only while running. */
  readonly rate?: bigint;
}

/** The status rumor template. Throws when the tags do not fit the state ({@link parseStatus}). */
export function statusTemplate(s: Status, createdAt: number, extras: StatusExtras = {}): EventTemplate {
  const tags: Tag[] = [["d", s.d]];
  if (s.e !== "") tags.push(["e", s.e]);
  tags.push(["state", s.state]);
  if (s.g !== undefined) tags.push(["g", s.g]);
  if (s.z !== undefined) tags.push(["z", s.z]);
  if (s.queue !== undefined) tags.push(["queue", String(s.queue)]);
  const progress = extras.progress ?? s.progress;
  if (progress) tags.push(["progress", String(progress.notes), formatZBit(progress.zbit)]);
  if (extras.rate !== undefined) tags.push(["rate", extras.rate.toString()]);
  if (s.reason !== undefined) tags.push(["reason", s.reason]);
  const t = { kind: KIND_STATUS, created_at: createdAt, tags, content: "" };
  if (!parseStatus(t)) throw new TypeError("invalid status");
  return t;
}

const STATES: readonly string[] = ["queued", "running", "done", "expired", "failed", "refused"];
const REFUSED_REASONS: readonly string[] = ["unsupported-algorithm", "ambiguous-algorithm", "immutable", "invalid-tag", "created-at-range", "queue-full", "over-limit"];
const FAILED_REASONS: readonly string[] = ["unavailable", "stopped"];

/** Whether `reason` is a code of `state`: a refusal code for `refused`, `unavailable` or `stopped` for `failed`. */
export function isReasonOf(reason: string, state: AskState): reason is AskReason {
  return (state === "refused" && REFUSED_REASONS.includes(reason)) || (state === "failed" && FAILED_REASONS.includes(reason));
}

/**
 * Reads a status rumor; `undefined` when it is not one. `d` and `state` are required, `e` (64 hex) on every status
 * but a `created-at-range` refusal, which has none (SNP-08 §The status); `g` and `z`
 * present exactly while queued or running; `queue` (at least 1) exactly while queued; `progress` in any state, with at
 * least one note and a Z-bit; `rate` only while running; `reason` exactly when refused or failed, a code of that
 * state. No tag of these appears twice; a `d`, `e`, `state`, `g`, `z`, `queue`, `rate` or `reason` tag without its value,
 * or a `progress` tag without both, makes the status malformed.
 */
export function parseStatus(r: { kind: number; tags: Tag[] }): (Status & StatusExtras) | undefined {
  if (r.kind !== KIND_STATUS || createdAtOutOfRange(r)) return undefined;
  const all = (n: string) => tagsNamed(r.tags, n);
  for (const n of ["d", "e", "state", "g", "z", "queue", "progress", "rate", "reason"]) if (all(n).length > 1) return undefined;
  // a tag without its value is malformed, never read as the tag left out (P3R3-PAR-04)
  for (const t of r.tags) {
    if (["d", "e", "state", "g", "z", "queue", "rate", "reason"].includes(t[0]!) && t.length < 2) return undefined;
    if (t[0] === "progress" && t.length < 3) return undefined;
  }
  const one = (n: string): string | undefined => all(n)[0]?.[0];
  const d = one("d");
  const e = one("e");
  const state = one("state");
  if (d === undefined || (e !== undefined && !isLowerHexOf(e, 32)) || state === undefined || !STATES.includes(state)) return undefined;
  const live = state === "queued" || state === "running";
  const g = one("g");
  const z = one("z");
  if ((g !== undefined) !== live || (z !== undefined) !== live) return undefined;
  if (live && (!isAlgorithmId(g!) || !parseZBit(z!))) return undefined;
  const queue = one("queue");
  if ((queue !== undefined) !== (state === "queued")) return undefined;
  if (queue !== undefined && parseNumber(queue, 1) === undefined) return undefined;
  const progress = all("progress")[0];
  let p: StatusExtras["progress"];
  if (progress) {
    const [notes, zs] = progress;
    const pz = parseZBit(zs ?? "");
    if (parseNumber(notes, 1) === undefined || !pz) return undefined;
    p = { notes: Number(notes), zbit: pz };
  }
  const rateTags = all("rate");
  if (rateTags.length > 0 && state !== "running") return undefined;
  const rate = one("rate");
  if (rateTags.length > 0 && (rate === undefined || !isDecimal(rate))) return undefined;
  const reasonTags = all("reason");
  const reason = one("reason");
  if ((reasonTags.length > 0) !== (state === "refused" || state === "failed")) return undefined;
  if (reasonTags.length > 0 && (reason === undefined || !isReasonOf(reason, state as AskState))) return undefined;
  if ((e !== undefined) === (reason === "created-at-range")) return undefined; // e names the version, except there
  return {
    d,
    e: e ?? "",
    state: state as AskState,
    ...(live ? { g: g!, z: z! } : {}),
    ...(queue !== undefined ? { queue: Number(queue) } : {}),
    ...(reason !== undefined ? { reason: reason as AskReason } : {}),
    ...(p ? { progress: p } : {}),
    ...(rate !== undefined ? { rate: BigInt(rate) } : {}),
  };
}

// ---------------------------------------------------------------------------------------------- report

/** A report request (owner → rig). */
export interface ReportRequest {
  readonly expiration: number;
  /** Answer at this interval (≥ 60 s) until `expiration`; absent ⇒ once. */
  readonly every?: number;
}

/** The report request rumor template. */
export function reportRequestTemplate(r: ReportRequest, createdAt: number): EventTemplate {
  const tags: Tag[] = [["expiration", String(r.expiration)]];
  if (r.every !== undefined) tags.push(["every", String(r.every)]);
  const t = { kind: KIND_REPORT, created_at: createdAt, tags, content: "" };
  if (!parseReportRequest(t)) throw new TypeError("invalid report request");
  return t;
}

/** Reads a report request: one valid `expiration` ({@link parseExpiration}), an optional `every` of at least 60, and no `e` (which marks a report). */
export function parseReportRequest(r: { kind: number; tags: Tag[] }): ReportRequest | undefined {
  if (r.kind !== KIND_REPORT || createdAtOutOfRange(r) || tagsNamed(r.tags, "e").length > 0) return undefined;
  const exp = tagsNamed(r.tags, "expiration");
  const every = tagsNamed(r.tags, "every");
  const expiration = exp.length === 1 ? parseExpiration(exp[0]![0]) : undefined;
  if (expiration === undefined || every.length > 1) return undefined;
  const e = every.length === 1 ? parseNumber(every[0]![0], MIN_EVERY) : undefined;
  if (every.length === 1 && e === undefined) return undefined;
  return { expiration, ...(e !== undefined ? { every: e } : {}) };
}
