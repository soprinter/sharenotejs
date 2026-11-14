/**
 * SNP-01 §Transport: the unsigned `kind:1723` note event, its `g`/`z`/`b` tags, relay acceptance (check 6) and
 * the query filters.
 *
 * @module
 */
import { fromHex, isLowerHex, toHex } from "../bytes.js";
import { type Rumor, type Tag, eventId } from "../nostr.js";
import { formatZBit } from "./arith.js";
import { type Registry, type Verification, SNP01_REGISTRY, decodeRecord, verifyRecord } from "./record.js";

/** The note event kind. */
export const KIND_NOTE = 1723;

/** The exact tags a note event carries for a record: `g`, `z`, and `b` when bound (SNP-01 §Tags). */
export function noteTags(rec: Uint8Array): Tag[] {
  const p = decodeRecord(rec);
  if (!p.ok) throw new TypeError(`not a record: ${p.reason}`);
  const f = p.fields;
  const tags: Tag[] = [
    ["g", f.algorithm],
    ["z", formatZBit(f.zbit)],
  ];
  if (f.binding.length > 0) tags.push(["b", toHex(f.binding)]);
  return tags;
}

/** The unsigned `kind:1723` event carrying a record: `pubkey` = identity, `content` = record hex, its id. */
export function noteEvent(rec: Uint8Array, createdAt: number): Rumor {
  const p = decodeRecord(rec);
  if (!p.ok) throw new TypeError(`not a record: ${p.reason}`);
  const ev = { kind: KIND_NOTE, pubkey: toHex(p.fields.identity), created_at: createdAt, tags: noteTags(rec), content: toHex(rec) };
  return { ...ev, id: eventId(ev) };
}

/** Relay policy beyond the protocol. */
export interface RelayPolicy {
  /** A record size limit in bytes the relay chose; larger records are refused (`reason: "size"`). */
  maxRecordSize?: number;
}

/**
 * What a relay decides for a note event (SNP-01 §Verification): record checks 1–5 on `content`, then check 6, the
 * envelope — `content` lowercase hex, `pubkey` = identity, exactly the record's `g`/`z`/`b` tags with two elements
 * each, and `id` its NIP-01 hash. A `sig`, which a note event does not need, is ignored.
 */
export function relayAccept(event: unknown, reg: Registry = SNP01_REGISTRY, policy: RelayPolicy = {}): Verification {
  const reject = (reason: string): Verification => ({ verdict: "REJECT", check: 6, reason });
  if (typeof event !== "object" || event === null) return reject("shape");
  const ev = event as Partial<Rumor>;
  if (ev.kind !== KIND_NOTE) return reject("kind");
  if (typeof ev.content !== "string" || !isLowerHex(ev.content)) return reject("content");
  if (policy.maxRecordSize !== undefined && ev.content.length > 2 * policy.maxRecordSize) return { verdict: "REJECT", reason: "size" };
  const rec = fromHex(ev.content);
  const v = verifyRecord(rec, reg);
  if (v.verdict !== "ATTRIBUTED") return v;
  if (typeof ev.pubkey !== "string" || ev.pubkey !== toHex(v.fields!.identity)) return { ...v, ...reject("pubkey") };
  if (!Array.isArray(ev.tags) || !sameTags(ev.tags, noteTags(rec))) return { ...v, ...reject("tags") };
  if (!Number.isSafeInteger(ev.created_at)) return { ...v, ...reject("shape") };
  if (typeof ev.id !== "string" || ev.id !== eventId(ev as Rumor)) return { ...v, ...reject("id") };
  return v;
}

function sameTags(got: unknown[], want: Tag[]): boolean {
  if (got.length !== want.length) return false;
  const seen = new Set<string>();
  for (const t of got) {
    if (!Array.isArray(t) || t.length !== 2 || typeof t[0] !== "string" || typeof t[1] !== "string") return false;
    if (seen.has(t[0])) return false;
    seen.add(t[0]);
    const w = want.find((x) => x[0] === t[0]);
    if (!w || w[1] !== t[1]) return false;
  }
  return true;
}

/** A NIP-01 filter. */
export interface Filter {
  kinds?: number[];
  authors?: string[];
  ids?: string[];
  [tag: `#${string}`]: string[] | undefined;
}

/** The query for the notes bound to `binding` (SNP-01 §Querying). */
export function notesFilter(binding: Uint8Array | string): Filter {
  return { kinds: [KIND_NOTE], "#b": [typeof binding === "string" ? binding : toHex(binding)] };
}
