/**
 * The NIP-01 pieces every SNP uses: event shapes, the event id, BIP-340 signing and verification, and x-only key
 * validation.
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { isHostUrl } from "./hostrule.js";
import { bytesToBigInt, fromHex, isLowerHexOf, sha256Hex, toHex, utf8Length } from "./bytes.js";
import { JsonNumber, JsonObject, isUintLiteral, parseStrictJson } from "./json.js";

/** A tag: a name followed by its values. */
export type Tag = string[];

/** An event as built, before its id and signature. */
export interface EventTemplate {
  kind: number;
  created_at: number;
  tags: Tag[];
  content: string;
}

/** An event with an author but no signature — a rumor (NIP-59) or an SNP-01 note. */
export interface UnsignedEvent extends EventTemplate {
  pubkey: string;
}

/** An unsigned event with its id. */
export interface Rumor extends UnsignedEvent {
  id: string;
}

/** A signed NIP-01 event. */
export interface NostrEvent extends Rumor {
  sig: string;
}

/** A string as SNP-01 §Event ids reads it: UTF-8 text, each unpaired surrogate replaced by U+FFFD. */
const wellFormed = (s: string): string => s.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");

/**
 * The NIP-01 serialization of an event, `[0,<pubkey>,<created_at>,<kind>,<tags>,<content>]` as SNP-01 §Event ids
 * writes it: no whitespace, `"` `\\` and the five short escapes, every other character below U+0020 as `\u00XX`
 * (lowercase hex), every other character verbatim (U+007F, U+2028, U+2029, HTML characters, non-ASCII text); an
 * unpaired surrogate is read as U+FFFD, so it never makes the serialization fail.
 */
export function serializeEvent(e: UnsignedEvent): string {
  const tags = e.tags.map((t) => t.map(wellFormed));
  return JSON.stringify([0, wellFormed(e.pubkey), e.created_at, e.kind, tags, wellFormed(e.content)]);
}

/** The NIP-01 event id: SHA-256 of {@link serializeEvent}, lowercase hex. */
export function eventId(e: UnsignedEvent): string {
  return sha256Hex(serializeEvent(e));
}

/** The x-only public key of a 32-byte secret key, lowercase hex. */
export function getPublicKey(secretKey: Uint8Array): string {
  return toHex(schnorr.getPublicKey(secretKey));
}

/** Signs a template with `secretKey` (BIP-340). `aux` fixes the signing randomness, for reproducible output. */
export function signEvent(template: EventTemplate, secretKey: Uint8Array, aux?: Uint8Array): NostrEvent {
  const pubkey = getPublicKey(secretKey);
  const unsigned: UnsignedEvent = { ...template, tags: template.tags.map((t) => [...t]), pubkey };
  const id = eventId(unsigned);
  const sig = toHex(schnorr.sign(fromHex(id), secretKey, aux));
  return { ...unsigned, id, sig };
}

/** An unsigned event with its id (a NIP-59 rumor). */
export function makeRumor(template: EventTemplate, pubkey: string): Rumor {
  const unsigned: UnsignedEvent = { ...template, tags: template.tags.map((t) => [...t]), pubkey };
  return { ...unsigned, id: eventId(unsigned) };
}

/** The largest `created_at` a Sharenote event may carry: 2^53 − 1, the SNP number bound every SDK holds exactly. */
export const MAX_CREATED_AT = Number.MAX_SAFE_INTEGER;
/** The stable name of the `created_at` bound, as every SDK's refusals and the vectors write it. */
export const CREATED_AT_RANGE = "created-at-range" as const;

/**
 * Whether `e` carries a `created_at` past 2^53 − 1 (a number past the safe range, `Infinity` — what a literal past
 * 10^308 becomes — included, or a bigint above the bound): such an event is refused everywhere (`created-at-range`),
 * and {@link verifyEvent} never accepts it.
 */
export function createdAtOutOfRange(e: unknown): boolean {
  const c = (e as { created_at?: unknown } | null)?.created_at;
  return (typeof c === "number" && c > MAX_CREATED_AT) || (typeof c === "bigint" && c > BigInt(MAX_CREATED_AT));
}

/** Whether `c` is a `created_at` SNP-01 reads: a whole number of seconds from 0 to 2^53 − 1. */
export function isCreatedAt(c: unknown): c is number {
  return Number.isSafeInteger(c) && (c as number) >= 0;
}

/**
 * The length in bytes of `r`'s JSON as an unsigned rumor (no `sig`), the plaintext a NIP-59 seal encrypts: what SNP
 * rumor size limits measure. Written as go-sharenote's evt.RumorSize does (Go's encoding/json: `<`, `>`, `&`, U+2028
 * and U+2029 escaped as `\u00XX` / `\u20XX`), so every SDK measures the same bytes.
 */
export function rumorSize(r: Rumor): number {
  return goJsonLength(JSON.stringify({ id: r.id, pubkey: r.pubkey, created_at: r.created_at, kind: r.kind, tags: r.tags ?? [], content: r.content }));
}

/**
 * The length in bytes of one tag's JSON as {@link rumorSize} measures it inside a rumor's tags: a rumor's size is its
 * size without those tags plus each tag's size and one comma between tags (P3R14-LAT-01: sizes add, as go-sharenote's
 * evt.TagSize).
 */
export function tagSize(tag: Tag): number {
  return goJsonLength(JSON.stringify(tag));
}

/** The UTF-8 length of `s` (JSON.stringify's output) as Go's encoding/json writes it: `<`, `>`, `&` 6 bytes, U+2028 and U+2029 6. */
function goJsonLength(s: string): number {
  let n = utf8Length(s);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x3c || c === 0x3e || c === 0x26) n += 5;
    else if (c === 0x2028 || c === 0x2029) n += 3;
  }
  return n;
}

/** Whether `e` is a well-shaped signed event whose id is its NIP-01 hash and whose signature verifies. */
export function verifyEvent(e: unknown): e is NostrEvent {
  // SNP-01 §Event ids: verifying never raises; a mismatched id or signature makes the event invalid
  try {
    if (!isEventShape(e)) return false;
    const ev = e as NostrEvent;
    if (typeof ev.sig !== "string" || !isLowerHexOf(ev.sig, 64) || !isLowerHexOf(ev.id, 32)) return false;
    if (!isXOnlyHex(ev.pubkey) || ev.id !== eventId(ev)) return false;
    return schnorr.verify(fromHex(ev.sig), fromHex(ev.id), fromHex(ev.pubkey));
  } catch {
    return false;
  }
}

/** The largest event kind: NIP-01 kinds are 0…65535. */
export const MAX_KIND = 65535;
/** The stable name of an event text {@link readEvent} refuses for any reason but the `created_at` bound. */
export const MALFORMED = "malformed" as const;

/** An event (or rumor) as {@link readEvent} reads it: `id` and `sig` absent when not sent (`""` reads as absent). */
export interface ReadEvent extends UnsignedEvent {
  id?: string;
  sig?: string;
}

/**
 * What {@link readEvent} makes of a text: the event; `malformed`; or `created-at-range` — well formed but with a
 * `created_at` above 2^53 − 1 — with the event read (its `created_at` the nearest double, 2^53 for a literal of more than 16 digits, never exact) and no id: no
 * id may be computed over such a `created_at`, so a refusal names no event.
 */
export type ReadOutcome = { ok: true; event: ReadEvent } | { ok: false; error: typeof MALFORMED } | { ok: false; error: typeof CREATED_AT_RANGE; event: ReadEvent };

const EVENT_KEYS = new Set(["id", "pubkey", "created_at", "kind", "tags", "content", "sig"]);

/**
 * Reads one event (or rumor) from its JSON text the way every SNP reader does (SNP-01 §Reading an event), so one
 * text is never two events across SDKs: exactly one JSON object (strict: each key once, compared exactly, nesting
 * at most 64); its keys only `pubkey`, `created_at`, `kind`, `tags`, `content` (each required) and `id`, `sig`
 * (optional, `""` read as absent) — a case variant is an unknown key; `created_at` and `kind` integer literals (no
 * sign, fraction, exponent or leading zero), `kind` at most 65535; `tags` an array of arrays of strings (an empty tag
 * `[]` included); `content` a string; `pubkey` 64, `id` 64 and `sig` 128 lowercase hex. Anything else is
 * `malformed`; a text that passes every rule with `created_at` above 2^53 − 1 (up to and past 2^64) is
 * `created-at-range`, decided from the literal. `JSON.parse` would see neither a duplicate key nor `1.0`. The text
 * holds at most 65 536 JSON values; given as bytes (a NIP-44 plaintext, a file), it must be valid UTF-8 — never read
 * with U+FFFD in place of bad bytes (P3F3-4).
 *
 * Every typed reader of the SDK takes an event object: an event from a relay or any other wire is read here first,
 * from its text, never taken from a lenient decoder (`JSON.parse` keeps the last of two keys).
 */
export function readEvent(text: string | Uint8Array): ReadOutcome {
  const malformed = { ok: false as const, error: MALFORMED };
  let o: unknown;
  try {
    o = parseStrictJson(text);
  } catch {
    return malformed;
  }
  if (!(o instanceof JsonObject)) return malformed;
  for (const k of o.keys) if (!EVENT_KEYS.has(k)) return malformed;
  for (const k of ["pubkey", "created_at", "kind", "tags", "content"]) if (!o.has(k)) return malformed;
  const pubkey = o.get("pubkey");
  if (typeof pubkey !== "string" || !isLowerHexOf(pubkey, 32)) return malformed;
  const opt = (k: string, bytes: number): string | null => {
    const v = o.get(k);
    if (v === undefined) return "";
    if (typeof v !== "string") return null;
    return v === "" || isLowerHexOf(v, bytes) ? v : null;
  };
  const id = opt("id", 32);
  const sig = opt("sig", 64);
  if (id === null || sig === null) return malformed;
  const content = o.get("content");
  if (typeof content !== "string") return malformed;
  const kind = o.get("kind");
  if (!(kind instanceof JsonNumber) || !isUintLiteral(kind.source) || kind.source.length > 5 || Number(kind.source) > MAX_KIND) return malformed;
  const tags = o.get("tags");
  if (!Array.isArray(tags)) return malformed;
  const read: Tag[] = [];
  for (const t of tags) {
    if (!Array.isArray(t) || !t.every((x) => typeof x === "string")) return malformed;
    read.push(t as string[]);
  }
  const at = o.get("created_at");
  if (!(at instanceof JsonNumber) || !isUintLiteral(at.source)) return malformed;
  // SNP-01 §Decimals (P3F11-1): a literal longer than 2^53 − 1's 16 digits is past the bound by its length alone and is
  // never converted; it reads as 2^53.
  const long = at.source.length > 16;
  const event: ReadEvent = { pubkey, created_at: long ? MAX_CREATED_AT + 1 : Number(at.source), kind: Number(kind.source), tags: read, content };
  if (id !== "") event.id = id;
  if (sig !== "") event.sig = sig;
  if (long || BigInt(at.source) > BigInt(MAX_CREATED_AT)) return { ok: false, error: CREATED_AT_RANGE, event };
  return { ok: true, event };
}

/** Whether the event's content or any tag element holds U+FFFD. */
export function hasReplacement(e: { content: string; tags: readonly (readonly string[])[] }): boolean {
  return e.content.includes("\ufffd") || e.tags.some((t) => t.some((x) => x.includes("\ufffd")));
}

/**
 * Reads a NIP-44 plaintext — a gift wrap's seal or rumor — under SNP-01 §Reading JSON (P3F4-10): {@link readEvent},
 * and then any string of the event (content or a tag element) holding U+FFFD makes it `malformed`, however the text
 * wrote it (the bytes EF BF BD, the escape `\ufffd` in either case, or an unpaired surrogate escape the reader turns
 * into U+FFFD). A remote signer (NIP-46) hands back a plaintext it already decoded with its own replacement policy;
 * this rule makes that path and the local-key bytes path drop the same wraps. U+FFFD is checked before the
 * `created_at` bound: a rumor holding it is `malformed`, never `created-at-range`.
 */
export function readPlaintext(text: string | Uint8Array): ReadOutcome {
  const r = readEvent(text);
  if (!r.ok && r.error === MALFORMED) return r;
  const e = (r as { event: ReadEvent }).event;
  if (hasReplacement(e)) return { ok: false, error: MALFORMED };
  return r;
}

const LONE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
/** A string a strict text read could give: valid Unicode, so valid UTF-8 (no unpaired surrogate). */
const isText = (x: unknown): x is string => typeof x === "string" && !LONE.test(x);

/**
 * Whether `e` is an event object a strict text read (SNP-01 §Reading an event) could give (P3F3-4): a plain object
 * whose own keys are only `id`, `pubkey`, `created_at`, `kind`, `tags`, `content` and `sig` (a case variant, `relay`
 * or any other key refuses it); `kind` an integer 0…65535; `created_at` an integer 0…2^53 − 1; `content`, `pubkey`
 * and `id` strings, `sig` a string when present; `tags` an array of arrays of strings, an empty tag `[]` included
 * (it is hashed and matches no name); every string valid Unicode (an unpaired surrogate is not UTF-8). The hex forms
 * are checked by {@link verifyEvent}.
 */
export function isEventShape(e: unknown): boolean {
  if (typeof e !== "object" || e === null || Array.isArray(e)) return false;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.has(k)) return false;
  if (Object.getOwnPropertySymbols(e).length > 0) return false;
  const ev = e as Record<string, unknown>;
  return (
    Number.isInteger(ev.kind) &&
    (ev.kind as number) >= 0 &&
    (ev.kind as number) <= MAX_KIND &&
    Number.isSafeInteger(ev.created_at) &&
    (ev.created_at as number) >= 0 &&
    isText(ev.content) &&
    isText(ev.pubkey) &&
    isText(ev.id) &&
    (ev.sig === undefined || isText(ev.sig)) &&
    Array.isArray(ev.tags) &&
    ev.tags.every((t) => Array.isArray(t) && t.every(isText))
  );
}

const P = 2n ** 256n - 2n ** 32n - 977n;

/** Whether 32 bytes are a valid BIP-340 x-only public key: an x below p that lies on the curve. */
export function isXOnly(b: Uint8Array): boolean {
  if (b.length !== 32) return false;
  const x = bytesToBigInt(b);
  if (x >= P) return false;
  try {
    schnorr.utils.lift_x(x);
    return true;
  } catch {
    return false;
  }
}

/** Whether `s` is 64 lowercase hex characters naming a valid BIP-340 x-only public key. */
export function isXOnlyHex(s: string): boolean {
  return isLowerHexOf(s, 32) && isXOnly(fromHex(s));
}

/** Values of every tag named `name`, each without the name. */
export function tagsNamed(tags: Tag[], name: string): string[][] {
  return tags.filter((t) => t[0] === name).map((t) => t.slice(1));
}

/** Number of tags named `name`. */
export function countTags(tags: Tag[], name: string): number {
  return tags.reduce((n, t) => n + (t[0] === name ? 1 : 0), 0);
}

/** The first value of the only tag named `name`, or `undefined` when there is none or more than one. */
export function single(tags: Tag[], name: string): string | undefined {
  const found = tagsNamed(tags, name);
  return found.length === 1 ? found[0]![0] : undefined;
}

/**
 * Whether `s` is a relay URL (SNP-03 §Common rules, P3F4-11): `wss://`, a host[:port] under SNP-03 §NSP's host rule
 * (no IPv4 shorthand, a canonical bracketed IPv6), then nothing or a path — no user info, query, fragment, whitespace
 * or non-ASCII character. Checked byte for byte, never through a general URL parser.
 */
export function isWssUrl(s: string): boolean {
  return isHostUrl(s, "wss", false, false);
}

/** Whether `s` is an `https` URL with no trailing slash (SNP-03 §Common rules). */
export function isHttpsUrl(s: string): boolean {
  return isUrlOf(s, "https:") && !s.endsWith("/");
}

function isUrlOf(s: string, protocol: string): boolean {
  if (!s.startsWith(`${protocol}//`)) return false; // the scheme as written: WSS:// is not wss://
  try {
    const u = new URL(s);
    return u.protocol === protocol && u.hostname.length > 0;
  } catch {
    return false;
  }
}
