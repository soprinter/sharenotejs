/**
 * The NIP-01 pieces every SNP uses: event shapes, the event id, BIP-340 signing and verification, and x-only key
 * validation.
 *
 * @module
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { bytesToBigInt, fromHex, isLowerHexOf, sha256Hex, toHex, utf8Length } from "./bytes.js";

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
export const CREATED_AT_RANGE = "created-at-range";

/**
 * Whether `e` carries a `created_at` past 2^53 − 1 (a number past the safe range, or any integer form above the
 * bound): such an event is refused everywhere (`created-at-range`), and {@link verifyEvent} never accepts it.
 */
export function createdAtOutOfRange(e: unknown): boolean {
  const c = (e as { created_at?: unknown } | null)?.created_at;
  return (typeof c === "number" && Number.isInteger(c) && c > MAX_CREATED_AT) || (typeof c === "bigint" && c > BigInt(MAX_CREATED_AT));
}

/**
 * The length in bytes of `r`'s JSON as an unsigned rumor (no `sig`), the plaintext a NIP-59 seal encrypts: what SNP
 * rumor size limits measure. Written as go-sharenote's evt.RumorSize does (Go's encoding/json: `<`, `>`, `&`, U+2028
 * and U+2029 escaped as `\u00XX` / `\u20XX`), so every SDK measures the same bytes.
 */
export function rumorSize(r: Rumor): number {
  const s = JSON.stringify({ id: r.id, pubkey: r.pubkey, created_at: r.created_at, kind: r.kind, tags: r.tags ?? [], content: r.content });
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

/** Whether `e` has the NIP-01 field types (kind, created_at, tags, content, pubkey, id). */
export function isEventShape(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false;
  const ev = e as Record<string, unknown>;
  return (
    Number.isSafeInteger(ev.kind) &&
    Number.isSafeInteger(ev.created_at) &&
    typeof ev.content === "string" &&
    typeof ev.pubkey === "string" &&
    typeof ev.id === "string" &&
    Array.isArray(ev.tags) &&
    ev.tags.every((t) => Array.isArray(t) && t.length >= 1 && t.every((x) => typeof x === "string"))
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

/** Whether `s` is a `wss://` URL, the scheme written in lowercase as the SNPs write it. */
export function isWssUrl(s: string): boolean {
  return isUrlOf(s, "wss:");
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
