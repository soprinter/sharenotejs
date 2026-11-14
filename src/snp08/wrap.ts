/**
 * NIP-59 gift wraps for SNP-08 messages (NIP-44 v2 encryption from nostr-tools): one wrap per recipient, sent to
 * the recipient's NIP-17 `kind:10050` inbox relays, optionally carrying the ask's NIP-40 `expiration`.
 *
 * @module
 */
import { randomBytes } from "@noble/hashes/utils.js";
import { decrypt, encrypt, getConversationKey } from "nostr-tools/nip44";
import { isLowerHexOf } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Rumor, eventId, getPublicKey, isEventShape, isWssUrl, makeRumor, signEvent, tagsNamed, verifyEvent } from "../nostr.js";
import type { Filter } from "../snp01/index.js";

/** The seal kind. */
export const KIND_SEAL = 13;
/** The gift wrap kind. */
export const KIND_GIFT_WRAP = 1059;
/** The inbox relay list kind (NIP-17). */
export const KIND_INBOX_RELAYS = 10050;
/** How far NIP-59 timestamps are moved into the past, at most, in seconds (two days). */
export const TWEAK = 2 * 24 * 60 * 60;

/** Options of a wrap. */
export interface WrapOptions {
  /** NIP-40 expiration put on the wrap, so relays drop it once expired. */
  readonly expiration?: number;
  /** The time the seal and wrap timestamps are moved back from; default now. */
  readonly now?: number;
  /** Randomness source, for reproducible tests. */
  readonly random?: (n: number) => Uint8Array;
}

/** Seals a rumor from `senderKey` to `recipient` and gift-wraps it under a one-time key. */
export function wrap(template: EventTemplate, senderKey: Uint8Array, recipient: string, opts: WrapOptions = {}): NostrEvent {
  const random = opts.random ?? randomBytes;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const past = () => {
    const r = random(3);
    return now - (((r[0]! << 16) | (r[1]! << 8) | r[2]!) % TWEAK);
  };
  const rumor = makeRumor(template, getPublicKey(senderKey));
  const seal = signEvent(
    { kind: KIND_SEAL, created_at: past(), tags: [], content: encrypt(JSON.stringify(rumor), getConversationKey(senderKey, recipient), random(32)) },
    senderKey,
  );
  const ephemeral = random(32);
  const tags = [["p", recipient]];
  if (opts.expiration !== undefined) tags.push(["expiration", String(opts.expiration)]);
  return signEvent({ kind: KIND_GIFT_WRAP, created_at: past(), tags, content: encrypt(JSON.stringify(seal), getConversationKey(ephemeral, recipient), random(32)) }, ephemeral);
}

/** Why a wrap is dropped. */
export type UnwrapFailure = "wrap" | "decrypt" | "seal" | "rumor" | "author";

/**
 * Opens a gift wrap with the recipient's key: the wrap and the seal must verify, the rumor must be well-shaped with
 * its id, and the seal's `pubkey` must equal the rumor's — otherwise the message is dropped.
 */
export function unwrap(w: unknown, recipientKey: Uint8Array): { ok: true; rumor: Rumor } | { ok: false; reason: UnwrapFailure } {
  if (!verifyEvent(w) || w.kind !== KIND_GIFT_WRAP) return { ok: false, reason: "wrap" };
  let seal: unknown;
  let rumor: unknown;
  try {
    seal = JSON.parse(decrypt(w.content, getConversationKey(recipientKey, w.pubkey)));
  } catch {
    return { ok: false, reason: "decrypt" };
  }
  if (!verifyEvent(seal) || seal.kind !== KIND_SEAL) return { ok: false, reason: "seal" };
  try {
    rumor = JSON.parse(decrypt(seal.content, getConversationKey(recipientKey, seal.pubkey)));
  } catch {
    return { ok: false, reason: "decrypt" };
  }
  if (!isEventShape(rumor)) return { ok: false, reason: "rumor" };
  const r = rumor as Rumor;
  if (!isLowerHexOf(r.pubkey, 32) || r.id !== eventId(r)) return { ok: false, reason: "rumor" };
  if (r.pubkey !== seal.pubkey) return { ok: false, reason: "author" };
  return { ok: true, rumor: { kind: r.kind, created_at: r.created_at, tags: r.tags, content: r.content, pubkey: r.pubkey, id: r.id } };
}

/** The query for a key's inbox relay list. */
export function inboxRelaysFilter(pubkey: string): Filter {
  return { kinds: [KIND_INBOX_RELAYS], authors: [pubkey] };
}

/** The inbox relays of a signed `kind:10050` list. */
export function inboxRelays(e: unknown): string[] {
  if (!verifyEvent(e) || e.kind !== KIND_INBOX_RELAYS) return [];
  return tagsNamed(e.tags, "relay").map((t) => t[0] ?? "").filter(isWssUrl);
}
