/**
 * NIP-59 gift wraps for SNP-08 messages (NIP-44 v2 encryption from nostr-tools): one wrap per recipient, sent to
 * the recipient's NIP-17 `kind:10050` inbox relays, optionally carrying the ask's NIP-40 `expiration`.
 *
 * @module
 */
import { randomBytes } from "@noble/hashes/utils.js";
import { encrypt, getConversationKey } from "nostr-tools/nip44";
import { decodeUtf8 } from "../json.js";
import { Nip44Error, decryptBytes } from "../nip44.js";
import { CREATED_AT_RANGE, type EventTemplate, type NostrEvent, type Rumor, eventId, getPublicKey, isWssUrl, isXOnlyHex, makeRumor, readPlaintext, signEvent, tagsNamed, verifyEvent } from "../nostr.js";
import type { Filter } from "../snp01/index.js";

/** The seal kind. */
export const KIND_SEAL = 13;
/** The gift wrap kind. */
export const KIND_GIFT_WRAP = 1059;
/** The inbox relay list kind (NIP-17). */
export const KIND_INBOX_RELAYS = 10050;
/** How far NIP-59 timestamps are moved into the past, at most, in seconds (two days). */
export const TWEAK = 2 * 24 * 60 * 60;

/**
 * A key that signs and holds NIP-44 v2 conversations: what a gift wrap needs of its sender (to seal) and of its
 * recipient (to open). The shape of nostr-tools' `Signer` with NIP-46's `nip44Encrypt` / `nip44Decrypt`, so a
 * NIP-46 `BunkerSigner` is one and the secret never has to leave it; {@link secretKeySealer} is one for a plain key.
 */
export interface Sealer {
  /** The key's x-only public key, 64 lowercase hex. */
  getPublicKey(): Promise<string>;
  /** Signs a template with the key. */
  signEvent(template: EventTemplate): Promise<NostrEvent>;
  /** Encrypts `plaintext` for `peer` under the NIP-44 v2 conversation key of this key and `peer`'s. */
  nip44Encrypt(peer: string, plaintext: string): Promise<string>;
  /**
   * Opens a NIP-44 v2 payload `peer` sent to this key. A remote signer decodes the plaintext itself, so invalid UTF-8
   * may come back as U+FFFD: any U+FFFD in the plaintext makes the rumor malformed and it is dropped (P3F4-10), so a
   * sender never writes one. Give {@link nip44DecryptBytes} where the key is local.
   */
  nip44Decrypt(peer: string, ciphertext: string): Promise<string>;
  /**
   * Opens a NIP-44 v2 payload to its plaintext bytes; used instead of {@link nip44Decrypt} when present, so a
   * plaintext that is not UTF-8 is refused by the strict reader, never read with U+FFFD (P3F3-4).
   */
  nip44DecryptBytes?(peer: string, ciphertext: string): Promise<Uint8Array>;
}

/** The {@link Sealer} of a 32-byte secret key, for tests and simple callers. */
export function secretKeySealer(secretKey: Uint8Array): Sealer {
  const pubkey = getPublicKey(secretKey);
  return {
    getPublicKey: async () => pubkey,
    signEvent: async (t) => signEvent(t, secretKey),
    nip44Encrypt: async (peer, plaintext) => encrypt(plaintext, getConversationKey(secretKey, peer)),
    nip44Decrypt: async (peer, ciphertext) => {
      const text = decodeUtf8(decryptBytes(ciphertext, getConversationKey(secretKey, peer)));
      if (text === undefined) throw new Nip44Error("plaintext is not UTF-8");
      return text;
    },
    nip44DecryptBytes: async (peer, ciphertext) => decryptBytes(ciphertext, getConversationKey(secretKey, peer)),
  };
}

/** Options of a wrap. */
export interface WrapOptions {
  /** NIP-40 expiration put on the wrap, so relays drop it once expired. */
  readonly expiration?: number;
  /** The time the seal and wrap timestamps are moved back from; default now. */
  readonly now?: number;
  /** Randomness source, for reproducible tests. */
  readonly random?: (n: number) => Uint8Array;
}

/** A NIP-59 timestamp source: up to {@link TWEAK} seconds before `opts.now`. */
function pastTimes(opts: WrapOptions): { random: (n: number) => Uint8Array; past: () => number } {
  const random = opts.random ?? randomBytes;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  return { random, past: () => {
    const r = random(3);
    return now - (((r[0]! << 16) | (r[1]! << 8) | r[2]!) % TWEAK);
  } };
}

/** Gift-wraps a signed seal for `recipient` under a one-time key. */
function giftWrap(seal: NostrEvent, recipient: string, opts: WrapOptions, random: (n: number) => Uint8Array, past: () => number): NostrEvent {
  const ephemeral = random(32);
  const tags = [["p", recipient]];
  if (opts.expiration !== undefined) tags.push(["expiration", String(opts.expiration)]);
  return signEvent({ kind: KIND_GIFT_WRAP, created_at: past(), tags, content: encrypt(JSON.stringify(seal), getConversationKey(ephemeral, recipient), random(32)) }, ephemeral);
}

/**
 * A rumor {@link wrap} and {@link wrapWith} refuse to send (P3R5-PAR-02): a string of it (content or a tag element)
 * holds U+FFFD or a lone surrogate (which JSON writes as an escape no strict reader takes as text). Every reader drops
 * such a seal or rumor (SNP-01 §Reading JSON, P3F4-10), so the sender is told now instead of the message vanishing.
 * Go's `snp08.ErrRumorText`.
 */
export class RumorTextError extends TypeError {
  constructor() {
    super("snp08: a rumor string holds U+FFFD or a lone surrogate: every reader would drop it");
    this.name = "RumorTextError";
  }
}

const BAD_TEXT = /\uFFFD|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Throws {@link RumorTextError} unless every string of the template is text a reader keeps. */
function checkRumorText(t: EventTemplate): void {
  if (typeof t.content === "string" && BAD_TEXT.test(t.content)) throw new RumorTextError();
  for (const tag of t.tags) for (const v of tag) if (typeof v === "string" && BAD_TEXT.test(v)) throw new RumorTextError();
}

/**
 * Seals a rumor from `senderKey` to `recipient` and gift-wraps it under a one-time key. A rumor holding U+FFFD or a
 * lone surrogate in any string is {@link RumorTextError}: every reader would drop it.
 */
export function wrap(template: EventTemplate, senderKey: Uint8Array, recipient: string, opts: WrapOptions = {}): NostrEvent {
  if (!isXOnlyHex(recipient)) throw new TypeError("recipient is not an x-only key");
  checkRumorText(template);
  const { random, past } = pastTimes(opts);
  const rumor = makeRumor(template, getPublicKey(senderKey));
  const seal = signEvent(
    { kind: KIND_SEAL, created_at: past(), tags: [], content: encrypt(JSON.stringify(rumor), getConversationKey(senderKey, recipient), random(32)) },
    senderKey,
  );
  return giftWrap(seal, recipient, opts, random, past);
}

/**
 * {@link wrap} with a {@link Sealer}: the rumor is the sender's, sealed and signed by it. A sender's failure rejects;
 * so does a rumor {@link wrap} refuses ({@link RumorTextError}).
 */
export async function wrapWith(template: EventTemplate, sender: Sealer, recipient: string, opts: WrapOptions = {}): Promise<NostrEvent> {
  if (!isXOnlyHex(recipient)) throw new TypeError("recipient is not an x-only key");
  checkRumorText(template);
  const { random, past } = pastTimes(opts);
  const rumor = makeRumor(template, await sender.getPublicKey());
  const seal = await sender.signEvent({ kind: KIND_SEAL, created_at: past(), tags: [], content: await sender.nip44Encrypt(recipient, JSON.stringify(rumor)) });
  return giftWrap(seal, recipient, opts, random, past);
}

/** Why a wrap is dropped. */
export type UnwrapFailure = "wrap" | "decrypt" | "seal" | "rumor" | "author";

/** The outcome of opening a wrap; a `decrypt` failure carries what the decryption threw. */
export type Unwrapped = { ok: true; rumor: Rumor } | { ok: false; reason: UnwrapFailure; cause?: unknown };

/** A wrap is a verified `kind:1059` naming `recipient` in a `p` tag. */
function isWrapFor(w: unknown, recipient: string): w is NostrEvent {
  return verifyEvent(w) && w.kind === KIND_GIFT_WRAP && tagsNamed(w.tags, "p").some((t) => t[0] === recipient);
}

/**
 * Reads the seal out of the decrypted wrap content under SNP-01 §Reading an event ({@link readPlaintext}: U+FFFD in
 * any string is malformed, P3F4-10): a signed `kind:13`.
 */
function readSeal(json: string | Uint8Array): NostrEvent | undefined {
  const r = readPlaintext(json);
  if (!r.ok) return undefined;
  const seal = { id: "", sig: "", ...r.event };
  return verifyEvent(seal) && seal.kind === KIND_SEAL ? seal : undefined;
}

/**
 * Checks the decrypted rumor against its seal, read under SNP-01 §Reading an event (so a text another SDK reads
 * differently — keys in another case or twice, a non-integer number, upper-case hex — is never a rumor): its id, when
 * it carries one, its hash, and authored by the seal's key. A rumor whose created_at is past 2^53 − 1 is returned
 * with no id (`""`), for a rig to refuse `created-at-range` naming no rumor; every other reader drops it. A plaintext
 * that is not valid UTF-8 is no rumor (P3F3-4), nor one holding U+FFFD in any string, however written — a remote
 * signer's plaintext may hold its replacement of bytes it could not decode (P3F4-10, {@link readPlaintext}).
 */
function readRumor(json: string | Uint8Array, seal: NostrEvent): Unwrapped {
  const r = readPlaintext(json);
  if (!r.ok && r.error !== CREATED_AT_RANGE) return { ok: false, reason: "rumor" };
  const e = r.ok ? r.event : (r as { event: Rumor }).event;
  const rumor = { kind: e.kind, created_at: e.created_at, tags: e.tags, content: e.content, pubkey: e.pubkey };
  const id = r.ok ? eventId(rumor) : "";
  if (r.ok && e.id !== undefined && e.id !== id) return { ok: false, reason: "rumor" };
  if (e.pubkey !== seal.pubkey) return { ok: false, reason: "author" };
  return { ok: true, rumor: { ...rumor, id } };
}

/** The synchronous {@link unwrap} over a decryption with the recipient's key. */
function openWith(w: unknown, pubkey: string, open: (peer: string, ciphertext: string) => Uint8Array): Unwrapped {
  if (!isWrapFor(w, pubkey)) return { ok: false, reason: "wrap" };
  let sealJson: Uint8Array;
  try {
    sealJson = open(w.pubkey, w.content);
  } catch (cause) {
    return { ok: false, reason: "decrypt", cause };
  }
  const seal = readSeal(sealJson);
  if (!seal) return { ok: false, reason: "seal" };
  let rumorJson: Uint8Array;
  try {
    rumorJson = open(seal.pubkey, seal.content);
  } catch (cause) {
    return { ok: false, reason: "decrypt", cause };
  }
  return readRumor(rumorJson, seal);
}

/**
 * Opens a gift wrap with the recipient's key: the wrap must verify and name the recipient in a `p` tag, the seal
 * must verify, the rumor must be well-shaped with its id, and the seal's `pubkey` must equal the rumor's —
 * otherwise the message is dropped. Seal and rumor are read from the decrypted bytes: a plaintext that is not valid
 * UTF-8 drops the message (P3F3-4).
 */
export function unwrap(w: unknown, recipientKey: Uint8Array): Unwrapped {
  return openWith(w, getPublicKey(recipientKey), (peer, c) => decryptBytes(c, getConversationKey(recipientKey, peer)));
}

/** {@link unwrap} with a {@link Sealer}; a failure of the recipient's decryption (such as a locked key) is a `decrypt` failure with its cause. */
export async function unwrapWith(w: unknown, recipient: Sealer): Promise<Unwrapped> {
  const pubkey = await recipient.getPublicKey();
  if (!isWrapFor(w, pubkey)) return { ok: false, reason: "wrap" };
  const open = (peer: string, c: string): Promise<string | Uint8Array> =>
    recipient.nip44DecryptBytes ? recipient.nip44DecryptBytes(peer, c) : recipient.nip44Decrypt(peer, c);
  let sealJson: string | Uint8Array;
  try {
    sealJson = await open(w.pubkey, w.content);
  } catch (cause) {
    return { ok: false, reason: "decrypt", cause };
  }
  const seal = readSeal(sealJson);
  if (!seal) return { ok: false, reason: "seal" };
  try {
    return readRumor(await open(seal.pubkey, seal.content), seal);
  } catch (cause) {
    return { ok: false, reason: "decrypt", cause };
  }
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
