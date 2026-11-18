/**
 * NIP-44 v2 decryption to bytes. nostr-tools' `decrypt` decodes the plaintext with a non-fatal `TextDecoder`, so
 * invalid UTF-8 comes back as U+FFFD — one per WHATWG maximal subpart, where another SDK reads the bytes otherwise
 * (P3R3-PAR-01). Here the plaintext stays bytes, for the strict reader to refuse when it is not UTF-8 (P3F3-4).
 * Encryption and the conversation key stay nostr-tools'.
 *
 * @internal
 * @module
 */
import { chacha20 } from "@noble/ciphers/chacha.js";
import { expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { v2 } from "nostr-tools/nip44";
import { base64Decode } from "./nip98.js";

/** A NIP-44 v2 payload that does not open: bad base64 or length, another version, a wrong MAC or bad padding. */
export class Nip44Error extends Error {
  constructor(message: string) {
    super(`nip44: ${message}`);
    this.name = "Nip44Error";
  }
}

const equal = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
};

/** Opens a NIP-44 v2 `payload` under `conversationKey` (nostr-tools' `getConversationKey`): the plaintext bytes. Throws {@link Nip44Error}. */
export function decryptBytes(payload: string, conversationKey: Uint8Array): Uint8Array {
  if (typeof payload !== "string" || payload.length < 132 || payload[0] === "#") throw new Nip44Error("payload");
  const data = base64Decode(payload);
  if (!data || data.length < 99) throw new Nip44Error("payload");
  if (data[0] !== 2) throw new Nip44Error(`unknown version ${data[0]}`);
  const nonce = data.subarray(1, 33);
  const ciphertext = data.subarray(33, -32);
  const keys = expand(sha256, conversationKey, nonce, 76);
  if (!equal(hmac(sha256, keys.subarray(44, 76), concatBytes(nonce, ciphertext)), data.subarray(-32))) throw new Nip44Error("invalid MAC");
  const padded = chacha20(keys.subarray(0, 32), keys.subarray(32, 44), ciphertext);
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  if (padded.length < 2) throw new Nip44Error("invalid padding");
  let len = dv.getUint16(0);
  let prefix = 2;
  if (len === 0) {
    if (padded.length < 6) throw new Nip44Error("invalid padding");
    len = dv.getUint32(2);
    prefix = 6;
    if (len < 65536) throw new Nip44Error("invalid padding");
  }
  const plain = padded.subarray(prefix, prefix + len);
  if (plain.length !== len || padded.length !== prefix + v2.utils.calcPaddedLen(len)) throw new Nip44Error("invalid padding");
  return plain;
}
