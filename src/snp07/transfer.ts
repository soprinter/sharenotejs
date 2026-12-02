/**
 * Transfer requests (SNP-07 §Crediting, V1-XFER): a client asks the NSP's operator to move its paid time to a new
 * key with a kind:27235 signed by its current key — u = snp07-transfer:<announcer>, method POST, one p = the new
 * key, payload = SHA-256 of the new key's 32 bytes.
 *
 * @module
 */
import { fromHex, sha256Hex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, verifyEvent } from "../nostr.js";
import { KIND_HTTP_AUTH } from "./auth.js";
import { Snp07Error } from "./errors.js";

/** A transfer request's u: this prefix and the announcer's pubkey (64 hex). */
export const TRANSFER_URL_PREFIX = "snp07-transfer:";
/** The oldest request accepted, in seconds before now: 7 days. */
export const TRANSFER_MAX_AGE = 7 * 24 * 3600;
/** The furthest ahead a request may be, in seconds after now: 10 min. */
export const TRANSFER_MAX_AHEAD = 600;

/** A verified transfer request: the signer's key (whose paid time moves), the new key, the event id and created_at. */
export interface TransferRequest {
  from: string;
  to: string;
  announcer: string;
  id: string;
  createdAt: number;
}

const LOWER_HEX_64 = /^[0-9a-f]{64}$/;

/** The unsigned transfer request to `to` (64 hex) for announcer; the current (old) key signs it. */
export function newTransferRequestEvent(to: string, announcer: string, createdAt: number): EventTemplate {
  if (!LOWER_HEX_64.test(to)) throw new RangeError("snp07: the new key is 64 lowercase hex");
  return {
    kind: KIND_HTTP_AUTH,
    created_at: createdAt,
    tags: [
      ["u", TRANSFER_URL_PREFIX + announcer],
      ["method", "POST"],
      ["payload", sha256Hex(fromHex(to))],
      ["p", to],
    ],
    content: "",
  };
}

/**
 * Checks a transfer request for announcer at now (unix s): a signed kind:27235 with empty content, one u
 * snp07-transfer:<announcer>, one method POST, one p (64 lowercase hex, not the signer) and one payload = SHA-256 of
 * p's 32 bytes (`transfer-request`), created_at within [now − 7 d, now + 10 min] (`transfer-time`).
 */
export function verifyTransferRequest(ev: NostrEvent, announcer: string, now: number): TransferRequest {
  if (ev.kind !== KIND_HTTP_AUTH || !verifyEvent(ev) || ev.content !== "") throw new Snp07Error("transfer-request");
  const u: string[] = [];
  const method: string[] = [];
  const payload: string[] = [];
  const p: string[] = [];
  for (const t of ev.tags) {
    if (t.length < 2) continue;
    if (t[0] === "u") u.push(t[1]!);
    else if (t[0] === "method") method.push(t[1]!);
    else if (t[0] === "payload") payload.push(t[1]!);
    else if (t[0] === "p") p.push(t[1]!);
  }
  if (u.length !== 1 || u[0] !== TRANSFER_URL_PREFIX + announcer || method.length !== 1 || method[0] !== "POST" || payload.length !== 1 || p.length !== 1)
    throw new Snp07Error("transfer-request");
  const to = p[0]!;
  if (!LOWER_HEX_64.test(to) || to === ev.pubkey || payload[0] !== sha256Hex(fromHex(to))) throw new Snp07Error("transfer-request");
  if (ev.created_at < now - TRANSFER_MAX_AGE || ev.created_at > now + TRANSFER_MAX_AHEAD) throw new Snp07Error("transfer-time");
  return { from: ev.pubkey, to, announcer, id: ev.id, createdAt: ev.created_at };
}
