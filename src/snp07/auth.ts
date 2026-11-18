/**
 * Call authentication (SNP-07 §Auth): NIP-98 kind:27235 over the exact request bytes sent — the protobuf inside the
 * gRPC frame, never a re-encoding — checked by the NSP with its replay memory and last start.
 *
 * @module
 */
import { sha256Hex } from "../bytes.js";
import { type EventTemplate, type NostrEvent, verifyEvent } from "../nostr.js";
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

/** The `why` values of auth-invalid. */
export type Why = "clock-skew" | "payload-mismatch" | "bad-sig" | "url" | "method";

/** Accepted auth event ids, each until it can no longer pass the window (Unix seconds). */
export class SeenIds {
  private readonly ids = new Map<string, number>();
  constructor(private readonly max = 1 << 20) {}

  /** Spends `id` until `forgetAt`; false when it is already spent at `now`, or the memory is full of live ids. */
  use(id: string, forgetAt: number, now: number): "ok" | "replayed" | "full" {
    const until = this.ids.get(id);
    if (until !== undefined && now < until) return "replayed";
    if (this.ids.size >= this.max) {
      for (const [k, u] of this.ids) if (now >= u) this.ids.delete(k);
      if (this.ids.size >= this.max) return "full";
    }
    this.ids.set(id, forgetAt);
    return "ok";
  }
}

/** The NSP's view of the auth of calls to one endpoint. */
export interface AuthCheck {
  /** The endpoint's url, exactly as announced. */
  readonly endpointUrl: string;
  /** The NSP's last start (Unix seconds): an event created before it is auth-replayed. 0: none. */
  readonly started: number;
  /** Accepted event ids; absent checks no replay (tests only). */
  readonly seen?: SeenIds;
  /** The NSP's clock, Unix seconds. */
  readonly now: () => number;
}

const MAX_UNIX = 2 ** 62 - 1;

function lowerHex64(s: string): boolean {
  return /^[0-9a-f]{64}$/.test(s);
}

/**
 * Checks one call's auth event over the exact request bytes received and returns the client key, or the refusal:
 * auth-invalid (why: clock-skew, payload-mismatch, bad-sig, url, method) or auth-replayed — each with server_time
 * in Unix ms — or rate-limited when the replay memory is full. The checks run in the reference's order.
 */
export function verifyAuth(a: AuthCheck, ev: unknown, fullMethod: string, received: Uint8Array): { key: string } | { refusal: Refusal } {
  const now = a.now();
  const refuse = (code: string, why?: Why) => {
    const md: Record<string, string> = { server_time: String(BigInt(Math.trunc(now)) * 1000n) };
    if (why) md.why = why;
    return { refusal: new Refusal(code, "NIP-98 auth", md) };
  };
  if (typeof ev !== "object" || ev === null) return refuse("auth-invalid", "bad-sig");
  const e = ev as NostrEvent;
  const createdAt = e.created_at;
  if (a.started !== 0 && typeof createdAt === "number" && createdAt < a.started && createdAt <= 2 ** 62) return refuse("auth-replayed");
  // 1. kind 27235 from a key in its one spelling; 2. the signature
  if (e.kind !== KIND_HTTP_AUTH || typeof e.pubkey !== "string" || !lowerHex64(e.pubkey) || !verifyEvent(e)) return refuse("auth-invalid", "bad-sig");
  // 3. the window
  if (!Number.isSafeInteger(createdAt) || createdAt < 0 || createdAt > MAX_UNIX || createdAt < now - AUTH_WINDOW || createdAt > now + AUTH_WINDOW) return refuse("auth-invalid", "clock-skew");
  // 4. the tags
  let hasUrl = false;
  let hasMethod = false;
  const payloads: string[] = [];
  const want = callUrl(a.endpointUrl, fullMethod);
  for (const t of e.tags) {
    if (t.length < 2) continue;
    if (t[0] === "u") {
      hasUrl = true;
      if (t[1] !== want) return refuse("auth-invalid", "url");
    } else if (t[0] === "method") {
      hasMethod = true;
      if (t[1] !== "POST") return refuse("auth-invalid", "method");
    } else if (t[0] === "payload") payloads.push(t[1]!);
  }
  if (!hasUrl || !hasMethod) return refuse("auth-invalid", "bad-sig");
  // 5. the payload, over the exact bytes received
  if (payloads.length === 0) return refuse("auth-invalid", "payload-mismatch");
  const sum = payloadHash(received);
  for (const p of payloads) if (p.toLowerCase() !== sum) return refuse("auth-invalid", "payload-mismatch");
  // 6. once only
  if (a.seen) {
    const u = a.seen.use(e.id, createdAt + AUTH_WINDOW + 1, now);
    if (u === "replayed") return refuse("auth-replayed");
    if (u === "full") return { refusal: new Refusal("rate-limited", "auth replay cache full", { retry_after: "1" }) };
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
