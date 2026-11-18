/**
 * SNP-04 §Username, §Options: a guest's stratum username `<identity>[/<worker>]` and the options of its password
 * field.
 *
 * @module
 */
import { isLowerHexOf, toHex } from "../bytes.js";
import { isXOnly } from "../nostr.js";
import { isDomain, isLightningAddress } from "../snp03/index.js";
import { bech32Decode, fromWords } from "../types/address.js";

/**
 * The refusal codes of a guest connection (SNP-04 §Username, §Options), sent to a stratum client as the error of its
 * `mining.authorize` ({@link authorizeError}).
 */
export const CODE_BAD_USERNAME = "bad-username";
export const CODE_BAD_OPTION = "bad-option";
/** A rig name without the server's rig secret, or with another. */
export const CODE_RIG_AUTH = "rig-auth";
/** A NIP-05 name that does not resolve to a key when the guest connects. */
export const CODE_NIP05_UNRESOLVED = "nip05-unresolved";
/** The longest `<identity>`, in bytes. */
export const MAX_IDENTITY = 320;
/** The longest `<worker>`, in bytes. */
export const MAX_WORKER = 64;
/** The longest rig name (row 4), in bytes. */
export const MAX_RIG_NAME = 64;
/** The one scheme SNP-04 defines: `ln:<name>@<domain>`, a LUD-16 Lightning address. */
export const SCHEME_LIGHTNING = "ln";
/** The option key carrying the server's rig secret, written critical (`!rig=<secret>`). */
export const OPTION_RIG = "rig";
/** The stratum error code of a refused `mining.authorize`. */
export const STRATUM_UNAUTHORIZED = 24;

/** Why a username is refused: the `why` of `bad-username` (SNP-04 §Username), checked in this order. */
export type UsernameWhy =
  /** The part after `/` is not 1 to 64 of `A-Z a-z 0-9 . _ -`, or a second `/`. */
  | "worker"
  /** `<identity>` empty or longer than 320 bytes. */
  | "length"
  /** Invalid Unicode, a control or a bidirectional-formatting character. */
  | "forbidden-char"
  /** `<identity>` starts or ends with white space (a paste). */
  | "whitespace"
  /** Looks like a key (npub1… in any case, or 64 hex in any case) but is not row 1. */
  | "key"
  /** Row 2 with a domain that is not a DNS name. */
  | "nip05-domain"
  /** A scheme other than `ln:`, or a `:` outside a scheme (`LN:` included). */
  | "scheme"
  /** An `@` whose local part is not ASCII `a-z 0-9 - _ .` (lowercased). */
  | "nip05-local"
  /** `ln:` not followed by a Lightning address. */
  | "ln-address"
  /** Row 4 not 1 to 64 of `A-Z a-z 0-9 . _ -`. */
  | "rig-name";

/** A parsed guest username. */
export type Username =
  /** An x-only key, from npub1… or 64 lowercase hex. */
  | { readonly kind: "key"; readonly key: string; readonly worker: string }
  /** A NIP-05 name, its local part and domain lowercased, resolved when the guest connects. */
  | { readonly kind: "nip05"; readonly name: string; readonly worker: string }
  /** `ln:<name>@<domain>`: a Lightning address, no key. */
  | { readonly kind: "ln"; readonly name: string; readonly worker: string }
  /** A rig name of the issuer's own rigs, only with its rig secret ({@link checkRig}). */
  | { readonly kind: "rig"; readonly name: string; readonly worker: string };

const utf8 = new TextEncoder();
/** A lone UTF-16 surrogate: text that is not valid Unicode (invalid UTF-8 in the reference). */
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** A control (Unicode Cc) or bidirectional-formatting character. */
const FORBIDDEN = /[\u0000-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/;

function parseKey(s: string): string | undefined {
  if (s.trim() !== s) return undefined;
  if (s.startsWith("npub1")) {
    const d = bech32Decode(s);
    if (!d || d.hrp !== "npub") return undefined;
    const b = fromWords(d.data);
    return b && b.length === 32 && isXOnly(b) ? toHex(b) : undefined;
  }
  if (isLowerHexOf(s, 32)) {
    const b = Uint8Array.from(s.match(/../g)!.map((x) => parseInt(x, 16)));
    return isXOnly(b) ? s : undefined;
  }
  return undefined;
}

/** White space as the reference reads it (Unicode White_Space but the controls, which are refused before). */
const SPACE = /[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
const WORKER = /^[A-Za-z0-9._-]{1,64}$/;

/** Whether `s` looks like a key a miner meant: npub1… in any ASCII case, or 64 hex digits in any case. */
function looksLikeKey(s: string): boolean {
  return lowerAscii(s).startsWith("npub1") || /^[0-9a-fA-F]{64}$/.test(s);
}

/**
 * Checks a guest username (SNP-04 §Username): `<identity>[/<worker>]`, split at the first `/`. The identity is matched
 * in the spec's order: an npub or 64 lowercase hex that is a valid x-only key; anything else that looks like a key
 * (npub1… or 64 hex, in any case) is refused (`key`); `<local>@<domain>` whose local part, lowercased, is of
 * `a-z 0-9 - _ .` — always a NIP-05 name; a scheme `^[a-z][a-z0-9-]{0,15}:` — `ln:` with a Lightning address,
 * ASCII-lowercased, any other scheme refused; else a rig name of 1 to 64 of `A-Z a-z 0-9 . _ -`. A refusal
 * (`bad-username`) names the first rule broken.
 */
export function checkUsername(s: string): { ok: true; username: Username } | { ok: false; why: UsernameWhy } {
  const bad = (why: UsernameWhy) => ({ ok: false as const, why });
  const ok = (username: Username) => ({ ok: true as const, username });
  const slash = s.indexOf("/");
  const id = slash < 0 ? s : s.slice(0, slash);
  const worker = slash < 0 ? "" : s.slice(slash + 1);
  if (slash >= 0 && !WORKER.test(worker)) return bad("worker");
  if (id === "" || utf8.encode(id).length > MAX_IDENTITY) return bad("length");
  if (LONE_SURROGATE.test(id) || FORBIDDEN.test(id)) return bad("forbidden-char");
  const chars = [...id];
  if (SPACE.test(chars[0]!) || SPACE.test(chars[chars.length - 1]!)) return bad("whitespace");
  const key = parseKey(id);
  if (key !== undefined) return ok({ kind: "key", key, worker });
  if (looksLikeKey(id)) return bad("key");
  const at = id.indexOf("@");
  if (at >= 0) {
    const local = lowerAscii(id.slice(0, at));
    if (/^[a-z0-9._-]+$/.test(local)) {
      const domain = lowerAscii(id.slice(at + 1));
      return isDomain(domain) ? ok({ kind: "nip05", name: `${local}@${domain}`, worker }) : bad("nip05-domain");
    }
  }
  const scheme = /^[a-z][a-z0-9-]{0,15}:/.exec(id);
  if (scheme) {
    if (scheme[0] !== `${SCHEME_LIGHTNING}:`) return bad("scheme");
    const addr = lowerAscii(id.slice(scheme[0].length));
    return isLightningAddress(addr) ? ok({ kind: "ln", name: addr, worker }) : bad("ln-address");
  }
  if (id.includes(":")) return bad("scheme");
  if (id.includes("@")) return bad("nip05-local");
  if (utf8.encode(id).length > MAX_RIG_NAME || !WORKER.test(id)) return bad("rig-name");
  return ok({ kind: "rig", name: id, worker });
}

/** {@link checkUsername}'s username, or `undefined` (`bad-username`) on any rule broken. */
export function parseUsername(s: string): Username | undefined {
  const r = checkUsername(s);
  return r.ok ? r.username : undefined;
}

/**
 * Lowers A–Z only: no Unicode case folding, so the Kelvin sign U+212A never becomes `k` and a non-ASCII local part or
 * domain never matches the NIP-05 row (every SDK lowers the same bytes).
 */
function lowerAscii(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/** One `key=value` item of a guest's password field. */
export interface GuestOption {
  /** Without the leading `!`. */
  readonly key: string;
  readonly value: string;
  readonly critical: boolean;
}

/**
 * Reads a guest's password field (SNP-04 §Options): comma-separated `key=value` items split at the first `=`; an item
 * without `=` or with an empty key (such as the customary `x`) is ignored. A key starting with `!` is critical: one
 * not in `known` refuses the connection (`undefined`, `bad-option`); other unknown keys are ignored. Returns the
 * items whose key is known, in order.
 */
export function parseOptions(password: string, known: readonly string[]): GuestOption[] | undefined {
  const out: GuestOption[] = [];
  for (const item of password.split(",")) {
    const eq = item.indexOf("=");
    if (eq < 0) continue;
    let key = item.slice(0, eq);
    const value = item.slice(eq + 1);
    const critical = key.startsWith("!");
    if (critical) key = key.slice(1);
    if (key === "") continue;
    if (known.includes(key)) out.push({ key, value, critical });
    else if (critical) return undefined;
  }
  return out;
}

/**
 * Checks a rig-name connection's options against the server's rig secret (non-empty): exactly the option `rig`,
 * critical, equal to `secret` (compared in time independent of where they differ). `false` is `rig-auth`.
 */
export function checkRig(opts: readonly GuestOption[], secret: string): boolean {
  if (secret === "") return false;
  const want = utf8.encode(secret);
  let found = false;
  for (const o of opts) {
    if (o.key !== OPTION_RIG || !o.critical) continue;
    const got = utf8.encode(o.value);
    let diff = got.length ^ want.length;
    for (let i = 0; i < want.length; i++) diff |= (got[i] ?? 0) ^ want[i]!;
    found = found || diff === 0;
  }
  return found;
}

/** Why a guest's `mining.authorize` is refused. */
export type AuthorizeRefusal = { readonly code: typeof CODE_BAD_USERNAME; readonly why?: UsernameWhy } | { readonly code: typeof CODE_BAD_OPTION | typeof CODE_RIG_AUTH | typeof CODE_NIP05_UNRESOLVED };

/** The stratum error a server answers a refused `mining.authorize` with: `[24, "<code>" or "bad-username: <why>", null]`. */
export function authorizeError(r: AuthorizeRefusal): [number, string, null] {
  const why = r.code === CODE_BAD_USERNAME ? r.why : undefined;
  return [STRATUM_UNAUTHORIZED, why ? `${r.code}: ${why}` : r.code, null];
}
