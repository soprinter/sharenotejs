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

/** The refusal codes of a guest connection. */
export const CODE_BAD_USERNAME = "bad-username";
export const CODE_BAD_OPTION = "bad-option";
/** The longest `<identity>`, in bytes. */
export const MAX_IDENTITY = 320;
/** The longest `<worker>`, in bytes. */
export const MAX_WORKER = 64;
/** The one scheme SNP-04 defines: `ln:<name>@<domain>`, a LUD-16 Lightning address. */
export const SCHEME_LIGHTNING = "ln";

/** A parsed guest username. */
export type Username =
  /** An x-only key, from npub1… or 64 lowercase hex. */
  | { readonly kind: "key"; readonly key: string; readonly worker: string }
  /** A NIP-05 name, its local part and domain lowercased, resolved when the guest connects. */
  | { readonly kind: "nip05"; readonly name: string; readonly worker: string }
  /** `ln:<name>@<domain>`: a Lightning address, no key. */
  | { readonly kind: "ln"; readonly name: string; readonly worker: string }
  /** A worker name of the issuer's own rigs, only with the server's password. */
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

/**
 * Parses a guest username (SNP-04 §Username) in the spec's order: an npub or 64 lowercase hex that is a valid x-only
 * key; else `<local>@<domain>` whose local part, lowercased, is of a-z 0-9 - _ . — a NIP-05 name; else a scheme
 * `^[a-z][a-z0-9-]{0,15}:` — `ln:` with a Lightning address, any other refused; else a rig worker name, with no `:`
 * or `@`. `/` separates at most one worker of 1 to 64 of `A-Z a-z 0-9 . _ -`; the identity is 1 to 320 bytes with
 * no control or bidirectional-formatting character. `undefined` (`bad-username`) on any rule broken.
 */
export function parseUsername(s: string): Username | undefined {
  const slash = s.indexOf("/");
  const id = slash < 0 ? s : s.slice(0, slash);
  const worker = slash < 0 ? "" : s.slice(slash + 1);
  if (slash >= 0 && !/^[A-Za-z0-9._-]{1,64}$/.test(worker)) return undefined;
  if (id === "" || utf8.encode(id).length > MAX_IDENTITY || LONE_SURROGATE.test(id) || FORBIDDEN.test(id)) return undefined;
  const key = parseKey(id);
  if (key !== undefined) return { kind: "key", key, worker };
  const at = id.indexOf("@");
  if (at >= 0) {
    const local = lowerAscii(id.slice(0, at));
    if (/^[a-z0-9._-]+$/.test(local)) {
      const domain = lowerAscii(id.slice(at + 1));
      return isDomain(domain) ? { kind: "nip05", name: `${local}@${domain}`, worker } : undefined;
    }
  }
  const scheme = /^[a-z][a-z0-9-]{0,15}:/.exec(id);
  if (scheme) {
    const rest = id.slice(scheme[0].length);
    return scheme[0] === `${SCHEME_LIGHTNING}:` && isLightningAddress(rest) ? { kind: "ln", name: rest, worker } : undefined;
  }
  if (/[:@]/.test(id)) return undefined;
  return { kind: "rig", name: id, worker };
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
