/**
 * SNP-03 §NSP's host rule — the one spelling of a host every SDK reads alike — and the URL forms built on it: an
 * endpoint (`https`), a relay (`wss`, P3F4-11), a stratum server (P3F4-11) and the `https` URL inside an LNURL
 * (P3F5-10). Internal: not exported from the package. Every form is checked byte for byte here, never through a
 * general URL parser (which accepts spellings the grammar does not).
 *
 * @module
 */

/**
 * The name's last label is all digits, or `0x` and hex digits: a host a WHATWG URL parser (browsers, Node) and
 * inet_aton read as an IPv4 address in one of its shorthand forms (P3R3-PAR-03, P3F4-6).
 */
export function endsInNumber(h: string): boolean {
  const l = h.slice(h.lastIndexOf(".") + 1);
  return l.startsWith("0x") ? /^[0-9a-f]*$/.test(l.slice(2)) : /^[0-9]*$/.test(l);
}

/**
 * Whether `s` is `host[:port]` under the host rule: a lowercase LDH DNS name — labels of 1 to 63 of `a-z 0-9 -`, not
 * starting or ending with `-`, joined by single dots, at most 253 in all (A-labels only: an `xn--` label is checked as
 * LDH only), no trailing dot — whose last label, when all digits or `0x` and hex digits, makes it an IPv4 address that
 * must be a dotted quad (four decimal octets 0–255, no leading zero); or a bracketed IPv6 address in its RFC 5952
 * canonical text (lowercase hex, the longest zero run compressed, no zone, no embedded IPv4). The port is 1 to 65535
 * in decimal without sign or leading zero, required when `needPort`. Nothing else.
 */
export function isAuthority(s: string, needPort: boolean): boolean {
  let host: string;
  let port: string | undefined;
  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close < 0) return false;
    host = s.slice(1, close);
    const rest = s.slice(close + 1);
    if (rest !== "") {
      if (rest[0] !== ":") return false;
      port = rest.slice(1);
    }
    if (!isCanonicalIPv6(host)) return false;
  } else {
    const c = s.indexOf(":");
    host = c < 0 ? s : s.slice(0, c);
    if (c >= 0) port = s.slice(c + 1);
    if (!isLdhName(host) || (endsInNumber(host) && !isDottedQuad(host))) return false;
  }
  if (needPort && port === undefined) return false;
  return port === undefined || isPort(port);
}

/**
 * Whether `s` is `scheme://` ‖ {@link isAuthority}, then nothing, a path (`/` and path characters) or, with `query`,
 * a path and a `?` query. Path and query characters are `a-z A-Z 0-9` and `- . _ ~ ! $ & ' ( ) * + , ; = : @ /`, and
 * `%` followed by two hex digits; the query also `?`. No fragment, backslash, space, control or non-ASCII character.
 */
export function isHostUrl(s: string, scheme: string, needPort: boolean, query: boolean): boolean {
  const prefix = `${scheme}://`;
  if (!s.startsWith(prefix)) return false;
  const rest = s.slice(prefix.length);
  let end = rest.search(/[/?]/);
  if (end < 0) end = rest.length;
  if (!isAuthority(rest.slice(0, end), needPort)) return false;
  const tail = rest.slice(end);
  const q = tail.indexOf("?");
  if (q >= 0 && !query) return false;
  return q < 0 ? PATH.test(tail) : PATH.test(tail.slice(0, q)) && QUERY.test(tail.slice(q + 1));
}

const PATH = /^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$/;
const QUERY = /^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*$/;

/** Four decimal octets 0–255 joined by dots, none with a leading zero: the one IPv4 spelling every stack reads alike. */
export function isDottedQuad(h: string): boolean {
  const parts = h.split(".");
  return parts.length === 4 && parts.every((p) => /^(?:0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
}

/** A lowercase LDH DNS name of A-labels, at most 253 bytes. */
export function isLdhName(h: string): boolean {
  return h.length > 0 && h.length <= 253 && h.split(".").every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
}

/** A port: 1 to 65535 in decimal, no sign or leading zero. */
export function isPort(p: string): boolean {
  return /^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535;
}

/** An IPv6 address written exactly as RFC 5952 writes it: no zone, no embedded IPv4, not IPv4-mapped. */
export function isCanonicalIPv6(h: string): boolean {
  if (!/^[0-9a-f:]+$/.test(h)) return false;
  const halves = h.split("::");
  if (halves.length > 2) return false;
  const groups = (part: string): number[] | undefined => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !tail) return false;
  let all: number[];
  if (halves.length === 2) {
    if (head.length + tail.length > 7) return false;
    all = [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
  } else {
    if (head.length !== 8) return false;
    all = head;
  }
  if (all.slice(0, 5).every((x) => x === 0) && all[5] === 0xffff) return false; // IPv4-mapped
  return canonicalIPv6(all) === h;
}

/** RFC 5952 text of eight groups: lowercase, no leading zeros, the first longest run of two or more zero groups as `::`. */
function canonicalIPv6(g: number[]): string {
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (a: number[]) => a.map((x) => x.toString(16)).join(":");
  if (best < 0) return hex(g);
  return `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
}
