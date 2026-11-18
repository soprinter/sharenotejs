/**
 * SNP-03 §Pay (P3F6-2): the addresses a payer may dial for a Pay destination. The host grammar
 * ({@link isLightningDestination}) keeps IP literals out of announcements; what a name resolves to is checked here, at
 * the time of dialling, so a public name resolving to an internal address — at once or after the grammar was checked
 * (DNS rebinding) — is never reached.
 *
 * @module
 */

/**
 * The 4 (IPv4) or 16 (IPv6) bytes of an IP address in text: a dotted quad (four decimal octets 0–255, no leading
 * zero), or an IPv6 address (`::` compression, an optional embedded dotted quad as its last 32 bits, an optional
 * `%zone`, which is dropped). `undefined` for anything else.
 */
export function parseIpAddr(s: string): Uint8Array | undefined {
  if (s.includes(":")) return parseIPv6(s);
  return parseIPv4(s);
}

function parseIPv4(s: string): Uint8Array | undefined {
  const parts = s.split(".");
  if (parts.length !== 4) return undefined;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i]!;
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255) return undefined;
    out[i] = Number(p);
  }
  return out;
}

function parseIPv6(s: string): Uint8Array | undefined {
  const pct = s.indexOf("%");
  if (pct >= 0) {
    if (pct === s.length - 1) return undefined; // an empty zone
    s = s.slice(0, pct);
  }
  const words: number[] = [];
  let ellipsis = -1;
  let rest = s;
  if (rest.startsWith("::")) {
    ellipsis = 0;
    rest = rest.slice(2);
  }
  while (rest !== "") {
    const m = /^[0-9a-fA-F]{1,4}/.exec(rest);
    if (!m) return undefined;
    const after = rest.slice(m[0].length);
    if (after.startsWith(".")) {
      // an embedded IPv4 address: the last 32 bits
      const end = rest.search(/[:]/);
      const v4 = parseIPv4(end < 0 ? rest : rest.slice(0, end));
      if (!v4 || end >= 0 || words.length > 6) return undefined;
      words.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      rest = "";
      break;
    }
    words.push(parseInt(m[0], 16));
    rest = after;
    if (rest === "") break;
    if (!rest.startsWith(":")) return undefined;
    if (rest.startsWith("::")) {
      if (ellipsis >= 0) return undefined;
      ellipsis = words.length;
      rest = rest.slice(2);
    } else {
      rest = rest.slice(1);
      if (rest === "") return undefined; // a trailing single colon
    }
    if (words.length > 8) return undefined;
  }
  if (ellipsis >= 0) {
    if (words.length > 7) return undefined;
    words.splice(ellipsis, 0, ...new Array<number>(8 - words.length).fill(0));
  }
  if (words.length !== 8) return undefined;
  const out = new Uint8Array(16);
  words.forEach((w, i) => {
    out[2 * i] = w >> 8;
    out[2 * i + 1] = w & 0xff;
  });
  return out;
}

/** Whether `ip` lies in `prefix`/`bits` (both of one family). */
function within(ip: Uint8Array, prefix: readonly number[], bits: number): boolean {
  for (let i = 0; i < bits; i++) {
    const byte = i >> 3;
    const mask = 0x80 >> (i & 7);
    if ((ip[byte]! & mask) !== ((prefix[byte] ?? 0) & mask)) return false;
  }
  return true;
}

/** IPv4 ranges a payer never dials: [prefix, bits]. */
const NON_PUBLIC_V4: ReadonlyArray<readonly [readonly number[], number]> = [
  [[0, 0, 0, 0], 8], // "this network", 0.0.0.0 included
  [[10, 0, 0, 0], 8], // private
  [[100, 64, 0, 0], 10], // CGNAT shared space
  [[127, 0, 0, 0], 8], // loopback
  [[169, 254, 0, 0], 16], // link-local (cloud metadata)
  [[172, 16, 0, 0], 12], // private
  [[192, 0, 0, 0], 24], // IETF protocol assignments
  [[192, 168, 0, 0], 16], // private
  [[198, 18, 0, 0], 15], // benchmarking
  [[224, 0, 0, 0], 4], // multicast
  [[240, 0, 0, 0], 4], // reserved, the broadcast address included
];

/** IPv6 ranges a payer never dials (besides those judged by an embedded IPv4 address). */
const NON_PUBLIC_V6: ReadonlyArray<readonly [readonly number[], number]> = [
  [[0x00, 0x64, 0xff, 0x9b, 0x00, 0x01], 48], // NAT64 local-use 64:ff9b:1::/48
  [[0x20, 0x01, 0x00, 0x00], 32], // Teredo
  [[0x20, 0x02], 16], // 6to4
  [[0xfc], 7], // unique local (private)
  [[0xfe, 0x80], 10], // link-local
  [[0xfe, 0xc0], 10], // site-local
  [[0xff], 8], // multicast
];

const NAT64: readonly number[] = [0x00, 0x64, 0xff, 0x9b];

/**
 * Whether a payer may dial `ip` for a Pay destination (SNP-03 §Pay, P3F6-2): never loopback, unspecified, private
 * (RFC 1918, fc00::/7), link-local (169.254.0.0/16 — cloud metadata — and fe80::/10), multicast, 0.0.0.0/8, CGNAT
 * 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15 or 240.0.0.0/4 (the broadcast address included), nor an IPv6 address
 * that maps, embeds or tunnels to one (::ffff:0:0/96 and IPv4-compatible, NAT64 64:ff9b::/96 judged by the address
 * it embeds; 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32 and site-local fec0::/10 never). `ip` is the address a
 * name resolved to — text ({@link parseIpAddr}) or its 4 or 16 bytes — checked when dialling, after DNS resolution;
 * an address that does not parse is never public.
 */
export function publicAddr(ip: string | Uint8Array): boolean {
  const b = typeof ip === "string" ? parseIpAddr(ip) : ip;
  if (!b || (b.length !== 4 && b.length !== 16)) return false;
  if (b.length === 16) {
    if (b.subarray(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) return publicAddr(b.slice(12)); // IPv4-mapped
    if (within(b, [...NAT64, 0, 0, 0, 0, 0, 0, 0, 0], 96)) return publicAddr(b.slice(12));
    if (b.subarray(0, 12).every((x) => x === 0)) return false; // ::, ::1 and the deprecated IPv4-compatible ::a.b.c.d
    return !NON_PUBLIC_V6.some(([p, n]) => within(b, p, n));
  }
  return !NON_PUBLIC_V4.some(([p, n]) => within(b, p, n));
}
