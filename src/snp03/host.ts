/**
 * The host rule SNP-03 and SNP-04 share (internal, not exported from the package).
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
