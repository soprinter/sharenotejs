/**
 * Host names as SNP-09 pins them: UTS #46 non-transitional processing with CheckHyphens, CheckBidi, CheckJoiners,
 * UseSTD3ASCIIRules and VerifyDnsLength (by `tr46`), and IDNA2008 validity — code points UTS #46 marks NV8 or XV8
 * are refused (checked here: UTS #46 itself treats them as valid). The NV8/XV8 ranges are generated from the
 * Unicode IdnaMappingTable.txt by `scripts/gen-idna2008.mjs`.
 */
import tr46 from "tr46";
import { IDNA2008_EXCLUDED } from "./idna2008.js";

export { UNICODE_VERSION } from "./idna2008.js";

const OPTIONS = {
  transitionalProcessing: false,
  checkHyphens: true,
  checkBidi: true,
  checkJoiners: true,
  useSTD3ASCIIRules: true,
  verifyDNSLength: true,
  ignoreInvalidPunycode: false,
} as const;

/** Whether UTS #46 marks the code point NV8 or XV8: valid under UTS #46, not under IDNA2008. */
export function idna2008Excluded(cp: number): boolean {
  let lo = 0;
  let hi = IDNA2008_EXCLUDED.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < IDNA2008_EXCLUDED[2 * mid]!) hi = mid - 1;
    else if (cp > IDNA2008_EXCLUDED[2 * mid + 1]!) lo = mid + 1;
    else return true;
  }
  return false;
}

/** The host as lowercase A-labels, or `undefined` when the processing refuses it. */
export function hostToASCII(host: string): string | undefined {
  const ascii = tr46.toASCII(host, OPTIONS);
  if (ascii === null) return undefined;
  const { domain, error } = tr46.toUnicode(ascii, OPTIONS);
  if (error) return undefined;
  for (const ch of domain) if (idna2008Excluded(ch.codePointAt(0)!)) return undefined;
  return ascii;
}
