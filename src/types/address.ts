/**
 * Payout addresses and scripts (N-11): P2PKH on every chain, P2WPKH where the chain has segwit; P2SH, P2WSH and
 * taproot are refused with their reason, as is any key hash holding FA BE 6D 6D.
 *
 * @module
 */
import { sha256d } from "../snp01/index.js";
import { MARKER } from "../snp02/index.js";
import { TypesError } from "./errors.js";

/** OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG. */
export const P2PKH_SCRIPT_SIZE = 25;
/** OP_0 <20>. */
export const P2WPKH_SCRIPT_SIZE = 22;
/** The longest address input, in bytes (a P2WPKH address is at most 90 characters). */
export const MAX_ADDRESS_LEN = 90;

/** A chain's address formats. */
export interface AddressFormats {
  /** base58check version of a P2PKH address. */
  readonly p2pkh: number;
  /** bech32 human-readable part of a P2WPKH address; `""` = no segwit. */
  readonly segwitHrp: string;
  /** base58check versions of P2SH addresses, recognised to be refused. */
  readonly p2shVersions: readonly number[];
}

/** What the address functions need of a chain. */
export interface AddressChain {
  readonly name: string;
  readonly addresses: AddressFormats;
}

const utf8Len = (s: string): number => new TextEncoder().encode(s).length;

/**
 * The payout script of a P2PKH address of `c`, or of a P2WPKH address when `c` has segwit. Anything else throws:
 * `address` (another chain's, a bad checksum, not an address), `address_type` (P2SH, P2WSH, taproot, segwit on a chain
 * without it), `marker_payload` (a hash holding FA BE 6D 6D: refused at configuration time, not when a template is
 * built).
 */
export function parseAddress(c: AddressChain, s: string): Uint8Array {
  const script = scriptOfAddress(c, s);
  checkPayoutScript(c, script);
  return script;
}

function scriptOfAddress(c: AddressChain, s: string): Uint8Array {
  if (typeof s !== "string" || s.length === 0 || utf8Len(s) > MAX_ADDRESS_LEN) throw new TypesError("address", "not an address of this chain: length");
  const sw = segwitDecode(s);
  if (sw.ok) return segwitScript(c, sw.hrp, sw.ver, sw.prog);
  const payload = base58CheckDecode(s);
  if (typeof payload === "string") throw new TypesError("address", `not an address of this chain: ${payload}`);
  const v = payload[0]!;
  if (payload.length !== 21) throw new TypesError("address", `not an address of this chain: base58 payload of ${payload.length} bytes`);
  if (v === c.addresses.p2pkh) return p2pkhScript(payload.subarray(1));
  if (c.addresses.p2shVersions.includes(v)) throw new TypesError("address_type", "a P2SH address (a script hash can hide spend paths)");
  throw new TypesError("address", `version 0x${v.toString(16).padStart(2, "0")} is not ${c.name}'s P2PKH (0x${c.addresses.p2pkh.toString(16).padStart(2, "0")})`);
}

function segwitScript(c: AddressChain, hrp: string, ver: number, prog: Uint8Array): Uint8Array {
  if (c.addresses.segwitHrp === "") throw new TypesError("address_type", `a segwit address, and ${c.name} has no segwit`);
  if (hrp !== c.addresses.segwitHrp) throw new TypesError("address", `segwit prefix ${JSON.stringify(hrp)} is not ${c.name}'s ${JSON.stringify(c.addresses.segwitHrp)}`);
  if (ver === 0 && prog.length === 20) return Uint8Array.of(0x00, 0x14, ...prog);
  if (ver === 0) throw new TypesError("address_type", "a P2WSH address (a script hash can hide spend paths)");
  throw new TypesError("address_type", `a segwit v${ver} address (taproot can hide spend paths)`);
}

/** The address of a payout script `c` accepts ({@link checkPayoutScript}); throws as it does. */
export function addressOf(c: AddressChain, script: Uint8Array): string {
  checkPayoutScript(c, script);
  if (script.length === P2PKH_SCRIPT_SIZE) return base58CheckEncode(Uint8Array.of(c.addresses.p2pkh, ...script.subarray(3, 23)));
  return segwitEncode(c.addresses.segwitHrp, 0, script.subarray(2));
}

/**
 * Checks a payout or fee script against N-11: P2PKH on every chain, P2WPKH only where the chain has segwit
 * (`payout_script` otherwise), and no FA BE 6D 6D in it (`marker_payload`).
 */
export function checkPayoutScript(c: AddressChain, script: Uint8Array): void {
  const p2pkh =
    script.length === P2PKH_SCRIPT_SIZE && script[0] === 0x76 && script[1] === 0xa9 && script[2] === 0x14 && script[23] === 0x88 && script[24] === 0xac;
  const p2wpkh = script.length === P2WPKH_SCRIPT_SIZE && script[0] === 0x00 && script[1] === 0x14;
  if (!p2pkh && !p2wpkh) throw new TypesError("payout_script", "payout script is not P2PKH, or P2WPKH on a chain with segwit");
  if (p2wpkh && c.addresses.segwitHrp === "") throw new TypesError("payout_script", `${c.name} has no segwit`);
  if (contains(script, MARKER)) throw new TypesError("marker_payload", "payout script contains FA BE 6D 6D");
}

function contains(hay: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

/** The P2PKH script of a 20-byte key hash. */
export function p2pkhScript(hash: Uint8Array): Uint8Array {
  return Uint8Array.of(0x76, 0xa9, 0x14, ...hash, 0x88, 0xac);
}

// ---------------------------------------------------------------------------------------------- base58check

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** base58check of `payload` (its double-SHA-256 checksum appended). */
export function base58CheckEncode(payload: Uint8Array): string {
  const b = Uint8Array.of(...payload, ...sha256d(payload).subarray(0, 4));
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  let out = "";
  while (n > 0n) {
    out = B58[Number(n % 58n)]! + out;
    n /= 58n;
  }
  for (const x of b) {
    if (x !== 0) break;
    out = "1" + out;
  }
  return out;
}

/** The payload of a base58check string, or why it is not one. */
function base58CheckDecode(s: string): Uint8Array | string {
  let n = 0n;
  for (const ch of s) {
    const d = ch.length === 1 ? B58.indexOf(ch) : -1;
    if (d < 0) return `character ${JSON.stringify(ch)} is not base58`;
    n = n * 58n + BigInt(d);
  }
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros++;
  const body: number[] = [];
  while (n > 0n) {
    body.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  const b = Uint8Array.from([...new Array<number>(zeros).fill(0), ...body]);
  if (b.length < 5) return "base58 string too short";
  const payload = b.subarray(0, b.length - 4);
  const sum = sha256d(payload);
  for (let i = 0; i < 4; i++) if (sum[i] !== b[b.length - 4 + i]) return "bad base58 checksum";
  return payload;
}

// ---------------------------------------------------------------------------------------------- bech32

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST = 1;
/** The BIP350 (bech32m) checksum constant. */
export const BECH32M_CONST = 0x2bc830a3;

function polymod(values: readonly number[]): number {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ gen[i]!) >>> 0;
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

type Segwit = { ok: true; hrp: string; ver: number; prog: Uint8Array } | { ok: false; why: string };

/** Decodes a segwit address (BIP173 for version 0, BIP350 for 1 to 16), checking the checksum variant against the version and the program's length. */
function segwitDecode(input: string): Segwit {
  const no = (why: string): Segwit => ({ ok: false, why });
  if (input.toLowerCase() !== input && input.toUpperCase() !== input) return no("mixed case");
  const s = input.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) return no("no separator or too short");
  const hrp = s.slice(0, pos);
  const data: number[] = [];
  for (let i = pos + 1; i < s.length; i++) {
    const d = BECH32.indexOf(s[i]!);
    if (d < 0) return no("not bech32");
    data.push(d);
  }
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 33 || c > 126) return no("bad prefix character");
  }
  const chk = polymod([...hrpExpand(hrp), ...data]);
  const body = data.slice(0, -6);
  if (body.length === 0) return no("no witness version");
  const ver = body[0]!;
  if (ver > 16) return no("witness version above 16");
  if ((ver === 0 && chk !== BECH32_CONST) || (ver > 0 && chk !== BECH32M_CONST)) return no("bad bech32 checksum");
  const prog = convertBits(body.slice(1), 5, 8, false);
  if (prog === undefined) return no("bad padding");
  if (prog.length < 2 || prog.length > 40) return no("witness program size");
  if (ver === 0 && prog.length !== 20 && prog.length !== 32) return no("version 0 program is neither 20 nor 32 bytes");
  return { ok: true, hrp, ver, prog: Uint8Array.from(prog) };
}

/**
 * A bech32 string (BIP173 checksum constant 1, or `k`) read as its human-readable part and 5-bit data without the
 * checksum, any length: one case only, a separator, every character in the charset. `undefined` otherwise.
 */
export function bech32Decode(input: string, k = BECH32_CONST): { hrp: string; data: number[] } | undefined {
  if (input.toLowerCase() !== input && input.toUpperCase() !== input) return undefined;
  const s = input.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) return undefined;
  const hrp = s.slice(0, pos);
  for (let i = 0; i < hrp.length; i++) if (hrp.charCodeAt(i) < 33 || hrp.charCodeAt(i) > 126) return undefined;
  const data: number[] = [];
  for (let i = pos + 1; i < s.length; i++) {
    const d = BECH32.indexOf(s[i]!);
    if (d < 0) return undefined;
    data.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...data]) !== k) return undefined;
  return { hrp, data: data.slice(0, -6) };
}

/** 5-bit groups to bytes without padding (`undefined` on leftover bits). */
export function fromWords(words: readonly number[]): Uint8Array | undefined {
  const b = convertBits(words, 5, 8, false);
  return b && Uint8Array.from(b);
}

/** A segwit address of `prog` at version `ver` (bech32 for 0, bech32m otherwise); `k` overrides the checksum constant. */
export function segwitEncode(hrp: string, ver: number, prog: Uint8Array, k?: number): string {
  const data = [ver, ...convertBits([...prog], 8, 5, true)!];
  const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ (k ?? (ver > 0 ? BECH32M_CONST : BECH32_CONST));
  let out = `${hrp}1`;
  for (const d of data) out += BECH32[d];
  for (let i = 0; i < 6; i++) out += BECH32[(mod >>> (5 * (5 - i))) & 31];
  return out;
}

function convertBits(data: readonly number[], from: number, to: number, pad: boolean): number[] | undefined {
  let acc = 0;
  let nbits = 0;
  const maxv = (1 << to) - 1;
  const out: number[] = [];
  for (const v of data) {
    if (v >> from !== 0) return undefined;
    acc = ((acc << from) | v) & 0xffffff;
    nbits += from;
    while (nbits >= to) {
      nbits -= to;
      out.push((acc >> nbits) & maxv);
    }
  }
  if (pad) {
    if (nbits > 0) out.push((acc << (to - nbits)) & maxv);
  } else if (nbits >= from || ((acc << (to - nbits)) & maxv) !== 0) return undefined;
  return out;
}
