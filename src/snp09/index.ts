/**
 * SNP-09 Access Paid in Work: the `Sharenote-Price` header, the payment binding, the `Sharenote` payment header,
 * the caller proof, the service checks 1–10 against a spent-set, epochs, sessions and the MCP shapes.
 *
 * @module
 */
import { bytesEqual, concatBytes, fromHex, isDecimal, isLowerHex, sha256Bytes, sha256Hex, toHex, u32be, utf8ToBytes } from "../bytes.js";
import { type EventTemplate, type NostrEvent } from "../nostr.js";
import { checkHttpAuth, encodeHttpAuth, httpAuthTemplate, readBase64Event } from "../nip98.js";
import { type Registry, type ZBit, formatZBit, isAlgorithmId, parseRecord, parseZBit, weight } from "../snp01/index.js";
import { REGISTRY, isAuxAlgorithm } from "../snp02/index.js";
import { hostToASCII } from "../uts46/index.js";
import { JsonNumber, parseJson } from "../json.js";

/** Header names. */
export const HEADER_PRICE = "Sharenote-Price";
export const HEADER_PAYMENT = "Sharenote";
export const HEADER_ERROR = "Sharenote-Error";
export const HEADER_AUTH = "Sharenote-Auth";
export const HEADER_SESSION = "Sharenote-Session";

/** Smallest `max`. */
export const MIN_MAX = 16;
/** Default and smallest `size`, in bytes. */
export const MIN_SIZE = 256;
/** Smallest `size` when an `-aux` algorithm is priced. */
export const MIN_AUX_SIZE = 2048;
/** Largest number of a price field: 2^53 − 1, which every common integer type holds exactly. */
export const MAX_NUMBER = Number.MAX_SAFE_INTEGER;
/** Largest `session`, in seconds: below 2^32, so it adds to a time without overflow or rounding. */
export const MAX_SESSION = 2 ** 32 - 1;
/** Bytes in a payment binding: `SHA-256(origin)` then the epoch. */
export const BINDING_SIZE = 36;

/** A refusal reason (`Sharenote-Error`). */
export type SharenoteError = "count" | "size" | "proof" | "binding" | "algorithm" | "duplicate" | "spent" | "amount" | "caller" | "session";

/** One price: an accepted algorithm and the price in it. */
export interface Price {
  readonly g: string;
  readonly z: ZBit;
}

/** The service fields, identical in every price. */
export interface ServiceTerms {
  /** The epoch to mine for, below 2^32. */
  readonly epoch: number;
  /** Unix time at which that epoch ends. */
  readonly until: number;
  /** The length of every epoch, in seconds, at least 1. */
  readonly period: number;
  /** The most notes in one call, at least 16. */
  readonly max: number;
  /** The largest record accepted, in bytes, at least 256; absent ⇒ 256. */
  readonly size?: number;
  /** Calls must carry a caller proof. */
  readonly keyed?: boolean;
  /** Seconds of access one payment buys, at least 1, at most {@link MAX_SESSION}; absent ⇒ one call. */
  readonly session?: number;
}

/** A service's prices: one per accepted algorithm, with the shared service fields. */
export interface PriceList {
  readonly prices: readonly Price[];
  readonly service: ServiceTerms;
}

/** Why a `Sharenote-Price` header has no usable price. */
/**
 * Why a `Sharenote-Price` gives no usable price. `keyed-session`: `keyed=1` together with `session=` (P3F7-3) — a
 * session token is a bearer credential that would serve calls without the caller proof `keyed` exists for.
 */
export type PriceHeaderFailure = "syntax" | "missing" | "number" | "range" | "disagree" | "duplicate" | "aux-size" | "keyed-session";

const OWS = /^[ \t]+|[ \t]+$/g;
/** The `Sharenote-Price` keys this SDK reads; any other is ignored. */
const PRICE_KEYS: ReadonlySet<string> = new Set(["g", "z", "epoch", "until", "period", "max", "size", "keyed", "session"]);
const trim = (s: string) => s.replace(OWS, "");

/** Splits HTTP list header lines (RFC 9110 §5.6.1) into elements, combining repeated lines and dropping empty elements. */
export function listElements(values: string | readonly string[]): string[] {
  return (typeof values === "string" ? [values] : values)
    .flatMap((v) => v.split(","))
    .map(trim)
    .filter((x) => x.length > 0);
}

/** The effective `size` of a price list. */
export function sizeOf(s: ServiceTerms): number {
  return s.size ?? MIN_SIZE;
}

/**
 * Parses `Sharenote-Price` (SNP-09 §Price): prices separated by `,`, fields `key=value` separated by `;`, whitespace
 * around both ignored, empty parameters skipped, repeated lines combined, unknown keys ignored (even repeated). Every service field must be identical in
 * every price, compared after defaults; a priced `-aux` algorithm needs `size` ≥ 2048. `size` is kept only when it
 * is not the default 256, `keyed` only as `1`.
 */
export function parsePriceHeader(values: string | readonly string[]): { ok: true; value: PriceList } | { ok: false; reason: PriceHeaderFailure } {
  const elements = listElements(values);
  if (elements.length === 0) return { ok: false, reason: "missing" };
  const acc: PriceAcc = { prices: [] };
  for (const el of elements) {
    const fields = new Map<string, string>();
    for (const part of el.split(";").map(trim)) {
      if (part === "") continue; // an empty parameter (RFC 9110 §5.6.6)
      const i = part.indexOf("=");
      if (i <= 0) return { ok: false, reason: "syntax" };
      const k = part.slice(0, i);
      if (!PRICE_KEYS.has(k)) continue; // unknown keys are ignored, repeated or not
      if (fields.has(k)) return { ok: false, reason: "duplicate" };
      fields.set(k, part.slice(i + 1));
    }
    const failure = addPrice(acc, fields);
    if (failure) return { ok: false, reason: failure };
  }
  return endPrices(acc);
}

/** Prices read so far, with their shared service fields. */
interface PriceAcc {
  prices: Price[];
  service?: ServiceTerms;
}

/** Adds one price, its fields as the header writes them, to `acc`; the failure when it has no usable price. */
function addPrice(acc: PriceAcc, fields: ReadonlyMap<string, string>): PriceHeaderFailure | undefined {
  const g = fields.get("g");
  const z = fields.get("z");
  if (g === undefined || z === undefined) return "missing";
  const zbit = parseZBit(z);
  if (!isAlgorithmId(g) || /[,;=]/.test(g) || !zbit) return "syntax"; // the header cannot carry `,`, `;` or `=` in g
  const s = readService(fields);
  if (typeof s === "string") return s;
  if (acc.service && !sameService(acc.service, s)) return "disagree";
  acc.service = s;
  if (acc.prices.some((p) => p.g === g)) return "duplicate";
  acc.prices.push({ g, z: zbit });
  return undefined;
}

function endPrices(acc: PriceAcc): { ok: true; value: PriceList } | { ok: false; reason: PriceHeaderFailure } {
  const service = acc.service;
  if (!service) return { ok: false, reason: "missing" };
  if (acc.prices.some((p) => isAuxAlgorithm(p.g)) && (service.size === undefined || service.size < MIN_AUX_SIZE)) return { ok: false, reason: "aux-size" };
  if (service.keyed && service.session !== undefined) return { ok: false, reason: "keyed-session" }; // P3F7-3
  return { ok: true, value: { prices: acc.prices, service } };
}

function readService(f: ReadonlyMap<string, string>): ServiceTerms | PriceHeaderFailure {
  const num = (k: string): number | undefined | null => {
    const v = f.get(k);
    if (v === undefined) return undefined;
    return isDecimal(v) && Number(v) <= MAX_NUMBER ? Number(v) : null; // a decimal above 2^53 − 1 reads as at least 2^53
  };
  const [epoch, until, period, max, size, session] = ["epoch", "until", "period", "max", "size", "session"].map(num);
  if (epoch === undefined || until === undefined || period === undefined || max === undefined) return "missing";
  if ([epoch, until, period, max, size, session].includes(null)) return "number";
  if (epoch! >= 2 ** 32 || period! < 1 || max! < MIN_MAX || (size !== undefined && size! < MIN_SIZE) || (session !== undefined && (session! < 1 || session! > MAX_SESSION))) return "range";
  const keyed = f.get("keyed");
  if (keyed !== undefined && keyed !== "1") return "range";
  return {
    epoch: epoch!,
    until: until!,
    period: period!,
    max: max!,
    ...(size !== undefined && size !== MIN_SIZE ? { size: size! } : {}), // the default, sent or not, is not kept
    ...(keyed !== undefined ? { keyed: true } : {}),
    ...(session !== undefined ? { session: session! } : {}),
  };
}

/**
 * Whether two prices' service fields are identical, compared after defaults (SNP-09 §Price): absent `size` = 256,
 * absent `keyed` = false, absent `session` = one call.
 */
export function sameService(a: ServiceTerms, b: ServiceTerms): boolean {
  return a.epoch === b.epoch && a.until === b.until && a.period === b.period && a.max === b.max && sizeOf(a) === sizeOf(b) && !!a.keyed === !!b.keyed && a.session === b.session;
}

/** Formats `Sharenote-Price`, with `size` only when it is not the default 256; throws when the list would not parse back. */
export function formatPriceHeader(list: PriceList): string {
  const s = list.service;
  const service = [`epoch=${s.epoch}`, `until=${s.until}`, `period=${s.period}`, `max=${s.max}`];
  if (sizeOf(s) !== MIN_SIZE) service.push(`size=${s.size}`);
  if (s.keyed) service.push("keyed=1");
  if (s.session !== undefined) service.push(`session=${s.session}`);
  const out = list.prices.map((p) => [`g=${p.g}`, `z=${formatZBit(p.z)}`, ...service].join(";")).join(",");
  const back = parsePriceHeader(out);
  if (!back.ok) throw new TypeError(`price list does not validate: ${back.reason}`);
  return out;
}

// ---------------------------------------------------------------------------------------------- paying

/** Whether a code point may not occur anywhere in a payable URL: a backslash, a C0 or C1 control, DEL, or White_Space. */
function unpayable(cp: number): boolean {
  return (
    cp <= 0x20 || (cp >= 0x7f && cp <= 0xa0) || cp === 0x5c || cp === 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
    cp === 0x2028 || cp === 0x2029 || cp === 0x202f || cp === 0x205f || cp === 0x3000
  );
}

/** Whether the last label of an A-label host is a number (decimal, or hex after `0x`): an IPv4 address to URL parsers. */
function endsInNumber(host: string): boolean {
  const last = host.slice(host.lastIndexOf(".") + 1);
  return last.startsWith("0x") ? /^[0-9a-f]*$/.test(last.slice(2)) : /^[0-9]*$/.test(last);
}

/**
 * The origin of a payable URL as RFC 6454 §6.2 serializes it — lowercase scheme and host, default port omitted
 * (`https://api.example`) — from the URL that returned the `402`. Throws a `TypeError` on a URL that is not payable.
 *
 * The URL is parsed by RFC 3986 (not WHATWG): scheme `https` and an authority whose host is a domain name. Refused,
 * as not payable: another scheme or no authority; whitespace, a control character or a backslash anywhere; user
 * information; an IP literal — bracketed (IPv6, IPvFuture) or a host whose last label is a number (decimal, or hex
 * after `0x`), as `127.0.0.1`, `127.1`, `0x7f.1` and `2130706433` are; percent-encoding in the host; a port that is
 * not a decimal number up to 65535. The host becomes an IDNA A-label by UTS #46 non-transitional processing with
 * CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength on the Unicode 15.0 tables, with
 * IDNA2008 validity (NV8 and XV8 refused, CONTEXTO not applied); a trailing root dot is refused.
 */
export function serializeOrigin(url: string): string {
  const notPayable = () => new TypeError("not a payable URL: https with a domain-name host");
  for (const ch of url) if (unpayable(ch.codePointAt(0)!)) throw notPayable();
  const colon = url.indexOf(":");
  if (colon < 0 || !/^https$/i.test(url.slice(0, colon)) || !url.startsWith("//", colon + 1)) throw notPayable();
  const rest = url.slice(colon + 3);
  const end = rest.search(/[/?#]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  const portAt = authority.lastIndexOf(":");
  const host = portAt < 0 ? authority : authority.slice(0, portAt);
  const port = portAt < 0 ? "" : authority.slice(portAt + 1);
  if (host === "" || /[@[\]%:]/.test(host)) throw notPayable();
  const ascii = hostToASCII(host);
  if (ascii === undefined || endsInNumber(ascii)) throw notPayable();
  let origin = `https://${ascii}`;
  if (port !== "") {
    const digits = port.replace(/^0+(?=.)/, ""); // RFC 3986 port: digits only; at most 65535
    if (!/^[0-9]{1,5}$/.test(digits) || Number(digits) > 65535) throw notPayable();
    const n = Number(digits);
    if (n !== 443) origin += `:${n}`;
  }
  return origin;
}

/** The payment binding: `SHA-256(origin)` (32 bytes) then the epoch (4 bytes, big-endian). */
export function paymentBinding(origin: string, epoch: number): Uint8Array {
  return concatBytes(sha256Bytes(utf8ToBytes(origin)), u32be(epoch));
}

/** The `Sharenote` header: lowercase hex records separated by `,`. */
export function formatPaymentHeader(records: readonly Uint8Array[]): string {
  return records.map(toHex).join(",");
}

/** The record elements of `Sharenote` header lines, as sent. */
export function parsePaymentHeader(values: string | readonly string[]): string[] {
  return listElements(values);
}

/** The `sharenote` tag value of a caller proof: SHA-256 of the records' bytes concatenated in header order. */
export function paymentDigest(records: readonly Uint8Array[]): string {
  return sha256Hex(concatBytes(...records));
}

/** Inputs of a caller proof (SNP-09 §Caller proof). */
export interface CallerProofInput {
  /** The configured origin of the service. */
  readonly origin: string;
  /** The request target as sent (`/v1/run?x=1`). */
  readonly requestTarget: string;
  readonly method: string;
  readonly records: readonly Uint8Array[];
  /** The request body, when the call has one: adds NIP-98's `payload`. */
  readonly body?: Uint8Array | string;
  readonly createdAt: number;
}

/** The NIP-98 event of a caller proof, to be signed by the notes' shared identity. */
export function callerProofTemplate(c: CallerProofInput): EventTemplate {
  return httpAuthTemplate({
    url: c.origin + c.requestTarget,
    method: c.method,
    created_at: c.createdAt,
    ...(bodyOf(c.body) !== undefined ? { body: c.body! } : {}),
    tags: [["sharenote", paymentDigest(c.records)]],
  });
}

/**
 * The request body as SNP-09 §Caller proof reads it (P3F7-11): a body of 0 bytes is no body, so a service whose
 * framework hands every request an empty body and a caller that sends none agree.
 */
function bodyOf(b: Uint8Array | string | undefined): Uint8Array | string | undefined {
  return b === undefined || b.length === 0 ? undefined : b;
}

/** What a service checks a caller proof against (SNP-09 §Caller proof). */
export interface CallerProofCheck {
  /** The `Sharenote-Auth` header value; absent ⇒ no proof. */
  readonly auth?: string;
  /** The service's configured origin. */
  readonly origin: string;
  readonly requestTarget: string;
  readonly method: string;
  /** The request body, when the call has one: `payload` must then cover it. */
  readonly body?: Uint8Array | string;
  /** The payment's records, in header order. */
  readonly records: readonly Uint8Array[];
  /** Unix seconds. */
  readonly now: number;
  /** NIP-98 time window, seconds; default 60. */
  readonly window?: number;
  readonly registry?: Registry;
}

/** The longest `Sharenote-Auth` value a service reads (SNP-09 §Caller proof, P3F5O-6): 16 KiB, as SNP-07's authorization header. */
export const MAX_CALLER_AUTH = 16 << 10;

/**
 * Reads a `Sharenote-Auth` value the one way every SDK reads it (SNP-01 §Reading JSON, its third bytes path; P3F5-1):
 * canonical padded standard base64 of at most {@link MAX_CALLER_AUTH} characters, its bytes read as an event text
 * (`readBase64Event`) — never a lenient decoder that skips line breaks, folds key case, keeps the last of two keys or
 * reads an invalid byte as U+FFFD. `undefined` for anything else: the call fails check 9 (`caller`).
 */
export function readCallerAuth(value: string): NostrEvent | undefined {
  return readBase64Event(value, MAX_CALLER_AUTH);
}

/**
 * The tags NIP-98 readers read apart (SNP-09 §Caller proof, P3F6-1, P3R6-ATT-01): exactly one `u`, exactly one
 * `method`, at most one `payload` — exactly one with a request body —, each of exactly two elements, the payload the
 * lowercase hex SHA-256 of the body (of the empty body without one; a body of 0 bytes is none, P3F7-11). Every tag with one of these names counts, whatever
 * its length, and every value is compared byte for byte, so no reader takes the first of two, skips a short one or
 * folds the payload's case. Checked before the NIP-98 checks.
 */
function callerTags(ev: NostrEvent, body: Uint8Array | string | undefined): boolean {
  const named = (n: string) => ev.tags.filter((t) => t.length > 0 && t[0] === n);
  const u = named("u");
  const method = named("method");
  const payload = named("payload");
  if (u.length !== 1 || u[0]!.length !== 2 || method.length !== 1 || method[0]!.length !== 2 || payload.length > 1 || (body !== undefined && payload.length !== 1)) return false;
  return payload.length === 0 || (payload[0]!.length === 2 && payload[0]![1] === sha256Hex(body ?? new Uint8Array()));
}

/**
 * Whether a call carries a valid caller proof for its payment (SNP-09 §Caller proof, check 9): every record parses
 * and all share one `identity`; `Sharenote-Auth`, read by {@link readCallerAuth}, has exactly one `u` and `method`
 * tag and at most one `payload` (exactly one with a body; byte for byte, P3F6-1), and is a NIP-98 `kind:27235` event
 * signed by it, `created_at` within the
 * window of `now`, `u` the origin and request target, `method`, `payload` with a body (a body of 0 bytes is none, P3F7-11), and exactly one `sharenote`
 * tag, of exactly two elements, over the records.
 */
export function verifyCallerProof(c: CallerProofCheck): boolean {
  const reg = c.registry ?? REGISTRY;
  const ids = new Set<string>();
  for (const r of c.records) {
    const p = parseRecord(r, reg);
    if (!p.ok) return false;
    ids.add(toHex(p.fields.identity));
  }
  if (c.auth === undefined || ids.size !== 1) return false;
  const ev = readCallerAuth(c.auth);
  const body = bodyOf(c.body);
  if (!ev || !callerTags(ev, body)) return false;
  const auth = checkHttpAuth(ev, {
    url: c.origin + c.requestTarget,
    method: c.method,
    now: c.now,
    ...(body !== undefined ? { body } : {}),
    ...(c.window !== undefined ? { window: c.window } : {}),
  });
  if (!auth.ok || auth.event.pubkey !== [...ids][0]) return false;
  const tags = auth.event.tags.filter((t) => t[0] === "sharenote");
  return tags.length === 1 && tags[0]!.length === 2 && tags[0]![1] === paymentDigest(c.records); // P3R7-PAR-06: two elements
}

/** The `Sharenote-Auth` header value: padded base64 of the signed event's JSON, no scheme prefix. */
export function callerProofHeader(signed: NostrEvent): string {
  return encodeHttpAuth(signed);
}

// ---------------------------------------------------------------------------------------------- spent-set

/** One spent-set entry: the SHA-256 of a record's bytes (lowercase hex) and the epoch its binding names. */
export interface SpentEntry {
  readonly key: string;
  readonly epoch: number;
}

/**
 * The spent-set a service keeps, shared by every acceptor at one origin. `add` is atomic: it records every entry,
 * or — when any key is already present — none, and returns `false`.
 */
export interface SpentSet {
  has(keys: readonly string[]): boolean | Promise<boolean>;
  add(entries: readonly SpentEntry[]): boolean | Promise<boolean>;
}

/** An in-memory spent-set; entries for epoch `e` are dropped by `prune` once the epoch reaches `e + 2`. */
export class MemorySpentSet implements SpentSet {
  private readonly entries = new Map<string, number>();

  has(keys: readonly string[]): boolean {
    return keys.some((k) => this.entries.has(k));
  }

  add(entries: readonly SpentEntry[]): boolean {
    if (entries.some((e) => this.entries.has(e.key)) || new Set(entries.map((e) => e.key)).size !== entries.length) return false;
    for (const e of entries) this.entries.set(e.key, e.epoch);
    return true;
  }

  /** Drops entries whose epoch every acceptor has left behind: those below `current - 1`. */
  prune(current: number): void {
    for (const [k, e] of this.entries) if (e < current - 1) this.entries.delete(k);
  }

  get size(): number {
    return this.entries.size;
  }
}

// ---------------------------------------------------------------------------------------------- service checks

/** What the service checks a payment against. */
export interface PaymentContext {
  /** The `Sharenote` header elements, as received. */
  readonly notes: readonly string[];
  readonly prices: PriceList;
  /** The service's configured public origin. */
  readonly origin: string;
  /** The epochs accepted now: the current and the previous (see {@link EpochClock.accepted}). */
  readonly epochs: readonly number[];
  readonly spent: SpentSet;
  /** For a `keyed` service: the call as received. */
  readonly call?: {
    /** The `Sharenote-Auth` header value. */
    readonly auth?: string;
    readonly requestTarget: string;
    readonly method: string;
    readonly body?: Uint8Array | string;
    readonly now: number;
    /** NIP-98 time window, seconds; default 60. */
    readonly window?: number;
  };
  readonly registry?: Registry;
}

/** The outcome of the service checks. */
export type PaymentResult =
  | { readonly ok: true; readonly algorithm: string; readonly weight: bigint; readonly spent: readonly SpentEntry[] }
  | { readonly ok: false; readonly error: SharenoteError; readonly check: number; readonly spent: readonly SpentEntry[] };

/**
 * The service checks (SNP-09 §Service checks) of a paid call (at least one note), in order, stopping at the first
 * failure; checks 1–9 hash no work.
 * Records every note as spent atomically when all pass (a note taken by a concurrent call fails the payment with
 * `spent`); when check 10 fails, records the notes whose work already passed. Nothing is recorded otherwise.
 */
export async function checkPayment(ctx: PaymentContext): Promise<PaymentResult> {
  const reg = ctx.registry ?? REGISTRY;
  const s = ctx.prices.service;
  const no = (error: SharenoteError, check: number, spent: SpentEntry[] = []): PaymentResult => ({ ok: false, error, check, spent });
  if (ctx.notes.length === 0) throw new TypeError("a call without notes is unpaid: answer 402 with the price and no Sharenote-Error");
  if (ctx.notes.length > s.max) return no("count", 1);
  if (ctx.notes.some((h) => h.length > 2 * sizeOf(s))) return no("size", 2);
  const recs: { bytes: Uint8Array; algorithm: string; identity: string; zbit: ZBit; binding: Uint8Array }[] = [];
  for (const h of ctx.notes) {
    if (!isLowerHex(h)) return no("proof", 3);
    const bytes = fromHex(h);
    const p = parseRecord(bytes, reg);
    if (!p.ok) return no("proof", 3);
    recs.push({ bytes, algorithm: p.fields.algorithm, identity: toHex(p.fields.identity), zbit: p.fields.zbit, binding: p.fields.binding });
  }
  const epochOf = recs.map((r) => ctx.epochs.find((e) => bytesEqual(r.binding, paymentBinding(ctx.origin, e))));
  if (epochOf.some((e) => e === undefined)) return no("binding", 4);
  const algorithm = recs[0]?.algorithm;
  const price = ctx.prices.prices.find((p) => p.g === algorithm);
  if (!algorithm || recs.some((r) => r.algorithm !== algorithm) || !price) return no("algorithm", 5);
  const keys = recs.map((r) => sha256Hex(r.bytes));
  if (new Set(keys).size !== keys.length) return no("duplicate", 6);
  if (await ctx.spent.has(keys)) return no("spent", 7);
  const weights = recs.map((r) => weight(r.zbit));
  const total = weights.reduce((a, b) => a + b, 0n);
  if (total < weight(price.z)) return no("amount", 8);
  if (s.keyed) {
    const c = ctx.call;
    if (!c || !verifyCallerProof({ ...c, origin: ctx.origin, records: recs.map((r) => r.bytes), registry: reg })) return no("caller", 9);
  }
  const entries = recs.map((_, i) => ({ key: keys[i]!, epoch: epochOf[i]! }));
  const order = recs.map((_, i) => i).sort((a, b) => (weights[a]! > weights[b]! ? -1 : weights[a]! < weights[b]! ? 1 : a - b));
  const passed: SpentEntry[] = [];
  for (const i of order) {
    const r = recs[i]!;
    const p = parseRecord(r.bytes, reg);
    if (!p.ok || !reg.get(r.algorithm)!.work(r.bytes, p.fields).ok) {
      const recorded = passed.length > 0 && (await ctx.spent.add(passed)) ? passed : [];
      return no("proof", 10, recorded);
    }
    passed.push(entries[i]!);
  }
  if (!(await ctx.spent.add(entries))) return no("spent", 7);
  return { ok: true, algorithm, weight: total, spent: entries };
}

/** The headers of a refusal: `402` with the price and the reason. */
export function refusalHeaders(prices: PriceList, error?: SharenoteError): Record<string, string> {
  return { [HEADER_PRICE]: formatPriceHeader(prices), ...(error ? { [HEADER_ERROR]: error } : {}) };
}

// ---------------------------------------------------------------------------------------------- epochs

/** Epochs are numbered below 2^32 (SNP-09 §Price). */
export const EPOCH_LIMIT = 2 ** 32;

/**
 * An epoch schedule: epoch `e` runs from `E0 + e·period` to `E0 + (e+1)·period`. Valid when `e0` and `period` are
 * integers with `e0 >= 0`, `period >= 1` and `e0 + period <= MAX_NUMBER` (SNP-09 §Epochs).
 */
export interface EpochConfig {
  /** `E0`, Unix seconds, at least 0; never changes. */
  readonly e0: number;
  /** Seconds, at least 1; never changes. */
  readonly period: number;
  /** The highest epoch issued so far, persisted; the epoch never decreases. Below 2^32. */
  readonly highest?: number;
  /** After possible loss of spent entries: the highest epoch the service may have accepted in; `h + 2` must be advertisable. */
  readonly lostAfter?: number;
}

/**
 * An epoch that cannot be advertised: numbered 2^32 or more, or ending after {@link MAX_NUMBER} (SNP-09 §Epochs). A
 * service that reaches one has no price to send and must not accept payments.
 */
export class EpochRangeError extends RangeError {
  constructor(readonly epoch: number) {
    super(`epoch ${epoch} cannot be advertised: its number is 2^32 or more, or its until above 2^53 − 1`);
    this.name = "EpochRangeError";
  }
}

/** Whether `e0` and `period` form a valid epoch schedule (SNP-09 §Epochs). */
export function validSchedule(e0: number, period: number): boolean {
  return Number.isSafeInteger(e0) && Number.isSafeInteger(period) && e0 >= 0 && period >= 1 && e0 + period <= MAX_NUMBER;
}

/**
 * A service's epochs (SNP-09 §Epochs). The epoch never decreases: it holds at the highest issued if the clock steps
 * back. After a possible loss of spent entries in epochs up to `h`, payments are refused until the epoch reaches
 * `h + 2`, while `h + 2` is advertised. Every number is computed exactly; a call that would reach an epoch that cannot
 * be advertised throws {@link EpochRangeError} and changes nothing.
 */
export class EpochClock {
  private readonly e0: bigint;
  private readonly period: bigint;
  private highest: number;
  private lostAfter?: number;

  /** Throws a `RangeError` for an invalid schedule, a `highest` that is not an epoch, or a `lostAfter` that {@link lost} refuses. */
  constructor(cfg: EpochConfig) {
    if (!validSchedule(cfg.e0, cfg.period)) throw new RangeError("invalid epoch schedule: e0 at least 0, period at least 1, e0 + period at most 2^53 − 1");
    this.e0 = BigInt(cfg.e0);
    this.period = BigInt(cfg.period);
    const highest = cfg.highest ?? 0;
    if (!Number.isInteger(highest) || highest < 0 || highest >= EPOCH_LIMIT) throw new RangeError("highest is an epoch, below 2^32");
    this.highest = highest;
    if (cfg.lostAfter !== undefined) this.lost(cfg.lostAfter);
  }

  /** When epoch `e` ends, `E0 + (e+1)·period`; throws {@link EpochRangeError} when it cannot be advertised. */
  until(e: number): number {
    if (!Number.isInteger(e) || e < 0) throw new RangeError("an epoch is an integer, at least 0");
    if (e >= EPOCH_LIMIT) throw new EpochRangeError(e);
    const u = this.e0 + BigInt(e + 1) * this.period;
    if (u > BigInt(MAX_NUMBER)) throw new EpochRangeError(e);
    return Number(u);
  }

  /** The highest epoch issued, to persist. */
  get highestIssued(): number {
    return this.highest;
  }

  /** While recovering from a possible loss of spent entries, `h`: the highest epoch it may have accepted in (persist it with {@link highestIssued}); `undefined` otherwise. */
  get recoveringFrom(): number | undefined {
    return this.lostAfter;
  }

  /**
   * Records a possible loss of spent entries up to epoch `h` (data loss, a restore, a lagging replica). Throws
   * {@link EpochRangeError}, recording nothing, when `h + 2` cannot be advertised: the service then has no epoch left
   * and must not accept payments.
   */
  lost(h: number): void {
    if (!Number.isInteger(h) || h < 0) throw new RangeError("an epoch is an integer, at least 0");
    this.until(h + 2);
    this.lostAfter = Math.max(h, this.lostAfter ?? h);
  }

  /** The current epoch at `now` (Unix seconds), never below the highest issued (which it raises). */
  current(now: number): number {
    return this.window(now).current;
  }

  /** The `epoch` and `until` to advertise at `now`: while recovering, `h + 2` and its until. */
  advertised(now: number): { epoch: number; until: number } {
    const w = this.window(now);
    return { epoch: w.epoch, until: w.until };
  }

  /** The epochs whose notes are accepted at `now`: the current and the previous; none while recovering. */
  accepted(now: number): number[] {
    const w = this.window(now);
    if (!w.accepting) return [];
    return w.current > 0 ? [w.current, w.current - 1] : [w.current];
  }

  /** The window at `now`; raises the highest issued only when its epoch can be advertised. */
  private window(now: number): { current: number; epoch: number; until: number; accepting: boolean } {
    if (!Number.isFinite(now)) throw new RangeError("now is a finite number of Unix seconds");
    const t = BigInt(Math.floor(now));
    const clock = t < this.e0 ? 0n : (t - this.e0) / this.period;
    const cur = clock > BigInt(this.highest) ? clock : BigInt(this.highest);
    if (cur >= BigInt(EPOCH_LIMIT)) throw new EpochRangeError(Number(cur));
    const current = Number(cur);
    const floor = this.lostAfter !== undefined ? this.lostAfter + 2 : 0;
    const epoch = Math.max(current, floor);
    const until = this.until(epoch);
    this.highest = current;
    if (this.lostAfter !== undefined && current >= floor) this.lostAfter = undefined;
    return { current, epoch, until, accepting: current >= floor };
  }
}

// ---------------------------------------------------------------------------------------------- sessions

/** Whether `s` is a session token: an opaque, non-empty string of visible ASCII. */
export function isSessionToken(s: string): boolean {
  return /^[\x21-\x7e]+$/.test(s);
}

/** The service's session tokens. */
export interface SessionStore {
  /** Issues a token covering every charged call at the origin until `expiresAt`. */
  issue(expiresAt: number): string | Promise<string>;
  /** Whether a token is known and unexpired at `now`. */
  valid(token: string, now: number): boolean | Promise<boolean>;
}

/** A charged call as the service sees it. */
export interface ChargedCall extends Omit<PaymentContext, "notes" | "prices"> {
  readonly notes: readonly string[];
  /**
   * The prices to quote; `null` when the service has no price — no epoch left to advertise ({@link EpochClock} threw
   * {@link EpochRangeError}; `epochs` is then `[]`).
   */
  readonly prices: PriceList | null;
  /** The `Sharenote-Session` token the call carries. */
  readonly session?: string;
  readonly sessions?: SessionStore;
  readonly now: number;
}

/** HTTP status of a service with no price: `503 Service Unavailable`, without `Sharenote-Price` (SNP-09 §Epochs). */
export const NO_PRICE_STATUS = 503;

/**
 * The answer to a charged call: serve (with a new session token, when one was bought), `402`, or `503` — the service
 * has no price, so the answer carries no `Sharenote-Price` and nothing is spent.
 */
export type CallAnswer =
  | { readonly status: 200; readonly session?: string; readonly payment?: PaymentResult }
  | { readonly status: 402; readonly error?: SharenoteError; readonly payment?: PaymentResult }
  | { readonly status: typeof NO_PRICE_STATUS };

/**
 * Answers a charged call (SNP-09 §Sessions, §Service checks): a valid token is served and its notes are ignored,
 * not spent; otherwise notes go through the service checks, and a successful payment buys a session when the
 * service sells them; with no notes, an expired or unknown token gets `session`, and no token gets the price.
 * Without a price (`prices` null, SNP-09 §Epochs), a call a valid token does not cover gets `503`, paid or not.
 * Throws a `RangeError` for a `session` that is not an integer from 1 to {@link MAX_SESSION}, and for a `keyed`
 * price with a `session` (P3F7-3: no usable price), whatever token the call carries.
 */
export async function answerCall(c: ChargedCall): Promise<CallAnswer> {
  const sessionTerms = c.prices?.service.session;
  if (sessionTerms !== undefined && !(Number.isInteger(sessionTerms) && sessionTerms >= 1 && sessionTerms <= MAX_SESSION))
    throw new RangeError(`session is an integer from 1 to ${MAX_SESSION}: ${sessionTerms}`);
  // P3F7-3: keyed with a session is no usable price, refused even for a call with a live token (a token never
  // replaces the caller proof)
  if (sessionTerms !== undefined && c.prices?.service.keyed) throw new RangeError("keyed and session together: no usable price");
  const sells = sessionTerms !== undefined || c.prices === null;
  if (c.session !== undefined && sells && c.sessions && isSessionToken(c.session) && (await c.sessions.valid(c.session, c.now)))
    return { status: 200 };
  if (c.prices === null) return { status: NO_PRICE_STATUS };
  if (c.notes.length === 0) return c.session !== undefined ? { status: 402, error: "session" } : { status: 402 };
  const payment = await checkPayment({ ...c, prices: c.prices });
  if (!payment.ok) return { status: 402, error: payment.error, payment };
  if (sessionTerms !== undefined && c.sessions) return { status: 200, session: await c.sessions.issue(c.now + sessionTerms), payment };
  return { status: 200, payment };
}

// ---------------------------------------------------------------------------------------------- MCP

/** A price as MCP's `data.prices` carries it: the §Price fields except `keyed` and `session`. */
export interface McpPrice {
  readonly g: string;
  readonly z: string;
  readonly epoch: number;
  readonly until: number;
  readonly period: number;
  readonly max: number;
  readonly size?: number;
}

/** The JSON-RPC error of an unpaid (or refused) MCP call. */
export interface McpPaymentError {
  readonly code: 402;
  readonly message: "Payment Required";
  readonly data: { readonly origin: string; readonly prices: readonly McpPrice[]; readonly error?: SharenoteError };
}

/** The MCP `402` error for a price list; each price carries `size` only when it is not the default 256. */
export function mcpPaymentError(origin: string, list: PriceList, error?: SharenoteError): McpPaymentError {
  const s = list.service;
  const prices = list.prices.map((p) => ({
    g: p.g,
    z: formatZBit(p.z),
    epoch: s.epoch,
    until: s.until,
    period: s.period,
    max: s.max,
    ...(sizeOf(s) !== MIN_SIZE ? { size: sizeOf(s) } : {}),
  }));
  return { code: 402, message: "Payment Required", data: { origin, prices, ...(error ? { error } : {}) } };
}

/** The JSON-RPC error of a service with no price (SNP-09 §Epochs): code and message, without `data`. */
export interface McpNoPriceError {
  readonly code: 503;
  readonly message: "Service Unavailable";
}

/** The MCP `503` error of a service with no price. */
export function mcpNoPriceError(): McpNoPriceError {
  return { code: 503, message: "Service Unavailable" };
}

/** A JSON-RPC error read from its text, numbers as written; `undefined` when the text is not a JSON object. */
function readMcpError(json: string): Record<string, unknown> | undefined {
  let e: unknown;
  try {
    e = parseJson(json, "tokens");
  } catch {
    return undefined;
  }
  return isJsonObject(e) ? e : undefined;
}

function isJsonObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof JsonNumber);
}

/** Whether `v` is the number token written exactly `digits` (SNP-09 §MCP: a code written otherwise is not it). */
const isCode = (v: unknown, digits: "402" | "503") => v instanceof JsonNumber && v.source === digits;

const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/**
 * Whether a JSON-RPC error, as its JSON text, is the `503` of a service with no price (by its code): the client does
 * not pay. The code counts only written `503` — not `503.0`, `5.03e2` or `"503"` (SNP-09 §MCP).
 */
export function isMcpNoPriceError(json: string): boolean {
  return isCode(readMcpError(json)?.code, "503");
}

/**
 * Reads an MCP `402` error, as its JSON text, back into a price list, through the same rules as the header. Its
 * numbers, `code` included, count only as JSON integers in digits — `7`, never `7.0`, `7e0` or `-0` — and go through
 * the header's number rule as written (SNP-09 §MCP). A price field absent, `null` or of another type, or a
 * `data.error` that is not a `Sharenote-Error` value, leaves no usable price; `keyed`, `session` and unknown keys are
 * ignored.
 */
export function parseMcpPaymentError(json: string): { origin: string; prices: PriceList; error?: SharenoteError } | undefined {
  const x = readMcpError(json);
  if (!x || !isCode(x.code, "402") || !isJsonObject(x.data)) return undefined;
  const d = x.data;
  if (typeof d.origin !== "string" || !Array.isArray(d.prices)) return undefined;
  const errors: readonly string[] = ["count", "size", "proof", "binding", "algorithm", "duplicate", "spent", "amount", "caller", "session"];
  if (has(d, "error") && !(typeof d.error === "string" && errors.includes(d.error))) return undefined;
  const acc: PriceAcc = { prices: [] };
  for (const p of d.prices as unknown[]) {
    if (!isJsonObject(p)) return undefined;
    const fields = new Map<string, string>();
    for (const k of ["g", "z", "epoch", "until", "period", "max", "size"]) {
      if (!has(p, k)) continue;
      const v = p[k];
      if (k === "g" || k === "z" ? typeof v !== "string" : !(v instanceof JsonNumber)) return undefined;
      fields.set(k, typeof v === "string" ? v : (v as JsonNumber).source); // the token as written
    }
    if (addPrice(acc, fields)) return undefined;
  }
  const r = endPrices(acc);
  if (!r.ok) return undefined;
  return { origin: d.origin, prices: r.value, ...(has(d, "error") ? { error: d.error as SharenoteError } : {}) };
}

/** The `params._meta` of an MCP retry carrying notes. */
export function mcpPaymentMeta(records: readonly Uint8Array[]): { sharenote: string[] } {
  return { sharenote: records.map(toHex) };
}

/** The notes of an MCP call, from `params._meta.sharenote`; `undefined` when absent or not an array of strings. */
export function mcpPaymentNotes(params: unknown): string[] | undefined {
  const s = (params as { _meta?: { sharenote?: unknown } } | undefined)?._meta?.sharenote;
  return Array.isArray(s) && s.every((x) => typeof x === "string") ? [...s] : undefined;
}

/**
 * The origin a stdio MCP client binds notes to (SNP-09 §MCP): the one in its own configuration, never one the
 * server reports. Without a configured origin, or when the server reports another, it must not pay.
 */
export function mcpPayOrigin(configured: string | undefined, reported: string): { ok: true; origin: string } | { ok: false; reason: "no-origin" | "mismatch" } {
  if (configured === undefined) return { ok: false, reason: "no-origin" };
  const origin = serializeOrigin(configured);
  return origin === reported ? { ok: true, origin } : { ok: false, reason: "mismatch" };
}

