/**
 * SNP-03 Announcement: the provider (`kind:31724`), NSP (`kind:31725`) and pay (`kind:31726`) announcements —
 * build, parse and validate — their addresses, the queries that find them, their expiration, and the NIP-09
 * deletions that withdraw them. An NSP announcement's content is NspTerms in protojson ({@link parseNsp}, read by
 * scope; {@link usable}, {@link autoAccept}).
 *
 * @module
 */
import { isDecimal, isLowerHexOf, parseNumber } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, isWssUrl, tagsNamed, verifyEvent } from "../nostr.js";
import { type Filter, type Registry, type ZBit, formatZBit, parseZBit } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import { bech32Decode } from "../bech32.js";
import { endsInNumber, isHostUrl } from "../hostrule.js";
import { type Nsp, parseNsp } from "./nsp.js";


export * from "./nsp.js";
export * from "./publicaddr.js";
export * from "./payer.js";

/** Provider announcement kind (SNP-06). */
export const KIND_PROVIDER = 31724;
/** NSP announcement kind (SNP-07). */
export const KIND_NSP = 31725;
/** Pay announcement kind. */
export const KIND_PAY = 31726;
/** The `d` of a pay announcement for any payment over Lightning. */
export const LIGHTNING = "lightning";
/** How far ahead of its receipt an order's `expiration` may be when a provider announces no `horizon`, seconds. */
export const DEFAULT_HORIZON = 86_400;

/** Why an announcement is invalid: the tag (or property) at fault. */
export type AnnouncementFailure =
  | "signature"
  | "kind"
  | "d"
  | "url"
  | "g"
  | "max"
  | "horizon"
  | "price"
  | "content"
  | "nsp-tags"
  | "groups"
  | "payment"
  | "pay"
  | "min"
  | "relay"
  | "expiration"
  | "created-at-range";

/** A parse result. */
export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: AnnouncementFailure };

/** The most `relay` tags a pay announcement may carry; an SNP-04 offer and an SNP-06 order are bounded the same. */
export const MAX_RELAYS = 8;

/**
 * Whether a relay list is within the bound of a pay announcement's (and an SNP-04 offer's or SNP-06 order's) `relay`
 * tags: at most {@link MAX_RELAYS}, each a `wss://` URL. An event whose list is not is invalid: refuse it, never
 * truncate the list.
 */
export function validRelays(relays: readonly string[]): boolean {
  return relays.length <= MAX_RELAYS && relays.every(isWssUrl);
}

/** A relay list {@link checkRelays} refuses: `reason` is `"relay"`, the message says why. */
export class RelayListError extends TypeError {
  readonly reason = "relay" as const;
  constructor(message: string) {
    super(`snp03: ${message}`);
    this.name = "RelayListError";
  }
}

/**
 * Checks a relay list as the `relay` tags of a pay announcement (and of an SNP-04 offer or an SNP-06 order) are
 * bounded: at most {@link MAX_RELAYS}, each a `wss://` URL. Throws {@link RelayListError} saying why — too many, or
 * which relay is not a `wss://` URL. An event whose list breaks it is not valid: refuse it, never truncate the list.
 * {@link validRelays} is the same check as a yes or no.
 */
export function checkRelays(relays: readonly string[]): void {
  if (relays.length > MAX_RELAYS) throw new RelayListError(`${relays.length} relay tags, at most ${MAX_RELAYS}`);
  for (const r of relays) if (!isWssUrl(r)) throw new RelayListError(`relay ${JSON.stringify(r)} is not a wss:// URL`);
}

/** Whether `s` names a chain as a Pay announcement does: its genesis block id, 64 lowercase hex characters. An NSP announcement names chains by registry ChainId instead (`types.isChainId`). */
export function isGenesisId(s: string): boolean {
  return isLowerHexOf(s, 32);
}

/** The longest Lightning address accepted, in bytes. */
export const MAX_LIGHTNING_ADDRESS = 320;

/**
 * Whether `s` is a LUD-16 Lightning address `<name>@<domain>`: name one or more of `a-z 0-9 - _ . +`, domain a
 * lowercase DNS name ({@link isDomain}), the whole at most {@link MAX_LIGHTNING_ADDRESS} bytes.
 */
export function isLightningAddress(s: string): boolean {
  if (new TextEncoder().encode(s).length > MAX_LIGHTNING_ADDRESS) return false;
  const at = s.indexOf("@");
  if (at <= 0) return false;
  return /^[a-z0-9\-_.+]+$/.test(s.slice(0, at)) && isDomain(s.slice(at + 1));
}

/**
 * Whether `s` is a lowercase DNS name of at least two dot-joined labels, each 1 to 63 bytes of letters, digits and
 * inner hyphens, the whole at most 253 bytes, whose last label is neither all digits nor `0x` and hex digits (SNP-04
 * §Username, P3F4-6): a NIP-05 or Lightning-address domain is a name, never an IP address — not a dotted quad, and not
 * one of the shorthand forms a WHATWG URL parser or inet_aton reads as one (`0x7f.1`, `example.123`), which a reader
 * would dial as an internal address. Internationalized names are given in their A-label (xn--) form.
 */
export function isDomain(s: string): boolean {
  if (s.length === 0 || s.length > 253 || endsInNumber(s)) return false;
  const labels = s.split(".");
  return labels.length >= 2 && labels.every((l) => /^[a-z0-9-]{1,63}$/.test(l) && !l.startsWith("-") && !l.endsWith("-"));
}

/** The address of an addressable event: `<kind>:<pubkey>:<d>`. */
export function address(e: { kind: number; pubkey: string; tags: Tag[] }): string {
  const d = tagsNamed(e.tags, "d");
  if (d.length !== 1) throw new TypeError("an addressable event has exactly one d tag");
  return `${e.kind}:${e.pubkey}:${d[0]![0]}`;
}

/** The largest `expiration` an announcement may carry: 2^53 − 1. */
export const MAX_EXPIRATION = Number.MAX_SAFE_INTEGER;

/**
 * The announcement's optional NIP-40 `expiration` (SNP-03 §Common rules): `undefined` when it has none; refused when
 * it has more than one, or one that is not a decimal without leading zeros of at most 2^53 − 1. From that second on
 * the announcement is expired.
 */
export function announcementExpiration(e: { tags: Tag[] }): Parsed<number | undefined> {
  const t = tagsNamed(e.tags, "expiration");
  if (t.length === 0) return { ok: true, value: undefined };
  const v = t[0]![0];
  if (t.length > 1 || v === undefined || !isDecimal(v) || v.length > 16 || Number(v) > MAX_EXPIRATION) return { ok: false, reason: "expiration" };
  return { ok: true, value: Number(v) };
}

/** Whether an announcement with this `expiration` (`undefined`: none) is expired at `now`, Unix seconds. */
export function isExpired(a: { readonly expiration?: number | undefined }, now: number): boolean {
  return a.expiration !== undefined && now >= a.expiration;
}

/** Appends the `expiration` tag, when there is one. */
function withExpiration(tags: Tag[], expiration: number | undefined): Tag[] {
  return expiration === undefined ? tags : [...tags, ["expiration", String(expiration)]];
}

// ---------------------------------------------------------------------------------------------- provider

/** A provider's price: `amount` of `unit` buys one note of `zbit` in `algorithm`. */
export interface Price {
  readonly amount: bigint;
  readonly unit: string;
  readonly algorithm: string;
  readonly zbit: ZBit;
}

/**
 * The content of a provider announcement. It has no URL: the provider is reached at its author's NIP-17
 * `kind:10050` inbox relays, where SNP-06 orders go as gift wraps.
 */
export interface Provider {
  readonly d: string;
  /** Each algorithm with the largest Z-bit mined in it. */
  readonly algorithms: readonly { readonly algorithm: string; readonly max: ZBit }[];
  /** The most notes in one order. */
  readonly max: number;
  /** How far ahead of its receipt an order's `expiration` may be, seconds; absent ⇒ {@link DEFAULT_HORIZON}. */
  readonly horizon?: number;
  readonly prices: readonly Price[];
  /** The `payment` tags in order of preference: where orders are paid (absent ⇒ none). */
  readonly payment?: readonly ProviderPayment[];
  readonly content: string;
  /** When the announcement expires, Unix seconds; absent ⇒ never. */
  readonly expiration?: number;
}

/** The zap case of a payment method. */
export const PAYMENT_ZAP = "zap";

/**
 * A provider's `payment` tag: the tag form of an NSP's PaymentMethod. v1 knows `zap`, with `address` a Lightning
 * address and `relays` the wss:// relays its receipts go to. A tag of another case is kept with `rest` its remaining
 * elements, and a payer skips it.
 */
export interface ProviderPayment {
  readonly case: string;
  readonly address?: string;
  readonly relays?: readonly string[];
  readonly rest?: readonly string[];
}

/** The first payment entry whose case the payer knows (v1: zap): where an order is paid; `undefined` ⇒ the provider key's lightning Pay announcement. */
export function providerZap(p: Pick<Provider, "payment">): ProviderPayment | undefined {
  return p.payment?.find((x) => x.case === PAYMENT_ZAP);
}

function parsePayment(t: string[]): ProviderPayment | undefined {
  const [c, ...rest] = t;
  if (!c) return undefined;
  if (c !== PAYMENT_ZAP) return { case: c, rest };
  const [address, ...relays] = rest;
  if (address === undefined || !isLightningAddress(address) || !validRelays(relays)) return undefined;
  return { case: PAYMENT_ZAP, address, relays };
}

/** A parsed, signed provider announcement. */
export interface ProviderAnnouncement extends Provider {
  readonly event: NostrEvent;
}

/** The unsigned provider announcement. Throws when the content would not validate. */
export function providerTemplate(p: Provider, createdAt: number): EventTemplate {
  const tags: Tag[] = [
    ["d", p.d],
    ...p.algorithms.map((a) => ["g", a.algorithm, formatZBit(a.max)]),
    ["max", String(p.max)],
    ...(p.horizon === undefined ? [] : [["horizon", String(p.horizon)]]),
    ...p.prices.map((x) => ["price", x.amount.toString(), x.unit, x.algorithm, formatZBit(x.zbit)]),
    ...(p.payment ?? []).map((x) => (x.case === PAYMENT_ZAP ? ["payment", x.case, x.address!, ...(x.relays ?? [])] : ["payment", x.case, ...(x.rest ?? [])])),
  ];
  const t = { kind: KIND_PROVIDER, created_at: createdAt, tags: withExpiration(tags, p.expiration), content: p.content };
  const r = readProvider(t, REGISTRY);
  if (!r.ok) throw new TypeError(`invalid provider announcement: ${r.reason}`);
  return t;
}

/**
 * Validates a signed provider announcement (SNP-03 §Provider). One with a `url` tag is refused (`url`): it announces
 * an HTTP transport SNP-06 no longer has.
 */
export function parseProvider(e: unknown, reg: Registry = REGISTRY): Parsed<ProviderAnnouncement> {
  if (createdAtOutOfRange(e)) return { ok: false, reason: "created-at-range" };
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  const r = readProvider(e, reg);
  return r.ok ? { ok: true, value: { ...r.value, event: e } } : r;
}

function readProvider(e: EventTemplate, reg: Registry): Parsed<Provider> {
  if (e.kind !== KIND_PROVIDER) return { ok: false, reason: "kind" };
  const d = one(e.tags, "d");
  if (d === undefined) return { ok: false, reason: "d" };
  const exp = announcementExpiration(e);
  if (!exp.ok) return exp;
  if (tagsNamed(e.tags, "url").length > 0) return { ok: false, reason: "url" };
  const gs = tagsNamed(e.tags, "g");
  const algorithms: { algorithm: string; max: ZBit }[] = [];
  for (const g of gs) {
    const max = parseZBit(g[1] ?? "");
    if (!reg.has(g[0] ?? "") || !max || algorithms.some((a) => a.algorithm === g[0])) return { ok: false, reason: "g" };
    algorithms.push({ algorithm: g[0]!, max });
  }
  if (algorithms.length === 0) return { ok: false, reason: "g" };
  const max = parseNumber(one(e.tags, "max"), 1); // exactly one, 1 to 2^53 − 1
  if (max === undefined) return { ok: false, reason: "max" };
  const hs = tagsNamed(e.tags, "horizon");
  const horizon = hs.length === 1 ? parseNumber(hs[0]![0], 1) : undefined;
  if (hs.length > 1 || (hs.length === 1 && horizon === undefined)) return { ok: false, reason: "horizon" };
  const prices: Price[] = [];
  for (const p of tagsNamed(e.tags, "price")) {
    const [amount, unit, algorithm, z] = p;
    const zbit = parseZBit(z ?? "");
    if (amount === undefined || !isDecimal(amount) || !unit || !algorithm || !reg.has(algorithm) || !zbit) return { ok: false, reason: "price" };
    // at most one per algorithm, and only for an algorithm a g tag lists
    if (prices.some((x) => x.algorithm === algorithm) || !algorithms.some((a) => a.algorithm === algorithm)) return { ok: false, reason: "price" };
    prices.push({ amount: BigInt(amount), unit, algorithm, zbit });
  }
  const payment: ProviderPayment[] = [];
  for (const t of tagsNamed(e.tags, "payment")) {
    const pm = parsePayment(t);
    if (!pm) return { ok: false, reason: "payment" };
    payment.push(pm);
  }
  return {
    ok: true,
    value: {
      d, algorithms, max, ...(horizon === undefined ? {} : { horizon }), prices, ...(payment.length ? { payment } : {}), content: e.content, ...expirationOf(exp.value),
    },
  };
}

/** The query for providers mining `algorithm`. */
export function providersFilter(algorithm: string): Filter {
  return { kinds: [KIND_PROVIDER], "#g": [algorithm] };
}

// ---------------------------------------------------------------------------------------------- NSP (see nsp.ts)

/** The query for NSPs serving a chain (a registry chain id). */
export function nspsFilter(chain: string): Filter {
  return { kinds: [KIND_NSP], "#c": [chain] };
}

// ---------------------------------------------------------------------------------------------- pay

/** A payment destination. */
export interface Destination {
  /**
   * v1: `lightning` (a Lightning address or LNURL); a tag of another method is kept and skipped by payers. Methods are
   * compared byte for byte: `LIGHTNING` is another method (P3R6-PAR-06).
   */
  readonly method: string;
  readonly destination: string;
}

/** The content of a pay announcement. */
export interface Pay {
  /** A chain genesis id, or `lightning`. */
  readonly d: string;
  /** Destinations, preferred first. */
  readonly pay: readonly Destination[];
  readonly min?: { readonly amount: bigint; readonly unit: string };
  readonly relays: readonly string[];
  /** A description for people; absent ⇒ empty. */
  readonly content?: string;
  /** When the announcement expires, Unix seconds; absent ⇒ never. */
  readonly expiration?: number;
}

/** A parsed, signed pay announcement; `pubkey` is the payee. */
export interface PayAnnouncement extends Pay {
  /** The event's `content`: a description, or empty. */
  readonly content: string;
  readonly event: NostrEvent;
}

/** The unsigned pay announcement. Throws when the content would not validate. */
export function payTemplate(p: Pay, createdAt: number): EventTemplate {
  const tags: Tag[] = [["d", p.d], ...p.pay.map((x) => ["pay", x.method, x.destination])];
  if (p.min) tags.push(["min", p.min.amount.toString(), p.min.unit]);
  for (const r of p.relays) tags.push(["relay", r]);
  const t = { kind: KIND_PAY, created_at: createdAt, tags: withExpiration(tags, p.expiration), content: p.content ?? "" };
  const r = readPay(t);
  if (!r.ok) throw new TypeError(`invalid pay announcement: ${r.reason}`);
  return t;
}

/** Validates a signed pay announcement (SNP-03 §Pay). */
export function parsePay(e: unknown): Parsed<PayAnnouncement> {
  if (createdAtOutOfRange(e)) return { ok: false, reason: "created-at-range" };
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  const r = readPay(e);
  return r.ok ? { ok: true, value: { ...r.value, event: e } } : r;
}

/**
 * The longest element a pay tag carries after its method, in bytes, under any method (SNP-03 §Pay, P3F7-1): the LNURL
 * bound. It is checked before the secret rule, so reading a tag costs at most a few passes over 2048 bytes.
 */
export const MAX_PAY_DESTINATION = 2048;

/**
 * Whether a destination carries a secret and must never be announced (SNP-03 §Pay): one starting with a
 * `nostr+walletconnect:` URI scheme, or containing `secret=` anywhere, in any case — also once its `%HH` escapes are
 * decoded (P3R6-ATT-04: a server decodes `%73ecret=` as `secret=`). The escapes are decoded once (P3F7-1): a
 * destination still holding a `%HH` escape after that (a double escape such as `%2573`) is never a real destination
 * and counts as one carrying a secret.
 */
export function isSecretDestination(s: string): boolean {
  const raw = new TextEncoder().encode(s);
  const dec = percentDecodedOnce(raw);
  if (dec === undefined) return true;
  return [raw, dec].some((b) => {
    const l = asciiLower(b);
    return l.startsWith("nostr+walletconnect:") || l.includes("secret=");
  });
}

/** The bytes as a string of one char per byte, A–Z lowered (a byte past 0x7F never lowers to ASCII). */
function asciiLower(b: Uint8Array): string {
  let out = "";
  for (const c of b) out += String.fromCharCode(c >= 0x41 && c <= 0x5a ? c + 0x20 : c);
  return out;
}

const unhex = (c: number) => (c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x61 && c <= 0x66 ? c - 0x57 : c >= 0x41 && c <= 0x46 ? c - 0x37 : -1);

/** Whether `b` holds a `%HH` escape at `i`. */
const isEscape = (b: Uint8Array, i: number) => b[i] === 0x25 && i + 2 < b.length && unhex(b[i + 1]!) >= 0 && unhex(b[i + 2]!) >= 0;

/**
 * Every `%HH` escape of `b` replaced by its byte, in one pass (P3F7-1); anything else is kept. `undefined` when the
 * result still holds a `%HH` escape.
 */
function percentDecodedOnce(b: Uint8Array): Uint8Array | undefined {
  if (!b.includes(0x25)) return b;
  const out = new Uint8Array(b.length);
  let n = 0;
  for (let i = 0; i < b.length; i++) {
    if (isEscape(b, i)) {
      out[n++] = (unhex(b[i + 1]!) << 4) | unhex(b[i + 2]!);
      i += 2;
      continue;
    }
    out[n++] = b[i]!;
  }
  const dec = out.subarray(0, n);
  for (let i = 0; i < dec.length; i++) if (isEscape(dec, i)) return undefined;
  return dec;
}

/** The longest LNURL a Pay announcement's lightning destination may be, in characters. */
export const MAX_LNURL = 2048;

/**
 * Reads a LUD-01 LNURL: bech32 (not mixed case, a valid bech32 checksum, at most {@link MAX_LNURL} characters, no
 * 90-character cap) with the human-readable part `lnurl`, whose data is the URL's bytes, all ASCII (P3R6-PAR-04: a
 * byte past 0x7F is no URL any reader takes alike). `undefined` for anything else.
 */
export function decodeLnurl(s: string): string | undefined {
  const r = bech32Decode(s, MAX_LNURL);
  if (!r || r.hrp !== "lnurl" || r.data.some((c) => c >= 0x80)) return undefined;
  return String.fromCharCode(...r.data);
}

/**
 * Whether `s` is a Lightning destination a pay announcement may carry (SNP-03 §Pay, P3F5-10, P3F6-2): a Lightning
 * address ({@link isLightningAddress}: its domain a DNS name, never an IP address), or an LNURL ({@link decodeLnurl})
 * whose URL is `https://`, a host under the same rule — a DNS name ({@link isDomain}), never an IP literal or a single
 * label such as `localhost` — with an optional port, then nothing, a path, or a path and a `?` query: no user info,
 * fragment, whitespace, non-ASCII character or `secret=` (also behind `%HH` escapes). Anything else — a wallet
 * connection string, a BOLT12 offer or an LUD-17 `lnurlp://` URL above all — makes the whole announcement not valid:
 * a new destination form comes under a new method name, never under `lightning`. What a name resolves to is checked
 * when dialling: a payer MUST dial only addresses {@link publicAddr} allows.
 */
export function isLightningDestination(s: string): boolean {
  if (isLightningAddress(s)) return true;
  const u = decodeLnurl(s);
  return u !== undefined && isHostUrl(u, "https", false, true) && isDomain(lnurlHost(u)) && !isSecretDestination(u);
}

/** The host of an https URL {@link isHostUrl} accepted: the authority up to the path or query, its port cut. */
function lnurlHost(u: string): string {
  let a = u.slice("https://".length);
  const i = a.search(/[/?]/);
  if (i >= 0) a = a.slice(0, i);
  if (a.startsWith("[")) return a; // an IPv6 literal: never a DNS name
  const c = a.indexOf(":");
  return c < 0 ? a : a.slice(0, c);
}

function readPay(e: EventTemplate): Parsed<Pay & { content: string }> {
  if (e.kind !== KIND_PAY) return { ok: false, reason: "kind" };
  const d = one(e.tags, "d");
  if (d === undefined || (d !== LIGHTNING && !isGenesisId(d))) return { ok: false, reason: "d" };
  const exp = announcementExpiration(e);
  if (!exp.ok) return exp;
  const pay: Destination[] = [];
  const pays = tagsNamed(e.tags, "pay");
  const enc = new TextEncoder();
  for (const t of pays) {
    // whatever the method: every element after it bounded (checked first, before any decoding), then no secret (an
    // announcement is public; P3F7-1)
    for (const el of t.slice(1)) {
      // UTF-8 never takes fewer bytes than UTF-16 code units: a longer string is refused without encoding it
      if (el.length > MAX_PAY_DESTINATION || enc.encode(el).length > MAX_PAY_DESTINATION) return { ok: false, reason: "pay" };
      if (isSecretDestination(el)) return { ok: false, reason: "pay" };
    }
    const [method, destination] = t;
    if (method !== LIGHTNING) {
      // another method: skipped whatever its other elements (P3R7-EXT-01), kept when it names a destination
      if (method && destination) pay.push({ method, destination });
      continue;
    }
    if (destination === undefined || !isLightningDestination(destination)) return { ok: false, reason: "pay" }; // P3F5-10
    pay.push({ method, destination });
  }
  if (pays.length === 0) return { ok: false, reason: "pay" };
  const mins = tagsNamed(e.tags, "min");
  if (mins.length > 1) return { ok: false, reason: "min" };
  let min: Pay["min"];
  if (mins.length === 1) {
    const [amount, unit] = mins[0]!;
    if (amount === undefined || !isDecimal(amount) || !unit) return { ok: false, reason: "min" };
    min = { amount: BigInt(amount), unit };
  }
  const relays = tagsNamed(e.tags, "relay").map((r) => r[0] ?? "");
  if (!validRelays(relays)) return { ok: false, reason: "relay" };
  return { ok: true, value: { d, pay, ...(min ? { min } : {}), relays, content: e.content, ...expirationOf(exp.value) } };
}

/** The first lightning destination: where a payer pays by this announcement; `undefined` ⇒ it pays nothing. */
export function lightningDestination(p: Pick<Pay, "pay">): Destination | undefined {
  return p.pay.find((x) => x.method === LIGHTNING);
}

/** The first destination whose method the payer supports, or `undefined`. */
export function chooseDestination(p: Pay, supported: Iterable<string>): Destination | undefined {
  const s = new Set(supported);
  return p.pay.find((x) => s.has(x.method));
}

/** The query for where to pay `identity` for work on `chain`, and over Lightning (SNP-03 §Pay). */
export function payFilter(identity: string, chain: string): Filter {
  return { kinds: [KIND_PAY], authors: [identity], "#d": [chain, LIGHTNING] };
}

/** What a payer does with a payment to a pay announcement, by its `min` (SNP-03 §Pay): `pay` it, `carry` it over to
 * the next payment (below `min`), or `none` — `min` is in a unit it cannot compare, and it does not pay by it. */
export type Due = "pay" | "carry" | "none";

const MSAT_PER: Readonly<Record<string, bigint>> = { sat: 1000n, msat: 1n };

/**
 * Compares a payment of `amount` in `unit` with `p`'s `min` (SNP-03 §Pay): only in the same unit, or between `sat`
 * and `msat` (1 sat = 1000 msat); any other unit is `none`. Units are compared exactly (`SAT` is not `sat`). A
 * zero or negative amount is nothing to pay: `none` (a zap's amount is positive).
 */
export function minDue(p: Pay, amount: bigint, unit: string): Due {
  if (amount <= 0n) return "none";
  if (!p.min) return "pay";
  let [m, a] = [p.min.amount, amount];
  if (p.min.unit !== unit) {
    const mu = Object.hasOwn(MSAT_PER, p.min.unit) ? MSAT_PER[p.min.unit] : undefined;
    const au = Object.hasOwn(MSAT_PER, unit) ? MSAT_PER[unit] : undefined;
    if (mu === undefined || au === undefined) return "none";
    [m, a] = [m * mu, a * au];
  }
  return a < m ? "carry" : "pay";
}

// ---------------------------------------------------------------------------------------------- versions

/** A parsed announcement of any of the three kinds. */
export type Announcement = ProviderAnnouncement | Nsp | PayAnnouncement;

/** Validates a signed announcement by its kind: {@link parseProvider}, {@link parseNsp} or {@link parsePay}. */
export function parseAnnouncement(e: unknown, reg: Registry = REGISTRY): Parsed<Announcement> {
  const kind = (e as { kind?: unknown } | null)?.kind;
  if (kind === KIND_PROVIDER) return parseProvider(e, reg);
  if (kind === KIND_NSP) return parseNsp(e);
  if (kind === KIND_PAY) return parsePay(e);
  return { ok: false, reason: "kind" };
}

/**
 * Whether `e` is a version of the announcement at `addr` (SNP-03 §Common rules): an event of its kind, by its
 * author, whose first `d` value is its `d` (empty without one, as NIP-01), with a valid id and signature. Any other
 * event — a forged one above all — is no version: it can neither replace nor void the announcement.
 */
export function isVersion(e: unknown, addr: string): e is NostrEvent {
  if (!verifyEvent(e)) return false;
  const d = e.tags.find((t) => t[0] === "d")?.[1] ?? "";
  return `${e.kind}:${e.pubkey}:${d}` === addr;
}

/**
 * The version that is the announcement at `addr`: of the versions among `events` ({@link isVersion}), the one with
 * the greatest `created_at`, then the lowest id; `undefined` when there is none. It is the announcement whether or
 * not it is valid: see {@link currentAnnouncement}.
 */
export function newestVersion(events: Iterable<NostrEvent>, addr: string): NostrEvent | undefined {
  let best: NostrEvent | undefined;
  for (const e of events) {
    if (!isVersion(e, addr)) continue;
    if (!best || e.created_at > best.created_at || (e.created_at === best.created_at && e.id < best.id)) best = e;
  }
  return best;
}

/**
 * The announcement at `addr`: its {@link newestVersion} parsed, `undefined` when `events` hold no version. When the
 * newest version breaks a rule of its kind the result is not ok: the address has no valid announcement, and no
 * older version is used in its place. Withdrawal and expiration are separate checks ({@link isLive}).
 */
export function currentAnnouncement(events: Iterable<NostrEvent>, addr: string, reg: Registry = REGISTRY): Parsed<Announcement> | undefined {
  const e = newestVersion(events, addr);
  return e === undefined ? undefined : parseAnnouncement(e, reg);
}

/**
 * Of an identity's pay announcement events, the one a payer uses (SNP-03 §Pay): for work on a chain, that chain's
 * announcement first, then the `lightning` one; for anything not tied to a chain (`chain` undefined), the
 * `lightning` one. Each is the address's {@link currentAnnouncement}: events by another key or forged are no
 * version, and an address whose newest version is invalid has none (no older version stands in).
 */
export function selectPayAnnouncement(identity: string, events: Iterable<NostrEvent>, chain?: string): PayAnnouncement | undefined {
  const all = [...events];
  for (const d of chain !== undefined ? [chain, LIGHTNING] : [LIGHTNING]) {
    const cur = currentAnnouncement(all, `${KIND_PAY}:${identity}:${d}`);
    if (cur?.ok) return cur.value as PayAnnouncement;
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------- withdrawal

/** The NIP-09 deletion request kind. */
export const KIND_DELETION = 5;

/** Whether `kind` is one of the SNP-03 announcement kinds. */
export function isAnnouncementKind(kind: number): boolean {
  return kind === KIND_PROVIDER || kind === KIND_NSP || kind === KIND_PAY;
}

/** A withdrawal (SNP-03 §Withdrawal): the announcement addresses of `pubkey` it withdraws. */
export interface Withdrawal {
  /** The author: only its own announcements can be withdrawn. */
  readonly pubkey: string;
  /** Addresses `<kind>:<pubkey>:<d>` of announcements of `pubkey`. */
  readonly addresses: readonly string[];
  /** A reason; absent ⇒ empty. */
  readonly content?: string;
}

/** A parsed, signed withdrawal: a `kind:5` deletion. */
export interface WithdrawalEvent extends Withdrawal {
  readonly content: string;
  readonly created_at: number;
  readonly event: NostrEvent;
}

/** Whether `a` is the address of an announcement of `pubkey`, `<kind>:<pubkey>:<d>` (`d` may hold colons). */
function isOwnAnnouncementAddress(a: string, pubkey: string): boolean {
  const i = a.indexOf(":");
  const j = a.indexOf(":", i + 1);
  if (i < 0 || j < 0) return false;
  const kind = a.slice(0, i);
  return isDecimal(kind) && isAnnouncementKind(Number(kind)) && a.slice(i + 1, j) === pubkey;
}

/**
 * The unsigned deletion withdrawing `w.addresses`: an `a` tag per address, then a `k` tag per kind they name (NIP-09).
 * Sign it with `w.pubkey`'s key. Throws when there is no address, or one is not an announcement of `w.pubkey`.
 */
export function withdrawalTemplate(w: Withdrawal, createdAt: number): EventTemplate {
  if (w.addresses.length === 0 || !w.addresses.every((a) => isOwnAnnouncementAddress(a, w.pubkey)))
    throw new TypeError("a withdrawal names announcements of its own key");
  const kinds = [...new Set(w.addresses.map((a) => a.slice(0, a.indexOf(":"))))];
  const tags: Tag[] = [...w.addresses.map((a) => ["a", a]), ...kinds.map((k) => ["k", k])];
  return { kind: KIND_DELETION, created_at: createdAt, tags, content: w.content ?? "" };
}

/**
 * Reads a signed `kind:5` event as a withdrawal. Its `addresses` are those of its `a` tags that name an announcement
 * of its own key, deduplicated, in order; any other tag, and an `a` tag naming anything else, withdraws nothing (so
 * `addresses` may be empty).
 */
export function parseWithdrawal(e: unknown): Parsed<WithdrawalEvent> {
  if (createdAtOutOfRange(e)) return { ok: false, reason: "created-at-range" };
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  if (e.kind !== KIND_DELETION) return { ok: false, reason: "kind" };
  const addresses: string[] = [];
  for (const [a] of tagsNamed(e.tags, "a"))
    if (a !== undefined && isOwnAnnouncementAddress(a, e.pubkey) && !addresses.includes(a)) addresses.push(a);
  return { ok: true, value: { pubkey: e.pubkey, addresses, content: e.content, created_at: e.created_at, event: e } };
}

/** Whether `w` withdraws the version of `addr` created at `createdAt`: it names `addr`, at or after that version. */
export function withdraws(w: WithdrawalEvent, addr: string, createdAt: number): boolean {
  return createdAt <= w.created_at && w.addresses.includes(addr);
}

/**
 * Whether any of `deletions` withdraws the announcement `e` (SNP-03 §Withdrawal). A deletion that is not a validly
 * signed `kind:5` event is ignored.
 */
export function isWithdrawn(e: NostrEvent, deletions: Iterable<unknown>): boolean {
  const addr = address(e);
  for (const d of deletions) {
    const w = parseWithdrawal(d);
    if (w.ok && withdraws(w.value, addr, e.created_at)) return true;
  }
  return false;
}

/**
 * Whether a client still lists the announcement `e` at `now`: neither withdrawn by any of `deletions` nor expired. An
 * announcement with a malformed `expiration` is broken, so not live; the rest of `e` is not checked (parse it first).
 */
export function isLive(e: NostrEvent, deletions: Iterable<unknown>, now: number): boolean {
  const exp = announcementExpiration(e);
  return exp.ok && !isExpired({ expiration: exp.value }, now) && !isWithdrawn(e, deletions);
}

/** `{ expiration }` when there is one, else nothing (optional properties stay absent). */
function expirationOf(expiration: number | undefined): { expiration?: number } {
  return expiration === undefined ? {} : { expiration };
}

/** The value of the only tag named `name`; `undefined` when absent, repeated or empty-valued. */
function one(tags: Tag[], name: string): string | undefined {
  const t = tagsNamed(tags, name);
  return t.length === 1 && t[0]![0] !== undefined && t[0]![0] !== "" ? t[0]![0] : undefined;
}

