/**
 * SNP-03 Announcement: the provider (`kind:31724`), NSP (`kind:31725`) and pay (`kind:31726`) announcements —
 * build, parse and validate — their addresses, and the queries that find them.
 *
 * @module
 */
import { isDecimal, isLowerHexOf, isPositiveDecimal } from "../bytes.js";
import { type EventTemplate, type NostrEvent, type Tag, isHttpsUrl, isWssUrl, tagsNamed, verifyEvent } from "../nostr.js";
import { type Filter, type Registry, type ZBit, formatZBit, parseZBit } from "../snp01/index.js";
import { REGISTRY, isAuxAlgorithm } from "../snp02/index.js";

/** Provider announcement kind (SNP-06). */
export const KIND_PROVIDER = 31724;
/** NSP announcement kind (SNP-07). */
export const KIND_NSP = 31725;
/** Pay announcement kind. */
export const KIND_PAY = 31726;
/** The `d` of a pay announcement for any payment over Lightning. */
export const LIGHTNING = "lightning";
/** Parts per million: the largest NSP `fee`. */
export const PPM = 1_000_000;

/** Why an announcement is invalid: the tag (or property) at fault. */
export type AnnouncementFailure =
  | "signature"
  | "kind"
  | "d"
  | "url"
  | "g"
  | "max"
  | "price"
  | "c"
  | "fee"
  | "pay"
  | "min"
  | "relay";

/** A parse result. */
export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: AnnouncementFailure };

/** Whether `s` names a chain: its genesis block id, 64 lowercase hex characters. */
export function isChainId(s: string): boolean {
  return isLowerHexOf(s, 32);
}

/** The address of an addressable event: `<kind>:<pubkey>:<d>`. */
export function address(e: { kind: number; pubkey: string; tags: Tag[] }): string {
  const d = tagsNamed(e.tags, "d");
  if (d.length !== 1) throw new TypeError("an addressable event has exactly one d tag");
  return `${e.kind}:${e.pubkey}:${d[0]![0]}`;
}

// ---------------------------------------------------------------------------------------------- provider

/** A provider's price: `amount` of `unit` buys one note of `zbit` in `algorithm`. */
export interface Price {
  readonly amount: bigint;
  readonly unit: string;
  readonly algorithm: string;
  readonly zbit: ZBit;
}

/** The content of a provider announcement. */
export interface Provider {
  readonly d: string;
  readonly url: string;
  /** Each algorithm with the largest Z-bit mined in it. */
  readonly algorithms: readonly { readonly algorithm: string; readonly max: ZBit }[];
  /** The most notes in one order. */
  readonly max: number;
  readonly prices: readonly Price[];
  readonly content: string;
}

/** A parsed, signed provider announcement. */
export interface ProviderAnnouncement extends Provider {
  readonly event: NostrEvent;
}

/** The unsigned provider announcement. Throws when the content would not validate. */
export function providerTemplate(p: Provider, createdAt: number): EventTemplate {
  const tags: Tag[] = [
    ["d", p.d],
    ["url", p.url],
    ...p.algorithms.map((a) => ["g", a.algorithm, formatZBit(a.max)]),
    ["max", String(p.max)],
    ...p.prices.map((x) => ["price", x.amount.toString(), x.unit, x.algorithm, formatZBit(x.zbit)]),
  ];
  const t = { kind: KIND_PROVIDER, created_at: createdAt, tags, content: p.content };
  const r = readProvider(t, REGISTRY);
  if (!r.ok) throw new TypeError(`invalid provider announcement: ${r.reason}`);
  return t;
}

/** Validates a signed provider announcement (SNP-03 §Provider). */
export function parseProvider(e: unknown, reg: Registry = REGISTRY): Parsed<ProviderAnnouncement> {
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  const r = readProvider(e, reg);
  return r.ok ? { ok: true, value: { ...r.value, event: e } } : r;
}

function readProvider(e: EventTemplate, reg: Registry): Parsed<Provider> {
  if (e.kind !== KIND_PROVIDER) return { ok: false, reason: "kind" };
  const d = one(e.tags, "d");
  if (d === undefined) return { ok: false, reason: "d" };
  const url = one(e.tags, "url");
  if (url === undefined || !isHttpsUrl(url)) return { ok: false, reason: "url" };
  const gs = tagsNamed(e.tags, "g");
  const algorithms: { algorithm: string; max: ZBit }[] = [];
  for (const g of gs) {
    const max = parseZBit(g[1] ?? "");
    if (!reg.has(g[0] ?? "") || !max || algorithms.some((a) => a.algorithm === g[0])) return { ok: false, reason: "g" };
    algorithms.push({ algorithm: g[0]!, max });
  }
  if (algorithms.length === 0) return { ok: false, reason: "g" };
  const max = one(e.tags, "max"); // at least 1
  if (max === undefined || !isPositiveDecimal(max) || !Number.isSafeInteger(Number(max))) return { ok: false, reason: "max" };
  const prices: Price[] = [];
  for (const p of tagsNamed(e.tags, "price")) {
    const [amount, unit, algorithm, z] = p;
    const zbit = parseZBit(z ?? "");
    if (amount === undefined || !isDecimal(amount) || !unit || !algorithm || !reg.has(algorithm) || !zbit) return { ok: false, reason: "price" };
    // at most one per algorithm, and only for an algorithm a g tag lists
    if (prices.some((x) => x.algorithm === algorithm) || !algorithms.some((a) => a.algorithm === algorithm)) return { ok: false, reason: "price" };
    prices.push({ amount: BigInt(amount), unit, algorithm, zbit });
  }
  return { ok: true, value: { d, url, algorithms, max: Number(max), prices, content: e.content } };
}

/** The query for providers mining `algorithm`. */
export function providersFilter(algorithm: string): Filter {
  return { kinds: [KIND_PROVIDER], "#g": [algorithm] };
}

// ---------------------------------------------------------------------------------------------- NSP

/** The content of an NSP announcement. */
export interface Nsp {
  readonly d: string;
  /** Parent chains served, by genesis id. */
  readonly chains: readonly string[];
  /** SNP-02 algorithms the templates are mined in. */
  readonly algorithms: readonly string[];
  /** The SNP-07 endpoint. */
  readonly url: string;
  /** The NSP's share of each block reward, parts per million; absent ⇒ none. */
  readonly fee?: number;
  readonly content: string;
}

/** A parsed, signed NSP announcement. */
export interface NspAnnouncement extends Nsp {
  readonly event: NostrEvent;
}

/** The unsigned NSP announcement. Throws when the content would not validate. */
export function nspTemplate(n: Nsp, createdAt: number): EventTemplate {
  const tags: Tag[] = [["d", n.d], ...n.chains.map((c) => ["c", c]), ...n.algorithms.map((g) => ["g", g]), ["url", n.url]];
  if (n.fee !== undefined) tags.push(["fee", String(n.fee)]);
  const t = { kind: KIND_NSP, created_at: createdAt, tags, content: n.content };
  const r = readNsp(t);
  if (!r.ok) throw new TypeError(`invalid NSP announcement: ${r.reason}`);
  return t;
}

/** Validates a signed NSP announcement (SNP-03 §NSP). */
export function parseNsp(e: unknown): Parsed<NspAnnouncement> {
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  const r = readNsp(e);
  return r.ok ? { ok: true, value: { ...r.value, event: e } } : r;
}

function readNsp(e: EventTemplate): Parsed<Nsp> {
  if (e.kind !== KIND_NSP) return { ok: false, reason: "kind" };
  const d = one(e.tags, "d");
  if (d === undefined) return { ok: false, reason: "d" };
  const chains = tagsNamed(e.tags, "c").map((c) => c[0] ?? "");
  if (chains.length === 0 || !chains.every(isChainId) || new Set(chains).size !== chains.length) return { ok: false, reason: "c" };
  const algorithms = tagsNamed(e.tags, "g").map((g) => g[0] ?? "");
  if (algorithms.length === 0 || !algorithms.every(isAuxAlgorithm) || new Set(algorithms).size !== algorithms.length) return { ok: false, reason: "g" };
  const url = one(e.tags, "url");
  if (url === undefined || !isHttpsUrl(url)) return { ok: false, reason: "url" };
  const fees = tagsNamed(e.tags, "fee");
  if (fees.length > 1) return { ok: false, reason: "fee" };
  let fee: number | undefined;
  if (fees.length === 1) {
    const f = fees[0]![0] ?? "";
    if (!isDecimal(f) || Number(f) > PPM) return { ok: false, reason: "fee" };
    fee = Number(f);
  }
  return { ok: true, value: { d, chains, algorithms, url, ...(fee === undefined ? {} : { fee }), content: e.content } };
}

/** The query for NSPs serving a chain. */
export function nspsFilter(chain: string): Filter {
  return { kinds: [KIND_NSP], "#c": [chain] };
}

/** The NIP-01 address a client names an NSP service by: `31725:<pubkey>:<service id>`. */
export function nspAddress(pubkey: string, d: string): string {
  return `${KIND_NSP}:${pubkey}:${d}`;
}

// ---------------------------------------------------------------------------------------------- pay

/** A payment destination. */
export interface Destination {
  /** `lightning` (a Lightning address or LNURL) or `onchain` (an address on the chain), or a method this SDK does not know. */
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
  const t = { kind: KIND_PAY, created_at: createdAt, tags, content: p.content ?? "" };
  const r = readPay(t);
  if (!r.ok) throw new TypeError(`invalid pay announcement: ${r.reason}`);
  return t;
}

/** Validates a signed pay announcement (SNP-03 §Pay). */
export function parsePay(e: unknown): Parsed<PayAnnouncement> {
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  const r = readPay(e);
  return r.ok ? { ok: true, value: { ...r.value, event: e } } : r;
}

/** Whether a destination carries a secret and must never be announced: a `nostr+walletconnect:` URI or any `secret=`. */
export function isSecretDestination(s: string): boolean {
  return s.toLowerCase().startsWith("nostr+walletconnect:") || s.toLowerCase().includes("secret=");
}

/**
 * Whether `s` is a Lightning destination a pay announcement may carry: a Lightning address (`name@domain`) or an
 * LNURL (bech32 `lnurl1…`). Anything else — a wallet connection string above all — is refused.
 */
export function isLightningDestination(s: string): boolean {
  const lud16 = /^[a-z0-9._+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s);
  const lnurl = /^lnurl1[02-9ac-hj-np-z]+$/.test(s.toLowerCase()) && (s === s.toLowerCase() || s === s.toUpperCase());
  return lud16 || lnurl;
}

function readPay(e: EventTemplate): Parsed<Pay & { content: string }> {
  if (e.kind !== KIND_PAY) return { ok: false, reason: "kind" };
  const d = one(e.tags, "d");
  if (d === undefined || (d !== LIGHTNING && !isChainId(d))) return { ok: false, reason: "d" };
  const pay: Destination[] = [];
  for (const [method, destination] of tagsNamed(e.tags, "pay")) {
    if (!method || !destination || isSecretDestination(destination)) return { ok: false, reason: "pay" };
    if (d === LIGHTNING && method !== "lightning") return { ok: false, reason: "pay" };
    if (method === "lightning" && !isLightningDestination(destination)) return { ok: false, reason: "pay" };
    pay.push({ method, destination });
  }
  if (pay.length === 0) return { ok: false, reason: "pay" };
  const mins = tagsNamed(e.tags, "min");
  if (mins.length > 1) return { ok: false, reason: "min" };
  let min: Pay["min"];
  if (mins.length === 1) {
    const [amount, unit] = mins[0]!;
    if (amount === undefined || !isDecimal(amount) || !unit) return { ok: false, reason: "min" };
    min = { amount: BigInt(amount), unit };
  }
  const relays = tagsNamed(e.tags, "relay").map((r) => r[0] ?? "");
  if (!relays.every(isWssUrl)) return { ok: false, reason: "relay" };
  return { ok: true, value: { d, pay, ...(min ? { min } : {}), relays, content: e.content } };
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

/**
 * Of an identity's pay announcements, the one a payer uses (SNP-03 §Pay): for work on a chain, that chain's
 * announcement first, then the `lightning` one; for anything not tied to a chain (`chain` undefined), the
 * `lightning` one. Announcements by another key are ignored; of several versions, the latest wins.
 */
export function selectPayAnnouncement(
  identity: string,
  announcements: Iterable<PayAnnouncement>,
  chain?: string,
): PayAnnouncement | undefined {
  const latest = new Map<string, PayAnnouncement>();
  for (const a of announcements) {
    if (a.event.pubkey !== identity) continue;
    const cur = latest.get(a.d);
    if (!cur || a.event.created_at > cur.event.created_at || (a.event.created_at === cur.event.created_at && a.event.id < cur.event.id))
      latest.set(a.d, a);
  }
  return (chain !== undefined ? latest.get(chain) : undefined) ?? latest.get(LIGHTNING);
}

/** The value of the only tag named `name`; `undefined` when absent, repeated or empty-valued. */
function one(tags: Tag[], name: string): string | undefined {
  const t = tagsNamed(tags, name);
  return t.length === 1 && t[0]![0] !== undefined && t[0]![0] !== "" ? t[0]![0] : undefined;
}

