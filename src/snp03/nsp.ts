/**
 * SNP-03 §NSP: the `kind:31725` announcement, one version of an NSP's terms — its content `NspTerms` in protojson,
 * read strictly by scope (an unknown inside NspTerms itself invalidates the version; one inside a group, a payment
 * entry or info is kept for {@link autoAccept}); which groups a reader uses ({@link usable}: unset means unknown,
 * never free or fee-less); version order ({@link newer}); group ids unique per announcer ({@link checkGroupId}); and
 * whether a new version applies to a client's group without asking ({@link autoAccept}).
 *
 * @module
 */
import { type EventTemplate, type NostrEvent, type Tag, createdAtOutOfRange, tagsNamed, verifyEvent } from "../nostr.js";
import { REGISTRY } from "../snp02/index.js";
import { type Amount, type ChainRegistry, Role, TypesError, checkPayoutScript, defaultChainRegistry, hasRole, parseAmount } from "../types/index.js";
import { Unit } from "../types/amount.js";
import { type JsonValue, JsonObject, type Unknown, ProtoJsonError, canonicalJson, cmpCodePoints, encode, parseStrictJson, strictDecode } from "./protojson.js";
import { announcementExpiration, checkRelays, isLightningAddress, KIND_NSP, type Parsed } from "./index.js";

export type { Unknown } from "./protojson.js";

/** One million parts per million: the whole coinbase value. */
export const MAX_FEE_PPM = 1_000_000;
/** The longest group id, in bytes. */
export const MAX_GROUP_ID = 64;
/** The `m` tag values: the pricing cases of SNP-03 §NSP. */
export const MODEL_FEE_ONLY = "fee-only";
export const MODEL_HOURLY = "hourly";

// ---------------------------------------------------------------------------------------------- NspTerms

/** sharenote.types.v1.Amount as decoded: `unit` a Unit number. */
export interface AmountTerms {
  readonly unit: number;
  readonly chain: string;
  readonly value: string;
}
/** For people; never compared, never cost-bearing. */
export interface Info {
  readonly label: string;
  readonly contact: string;
}
/** A NIP-57 zap to a NIP-57-capable Lightning address whose wallet the NSP credits access from. */
export interface Zap {
  readonly lightningAddress: string;
  /** wss:// URLs, at most 8. */
  readonly relays: readonly string[];
}
/** How hourly access is paid; v1 has one case. */
export interface PaymentMethod {
  readonly zap?: Zap;
}
/** Each block mined on the NSP's templates pays `script` ⌊value · ppm / 10⁶⌋ of its coinbase value. */
export interface PpmFee {
  readonly ppm: number;
  readonly script: Uint8Array;
}
/** One chain's fee: exactly one per chain of the group. */
export interface ChainFee {
  readonly chain: string;
  readonly ppmFee?: PpmFee;
  readonly noFee?: Record<string, never>;
}
/** Access paid by the hour, bought by zap. */
export interface Hourly {
  readonly price?: AmountTerms;
  readonly minHours: number;
}
/** Templates whose coinbases pay the client (SNP-07). */
export interface ServiceTerms {
  readonly fees: readonly ChainFee[];
  readonly feeOnly?: Record<string, never>;
  readonly hourly?: Hourly;
}
/** An SNP-07 endpoint of a group. */
export interface Endpoint {
  /** https, no path; one server per url. */
  readonly url: string;
  /** Lower first. */
  readonly priority: number;
  /** Among equal priorities; 0 ⇒ 1. */
  readonly weight: number;
  readonly requiredCapabilities: readonly string[];
  readonly capabilities: readonly string[];
  /** 32 bytes, BIP-340 x-only: the key the server signs its receipts with. */
  readonly receiptPubkey: Uint8Array;
}
/** One parent chain and the aux chains merged into its templates, in one algorithm. */
export interface TermsGroup {
  readonly id: string;
  readonly label: string;
  readonly algorithm: string;
  readonly parent: string;
  readonly aux: readonly string[];
  readonly endpoints: readonly Endpoint[];
  readonly service?: ServiceTerms;
  readonly requiredCapabilities: readonly string[];
  readonly capabilities: readonly string[];
}
/** The content of a `kind:31725` announcement. */
export interface NspTerms {
  readonly groups: readonly TermsGroup[];
  readonly payment: readonly PaymentMethod[];
  readonly info?: Info;
  readonly requiredCapabilities: readonly string[];
  readonly capabilities: readonly string[];
}

// ---------------------------------------------------------------------------------------------- reading

/** One group of a version as read. */
export interface NspGroup {
  /** The id as the content gives it (`""` when absent or not a string). */
  readonly id: string;
  /** The decoded group; absent when it did not decode ({@link NspGroup.error}): it is unusable. */
  readonly terms?: TermsGroup;
  /** What inside the group the reader lacks, by path relative to the group. */
  readonly unknowns: readonly Unknown[];
  readonly error?: string;
}

/** One payment entry as read. */
export interface NspPayment {
  readonly terms: PaymentMethod;
  readonly unknowns: readonly Unknown[];
  /** The entry as canonical JSON: an entry of an unknown case is identified by it. */
  readonly json: string;
}

/** A parsed NSP announcement: one version of an NSP's terms. */
export interface Nsp {
  readonly id: string;
  readonly pubkey: string;
  readonly d: string;
  readonly createdAt: number;
  readonly expiration?: number;
  /** The c, g and m tags, in tag order. */
  readonly chains: readonly string[];
  readonly algorithms: readonly string[];
  readonly models: readonly string[];
  readonly groups: readonly NspGroup[];
  readonly payment: readonly NspPayment[];
  /** Absent when the content has none; its unknowns are ignored. */
  readonly info?: Info;
  readonly requiredCapabilities: readonly string[];
  readonly capabilities: readonly string[];
  /**
   * The top-level keys of NspTerms this reader does not know, sorted by key: shown, never compared (SNP-03
   * §Encoding). A must-understand addition comes with a top-level required capability.
   */
  readonly unknowns: readonly Unknown[];
  readonly content: string;
  readonly event: NostrEvent;
}

/** Whether `s` is a group id: 1 to 64 bytes of `[a-z0-9._-]`. */
export function isGroupId(s: string): boolean {
  return /^[a-z0-9._-]{1,64}$/.test(s);
}

/**
 * Whether `s` is an endpoint url (SNP-03 §NSP): exactly `https://` ‖ host ‖ an optional `:` port. The host is a
 * lowercase LDH DNS name — labels of 1 to 63 of `a-z 0-9 -`, not starting or ending with `-`, joined by single dots,
 * at most 253 in all (A-labels only, no trailing dot; an `xn--` label is checked as LDH only, its punycode not
 * decoded); a host whose last label is all digits, or `0x` and hex digits, is an IPv4 address and must be a dotted
 * quad (four decimal octets 0–255, no leading zero) — or a bracketed IPv6 address in its RFC 5952 canonical text
 * (lowercase hex, the longest zero run compressed, no zone, no embedded or mapped IPv4). The port is 1 to 65535 in
 * decimal, without sign or leading zero. Nothing else: no user info, path, query, fragment, escape or whitespace. The
 * grammar is checked byte for byte, never through a general URL parser (which accepts spellings it does not).
 */
export function isEndpointUrl(s: string): boolean {
  if (!s.startsWith("https://")) return false;
  let rest = s.slice(8);
  let host: string;
  let port: string | undefined;
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close < 0) return false;
    host = rest.slice(1, close);
    rest = rest.slice(close + 1);
    if (rest !== "") {
      if (rest[0] !== ":") return false;
      port = rest.slice(1);
    }
    if (!isCanonicalIPv6(host)) return false;
  } else {
    const c = rest.indexOf(":");
    host = c < 0 ? rest : rest.slice(0, c);
    if (c >= 0) port = rest.slice(c + 1);
    if (!isLdhName(host) || (endsInNumber(host) && !isDottedQuad(host))) return false;
  }
  return port === undefined || /^[1-9][0-9]{0,4}$/.test(port) && Number(port) <= 65535;
}

/**
 * The host's last label is all digits, or `0x` and hex digits: a host a WHATWG URL parser (browsers, Node) and
 * inet_aton read as an IPv4 address in one of its shorthand forms (P3R3-PAR-03).
 */
function endsInNumber(h: string): boolean {
  const l = h.slice(h.lastIndexOf(".") + 1);
  return l.startsWith("0x") ? /^[0-9a-f]*$/.test(l.slice(2)) : /^[0-9]*$/.test(l);
}

/** Four decimal octets 0–255 joined by dots, none with a leading zero: the one IPv4 spelling every stack reads alike. */
function isDottedQuad(h: string): boolean {
  const parts = h.split(".");
  return parts.length === 4 && parts.every((p) => /^(?:0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
}

/** A lowercase LDH DNS name of A-labels, at most 253 bytes. */
function isLdhName(h: string): boolean {
  return h.length > 0 && h.length <= 253 && h.split(".").every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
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

/** The NSP rules a version breaks outside every group, which make it invalid. */
export type NspFailure = "content" | "nsp-tags" | "groups";

const TOP_KEYS = ["groups", "payment", "info", "required_capabilities", "capabilities"];

/**
 * Validates a signed `kind:31725` event (SNP-03 §NSP): a valid signature, exactly one `d`, at most one expiration,
 * content an NspTerms in protojson with no unknown at its top level and one or more groups (`content`, `groups`),
 * and `c`, `g`, `m` tags each value once and equal, as sets, to the chains (parent and aux), algorithms and known
 * pricing cases of the content's groups (`nsp-tags`) — `m` values this reader does not know are not compared. A rule
 * broken inside one group does not fail the parse: that group is unusable ({@link usable}).
 */
export function parseNsp(e: unknown): Parsed<Nsp> {
  if (createdAtOutOfRange(e)) return { ok: false, reason: "created-at-range" };
  if (!verifyEvent(e)) return { ok: false, reason: "signature" };
  if (e.kind !== KIND_NSP) return { ok: false, reason: "kind" };
  const ds = tagsNamed(e.tags, "d");
  if (ds.length !== 1 || ds[0]![0] === undefined) return { ok: false, reason: "d" };
  const exp = announcementExpiration(e);
  if (!exp.ok) return exp;
  let top: JsonValue;
  try {
    top = parseStrictJson(e.content);
  } catch {
    return { ok: false, reason: "content" };
  }
  if (!(top instanceof JsonObject)) return { ok: false, reason: "content" };
  const read = readContent(top);
  if (!read) return { ok: false, reason: "content" };
  if (read.groups.length === 0) return { ok: false, reason: "groups" };
  const tagValues: Record<"c" | "g" | "m", string[]> = { c: [], g: [], m: [] };
  for (const name of ["c", "g", "m"] as const) {
    for (const t of tagsNamed(e.tags, name)) {
      if (t[0] === undefined || tagValues[name].includes(t[0])) return { ok: false, reason: "nsp-tags" };
      tagValues[name].push(t[0]);
    }
  }
  const sets = tagSets(top);
  const known = tagValues.m.filter((x) => x === MODEL_FEE_ONLY || x === MODEL_HOURLY);
  if (!sameSet(tagValues.c, sets.c) || !sameSet(tagValues.g, sets.g) || !sameSet(known, sets.m)) return { ok: false, reason: "nsp-tags" };
  return {
    ok: true,
    value: {
      id: e.id,
      pubkey: e.pubkey,
      d: ds[0]![0]!,
      createdAt: e.created_at,
      ...(exp.value === undefined ? {} : { expiration: exp.value }),
      chains: tagValues.c,
      algorithms: tagValues.g,
      models: tagValues.m,
      ...read,
      content: e.content,
      event: e,
    },
  };
}

type Content = Pick<Nsp, "groups" | "payment" | "info" | "requiredCapabilities" | "capabilities" | "unknowns">;

function readContent(top: JsonObject): Content | undefined {
  try {
    const unknowns: Unknown[] = [];
    for (const k of top.keys) if (!TOP_KEYS.includes(k)) unknowns.push({ path: k, value: canonicalJson(top.get(k)!) });
    unknowns.sort((a, b) => cmpCodePoints(a.path, b.path));
    const lists = new JsonObject();
    for (const k of ["required_capabilities", "capabilities"]) if (top.has(k)) lists.vals.set(k, top.get(k)!);
    const caps = strictDecode<NspTerms>(lists, "NspTerms").value;
    let info: Info | undefined;
    const iv = top.get("info");
    if (iv !== undefined && iv !== null) info = strictDecode<Info>(iv, "Info").value;
    const payment: NspPayment[] = [];
    const pv = top.get("payment");
    if (pv !== undefined && pv !== null) {
      if (!Array.isArray(pv)) return undefined;
      for (const entry of pv) {
        const r = strictDecode<PaymentMethod>(entry, "PaymentMethod");
        payment.push({ terms: r.value, unknowns: r.unknowns, json: canonicalJson(entry) });
      }
    }
    const groups: NspGroup[] = [];
    const gv = top.get("groups");
    if (gv !== undefined && gv !== null) {
      if (!Array.isArray(gv)) return undefined;
      for (const entry of gv) {
        const idv = entry instanceof JsonObject ? entry.get("id") : undefined;
        const id = typeof idv === "string" ? idv : "";
        try {
          const r = strictDecode<TermsGroup>(entry, "Group");
          groups.push({ id, terms: r.value, unknowns: r.unknowns });
        } catch (err) {
          if (!(err instanceof ProtoJsonError)) throw err;
          groups.push({ id, unknowns: [], error: err.message });
        }
      }
    }
    return { groups, payment, ...(info ? { info } : {}), requiredCapabilities: caps.requiredCapabilities, capabilities: caps.capabilities, unknowns };
  } catch (err) {
    if (err instanceof ProtoJsonError) return undefined;
    throw err;
  }
}

/** The c, g and m values content gives, each sorted and once: every group's chains and algorithm (strings wherever they are), and the known pricing cases of service groups. */
function tagSets(top: JsonObject): { c: string[]; g: string[]; m: string[] } {
  const c: string[] = [];
  const g: string[] = [];
  const m: string[] = [];
  const add = (into: string[], v: JsonValue | undefined) => {
    if (typeof v === "string" && !into.includes(v)) into.push(v);
  };
  const gs = top.get("groups");
  for (const e of Array.isArray(gs) ? gs : []) {
    if (!(e instanceof JsonObject)) continue;
    add(c, e.get("parent"));
    const aux = e.get("aux");
    if (Array.isArray(aux)) for (const a of aux) add(c, a);
    add(g, e.get("algorithm"));
    const svc = e.get("service");
    if (svc instanceof JsonObject) {
      if (svc.has("fee_only")) add(m, MODEL_FEE_ONLY);
      if (svc.has("hourly")) add(m, MODEL_HOURLY);
    }
  }
  return { c: c.sort(cmpCodePoints), g: g.sort(cmpCodePoints), m: m.sort(cmpCodePoints) };
}

/** Two lists compared as sorted multisets. */
function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const x = [...a].sort(cmpCodePoints);
  const y = [...b].sort(cmpCodePoints);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

const dedup = (a: readonly string[]): string[] => [...new Set(a)].sort(cmpCodePoints);

// ---------------------------------------------------------------------------------------------- building

/**
 * `terms` as SNP-03 §Encoding writes them: protojson with proto field names, enums by name, bytes in standard base64,
 * defaults left out, keys sorted, no whitespace.
 */
export function marshalTerms(terms: NspTerms): string {
  return canonicalJson(encode(terms as unknown as Record<string, unknown>, "NspTerms"));
}

/**
 * The unsigned `kind:31725` event of `content` (NspTerms JSON, which may carry what this reader does not know) at
 * `d`: tags d, then c, g and m derived from the content, then the expiration when given. Throws when the content is
 * not a JSON object or the result would not parse.
 */
export function nspContentTemplate(d: string, content: string, createdAt: number, expiration?: number): EventTemplate {
  const top = parseStrictJson(content);
  if (!(top instanceof JsonObject)) throw new TypeError("snp03: NSP content is a JSON object");
  const { c, g, m } = tagSets(top);
  const tags: Tag[] = [["d", d], ...c.map((x) => ["c", x]), ...g.map((x) => ["g", x]), ...m.map((x) => ["m", x])];
  if (expiration !== undefined) tags.push(["expiration", String(expiration)]);
  if (!readContent(top)) throw new TypeError("snp03: NSP content is not NspTerms");
  return { kind: KIND_NSP, created_at: createdAt, tags, content };
}

/** The unsigned `kind:31725` event of `terms` at `d` ({@link marshalTerms}, {@link nspContentTemplate}). */
export function nspTemplate(d: string, terms: NspTerms, createdAt: number, expiration?: number): EventTemplate {
  return nspContentTemplate(d, marshalTerms(terms), createdAt, expiration);
}

/** The NIP-01 address a client names an NSP service by: `31725:<pubkey>:<d>`. */
export function nspAddress(pubkey: string, d: string): string {
  return `${KIND_NSP}:${pubkey}:${d}`;
}

/** The group with `id` in `n` (the first, when repeated). */
export function nspGroup(n: Nsp, id: string): NspGroup | undefined {
  return n.groups.find((g) => g.id === id);
}

// ---------------------------------------------------------------------------------------------- usable groups

/** What a reader of NSP terms knows: its chain registry and the capabilities it understands (v1 defines none). */
export interface Reader {
  readonly registry: ChainRegistry;
  readonly capabilities: readonly string[];
}

/** A v1 reader: the built-in registry, no capability. */
export function defaultReader(): Reader {
  return { registry: defaultChainRegistry(), capabilities: [] };
}

/** Why a group is unusable (SNP-03 §Usable groups). */
export type Unusable =
  | "absent"
  | "malformed"
  | "id"
  | "id-repeated"
  | "model"
  | "pricing"
  | "parent-fee"
  | "fee-entries"
  | "ppm"
  | "fee-script"
  | "parent"
  | "algorithm"
  | "aux"
  | "payment"
  | "price"
  | "capability"
  | "no-endpoint"
  | "group-id-taken";

/** The English sentence of each {@link Unusable} code: a UI keys its own translations by the code. */
export const UNUSABLE_TEXT: Readonly<Record<Unusable, string>> = {
  absent: "no such group",
  "id-repeated": "id repeated within the announcement",
  malformed: "malformed",
  id: "id is not 1 to 64 bytes of [a-z0-9._-]",
  capability: "a required capability is unknown",
  model: "model unset",
  pricing: "pricing unset",
  parent: "parent not in the registry, or without the parent role",
  algorithm: "algorithm is not the registry's for parent",
  aux: "aux chain repeated or the parent",
  "fee-entries": "a ChainFee missing, repeated or for a chain outside the group",
  "parent-fee": "parent fee unset",
  ppm: "ppm outside 1 to 1000000",
  "fee-script": "fee script not accepted",
  price: "price is not a Lightning msat amount from 1 to 2^64 - 1, or min_hours is 0",
  payment: "hourly without a known payment method that pays the price's unit",
  "no-endpoint": "no usable endpoint",
  "group-id-taken": "id taken by another address of the announcer",
};

/** A group as a reader uses it: the parent, the aux chains it is offered, the endpoints it may try, the hourly price. */
export interface UsableGroup {
  readonly group: TermsGroup;
  readonly parent: ReturnType<ChainRegistry["lookup"]> & object;
  /** Offered aux chains, in the group's order. */
  readonly aux: readonly (ReturnType<ChainRegistry["lookup"]> & object)[];
  /** In the announcement's order. */
  readonly endpoints: readonly Endpoint[];
  /** For an hourly group. */
  readonly price?: Amount;
}

/** The most names a capability list holds (SNP-03 §Capabilities). */
export const MAX_CAPABILITIES = 32;

const CAPABILITY_RE = /^snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}$/;

/**
 * Whether `s` is a capability name: `snp<NN>.<feature>`, the feature a lowercase letter then up to 31 of `a-z 0-9 -`
 * (SNP-03 §Capabilities). Case-sensitive; nothing is trimmed. A name outside the grammar is unknown to every reader.
 */
export function isCapability(s: string): boolean {
  return CAPABILITY_RE.test(s);
}

/**
 * What of a required list `r` does not know: the first name outside the grammar or the reader's list, or the count
 * when the list holds more than {@link MAX_CAPABILITIES} names (never known); `undefined` when it knows them all.
 */
function unknownCapability(r: Reader, caps: readonly string[]): string | undefined {
  if (caps.length > MAX_CAPABILITIES) return `${caps.length} names, more than ${MAX_CAPABILITIES}`;
  return caps.find((c) => !isCapability(c) || !r.capabilities.includes(c));
}

const knowsAll = (r: Reader, caps: readonly string[]): boolean => unknownCapability(r, caps) === undefined;

/** The largest hourly price a group may ask, in msat: 2^64 − 1 (the credit carry is a uint64, SNP-07 §Crediting). */
export const MAX_HOURLY_PRICE_MSAT = (1n << 64n) - 1n;

/** Whether a client may try `e`: an https url with no path, a 32-byte receipt_pubkey, every required capability known. An endpoint that is not is skipped, never tried. */
export function endpointUsable(e: Endpoint, r: Reader): boolean {
  return knowsAll(r, e.requiredCapabilities) && isEndpointUrl(e.url) && e.receiptPubkey.length === 32;
}

/** The first payment entry whose case the reader knows (v1: zap) with a usable Lightning address and relays: how hourly access is paid. */
export function nspZap(n: Nsp): Zap | undefined {
  for (const p of n.payment) {
    const z = p.terms.zap;
    if (z && isLightningAddress(z.lightningAddress)) {
      try {
        checkRelays(z.relays);
        return z;
      } catch {
        // relays out of bounds: not usable
      }
    }
  }
  return undefined;
}

/**
 * Whether `r` uses the group `id` of version `n` (SNP-03 §Usable groups): the group as used, or the first rule that
 * fails. Unset means unknown: an absent model, pricing or parent fee, or a case `r` does not know, is never read as
 * free or fee-less. An aux chain `r` cannot take is not offered; the group stays usable.
 */
export function usable(n: Nsp, id: string, r: Reader): { ok: true; value: UsableGroup } | { ok: false; reason: Unusable; detail?: string } {
  const bad = (reason: Unusable, detail?: string) => ({ ok: false as const, reason, ...(detail === undefined ? {} : { detail }) });
  const matching = n.groups.filter((g) => g.id === id);
  if (matching.length === 0) return bad("absent");
  if (matching.length > 1) return bad("id-repeated");
  const g = matching[0]!;
  if (!g.terms) return bad("malformed");
  if (!isGroupId(id)) return bad("id");
  const pg = g.terms;
  for (const caps of [n.requiredCapabilities, pg.requiredCapabilities]) {
    const unknown = unknownCapability(r, caps);
    if (unknown !== undefined) return bad("capability", unknown);
  }
  const svc = pg.service;
  if (!svc) return bad("model");
  if (!svc.feeOnly && !svc.hourly) return bad("pricing");
  const parent = r.registry.lookup(pg.parent);
  if (!parent || !hasRole(parent, Role.PARENT)) return bad("parent");
  if (pg.algorithm !== `${parent.algorithm}-aux` || !REGISTRY.has(pg.algorithm)) return bad("algorithm");
  const chains = [pg.parent, ...pg.aux];
  for (let i = 0; i < pg.aux.length; i++) if (pg.aux[i] === pg.parent || pg.aux.slice(0, i).includes(pg.aux[i]!)) return bad("aux");
  const fees = new Map<string, ChainFee>();
  for (const f of svc.fees) {
    if (fees.has(f.chain) || !chains.includes(f.chain)) return bad("fee-entries");
    fees.set(f.chain, f);
  }
  if (fees.size !== chains.length) return bad("fee-entries");
  const pf = fees.get(pg.parent)!;
  if (!pf.ppmFee && !pf.noFee) return bad("parent-fee");
  const aux: NonNullable<ReturnType<ChainRegistry["lookup"]>>[] = [];
  for (const cid of chains) {
    const f = fees.get(cid)!;
    const c = r.registry.lookup(cid);
    if (cid !== pg.parent && (!c || !hasRole(c, Role.AUX) || c.network !== parent.network || (!f.ppmFee && !f.noFee))) continue;
    if (f.ppmFee) {
      if (f.ppmFee.ppm < 1 || f.ppmFee.ppm > MAX_FEE_PPM) return bad("ppm");
      try {
        checkPayoutScript(c!, f.ppmFee.script);
      } catch (e) {
        if (e instanceof TypesError) return bad("fee-script", e.code);
        throw e;
      }
    }
    if (cid !== pg.parent) aux.push(c!);
  }
  let price: Amount | undefined;
  if (svc.hourly) {
    try {
      price = parseAmount(svc.hourly.price ?? {});
    } catch (e) {
      if (!(e instanceof TypesError)) throw e;
    }
    if (!price || price.unit !== Unit.LIGHTNING_MSAT || price.isZero || price.value > MAX_HOURLY_PRICE_MSAT || svc.hourly.minHours === 0) return bad("price");
    if (!nspZap(n)) return bad("payment");
  }
  const endpoints = pg.endpoints.filter((e) => endpointUsable(e, r));
  if (endpoints.length === 0) return bad("no-endpoint");
  return { ok: true, value: { group: pg, parent, aux, endpoints, ...(price ? { price } : {}) } };
}

/** The ids of the version's groups `r` uses, in order. */
export function usableGroups(n: Nsp, r: Reader = defaultReader()): string[] {
  const out: string[] = [];
  for (const g of n.groups) if (usable(n, g.id, r).ok && !out.includes(g.id)) out.push(g.id);
  return out;
}

// ---------------------------------------------------------------------------------------------- versions

/** Whether version `a` is newer than `b` (SNP-03 §Versions): the greater signed `created_at`, then the lower event id. Never when a reader saw either. */
export function newer(a: Pick<Nsp, "createdAt" | "id">, b: Pick<Nsp, "createdAt" | "id">): boolean {
  return a.createdAt !== b.createdAt ? a.createdAt > b.createdAt : a.id < b.id;
}

/** `versions` ordered oldest first. */
export function sortVersions<T extends Pick<Nsp, "createdAt" | "id">>(versions: readonly T[]): T[] {
  return [...versions].sort((a, b) => (a.id === b.id ? 0 : newer(b, a) ? -1 : 1));
}

/** The newest of `versions` containing a group `id`, whether or not usable in it. */
export function groupNewest(versions: readonly Nsp[], id: string): Nsp | undefined {
  let best: Nsp | undefined;
  for (const v of versions) if (nspGroup(v, id) && (!best || newer(v, best))) best = v;
  return best;
}

/**
 * The address holding group `id` among the versions of one announcer (every `d`): that of the oldest version
 * containing it. Group ids are unique per announcer across all its addresses.
 */
export function groupHolder(versions: readonly Nsp[], pubkey: string, id: string): string | undefined {
  let oldest: Nsp | undefined;
  for (const v of versions) if (v.pubkey === pubkey && nspGroup(v, id) && (!oldest || newer(oldest, v))) oldest = v;
  return oldest && nspAddress(oldest.pubkey, oldest.d);
}

/** Whether group `id` of version `v` is held by another address of its author among `versions` (with `v`): `v` is then not valid for that group (`group-id-taken`). */
export function groupIdTaken(v: Nsp, versions: readonly Nsp[], id: string): boolean {
  const holder = groupHolder([...versions, v], v.pubkey, id);
  return holder !== undefined && holder !== nspAddress(v.pubkey, v.d);
}

// ---------------------------------------------------------------------------------------------- auto-accept

/** Why a new version is not auto-acceptable: the user is asked. */
export type AskReason =
  | "removed"
  | "unusable"
  | "unknown"
  | "higher-fee"
  | "pricing"
  | "price-unit"
  | "higher-price"
  | "changed"
  | "script"
  | "endpoints"
  | "capabilities"
  | "payment"
  | "old-unusable";

/** The English sentence of each {@link AskReason} code: a UI keys its own translations by the code. */
export const ASK_TEXT: Readonly<Record<AskReason, string>> = {
  "old-unusable": "the accepted version's group is not usable",
  removed: "group removed",
  unknown: "an unknown in the compared scope",
  unusable: "group unusable in the new version",
  "higher-fee": "a fee raised or added",
  pricing: "pricing case changed",
  "price-unit": "price in another unit or chain",
  "higher-price": "price or min_hours raised",
  changed: "id, parent, algorithm or aux set changed",
  script: "a fee script changed",
  endpoints: "endpoints changed (url, priority or required capabilities)",
  capabilities: "required capabilities changed",
  payment: "payment methods changed",
};

const ppmOf = (f: ChainFee): number => (f.noFee ? 0 : f.ppmFee ? f.ppmFee.ppm : MAX_FEE_PPM + 1);
const bytesEq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

function goQuote(s: string): string {
  return JSON.stringify(s);
}

function endpointKeys(g: TermsGroup): string[] {
  return dedup(g.endpoints.map((e) => `${goQuote(e.url)} ${e.priority} ${dedup(e.requiredCapabilities).join(",")}`));
}

function paymentKeys(n: Nsp): string[] {
  return n.payment.map((p) => (p.terms.zap ? `zap ${p.terms.zap.lightningAddress}` : `? ${p.json}`)).sort(cmpCodePoints);
}

/**
 * SNP-03 §Auto-accept for a client that accepted `old` for `group`: `undefined` when `nw` applies without asking,
 * else the first condition that fails. Compared: the group's subtree (endpoints included), the payment list and the
 * top-level required_capabilities — (1) no unknown in that scope old does not carry at the same path with a
 * JSON-equal value, the group usable in `nw`; (2) no fee raised, the pricing case the same, an hourly price of the
 * same unit not raised, min_hours not raised; (3) id, parent, algorithm, aux set, fee scripts, endpoints as the set of
 * (url, priority, required_capabilities), required capabilities unchanged; (4) the multiset of (payment case,
 * lightning_address) unchanged. Other groups, info, labels, endpoint weight and receipt_pubkey, offered capabilities
 * and zap relays are never compared.
 */
export function autoAccept(old: Nsp, nw: Nsp, group: string, r: Reader = defaultReader()): AskReason | undefined {
  const og = nspGroup(old, group);
  if (!og?.terms) return "old-unusable";
  const ng = nspGroup(nw, group);
  if (!ng) return "removed";
  if (ng.terms && !ng.unknowns.every((u) => og.unknowns.some((x) => x.path === u.path && x.value === u.value))) return "unknown";
  for (const p of nw.payment) if (p.unknowns.length > 0 && !old.payment.some((q) => q.json === p.json)) return "unknown";
  if (!usable(nw, group, r).ok) return "unusable";
  const o = og.terms;
  const n = ng.terms!;
  const os = o.service;
  const ns = n.service!;
  if (!os) return "old-unusable";
  const oldFee = new Map(os.fees.map((f) => [f.chain, f]));
  const newFee = new Map(ns.fees.map((f) => [f.chain, f]));
  for (const [chain, nf] of newFee) {
    const of = oldFee.get(chain);
    if (of && ppmOf(nf) > ppmOf(of)) return "higher-fee";
  }
  if ((os.feeOnly && !ns.feeOnly) || (os.hourly && !ns.hourly)) return "pricing";
  if (os.hourly) {
    let op: Amount;
    let np: Amount;
    try {
      op = parseAmount(os.hourly.price ?? {});
      np = parseAmount(ns.hourly!.price ?? {});
    } catch (e) {
      if (e instanceof TypesError) return "old-unusable";
      throw e;
    }
    if (op.unit !== np.unit || op.chain !== np.chain) return "price-unit";
    if (np.value > op.value || ns.hourly!.minHours > os.hourly.minHours) return "higher-price";
  }
  if (n.id !== o.id || n.parent !== o.parent || n.algorithm !== o.algorithm || !sameSet(n.aux, o.aux)) return "changed";
  for (const [chain, nf] of newFee) {
    const of = oldFee.get(chain);
    if (nf.ppmFee && of?.ppmFee && !bytesEq(nf.ppmFee.script, of.ppmFee.script)) return "script";
  }
  if (!sameSet(endpointKeys(n), endpointKeys(o))) return "endpoints";
  if (!sameSet(dedup(n.requiredCapabilities), dedup(o.requiredCapabilities)) || !sameSet(dedup(nw.requiredCapabilities), dedup(old.requiredCapabilities)))
    return "capabilities";
  const pk = paymentKeys(nw);
  const po = paymentKeys(old);
  if (pk.length !== po.length || pk.some((k, i) => k !== po[i])) return "payment";
  return undefined;
}

/** Whether `nw` applies to a client that accepted `old` for `group` without asking ({@link autoAccept}). */
export function autoAcceptable(old: Nsp, nw: Nsp, group: string, r: Reader = defaultReader()): boolean {
  return autoAccept(old, nw, group, r) === undefined;
}
