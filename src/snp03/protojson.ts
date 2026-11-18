/**
 * The strict protojson reader of SNP-03 §Encoding, for NspTerms content: JSON read with its key order and every
 * number's token, duplicate keys refused; each value walked against the message's descriptor, what the descriptor
 * lacks collected as unknowns (by path, with its canonical JSON) and removed; what is left decoded with protojson's
 * rules (proto field names only — a lowerCamel name is an unknown —, uint32 as a JSON number or a string holding one,
 * bytes in standard or URL base64, enums by name or number, one case per oneof).
 *
 * Content nested deeper than {@link MAX_DEPTH} is refused (every SDK at the same depth); parsing and canonical
 * encoding are iterative all the same, and objects are `Map`s, so no key — `__proto__` included — reaches a prototype.
 *
 * @internal
 * @module
 */
import { JsonNumber } from "../json.js";

/** A JSON value as read: objects keep their key order, numbers their token. */
export type JsonValue = null | boolean | string | JsonNumber | JsonValue[] | JsonObject;

/** A JSON object as read: each key once, in order. */
export class JsonObject {
  readonly vals = new Map<string, JsonValue>();
  get keys(): string[] {
    return [...this.vals.keys()];
  }
  get(k: string): JsonValue | undefined {
    return this.vals.get(k);
  }
  has(k: string): boolean {
    return this.vals.has(k);
  }
}

/** Content that is not JSON a protojson reader takes: a syntax error, a duplicate key, a value of the wrong type for its field. */
export class ProtoJsonError extends Error {
  constructor(message: string) {
    super(`snp03: content is not protojson: ${message}`);
    this.name = "ProtoJsonError";
  }
}

/** The deepest nesting of objects and arrays NspTerms content may have, the outermost at depth 1. */
export const MAX_DEPTH = 64;

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/**
 * Reads exactly one JSON value (RFC 8259), objects as {@link JsonObject}, numbers as {@link JsonNumber}; a duplicate
 * key, trailing data or nesting past {@link MAX_DEPTH} throws {@link ProtoJsonError}. A lone surrogate escape
 * decodes to U+FFFD, as the reference decoder reads it.
 */
export function parseStrictJson(text: string): JsonValue {
  let i = 0;
  const fail = (m = "syntax error"): never => {
    throw new ProtoJsonError(`${m} at ${i}`);
  };
  const ws = () => {
    for (let c = text.charCodeAt(i); c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d; c = text.charCodeAt(++i));
  };
  const str = (): string => {
    const start = i++;
    for (;;) {
      const c = text[i++];
      if (c === undefined) fail("unterminated string");
      if (c === "\\") i++;
      else if (c === '"') break;
    }
    let s: string;
    try {
      s = JSON.parse(text.slice(start, i)) as string;
    } catch {
      return fail("bad string");
    }
    return s.replace(LONE_SURROGATE, "�");
  };
  const scalar = (): JsonValue => {
    const c = text[i];
    if (c === '"') return str();
    for (const [w, v] of [["true", true], ["false", false], ["null", null]] as const)
      if (text.startsWith(w, i)) {
        i += w.length;
        return v;
      }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m) return fail();
    i += m[0].length;
    return new JsonNumber(m[0]);
  };
  // containers under construction; for an object, the key awaiting its value
  type Frame = { c: JsonValue[] | JsonObject; key?: string };
  const stack: Frame[] = [];
  let root: JsonValue | undefined;
  const put = (v: JsonValue) => {
    const top = stack[stack.length - 1];
    if (!top) root = v;
    else if (Array.isArray(top.c)) top.c.push(v);
    else top.c.vals.set(top.key!, v);
  };
  const open = (): boolean => {
    ws();
    const c = text[i];
    if (c === "{" || c === "[") {
      if (stack.length >= MAX_DEPTH) fail("nested too deeply");
      i++;
      const f: Frame = { c: c === "{" ? new JsonObject() : [] };
      put(f.c);
      stack.push(f);
      return true;
    }
    put(scalar());
    return false;
  };
  const key = (f: Frame) => {
    ws();
    if (text[i] !== '"') fail();
    const k = str();
    if ((f.c as JsonObject).has(k)) fail(`duplicate key ${JSON.stringify(k)}`);
    ws();
    if (text[i++] !== ":") fail();
    f.key = k;
    (f.c as JsonObject).vals.set(k, null); // reserves the key in order
  };
  // the first value
  let opened = open();
  for (;;) {
    const f = stack[stack.length - 1];
    if (!f) break;
    ws();
    const isObj = !Array.isArray(f.c);
    const empty = isObj ? (f.c as JsonObject).vals.size === 0 : (f.c as JsonValue[]).length === 0;
    if (opened && empty) {
      // just opened: either closes at once or holds a first element
      if (text[i] === (isObj ? "}" : "]")) {
        i++;
        stack.pop();
        opened = false;
        continue;
      }
      if (isObj) key(f);
      opened = open();
      continue;
    }
    const c = text[i++];
    if (c === (isObj ? "}" : "]")) {
      stack.pop();
      opened = false;
      continue;
    }
    if (c !== ",") fail();
    if (isObj) key(f);
    opened = open();
  }
  ws();
  if (i !== text.length) fail("data after the value");
  return root!;
}

/** Go's encoding/json string escaping: `"` `\` and controls escaped, `<` `>` `&` U+2028 U+2029 as `\u` escapes. */
function quote(s: string): string {
  let out = '"';
  for (let k = 0; k < s.length; k++) {
    const ch = s[k]!;
    const c = ch.charCodeAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (c < 0x20 || ch === "<" || ch === ">" || ch === "&" || c === 0x2028 || c === 0x2029) out += `\\u${c.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return `${out}"`;
}

/** Compares two strings by their UTF-8 bytes (code points), as Go sorts map keys. */
export function cmpCodePoints(a: string, b: string): number {
  const x = [...a];
  const y = [...b];
  for (let k = 0; k < Math.min(x.length, y.length); k++) {
    const d = x[k]!.codePointAt(0)! - y[k]!.codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/** `v` as JSON with sorted keys and no whitespace: the form two unknowns are compared in. Iterative. */
export function canonicalJson(v: JsonValue): string {
  const out: string[] = [];
  const todo: (JsonValue | { raw: string })[] = [v];
  while (todo.length > 0) {
    const x = todo.pop()!;
    if (x !== null && typeof x === "object" && "raw" in x) {
      out.push(x.raw);
      continue;
    }
    if (x === null) out.push("null");
    else if (typeof x === "boolean") out.push(x ? "true" : "false");
    else if (typeof x === "string") out.push(quote(x));
    else if (x instanceof JsonNumber) out.push(x.source);
    else if (Array.isArray(x)) {
      const parts: (JsonValue | { raw: string })[] = [{ raw: "[" }];
      x.forEach((e, k) => parts.push(...(k > 0 ? [{ raw: "," }] : []), e));
      parts.push({ raw: "]" });
      for (let k = parts.length - 1; k >= 0; k--) todo.push(parts[k]!);
    } else {
      const keys = x.keys.sort(cmpCodePoints);
      const parts: (JsonValue | { raw: string })[] = [{ raw: "{" }];
      keys.forEach((k, n) => parts.push({ raw: `${n > 0 ? "," : ""}${quote(k)}:` }, x.get(k)!));
      parts.push({ raw: "}" });
      for (let k = parts.length - 1; k >= 0; k--) todo.push(parts[k]!);
    }
  }
  return out.join("");
}

// ---------------------------------------------------------------------------------------------- descriptors

type Kind = "string" | "uint32" | "bytes" | "enum" | "message";

export interface Field {
  readonly kind: Kind;
  /** The property the decoded object holds it in. */
  readonly js: string;
  readonly list?: true;
  readonly msg?: MessageName;
  readonly enumValues?: Readonly<Record<string, number>>;
  readonly oneof?: string;
}

type MessageName =
  | "NspTerms"
  | "Info"
  | "PaymentMethod"
  | "Zap"
  | "Group"
  | "Endpoint"
  | "ServiceTerms"
  | "ChainFee"
  | "PpmFee"
  | "NoFee"
  | "FeeOnly"
  | "Hourly"
  | "Amount";

/** sharenote.types.v1.Unit by name. */
export const UNIT_VALUES: Readonly<Record<string, number>> = Object.freeze({
  UNIT_UNSPECIFIED: 0,
  UNIT_CHAIN_SAT: 1,
  UNIT_CHAIN_MSAT: 2,
  UNIT_LIGHTNING_MSAT: 3,
});

const s = (js: string): Field => ({ kind: "string", js });
const ls = (js: string): Field => ({ kind: "string", js, list: true });
const m = (msg: MessageName, js: string, oneof?: string): Field => ({ kind: "message", msg, js, ...(oneof ? { oneof } : {}) });
const lm = (msg: MessageName, js: string): Field => ({ kind: "message", msg, js, list: true });
const u32 = (js: string): Field => ({ kind: "uint32", js });

/** The messages of sharenote.snp03.v1 (and types.v1.Amount), by proto field name. */
const MESSAGES: Readonly<Record<MessageName, Readonly<Record<string, Field>>>> = {
  NspTerms: { groups: lm("Group", "groups"), payment: lm("PaymentMethod", "payment"), info: m("Info", "info"), required_capabilities: ls("requiredCapabilities"), capabilities: ls("capabilities") },
  Info: { label: s("label"), contact: s("contact") },
  PaymentMethod: { zap: m("Zap", "zap", "method") },
  Zap: { lightning_address: s("lightningAddress"), relays: ls("relays") },
  Group: {
    id: s("id"),
    label: s("label"),
    algorithm: s("algorithm"),
    parent: s("parent"),
    aux: ls("aux"),
    endpoints: lm("Endpoint", "endpoints"),
    service: m("ServiceTerms", "service", "model"),
    required_capabilities: ls("requiredCapabilities"),
    capabilities: ls("capabilities"),
  },
  Endpoint: {
    url: s("url"),
    priority: u32("priority"),
    weight: u32("weight"),
    required_capabilities: ls("requiredCapabilities"),
    capabilities: ls("capabilities"),
    receipt_pubkey: { kind: "bytes", js: "receiptPubkey" },
  },
  ServiceTerms: { fees: lm("ChainFee", "fees"), fee_only: m("FeeOnly", "feeOnly", "pricing"), hourly: m("Hourly", "hourly", "pricing") },
  ChainFee: { chain: s("chain"), ppm_fee: m("PpmFee", "ppmFee", "fee"), no_fee: m("NoFee", "noFee", "fee") },
  PpmFee: { ppm: u32("ppm"), script: { kind: "bytes", js: "script" } },
  NoFee: {},
  FeeOnly: {},
  Hourly: { price: m("Amount", "price"), min_hours: u32("minHours") },
  Amount: { unit: { kind: "enum", js: "unit", enumValues: UNIT_VALUES }, chain: s("chain"), value: s("value") },
};

/** The field naming an element of a repeated message, so an unknown inside it keeps its path when the list is reordered. */
const LIST_KEY: Partial<Record<MessageName, string>> = { Group: "id", Endpoint: "url", ChainFee: "chain" };

/** Something of the content the reader's descriptor lacks: where (relative to its scope) and its canonical JSON. */
export interface Unknown {
  readonly path: string;
  readonly value: string;
}

/** Go's strconv.Quote, for path segments: ASCII controls escaped, printable text as is. */
function goQuote(x: string): string {
  let out = '"';
  for (const ch of x) {
    const c = ch.codePointAt(0)!;
    if (ch === '"' || ch === "\\") out += `\\${ch}`;
    else if (c === 7) out += "\\a";
    else if (c === 8) out += "\\b";
    else if (c === 12) out += "\\f";
    else if (c === 10) out += "\\n";
    else if (c === 13) out += "\\r";
    else if (c === 9) out += "\\t";
    else if (c === 11) out += "\\v";
    else if (c < 0x20 || c === 0x7f) out += `\\x${c.toString(16).padStart(2, "0")}`;
    else out += ch;
  }
  return `${out}"`;
}

const join = (path: string, k: string): string => (path === "" ? k : `${path}.${k}`);

/** `v` without what message `msg` lacks; each removed unknown appended to `unk`. */
function prune(v: JsonValue, msg: MessageName, path: string, unk: Unknown[]): JsonObject | null {
  if (!(v instanceof JsonObject)) {
    if (v === null) return null;
    throw new ProtoJsonError(`${path === "" ? "the value" : path} is not an object`);
  }
  const fields = MESSAGES[msg];
  const out = new JsonObject();
  for (const [k, val] of v.vals) {
    const p = join(path, k);
    const fd = Object.hasOwn(fields, k) ? fields[k] : undefined;
    if (!fd) {
      unk.push({ path: p, value: canonicalJson(val) });
      continue;
    }
    const kept = pruneField(val, fd, p, unk);
    if (kept !== undefined) out.vals.set(k, kept);
  }
  return out;
}

function pruneField(v: JsonValue, fd: Field, path: string, unk: Unknown[]): JsonValue | undefined {
  if (v === null) return undefined;
  if (fd.list) {
    if (!Array.isArray(v)) throw new ProtoJsonError(`${path} is not a list`);
    const out: JsonValue[] = [];
    v.forEach((e, i) => {
      let seg = String(i);
      if (fd.kind === "message" && LIST_KEY[fd.msg!] && e instanceof JsonObject) {
        const kv = e.get(LIST_KEY[fd.msg!]!);
        if (typeof kv === "string") seg = goQuote(kv);
      }
      const kept = pruneOne(e, fd, `${path}[${seg}]`, unk);
      if (kept !== undefined) out.push(kept);
    });
    return out;
  }
  return pruneOne(v, fd, path, unk);
}

function pruneOne(v: JsonValue, fd: Field, path: string, unk: Unknown[]): JsonValue | undefined {
  if (fd.kind === "message") return prune(v, fd.msg!, path, unk);
  if (fd.kind === "enum") {
    if (typeof v === "string") {
      if (Object.hasOwn(fd.enumValues!, v)) return v;
    } else if (v instanceof JsonNumber) {
      if (/^-?[0-9]+$/.test(v.source)) {
        const n = Number(v.source);
        if (n >= -(2 ** 31) && n < 2 ** 31 && Object.values(fd.enumValues!).includes(n === 0 ? 0 : n)) return v;
      }
    } else throw new ProtoJsonError(`${path} is not an enum value`);
    unk.push({ path, value: canonicalJson(v) });
    return undefined;
  }
  return v;
}

/** The integer string of a JSON number token, as protojson normalizes it; `undefined` when it is not an integer. */
function intString(tok: string): string | undefined {
  const m = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(tok);
  if (!m) return undefined;
  const neg = m[1] === "-";
  const intp = m[2] === "0" ? "" : m[2]!;
  const frac = (m[3] ?? "").replace(/0+$/, "");
  if (intp === "" && frac === "") return "0";
  let exp = 0;
  if (m[4] !== undefined) {
    const e = Number(m[4]);
    if (!Number.isInteger(e) || e > 2147483647 || e < -2147483648) return undefined;
    exp = e;
  }
  let num: string;
  if (exp >= 0) {
    if (frac.length > exp) return undefined;
    if (intp.length + exp > 20) return undefined;
    num = intp + frac + "0".repeat(exp - frac.length);
  } else {
    if (frac.length > 0) return undefined;
    const index = intp.length + exp;
    if (index < 0) return undefined;
    if (/[^0]/.test(intp.slice(index))) return undefined;
    num = intp.slice(0, index);
  }
  return neg ? `-${num}` : num;
}

/** A uint32 as protojson reads it: a JSON number, or a string holding exactly one. */
function readUint32(v: JsonValue, path: string): number {
  let tok: string | undefined;
  if (v instanceof JsonNumber) tok = v.source;
  else if (typeof v === "string" && v.trim() === v && /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/.test(v)) tok = v;
  const n = tok === undefined ? undefined : intString(tok);
  if (n === undefined || !/^[0-9]+$/.test(n) || n.length > 10 || Number(n) > 0xffffffff) throw new ProtoJsonError(`invalid value for uint32 field ${path}`);
  return Number(n);
}

const STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** bytes as protojson reads them: standard base64, or URL base64 when it holds `-` or `_`; padded when its length is a multiple of 4. */
function readBytes(v: JsonValue, path: string): Uint8Array {
  const bad = () => new ProtoJsonError(`invalid value for bytes field ${path}`);
  if (typeof v !== "string") throw bad();
  const alphabet = /[-_]/.test(v) ? URL : STD;
  const padded = v.length % 4 === 0;
  const t = v.replace(/[\r\n]/g, "");
  let body = t;
  if (padded) {
    if (t.length % 4 !== 0) throw bad();
    const pad = /=*$/.exec(t)![0].length;
    if (pad > 2 || (pad > 0 && t.length === 0)) throw bad();
    body = t.slice(0, t.length - pad);
    if ((body.length + pad) % 4 !== 0 || (pad > 0 && body.length % 4 === 0)) throw bad();
  } else if (t.includes("=")) throw bad();
  if (body.length % 4 === 1) throw bad();
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of body) {
    const d = alphabet.indexOf(ch);
    if (d < 0) throw bad();
    acc = (acc << 6) | d;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

/** Decodes pruned `v` as message `msg` with protojson's rules. */
function decode(v: JsonValue, msg: MessageName, path: string): Record<string, unknown> {
  if (!(v instanceof JsonObject)) throw new ProtoJsonError(`${path === "" ? "the value" : path}: unexpected token, want an object`);
  const fields = MESSAGES[msg];
  const out: Record<string, unknown> = Object.create(null);
  for (const fd of Object.values(fields)) {
    if (fd.list) out[fd.js] = [];
    else if (fd.kind === "string") out[fd.js] = "";
    else if (fd.kind === "uint32" || fd.kind === "enum") out[fd.js] = 0;
    else if (fd.kind === "bytes") out[fd.js] = new Uint8Array(0);
  }
  const oneofs = new Set<string>();
  for (const [k, val] of v.vals) {
    const fd = fields[k]!;
    const p = join(path, k);
    if (val === null) continue;
    if (fd.list) {
      if (!Array.isArray(val)) throw new ProtoJsonError(`${p} is not a list`);
      out[fd.js] = val.map((e, i) => one(e, fd, `${p}[${i}]`));
      continue;
    }
    if (fd.oneof) {
      if (oneofs.has(fd.oneof)) throw new ProtoJsonError(`oneof ${fd.oneof} is already set (${p})`);
      oneofs.add(fd.oneof);
    }
    out[fd.js] = one(val, fd, p);
  }
  return out;
}

function one(v: JsonValue, fd: Field, path: string): unknown {
  switch (fd.kind) {
    case "message":
      return decode(v, fd.msg!, path);
    case "string":
      if (typeof v !== "string") throw new ProtoJsonError(`invalid value for string field ${path}`);
      return v;
    case "uint32":
      return readUint32(v, path);
    case "bytes":
      return readBytes(v, path);
    case "enum":
      if (typeof v === "string") return fd.enumValues![v];
      if (v instanceof JsonNumber) {
        const n = intString(v.source);
        if (n !== undefined && /^-?[0-9]+$/.test(n) && Math.abs(Number(n)) < 2 ** 31) return Number(n) === 0 ? 0 : Number(n);
      }
      throw new ProtoJsonError(`invalid value for enum field ${path}`);
  }
}

/**
 * Reads `v` as message `msg` the way SNP-03 §Encoding prescribes: unknowns collected (sorted by path) and removed,
 * the rest decoded strictly. Throws {@link ProtoJsonError} for what protojson refuses.
 */
export function strictDecode<T>(v: JsonValue, msg: MessageName): { value: T; unknowns: Unknown[] } {
  const unk: Unknown[] = [];
  const pruned = prune(v, msg, "", unk);
  const value = decode(pruned, msg, "") as T;
  unk.sort((a, b) => cmpCodePoints(a.path, b.path));
  return { value, unknowns: unk };
}

// ---------------------------------------------------------------------------------------------- encoding

function b64(b: Uint8Array): string {
  let out = "";
  for (let k = 0; k < b.length; k += 3) {
    const n = (b[k]! << 16) | ((b[k + 1] ?? 0) << 8) | (b[k + 2] ?? 0);
    out += STD[(n >> 18) & 63]! + STD[(n >> 12) & 63]! + (k + 1 < b.length ? STD[(n >> 6) & 63]! : "=") + (k + 2 < b.length ? STD[n & 63]! : "=");
  }
  return out;
}

/** `value` of message `msg` as protojson writes it with proto names: defaults left out, enums by name, bytes in standard base64. */
export function encode(value: Record<string, unknown>, msg: MessageName): JsonObject {
  const out = new JsonObject();
  for (const [name, fd] of Object.entries(MESSAGES[msg])) {
    const x = value[fd.js];
    if (x === undefined || x === null) continue;
    const enc = (e: unknown): JsonValue => {
      switch (fd.kind) {
        case "message":
          return encode(e as Record<string, unknown>, fd.msg!);
        case "string":
          return e as string;
        case "uint32":
          return new JsonNumber(String(e));
        case "bytes":
          return b64(e as Uint8Array);
        case "enum":
          return Object.entries(fd.enumValues!).find(([, n]) => n === e)?.[0] ?? new JsonNumber(String(e));
      }
    };
    if (fd.list) {
      const a = x as unknown[];
      if (a.length > 0) out.vals.set(name, a.map(enc));
    } else if (fd.kind === "message") out.vals.set(name, enc(x));
    else if ((fd.kind === "string" && x !== "") || ((fd.kind === "uint32" || fd.kind === "enum") && x !== 0) || (fd.kind === "bytes" && (x as Uint8Array).length > 0))
      out.vals.set(name, enc(x));
  }
  return out;
}

/**
 * The reader's own message table, for checking it against the descriptor (snp03/descriptor.ts): per message (short
 * name), per proto field name, its kind, whether repeated, its message (short name), oneof and enum values.
 *
 * @internal
 */
export function protojsonTable(): Readonly<Record<string, Readonly<Record<string, Field>>>> {
  return MESSAGES;
}
