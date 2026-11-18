/**
 * protojson (the proto3 JSON mapping) over the schemas of `wire.ts`, as protobuf-go writes and reads it: writing with
 * the proto field names, compact, defaults omitted, `uint64`/`sint64` as decimal strings, bytes as padded standard
 * base64, enums by name; reading as every SDK reads SNP protojson (SNP-01 §Reading JSON, SNP-03 §Encoding): strict
 * JSON, every number an integer literal, proto field names only, one form per value — see {@link fromProtoJson}.
 *
 * @module
 */
import { type JsonValue, JsonNumber, JsonObject, StrictJsonError, allIntegers, isIntLiteral, isUintLiteral, parseStrictJson } from "../json.js";
import { type FieldDef, type MessageDef, type Msg, create } from "./wire.js";

/** Not protojson of the message. */
export class ProtoJsonError extends Error {
  constructor(message: string) {
    super(`protojson: ${message}`);
    this.name = "ProtoJsonError";
  }
}

// ---------------------------------------------------------------------------------------------- writing

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Padded standard base64. */
export function base64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + (i + 1 < b.length ? B64[(n >> 6) & 63]! : "=") + (i + 2 < b.length ? B64[n & 63]! : "=");
  }
  return s;
}

function writeValue(f: FieldDef, v: unknown): string {
  switch (f.kind) {
    case "string":
      return JSON.stringify(v);
    case "bytes":
      return JSON.stringify(base64(v as Uint8Array));
    case "bool":
      return v ? "true" : "false";
    case "uint32":
    case "int32":
      return String(v);
    case "uint64":
    case "sint64":
      return JSON.stringify(String(v));
    case "enum": {
      const name = f.enumNames?.[v as number];
      return name !== undefined ? JSON.stringify(name) : String(v);
    }
    case "message":
      return writeMsg(f.msg!(), v as Msg);
    case "map": {
      const e = Object.entries(v as Record<string, string>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${e.map(([k, x]) => `${JSON.stringify(k)}:${JSON.stringify(x)}`).join(",")}}`;
    }
  }
}

function isDefault(f: FieldDef, v: unknown): boolean {
  switch (f.kind) {
    case "string":
      return v === "";
    case "bytes":
      return (v as Uint8Array).length === 0;
    case "bool":
      return v === false;
    case "uint64":
    case "sint64":
      return v === 0n;
    case "message":
      return v === undefined;
    case "map":
      return Object.keys(v as object).length === 0;
    default:
      return v === 0;
  }
}

function writeMsg(def: MessageDef, m: Msg): string {
  const parts: string[] = [];
  for (const f of def.fields) {
    let v: unknown;
    if (f.oneof) {
      const o = m[f.oneof] as { case?: string; value?: unknown } | undefined;
      if (!o || o.case !== f.name) continue;
      v = o.value;
    } else {
      v = m[f.name];
      if (v === undefined) continue;
      if (f.repeated) {
        if ((v as unknown[]).length === 0) continue;
        parts.push(`${JSON.stringify(f.proto)}:[${(v as unknown[]).map((x) => writeValue({ ...f, repeated: false }, x)).join(",")}]`);
        continue;
      }
      if (isDefault(f, v)) continue;
    }
    parts.push(`${JSON.stringify(f.proto)}:${writeValue(f, v)}`);
  }
  return `{${parts.join(",")}}`;
}

/** The compact protojson of `m` with the proto field names. */
export function toProtoJson(def: MessageDef, m: Msg): string {
  return writeMsg(def, m);
}

// ---------------------------------------------------------------------------------------------- reading

/**
 * Called for a key, enum value name or oneof case the descriptor lacks, at its path (`a.b[0].c`): it is dropped; the
 * callback may throw to refuse the whole content.
 */
export type OnUnknown = (path: string) => void;

/**
 * Bounds on list fields, by the field's full name (`<message full name>.<proto field name>`): a list with more entries
 * is refused before any entry is read (P3F4-8).
 */
export type Limits = ReadonlyMap<string, number>;

const NO_LIMITS: Limits = new Map();

const join = (path: string, k: string) => (path === "" ? k : `${path}.${k}`);

/** A 32-bit integer: a JSON number or a string holding exactly an integer literal (unsigned for uint32), in range. */
function readInt32(f: FieldDef, v: JsonValue, path: string): number {
  const tok = v instanceof JsonNumber ? v.source : typeof v === "string" ? v : undefined;
  const ok = tok !== undefined && (f.kind === "uint32" ? isUintLiteral(tok) : isIntLiteral(tok));
  if (!ok) throw new ProtoJsonError(`${path}: not an integer literal`);
  // SNP-01 §Decimals: by length before converting (P3F11-1); a 32-bit value has at most 10 digits
  if (tok!.replace(/^-/, "").length > 10) throw new ProtoJsonError(`${path}: out of range`);
  const n = BigInt(tok!);
  const [min, max] = f.kind === "uint32" ? [0n, 0xffffffffn] : [-(1n << 31n), (1n << 31n) - 1n];
  if (n < min || n > max) throw new ProtoJsonError(`${path}: out of range`);
  return Number(n);
}

/** A 64-bit integer: a string holding exactly an integer literal (unsigned for uint64), in range — never a JSON number. */
function readInt64(f: FieldDef, v: JsonValue, path: string): bigint {
  if (typeof v !== "string") throw new ProtoJsonError(`${path}: a 64-bit integer is not a decimal string`);
  const ok = f.kind === "uint64" ? isUintLiteral(v) : isIntLiteral(v);
  if (!ok) throw new ProtoJsonError(`${path}: not an integer literal`);
  // SNP-01 §Decimals: by length before converting (P3F11-1); a 64-bit value has at most 20 digits
  if (v.replace(/^-/, "").length > 20) throw new ProtoJsonError(`${path}: out of range`);
  const n = BigInt(v);
  const [min, max] = f.kind === "uint64" ? [0n, (1n << 64n) - 1n] : [-(1n << 63n), (1n << 63n) - 1n];
  if (n < min || n > max) throw new ProtoJsonError(`${path}: out of range`);
  return n;
}

const B64_INDEX = new Map<string, number>([...B64].map((c, i) => [c, i]));

/** Bytes: canonical padded standard base64, the only form (no URL alphabet, newline, or missing or extra padding). */
function readBytes(v: JsonValue, path: string): Uint8Array {
  const bad = () => new ProtoJsonError(`${path}: not canonical standard base64`);
  if (typeof v !== "string" || v.length % 4 !== 0) throw bad();
  const pad = v.endsWith("==") ? 2 : v.endsWith("=") ? 1 : 0;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of v.slice(0, v.length - pad)) {
    const d = B64_INDEX.get(c);
    if (d === undefined) throw bad();
    acc = ((acc << 6) | d) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  const b = Uint8Array.from(out);
  if (base64(b) !== v) throw bad();
  return b;
}

/** One value of field `f` (not a list); `undefined` when dropped as unknown (an enum name the descriptor lacks). */
function readOne(f: FieldDef, v: JsonValue, path: string, unknown: OnUnknown, limits: Limits): unknown {
  switch (f.kind) {
    case "string":
      if (typeof v !== "string") throw new ProtoJsonError(`${path}: not a string`);
      return v;
    case "bytes":
      return readBytes(v, path);
    case "bool":
      if (typeof v !== "boolean") throw new ProtoJsonError(`${path}: not a bool`);
      return v;
    case "uint32":
    case "int32":
      return readInt32(f, v, path);
    case "uint64":
    case "sint64":
      return readInt64(f, v, path);
    case "enum": {
      // an enum by its value name only: a number is the wrong JSON type; a name the descriptor lacks is an unknown
      if (typeof v !== "string") throw new ProtoJsonError(`${path}: not an enum value name`);
      const e = Object.entries(f.enumNames ?? {}).find(([, n]) => n === v);
      if (!e) {
        unknown(path);
        return undefined;
      }
      return Number(e[0]);
    }
    case "message":
      return readMsg(f.msg!(), v, path, unknown, limits);
    case "map": {
      if (!(v instanceof JsonObject)) throw new ProtoJsonError(`${path}: not an object`);
      const out: Record<string, string> = {};
      for (const [k, x] of v.vals) {
        if (typeof x !== "string") throw new ProtoJsonError(`${path}: map value not a string`);
        Object.defineProperty(out, k, { value: x, writable: true, enumerable: true, configurable: true });
      }
      return out;
    }
  }
}

function readMsg(def: MessageDef, v: JsonValue, path: string, unknown: OnUnknown, limits: Limits): Msg {
  if (!(v instanceof JsonObject)) throw new ProtoJsonError(`${path === "" ? "the content" : path}: not an object`);
  const m = create(def);
  const oneofs = new Set<string>();
  for (const [k, x] of v.vals) {
    const p = join(path, k);
    const f = def.fields.find((y) => y.proto === k); // proto field names only: a lowerCamel name is an unknown key
    if (!f) {
      unknown(p);
      continue;
    }
    if (x === null) continue;
    if (f.oneof) {
      if (oneofs.has(f.oneof)) throw new ProtoJsonError(`oneof ${f.oneof} set twice`);
      oneofs.add(f.oneof);
      const y = readOne(f, x, p, unknown, limits);
      if (y !== undefined) m[f.oneof] = { case: f.name, value: y };
      continue;
    }
    if (f.repeated) {
      if (!Array.isArray(x)) throw new ProtoJsonError(`${p}: not a list`);
      const limit = limits.get(`${def.name}.${f.proto}`);
      if (limit !== undefined && x.length > limit) throw new ProtoJsonError(`${p} holds ${x.length} entries, at most ${limit}`);
      const out: unknown[] = [];
      x.forEach((e, i) => {
        if (e === null) throw new ProtoJsonError(`${p}: null in a list`);
        const y = readOne(f, e, `${p}[${i}]`, unknown, limits);
        if (y !== undefined) out.push(y);
      });
      m[f.name] = out;
      continue;
    }
    const y = readOne(f, x, p, unknown, limits);
    if (y !== undefined) m[f.name] = y;
  }
  return m;
}

/**
 * Reads protojson content as a message of `def` the one way every SDK reads it (SNP-01 §Reading JSON, SNP-03
 * §Encoding): strict JSON (one value, each key once and compared exactly, nesting at most 64) with every number an
 * integer literal; proto field names only (a lowerCamel spelling is an unknown key); a 32-bit integer a canonical
 * literal as a number or a string holding exactly it, a 64-bit one that string only; bytes canonical padded standard
 * base64; enums by value name only. What the descriptor lacks is handed to `unknown` (default: dropped); a list
 * longer than its bound in `limits` is refused before any entry is read. Throws
 * {@link ProtoJsonError}.
 */
export function fromProtoJson(def: MessageDef, text: string, unknown: OnUnknown = () => {}, limits: Limits = NO_LIMITS): Msg {
  let v: JsonValue;
  try {
    v = parseStrictJson(text);
  } catch (e) {
    if (e instanceof StrictJsonError) throw new ProtoJsonError(e.message);
    throw e;
  }
  if (!allIntegers(v)) throw new ProtoJsonError("a number that is not an integer literal");
  return readMsg(def, v, "", unknown, limits);
}
