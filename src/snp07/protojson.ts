/**
 * protojson (the proto3 JSON mapping) over the schemas of `wire.ts`, as protobuf-go writes and reads it: writing with
 * the proto field names, compact, defaults omitted, `uint64`/`sint64` as decimal strings, bytes as padded standard
 * base64, enums by name; reading with unknown fields discarded (their values still JSON), either field spelling,
 * a field named twice refused, integers from JSON numbers or strings (exactly, never through a float), bytes in
 * standard or URL base64 with or without padding, enums by name or number.
 *
 * @module
 */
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

type J = { t: "obj"; e: [string, J][] } | { t: "arr"; v: J[] } | { t: "str"; v: string } | { t: "num"; v: string } | { t: "bool"; v: boolean } | { t: "null" };

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/** A strict RFC 8259 reader keeping every object's entries in order (duplicates included) and number tokens. */
class Reader {
  i = 0;
  depth = 0;
  constructor(readonly s: string) {}
  fail(): ProtoJsonError {
    return new ProtoJsonError(`not JSON at position ${this.i}`);
  }
  ws(): void {
    for (let c = this.s.charCodeAt(this.i); c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d; c = this.s.charCodeAt(++this.i));
  }
  value(): J {
    this.ws();
    const c = this.s[this.i];
    if (c === "{" || c === "[") {
      if (++this.depth > 100) throw new ProtoJsonError("nested too deeply");
      const v = c === "{" ? this.object() : this.array();
      this.depth--;
      return v;
    }
    if (c === '"') return { t: "str", v: this.string() };
    for (const [w, v] of [
      ["true", { t: "bool", v: true }],
      ["false", { t: "bool", v: false }],
      ["null", { t: "null" }],
    ] as const) {
      if (this.s.startsWith(w, this.i)) {
        this.i += w.length;
        return v;
      }
    }
    NUMBER.lastIndex = this.i;
    const m = NUMBER.exec(this.s);
    if (!m) throw this.fail();
    this.i += m[0].length;
    return { t: "num", v: m[0] };
  }
  string(): string {
    const start = this.i++;
    for (;;) {
      const c = this.s[this.i++];
      if (c === undefined) throw this.fail();
      if (c === "\\") this.i++;
      else if (c === '"') break;
    }
    try {
      return JSON.parse(this.s.slice(start, this.i)) as string;
    } catch {
      throw this.fail();
    }
  }
  object(): J {
    const e: [string, J][] = [];
    this.i++;
    this.ws();
    if (this.s[this.i] === "}") {
      this.i++;
      return { t: "obj", e };
    }
    for (;;) {
      this.ws();
      if (this.s[this.i] !== '"') throw this.fail();
      const k = this.string();
      this.ws();
      if (this.s[this.i++] !== ":") throw this.fail();
      e.push([k, this.value()]);
      this.ws();
      const c = this.s[this.i++];
      if (c === "}") return { t: "obj", e };
      if (c !== ",") throw this.fail();
    }
  }
  array(): J {
    const v: J[] = [];
    this.i++;
    this.ws();
    if (this.s[this.i] === "]") {
      this.i++;
      return { t: "arr", v };
    }
    for (;;) {
      v.push(this.value());
      this.ws();
      const c = this.s[this.i++];
      if (c === "]") return { t: "arr", v };
      if (c !== ",") throw this.fail();
    }
  }
}

/** The exact integer a JSON number token denotes; undefined when it is not an integer. */
function integerOf(tok: string): bigint | undefined {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(tok);
  if (!m) return undefined;
  const digits = m[2]! + (m[3] ?? "");
  let exp = (m[4] ? Number(m[4]) : 0) - (m[3]?.length ?? 0);
  if (!Number.isSafeInteger(exp) || exp > 400 || exp < -400) {
    // a huge exponent: zero stays zero, anything else is out of every range
    return /^0+$/.test(digits) ? 0n : undefined;
  }
  let d = digits;
  if (exp < 0) {
    const cut = d.length + exp;
    const frac = cut <= 0 ? d : d.slice(cut);
    if (!/^0*$/.test(frac)) return undefined;
    d = cut <= 0 ? "0" : d.slice(0, cut);
    exp = 0;
  }
  const v = BigInt(d) * 10n ** BigInt(exp);
  return m[1] === "-" ? -v : v;
}

function readInt(f: FieldDef, j: J): bigint {
  let tok: string;
  if (j.t === "num") tok = j.v;
  else if (j.t === "str") {
    if (j.v.trim() !== j.v) throw new ProtoJsonError(`${f.proto}: invalid integer`);
    NUMBER.lastIndex = 0;
    const m = NUMBER.exec(j.v);
    if (!m || m[0].length !== j.v.length) throw new ProtoJsonError(`${f.proto}: invalid integer`);
    tok = j.v;
  } else throw new ProtoJsonError(`${f.proto}: invalid integer`);
  const v = integerOf(tok);
  if (v === undefined) throw new ProtoJsonError(`${f.proto}: not an integer`);
  const [min, max] =
    f.kind === "uint32" ? [0n, 0xffffffffn] : f.kind === "uint64" ? [0n, (1n << 64n) - 1n] : f.kind === "sint64" ? [-(1n << 63n), (1n << 63n) - 1n] : [-(1n << 31n), (1n << 31n) - 1n];
  if (v < min || v > max) throw new ProtoJsonError(`${f.proto}: out of range`);
  return v;
}

const B64_INDEX = (() => {
  const m = new Map<string, number>();
  for (let i = 0; i < 64; i++) m.set(B64[i]!, i);
  m.set("-", 62);
  m.set("_", 63);
  return m;
})();

function readBytes(f: FieldDef, s: string): Uint8Array {
  const url = /[-_]/.test(s);
  if (url && /[+/]/.test(s)) throw new ProtoJsonError(`${f.proto}: invalid base64`);
  let body = s;
  if (s.length % 4 === 0) body = s.replace(/={1,2}$/, "");
  if (/[=]/.test(body) || body.length % 4 === 1) throw new ProtoJsonError(`${f.proto}: invalid base64`);
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of body) {
    const v = B64_INDEX.get(c);
    if (v === undefined || (!url && (c === "-" || c === "_")) || (url && (c === "+" || c === "/"))) throw new ProtoJsonError(`${f.proto}: invalid base64`);
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new ProtoJsonError(`${f.proto}: invalid base64 (trailing bits)`);
  return Uint8Array.from(out);
}

function readScalar(f: FieldDef, j: J): unknown {
  switch (f.kind) {
    case "string":
      if (j.t !== "str") throw new ProtoJsonError(`${f.proto}: not a string`);
      return j.v;
    case "bytes":
      if (j.t !== "str") throw new ProtoJsonError(`${f.proto}: not a string`);
      return readBytes(f, j.v);
    case "bool":
      if (j.t !== "bool") throw new ProtoJsonError(`${f.proto}: not a bool`);
      return j.v;
    case "uint32":
    case "int32":
      return Number(readInt(f, j));
    case "uint64":
    case "sint64":
      return readInt(f, j);
    case "enum": {
      if (j.t === "str") {
        const e = Object.entries(f.enumNames ?? {}).find(([, n]) => n === j.v);
        if (!e) return undefined; // an unknown name, discarded with the unknown fields
        return Number(e[0]);
      }
      return Number(readInt({ ...f, kind: "int32" }, j));
    }
    case "message":
      if (j.t !== "obj") throw new ProtoJsonError(`${f.proto}: not an object`);
      return readMsg(f.msg!(), j);
    case "map": {
      if (j.t !== "obj") throw new ProtoJsonError(`${f.proto}: not an object`);
      const out: Record<string, string> = {};
      for (const [k, v] of j.e) {
        if (Object.hasOwn(out, k)) throw new ProtoJsonError(`${f.proto}: duplicate map key`);
        if (v.t !== "str") throw new ProtoJsonError(`${f.proto}: map value not a string`);
        out[k] = v.v;
      }
      return out;
    }
  }
}

function readMsg(def: MessageDef, j: J & { t: "obj" }): Msg {
  const m = create(def);
  const seen = new Set<number>();
  const oneofs = new Set<string>();
  for (const [k, v] of j.e) {
    const f = def.fields.find((x) => x.proto === k || x.name === k);
    if (!f) continue; // discarded: its value was read as JSON
    if (seen.has(f.no)) throw new ProtoJsonError(`duplicate field ${k}`);
    seen.add(f.no);
    if (v.t === "null") continue;
    if (f.oneof) {
      if (oneofs.has(f.oneof)) throw new ProtoJsonError(`oneof ${f.oneof} set twice`);
      oneofs.add(f.oneof);
      m[f.oneof] = { case: f.name, value: readScalar(f, v) };
      continue;
    }
    if (f.repeated) {
      if (v.t !== "arr") throw new ProtoJsonError(`${k}: not a list`);
      const one = { ...f, repeated: false };
      const out: unknown[] = [];
      for (const x of v.v) {
        if (x.t === "null") throw new ProtoJsonError(`${k}: null in a list`);
        const y = readScalar(one, x);
        if (y !== undefined) out.push(y);
      }
      m[f.name] = out;
      continue;
    }
    const y = readScalar(f, v);
    if (y !== undefined) m[f.name] = y;
  }
  return m;
}

/** Reads protojson text as a message of `def` (unknown fields discarded); throws {@link ProtoJsonError}. */
export function fromProtoJson(def: MessageDef, text: string): Msg {
  const r = new Reader(text);
  const j = r.value();
  r.ws();
  if (r.i !== text.length) throw r.fail();
  if (j.t !== "obj") throw new ProtoJsonError("not an object");
  return readMsg(def, j);
}
