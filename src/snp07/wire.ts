/**
 * A schema-driven protobuf (proto3) codec for the messages of `sharenote.snp07.v1`, the `sharenote.types.v1.Amount`
 * they carry and the `google.rpc` messages of a refusal. It decodes as the Go reference (protobuf-go) does and
 * writes every field in number order at every depth — the canonical encoding of SNP-07 (D7-1) — so `encode` is
 * `Canonical` whenever the message holds no unknown field.
 *
 * Decoding follows protobuf-go: a scalar field read twice keeps the last value, a message field read twice is merged,
 * repeated fields append (a packed and an unpacked run alike), a known field on the wrong wire type is kept as an
 * unknown field, strings must be valid UTF-8, a varint is at most 10 bytes, `uint32`/`int32`/enum keep the low 32
 * bits. Unknown fields are kept (raw, in order) and written back after the known ones by `encode`; `canonical`
 * refuses them. Decoded bytes are always copies: nothing aliases the input buffer.
 *
 * @module
 */

/** A field's scalar or message kind. */
export type Kind = "string" | "bytes" | "bool" | "uint32" | "int32" | "uint64" | "sint64" | "enum" | "message" | "map";

/** One field of a message schema. */
export interface FieldDef {
  readonly no: number;
  /** The property name on the message object (lowerCamel of the proto name). */
  readonly name: string;
  /** The proto field name (snake_case), for protojson. */
  readonly proto: string;
  readonly kind: Kind;
  readonly repeated?: boolean;
  /** The message schema of a message field (lazy, for recursion). */
  readonly msg?: () => MessageDef;
  /** The oneof the field belongs to (its property name). */
  readonly oneof?: string;
  /** Enum value names by number, for protojson. */
  readonly enumNames?: Readonly<Record<number, string>>;
}

/** A message schema. */
export interface MessageDef {
  /** The full proto name, e.g. `sharenote.snp07.v1.Template`. */
  readonly name: string;
  readonly fields: readonly FieldDef[];
}

/** A decoded message: its fields by property name, and `$unknown` for unknown fields kept raw. */
export type Msg = Record<string, unknown> & { $unknown?: Uint8Array };

/** A protobuf wire error: the bytes are not an encoding of the message. */
export class WireError extends Error {
  constructor(message: string) {
    super(`wire: ${message}`);
    this.name = "WireError";
  }
}

const MAX_DEPTH = 100;
const U64 = (1n << 64n) - 1n;
// ignoreBOM: a string field starting with U+FEFF keeps it (a default TextDecoder drops it; Go and Python keep it)
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf8enc = new TextEncoder();
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

// ---------------------------------------------------------------------------------------------- reader

class Reader {
  i = 0;
  constructor(readonly b: Uint8Array) {}

  varint(): bigint {
    let v = 0n;
    for (let k = 0; k < 10; k++) {
      if (this.i >= this.b.length) throw new WireError("truncated varint");
      const c = this.b[this.i++]!;
      if (k === 9 && c > 1) throw new WireError("varint overflows 64 bits");
      v |= BigInt(c & 0x7f) << BigInt(7 * k);
      if (c < 0x80) return v;
    }
    throw new WireError("varint longer than 10 bytes");
  }

  bytes(n: bigint): Uint8Array {
    if (n > BigInt(this.b.length - this.i)) throw new WireError("truncated length-delimited field");
    const out = this.b.slice(this.i, this.i + Number(n));
    this.i += Number(n);
    return out;
  }

  skip(n: number): void {
    if (this.i + n > this.b.length) throw new WireError("truncated fixed field");
    this.i += n;
  }

  /** Reads a tag: field number and wire type. */
  tag(): [number, number] {
    const t = this.varint();
    const no = t >> 3n;
    const wt = Number(t & 7n);
    if (no < 1n || no > 0x1fffffffn) throw new WireError("invalid field number");
    return [Number(no), wt];
  }

  /** Skips one field value of wire type wt (groups included, ended by their own number). */
  skipValue(no: number, wt: number, depth: number): void {
    switch (wt) {
      case 0:
        this.varint();
        return;
      case 1:
        this.skip(8);
        return;
      case 2:
        this.bytes(this.varint());
        return;
      case 5:
        this.skip(4);
        return;
      case 3: {
        if (depth > MAX_DEPTH) throw new WireError("groups nested too deeply");
        for (;;) {
          if (this.i >= this.b.length) throw new WireError("unterminated group");
          const [n, w] = this.tag();
          if (w === 4) {
            if (n !== no) throw new WireError("mismatched end group");
            return;
          }
          this.skipValue(n, w, depth + 1);
        }
      }
      default:
        throw new WireError(`invalid wire type ${wt}`);
    }
  }
}

function wireTypeOf(f: FieldDef): number {
  switch (f.kind) {
    case "string":
    case "bytes":
    case "message":
    case "map":
      return 2;
    default:
      return 0;
  }
}

function scalarFromVarint(f: FieldDef, v: bigint): unknown {
  switch (f.kind) {
    case "bool":
      return v !== 0n;
    case "uint32":
      return Number(v & 0xffffffffn);
    case "int32":
    case "enum":
      return Number(BigInt.asIntN(32, v));
    case "uint64":
      return v;
    case "sint64":
      return BigInt.asIntN(64, (v >> 1n) ^ -(v & 1n));
    default:
      throw new Error("not a varint kind");
  }
}

function defaultOf(f: FieldDef): unknown {
  if (f.repeated) return [];
  switch (f.kind) {
    case "string":
      return "";
    case "bytes":
      return new Uint8Array();
    case "bool":
      return false;
    case "uint32":
    case "int32":
    case "enum":
      return 0;
    case "uint64":
    case "sint64":
      return 0n;
    case "map":
      return {};
    default:
      return undefined;
  }
}

/** A message of def with every field at its default (message fields and oneofs unset), then `init` over it. */
export function create(def: MessageDef, init: Record<string, unknown> = {}): Msg {
  const m: Msg = {};
  for (const f of def.fields) {
    if (f.oneof) continue;
    const d = defaultOf(f);
    if (d !== undefined) m[f.name] = d;
  }
  for (const [k, v] of Object.entries(init)) if (v !== undefined) m[k] = v;
  return m;
}

function utf8String(b: Uint8Array): string {
  try {
    return utf8.decode(b);
  } catch {
    throw new WireError("string field is not valid UTF-8");
  }
}

function mergeInto(def: MessageDef, m: Msg, b: Uint8Array, depth: number): void {
  if (depth > MAX_DEPTH) throw new WireError("messages nested too deeply");
  const r = new Reader(b);
  const unknown: Uint8Array[] = m.$unknown ? [m.$unknown] : [];
  while (r.i < b.length) {
    const start = r.i;
    const [no, wt] = r.tag();
    const f = def.fields.find((x) => x.no === no);
    const packed = f !== undefined && f.repeated === true && wireTypeOf(f) === 0 && wt === 2;
    if (!f || (wt !== wireTypeOf(f) && !packed)) {
      r.skipValue(no, wt, depth);
      unknown.push(b.slice(start, r.i));
      continue;
    }
    if (packed) {
      const inner = new Reader(r.bytes(r.varint()));
      const arr = m[f.name] as unknown[];
      while (inner.i < inner.b.length) arr.push(scalarFromVarint(f, inner.varint()));
      continue;
    }
    let v: unknown;
    if (wt === 0) v = scalarFromVarint(f, r.varint());
    else {
      const raw = r.bytes(r.varint());
      if (f.kind === "string") v = utf8String(raw);
      else if (f.kind === "bytes") v = raw;
      else if (f.kind === "map") {
        const entry = decodeMapEntry(raw, depth + 1);
        (m[f.name] as Record<string, string>)[entry[0]] = entry[1];
        continue;
      } else {
        const sub = f.msg!();
        if (f.repeated) {
          const x = create(sub);
          mergeInto(sub, x, raw, depth + 1);
          (m[f.name] as unknown[]).push(x);
          continue;
        }
        if (f.oneof) {
          const cur = m[f.oneof] as { case: string; value: Msg } | undefined;
          const x = cur && cur.case === f.name ? cur.value : create(sub);
          mergeInto(sub, x, raw, depth + 1);
          m[f.oneof] = { case: f.name, value: x };
          continue;
        }
        const x = (m[f.name] as Msg | undefined) ?? create(sub);
        mergeInto(sub, x, raw, depth + 1);
        m[f.name] = x;
        continue;
      }
    }
    if (f.repeated) (m[f.name] as unknown[]).push(v);
    else if (f.oneof) m[f.oneof] = { case: f.name, value: v };
    else m[f.name] = v;
  }
  if (unknown.length > 0) m.$unknown = concat(unknown);
}

const MAP_ENTRY: MessageDef = {
  name: "map<string, string>",
  fields: [
    { no: 1, name: "key", proto: "key", kind: "string" },
    { no: 2, name: "value", proto: "value", kind: "string" },
  ],
};

function decodeMapEntry(b: Uint8Array, depth: number): [string, string] {
  const e = create(MAP_ENTRY);
  mergeInto(MAP_ENTRY, e, b, depth);
  return [e.key as string, e.value as string];
}

/** Decodes `b` as a message of `def` (throws {@link WireError}). */
export function decode(def: MessageDef, b: Uint8Array): Msg {
  const m = create(def);
  mergeInto(def, m, b, 0);
  return m;
}

// ---------------------------------------------------------------------------------------------- writer

function concat(parts: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

function varint(v: bigint): Uint8Array {
  const out: number[] = [];
  let x = BigInt.asUintN(64, v);
  while (x >= 0x80n) {
    out.push(Number(x & 0x7fn) | 0x80);
    x >>= 7n;
  }
  out.push(Number(x));
  return Uint8Array.from(out);
}

const tag = (no: number, wt: number) => varint(BigInt(no) * 8n + BigInt(wt));

function scalarVarint(f: FieldDef, v: unknown): bigint {
  switch (f.kind) {
    case "bool":
      return v ? 1n : 0n;
    case "uint32":
      checkInt(v, 0, 0xffffffff, f);
      return BigInt(v as number);
    case "int32":
    case "enum":
      checkInt(v, -0x80000000, 0x7fffffff, f);
      return BigInt.asUintN(64, BigInt(v as number));
    case "uint64":
      if (typeof v !== "bigint" || v < 0n || v > U64) throw new RangeError(`${f.name}: not a uint64 bigint`);
      return v;
    case "sint64": {
      if (typeof v !== "bigint" || v !== BigInt.asIntN(64, v)) throw new RangeError(`${f.name}: not an int64 bigint`);
      return BigInt.asUintN(64, (v << 1n) ^ (v >> 63n));
    }
    default:
      throw new Error("not a varint kind");
  }
}

function checkInt(v: unknown, min: number, max: number, f: FieldDef): void {
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw new RangeError(`${f.name}: integer out of range`);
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
    default:
      return v === 0;
  }
}

function encodeValue(f: FieldDef, v: unknown, out: Uint8Array[], depth: number, keepUnknown = true): void {
  switch (f.kind) {
    case "string": {
      if (typeof v !== "string") throw new TypeError(`${f.name}: not a string`);
      if (LONE_SURROGATE.test(v)) throw new TypeError(`${f.name}: string is not well-formed UTF-16`);
      const b = utf8enc.encode(v);
      out.push(tag(f.no, 2), varint(BigInt(b.length)), b);
      return;
    }
    case "bytes": {
      if (!(v instanceof Uint8Array)) throw new TypeError(`${f.name}: not bytes`);
      out.push(tag(f.no, 2), varint(BigInt(v.length)), v);
      return;
    }
    case "message": {
      const b = encodeMsg(f.msg!(), v as Msg, depth + 1, keepUnknown);
      out.push(tag(f.no, 2), varint(BigInt(b.length)), b);
      return;
    }
    default:
      out.push(tag(f.no, 0), varint(scalarVarint(f, v)));
  }
}

function encodeMsg(def: MessageDef, m: Msg, depth: number, keepUnknown: boolean): Uint8Array {
  if (depth > MAX_DEPTH) throw new RangeError("messages nested too deeply");
  if (typeof m !== "object" || m === null) throw new TypeError(`${def.name}: not a message`);
  const out: Uint8Array[] = [];
  for (const f of def.fields) {
    if (f.oneof) {
      const o = m[f.oneof] as { case?: string; value?: unknown } | undefined;
      if (o && o.case === f.name) encodeValue(f, o.value, out, depth, keepUnknown);
      continue;
    }
    const v = m[f.name];
    if (v === undefined) continue;
    if (f.kind === "map") {
      const entries = Object.entries(v as Record<string, string>).sort(([a], [b]) => cmpUtf8(a, b));
      for (const [k, val] of entries) {
        const e: Uint8Array[] = [];
        encodeValue(MAP_ENTRY.fields[0]!, k, e, depth);
        encodeValue(MAP_ENTRY.fields[1]!, val, e, depth);
        const b = concat(e);
        out.push(tag(f.no, 2), varint(BigInt(b.length)), b);
      }
      continue;
    }
    if (f.repeated) {
      const arr = v as unknown[];
      if (!Array.isArray(arr)) throw new TypeError(`${f.name}: not a list`);
      if (arr.length === 0) continue;
      if (wireTypeOf(f) === 0) {
        const b = concat(arr.map((x) => varint(scalarVarint(f, x))));
        out.push(tag(f.no, 2), varint(BigInt(b.length)), b);
      } else for (const x of arr) encodeValue(f, x, out, depth, keepUnknown);
      continue;
    }
    if (f.kind !== "message" && isDefault(f, v)) continue;
    encodeValue(f, v, out, depth, keepUnknown);
  }
  if (m.$unknown && m.$unknown.length > 0) {
    if (!keepUnknown) throw new UnknownFieldsError();
    out.push(m.$unknown);
  }
  return concat(out);
}

/** A message carrying unknown fields has no canonical encoding. */
export class UnknownFieldsError extends Error {
  constructor() {
    super("wire: a message carries unknown fields, which have no canonical encoding");
    this.name = "UnknownFieldsError";
  }
}

/** Encodes `m`: known fields in number order (defaults omitted, packed scalars packed), then its unknown fields. */
export function encode(def: MessageDef, m: Msg): Uint8Array {
  return encodeMsg(def, m, 0, true);
}

/**
 * The canonical protobuf of `m` (SNP-07, D7-1): every field in number order at every depth, a oneof case at its own
 * number, defaults omitted, repeated fields in their order, packed scalars packed. A message carrying unknown
 * fields at any depth has none ({@link UnknownFieldsError}).
 */
export function canonical(def: MessageDef, m: Msg): Uint8Array {
  return encodeMsg(def, m, 0, false);
}

/** Compares two strings by their UTF-8 bytes. */
export function cmpUtf8(a: string, b: string): number {
  const x = utf8enc.encode(a);
  const y = utf8enc.encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

/** A typed handle on one message schema. */
export interface MessageType<T> {
  readonly def: MessageDef;
  /** A message with every field at its default, then `init` over it. */
  create(init?: Partial<T>): T;
  /** Encodes (known fields in number order, then unknown fields). */
  encode(m: T): Uint8Array;
  /** Decodes, throwing {@link WireError}. */
  decode(b: Uint8Array): T;
  /** The canonical encoding (throws {@link UnknownFieldsError} for a message with unknown fields). */
  canonical(m: T): Uint8Array;
}

/** A typed handle on `def`. */
export function messageType<T>(def: MessageDef): MessageType<T> {
  return {
    def,
    create: (init) => create(def, init as Record<string, unknown>) as T,
    encode: (m) => encode(def, m as Msg),
    decode: (b) => decode(def, b) as T,
    canonical: (m) => canonical(def, m as Msg),
  };
}

/** Whether `m` or any message inside it carries unknown fields. */
export function hasUnknown(def: MessageDef, m: Msg): boolean {
  if (m.$unknown && m.$unknown.length > 0) return true;
  for (const f of def.fields) {
    if (f.kind !== "message") continue;
    if (f.oneof) {
      const o = m[f.oneof] as { case?: string; value?: Msg } | undefined;
      if (o && o.case === f.name && o.value && hasUnknown(f.msg!(), o.value)) return true;
    } else if (f.repeated) {
      if ((m[f.name] as Msg[]).some((x) => hasUnknown(f.msg!(), x))) return true;
    } else if (m[f.name] !== undefined && hasUnknown(f.msg!(), m[f.name] as Msg)) return true;
  }
  return false;
}
