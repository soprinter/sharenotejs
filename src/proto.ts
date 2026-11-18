/**
 * Proto descriptors as plain values, the layout of the shared `descriptors.json` vectors (P3 R1 EXT-04): this SDK's
 * message tables are written by hand, and each one is stated as such a descriptor so the tests compare it with the
 * reference's compiled protos. Also a protojson writer driven by a descriptor, for records whose JSON every SDK must
 * print alike (the `registry` section of `types.json`).
 *
 * @internal
 * @module
 */

/** A field: `type` is a scalar's proto name (`string`, `uint64`, …) or the full name of a message or enum. */
export interface FieldDescriptor {
  readonly name: string;
  readonly number: number;
  /** `repeated`, `optional` (proto3 explicit presence) or `singular`. */
  readonly label: "singular" | "optional" | "repeated";
  readonly type: string;
  /** The (non-synthetic) oneof it belongs to, or null. */
  readonly oneof: string | null;
}

/** A message, by full name, its fields in declaration order. */
export interface MessageDescriptor {
  readonly name: string;
  readonly fields: readonly FieldDescriptor[];
}

/** An enum, by full name: `[name, number]` per value, in declaration order. */
export interface EnumDescriptor {
  readonly name: string;
  readonly values: readonly (readonly [string, number])[];
}

/** An RPC method. */
export interface MethodDescriptor {
  readonly name: string;
  readonly input: string;
  readonly output: string;
  readonly client_streaming: boolean;
  readonly server_streaming: boolean;
}

/** A service, by full name. */
export interface ServiceDescriptor {
  readonly name: string;
  readonly methods: readonly MethodDescriptor[];
}

/**
 * A proto file: messages in declaration order with nested messages and enums after their parent, enums (top-level
 * first, then nested in message order), services.
 */
export interface FileDescriptor {
  readonly path: string;
  readonly package: string;
  readonly messages: readonly MessageDescriptor[];
  readonly enums: readonly EnumDescriptor[];
  readonly services: readonly ServiceDescriptor[];
}

/** A field descriptor, for writing tables compactly. */
export const field = (name: string, number: number, type: string, label: FieldDescriptor["label"] = "singular", oneof: string | null = null): FieldDescriptor => ({
  name,
  number,
  label,
  type,
  oneof,
});

const SCALARS = new Set(["double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes"]);

/** A plain JSON value, as protojson writes one. */
export type ProtoJson = null | boolean | number | string | ProtoJson[] | { [k: string]: ProtoJson };

/**
 * The protojson of `msg` (protobuf-go's, `UseProtoNames`): proto field names, enum values by name, 64-bit integers
 * as decimal strings, bytes as standard base64; a singular field at its default left out, an `optional` field or a
 * oneof member written whenever set (not `undefined`). `msg` holds the message's fields by proto name: numbers or
 * bigints for integers, numbers for enums, plain objects for messages, arrays for repeated fields.
 */
export function protoJson(file: FileDescriptor, name: string, msg: Readonly<Record<string, unknown>>): { [k: string]: ProtoJson } {
  const md = file.messages.find((m) => m.name === name);
  if (!md) throw new Error(`proto: no message ${name} in ${file.path}`);
  const out: { [k: string]: ProtoJson } = {};
  for (const f of md.fields) {
    const v = msg[f.name];
    if (v === undefined) continue;
    if (f.label === "repeated") {
      const a = v as readonly unknown[];
      if (a.length > 0) out[f.name] = a.map((x) => scalar(file, f, x));
      continue;
    }
    if (f.label === "singular" && f.oneof === null && isDefault(file, f, v)) continue;
    out[f.name] = scalar(file, f, v);
  }
  return out;
}

function isDefault(file: FileDescriptor, f: FieldDescriptor, v: unknown): boolean {
  if (!SCALARS.has(f.type)) return enumOf(file, f.type) ? v === 0 : v === undefined;
  if (f.type === "string") return v === "";
  if (f.type === "bool") return v === false;
  if (f.type === "bytes") return (v as Uint8Array).length === 0;
  return BigInt(v as number | bigint) === 0n;
}

const enumOf = (file: FileDescriptor, name: string) => file.enums.find((e) => e.name === name);

function scalar(file: FileDescriptor, f: FieldDescriptor, v: unknown): ProtoJson {
  if (!SCALARS.has(f.type)) {
    const e = enumOf(file, f.type);
    if (e) return e.values.find(([, n]) => n === v)?.[0] ?? (v as number);
    return protoJson(file, f.type, v as Record<string, unknown>);
  }
  switch (f.type) {
    case "string":
    case "bool":
      return v as string | boolean;
    case "bytes":
      return btoa(String.fromCharCode(...(v as Uint8Array)));
    case "int64":
    case "uint64":
    case "sint64":
    case "fixed64":
    case "sfixed64":
      return BigInt(v as number | bigint).toString();
    default:
      return Number(v);
  }
}
