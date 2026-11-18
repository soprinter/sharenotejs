// descriptors.json (P3 R1 EXT-04; a byte copy of snps vectors/, its SHA-256 in MANIFEST): this SDK's hand-written
// tables of sharenote.types.v1, sharenote.snp03.v1 and sharenote.snp07.v1 equal the reference's compiled protos,
// and the tables the codecs run on agree with those descriptors field by field.
import { describe, expect, it } from "vitest";
import { descriptors } from "../src/descriptors.js";
import type { FileDescriptor } from "../src/proto.js";
import { SNP03_V1 } from "../src/snp03/descriptor.js";
import { protojsonTable } from "../src/snp03/protojson.js";
import { pb } from "../src/snp07/messages.js";
import { TYPES_V1 } from "../src/types/proto.js";
import { vector } from "./helpers.js";

const want = vector("descriptors.json").files as FileDescriptor[];
const plain = (v: unknown) => JSON.parse(JSON.stringify(v));

describe("descriptors.json", () => {
  it("lists types.v1, snp03.v1 and snp07.v1, in that order", () => {
    expect(want.map((f) => f.package)).toEqual(["sharenote.types.v1", "sharenote.snp03.v1", "sharenote.snp07.v1"]);
    expect(descriptors().map((f) => f.package)).toEqual(want.map((f) => f.package));
  });

  it.each(want.map((f, i) => [f.path, i] as const))("%s equals the SDK's own table", (_path, i) => {
    expect(plain(descriptors()[i])).toEqual(want[i]);
  });

  it("snp03: the protojson reader's table has exactly the descriptor's messages, fields, kinds, lists and oneofs", () => {
    const table = protojsonTable();
    const short = (n: string) => n.slice(n.lastIndexOf(".") + 1);
    const kind = (t: string) => (["string", "uint32", "bytes"].includes(t) ? t : t.endsWith(".Unit") ? "enum" : "message");
    for (const m of SNP03_V1.messages) {
      const fields = table[short(m.name)];
      expect(fields, m.name).toBeDefined();
      expect(Object.keys(fields!), m.name).toEqual(m.fields.map((f) => f.name));
      for (const f of m.fields) {
        const t = fields![f.name]!;
        expect([t.kind, t.list === true, t.oneof ?? null, t.msg ?? null], `${m.name}.${f.name}`).toEqual([kind(f.type), f.label === "repeated", f.oneof, kind(f.type) === "message" ? short(f.type) : null]);
      }
    }
    // the reader also knows sharenote.types.v1.Amount (Hourly.price), as types.v1 states it
    const amount = want[0]!.messages.find((m) => m.name === "sharenote.types.v1.Amount")!;
    expect(Object.keys(table.Amount!)).toEqual(amount.fields.map((f) => f.name));
    expect(Object.keys(table).length).toBe(SNP03_V1.messages.length + 1);
  });

  it("snp07: the codec's copy of types.v1.Amount is types.v1's (numbers, names, kinds)", () => {
    const amount = TYPES_V1.messages.find((m) => m.name === "sharenote.types.v1.Amount")!;
    expect(pb.Amount.def.name).toBe(amount.name);
    expect(pb.Amount.def.fields.map((f) => [f.proto, f.no, f.kind === "enum" ? "sharenote.types.v1.Unit" : f.kind])).toEqual(amount.fields.map((f) => [f.name, f.number, f.type]));
  });

  it("attack: a drifted table differs — a renumbered, retyped or relabelled field is seen", () => {
    const f = want[2]!.messages[0]!.fields[0]!;
    for (const bad of [{ ...f, number: f.number + 1 }, { ...f, type: "bytes" }, { ...f, label: "repeated" }, { ...f, oneof: "x" }]) expect(bad).not.toEqual(plain(descriptors()[2]!.messages[0]!.fields[0]));
  });
});
