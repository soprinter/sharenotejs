/**
 * The descriptor of `sharenote/snp07/v1/snp07.proto`, derived from the message tables the codec runs on
 * (messages.ts: field numbers, kinds, lists, oneofs, enums) and the service table, so it equals the reference's
 * compiled proto (`descriptors.json`) only while those tables do.
 *
 * @module
 */
import type { EnumDescriptor, FieldDescriptor, FileDescriptor, MessageDescriptor } from "../proto.js";
import { ENUM_TYPES, METHOD_TYPES, SERVICE, pb } from "./messages.js";
import type { FieldDef, MessageDef } from "./wire.js";

const P = "sharenote.snp07.v1";

/** The messages of snp07.proto in declaration order (the ones the codec also knows from other files are not listed). */
const ORDER = [
  "WorkRequest", "ChainPayout", "Template", "Full", "AuxTree", "AuxEntry", "AuxCommit", "AuxRef", "AuxDelta", "Omitted",
  "Heartbeat", "ChainEventsRequest", "ChainEvent", "BlockSubmission", "BlockResult", "ChainResult", "BlockStatusRequest", "BlockRef",
  "BlockState", "SubmitReceipt", "ReceiptBody", "BlockReport", "CheckedTemplate", "ChainHeader", "StatusReceipt", "StatusBody", "ChainInfoRequest", "ChainInfoResponse",
  "VersionInfo", "VersionGroup", "ChainView", "HeaderAt", "AccountRequest", "AccountInfo", "SessionVersion",
  "FeeOnlyAccess", "Prepaid", "NextVersion", "CreditEntry", "ZapCredit", "ManualCredit", "AdjustmentCredit",
  "AdjustmentBody", "HeldPayment", "PaymentReceipt", "PaymentBody",
] as const satisfies readonly (keyof typeof pb)[];

const snake = (s: string) => s.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

function fieldType(f: FieldDef): string {
  switch (f.kind) {
    case "message":
      return f.msg!().name;
    case "enum": {
      const e = f.enumNames && ENUM_TYPES.get(f.enumNames);
      if (!e) throw new Error(`snp07: enum field ${f.proto} without a known enum`);
      return e.name;
    }
    case "map":
      throw new Error(`snp07: map field ${f.proto} in snp07.proto`);
    default:
      return f.kind;
  }
}

function message(d: MessageDef): MessageDescriptor {
  const fields: FieldDescriptor[] = d.fields.map((f) => ({ name: f.proto, number: f.no, label: f.repeated ? "repeated" : "singular", type: fieldType(f), oneof: f.oneof ? snake(f.oneof) : null }));
  return { name: d.name, fields };
}

function enumOf(full: string): EnumDescriptor {
  const e = [...ENUM_TYPES.values()].find((x) => x.name === full)!;
  return { name: e.name, values: Object.entries(e.values).map(([k, v]) => [e.prefix + k, v] as const) };
}

/** The descriptor of sharenote/snp07/v1/snp07.proto. */
export function snp07Descriptor(): FileDescriptor {
  const messages = ORDER.map((n) => message(pb[n].def));
  return {
    path: "sharenote/snp07/v1/snp07.proto",
    package: P,
    messages,
    // top-level enums in declaration order, then nested ones after their parent's messages
    enums: [enumOf(`${P}.State`), enumOf(`${P}.HeldReason`), enumOf(`${P}.ChainEvent.Kind`)],
    services: [
      {
        name: SERVICE,
        methods: Object.entries(METHOD_TYPES).map(([name, m]) => ({
          name,
          input: pb[m.input].def.name,
          output: pb[m.output].def.name,
          client_streaming: m.clientStreaming,
          server_streaming: m.serverStreaming,
        })),
      },
    ],
  };
}
