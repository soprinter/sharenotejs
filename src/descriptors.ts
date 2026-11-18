/**
 * The descriptors of the shared protos — sharenote.types.v1, sharenote.snp03.v1 and sharenote.snp07.v1 — as this
 * SDK's hand-written tables state them, in the layout of the shared `descriptors.json` vectors (P3 R1 EXT-04): a
 * field added, renumbered or retyped here alone differs from the reference's compiled protos there.
 *
 * @module
 */
import type { FileDescriptor } from "./proto.js";
import { SNP03_V1 } from "./snp03/descriptor.js";
import { snp07Descriptor } from "./snp07/descriptor.js";
import { TYPES_V1 } from "./types/proto.js";

export type { EnumDescriptor, FieldDescriptor, FileDescriptor, MessageDescriptor, MethodDescriptor, ServiceDescriptor } from "./proto.js";

/** The shared proto files, in the order descriptors.json lists them. */
export function descriptors(): FileDescriptor[] {
  return [TYPES_V1, SNP03_V1, snp07Descriptor()];
}
