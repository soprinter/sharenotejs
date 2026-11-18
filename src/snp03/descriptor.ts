/**
 * The descriptor of `sharenote/snp03/v1/snp03.proto` (NspTerms) as this SDK states it — equal to the reference's
 * compiled proto (`descriptors.json`); the protojson reader's own table ({@link protojsonTable}) is checked against it.
 *
 * @module
 */
import { type FileDescriptor, field as f } from "../proto.js";

const P = "sharenote.snp03.v1";
const T = "sharenote.types.v1";

/** The descriptor of sharenote/snp03/v1/snp03.proto. */
export const SNP03_V1: FileDescriptor = {
  path: "sharenote/snp03/v1/snp03.proto",
  package: P,
  messages: [
    {
      name: `${P}.NspTerms`,
      fields: [f("groups", 1, `${P}.Group`, "repeated"), f("payment", 2, `${P}.PaymentMethod`, "repeated"), f("info", 3, `${P}.Info`), f("required_capabilities", 4, "string", "repeated"), f("capabilities", 5, "string", "repeated")],
    },
    { name: `${P}.Info`, fields: [f("label", 1, "string"), f("contact", 2, "string")] },
    { name: `${P}.PaymentMethod`, fields: [f("zap", 1, `${P}.Zap`, "singular", "method")] },
    { name: `${P}.Zap`, fields: [f("lightning_address", 1, "string"), f("relays", 2, "string", "repeated")] },
    {
      name: `${P}.Group`,
      fields: [
        f("id", 1, "string"),
        f("label", 2, "string"),
        f("algorithm", 3, "string"),
        f("parent", 4, "string"),
        f("aux", 5, "string", "repeated"),
        f("endpoints", 6, `${P}.Endpoint`, "repeated"),
        f("service", 7, `${P}.ServiceTerms`, "singular", "model"),
        f("required_capabilities", 8, "string", "repeated"),
        f("capabilities", 9, "string", "repeated"),
      ],
    },
    {
      name: `${P}.Endpoint`,
      fields: [f("url", 1, "string"), f("priority", 2, "uint32"), f("weight", 3, "uint32"), f("required_capabilities", 4, "string", "repeated"), f("capabilities", 5, "string", "repeated"), f("receipt_pubkey", 6, "bytes")],
    },
    { name: `${P}.ServiceTerms`, fields: [f("fees", 1, `${P}.ChainFee`, "repeated"), f("fee_only", 2, `${P}.FeeOnly`, "singular", "pricing"), f("hourly", 3, `${P}.Hourly`, "singular", "pricing")] },
    { name: `${P}.ChainFee`, fields: [f("chain", 1, "string"), f("ppm_fee", 2, `${P}.PpmFee`, "singular", "fee"), f("no_fee", 3, `${P}.NoFee`, "singular", "fee")] },
    { name: `${P}.PpmFee`, fields: [f("ppm", 1, "uint32"), f("script", 2, "bytes")] },
    { name: `${P}.NoFee`, fields: [] },
    { name: `${P}.FeeOnly`, fields: [] },
    { name: `${P}.Hourly`, fields: [f("price", 1, `${T}.Amount`), f("min_hours", 2, "uint32")] },
  ],
  enums: [],
  services: [],
};
