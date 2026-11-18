/**
 * sharenote.types.v1 as this SDK states it: the descriptor of `sharenote/types/v1/types.proto` (equal to the
 * reference's compiled proto, checked against `descriptors.json`) and each registry record as the protojson of its
 * `Chain` message (checked against the `registry` section of `types.json`).
 *
 * @module
 */
import { type FileDescriptor, type ProtoJson, field as f, protoJson } from "../proto.js";
import type { Chain, ChainRegistry, SubsidyEra } from "./registry.js";

const P = "sharenote.types.v1";

/** The descriptor of sharenote/types/v1/types.proto. */
export const TYPES_V1: FileDescriptor = {
  path: "sharenote/types/v1/types.proto",
  package: P,
  messages: [
    { name: `${P}.Amount`, fields: [f("unit", 1, `${P}.Unit`), f("chain", 2, "string"), f("value", 3, "string")] },
    { name: `${P}.BlockRef`, fields: [f("height", 1, "uint64"), f("hash", 2, "string")] },
    { name: `${P}.AddressFormats`, fields: [f("p2pkh_version", 1, "uint32"), f("segwit_hrp", 2, "string"), f("p2sh_versions", 3, "uint32", "repeated")] },
    {
      name: `${P}.SubsidyEra`,
      fields: [f("from_height", 1, "uint64"), f("fixed_sat", 2, "uint64", "singular", "rule"), f("halving", 3, `${P}.Halving`, "singular", "rule"), f("unmodelled", 4, `${P}.Unmodelled`, "singular", "rule")],
    },
    { name: `${P}.Halving`, fields: [f("base_sat", 1, "uint64"), f("interval", 2, "uint64"), f("floor_sat", 3, "uint64")] },
    { name: `${P}.Unmodelled`, fields: [] },
    {
      name: `${P}.Chain`,
      fields: [
        f("id", 1, "string"),
        f("name", 2, "string"),
        f("network", 3, `${P}.Network`),
        f("genesis", 4, "string"),
        f("fork_block", 5, `${P}.BlockRef`),
        f("algorithm", 6, "string"),
        f("roles", 7, `${P}.Role`, "repeated"),
        f("aux_chain_id", 8, "uint32", "optional"),
        f("chain_id_mask", 9, "uint32"),
        f("auxpow_flag", 10, "uint32"),
        f("merge_scheme", 11, `${P}.MergeScheme`),
        f("parent_gate", 12, "string"),
        f("required_capabilities", 13, "string", "repeated"),
        f("addresses", 14, `${P}.AddressFormats`),
        f("decimals", 15, "uint32"),
        f("target_interval_seconds", 16, "uint32"),
        f("block_hash", 17, `${P}.BlockHash`),
        f("subsidy", 18, `${P}.SubsidyEra`, "repeated"),
        f("header_format", 19, `${P}.HeaderFormat`),
      ],
    },
  ],
  enums: [
    { name: `${P}.Unit`, values: [["UNIT_UNSPECIFIED", 0], ["UNIT_CHAIN_SAT", 1], ["UNIT_CHAIN_MSAT", 2], ["UNIT_LIGHTNING_MSAT", 3]] },
    { name: `${P}.MergeScheme`, values: [["MERGE_SCHEME_UNSPECIFIED", 0], ["MERGE_SCHEME_AUXPOW", 1]] },
    { name: `${P}.BlockHash`, values: [["BLOCK_HASH_UNSPECIFIED", 0], ["BLOCK_HASH_SHA256D", 1]] },
    { name: `${P}.HeaderFormat`, values: [["HEADER_FORMAT_UNSPECIFIED", 0], ["HEADER_FORMAT_BITCOIN80", 1]] },
    { name: `${P}.Network`, values: [["NETWORK_UNSPECIFIED", 0], ["NETWORK_MAIN", 1], ["NETWORK_TEST", 2], ["NETWORK_REGTEST", 3], ["NETWORK_ANY", 4]] },
    { name: `${P}.Role`, values: [["ROLE_UNSPECIFIED", 0], ["ROLE_PARENT", 1], ["ROLE_AUX", 2]] },
  ],
  services: [],
};

function era(e: SubsidyEra): Record<string, unknown> {
  const m: Record<string, unknown> = { from_height: e.from };
  if (e.kind === "fixed") m.fixed_sat = e.sat;
  else if (e.kind === "halving") m.halving = { base_sat: e.base, interval: e.interval, floor_sat: e.floor };
  else m.unmodelled = {};
  return m;
}

/**
 * The registry record of `c` as the protojson of its `Chain` message (proto field names, enum value names,
 * unpopulated fields left out, 64-bit numbers as decimal strings), P2SH versions included; no address formats for
 * the z-chain.
 */
export function chainRecord(c: Chain): { [k: string]: ProtoJson } {
  return protoJson(TYPES_V1, `${P}.Chain`, {
    id: c.id,
    name: c.name,
    network: c.network,
    genesis: c.genesis,
    fork_block: c.forkBlock && { height: c.forkBlock.height, hash: c.forkBlock.hash },
    algorithm: c.algorithm,
    roles: c.roles,
    aux_chain_id: c.auxChainId,
    chain_id_mask: c.chainIdMask,
    auxpow_flag: c.auxPowFlag,
    merge_scheme: c.mergeScheme,
    parent_gate: c.parentGate,
    required_capabilities: c.requiredCapabilities,
    addresses: c.id === "zchain" ? undefined : { p2pkh_version: c.addresses.p2pkh, segwit_hrp: c.addresses.segwitHrp, p2sh_versions: c.addresses.p2shVersions },
    decimals: c.decimals,
    target_interval_seconds: c.targetInterval,
    block_hash: c.blockHash,
    subsidy: c.subsidy.map(era),
    header_format: c.headerFormat,
  });
}

/** Every chain of `reg`, in registration order, as {@link chainRecord}: the `registry` section of types.json. */
export function registryRecords(reg: ChainRegistry): { [k: string]: ProtoJson }[] {
  return reg.all().map(chainRecord);
}
