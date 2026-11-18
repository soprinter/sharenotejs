/**
 * The chain registry keyed by ChainId: the z-chain and the six chains of the v1 groups on main net and regtest,
 * every fact read from each coin's source; the chain attributes nspd, its drivers and clients read from it.
 *
 * @module
 */
import { isLowerHexOf } from "../bytes.js";
import { SNP01_REGISTRY, sha256d } from "../snp01/index.js";
import { ZCHAIN_ID, isAuxAlgorithm } from "../snp02/index.js";
import { type AddressFormats, addressOf, checkPayoutScript, parseAddress } from "./address.js";
import * as ids from "./chainid.js";
import { type ChainId, isChainId } from "./chainid.js";
import { TypesError } from "./errors.js";

/** sharenote.types.v1 enums. 0 and any value a reader does not know mean "not supported". */
export const MergeScheme = Object.freeze({ UNSPECIFIED: 0, AUXPOW: 1 } as const);
export const BlockHashFunc = Object.freeze({ UNSPECIFIED: 0, SHA256D: 1 } as const);
/** NETWORK_UNSPECIFIED is unknown, never read as "every network"; NETWORK_ANY (every network) is the z-chain's only. */
export const Network = Object.freeze({ UNSPECIFIED: 0, MAIN: 1, TEST: 2, REGTEST: 3, ANY: 4 } as const);
/** The layout of a chain's block header; BITCOIN80, the 80-byte Bitcoin header, is the only v1 value. */
export const HeaderFormat = Object.freeze({ UNSPECIFIED: 0, BITCOIN80: 1 } as const);
export const Role = Object.freeze({ UNSPECIFIED: 0, PARENT: 1, AUX: 2 } as const);

/** The version bits BIP320 leaves to miners (13 to 28). */
export const BIP320_VERSION_MASK = 0x1fffe000;
/** The size of a {@link HeaderFormat}.BITCOIN80 header, the only header format of the v1 registry. */
export const HEADER_SIZE = 80;
/** The decimals of every registered chain: sat = 10⁻⁸ coin. */
export const DECIMALS = 8;

/** A block by height and id. */
export interface BlockRef {
  readonly height: bigint;
  /** 64 lowercase hex, display order. */
  readonly hash: string;
}

/** How a subsidy era computes the subsidy. */
export type SubsidyEra =
  | { readonly from: bigint; readonly kind: "fixed"; readonly sat: bigint }
  | { readonly from: bigint; readonly kind: "halving"; readonly base: bigint; readonly interval: bigint; readonly floor: bigint }
  | { readonly from: bigint; readonly kind: "unmodelled" };

/** A registry record: the verifiable attributes of one chain on one network. */
export interface Chain {
  readonly id: ChainId;
  /** Display name; error texts name chains by it. */
  readonly name: string;
  /** ANY only for the z-chain. */
  readonly network: number;
  /** Genesis block id, 64 lowercase hex, display order; `""` only for the z-chain. */
  readonly genesis: string;
  readonly forkBlock?: BlockRef;
  /** Proof-of-work id of its headers in the SNP-01 registry (`"scrypt"`). */
  readonly algorithm: string;
  readonly roles: readonly number[];
  /** The chain id its node writes in its block versions and uses for its aux slot; absent when it has none. */
  readonly auxChainId?: number;
  /** The version bits its node reads a chain id from (0 = none). */
  readonly chainIdMask: number;
  /** The version bit marking an AuxPoW block (0 = none). */
  readonly auxPowFlag: number;
  readonly mergeScheme: number;
  /** A build gate a parent group of this chain needs (`""` = none). */
  readonly parentGate: string;
  /** Driver capabilities a group with this chain needs. */
  readonly requiredCapabilities: readonly string[];
  readonly addresses: AddressFormats;
  readonly decimals: number;
  /** Seconds. */
  readonly targetInterval: number;
  readonly blockHash: number;
  /** {@link HeaderFormat}.BITCOIN80, the only v1 value. */
  readonly headerFormat: number;
  /** Ascending `from`, the first from 0; empty for the z-chain. */
  readonly subsidy: readonly SubsidyEra[];
}

const trailingZeros = (m: number): number => (m === 0 ? 32 : 31 - Math.clz32(m & -m));

/** Whether `c` can take role `r` in a group. */
export function hasRole(c: Chain, r: number): boolean {
  return c.roles.includes(r);
}

/** The chain id `c`'s node reads from a block version: its mask bits, shifted down; 0 when it reads none. */
export function readChainId(c: Chain, version: number): number {
  if (c.chainIdMask === 0) return 0;
  return ((version & c.chainIdMask) >>> 0) >>> trailingZeros(c.chainIdMask);
}

/** The version bits that carry `c`'s chain id: its aux chain id in its mask field (0 when it has none). */
export function versionField(c: Chain): number {
  if (c.auxChainId === undefined || c.chainIdMask === 0) return 0;
  return ((c.auxChainId << trailingZeros(c.chainIdMask)) & c.chainIdMask) >>> 0;
}

/** The version bits a miner may roll on `c`'s headers as a parent: BIP320's without the chain-id field and the AuxPoW flag. */
export function safeVersionMask(c: Chain): number {
  return (BIP320_VERSION_MASK & ~c.chainIdMask & ~c.auxPowFlag) >>> 0;
}

/** The id of the block with `header`, in raw byte order (reverse it for display). */
export function blockHash(c: Chain, header: Uint8Array): Uint8Array {
  if (c.blockHash !== BlockHashFunc.SHA256D) throw new TypesError("block_hash_func", "unknown block-hash function");
  if (header.length !== HEADER_SIZE) throw new TypesError("header_size", "a header is 80 bytes");
  return sha256d(header);
}

/**
 * The block subsidy at `height` in sat, or `undefined` where the registry does not compute it (an unmodelled era:
 * dogecoin before 145 000, bellscoin's random rewards), where a caller must not compare a coinbase with it.
 */
export function subsidy(c: Chain, height: bigint): bigint | undefined {
  let era: SubsidyEra | undefined;
  for (const e of c.subsidy) {
    if (e.from > height) break;
    era = e;
  }
  if (era === undefined) return undefined;
  if (era.kind === "fixed") return era.sat;
  if (era.kind === "halving") {
    const shift = height / era.interval;
    const v = shift < 64n ? era.base >> shift : 0n;
    return v > era.floor ? v : era.floor;
  }
  return undefined;
}

/** The payout script of an address of `c` (see address.parseAddress). */
export function chainParseAddress(c: Chain, s: string): Uint8Array {
  return parseAddress(c, s);
}

/** Checks a payout script for `c` (see address.checkPayoutScript). */
export function chainCheckPayoutScript(c: Chain, script: Uint8Array): void {
  checkPayoutScript(c, script);
}

/** The address of a payout script `c` accepts. */
export function chainAddress(c: Chain, script: Uint8Array): string {
  return addressOf(c, script);
}

// ---------------------------------------------------------------------------------------------- the built-in chains

const COIN = 100_000_000n;
const DOGE_FAMILY_MASK = 0xffff0000; // dogecoin, pepecoin, trumpow: GetChainId() = nVersion >> 16
const BELLS_MASK = 0x001f0000; // bellscoin: MASK_AUXPOW_CHAINID_SHIFTED
const FLOKI_MASK = 0x003f0000; // flokicoin: wire.ChainIDMask, bits 16–21
const AUXPOW_FLAG = 1 << 8; // VERSION_AUXPOW / wire.VersionAuxPow

const halving = (from: bigint, base: bigint, interval: bigint, floor: bigint): SubsidyEra => ({ from, kind: "halving", base, interval, floor });
const fixed = (from: bigint, sat: bigint): SubsidyEra => ({ from, kind: "fixed", sat });
const unmodelled = (from: bigint): SubsidyEra => ({ from, kind: "unmodelled" });

function dogeFamily(simplifiedFrom: bigint, base: bigint, interval: bigint, phases: bigint): SubsidyEra[] {
  const eras: SubsidyEra[] = simplifiedFrom > 0n ? [unmodelled(0n)] : [];
  return [...eras, halving(simplifiedFrom, base, interval, 0n), fixed(phases * interval, 10_000n * COIN)];
}

function bells(auxStart: bigint, auxWindow: bigint): SubsidyEra[] {
  if (auxStart < 101n) return [fixed(0n, 2n * COIN), unmodelled(101n), fixed(518_400n, 2n * COIN)];
  return [fixed(0n, 2n * COIN), unmodelled(101n), fixed(auxStart, 2n * COIN), unmodelled(auxStart + auxWindow), fixed(518_400n, 2n * COIN)];
}

type ChainInit = Partial<Chain> & Pick<Chain, "id" | "name" | "network">;

function chain(c: ChainInit): Chain {
  return {
    genesis: "",
    algorithm: "",
    roles: [],
    chainIdMask: 0,
    auxPowFlag: 0,
    mergeScheme: MergeScheme.UNSPECIFIED,
    parentGate: "",
    requiredCapabilities: [],
    addresses: { p2pkh: 0, segwitHrp: "", p2shVersions: [] },
    decimals: 0,
    targetInterval: 0,
    blockHash: BlockHashFunc.SHA256D,
    headerFormat: HeaderFormat.BITCOIN80,
    subsidy: [],
    ...c,
  };
}

/** The registry's content, read from each coin's source (chainparams.cpp, GetBlockSubsidy, pureheader.h; go-flokicoin). */
function builtin(): Chain[] {
  const aux = [Role.AUX];
  const auxpow = { chainIdMask: 0, auxPowFlag: AUXPOW_FLAG, mergeScheme: MergeScheme.AUXPOW, decimals: DECIMALS, algorithm: "scrypt" };
  return [
    chain({ id: ids.ZCHAIN, name: "z-chain", network: Network.ANY, roles: aux, auxChainId: ZCHAIN_ID, mergeScheme: MergeScheme.AUXPOW }),
    chain({
      ...auxpow, id: ids.FLOKICOIN, name: "Flokicoin", network: Network.MAIN,
      genesis: "c3474fa0b6c00824b01ce630d03f4ba49e11ced6373164b38ed2741dcd90ba84",
      roles: [Role.PARENT, Role.AUX], auxChainId: 0x21, chainIdMask: FLOKI_MASK,
      addresses: { p2pkh: 0x23, segwitHrp: "fc", p2shVersions: [0x05] }, targetInterval: 60,
      subsidy: [halving(0n, 1000n * COIN, 210_000n, 21n * COIN)],
    }),
    chain({
      ...auxpow, id: ids.FLOKICOIN_REGTEST, name: "Flokicoin regtest", network: Network.REGTEST,
      genesis: "fe35ecff929d98563ca9157264217f18d7f1662455d975ba661fe2ae25edec1c",
      roles: [Role.PARENT, Role.AUX], auxChainId: 0x21, chainIdMask: FLOKI_MASK,
      addresses: { p2pkh: 0x6f, segwitHrp: "fcrt", p2shVersions: [0xc4] }, targetInterval: 60,
      subsidy: [halving(0n, 1000n * COIN, 150n, 21n * COIN)],
    }),
    chain({
      ...auxpow, id: ids.DOGECOIN, name: "Dogecoin", network: Network.MAIN,
      genesis: "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691",
      roles: aux, auxChainId: 0x62, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 30, segwitHrp: "", p2shVersions: [22] }, targetInterval: 60,
      subsidy: dogeFamily(145_000n, 500_000n * COIN, 100_000n, 6n),
    }),
    chain({
      ...auxpow, id: ids.DOGECOIN_REGTEST, name: "Dogecoin regtest", network: Network.REGTEST,
      genesis: "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5",
      roles: aux, auxChainId: 0x62, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 0x6f, segwitHrp: "", p2shVersions: [0xc4] }, targetInterval: 1,
      subsidy: dogeFamily(0n, 500_000n * COIN, 150n, 6n),
    }),
    chain({
      ...auxpow, id: ids.PEPECOIN, name: "Pepecoin", network: Network.MAIN,
      genesis: "37981c0c48b8d48965376c8a42ece9a0838daadb93ff975cb091f57f8c2a5faa",
      roles: aux, auxChainId: 0x3f, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 56, segwitHrp: "", p2shVersions: [22] }, targetInterval: 60,
      subsidy: dogeFamily(0n, 500_000n * COIN, 100_000n, 6n),
    }),
    chain({
      ...auxpow, id: ids.PEPECOIN_REGTEST, name: "Pepecoin regtest", network: Network.REGTEST,
      genesis: "770975b0f98319520694563de107ff94fd501c0d1c16f3a405868faf36b51c28",
      roles: aux, auxChainId: 0x3f, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 0x6f, segwitHrp: "", p2shVersions: [0xc4] }, targetInterval: 1,
      subsidy: dogeFamily(0n, 500_000n * COIN, 150n, 6n),
    }),
    chain({
      ...auxpow, id: ids.TRUMPOW, name: "Trumpow", network: Network.MAIN,
      genesis: "e81c430d51410470bcefcd8ecd4661bde27fb2ef14df54d48fb6c2cdaa0c1fde",
      roles: aux, auxChainId: 0xa8, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 65, segwitHrp: "", p2shVersions: [28] }, targetInterval: 60,
      subsidy: dogeFamily(0n, 1_000_000n * COIN, 100_000n, 7n),
    }),
    chain({
      ...auxpow, id: ids.TRUMPOW_REGTEST, name: "Trumpow regtest", network: Network.REGTEST,
      genesis: "0adc5031c521d2163977f517a611a6292cb87d74fbd544f8fe2684a6bb1c2d28",
      roles: aux, auxChainId: 0xa8, chainIdMask: DOGE_FAMILY_MASK,
      addresses: { p2pkh: 0x6f, segwitHrp: "", p2shVersions: [0xc4] }, targetInterval: 1,
      subsidy: dogeFamily(0n, 1_000_000n * COIN, 150n, 7n),
    }),
    chain({
      ...auxpow, id: ids.BELLSCOIN, name: "Bellscoin", network: Network.MAIN,
      genesis: "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698",
      roles: aux, auxChainId: 0x10, chainIdMask: BELLS_MASK,
      addresses: { p2pkh: 25, segwitHrp: "bel", p2shVersions: [30] }, targetInterval: 60,
      subsidy: bells(144_000n, 1000n),
    }),
    chain({
      ...auxpow, id: ids.BELLSCOIN_REGTEST, name: "Bellscoin regtest", network: Network.REGTEST,
      genesis: "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a",
      roles: aux, auxChainId: 0x10, chainIdMask: BELLS_MASK,
      addresses: { p2pkh: 0x6f, segwitHrp: "bcrt", p2shVersions: [0xc4] }, targetInterval: 60,
      subsidy: bells(0n, 5n),
    }),
    chain({
      id: ids.LITECOIN, name: "Litecoin", network: Network.MAIN, decimals: DECIMALS, algorithm: "scrypt",
      genesis: "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
      roles: [Role.PARENT], parentGate: "mweb-parent", requiredCapabilities: ["mweb"],
      addresses: { p2pkh: 48, segwitHrp: "ltc", p2shVersions: [5, 50] }, targetInterval: 150,
      subsidy: [halving(0n, 50n * COIN, 840_000n, 0n)],
    }),
    chain({
      id: ids.LITECOIN_REGTEST, name: "Litecoin regtest", network: Network.REGTEST, decimals: DECIMALS, algorithm: "scrypt",
      genesis: "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
      roles: [Role.PARENT], parentGate: "mweb-parent", requiredCapabilities: ["mweb"],
      addresses: { p2pkh: 0x6f, segwitHrp: "rltc", p2shVersions: [0xc4, 58] }, targetInterval: 150,
      subsidy: [halving(0n, 50n * COIN, 150n, 0n)],
    }),
  ];
}

/** A deep, frozen copy: a caller holding a chain cannot reach the registry's. */
function freezeChain(c: Chain): Chain {
  return Object.freeze({
    ...c,
    roles: Object.freeze([...c.roles]),
    requiredCapabilities: Object.freeze([...c.requiredCapabilities]),
    addresses: Object.freeze({ ...c.addresses, p2shVersions: Object.freeze([...c.addresses.p2shVersions]) }),
    subsidy: Object.freeze(c.subsidy.map((e) => Object.freeze({ ...e }))),
    ...(c.forkBlock ? { forkBlock: Object.freeze({ ...c.forkBlock }) } : {}),
  }) as Chain;
}

/** A set of chains keyed by chain id; immutable once built. */
export class ChainRegistry {
  private readonly chains = new Map<ChainId, Chain>();

  /**
   * Builds a registry, refusing (`registry`) an entry whose attributes are inconsistent: a bad id, genesis or fork
   * block; an id whose network suffix (-regtest, -testnet) is not its network's; decimals other than 8; an unknown
   * algorithm, role, merge scheme or block-hash function; an aux role without an aux chain id or AuxPoW; an aux chain
   * id outside its mask or equal to the z-chain's; a header format other than BITCOIN80; a subsidy schedule out of
   * order. Across entries it refuses a repeated id, a repeated (genesis, fork block) and two chains of one network
   * with one aux chain id. Address versions and segwit prefixes may be shared (dogecoin and dingocoin both use P2PKH
   * 0x1E): an address is always read for a named chain, never used to find one.
   */
  constructor(chains: Iterable<Chain>) {
    const byGenesis = new Map<string, ChainId>();
    const byAuxId = new Map<string, ChainId>();
    for (const c of chains) {
      validate(c);
      const bad = (m: string) => new TypesError("registry", `invalid registry entry: ${m}`);
      if (this.chains.has(c.id)) throw bad(`${c.id} listed twice`);
      if (c.id !== ids.ZCHAIN) {
        const k = `${c.genesis}/${c.forkBlock ? `${c.forkBlock.height}:${c.forkBlock.hash}` : ""}`;
        if (byGenesis.has(k)) throw bad(`${byGenesis.get(k)} and ${c.id} share their genesis and fork block`);
        byGenesis.set(k, c.id);
      }
      if (c.auxChainId !== undefined) {
        const k = `${c.network}/${c.auxChainId}`;
        if (byAuxId.has(k)) throw bad(`${byAuxId.get(k)} and ${c.id} share aux chain id 0x${c.auxChainId.toString(16)}`);
        byAuxId.set(k, c.id);
      }
      this.chains.set(c.id, freezeChain(c));
    }
  }

  /** The chain with `id`, or `undefined`. A plain lookup: `"__proto__"` and other inherited names are no chain. */
  lookup(id: ChainId): Chain | undefined {
    return this.chains.get(id);
  }

  /** Every chain, in registration order. */
  all(): Chain[] {
    return [...this.chains.values()];
  }

  /** The chain with `genesis` and fork block (`undefined` for none), as a driver's node reports them. */
  byGenesis(genesis: string, fork?: BlockRef): Chain | undefined {
    for (const c of this.chains.values()) {
      if (c.id === ids.ZCHAIN || c.genesis !== genesis) continue;
      if ((c.forkBlock === undefined) === (fork === undefined) && (fork === undefined || (c.forkBlock!.height === fork.height && c.forkBlock!.hash === fork.hash)))
        return c;
    }
    return undefined;
  }
}

function validate(c: Chain): void {
  const bad = (m: string) => new TypesError("registry", `invalid registry entry: ${c.id}: ${m}`);
  if (!isChainId(c.id)) throw new TypesError("registry", "invalid registry entry: not a chain id");
  if (!c.name) throw bad("no name");
  if (c.blockHash !== BlockHashFunc.SHA256D) throw bad("unknown block-hash function");
  if (c.headerFormat !== HeaderFormat.BITCOIN80) throw bad("unknown header format");
  if (c.id === ids.ZCHAIN) {
    if (c.roles.length !== 1 || c.roles[0] !== Role.AUX || c.auxChainId !== ZCHAIN_ID || c.mergeScheme !== MergeScheme.AUXPOW || c.network !== Network.ANY || c.genesis !== "")
      throw bad("the z-chain is an aux chain of id 0x534E on every network, without genesis");
    return;
  }
  if (!isLowerHexOf(c.genesis, 32)) throw bad("genesis is not 64 lowercase hex");
  if (c.forkBlock && !isLowerHexOf(c.forkBlock.hash, 32)) throw bad("fork block hash is not 64 lowercase hex");
  if (c.decimals !== DECIMALS) throw bad(`${c.decimals} decimals: every chain has 8`);
  if (!(c.targetInterval > 0)) throw bad("no target interval");
  if (c.roles.length === 0) throw bad("no role");
  if (c.auxChainId !== undefined && c.auxChainId === ZCHAIN_ID) throw bad("aux chain id 0x534E is the z-chain's");
  if (c.auxChainId !== undefined && (c.chainIdMask === 0 || versionField(c) >>> trailingZeros(c.chainIdMask) !== c.auxChainId))
    throw bad("aux chain id does not fit its chain-id mask");
  if (c.parentGate !== "" && !hasRole(c, Role.PARENT)) throw bad("a parent gate on a chain that cannot be a parent");
  if (c.network === Network.MAIN) {
    for (const suffix of ["-regtest", "-testnet"]) if (c.id.length > suffix.length && c.id.endsWith(suffix)) throw bad(`a main-net chain id does not end with ${suffix}`);
  } else if (c.network === Network.REGTEST || c.network === Network.TEST) {
    const suffix = c.network === Network.REGTEST ? "-regtest" : "-testnet";
    if (!(c.id.length > suffix.length && c.id.endsWith(suffix))) throw bad(`a test chain id ends with ${suffix}`);
  } else throw bad("unknown network");
  if (!SNP01_REGISTRY.has(c.algorithm) || isAuxAlgorithm(c.algorithm)) throw bad(`algorithm ${JSON.stringify(c.algorithm)} is not a parent proof of work of the SNP-01 registry`);
  const seen = new Set<number>();
  for (const r of c.roles) {
    if ((r !== Role.PARENT && r !== Role.AUX) || seen.has(r)) throw bad("unknown or repeated role");
    seen.add(r);
  }
  if (hasRole(c, Role.AUX) && (c.auxChainId === undefined || c.mergeScheme !== MergeScheme.AUXPOW)) throw bad("an aux chain needs an aux chain id and the AuxPoW merge scheme");
  if (c.mergeScheme !== MergeScheme.AUXPOW && c.mergeScheme !== MergeScheme.UNSPECIFIED) throw bad("unknown merge scheme");
  if (!/^[a-z]*$/.test(c.addresses.segwitHrp)) throw bad("segwit prefix is not lowercase letters");
  if (c.addresses.p2shVersions.includes(c.addresses.p2pkh)) throw bad("P2PKH version is also a P2SH version");
  if (c.subsidy.length === 0 || c.subsidy[0]!.from !== 0n) throw bad("the subsidy schedule starts at height 0");
  c.subsidy.forEach((e, i) => {
    if (i > 0 && e.from <= c.subsidy[i - 1]!.from) throw bad("subsidy eras out of order");
    if (e.kind === "halving" && e.interval === 0n) throw bad("a halving era needs an interval");
    if (e.kind !== "fixed" && e.kind !== "halving" && e.kind !== "unmodelled") throw bad("unknown subsidy era kind");
  });
}

let defaultRegistry: ChainRegistry | undefined;

/** The built-in registry: the z-chain and the six chains on main net and regtest. */
export function defaultChainRegistry(): ChainRegistry {
  return (defaultRegistry ??= new ChainRegistry(builtin()));
}
