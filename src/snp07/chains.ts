/**
 * The chain facts SNP-07 needs from the `sharenote.types.v1` registry (go-sharenote `types`): chain ids, roles,
 * networks, proofs of work, AuxPoW chain ids and version-field masks, block hashes, and group validation with its
 * rollable version mask.
 *
 * MERGE NOTE (P3.7): a minimal internal stand-in for the SDK's types module, which the SNP-03…06 port
 * (branch p3/js-types…) adds; at the merge that module wins and this file's users switch to it.
 *
 * @internal
 * @module
 */
import { sha256d } from "../snp01/index.js";
import { ZCHAIN_ID } from "../snp02/index.js";
import { MAX_AUX_HEIGHT, heightFor } from "../snp02/index.js";

/** A chain id: lowercase letters and digits in hyphen-joined segments, starting with a letter, at most 32 bytes. */
export type ChainId = string;

/** The longest chain id, in bytes. */
export const MAX_CHAIN_ID_LEN = 32;

/** Whether `s` follows the chain id grammar (nothing about whether a registry knows it). */
export function isChainId(s: string): boolean {
  return s.length > 0 && s.length <= MAX_CHAIN_ID_LEN && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(s);
}

/** `sharenote.types.v1.Network`. */
export const Network = { UNSPECIFIED: 0, MAIN: 1, TEST: 2, REGTEST: 3 } as const;
/** `sharenote.types.v1.Role`. */
export const Role = { PARENT: 1, AUX: 2 } as const;

/** One registry entry, as SNP-07 reads it. */
export interface Chain {
  readonly id: ChainId;
  readonly name: string;
  readonly network: number;
  /** The proof of work of its headers in the SNP-01 registry ("scrypt"); "" for the z-chain. */
  readonly algorithm: string;
  readonly roles: readonly number[];
  /** The AuxPoW chain id, when it has one. */
  readonly auxChainId?: number;
  /** Version bits its node reads a chain id from (0: none). */
  readonly chainIdMask: number;
  /** The version bit marking an AuxPoW block (0: none). */
  readonly auxpowFlag: number;
  /** `MergeScheme`: 1 = AuxPoW, 0 = not mergeable. */
  readonly mergeScheme: number;
  /** A build gate its parent groups need ("" = none). */
  readonly parentGate: string;
}

/** BIP-320's general-purpose version bits. */
export const BIP320_VERSION_MASK = 0x1fffe000;

const DOGE = 0xffff0000;
const BELLS = 0x001f0000;
const FLOKI = 0x003f0000;
const AUXPOW = 1 << 8;
const P = Role.PARENT;
const A = Role.AUX;

function chain(id: string, name: string, network: number, roles: number[], auxChainId: number | undefined, mask: number, extra: Partial<Chain> = {}): Chain {
  return Object.freeze({
    id,
    name,
    network,
    algorithm: "scrypt",
    roles: Object.freeze(roles),
    auxChainId,
    chainIdMask: mask,
    auxpowFlag: auxChainId === undefined ? 0 : AUXPOW,
    mergeScheme: auxChainId === undefined ? 0 : 1,
    parentGate: "",
    ...extra,
  });
}

const BUILTIN: readonly Chain[] = [
  chain("zchain", "z-chain", Network.UNSPECIFIED, [A], ZCHAIN_ID, 0, { algorithm: "", auxpowFlag: 0 }),
  chain("flokicoin", "Flokicoin", Network.MAIN, [P, A], 0x21, FLOKI),
  chain("flokicoin-regtest", "Flokicoin regtest", Network.REGTEST, [P, A], 0x21, FLOKI),
  chain("dogecoin", "Dogecoin", Network.MAIN, [A], 0x62, DOGE),
  chain("dogecoin-regtest", "Dogecoin regtest", Network.REGTEST, [A], 0x62, DOGE),
  chain("pepecoin", "Pepecoin", Network.MAIN, [A], 0x3f, DOGE),
  chain("pepecoin-regtest", "Pepecoin regtest", Network.REGTEST, [A], 0x3f, DOGE),
  chain("trumpow", "Trumpow", Network.MAIN, [A], 0xa8, DOGE),
  chain("trumpow-regtest", "Trumpow regtest", Network.REGTEST, [A], 0xa8, DOGE),
  chain("bellscoin", "Bellscoin", Network.MAIN, [A], 0x10, BELLS),
  chain("bellscoin-regtest", "Bellscoin regtest", Network.REGTEST, [A], 0x10, BELLS),
  chain("litecoin", "Litecoin", Network.MAIN, [P], undefined, 0, { parentGate: "mweb-parent" }),
  chain("litecoin-regtest", "Litecoin regtest", Network.REGTEST, [P], undefined, 0, { parentGate: "mweb-parent" }),
];

/** A group refusal; `kind` names the rule. */
export class GroupError extends Error {
  constructor(
    readonly kind: "unknown-chain" | "role" | "parent-gate" | "duplicate" | "network" | "algorithm" | "alias" | "aux-separation",
    message: string,
  ) {
    super(`types: ${message}`);
    this.name = "GroupError";
  }
}

/** A validated group: parent, aux chains, aux tree height, rollable version mask, the SNP-02 algorithm. */
export interface Group {
  readonly parent: Chain;
  readonly aux: readonly Chain[];
  readonly auxHeight: number;
  readonly versionMask: number;
  readonly algorithm: string;
}

const trailingZeros = (m: number) => (m === 0 ? 32 : 31 - Math.clz32(m & -m));

/** The chain id reader's node reads from a version field. */
export function readChainId(reader: Chain, version: number): number {
  if (reader.chainIdMask === 0) return 0;
  return ((version & reader.chainIdMask) >>> 0) >>> trailingZeros(reader.chainIdMask);
}

/** The version field bits `c` writes its chain id in. */
export function versionField(c: Chain): number {
  if (c.auxChainId === undefined || c.chainIdMask === 0) return 0;
  return ((c.auxChainId << trailingZeros(c.chainIdMask)) & c.chainIdMask) >>> 0;
}

/** Whether reader's node would take other's chain id for its own (M-11). */
export function aliases(reader: Chain, other: Chain): boolean {
  if (reader.auxChainId === undefined || other.auxChainId === undefined || reader.chainIdMask === 0 || other.chainIdMask === 0) return false;
  return readChainId(reader, versionField(other)) === reader.auxChainId;
}

/** A chain registry. */
export class Registry {
  private readonly chains: ReadonlyMap<ChainId, Chain>;
  constructor(chains: readonly Chain[]) {
    this.chains = new Map(chains.map((c) => [c.id, c]));
  }

  /** The entry of `id`. */
  lookup(id: ChainId): Chain | undefined {
    return this.chains.get(id);
  }

  /** The block hash of an 80-byte header of a chain (SHA-256d, raw byte order); undefined for another size. */
  blockHash(header: Uint8Array): Uint8Array | undefined {
    return header.length === 80 ? sha256d(header) : undefined;
  }

  /**
   * Validates a group of merged chains (N-6, N-14, M-11, B-4, B-7): every chain known, the parent able to be one
   * and not gated off, every aux chain able to be one (never the z-chain), none twice, one network, one proof of
   * work, no chain id read as another's under a node's mask, the aux chain ids with the z-chain's separate within
   * height 8. Throws {@link GroupError}.
   */
  checkGroup(parentId: ChainId, auxIds: readonly ChainId[], gates: readonly string[] = []): Group {
    const p = this.lookup(parentId);
    if (!p) throw new GroupError("unknown-chain", `chain not in the registry: ${JSON.stringify(parentId)}`);
    if (!p.roles.includes(Role.PARENT)) throw new GroupError("role", `${p.name} cannot be a parent`);
    if (p.parentGate !== "" && !gates.includes(p.parentGate)) throw new GroupError("parent-gate", `${p.name} as a parent needs ${p.parentGate}`);
    const algorithm = `${p.algorithm}-aux`;
    if (algorithm !== "scrypt-aux" && algorithm !== "sha256d-aux") throw new GroupError("algorithm", `no merged algorithm for ${p.name}`);
    const listed = new Set<ChainId>([parentId]);
    const aux: Chain[] = [];
    for (const id of auxIds) {
      const c = this.lookup(id);
      if (!c) throw new GroupError("unknown-chain", `chain not in the registry: ${JSON.stringify(id)}`);
      if (id === "zchain") throw new GroupError("role", "the z-chain is always in the aux tree and is never listed");
      if (listed.has(id)) throw new GroupError("duplicate", `${c.name} listed twice`);
      if (!c.roles.includes(Role.AUX)) throw new GroupError("role", `${c.name} cannot be an aux chain`);
      if (c.network !== p.network) throw new GroupError("network", `${c.name} with ${p.name}`);
      if (c.algorithm !== p.algorithm) throw new GroupError("algorithm", `${c.name} (${c.algorithm}) with ${p.name} (${p.algorithm})`);
      listed.add(id);
      aux.push(c);
    }
    const members = [p, ...aux];
    for (const r of members) for (const o of members) if (r.id !== o.id && aliases(r, o)) throw new GroupError("alias", `${o.name}'s id reads as ${r.name}'s`);
    const tree = [this.lookup("zchain")!, ...aux];
    let auxHeight: number;
    try {
      auxHeight = heightFor(tree.map((c) => c.auxChainId!), MAX_AUX_HEIGHT);
    } catch (e) {
      throw new GroupError("aux-separation", (e as Error).message);
    }
    let versionMask = (BIP320_VERSION_MASK & ~p.chainIdMask & ~p.auxpowFlag) >>> 0;
    for (const c of aux) versionMask = (versionMask & ~(c.chainIdMask | c.auxpowFlag)) >>> 0;
    return { parent: p, aux, auxHeight, versionMask, algorithm };
  }
}

/** The built-in registry. */
export const DEFAULT_REGISTRY = new Registry(BUILTIN);
