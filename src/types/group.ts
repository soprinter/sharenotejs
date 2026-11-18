/**
 * Group validation at configuration time (N-6, N-14, M-11, B-4, B-7): one parent and the aux chains its coinbase
 * commits, the z-chain always in the aux tree.
 *
 * @module
 */
import { CollisionError, MAX_AUX_HEIGHT, heightFor, isAuxAlgorithm } from "../snp02/index.js";
import { type ChainId, ZCHAIN } from "./chainid.js";
import { TypesError } from "./errors.js";
import { type Chain, type ChainRegistry, Role, hasRole, readChainId, safeVersionMask, versionField } from "./registry.js";

/** The highest aux tree a group may need (snp02's cap, 8: at most 256 leaves). Today's chains with the z-chain need 4. */
export { MAX_AUX_HEIGHT };

/** A validated group of merged chains. */
export interface Group {
  readonly parent: Chain;
  /** In the order configured. */
  readonly aux: readonly Chain[];
  /** The height of the aux tree holding the z-chain and the aux chains (at most {@link MAX_AUX_HEIGHT}). */
  readonly auxHeight: number;
  /** The version bits a miner may roll on the group's parent headers (B-4). */
  readonly versionMask: number;
  /** The group's SNP-02 algorithm: the parent's proof of work with `-aux`. */
  readonly algorithm: string;
}

/**
 * Whether `reader`'s node would take `other`'s chain id for its own: `other`'s id, in the version field `other`
 * writes it in, read through `reader`'s chain-id mask, equals `reader`'s id (M-11). A chain without an aux chain id,
 * or a reader without a mask, never aliases.
 */
export function aliases(reader: Chain, other: Chain): boolean {
  if (reader.auxChainId === undefined || other.auxChainId === undefined || reader.chainIdMask === 0 || other.chainIdMask === 0) return false;
  return readChainId(reader, versionField(other)) === reader.auxChainId;
}

const popcount = (m: number): number => {
  let n = 0;
  for (let x = m >>> 0; x; x >>>= 1) n += x & 1;
  return n;
};

/**
 * Validates a group of merged chains: every chain known (`unknown_chain`); the parent can be a parent (`group_role`)
 * and its gate, if any, is among `gates` (`parent_gate`; none is enabled in v1); every aux chain can be an aux chain,
 * the z-chain never listed (`group_role`); no chain listed twice (`group_duplicate`); one network (`group_network`)
 * and one proof of work (`group_algorithm`); no chain's id read as another's under a node's mask (`chain_id_alias`);
 * the aux ids with the z-chain's separate within height {@link MAX_AUX_HEIGHT} (`aux_separation`). A refusal names
 * the chains, for the operator.
 */
export function checkGroup(reg: ChainRegistry, parent: ChainId, aux: readonly ChainId[], gates: readonly string[] = []): Group {
  const p = reg.lookup(parent);
  if (!p) throw new TypesError("unknown_chain", `chain not in the registry: ${JSON.stringify(parent)}`);
  if (!hasRole(p, Role.PARENT)) throw new TypesError("group_role", `${p.name} cannot be a parent`);
  if (p.parentGate !== "" && !gates.includes(p.parentGate)) throw new TypesError("parent_gate", `${p.name} as a parent needs ${JSON.stringify(p.parentGate)}, not enabled in this build`);
  const algorithm = `${p.algorithm}-aux`;
  if (!isAuxAlgorithm(algorithm)) throw new TypesError("group_algorithm", `no merged algorithm for ${p.name}'s ${JSON.stringify(p.algorithm)}`);
  const listed = new Set<ChainId>([parent]);
  const auxChains: Chain[] = [];
  for (const id of aux) {
    const c = reg.lookup(id);
    if (!c) throw new TypesError("unknown_chain", `chain not in the registry: ${JSON.stringify(id)}`);
    if (id === ZCHAIN) throw new TypesError("group_role", "the z-chain is always in the aux tree and is never listed");
    if (listed.has(id)) throw new TypesError("group_duplicate", `chain listed twice in a group: ${c.name}`);
    if (!hasRole(c, Role.AUX)) throw new TypesError("group_role", `${c.name} cannot be an aux chain`);
    if (c.network !== p.network) throw new TypesError("group_network", `chains of different networks in a group: ${c.name} with ${p.name}`);
    if (c.algorithm !== p.algorithm) throw new TypesError("group_algorithm", `chains of different proofs of work in a group: ${c.name} with ${p.name}`);
    listed.add(id);
    auxChains.push(c);
  }
  const members = [p, ...auxChains];
  for (const reader of members)
    for (const other of members)
      if (reader.id !== other.id && aliases(reader, other))
        throw new TypesError("chain_id_alias", `${other.name}'s id reads as ${reader.name}'s under ${reader.name}'s ${popcount(reader.chainIdMask)}-bit mask`);
  const tree = [reg.lookup(ZCHAIN)!, ...auxChains];
  let auxHeight: number;
  try {
    auxHeight = heightFor(tree.map((c) => c.auxChainId!), MAX_AUX_HEIGHT);
  } catch (e) {
    if (!(e instanceof CollisionError)) throw e;
    const [i, j] = [tree.findIndex((c) => c.auxChainId === e.a), tree.findIndex((c) => c.auxChainId === e.b)].sort((x, y) => x - y);
    throw new TypesError("aux_separation", `${tree[j!]!.name} collides with ${tree[i!]!.name} within height ${e.max} (the cap)`);
  }
  let versionMask = safeVersionMask(p);
  for (const c of auxChains) versionMask = (versionMask & ~(c.chainIdMask | c.auxPowFlag)) >>> 0;
  return Object.freeze({ parent: p, aux: Object.freeze(auxChains), auxHeight, versionMask, algorithm });
}
