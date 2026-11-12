/**
 * **Identity** — a role-neutral discovery profile (kind `10500`, SNP-02).
 *
 * One **replaceable** event in which any pubkey declares the algorithms it works
 * (`g`, the discovery key), the roles it plays (`role`), where to reach it
 * (`endpoint`), and where to pay it (`addr`). It carries **no proof and confers
 * no trust** — a counterparty discovers an Identity, then trusts only the
 * `ATTRIBUTED` Sharenotes that pubkey has signed. Standing is **computed**
 * ({@link computeStanding}), never read from this event.
 *
 * Replaces the superseded miner (`10520`) + pool (`10521`) kinds with one
 * role-neutral kind.
 */
import { SharenoteError } from "./errors.js";
import { type Tags } from "./kinds.js";
import { labelFromDifficulty } from "./snp01/label.js";
import { type AlgorithmEntry } from "./registry.js";
import {
  type SharenoteEventLike,
  type VerifySharenoteOptions,
  verifySharenote,
} from "./snp01/sharenote.js";

/** A reachability hint (`["endpoint", "<uri>", "<type>"]`). */
export interface IdentityEndpoint {
  /** The endpoint URI. */
  uri: string;
  /** The endpoint type, e.g. `relay`, `stratum`, `http`. */
  type: string;
}

/** An advisory receiving address (`["addr", "<system>", "<address>"]`). */
export interface IdentityAddr {
  /** A **decimal** chain/system id (never hex — SNP-01 §Wire Conventions). */
  system: string;
  /** That system's native address. */
  address: string;
}

/** A kind-0-style profile (the Identity `content`, all fields optional). */
export interface IdentityProfile {
  name: string;
  about: string;
  picture: string;
  website: string;
}

/** A pubkey's self-declared, replaceable discovery profile (kind 10500). */
export interface Identity {
  /** The schema version (the `v` tag). */
  version: string;
  /** Algorithms this identity works — lowercase registry ids; the `#g` key. */
  algorithms: string[];
  /** Advisory capabilities, e.g. `minter`, `issuer`. */
  roles: string[];
  /** Reachability hints. */
  endpoints: IdentityEndpoint[];
  /** Advisory receiving addresses. */
  addrs: IdentityAddr[];
  /** Optional kind-0-style metadata (empty fields ⇒ no `content`). */
  profile: IdentityProfile;
}

/** Create an {@link IdentityProfile}, filling defaults for omitted fields. */
export function createIdentityProfile(partial?: Partial<IdentityProfile>): IdentityProfile {
  return { name: "", about: "", picture: "", website: "", ...partial };
}

/** Create an {@link Identity}, filling defaults for omitted fields. */
export function createIdentity(partial?: Partial<Identity>): Identity {
  return {
    version: partial?.version ?? "1",
    algorithms: partial?.algorithms ? [...partial.algorithms] : [],
    roles: partial?.roles ? [...partial.roles] : [],
    endpoints: partial?.endpoints ? [...partial.endpoints] : [],
    addrs: partial?.addrs ? [...partial.addrs] : [],
    profile: createIdentityProfile(partial?.profile),
  };
}

/**
 * Create a minter-flavoured {@link Identity} (kind 10500) — a role-neutral
 * profile that defaults its `role` to `minter` when none is given. The merged
 * replacement for the superseded miner identity (`10520`).
 */
export function createMinerIdentity(partial?: Partial<Identity>): Identity {
  const identity = createIdentity(partial);
  if (identity.roles.length === 0) identity.roles = ["minter"];
  return identity;
}

/**
 * Create an issuer-flavoured {@link Identity} (kind 10500) — a role-neutral
 * profile that defaults its `role` to `issuer` when none is given. The merged
 * replacement for the superseded pool identity (`10521`).
 */
export function createPoolIdentity(partial?: Partial<Identity>): Identity {
  const identity = createIdentity(partial);
  if (identity.roles.length === 0) identity.roles = ["issuer"];
  return identity;
}

/**
 * Encode an {@link Identity} as Nostr event tags: `["v",…]`, one `["g",…]` per
 * algorithm (lowercase), one `["role",…]` per role, one
 * `["endpoint",<uri>,<type>]` and one `["addr",<system>,<address>]` each.
 */
export function buildIdentityTags(identity: Identity): Tags {
  const tags: string[][] = [["v", identity.version || "1"]];
  for (const g of identity.algorithms) tags.push(["g", g.toLowerCase()]);
  for (const role of identity.roles) tags.push(["role", role]);
  for (const ep of identity.endpoints) tags.push(["endpoint", ep.uri, ep.type]);
  for (const addr of identity.addrs) tags.push(["addr", addr.system, addr.address]);
  return tags;
}

/** Encode an {@link Identity}'s profile as the event `content` (JSON or empty). */
export function buildIdentityContent(identity: Identity): string {
  const { name, about, picture, website } = identity.profile;
  if (!name && !about && !picture && !website) return "";
  const out: Record<string, string> = {};
  if (name) out.name = name;
  if (about) out.about = about;
  if (picture) out.picture = picture;
  if (website) out.website = website;
  return JSON.stringify(out);
}

/**
 * Decode Nostr event tags into an {@link Identity}. A tag this profile does not
 * define is **ignored** (V3). `g` values are lowercased.
 */
export function parseIdentityTags(tags: Tags): Identity {
  const identity = createIdentity({ version: "" });
  for (const tag of tags) {
    if (!tag.length) continue;
    const key = tag[0];
    if (key === "v") {
      if (identity.version === "" && tag.length >= 2) identity.version = tag[1];
    } else if (key === "g" && tag.length >= 2) {
      identity.algorithms.push(tag[1].toLowerCase());
    } else if (key === "role" && tag.length >= 2) {
      identity.roles.push(tag[1]);
    } else if (key === "endpoint" && tag.length >= 2) {
      identity.endpoints.push({ uri: tag[1], type: tag[2] ?? "" });
    } else if (key === "addr" && tag.length >= 3) {
      identity.addrs.push({ system: tag[1], address: tag[2] });
    }
  }
  if (identity.version === "") identity.version = "1";
  return identity;
}

/** Merge profile metadata parsed from the event `content` into `identity`. */
export function parseIdentityContent(content: string, identity: Identity): void {
  if (!content) return;
  const parsed = JSON.parse(content) as Partial<IdentityProfile>;
  identity.profile.name = parsed.name || "";
  identity.profile.about = parsed.about || "";
  identity.profile.picture = parsed.picture || "";
  identity.profile.website = parsed.website || "";
}

/**
 * Validate an Identity (kind 10500) event against SNP-02's shape rules (V3):
 * **exactly one** `v`; every `g` value lowercase; every `addr` `<system>` a
 * decimal integer; and, when non-empty, `content` valid JSON. An **unknown tag
 * is ignored, never a rejection**. The Identity **proves nothing** — it has no
 * other hard checks (V4).
 *
 * @throws a {@link SharenoteError} on the first violation.
 */
export function validateIdentityEvent(content: string, tags: Tags): void {
  if (content) {
    try {
      JSON.parse(content);
    } catch {
      throw new SharenoteError("identity content must be valid JSON (V3)");
    }
  }
  let vCount = 0;
  for (const tag of tags) {
    if (!tag.length) continue;
    if (tag[0] === "v") {
      vCount += 1;
    } else if (tag[0] === "g") {
      const g = tag[1] ?? "";
      if (g !== g.toLowerCase()) {
        throw new SharenoteError(`identity g value "${g}" must be lowercase (V3)`);
      }
    } else if (tag[0] === "addr") {
      const system = tag[1] ?? "";
      if (!/^\d+$/.test(system)) {
        throw new SharenoteError(`identity addr system "${system}" must be decimal (V3)`);
      }
    }
  }
  if (vCount !== 1) {
    throw new SharenoteError("identity requires exactly one v tag (V3)");
  }
}

/** Whether an {@link Identity} declares it works algorithm `g` (discovery). */
export function identityWorksAlgorithm(identity: Identity, g: string): boolean {
  return identity.algorithms.includes(g.toLowerCase());
}

/**
 * The relay-native discovery filter for identities that work the given
 * algorithms: `{"kinds":[10500],"#g":[…]}` (tag-value OR). A relay answers it
 * from the indexed `g` tag without parsing event bodies (SNP-02 §Discovery).
 */
export function discoveryFilter(algorithms: readonly string[]): {
  kinds: number[];
  "#g": string[];
} {
  return { kinds: [10500], "#g": algorithms.map((g) => g.toLowerCase()) };
}

/** A pubkey's share, as consumed by {@link computeStanding}. */
export interface StandingShare extends SharenoteEventLike {}

/** The computed standing of a pubkey in one algorithm (SNP-02 §Reputation). */
export interface StandingResult {
  /** The count of distinct `ATTRIBUTED` proof hashes in this algorithm. */
  n: number;
  /** The exact `D`-sum `Σ 2²⁵⁶ / to_int(H)` over those distinct hashes. */
  dSum: bigint;
  /** The display label of `dSum` (a projection; never a value — A2). */
  label: string;
}

/**
 * Compute a pubkey's **standing** in one algorithm from the shares it has
 * signed (SNP-02 §Reputation / SNP-01 A1): verify each share, keep only
 * `ATTRIBUTED`, restrict to the given `algorithm`, **dedup by proof hash `H`**,
 * and **sum exact `D`** as a `bigint`. Standing is computed, never asserted — a
 * re-publish (same `H`), another algorithm, an `UNATTRIBUTED` (header-class
 * Tier-1), and a wrong-identity `REJECT` note all contribute **zero**.
 *
 * `shares` are assumed to be a single pubkey's notes (the `{authors:[P]}`
 * result). Each share's `pubkey` is its signer. Signature verification (A4) is
 * the caller's responsibility (see {@link verifyEvent}).
 */
export function computeStanding(
  shares: readonly StandingShare[],
  algorithm: string,
  opts?: VerifySharenoteOptions
): StandingResult {
  const target = algorithm.toLowerCase();
  const seen = new Map<string, bigint>(); // distinct H -> D
  for (const share of shares) {
    const result = verifySharenote(share, opts);
    if (result.verdict !== "ATTRIBUTED") continue;
    if (result.algorithm !== target) continue;
    if (!result.H || result.difficulty === undefined) continue;
    if (!seen.has(result.H)) seen.set(result.H, result.difficulty);
  }
  let dSum = 0n;
  for (const d of seen.values()) dSum += d;
  return {
    n: seen.size,
    dSum,
    label: dSum > 0n ? labelFromDifficulty(dSum) : "0z00",
  };
}

export type { AlgorithmEntry };
