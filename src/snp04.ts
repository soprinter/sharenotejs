/**
 * **Accounting** — verifiable receipts (kind `1735`, SNP-04).
 *
 * One parameterized kind carries three statement types, selected by the `acct`
 * tag: an **aggregate** (a deduped, same-algorithm `D`-sum of work), a **split**
 * (a deterministic reward apportionment), and a **payout** (a settlement
 * record). The **arithmetic** is the one normative part — every aggregate and
 * split is **recomputable from the public notes it cites** (SNP-01 A6), so a
 * watchtower holds an accountant honest with no cooperation.
 *
 * Supersedes the prior pool-bookkeeping kinds (`35500`/`35501`/`35503`/`35504`/
 * `35505`).
 */
import { SharenoteError } from "./errors.js";
import { type Tags } from "./kinds.js";
import { TWO_256, labelFromDifficulty } from "./snp01/label.js";

/** The three statement types carried by kind 1735, by their `acct` value. */
export type AccountingType = "aggregate" | "split" | "payout";

/** An `aggregate` — a deduped, same-algorithm `D`-sum of work. */
export interface Aggregate {
  version: string;
  /** The single algorithm the work is counted in (`g`). */
  algorithm: string;
  /** The Work Offer the work answers (`o`), or empty. */
  offerId: string;
  /** Chain / reward-source id (`c`, decimal), or empty. */
  chain: string;
  /** Block height (`b`, decimal), or empty. */
  block: string;
  /** The Sharenote event ids in the set (`note`, 1+). */
  notes: string[];
  /** The count of **distinct** proof hashes after dedup (`n`). */
  n: string;
  /** The deduped `D`-sum as a display label (`total`). */
  total: string;
}

/** One `slice` of a split: a recipient/item, its amount, and its backing notes. */
export interface Slice {
  /** The recipient / item id. */
  id: string;
  /** The amount in base units. */
  amount: bigint;
  /** The ids of the Sharenotes whose weights back this slice (1+). */
  noteIds: string[];
}

/** A `split` — a deterministic apportionment of a reward. */
export interface Split {
  version: string;
  /** The single algorithm (`g`). */
  algorithm: string;
  /** The Work Offer the reward settles (`o`), or empty. */
  offerId: string;
  /** `R`, base units apportioned (`reward`). */
  reward: bigint;
  /** The slices; `Σ amount` MUST equal `reward`. */
  slices: Slice[];
  /** Advisory maturity height (`mature`), or empty. */
  mature: string;
}

/** A `settle` tuple — fixed 4 elements; confirmed ⇔ `height` non-empty. */
export interface Settle {
  /** The txid or app ref. */
  ref: string;
  /** Block height, or `""` while unconfirmed. */
  height: string;
  /** Block hash, or `""` while unconfirmed. */
  blockHash: string;
}

/** A `payout` — a settlement record for one party. */
export interface Payout {
  version: string;
  /** The settled party — identity pubkey (hex) or settlement address (`y`). */
  payee: string;
  /** **Net** base units settled to `payee` (`amount`). */
  amount: bigint;
  /** Network fee attributed to this payout (`fee`), or `null`. */
  fee: bigint | null;
  /** The `slice` / owed reference being settled (`for`, **gross**), or empty. */
  forRef: string;
  /** The settlement record (`settle`). */
  settle: Settle;
}

/** A parsed Accounting event, discriminated by `type`. */
export type Accounting =
  | ({ type: "aggregate" } & Aggregate)
  | ({ type: "split" } & Split)
  | ({ type: "payout" } & Payout);

/** Parse a decimal string into an exact `bigint`, throwing on malformed input. */
function parseBigInt(value: string, field: string): bigint {
  if (!/^-?\d+$/.test(value.trim())) {
    throw new SharenoteError(`${field} is not an integer: "${value}"`);
  }
  return BigInt(value.trim());
}

// ── Creators ────────────────────────────────────────────────────────────────

/** Create an {@link Aggregate}, filling defaults for omitted fields. */
export function createAggregate(partial?: Partial<Aggregate>): Aggregate {
  return {
    version: "1",
    algorithm: "",
    offerId: "",
    chain: "",
    block: "",
    notes: [],
    n: "",
    total: "",
    ...partial,
  };
}

/** Create a {@link Split}, filling defaults for omitted fields. */
export function createSplit(partial?: Partial<Split>): Split {
  return {
    version: "1",
    algorithm: "",
    offerId: "",
    reward: 0n,
    slices: [],
    mature: "",
    ...partial,
  };
}

/** Create a {@link Payout}, filling defaults for omitted fields. */
export function createPayout(partial?: Partial<Payout>): Payout {
  return {
    version: "1",
    payee: "",
    amount: 0n,
    fee: null,
    forRef: "",
    settle: { ref: "", height: "", blockHash: "" },
    ...partial,
  };
}

// ── Builders ────────────────────────────────────────────────────────────────

/** Encode an {@link Aggregate} as kind-1735 tags (`acct = aggregate`). */
export function buildAggregateTags(agg: Aggregate): Tags {
  if (!agg.algorithm) throw new SharenoteError("aggregate requires an algorithm (g)");
  if (agg.notes.length === 0) throw new SharenoteError("aggregate requires at least one note");
  const tags: string[][] = [
    ["v", agg.version || "1"],
    ["acct", "aggregate"],
    ["g", agg.algorithm.toLowerCase()],
  ];
  if (agg.offerId) tags.push(["o", agg.offerId]);
  if (agg.chain) tags.push(["c", agg.chain]);
  if (agg.block) tags.push(["b", agg.block]);
  for (const note of agg.notes) tags.push(["note", note]);
  tags.push(["n", agg.n || String(agg.notes.length)]);
  tags.push(["total", agg.total.toLowerCase()]);
  return tags;
}

/** Encode a {@link Split} as kind-1735 tags (`acct = split`). */
export function buildSplitTags(split: Split): Tags {
  if (!split.algorithm) throw new SharenoteError("split requires an algorithm (g)");
  if (split.slices.length === 0) throw new SharenoteError("split requires at least one slice");
  const tags: string[][] = [
    ["v", split.version || "1"],
    ["acct", "split"],
    ["g", split.algorithm.toLowerCase()],
  ];
  if (split.offerId) tags.push(["o", split.offerId]);
  tags.push(["reward", String(split.reward)]);
  for (const slice of split.slices) {
    if (slice.noteIds.length === 0) {
      throw new SharenoteError(`split slice "${slice.id}" must cite at least one note`);
    }
    tags.push(["slice", slice.id, String(slice.amount), ...slice.noteIds]);
  }
  if (split.mature) tags.push(["mature", split.mature]);
  return tags;
}

/** Encode a {@link Payout} as kind-1735 tags (`acct = payout`). */
export function buildPayoutTags(payout: Payout): Tags {
  if (!payout.payee) throw new SharenoteError("payout requires a payee (y)");
  const tags: string[][] = [
    ["v", payout.version || "1"],
    ["acct", "payout"],
    ["y", payout.payee],
    ["amount", String(payout.amount)],
  ];
  if (payout.fee !== null) tags.push(["fee", String(payout.fee)]);
  if (payout.forRef) tags.push(["for", payout.forRef]);
  // `settle` is a fixed 4-element tuple: ["settle", ref, height|'' , blockhash|''].
  tags.push(["settle", payout.settle.ref, payout.settle.height, payout.settle.blockHash]);
  return tags;
}

// ── Parser ──────────────────────────────────────────────────────────────────

/** The `acct` discriminator of a kind-1735 event's tags, or `undefined`. */
export function accountingType(tags: Tags): AccountingType | undefined {
  for (const tag of tags) {
    if (tag.length >= 2 && tag[0] === "acct") {
      const t = tag[1];
      if (t === "aggregate" || t === "split" || t === "payout") return t;
    }
  }
  return undefined;
}

/**
 * Decode Nostr event tags into a discriminated {@link Accounting} statement,
 * keyed on the `acct` tag.
 *
 * @throws a {@link SharenoteError} when the `acct` tag is missing or unknown.
 */
export function parseAccountingTags(tags: Tags): Accounting {
  const type = accountingType(tags);
  if (!type) throw new SharenoteError("accounting event is missing a valid acct tag");

  if (type === "aggregate") {
    const agg = createAggregate({ version: "" });
    for (const tag of tags) {
      if (tag.length < 2) continue;
      const [key, value] = tag;
      if (key === "v") agg.version ||= value;
      else if (key === "g") agg.algorithm = value.toLowerCase();
      else if (key === "o") agg.offerId = value;
      else if (key === "c") agg.chain = value;
      else if (key === "b") agg.block = value;
      else if (key === "note") agg.notes.push(value);
      else if (key === "n") agg.n = value;
      else if (key === "total") agg.total = value.toLowerCase();
    }
    if (!agg.version) agg.version = "1";
    return { type, ...agg };
  }

  if (type === "split") {
    const split = createSplit({ version: "" });
    for (const tag of tags) {
      const key = tag[0];
      if (key === "v" && tag.length >= 2) split.version ||= tag[1];
      else if (key === "g" && tag.length >= 2) split.algorithm = tag[1].toLowerCase();
      else if (key === "o" && tag.length >= 2) split.offerId = tag[1];
      else if (key === "reward" && tag.length >= 2) split.reward = parseBigInt(tag[1], "reward");
      else if (key === "mature" && tag.length >= 2) split.mature = tag[1];
      else if (key === "slice" && tag.length >= 3) {
        split.slices.push({
          id: tag[1],
          amount: parseBigInt(tag[2], "slice amount"),
          noteIds: tag.slice(3).filter((s) => s !== ""),
        });
      }
    }
    if (!split.version) split.version = "1";
    return { type, ...split };
  }

  // payout
  const payout = createPayout({ version: "" });
  for (const tag of tags) {
    const key = tag[0];
    if (key === "v" && tag.length >= 2) payout.version ||= tag[1];
    else if (key === "y" && tag.length >= 2) payout.payee = tag[1];
    else if (key === "amount" && tag.length >= 2) payout.amount = parseBigInt(tag[1], "amount");
    else if (key === "fee" && tag.length >= 2) payout.fee = parseBigInt(tag[1], "fee");
    else if (key === "for" && tag.length >= 2) payout.forRef = tag[1];
    else if (key === "settle" && tag.length >= 2) {
      payout.settle = { ref: tag[1], height: tag[2] ?? "", blockHash: tag[3] ?? "" };
    }
  }
  if (!payout.version) payout.version = "1";
  return { type, ...payout };
}

// ── Arithmetic (the normative part, SNP-01 §Z-Arithmetic) ───────────────────

/** Interpret a proof hash hex as a big-endian 256-bit integer. */
function hashToInt(H: string): bigint {
  const value = BigInt(`0x${H.trim().toLowerCase()}`);
  if (value <= 0n) throw new SharenoteError("proof hash must be positive");
  return value;
}

/**
 * A note's fixed-point difficulty **weight** `w = ⌊2²⁵⁶ · 2¹²⁸ / to_int(H)⌋`
 * (SNP-01 §Z-Arithmetic) — the basis of every apportionment. The `2¹²⁸` headroom
 * is far beyond any realizable reward, so integer weights never lose precision
 * at the rounding boundary.
 */
export function noteWeight(H: string): bigint {
  return (TWO_256 << 128n) / hashToInt(H);
}

/** A slice described by its backing notes' proof hashes, for allocation. */
export interface SliceHashes {
  /** The proof hashes `H` of the notes backing this slice (1+). */
  hashes: string[];
}

/**
 * Apportion `reward` (base units) across slices by the **fixed-point
 * largest-remainder** law (SNP-01 §Z-Arithmetic / SNP-04): weight each slice by
 * `Σ ⌊2²⁵⁶·2¹²⁸/H⌋` over its notes, floor each share, then hand the leftover
 * units **one each** to the largest remainders, breaking ties by each slice's
 * **smallest contributing `H`**, ascending. `Σ result == reward` exactly.
 *
 * Returns the amounts aligned with `slices`. All arithmetic is exact `bigint`.
 *
 * @throws a {@link SharenoteError} when a slice has no notes or total weight is
 *   zero.
 */
export function allocateSplit(reward: bigint, slices: readonly SliceHashes[]): bigint[] {
  if (slices.length === 0) {
    throw new SharenoteError("allocateSplit requires at least one slice");
  }
  const weights: bigint[] = [];
  const tieKeys: bigint[] = []; // each slice's smallest contributing H
  for (const slice of slices) {
    if (slice.hashes.length === 0) {
      throw new SharenoteError("each slice must cite at least one note");
    }
    let w = 0n;
    let minH: bigint | undefined;
    for (const H of slice.hashes) {
      w += noteWeight(H);
      const hInt = hashToInt(H);
      if (minH === undefined || hInt < minH) minH = hInt;
    }
    weights.push(w);
    tieKeys.push(minH as bigint);
  }
  const W = weights.reduce((a, b) => a + b, 0n);
  if (W <= 0n) {
    throw new SharenoteError("total slice weight must be positive");
  }

  const amounts = weights.map((w) => (reward * w) / W);
  const allocated = amounts.reduce((a, b) => a + b, 0n);
  let leftover = reward - allocated;

  // Order by remainder descending, ties by smallest contributing H ascending.
  const order = weights.map((w, i) => ({ i, rem: (reward * w) % W, tie: tieKeys[i] }));
  order.sort((a, b) => {
    if (a.rem !== b.rem) return a.rem > b.rem ? -1 : 1;
    if (a.tie !== b.tie) return a.tie < b.tie ? -1 : 1;
    return 0;
  });

  for (let k = 0; k < order.length && leftover > 0n; k++) {
    amounts[order[k].i] += 1n;
    leftover -= 1n;
  }
  return amounts;
}

/** The deduped, same-algorithm `D`-sum of a set of proof hashes. */
export interface AggregateResult {
  /** The count of **distinct** proof hashes. */
  n: number;
  /** The exact `D`-sum `Σ 2²⁵⁶ / to_int(H)` over the distinct hashes. */
  dSum: bigint;
  /** The display label of `dSum` (`total`). */
  total: string;
}

/**
 * Recompute an aggregate from a set of proof hashes (SNP-01 A6 / SNP-04):
 * **dedup by `H`**, **sum in linear `D`** as a `bigint`, and derive the display
 * `total` label. `n` is the distinct count.
 */
export function aggregateDifficulty(hashes: readonly string[]): AggregateResult {
  const distinct = new Map<string, bigint>();
  for (const H of hashes) {
    const key = H.trim().toLowerCase();
    if (!distinct.has(key)) distinct.set(key, TWO_256 / hashToInt(key));
  }
  let dSum = 0n;
  for (const d of distinct.values()) dSum += d;
  return {
    n: distinct.size,
    dSum,
    total: dSum > 0n ? labelFromDifficulty(dSum) : "0z00",
  };
}

/**
 * Whether a {@link Split}'s on-wire `amount`s reproduce the deterministic
 * allocation (SNP-01 A6) — the watchtower check. `resolveHash` maps a cited note
 * id to its recomputed proof hash `H`. Returns `false` if **any** amount
 * mismatches or `Σ amount ≠ reward`, not merely on a sum mismatch.
 */
export function splitReconciles(
  split: Split,
  resolveHash: (noteId: string) => string
): boolean {
  if (split.slices.reduce((a, s) => a + s.amount, 0n) !== split.reward) {
    return false;
  }
  const expected = allocateSplit(
    split.reward,
    split.slices.map((s) => ({ hashes: s.noteIds.map(resolveHash) }))
  );
  return split.slices.every((s, i) => s.amount === expected[i]);
}

// ── Validation ──────────────────────────────────────────────────────────────

/**
 * Validate a kind-1735 Accounting event's shape (SNP-04): `content` MUST be
 * empty; exactly one `acct`; an `aggregate`/`split` carries exactly one `g`; an
 * `aggregate` cites ≥ 1 `note` and a `split` ≥ 1 `slice` (each with ≥ 1 note
 * id); a `payout` carries exactly one `y`, `amount`, and a 4-element `settle`;
 * and `Σ slice.amount == reward`. The **arithmetic** reconciliation is
 * {@link splitReconciles} / {@link aggregateDifficulty} (a watchtower job).
 *
 * @throws a {@link SharenoteError} on the first violation.
 */
export function validateAccountingEvent(content: string, tags: Tags): void {
  if (content !== "") {
    throw new SharenoteError("accounting content must be empty");
  }
  const statement = parseAccountingTags(tags);

  if (statement.type === "aggregate") {
    if (!statement.algorithm) {
      throw new SharenoteError("aggregate requires exactly one g tag");
    }
    if (statement.notes.length === 0) {
      throw new SharenoteError("aggregate must cite at least one note");
    }
    return;
  }

  if (statement.type === "split") {
    if (!statement.algorithm) {
      throw new SharenoteError("split requires exactly one g tag");
    }
    if (statement.slices.length === 0) {
      throw new SharenoteError("split must carry at least one slice");
    }
    let sum = 0n;
    for (const slice of statement.slices) {
      if (slice.noteIds.length === 0) {
        throw new SharenoteError(`split slice "${slice.id}" must cite at least one note`);
      }
      sum += slice.amount;
    }
    if (sum !== statement.reward) {
      throw new SharenoteError("split Σ amount must equal reward (A6)");
    }
    return;
  }

  // payout
  if (!statement.payee) {
    throw new SharenoteError("payout requires exactly one y tag");
  }
  let settleCount = 0;
  for (const tag of tags) {
    if (tag[0] === "settle") settleCount += 1;
  }
  if (settleCount !== 1) {
    throw new SharenoteError("payout requires exactly one settle tag");
  }
}
