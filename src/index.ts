/**
 * `@soprinter/sharenotejs` — the reference TypeScript SDK for the Sharenote
 * protocol (NIP-SN: Proof of Energy).
 *
 * The public API is organised around three domains:
 *
 * 1. **Z-Arithmetic** — the exact difficulty core: the {@link Sharenote} value
 *    type, exact `bigint` aggregation ({@link combine}), targets, `nBits`, the
 *    exact integer `label ↔ target` map, and the hashrate / probability /
 *    planning helpers.
 * 2. **Events** — typed builders, parsers, and validators for the redesigned
 *    NIP-SN kinds: the core **Sharenote** (`1733`) with its SNOT preimage codec
 *    and A1 verdict, **Work Offer** (`1734`), **Accounting** (`1735`),
 *    **Identity** (`10500`), and **Telemetry** (`20500`), plus a Schnorr
 *    {@link verifyEvent}.
 * 3. **Identity & standing** — the role-neutral `10500` profile and the
 *    computed-standing arithmetic ({@link computeStanding}).
 *
 * Everything is a named export; there is no default export, and the package is
 * side-effect-free for tree-shaking.
 *
 * @packageDocumentation
 */

// Errors
export { SharenoteError } from "./errors.js";

// Z-Arithmetic: difficulty core
export {
  Sharenote,
  type SharenoteInput,
  Work,
  combine,
  compareSharenotes,
  formatLabel,
  zBitsFromTarget,
  zBitsToDifficulty,
  difficultyToZBits,
  CENTIBIT_STEP,
  MIN_CENTIBITS,
  MAX_CENTIBITS,
} from "./difficulty.js";

// Z-Arithmetic: the exact integer label ↔ target map (S-table)
export {
  TWO_256,
  SCALE_TABLE,
  targetForLabelComponents,
  targetFromLabel,
  labelFromTarget,
  labelFromDifficulty,
} from "./label.js";

// Hex predicates (chain IDs, block hashes)
export { isHex, is32ByteHex } from "./hex.js";

// Z-Arithmetic: exact (dyadic-rational) difficulty toolkit
export {
  type ExactDifficulty,
  decomposeFloatToExact,
  normalizeExact,
  sumExactDifficulties,
  multiplyExact,
  subtractExact,
  zBitsFromExactDifficulty,
  exactDifficultyToNumber,
  exactRatioToNumber,
} from "./exact.js";

// Z-Arithmetic: hashrate, probability, and planning
export {
  ReliabilityId,
  PrimaryMode,
  HashrateUnit,
  type ReliabilityLevel,
  type HashrateDescriptor,
  type HashrateInput,
  type HumanHashrate,
  type FormatHashrateOptions,
  type HashrateOptions,
  type EstimateOptions,
  type PlanOptions,
  type HashrateRange,
  type Estimate,
  type Plan,
  RELIABILITY_LEVELS,
  reliabilityLevels,
  parseHashrate,
  formatHashrate,
  formatHashCount,
  formatProbability,
  probabilityPerHash,
  expectedHashes,
  requiredHashrate,
  requiredHashrateMean,
  requiredHashrateQuantile,
  hashrateRange,
  maxZBits,
  sharenoteFromHashrate,
  estimate,
  estimateMany,
  planFromHashrate,
} from "./hashrate.js";

// Event kinds and the shared tag representation
export { SharenoteKind, type Tags } from "./kinds.js";

// Algorithm Registry
export {
  type AlgorithmEntry,
  DEFAULT_REGISTRY,
  getAlgorithm,
  registerAlgorithm,
  sha256d,
  bigEndianToInt,
  littleEndianToInt,
} from "./registry.js";

// Signature verification (NIP-01 id recompute + BIP-340 Schnorr)
export { type SignedEvent, computeEventId, verifyEvent } from "./verify.js";

// Events: the core Sharenote (kind 1733) — SNOT preimage codec + A1 verdict
export {
  type Verdict,
  type SharenotePreimage,
  type SharenotePreimageInput,
  type SharenoteVerdict,
  type VerifySharenoteOptions,
  type SharenoteEventLike,
  type SharenoteTagsInput,
  SNOT_MAGIC,
  encodeSharenotePreimage,
  decodeSharenotePreimage,
  proofHash,
  difficultyFromHash,
  verifySharenote,
  buildSharenoteTags,
  achievedLabel,
  targetToHex,
} from "./events/sharenote.js";

// Events: Work Offer (kind 1734, SNP-02)
export {
  type WorkOffer,
  type OnTemplateResult,
  createWorkOffer,
  templateMarker,
  buildWorkOfferTags,
  parseWorkOfferTags,
  offerBinding,
  offerBindingForOffer,
  validateWorkOfferEvent,
  checkOnTemplate,
} from "./events/workoffer.js";

// Events: Accounting (kind 1735, SNP-03) — aggregate / split / payout
export {
  type AccountingType,
  type Aggregate,
  type Slice,
  type Split,
  type Settle,
  type Payout,
  type Accounting,
  type SliceHashes,
  type AggregateResult,
  createAggregate,
  createSplit,
  createPayout,
  buildAggregateTags,
  buildSplitTags,
  buildPayoutTags,
  accountingType,
  parseAccountingTags,
  noteWeight,
  allocateSplit,
  aggregateDifficulty,
  splitReconciles,
  validateAccountingEvent,
} from "./events/accounting.js";

// Events: Telemetry (kind 20500, SNP-04)
export {
  type Telemetry,
  type TelemetryUnit,
  type TelemetryTotal,
  createTelemetry,
  createTelemetryUnit,
  buildTelemetryTags,
  parseTelemetryTags,
  effectiveTotalRate,
  validateTelemetryEvent,
} from "./events/telemetry.js";

// Identity (kind 10500, SNP-01) and computed standing
export {
  type Identity,
  type IdentityEndpoint,
  type IdentityAddr,
  type IdentityProfile,
  type StandingShare,
  type StandingResult,
  createIdentity,
  createIdentityProfile,
  createMinerIdentity,
  createPoolIdentity,
  buildIdentityTags,
  buildIdentityContent,
  parseIdentityTags,
  parseIdentityContent,
  validateIdentityEvent,
  identityWorksAlgorithm,
  discoveryFilter,
  computeStanding,
} from "./identity.js";

// Validation: the NIP-SN shape MUST-set applied to a whole event
export {
  type NostrEventLike,
  type ValidateEventOptions,
  validateEvent,
} from "./validate.js";
