# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Reshaped the source into per-SNP modules** (nostr-tools style), tracking the
  unified Sharenote Proposals (SNP) series: core proof + Z-arithmetic live under
  `src/snp01/` (`difficulty`/`label`/`exact`/`hashrate`/`sharenote`); the
  extensions are `src/snp02.ts` (Identity `10500`), `src/snp03.ts` (Work Offer
  `1734`), `src/snp04.ts` (Accounting `1735`), `src/snp05.ts` (Telemetry
  `20500`); shared infra (`errors`/`hex`/`kinds`/`registry`/`verify`/`validate`)
  stays at the root. The public API (the `@soprinter/sharenotejs` barrel) is
  unchanged — every named export keeps its name. SNP doc-labels were renumbered
  to the new scheme (the former primitives shifted up one slot). All 190 tests
  pass. (Entry below retains the pre-renumber ids as a record of the v2.0.0 work.)

**Event-layer migration to the redesigned "proof of energy" kinds** (NIP-SN +
SNP-01…04). The `@noble/hashes`-only build gains `@noble/curves` for Schnorr
verification. The exact Z-Arithmetic core (`Sharenote`, `combine`, `Work`,
`exactDifficulty`, D1–D4 parity) is unchanged; only the event builders, parsers,
validators, and kinds moved to the new family. Addresses SNJS-0003 (Telemetry)
and SNJS-0004 (Identity).

### Added

- **Core Sharenote (`1733`).** The SNOT §Preimage Serialization codec
  (`encodeSharenotePreimage` / `decodeSharenotePreimage`, strict: MAGIC,
  u16 length-prefixes, no trailing bytes), `proofHash` recompute,
  `difficultyFromHash`, `buildSharenoteTags` (advisory `v`/`g`/`z`/`r`/`o`),
  `achievedLabel`, and **`verifySharenote`** returning the A1 verdict
  `{ATTRIBUTED, UNATTRIBUTED, REJECT, SKIP}` (generic committed-identity check;
  Tier-1 header-class ⇒ `UNATTRIBUTED`; unknown version/algorithm ⇒ `SKIP`).
- **Header-class Tier-2 attribution (SNP-10).** `verifySharenote` now runs the
  normative inclusion proof for a `sha256d-btcheader-id` share carrying
  `target`/`coinbase`/`branch` tags (`content` = raw header hex): (1) work
  `to_int(H) ≤ to_int(target)` little-endian; (2) fold `sha256d(coinbase)` up the
  merkle `branch` (`acc ← sha256d(acc ‖ sibling)`, coinbase at index 0) to the
  header's merkle-root field `header[36:68]`; (3) the coinbase `SNID‖pubkey`
  commitment equals the share signer. All three pass ⇒ `ATTRIBUTED`; a missing
  coinbase/commitment, non-folding branch, or mismatched identity ⇒ `REJECT`
  (fail-closed). Reproduces `vectors/header-class-tier2.json`.
- **Algorithm Registry.** `AlgorithmEntry`, `DEFAULT_REGISTRY` (`sha256d`,
  `scrypt-1024`, `scrypt-2048`, header-class `sha256d-btcheader` /
  `sha256d-btcheader-id`), `getAlgorithm`,
  `registerAlgorithm` (rejects a non-header entry with `commitsIdentity=false`),
  `sha256d`, `bigEndianToInt` / `littleEndianToInt`. Both header-class entries
  compare in the chain's **little-endian** orientation; `sha256d-btcheader-id`
  sets `commitsIdentity = true` (Tier-2, Mode B), `sha256d-btcheader` keeps
  `commitsIdentity = false` (Tier-1, Mode A).
- **Schnorr `verifyEvent`** — NIP-01 event-id recompute + BIP-340 verification
  (`@noble/curves`), plus `computeEventId`. Verify-before-display (SNP-04 T1) /
  verify-before-trust (SNP-01) are now constructible from the SDK.
- **Exact integer `label ↔ target` map** (`src/label.ts`): the normative
  `targetFromLabel` / `labelFromTarget` / `labelFromDifficulty` /
  `targetForLabelComponents` over the embedded `S`-table (`SCALE_TABLE`, `TWO_256`)
  — no float, no epsilon — so achieved labels and standing reproduce the vectors
  byte-for-byte.
- **Work Offer (`1734`, SNP-02).** `buildWorkOfferTags` / `parseWorkOfferTags`,
  `offerBinding` / `offerBindingForOffer` (bare id vs `SHA256(offer_id ‖
  template)`, optional length-prefixed `sub`), `templateMarker`,
  `validateWorkOfferEvent` (V1), and `checkOnTemplate` (proof-of-templates
  V2–V5).
- **Accounting (`1735`, SNP-03).** `aggregate` / `split` / `payout` builders,
  parsers (discriminated `parseAccountingTags`), and `validateAccountingEvent`,
  plus the normative arithmetic: `noteWeight`, `allocateSplit` (fixed-point
  largest-remainder, ties by smallest `H`), `aggregateDifficulty` (dedup by `H`,
  exact `D`-sum), and `splitReconciles` (the watchtower per-amount check, A6).
- **Identity standing (SNP-01).** `computeStanding` — ATTRIBUTED-only, one
  algorithm, dedup by `H`, exact `D`-sum with its display label — plus
  `discoveryFilter` (`{"kinds":[10500],"#g":[…]}`) and `identityWorksAlgorithm`.
- Conformance tests reproducing `telemetry-20500.json`, `snp01-identity.json`,
  `sharenote-1733.json`, `accounting-split.json`, and `work-offer.json` (bundled
  under `test/vectors/`, canonical `nips/vectors` copy preferred + byte-identity
  guarded).

### Changed

- **Kinds migrated** on `SharenoteKind`: `Sharenote=1733`, `WorkOffer=1734`,
  `Accounting=1735`, `Identity=10500`, `Telemetry=20500`.
- **Telemetry (`20500`, SNP-04, SNJS-0003).** `buildTelemetryTags` /
  `parseTelemetryTags` / `validateTelemetryEvent` rewritten to the self-describing
  `rate` / `unit` grammar: positional head at element `[1]`, sub-fields split on
  the **first** colon (so `ua:` may contain `:`), prefix `[a-z][a-z0-9_]*`,
  **ignore** unknown sub-fields/tags, keep-**first** on duplicate, a zero `rej:`
  omitted. `effectiveTotalRate` sums unit rates as `bigint`.
- **Identity (`10500`, SNP-01, SNJS-0004).** `createMinerIdentity` /
  `createPoolIdentity` and the build/parse/validate helpers rewritten to the
  role-neutral `10500` shape with `v` / `g` (0+) / `role` / `endpoint` / `addr`
  tags, so `#g` discovery is constructible from the SDK.
- **`formatLabel` emits lowercase `z`** (`34z10`); `Sharenote#label` /
  `#toString` follow (NIP-SN §Wire Conventions). Parsing still accepts any case.
- `validateEvent` now dispatches the redesigned kinds; a `1733` event is checked
  for a canonical SNOT preimage (the A1 verdict is the richer `verifySharenote`).

### Removed

- The pre-redesign kinds and their machinery: Hashrate Telemetry (`35502`), Miner
  / Pool Identity (`10520`/`10521`), pool accounting invoices/shares
  (`35500`/`35501`/`35503`/`35504`/`35505`), Raw Sharenote / AuxPoW (`35510`), and
  Operator Message (`35515`) — with `events/mint.ts`, `events/settlement.ts`, the
  old `events/accounting.ts`/`identity.ts` surface, the `Settlement` union, and
  the `validation_tests.json` fixture (superseded by in-tree new-kind cases).
  Merged mining is now expressed by reuse + dedup, not an AuxPoW array.

## [2.0.0] - 2026-11-02

Baseline release of the redesigned, idiomatic TypeScript SDK for the Sharenote
protocol (NIP-SN). The public API is reorganised around domain concepts rather
than spec numbers, delivered as flat, tree-shakeable named exports from a single
entry point with no default export and TSDoc on every public symbol.

### Added

- **Z-Arithmetic.** An immutable `Sharenote` value type built via static
  factories (`fromLabel`, `fromZBits`, `fromComponents`, `fromCentiBits`,
  `fromDifficulty`, `fromNBits`, `fromTarget`, `from`) with instance arithmetic
  (`add`, `subtract`, `scale`, `divide`, `compareTo`, `equals`) and queries
  (`target`, `toNBits`, `probabilityPerHash`, `expectedHashes`). Difficulty is
  accumulated exactly as `bigint`-based dyadic rationals (`combine`,
  `exactDifficulty`, and the `ExactDifficulty` toolkit); `number` is exposed only
  through explicit display helpers (`difficulty`, `zBitsToDifficulty`,
  `difficultyToZBits`, `zBitsFromTarget`).
- **Hashrate & planning.** `parseHashrate`, `formatHashrate`, `formatHashCount`,
  `formatProbability`, `probabilityPerHash`, `expectedHashes`, `requiredHashrate`
  (+ `Mean`/`Quantile`), `hashrateRange`, `maxZBits`, `sharenoteFromHashrate`,
  `estimate`, `estimateMany`, `planFromHashrate`, and the `ReliabilityId` /
  `PrimaryMode` / `HashrateUnit` enums.
- **Events.** Typed `build*Tags` / `parse*Tags` builders and parsers for every
  NIP-SN kind — telemetry, pool accounting (invoices and shares), and raw
  minting / AuxPoW — plus `validateInvoice`, `validateShare`,
  `validateHeaderHash`, and `validateLabel`. Kinds are literal constants on
  `SharenoteKind`; the settlement `x` tag is a `Settlement` discriminated union
  (`confirmedSettlement` / `pendingSettlement`). Block and share identifiers
  (`computeHeightHash`, `computePendingShareId`, `computeFinalizedShareId`) use
  blake2b-256 and match the Go and Python SDKs byte-for-byte.
- **Identity.** Miner and pool identity builders, parsers, and profile-content
  helpers (`build*/parse*MinerIdentityTags`, `build*/parse*PoolIdentityTags`,
  `build*/parse*PoolIdentityContent`).
- A single `SharenoteError` type thrown across all validation and parsing.

### Changed

- Source reorganised from the spec-numbered `snipXX` files into domain modules
  under `src/` (`difficulty`, `exact`, `hashrate`, `kinds`, `events/*`,
  `identity`), re-exported from `src/index.ts`. `package.json` `build` now points
  at `src/index.ts`; `exports`/`types` are unchanged (`dist/index.*`).
- `strict` TypeScript across the codebase; `moduleResolution` set to `Bundler`.
- Cross-SDK conformance vectors (`snip00_tests.json`) are asserted verbatim
  against the redesigned API and remain green.

### Removed

- The `snipXX` module layout and per-module namespaces (`snip02.*`, …); the
  `must*` factories, `with*` option factories, deprecated `estimateSharenote` /
  `divideNote` aliases, the `HashrateMeasurement` / `HashesMeasurement` wrapper
  classes, and the legacy `snip05` identity aliases. See the migration table in
  the README for replacements.
