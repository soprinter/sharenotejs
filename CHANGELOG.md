# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0-rc.2] - 2026-12-02

Pre-release (npm dist-tag `next`; `latest` stays 1.0.0 until a final 2.0.0). The first release since 1.0.0
(2026-04-07, the old SNIP protocol): the SNP-01…09 SDK. It contains everything listed below — the entries that follow
here, and the internal rounds 2.0.0 … 5.6.0 further down, which were never published.

Aligned releases: go-sharenote v2.0.0-rc.2, sharenotelib 2.0.0rc2. (2.0.0-rc.1 was never published.)


Ports plan-nspd P3 with parity on every case of the reference vectors (go-sharenote `p3/types` a35ab07,
`p3/snp03-05` 46165e9, `p3/snp07` 88d1375, `p3/snp08` c8acd30): every file of snps `vectors/` (INT-2: the P3 files
under snps' names, in `test/fixtures/vectors` with its MANIFEST) and `extra.json`, byte for byte through the parity
CLI. **Breaking** (R-0: nothing is kept for old clients).

### Added — sdk/noidle (2026-12-01, V1-NOIDLE: snps spec/v1-noidle SNP-07 §Late)

- `Lateness` (a source that named a parent tip and has served no template on it, from its own ChainEvents and Fulls
  alone; kept across reopens and resyncs), the late grace (1 s doubling per flap, at most 30 s) and the stale code
  `template-late`. Vectors: section `late` (22 cases).

### Fixed — sdk/h5s5 H5S5F1 (go-sharenote sdk/h5s5 8da60e9 + ebe7b47, 2026-11-30, H5 S5 R1)

- `snp07`: `proven` / `verifyBlockRow` times saturate at 2^64 − 1 (ATT-02, Go parity); `firstReceived` — the one start
  of a status receipt's window for a write path and a verifier (ATT-06); a row naming no announcer (32 zero bytes)
  verifies no receipt, `receipt-key` at the first (SEC-01: the caller binds the announcer to the row's NSP); `jcs`
  (RFC 8785 canonical JSON of a JSON text, integers only within ±2^53, error code `jcs-number`; parsed without
  JSON.parse so no integer is rounded; ATT-08). Vectors: proven `at` / block_rows `exported_at` are decimal strings;
  new proven and block_rows cases near 2^64, another announcer / submitter, no announcer; section `jcs` (915 snp07
  cases).

### Added — sdk/h5s5 (go-sharenote sdk/h5s5 36002e6, 2026-11-29, H5-EV-1: snps sdk/h5s5 §Block states)

- `snp07`: `canMove` (the SNP-07 move table), `proven` (a block's signed verdicts → the state a client shows as the
  NSP's word, with refusals set aside, late arrivals ignored and conflicts listed; `Verdict`, `Conflict`,
  `ProvenState`), `verifyBlockRow` (one exported block row checked offline: every submit/status receipt valid and
  naming the row, the time bounds, the claim; `BlockRow`, `RowReceipt`, `RowError` with `index` and, for the claim,
  `proven`); error code `row-claim`; vectors `can_move`, `proven`, `block_rows` (894 snp07 cases).

### Added — sdk/xfer (2026-11-30, V1-XFER)

- `snp07`: `newTransferRequestEvent`, `verifyTransferRequest`, `TRANSFER_URL_PREFIX`; `AdjustmentBody.counterpart`
  and `counterpartFits` (a transfer names the other key, a decrease none); vectors synced (transfer_request).

### Added — sdk/spec1 (go-sharenote sdk/spec1, 2026-11-29, SPEC-1)

- `snp07`: `Stream.read`, `appendHeartbeat`, `Freshness`, `tipAgeBound`; `signStatus` / `verifyStatus` /
  `statusNames` / `stateSigned`; `signPayment` / `verifyPayment` / `paymentNames` / `paymentBodyOf`; orders
  (`Payment.order`, `Account.orders`, `CreditOutcome.surplus`, `newOrderId`, `parseOrderId`); messages `Heartbeat`,
  `StatusReceipt`, `StatusBody`, `PaymentReceipt`, `PaymentBody`, `BlockState.receipt`, `AccountInfo.receipts`.
- **Breaking:** `accessZapTags(…, order, …)`; `accessZapTarget` returns `{version, group, order}`; `Stream.apply`
  throws `not-template` on a heartbeat and `repeat` on a repeated id.

### Changed — sdk/0026-2004 (go-sharenote sdk/0026-2004, 2026-11-25, GO-SHARENOTE-0026)

- `backs`, `laterOf` and the new `isStillHeld` (SNP-07 block report pair rules) are exported, as go-sharenote's
  `Backs` / `LaterOf` / `StillHeld`.
- `AuthCheck.accepted` (called with each accepted `created_at` before the answer; a throw refuses `rate-limited`)
  and `startAfter(start, highest)`, as go-sharenote's `Accepted` / `StartAfter` (HASHUB-2004 M1); the `started` doc
  states the fractional start is rounded up.

### Added

- `types` (sharenote.types.v1): `ChainId` grammar, the built-in `ChainRegistry` (z-chain and six chains on main net
  and regtest), `parseAddress` / `checkPayoutScript` / `addressOf` (P2PKH, P2WPKH where segwit; P2SH, P2WSH, taproot
  and FA BE 6D 6D refused), `checkGroup` (roles, parent gate, networks, chain-id aliasing, aux separation within
  height 8, the group's version mask), chain-tagged `Amount` (bigint, 40 digits, never mixed), every refusal a
  `TypesError` with the vectors' class as `code`.
- `snp03`: NSP content `NspTerms` in protojson read by a strict scoped reader (duplicate keys, lowerCamel names and
  nesting past 64 refused; unknowns kept per path inside groups and payment entries), `usable` / `usableGroups`,
  `autoAccept`, `newer`, `groupNewest`, `groupIdTaken`, `marshalTerms`, `nspContentTemplate`; provider `payment`
  tags (`providerZap`); `lightningDestination`, `isLightningAddress`, `isDomain`.
- `snp04`: `pricing` (pot, per_note, unknown cases), `stratum` tags, `pays`, `perNote`, periods, `spendCap`,
  `partAmounts`, `lnGuestPay`, `parseUsername`, `parseOptions`.
- `snp05`: per_note parts (`partTemplate`, `auditPeriod`, part equivocation), zaps (`canonicalZapRequest`,
  `descriptionHash`, `parseZapRequest`, `checkInvoice`, `received`, `zapRelays`, `payoutDestination`), settles
  (`parseSettles`, `planSettles`, `judgePayouts`, `judgeLnPayouts`).
- `snp06`: quotes in msat, `whereToPay`, `orderZap`, `OrderBook.payment` (taken, or held for refund) and `refunded`.
- `snp08.parseReport(rumor, scope)`: a report read as an owner (`work`, `queue`, its own running ask's `d`) or a
  guest (no work, d or queue; `balance` tags in sharenote.types.v1 units `lightning-msat` / `chain-sat` /
  `chain-msat` with `held` / `cap-reached`; at most 256 workers) reads it; `state` (mining / standby and since),
  per-worker `since`, `shares`, `reject`, `diff`, `found` by ChainId with its state, parts; the extension rule
  (unknown tags and values skipped, listed in `skipped`). `checkReport`, `reportRumors` (split for size).
- Rig side: `authorize` (owners ask and request, guests only request), `interval` (a guest's at most 300 s),
  `Subscriptions` (newest per key, replays ignored, a guest's ended 600 s after its last connection),
  `readReportRequest`, `rigReport` (a guest sees only its own workers, balances and blocks).
- The `kind:1732` found event: `foundTemplate`, `signFound`, `parseFound`, `checkFound`, `verifyFound`,
  `foundFilter`; `parseAuxPoW` (at most 65 535 bytes, `auxpow-size`), `auxPowBytes`, `linkAuxPoW`, checked against
  the chain registry (`types.defaultChainRegistry()`, or any `types.ChainRegistry`).
- Parity CLI: `snp08-reports.json` (and a P3-layout `snp08.json`) through the one P3 dispatcher; `extra.json` `report`
  cases read as an owner.
- Shared helpers the SNPs read instead of their own copies: `snp02.splitCoinbase` (a coinbase at the start of longer
  data, as go-sharenote's `snp02.SplitCoinbase`), `nostr.rumorSize` (a rumor's JSON length as go-sharenote's
  `evt.RumorSize` measures it), `bytes.utf8Length`. `snp07` and `snp08` read chains from `types`
  (`ChainRegistry`, `checkGroup`, `blockHash`, `isChainId`); `types.checkGroup` lays the aux tree out with
  `snp02.heightFor` (`types.MAX_AUX_HEIGHT` is snp02's).
- The parity CLI reads go-sharenote's `vectors-p3/snp08-asks.json` (INT-2: the ask side of SNP-08 — rig scripts,
  queue and expiration bounds, ask edges, report requests): P3 kinds `ask` and `rig`, all 39 cases byte-identical to
  go-sharenote `p3/integration` 2ef62a8, and the same cases read through the package source
  (`test/snp08-asks.test.ts`, the rig scripts also restarted from their store).
- A test that a caller writing into an `Encoder.full` message's bytes and lists reaches neither the template nor a
  later message (go-sharenote 3163576; in JS every field was already copied).

### Changed

- Vector fixtures (INT-2): `test/fixtures/vectors` is exactly snps' 12-file `vectors/` set — `snp04`–`snp06` and
  `snp08` are the P3 files (were `vectors-p3/snp04-pricing`, `snp05-zaps`, `snp06-zap`, `snp08-reports`), plus
  `snp03-nsp`, `snp08-asks`, `types` and snps' P3 `snp03`; `test/fixtures/vectors-p3` is gone. The sync test checks
  the 12 names and compares with snps at `$SNPS_REF`, now `HEAD` by default (the branch checked out there). The rig,
  ask-edge, report-request and bound replays read `snp08-asks.json`; the pre-P3 section tests of snp04/05/06/08 are
  retired (their cases are the P3 files' cases); the NSP announcement of `snp03.json` is valid now. The pre-P3
  SNP-06 file stays frozen in `test/fixtures/legacy` for `snp06.test.ts`'s inputs, as go-sharenote's
  `internal/vectors/legacy`.
- `snp07` is rewritten for the SNP-07 v1 Template Service (plan-nspd P3.7, parity with go-sharenote `snp07`; all 288
  cases of `snp07.json` byte-identical through the parity CLI): the `sharenote.snp07.v1` messages (`pb.*`) on a
  schema-driven protobuf codec that decodes as protobuf-go and writes the canonical encoding (every field in number
  order at every depth, D7-1; `canonical` refuses unknown fields); delivery (`Stream`, `Encoder`); client checks 1–7
  (`check`, `checkOutputs`, `feeOf`, `markerEdge`, `TipTracker`); jobs (`Job`, Z-bit clamping, share/block
  classification); the NSP block check (`cleared`, `submission`, `checkBlock`, `checkSubmissionSize`); receipts
  (`receiptBytes`, `signReceipt`, `verifyReceipt`, `receiptNames`, `answerCounts`) and the kind:1736 block report
  (`newBlockReport`, `verifyBlockReport`, protojson both ways, a field named twice refused); access (`orderFit`,
  `credit`, `fold`, `accessZapTags`/`accessZapTarget`, `verifyAdjustment`, `checkAdjustment`, `isFold`, `entryHash`,
  `StateDigest`), all on `bigint`; refusals (`Refusal` with its google.rpc.Status both ways, `classOf`, `downgrade`,
  `parseFeatures`), negotiation reactions, NIP-98 call auth over the exact request bytes (`verifyAuth`, `SeenIds`).
  Money math never wraps: `credit` refuses a now + cap, paid_until, grace, held msat or credit_seq past 2^64 − 1
  with error `overflow` (account unchanged); `orderFit` reads a cap of 0 or outside 31…400 days as `cap-unknown`.
  Errors carry the stable names shared with the Go and Python SDKs (`errName`). The v0 API (`checkTemplate`,
  `buildJob`, `parseBlock`, `checkSubmission`, …) is gone.
- `snp07` P3 R1 (parity with go-sharenote 7b6e673; all 386 cases of `snp07.json` byte-identical through the parity
  CLI). **Breaking**: receipts — `AnnouncedVersion` (announcer, service, id, created_at, receipt_keys) replaces
  `AnnouncedKey` and the key counts only when the newest version of some service at received_at lists it
  (`receiptKeyListed`, checked before the signature); `ChainResult.tipHeight` is signed; a body or chain carrying an
  unknown field is `receipt-shape`; `Submitted` gains announcer, group, `sentAt`/`answeredAt` and `receiptNames`
  refuses a received_at outside [sent − 2 s, answered + 2 s] as `receipt-time`; `ReceiptSigner`. Block reports —
  one claim per chain (`["claim", chain, withheld|late]`, `newBlockReport` takes a map), `ChainHeader.auxpow` required
  over the report's parent (`snp08.linkAuxPoW`), the receipt must back each claim (`ReportClaimError`), content
  capped at 1 MiB, checked cheapest first; `verifyBlockReport` returns a `VerifiedReport` (claims, receipt digest,
  `authorIsSubmitter`); `ReportCounter` counts by (receipt digest, chain, block). Outputs — `checkOutputs` takes an
  `OutputRule` with the subsidy floor (`under-claimed`) and segwit (one zero-value witness commitment only,
  `zero-output`). Checks — `script-sig` (at most 16 bytes of the NSP's own beside the height push, commitment and
  extra-nonce, `heightPushLen`), check 7 `height` via `TipView.nextHeight` (`TipTracker` implements it, bounded to
  `KNOWN_BLOCKS` per chain, headers checked lazily). Decode — `too-many` past 255 aux entries / omitted, 32 features,
  255 upsert + removed; `stream-chains` (reopen) past 255 chains per stream. Refusals — class `request`
  (block-malformed, coinbase-mismatch, target-not-met, block-unknown, block-expired, new `refused-request`),
  `reactionOf(method, code, md)` with `resubmit` and `retryAfter`; feature names by grammar (`featureName`,
  `parseFeatures` trims ASCII space/tab only, first 32). Negotiation — entitlement, credit source, held reason, credit
  and block reasons (`REASON_CODES`, `node-rejected`). Access — `orderFit` `next-pending`; a payment that fits 0 s is
  held whole at its own msat with the carry unchanged; `AdjustmentBody.previousPaidUntil`/`seconds` must match
  (`deltaFits`).
- `snp02.buildAuxTree` caps the tree at `MAX_AUX_HEIGHT` = 8 (N-14) and refuses inseparable ids with a
  `CollisionError` naming both; `heightFor`, `compactTarget`, `isBlock` added (plan-nspd §17).
- Parity CLI: `snp07.json` is computed per section as go-sharenote's `snp07test.Run` (`order_fit` and `credits`
  integers but `min_hours` as decimal strings, zap records keyed `settled_at`/`seconds`); the `extra.json` kind
  `submissions` (v0) is gone.
- JS-1: every event and rumor parser refuses a `created_at` above 2^53 − 1 as `created-at-range` (`nostr.createdAtOutOfRange`; an offer's rule, a zap request's reason, a receipt's malformed reason, an order dropped; snp03, snp04, snp05, snp06, snp08).
- NSP announcements carry NspTerms content (old `url` / `fee` tags gone); offers need `pricing` with `method`; pay
  tags of any method are kept (a secret under any method refused); `isChainId` of snp03 is `isGenesisId`.
- `snp06` quotes carry `amount` (msat), not an invoice; `OrderBook.receive` takes a pricer (`PriceError`);
  `checkQuote` and `Customer` take no network.
- `reportRumors` refuses a report where any single worker or block fits in no part alone, in any position, with
  `ReportItemSizeError` (a RangeError, `code` `report-item-size`), and never returns a part above `maxBytes`
  (finding P3.7c-JS-1, fixed alike in go-sharenote c8acd30). Parity CLI: the `report_split` kind.
- P3 R1 snp03: `usable` names a stable kebab reason code (`UNUSABLE_TEXT`, `group-id-taken` included) and a
  `detail` (the capability, or the `TypesError` code of a refused fee script); `ASK_TEXT` for `autoAccept`'s codes;
  an unknown top-level key of NspTerms is ignored and kept in `Nsp.unknowns` (no longer invalid); capability names
  follow `^snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}$` (`isCapability`) and a required list holds at most 32
  (`MAX_CAPABILITIES`); an hourly price above 2^64 − 1 msat is unusable (`MAX_HOURLY_PRICE_MSAT`); `minDue` of an
  amount of 0 is `none`. Parity CLI: `reason` on `nsp_group` and `auto_accept`, `unknowns` on `nsp`.
- P3 R1 snp04: `checkUsername` names the `why` of `bad-username` (worker, length, forbidden-char, whitespace, key,
  nip05-domain, scheme, ln-address, nip05-local, rig-name); rig names are 1–64 of ASCII `A-Za-z0-9._-`; key-looking
  text that is no key is refused; `ln:` addresses are ASCII-lowercased; the rig secret rides in `!rig=<secret>`
  (`checkRig`, `rig-auth`), `authorizeError` builds the stratum error; a pot pays over Lightning only in sat or msat
  (`potMsat`, `pays`).
- P3 R1 snp05: `checkPayout` requires the one `["payee", id]` tag of the ledger's payee (`PayeeError`) and a range
  only over published final parts (`Ledger.payee`, `Ledger.allFinal`); `planSettles` returns `{ tags, rest }`,
  folding only a contiguous run; `ln:` guest payouts with `["period", offer, start, end, msat]` tags
  (`parseLnPeriods`, `lnGuestPayout`, `checkLnGuestPayout`, never a period twice); `Settled.paymentHash` is
  required (`received` refuses a payment without it). Parity CLI: `check_invoice` fails the file on a non-canonical
  harness decimal or description hash (PAR-06); `plan_settles` `rest`; `check_payout` `payee` / `not_final`; new
  kind `ln_payout`.
- P3 R1 snp06: `checkQuote` takes the customer's `maxMsat` (`Customer` config too): an unpriced quote is never paid
  without it (`unpriced`), one above it is `over-limit`; `OrderBook.payment` is idempotent per payment hash (the
  same hash again returns its first outcome and changes nothing, across a restart; `Entry.paidHash`,
  `HeldPayment.paymentHash`).
- P3 R1 snp01 (PAR-01/02): `serializeEvent` writes SNP-01 §Event ids — short escapes, other controls `\u00XX`
  lowercase, everything else verbatim — and reads an unpaired surrogate as U+FFFD; `eventId` hashes it;
  `verifyEvent` never throws. Parity CLI: kind `event_id` (`snp01-events.json`).
- P3 R1 types (EXT-05/06/10/11/14/15, COR-01): the z-chain is `Network.ANY` (`UNSPECIFIED` is unknown and refused);
  every chain has `headerFormat` `HeaderFormat.BITCOIN80` (anything else refused); chains may share P2PKH versions
  and segwit prefixes; `ERROR_CODES` / `errorCode`; `chainRecord` / `registryRecords` give each record as the
  protojson of its `Chain` message (P2SH versions included). Parity CLI: `types.json` with its `registry` section.
- P3 R1 descriptors (EXT-04): `descriptors()` gives this SDK's descriptors of types.v1 (`TYPES_V1`), snp03.v1
  (`SNP03_V1`, the protojson reader's table checked against it) and snp07.v1 (derived from the codec's tables) in
  the layout of `descriptors.json`, which they equal. Parity CLI: `descriptors.json`; `extra.json` and the Go CLI's
  output over it are test fixtures (`test/fixtures/parity`).
- P3 R1 snp08 (UX-05/13, PAR-03): a `balance` tag names its offer (`[offer, unit, chain, earned, paid, unpaid,
  flag…]`, one per offer, unit and chain; a malformed offer id makes the report invalid); flags `no-pay-address`,
  `cap-reached`, `below-min` (`held` gone); the rig refuses an ask created after 2^53 − 1 with `created-at-range`,
  naming its rumor.
- P3 R2 (parity with go-sharenote p3/integration 0e1d8b8 and snps fe5de96: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-01 §Reading JSON / §Reading an event (P3F2-1): `parseStrictJson` (json.ts), `nostr.readEvent` — exact keys
    once, integer literals, kind ≤ 65535, created_at past 2^53 − 1 decided on the literal (`created-at-range`, no
    id); an empty tag `[]` is a tag (ATT-03). Gift-wrap seals and rumors are read strictly.
  - SNP-03 (ATT-05, ATT-08): every protojson number an integer literal, uint32 one canonical form, enums by name only,
    canonical padded base64; `isEndpointUrl` is the LDH / RFC 5952 grammar (`isCanonicalIPv6`).
  - SNP-04: `checkRig` returns the refusal (`rig-auth: not-critical` for `rig=` without `!`), `authorizeError`
    answers `internal` for what it cannot name, whitespace checked before forbidden-char.
  - SNP-05: payouts only from the issuer's zap request (`ZapRequest.signer`, `PayoutSignerError`); `planSettles`
    folds the run with the most periods owed; 0-msat periods only inside a range; `LnLedger` with exact bounds and
    msat; `Settled.receivedMsat`, `received` returns the excess.
  - SNP-06: provider-wide `PaymentRecord`s by hash (`refunded(hash, now)`, `held`, `heldFor`, `paymentOf`,
    `HASH_KEEP`, store `loadPayments`/`savePayment`/`deletePayment`); quote refusal `over-own-limit`, a limit of 0
    refuses every quote.
  - SNP-07: coinbase shape and BIP34 `heightPush` in check 1; `Stream(requested)` features; `parseFeatureList`;
    receipts sign `template_digest` and carry `tag` (`receipt-version`); `receiptNames` heights, tip and
    `false-refusal`; `falserefusal.ts` (`templateDigest`, `parentPasses`, `ownCheck`, `submitReactionOf`); strict
    `decodeReportContent`, claim `false-refusal`, `ReportCounter` by announcer; credits once by hash (`duplicate`,
    `payment-horizon`, `received`, `excess` OVERPAID), a version price past 2^64 − 1 refused `overflow`;
    `ReplayGuard` (per-key quota, priority reserve, time buckets, 150 s).
  - SNP-08: a created-at-range refusal names no rumor (no `e`); `found` reason; flag `period-open`.
- P3 R3 (parity with go-sharenote p3/integration 77fae94 and snps 04a8d98: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-01 (P3F3-4, P3F3-7): `readEvent` and `parseStrictJson` take bytes too, read as UTF-8 strictly — invalid
    UTF-8 is `malformed`, never U+FFFD (`json.decodeUtf8`, a BOM kept); at most 65 536 JSON values per text
    (`MAX_VALUES`). `verifyEvent` / `isEventShape` hold what a strict text holds: own keys only the seven, kind
    0…65535, created_at 0…2^53 − 1, strings valid Unicode (no lone surrogate). Gift wraps decrypt NIP-44 to bytes
    (`nip44.ts` `decryptBytes`; nostr-tools' `decrypt` replaces bad bytes), `Sealer.nip44DecryptBytes` used when
    present; protobuf strings and NIP-98 tokens keep a leading U+FEFF. Vector kinds `event_hex`, `event_verify`.
  - SNP-03 (P3F3-5): an endpoint host whose last label is all digits or `0x` + hex must be a dotted quad; `xn--`
    labels LDH only.
  - SNP-04 (P3F3-8): `bad-username` why `pool-username` for a `user.worker` or a coin address (base58check, bech32 /
    bech32m by checksum: `looksLikePoolUsername`); rig names lose `.`.
  - SNP-06 (P3F3-3, P3F3-6): outcome `no-order` (no `e`, an empty one, two) held whole, `heldFor("")`; the hash is
    looked up first; `paid` is private (`#paid`, only `payment` pays an order); payment hashes indexed by order;
    `pubkey` getter; a negative `maxMsat` throws `NegativeLimitError`.
  - SNP-07 (P3F3-1, -2, -6, -8, -9): `ReceiptBody.submission_digest` (12), `CheckedTemplate` (was `TemplateParent`,
    + `slot`, `aux_branch`, `aux`), `BlockReport.submission` (was `coinbase`); `checkedTemplateOf`,
    `submissionDigestOf`, `refusalDisproved` (the whole block check re-run on the bound bytes; `parentPasses` and the
    AuxPoW-only disproof are gone); `Submitted.submissionDigest`; withheld backed only by pending / accepted, no
    reason, at tip + 1; claims of a newer version listed in `VerifiedReport.unknown` (`ClaimVersionReport` when all
    are); a submission past 64 KiB refused before the signatures; `ReportError.why` and `errorCode` give every
    SNP-07 §Error codes code (new `version-field`, `checked-template`, `claim-version`, `report-claim`, `key-quota`,
    `nearly-full`, `adjust-mismatch`, `adjust-delta`; `version-mask`, `aux-root-marker`, `extranonce-marker`,
    `bits-target`, `event-shape` now named); `commit-place` / `extranonce-place` inside the BIP34 push;
    `parseFeatures` reads the first 32 raw elements; credits keep hashes `max(400 d, cap)` and hold an unmappable
    payment's excess overpaid.
  - SNP-08: a status tag without its value (`d`, `e`, `state`, `g`, `z`, `queue`, `rate`, `reason`, `progress` short
    of two) is malformed; vector kind `ask_status`.
- P3 R4 (parity with go-sharenote p3/integration d8fb722 and snps 7dd5cda: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-01 (P3F4-10, P3F4O-4): `nostr.readPlaintext` reads a seal or rumor plaintext — `readEvent`, then U+FFFD in
    content or any tag element (raw, `\ufffd` in either case, an unpaired surrogate escape) is `malformed`, before
    the created_at bound; `snp08.unwrap` / `unwrapWith` read both layers with it, so a NIP-46 signer that already
    replaced bad bytes drops the same wraps as the local key. `nostr.hasReplacement`. Vector kind `plaintext_read`.
  - SNP-03/04 (P3F4-6, P3F4O-1/2): `snp03.isDomain` refuses a last label of all digits or `0x` + hex (dotted quads,
    IPv4 shorthand) for NIP-05 names, `ln:` addresses, `lightning_address` and provider zap addresses; `bad-username`
    why `nip05-root` for a bare domain (ASCII-lowercased DNS name whose part before the first `.` is no coin
    address), before `pool-username` (`snp04.NIP05_ROOT_HELP`); `isBech32` is ASCII only, before any case mapping.
  - SNP-05 (P3F4-7): `snp05.paidMsat` / `lnPaidMsat` — what an accepted payout adds to `<paid>`, a range once;
    vector field `paid_msat`.
  - SNP-07 (P3F4-1…5, 8, 9; P3F4S7-1…7):
    - `readAuthHeader`: `Nostr ` (case-sensitive), at most 16 KiB (`MAX_AUTH_HEADER`), canonical padded base64,
      then the strict event reader — anything else is no event (auth-invalid, bad-sig; why `header` since R5);
      vector input `header`.
    - Canonical submissions: `readSubmission` (step 1: size, then byte for byte the canonical protobuf — fields in
      order and once, minimal varints, no unknown field at any depth, bytes no parser reads included),
      `submissionBytes`, `isCanonicalSubmission`, `decodeCanonicalSubmission`, `SubmissionFormError`;
      `submissionDigest` hashes the canonical bytes (throws on unknown fields); `ownCheck` of a message with
      unknown fields is `block-malformed`; reports re-run only on canonical bytes (`rerun`, once per report;
      `disproves`).
    - Report claims carry the receipt's `state` and `delivered`; `claimCounts`: withheld counts only over a pending,
      not-delivered answer; `ReportCounter.notLanded`, a block upgraded to an accusation by any later counting
      claim, whatever the order.
    - A claim tag has exactly 3 elements; `parent.chain` must be `template.chain`; list caps before any entry
      (`aux`, `receipt.body.chains` ≤ `MAX_REPORT_CHAINS` 255, `template.aux` ≤ `MAX_AUX_ENTRIES`, branches ≤
      `MAX_REPORT_BRANCH` 32; `fromProtoJson` takes `limits`); every claim's chain checked before any backing.
    - `credit`: refusals in the order `cap-range` (new; a cap outside 31–400 d), `received`, `duplicate`,
      `payment-horizon`; hashes kept 400 d; every stored integer (grace_used, zaps, paid_until, next.from, payment
      records) and input outside uint64 is `overflow`, never a throw (P3R4-MON-03).
    - Error codes: `time-roll`, `delta-parent`, `cap-range` added; `version-field`, `adjust-mismatch`,
      `adjust-delta` dropped; `ERROR_CODES` pinned to SNP-07 §Error codes by a test.
    - `parseFeatures` doc: the first 32 raw elements (P3R4-EXT-06).
- P3 R5 (parity with go-sharenote p3/integration e191a1c and snps 1056399: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - Hosts (P3F4-11, P3F5-10, P3F5O-4/5): one host rule (internal `hostrule`) for endpoints, relays and stratum
    servers. `nostr.isWssUrl` is `wss://` + host rule (no IPv4 shorthand, lowercase, canonical bracketed IPv6) +
    optional path — no user info, query, fragment, non-ASCII — so every relay list (SNP-03/04/05/06/08, NSP zap
    relays) refuses `wss://0x7f.1`, `wss://R.example`; `snp04.isStratumUrl` likewise (the scheme in lower case, the
    port required, no leading zero). A Pay `lightning` destination must be `snp03.isLightningDestination`: a
    Lightning address or a LUD-01 LNURL (`snp03.decodeLnurl`, `MAX_LNURL` 2048, no 90-character cap, internal
    `bech32`) to `https://` + host rule + optional path / query; anything else makes the announcement invalid.
  - SNP-01 / SNP-09 (P3F5-1, P3F5O-6): `nip98.readBase64Event` — canonical padded base64, then the strict event
    reader — is the one reader of the SNP-07 authorization value and of `Sharenote-Auth`
    (`snp09.readCallerAuth`, `MAX_CALLER_AUTH` 16 KiB); `verifyCallerProof` no longer uses `decodeHttpAuth`.
  - SNP-05 (P3F5-4/5, P3F5O-2/3), **breaking**: `checkPayout` returns `{ spans, refused }` and
    `checkLnGuestPayout` `{ periods, refused }` (`TagRefusal`: index among the zap's settles / period tags, reason
    `unknown`, `not-final`, `range-end`, `paid`, `amount`); zap-level failures still throw. A refused tag settles
    and blocks nothing; `paidMsat` / `lnPaidMsat` sum the good tags. `parseLnPeriods` refuses period tags of two
    offers. Vector field `refused`.
  - SNP-07:
    - Standings (P3F5-2/3/8, P3F5S7-1…3), **breaking**: `claimCounts` and `ReportCounter.notLanded` are gone;
      `standing(claim, view)` (`accusation`, `landed`, `not-landed`, `unconfirmed`, `unverified`) under a
      `MainChainView` (`Landed`: `yes` / `no` / `unknown`), `standingText`, `ReportCounter.add(r, view)` keeping each
      block's strongest standing and `count(announcer, standing)`, `willCount` for *Publish report*.
      `ReportClaim.stillHeld`.
    - `BlockReport.later_receipt` (field 6; `LATER_RECEIPT_GAP` 5 000 ms): read as signed bytes like `receipt`,
      checked after the backing (same announcer, group, submitter, template and submission digests, ≥ 5 s later),
      then verified after the receipt (`receipt-*` codes). `x` tags exactly 3 elements, `p` exactly 2.
    - Auth (P3F5-8): no authorization value, or one `readAuthHeader` does not read, is auth-invalid why `header`
      (was `bad-sig`); a readable forged event stays `bad-sig`.
    - Step 1 on the wire (P3F5-6): `canonicalSubmissionWire` — one linear pass, no message built — checks the
      canonical form and the bounds `MAX_SUBMISSION_AUX` 255 and `MAX_SUBMISSION_BRANCH` 30 before decoding
      (`readSubmission`, `decodeCanonicalSubmission`, so reports re-run nothing past them); `checkBlock` indexes the
      submission's AuxCommits by chain once.
    - Receipts (P3F5-9): a chain state outside 0–6 or a reason neither empty nor a v1 code has no encoding
      (`receipt-shape`).
    - Credits (P3F5-7): refusals in the order `cap-range`, `overflow`, `duplicate`, `payment-horizon`,
      `unmappable`, `received`; an unmappable payment received short is held whole at what arrived; the excess
      never goes negative.
  - SNP-08 (P3R5-PAR-02): `wrap` / `wrapWith` refuse a rumor holding U+FFFD or a lone surrogate
    (`RumorTextError`).
  - SNP-04 (P3R5-UX-L02): `POOL_USERNAME_HELP` beside `NIP05_ROOT_HELP`, both SNP-04's text word for word (tested).
- P3 R6 (parity with go-sharenote p3/integration 296dad4 and snps 6b96b3b: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-05 (P3F6-4, P3F6O-1…3/9), **breaking**: payouts are judged as one pure function — `judgePayouts(zaps,
    ledger)` / `judgeLnPayouts(zaps, guest, ledger)` judge every zap in the order (`created_at`, id) (`zapBefore`)
    and return one `PayoutVerdict` / `LnPayoutVerdict` per zap (`error` the zap-level refusal, else `spans` /
    `periods` and `refused`; `paidMsat`). A single tag names a period only through its final part (a non-final part
    is `not-final`, never "named twice", never cut out of a range); a range end whose period a single tag names makes
    the zap invalid; `not-final` before `range-end`. `ZapRequest.id` (set by `parseZapRequest`). Vector kinds
    `judge_payouts`, `judge_ln_payouts`.
  - SNP-03 (P3F6-2, P3F6O-5…7): an LNURL host is a DNS name (`isDomain`: no IP literal, no `localhost`, no `a.0x`;
    amends P3F5O-4); `secret=` refused also behind repeated `%HH` escapes (`isSecretDestination`); LNURL data ASCII
    only (`decodeLnurl`, PAR-04). `publicAddr` / `parseIpAddr`: a payer dials only public addresses, after DNS
    resolution. Vector kind `public_addr`.
  - SNP-09 (P3F6-1): the caller proof has exactly one `u` and one `method` tag and at most one `payload` (exactly one
    with a body; the empty body's hash without one), each of two elements, compared byte for byte, checked before the
    NIP-98 checks.
  - SNP-07:
    - Reports (P3F6-3, P3F6S7-1…4), **breaking**: `judge(reports, view)` — pure, re-run whenever the view changes —
      gives one `JudgedBlock` per (announcer, chain, block) (strongest standing, evidence by lowest receipt digest,
      then claim value; its `text`); `against` / `countStanding` on the `Judgement`. `STANDING_TEXT` is SNP-07's one
      standing-text table (`unconfirmed`: "pending once, not confirmed by a second receipt"); `standingText` reads the
      receipt's answer (`accepted` vs said delivered). `willCount(ev, versions, reg, view)` = `verifyBlockReport` +
      `judge` (an invalid report throws). `late` is backed exactly like `withheld`; `later_receipt` must have the
      same `instance_id` and `receipt_pubkey`; `MAX_REPORT_BRANCH` 30 (COR-06).
    - Auth (P3F6-6): a readable event of another kind, or without exactly one `u` and one `method` tag each with a
      value, is auth-invalid why `shape`, before the signature.
    - Step 2 on the wire (P3F6-5): `readSubmissionHead` (step 1 returning template id, group, token, announcement
      and the AuxCommit count; views, no parse), `templateAdmits`, and `readSubmission(raw, admit)` running step 2
      before decoding; more AuxCommits than the template is `block-malformed`, never signed (also in `checkBlock`).
    - Receipt reasons (P3F6-7), **breaking**: `REASON_CODES` becomes `reasonCodes()`, a copy of the display list;
      a v1 receipt is checked against a separate frozen, unexported list and the literal states 0–6.
    - Credits (P3R6-MON-04): a version priced outside 0…2^64 − 1 is `overflow` before `duplicate`.
  - SNP-08 (P3R6-PAR-03): the `Sealer.nip44Decrypt` doc says any U+FFFD makes the rumor malformed.
  - `.gitignore` ignores `node_modules` as a file or symlink too (P3R6-PAR-07).
- P3 R7 (parity with go-sharenote p3/integration a848388 and snps e426245: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-05 (P3F7-4, P3F7-8, P3F7-10, P3F7O-1…4), **breaking**: payouts are judged in **payment order** —
    `judgePayouts(payments, ledger)` / `judgeLnPayouts(payments, guest, ledger)` take `PaidZap` (the zap request and
    its zap receipt's `receiptId` / `receiptCreatedAt`) and order them by `paidBefore` (receipt `created_at`, then
    receipt id); verdicts carry `paid` (the `PaidZap`) instead of `zap`. The tag reason `paid` is `already-paid`.
    The settled spans of each offer are kept sorted and binary-searched (O(n log n); no copy per add). Once a zap is
    judged, a refused tag's period is owed again (`planSettles` doc). Vector inputs `receipt_id`,
    `receipt_created_at`; verdict field `receipt_id`.
  - SNP-05 (P3F7-2, P3F7O-7/8): `isUsableCallback` — the LNURL-pay callback's exact grammar (lower-case `https://`, a
    host or bracketed IPv6, an optional 1–5 digit port, visible ASCII, no `\`, no `#`; never `new URL()`). Vector
    kind `lnurl_callback`.
  - SNP-03 (P3F7-2): the payer's dial guard — `payerFetch(url, { timeoutMs })` makes every connection of a payout
    (the lookup, the callback, every redirect) to public addresses only, checked on the address dialled
    (`guardLookup`, DNS rebinding), with a fresh agent (no proxy), following a redirect only to https, at most
    `MAX_PAYER_REDIRECTS` (5) (`checkPayerRedirect`); a refusal is a `PayerDialError` and the payout is held. Node only,
    loaded on first call.
  - SNP-03 (P3F7-1, P3F7O-5/6): every element after a pay tag's method is at most `MAX_PAY_DESTINATION` (2048) bytes,
    checked first; `%HH` is decoded once and an escape left after that pass is a secret (`isSecretDestination`); a tag
    of another method is skipped whatever its shape; "no pay tag" counts tags; a `lightning` tag without its
    destination is not valid.
  - SNP-09 (P3F7-3, P3F7-11, P3R7-PAR-06): `keyed=1` with `session=` is no usable price (`parsePriceHeader` reason
    `keyed-session`, `formatPriceHeader` throws, `answerCall` throws even for a live token); a 0-byte body is no body
    on both sides (`callerProofTemplate`, `verifyCallerProof`); the `sharenote` tag has exactly two elements.
  - SNP-07:
    - Receipts (P3F7-7, P3F7S7-2), **breaking**: `Submitted.receiptPubkey` (the called endpoint's key) is checked
      first in `receiptNames` (`receipt-other`); `later_receipt` matches on `receipt_pubkey` and the submission
      fields, never on `instance_id`.
    - Reports (P3F7-9, P3F7S7-1), **breaking**: the standing `not-landed` is `handed-on`; `STANDING_TEXT.accepted` is
      "its node accepted the block", `saidDelivered` "said it delivered the block"; the judged-set vector key
      `handed_on`.
    - Auth (P3R7-COR-05, ATT-04, P3F7S7-3): `u`, `method` and `payload` have exactly two elements with at most one
      `payload` (else why `shape`); the payload is compared byte for byte, never case-folded (`payload-mismatch`);
      the time window compares whole seconds (`Math.floor(now)`, P3R7-ATT-07).
    - `checkBlock` (P3R7-COR-06): step 2 (`templateAdmits`) before step 3's sizes, as the wire path.
- P3 R8 (parity with go-sharenote p3/integration 2c5f3ce and snps b069b70: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-05 (P3F8-1, P3F8P-1…4), **breaking**: the issuer's books are its own wallet —
    `planSettles(due, sent, ledger)` and the new `planLnPeriods(due, sent, guest, lnLedger)` take `Sent` (the zap
    request, `paymentHash`, `state` `pending` / `settled` / `failed`, `settledAt`): settled payments judged in wallet
    order (`settledAt`, then the hash), the spans of tags refused `already-paid` and every span a pending payment
    names kept out, order-free refusals and failed payments owed again; `SentError` for books that are not a
    wallet's. Vector kind `plan_ln_periods`; `plan_settles` inputs `sent` and the ledger.
  - SNP-05 (P3F8-2, P3F8-3, P3F8P-5…7, P3R8-PAR-01), **breaking**: `PaidZap` gains `paymentHash` and
    `receiptPubkey`, `PayoutZap` gains `payee` (the request's `p`); a payment counts only by its one counting
    receipt — else `ReceiptError` `created-at-range` (a safe integer only: a `bigint` or a rounded `number` past
    2^53 − 1 is never compared), `payment-hash`, `receipt-signer`, `receipt-duplicate` — and is not judged; those
    past the bound come last, by receipt id. Verdict field `receipt`.
  - SNP-03 (P3F8-5): a version listing one `receipt_pubkey` at two endpoint urls has no usable group
    (`receipt-key-shared`, after `no-endpoint`).
  - SNP-03 (P3F8-4, P3R8-ATT-02, COR-08): `payerFetch` bounds the whole fetch by `timeoutMs` (one timer, the body
    and every redirect included, as Go's `Client.Timeout`) and each answer by `maxBytes`; it follows only 301, 302,
    303, 307 and 308 (`PAYER_REDIRECT_STATUSES`), the 5th redirect followed and the 6th refused, each hop of a loop
    counted.
  - SNP-07 (P3F8-6): client check 1 takes a coinbase lock time below its height (the template's, or the AuxCommit's)
    and below `MAX_HEIGHT_LOCK` (500 000 000) instead of 0 (BIP54); the `coinbase-shape` text follows. Auth docs:
    `payload` always required, compared last, the body hashed once (P3R8-COR-06, LAT-01); `later_receipt` matched by
    `receipt_pubkey` only (P3R8-EXT-03).
- P3 R9 (parity with go-sharenote p3/integration 5e0cbc9 and snps 49f2d38: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included):
  - SNP-05 (P3F9-1, P3F9P-2…5, P3F9P-11): `readZapReceipt(ev)` reads a `kind:9735` in full, as NIP-57 reads it — id and
    signature, one `p` / `bolt11` / `description`, no `nonce` on it or its request, the description the request's
    canonical serialization byte for byte, the request's `lnurl` / `e` / `P` / amount (at most 2^63 − 1), the invoice's
    `h` the SHA-256 of the description and its amount the request's, the receipt's `p` the request's — else
    `receipt-invalid`, the only code; `created_at` not bounded there. `readBolt11(inv)`: a strict BOLT 11 reader (the
    node signature verified against `n` with a low S, or recovered; one `p` and `s`, `d` xor `h`, minimal x/c/9) that
    accepts every feature bit. Vector kind `zap_receipt`. (Go builds it on nmilat; JS has no BOLT 11 reader in its
    dependencies, so it reads the invoice with `@noble/curves` and the SDK's bech32.)
  - SNP-05 (P3F9-1, P3F9P-1, P3F9P-6), **breaking**: `Ledger.serverKey(key)` / `LnLedger.serverKey(key)`, a set of
    the payee's LNURL server keys; `receipt-signer` unless the receipt's signer is one of them and the request's `p`;
    a request the issuer did not sign is refused (`PayoutSignerError`) before `receipt-duplicate`, so it never takes a
    payout's payment hash. Vector input `server_keys`.
  - SNP-05 (P3F9-2, P3F9P-7), **breaking**: `checkInvoice(zr, server, inv, network, tried?)` and
    `InvoiceFacts.paymentHash`: the request's `p` must be the server's `nostrPubkey`, and a payment hash not 64
    lowercase hex or already paid or tried is never paid. Vector inputs `invoice.payment_hash`, `tried`.
  - SNP-05 (P3F9-4, P3F9-5, P3F9P-8…10, P3R9-COR-03, MON-02, AUD-03, UX-L03), **breaking**: `planSettles` takes `Due`
    (`receipt`, `period`; the old `Owed` with its `msat` is gone) and every amount from `Ledger.owed`; due periods
    not ascending, a negative ledger amount and a pot owing 0 msat are `SettlesError`; nothing owed is no error
    (`{ tags: [], rest: [] }`; `planLnPeriods` `{ periods: [], rest: [] }`); `SentError` is a sibling of
    `SettlesError`, no longer a subclass; a settled `Sent` without `settledAt` is a `SentError` (0 is a real time); a
    tag refused `already-paid` is a gift only at the msat its periods owe, else they reopen. Vector forms
    `{"error": "sent" | "settles"}`.
  - SNP-05 (P3F9-3): docs — a pay call that errored or timed out stays `pending`; `failed` is final only when the
    wallet reports the hash failed with nothing in flight.
  - SNP-05 (P3F9-7, P3R9-LAT-01): `planSettles` linear in the payee's paid history (`paidOf` appends in place); a
    20 000-payment test.
  - SNP-03 (P3R9-AUD-04, P3F9-8): a url and a 32-byte `receipt_pubkey` map one to one in both directions: a url with
    two keys makes no group usable (`receipt-key-shared`); only groups that decode are compared.
- P3 R10 (parity with go-sharenote p3/integration 04c2cb3 and snps 2d2d7f9: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included; `scripts/parity/fuzz-receipts.sh` go = js = py):
  - SNP-05 (P3F10-2, P3F10R-2), **breaking**: `readBolt11(s)` is SNP-05's grammar alone — lowercase bech32 (never
    bech32m) of at most 7089 characters, `ln` + a currency of a–z + an optional amount (leading zeros allowed, `p`
    digits ending in 0, at most `MAX_ZAP_MSAT` = ⌊(2^63 − 1)/10⌋ msat), a 7-word timestamp, fields ending exactly at
    the 104-word signature, exactly one 52-word `p` with its last 4 bits 0 — and returns `Bolt11` (`amountMsat`
    absent without an amount, `paymentHash`). The signature, `h`, `d`, `n`, `x`, `c`, `9` and every other field are
    not read; `readZapReceipt` no longer checks the invoice's `h` against the description. Vector kind `bolt11`.
  - SNP-05 (P3F10-1): a zap request inside a receipt with any `lnurl` tag is `receipt-invalid`.
  - SNP-05 (P3F10-3): `readZapReceipt` reads the description with the strict SNP-01 reader (`readEvent`); `sig` 128
    lowercase hex on the receipt and on the request.
  - SNP-05 (P3F10-4), **breaking**: a payout zap request's `p` is the payee's key (for an `ln:` guest, its LNURL
    server's); `receipt-signer` is the ledger's server key alone, the request's `p` never compared.
  - SNP-05 (P3F10-5, P3F10R-3, P3F10R-5), **breaking**: every payout zap carries exactly one `["e", <offer id>]` (64
    lowercase hex, elements after it ignored), else `PayoutOfferError` (a `SettlesError`) at zap level in
    `judgePayouts`, `judgeLnPayouts` and `parseLnPeriods`, and it names nothing in the issuer's books; a held receipt
    of another offer refuses the zap; an `e` of an offer the reader holds no receipt of makes its tags `unknown`.
    `payoutZap(payee, offer, settles, relays, createdAt)` builds the payout request; `lnGuestPayout` writes the `e`.
  - SNP-05 (P3F10-6, P3R10-LAT-02): `judgePayouts`' settled set is a chunked sorted list (blocks of at most 512
    spans, bisect over the blocks then inside one, a full block split in two): settling the newest period first is
    no longer quadratic; a newest-first doubling test (40k → 80k at most ×3.2).
  - SNP-05 (P3F10-7): docs — `Ledger.serverKey` / `LnLedger.serverKey`: a reader keeps every server key it ever
    learned; `<paid>` is a function of the payments, the receipts and those keys.
- P3 R11 (parity with go-sharenote p3/integration b980652 and snps 60c4bb2: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included; `fuzz-receipts.sh` go = js):
  - SNP-01 §Decimals (P3F11-1, P3F11D-1…4), **breaking**: one bounded-decimal helper in `bytes` — `isDecimalN(s, n)`,
    `parseBig(s, n = 20)`, `parsePositiveBig`, `parseU64` (at most 20 digits and 2^64 − 1), `MAX_DIGITS` = 20,
    `MAX_WEIGHT_DIGITS` = 160 — checks the length on the text before any `BigInt` / `Number`. `isDecimal` and
    `isPositiveDecimal` are bounded at 20 digits. Wider bounds: an `Amount` and an SNP-08 `balance` amount 40 (a
    balance past 40 digits makes the report not valid), a `pay` weight and `cap_applied` 160, a bolt11 amount 1 to
    19 digits without leading zeros (`MAX_BOLT11_DIGITS`; `001n` and `01n` no longer read, reversing P3F10R-2(c)).
    `readEvent`: a `created_at` literal past 16 digits is `created-at-range` by its length (read as 2^53, never
    converted); `parseJson` reads an integer literal past 20 digits as ±10^20 without converting it; SNP-07
    `retry_after` and protojson integers are bounded by length. A too-long value gets its field's existing refusal.
    Writers (`quoteTemplate`, `checkReport` / `reportRumors`) refuse a value no reader reads.
  - SNP-05 (P3F11-3, P3F11P-3), **breaking**: `readZapReceipt` reads a receipt only when its request has exactly one
    `e` of 2 or more elements and the receipt's own `e` tags of 2 or more elements are exactly one, byte-equal to it
    (a relay hint allowed, a 1-element `e` ignored): no `e`, another offer's `e`, two `e` or an upper-case copy is
    `receipt-invalid`. The tests' receipt builders copy the request's `e` (`copiedE`).
  - SNP-05 (P3F11-4, P3F11P-4): `checkPayoutRequest(zr)` and `checkPayoutInvoice(zr, server, inv, network, tried)` —
    `parseZapRequest`'s reason, then `payout-unreadable` (`PAYOUT_UNREADABLE`: an `lnurl` or `nonce` tag, no `e`, two
    `e`, an upper-case or 1-element `e`, two `P`, a `P` not 64 hex), then every check of `checkInvoice`. The payout is
    held. `parseZapRequest` and `checkInvoice` are unchanged (order and access payments). Vector input
    `"payout": true` on `check_invoice`.
  - SNP-05 (P3F11-5, P3F11P-5), **breaking**: `payoutDestination(payee, pay)` returns the first `lightning`
    destination of the payee's lightning Pay announcement and only it (a reader learns one server key per version);
    new vector kind `payout_destination`.
  - SNP-05 (P3F11-6): no reading depends on a library's bolt11 decoder (the source imports none; a test pins it).
  - SNP-05 (P3R11-UX-L01): `payoutZap` throws `PayeeError` for a payee not 64 lowercase hex (`PayoutOfferError` for
    the offer).
  - SNP-08 (P3F11-2, ATT-02/06): `parseFound` verifies with `verifyEvent`, so a `sig` not in lowercase hex is
    `signature`; every other entry point that verifies a signature (`verifyAdjustment`, `verifyBlockReport`,
    `verifyAuth` for a struct input, `readZapReceipt`, the SNP-03/06/08 readers) already refused one, now pinned by
    tests.
- P3 R12 (parity with go-sharenote p3/integration b545d18 and snps eaeb1e0: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included; `fuzz-receipts.sh` go = js):
  - SNP-05 (P3F12-1), **breaking**: `readZapReceipt` refuses a receipt whose `created_at` is above 2^53 − 1
    (`receipt-invalid`, as every SNP-01 event; 2^53 − 1 reads). `ReceiptReason` has no `created-at-range`, and
    `PaidZap.receiptCreatedAt` is a `number`.
  - SNP-05 (P3F12-3), **breaking**: `payoutRead(z)` — the zap level of `judgePayouts` / `judgeLnPayouts` that needs no
    ledger: exactly one `payee` (64 lowercase hex or `ln:<address>`), then `parseSettles` with no single of 0 msat
    and one `e`, or `parseLnPeriods`. `checkPayoutRequest(zr)` takes the zap request event and returns
    `parseZapRequest`'s refusal, then `payout-unreadable` (an `lnurl` or `nonce` tag, `payoutRead`, the `P` rule).
    `checkPayoutInvoice` runs it before every invoice check.
  - SNP-05 (P3R12-PAR-L01): `parseZapRequest` drops an empty tag `[]` from `ZapRequest.tags`.
  - SNP-08 (P3R12-PAR-L02): `Rig.ask` drops an ask whose struct `created_at` is not a whole number from 0 (−1, 1.5,
    NaN: malformed); `parseReport` refuses one `malformed`. `nostr.createdAtOutOfRange` counts `Infinity` as past the
    bound; new `nostr.isCreatedAt`.
  - Parity CLI (P3R12-ATT-03, MON-01): a `zap_receipt` case's receipt is read from the file's text with `readEvent`;
    a `payout_destination` announcement that `parsePay` refuses gives `null`.
  - Docs (P3R12-COR-03, UX-L03): `payoutDestination` takes the payee's current valid version only; `checkInvoice`
    points to `checkPayoutInvoice` for payouts.
- P3 R13 (parity with go-sharenote p3/integration 88a4229 and snps e916080: all 23 files of the parity run
  byte-identical to the Go CLI, `extra.json` included; `fuzz-receipts.sh` go = js = py):
  - SNP-03 (P3F13-3), **breaking**: a Pay announcement's `d` is `lightning`, exactly; any other `d` (a genesis id,
    `Lightning`, empty) is `d`. `payFilter(identity)` asks for `#d: ["lightning"]`; `selectPayAnnouncement(identity,
    events)` reads the lightning address only; `payTemplate` writes `d` = `lightning`.
  - SNP-05 (P3F13-1), **breaking**: `parseZapRequest` refuses an `amount` above `MAX_ZAP_MSAT` (922337203685477580,
    compared as a bigint); the reason is "not exactly one amount, a positive number of msat at most
    922337203685477580". `MAX_ZAP_MSAT` is now defined in the zap module (still exported from `snp05`).
  - SNP-08 (P3R13-UX-L03, COR-02): `checkReport` writes the report and reads it back with `parseReport` (nothing
    skipped), checking itself only what a rumor cannot show (count below the workers, a guest's work/d/queue, an
    owner's balance, a worker `since` that is not a number from 0, a found reason that is not a code);
    `reportRumors` reads back every part, `created_at` included. Its refusal texts are the reader's.
  - Docs (P3F13-2, MON-03): `no-pay-address` covers every hold at the guest's destination, only `payout-unreadable`
    carries no flag (`Flag`, `checkPayoutInvoice`, `payoutDestination`); `payoutDestination` says a reader learns
    the one server key of each version it holds.
  - Parity CLI: the Pay output has no `d`, the snp03 output no `pay_lightning`.
- N2 SDK follow-up (parity with go-sharenote n2/sdk-followup 8278fac and snps cb3abbb: all 23 files of the parity
  run byte-identical to the Go CLI, `extra.json` included):
  - SNP-05 (SNPS-0001, SNPS-0022; P3R14-MON-01), **breaking**: `planSettles(due, sent, l, maxSendable)` and
    `planLnPeriods(due, sent, guest, l, maxSendable)` take the payee server's `maxSendable` (capped at
    `MAX_ZAP_MSAT`; 0, below 0 or not a bigint is the `SettlesError`): the range is cut at its last period within
    the cap, the other periods join oldest first while the sum fits (a later, smaller one still joins), and a period
    past the cap on its own is left. `planLnPeriods` takes `LnDue` (`{offer, start}`): end and msat are the
    ledger's, a period owing 0 is dropped.
  - SNP-05 (P3R14-AUD-01): `payoutZap` and `lnGuestPayout` refuse a sum past `MAX_ZAP_MSAT` with the new
    `ZapAmountError` (its `reason` the zap amount refusal), before the tags are parsed.
  - SNP-06 (SNPS-0002, P3R14-COR-01): `parseQuote` refuses an amount past `MAX_ZAP_MSAT` (`checkQuote`: `invalid`).
  - SNP-03 (SNPS-0003, P3R14-EXT-01), **breaking**: a Pay `min` is in `msat` or `sat`, exactly; any other unit, an
    empty unit or none is `min` (`payTemplate` refuses it). `minDue(p, msat)` takes the payment in msat.
  - SNP-08 (GO-SHARENOTE-0002, -0015; P3R14-LAT-01/02): `reportRumors` packs linearly (`nostr.tagSize`, sizes add),
    builds and reads back once when the report fits, reads a split report back whole first, then each part;
    `checkReport` and `reportRumors` refuse a worker named twice or a block found twice across the whole report.
  - Docs (SNPS-0033, -0036, -0037): only a request the payer itself refuses carries no flag; a held payout is paid
    once its destination answers a usable invoice; `no-pay-address` covers a `maxSendable` below a period owed; a
    Lightning-address Pay destination is lower case as written.
  - Parity CLI: `plan_settles` / `plan_ln_periods` read `max_sendable`, `ln_due` is `[offer, start]`;
    `min_payments` / `min_due` read `payment_msat`; `where_to_pay` reads a Pay that is not valid as none.
- N2 SDK follow-up R1 fixes (parity with go-sharenote n2/sdk-followup 4e33475 and snps d603d89):
  - SNP-05 (SNPS-0038/0040/0041; N2SF-1/3/4), **breaking**: `planSettles(due, sent, l, minSendable, maxSendable)`
    and `planLnPeriods(due, sent, guest, l, minSendable, maxSendable)` take both server bounds and return a third
    list, `held`: a period owing more than the bound on its own is held (SNP-08 `no-pay-address`), left out before
    folding as a gap, so the run behind it still folds; a plan below `minSendable` restarts after its oldest period,
    and when none reaches it nothing is planned and every open period waits in `rest` (SNP-08 `below-min`). A missing
    or non-positive `maxSendable`, or a `minSendable` above it, holds everything (no longer a `SettlesError`).
  - SNP-06 (SNPS-0039, N2SF-2): `OrderBook.receive` refuses a price past `MAX_ZAP_MSAT` (`PriceError`): nothing is
    sent, the order is not held.
  - Parity CLI: plans read `min_sendable` (absent: 1 msat) and an absent `max_sendable` (everything held) and print
    `held`; `payment_script` prints `{"refused": "ask", "kept"}` for a refused price; the Pay output has no `min`.
- N2 SDK follow-up R2 fixes (parity with go-sharenote n2/sdk-followup b5a79f1 and snps 35118ae):
  - SNP-05 (SNPS-0043/0044/0046; N2SF-10, N2SF-14), **breaking**: `planSettles` / `planLnPeriods` return a fourth
    list, `carried`, and plan in one linear pass, at most two plans: all owed within the bound below `minSendable`
    is carried (SNP-08 `below-min`); a plan below it is planned again, without a range, from the oldest period owing
    `minSendable` alone, the periods before it held; with none, everything is held (SNP-08 `no-pay-address`).
  - SNP-05 (SNPS-0045; N2SF-11, N2SF-15): an `ln:` period tag may name a range of consecutive periods (start of the
    first, end of the last, their sum). `planLnPeriods` folds a run past 24 into one range (a period owing 0 joins a
    run); `parseLnPeriods` refuses two tags sharing a second; `judgeLnPayouts` walks a range period by period through
    `LnLedger.owed` and keeps paid time as spans (`already-paid` on any overlap).
  - SNP-07 (SNPS-0042; N2SF-13, N2SF-16): `CallStamps.stamp(method, request, at)` — the `created_at` for
    `authEvent`, one second past the last identical call (same method and bytes) when the clock has not moved on;
    `SIGNED_MEMORY` (5 s). `CallStamps.forget()` drops those seconds; call it when the endpoint's clock offset
    changes (GO-SHARENOTE-0017, N2SF-PY-1: else a client ahead, refused `clock-skew`, signs its retry ahead again).
  - Parity CLI: `plan_settles` / `plan_ln_periods` print `carried`.
- N2 SDK follow-up R3 fixes (parity with go-sharenote n2/sdk-followup 56cbc57 and snps 1f1c5de):
  - SNP-05 (SNPS-0048; N2SF-17, N2SF-22), **breaking**: `LnLedger.owed(offer, start, end) → bigint | undefined`
    answers a span — one ended period or a range of consecutive ended ones — in one step (grid arithmetic, summing
    only periods with pay); `undefined` past the last ended period. `LnDue` gains `end`; due periods are ascending and
    not overlapping. Attack test: a 2^40-period range resolved at once, `unknown` while not ended.
  - SNP-05 (SNPS-0049; N2SF-18): `planLnPeriods` keeps the periods of a tag refused `already-paid` at the guest's pay
    over them paid (a gift; a range keeps all of them), as `planSettles` does.
  - SNP-05 (SNPS-0050; N2SF-19): `planSettles` / `planLnPeriods` docs: due is every final (ended) unpaid period, those
    owing nothing included, so a payee owed in alternate periods folds.
  - SNP-05 (SNPS-0052; N2SF-21): `planBounded` holds only a period over the most (or every period, at a server taking
    no zap); every other unsent period owing something is carried. SNP-08 `below-min` / `no-pay-address` docs.
  - Parity CLI: `ln_due` entries `[offer, start, end]`; the `ln_owed` ledger answers spans.
- N2 SDK follow-up R4 fixes (parity with go-sharenote n2/sdk-followup f192991 and snps 0165dbe):
  - SNP-05 (SNPS-0053; N2SF-24), behaviour: `planLnPeriods` never re-judges the issuer's own payments: every period
    a `settled` or `pending` issuer zap for the guest names, in form, stays paid whatever its tags would be judged now
    (a late share, a ledger behind the clock). `LnLedger.owed` docs: an ended period's pay is fixed.
  - SNP-05 (SNPS-0054; N2SF-25), **breaking**: `LnDue` is `{offer, start}`; `LnLedger.periodEnd(offer, start)` gives
    the end of an ended period by grid arithmetic. Due starts strictly ascending (a start twice or inside a period is
    `SettlesError`).
  - SNP-05 (SNPS-0056; N2SF-27), behaviour: `planSettles` / `planLnPeriods` fold a run across a gap between two due
    periods that the ledger answers as owing nothing, final (ended) and unpaid — one ledger call per pair. Due no
    longer has to list the periods owing nothing.
  - SNP-08 `below-min` docs (SNPS-0055; N2SF-26).
  - Parity CLI: `ln_due` entries `[offer, start]`; the `ln_owed` ledger answers `periodEnd`.
- N2 SDK fix 2 (parity with go-sharenote n2/sdk-fix2 37e6164 and snps c36710e; N2SF-29, N2FX2-1…3):
  - SNP-05 (SNPS-0057), **breaking** behaviour: `planSettles` never judges the issuer's own payments: every pot and
    period a `settled` or `pending` issuer zap for the payee names stays out. A tag naming a receipt the ledger does
    not hold kept the zap's whole offer out (replaced by fix 3's `BooksBehindError`).
  - SNP-05 (SNPS-0058), behaviour: the books read each `settles` / `period` tag on its own (`named`, `lnNamed`),
    whatever the zap level (sum, count, `e`, a future tag); only the signer and the one `payee` tag are checked.
  - SNP-05 (SNPS-0061), **breaking**: `planSettles` refuses a due list holding the pot beside periods
    (`SettlesError`).
  - SNP-05 (SNPS-0059, SNPS-0060): `LnLedger.owed` docs — a period has ended once no share accepted inside it can
    still be recorded.
  - Parity CLI: `sent[]` entries carry no `settled_at`. Attack tests `test/n2-fix2-attacks.test.ts`.
- N2 SDK fix 3 (parity with go-sharenote n2/sdk-fix3 4fe34ab and snps a83713c; N2SF-32):
  - SNP-05 (SNPS-0062, SNPS-0063), **breaking**: `planSettles` and `planLnPeriods` throw `BooksBehindError`
    (`receipts`: the receipt ids the ledger lacks; `payments`: the payment hashes whose tags in form do not add up to
    their zap's amount, such as `settles2`, `period2` or a tag not in form; each ascending, each once) for books they
    cannot read — a sibling of `SentError` and `SettlesError`. Order: `SentError`, then `BooksBehindError`, then
    `SettlesError`. A failed payment still names and reads nothing.
  - SNP-05: one per-tag form (`readSettles`, `readLnPeriod`) shared by `parseSettles` / `parseLnPeriods` and the books;
    the books' `period` tag now needs its positive `<msat>`.
  - Parity CLI: `{"error": "books-behind", "receipts": [...], "payments": [...]}`. Attack tests in
    `test/n2-fix2-attacks.test.ts` rewritten (`TestSettlesLedgerBehindItsReceipts`, `TestBooksBehindWithoutETag`,
    `TestOwnZapOfANewerFormBlocks`, refusal order, `FuzzNamed`, `TestDisjointAtTheBounds`).
- N2 SDK fix 4 (parity with go-sharenote n2/sdk-fix4 cea7d5e and snps f0ae1d6; N2SF-34, N2SF-35):
  - SNP-05 (SNPS-0065), behaviour: `planSettles` / `planLnPeriods` put an issuer-signed, non-failed payment whose
    `payee` tag the books cannot read (none, two, renamed `payee2`, empty, upper-case hex, `LN:`, a mis-cased address,
    `ln:` alone) in `BooksBehindError.payments`, never "another payee's"; it stops the payee on every offer.
  - SNP-05, **breaking**: a `Sent` whose zap request has no `signer` (absent or `""`) is `SentError`.
  - SNP-05: one payee reader `readPayee` (64 lowercase hex, or `ln:` and a non-empty lower-case address) for
    `payoutRead` and the books: `checkPayoutRequest` now holds `ln:Alice@…` (`payout-unreadable`).
  - SNP-05 (SNPS-0066): `BooksBehindError` docs — how each list clears, every offer stops, the operator MUST NOT mark a
    payment failed or drop it unless the wallet shows it failed.
  - Vectors: `snp05.json` synced (577 cases). Attack tests `test/n2-fix4-attacks.test.ts`; `test/n2-fix2-attacks`
    now expects books-behind for two payee tags and `SentError` for an empty signer.
- N2 SDK fix 5 (parity with go-sharenote n2/sdk-fix4 a14d61d and snps c2aeba2; N2SF-36…39):
  - SNP-05 (SNPS-0067, SNPS-0070), **breaking**: `parsePayee` is deleted; `readPayee(tags)` is the one payee reader and
    throws `PayeeError` (it returned `undefined`): 64 lowercase hex, or `ln:` and a Lightning address as SNP-04 row 3
    writes it (`isLightningAddress`, at most `MAX_IDENTITY` bytes in all) — a byte check, no `toLowerCase`, so
    `ln:\uA7CB@…` (which Node 24 lowered and Go/Py did not), the Kelvin sign, `ln:alice`, `ln:al ice@…`, an IP or
    one-label domain are refused. `payoutRead`, both judges (`judgePayouts` key payees only), both planners and
    `lnGuestPayout` use it: a guest it does not read is `PayeeError` in `lnGuestPayout`, `SettlesError` in
    `planLnPeriods`; a ledger payee not 64 lowercase hex is `SettlesError` in `planSettles` (after books-behind).
  - SNP-05 (SNPS-0068), new `splitSent(sent, issuer): Map<payee, Sent[]>`: the whole wallet read once per round into
    per-payee buckets of own, non-failed payments; an own payment whose payee it cannot read refuses the whole round
    (`BooksBehindError`, every payee). The planners read `sent` through it (the whole wallet or a bucket plan the
    same); their docs say `sent` is every payout payment to any payee, never filtered. `issuersOwn` is deleted.
  - SNP-05 (SNPS-0069): `SentError` for a `Sent` whose signer is not 64 lowercase hex (upper case, npub, padded, 63
    chars) and for an issuer key (`Ledger.issuer`, `LnLedger.issuer`) not 64 lowercase hex.
  - Vectors: `snp05.json` synced (600 cases). Attack tests `test/n2-fix5-attacks.test.ts` (Go `TestReadPayeeASCII`,
    `FuzzReadPayee` against `parseUsername`, `TestSentSignerForm`, `TestSplitSent`, `TestOnePayeeReader`); the test
    `dueLedger` now has 64-hex issuer and payee keys.
- N2 SDK fix 6 (parity with go-sharenote n2/sdk-fix6 96833ae and snps ea94efe; N2SF-41…44):
  - SNP-05 (SNPS-0074): `planSettles` / `planLnPeriods` check the ledger payee / guest form before the books: they
    throw `SentError`, then `SettlesError` (payee form), then `BooksBehindError` (`splitSent`'s unreadable payments
    and the payee's own books in one error), then `SettlesError` (due list). A ledger payee `ln:alice@…` with its own
    good `ln:` payout is no longer reported books-behind. `splitSent` is unchanged.
  - Docs (SNPS-0071, SNPS-0072, SNPS-0073): a payout payment is one the payout path recorded before its pay call,
    never recognised from tags; `failed` is also a payment hash the wallet does not know once its invoice expired;
    `splitSent` is called once per round and each planner gets its payee's bucket (their own split only guards).
  - Vectors: `snp05.json` synced (604 cases). Attack tests `test/n2-fix6-attacks.test.ts` (Go
    `TestPayeeFormBeforeBooks`, `TestOneSplitPerRound`); two fix 5 tests now assert the new order.

### Removed

- N2 fix 3: the whole-offer block of the settles books (the `e`-tag offers, the `Infinity` span, N2SF-32): it missed
  a zap with no `e` tag (double pay) and stopped a payee silently for ever.
- N2 fix 2: `Sent.settledAt` and the wallet settlement order (N2FX2-2: no `sent` refusal for a settle time); the
  settles books' judging of settled payments, the reopen rule and the already-paid gift (`gifts`, N2SF-29); the pot
  test of the fold (`OwedDue.pot`).
- N2 R4: the `ln:` gift list of the judge (`gifts`, N2SF-24); `LnDue.end` (N2SF-25); the "list every 0-owing period"
  due rule (N2SF-27).
- N2 R3: `lnOwed` (the per-period walk of an `ln:` range, N2SF-17); `planBounded`'s total-below-the-least branch and
  "periods before the second plan held" (N2SF-21).
- N2 R2 (N2SF-10): the planner's restart loop (a plan per restart); `parseLnPeriods`' "start named twice" rule
  (replaced by the overlap rule).
- N2 R1 (SNPS-0038, N2SF-1): the Pay `min` tag (ignored when present), `Pay.min`, `minDue`, the `Due` of a Pay and
  the `min` failure reason; the parity CLI's `min_payments` and `min_due`.
- N2: the cross-unit branch of `minDue` (a payment in another unit than msat); `planLnPeriods`' refusal of a due
  period whose caller-given end or msat differs from the ledger's (the caller gives neither); the trial-build report
  packer.

- P3 R13: `snp03.isGenesisId`, `Pay.d`, the chain parameter of `payFilter` and `selectPayAnnouncement`; the
  `payment-hash` receipt reason (with its tests: the judges trust `readZapReceipt`'s fields); `snp08`'s `nat` digit
  bounds and the separate bound list of `checkReport`.
- P3 R12: the receipt `created-at-range` reason and the "past 2^53 − 1, last by receipt id" order of `judgePayouts` /
  `judgeLnPayouts` (with their tests); `readZapReceipt`'s private `shaped()` / `signed()` (`isEventShape` +
  `verifyEvent`); the `exact()` bigint `receipt_created_at` of the parity CLI.
- P3 R11: `snp08`'s local `signed()` (the case-folding signature check of `parseFound`); the `isZappable` parameter
  of `payoutDestination` and its fallback to a later destination; the unbounded decimal reading (`BigInt` of any
  length) and SNP-08's "an amount past 40 digits is shown as written"; `snp07`'s private `parseU64` (replaced by
  `bytes.parseU64`).
- P3 R10: the full BOLT 11 decoder of `readBolt11` (ECDSA verification and recovery, the `s`/`d`/`h`/`n`/`x`/`c`/`9`/
  `m`/`f`/`r` field rules, `Bolt11Read.descriptionHash`), the `lnurl` URL reading of `readZapReceipt`
  (`decodeLnurl` there and `ONION_HTTP`; SNP-03's `decodeLnurl` for Pay destinations stays), the invoice `h` check,
  `checkInvoice`'s "the zap request's p is not the server's nostrPubkey" and the request-`p` clause of
  `receipt-signer`; the test BOLT 11 writer's signing.
- P3 R9: the `Owed.msat` input of `planSettles` (the type is `Due`); the "nothing owed" `SettlesError` of
  `planSettles` and `planLnPeriods`; `SentError extends SettlesError`; the settled-without-time default of 0; the
  "two keys at one url" exemption of `receipt-key-shared`.
- P3 R8: the owed-only `planSettles(owed)` (now the internal planner behind `planSettles(due, sent, ledger)`); the
  lock-time-0 coinbase rule and its two vectors; following 300, 304 and 305 redirects.
- P3 R7: `snp05.zapBefore` and the zap-request judging order (replaced by `paidBefore` over `PaidZap`); the repeated
  `%HH` decoding of `isSecretDestination`; the `instance_id` match of `later_receipt`; the duplicate `ReceiptRef` /
  `Span` declarations.

- P3 R6: `snp05.checkPayout`, `checkLnGuestPayout`, `paidMsat`, `lnPaidMsat`, `Payout`, `LnPayout` and the
  ledgers' `paid` (replaced by `judgePayouts` / `judgeLnPayouts`); `snp07.ReportCounter` (replaced by `judge`);
  `snp07.REASON_CODES` (replaced by `reasonCodes()`); vector kinds `check_payout`, `ln_payout` and the report
  field `counted`.
- The SNP-05 destination request DM and every BOLT11 parser (`hrpAmountMsat`, `invoiceHrp`, `invoiceMsat`,
  `invoiceExpiry`, `checkInvoiceAnswer`, …).
- `snp08.reportTemplates`, the one-argument `parseReport`, `WorkerLine` and `ReportSchedule` (replaced by
  `reportRumors`, the scoped `parseReport`, `Worker` and `Subscriptions`).
- `snp07.SeenIds` and `AuthCheck.seen` (replaced by `ReplayGuard` and `AuthCheck.replay`); `snp07.heightPushLen`
  (replaced by `heightPush`); `snp06.HeldPayment`, `Entry.held` and `Entry.paidHash` (replaced by `PaymentRecord`).

## [5.6.0] - 2026-11-16

Follows snps R5, the spec track (`snps` vectors at `r5-spec`: SNP-07 client check 3 bounds the outputs' sum to 64
bits and the accepted fee to 1000000; vectors for the SNP-06 replacement rule and the split). **Breaking** for a
caller passing an invalid fee: `snp07.checkTemplate` throws a `TypeError` for an `accepted.fee` that is not a
non-negative integer.

### Added

- `snp04.Contributions`: a running count of the notes that answer one offer — `add(record, event?)` (checks
  `answers`), `addNote(note)` for a note the caller already checked (no second verification; it checks only that
  the note is `ATTRIBUTED` and in the offer's algorithm, else `MixedAlgorithmsError`), `has`, `size`, `workers()`.
  `contributions()` is built on it, as go-sharenote's `Contributions.AddNote` and sharenotelib's
  `Contributions.add_note` (R5-D-13).
- Parity CLI: `snp06.json` `status_merge` (`mergeStatus`) and `status_split` (`statusRumors`, each part's `from`)
  outcomes (R5-D-11).

### Changed

- `snp07.checkTemplate` check 3 drops a template whose outputs sum past 2^64 − 1 (reason `value`) and every template
  under an accepted `fee` above 1000000 (reason `fee-terms`); before, both were mined. go-sharenote already dropped
  them (R5-D-12).
- `yarn test` / `npm test` build first (`pretest`), and the parity CLI test refuses a `dist/` older than `src/`, so a
  stale build can neither pass nor fail it (R5-D-10).
- Vectors synced from snps `r5-spec` (`snp06.json` `status_merge`, `status_split`; `snp07.json` the two check-3
  bounds).

### Fixed

- `VERSION` and `package-lock.json` said 5.4.0 while `package.json` and this file said 5.5.0; a test now keeps the
  four equal (R5-D-09).

## [5.5.0] - 2026-11-15

Follows snps R4, the spec track (`snps` vectors at `r4-spec`: SNP-06 statuses may list only the later notes,
`from`; SNP-07 client check 3 against the accepted announcement version, check 1 refuses `bits` with no target;
SNP-08 an expiration bound of 0 is none). **Breaking**: `snp07.ClientContext.announcement` (a lookup of any version)
is replaced by `accepted` (the version the client accepted for the stream, `{ id, fee }`); `snp06.PhaseStore` gains
`held` and `setHeld`; `snp06.OrderBook.mined` returns a status listing only the new note (`from` its index) before
the order is done; `snp08.RigConfig.maxAhead: 0` is no bound.

### Added

- `snp06.Status.from` (the `from` tag: the index of the first note listed; absent is 0, every note) and
  `snp06.statusEnd(status)`; `statusRumors` gives each part the `from` of its own first note (R4-B-04).
- `snp06.mergeStatus(status, later)` and `StatusMergeError`: the status that replaces one not yet sent by a later one
  of the same order and state, listing every note either lists (R4-B-04).
- `snp06.StatusResult.resend`: a status past the notes the customer holds (a gap) applies nothing; resend the order.
  `snp06.Customer.held`; `PhaseStore.held`/`setHeld` (and on `MemoryPhases`) keep the notes held by index (R4-B-04).
- `snp07.ClientContext.accepted` (R4-C-10); `checkTemplate` drops a template naming another version with reason
  `version`, and `bits` with no target at check 1 with reason `bits` (R4-A-08).
- `snp03.checkRelays(relays)` and `snp03.RelayListError`: the relay bound, throwing why a list is refused (too many,
  or which relay is not `wss://`), as go-sharenote's `CheckRelays` and sharenotelib's `check_relays`; `validRelays`
  stays the yes-or-no check (R4-A-09).

### Changed

- `snp06.parseStatus` reads `from` (at most one, a number); a final status, unsplit or as its first part, with `from`
  other than 0 is not valid (R4-B-04).
- `snp06.OrderBook.mined`: a status that is not final lists only the note mined, `from` its index; `done` and every
  answer to a resend still list every note (R4-B-04).
- `snp06.Customer.status` holds notes by index: a status whose `from` is past them sets `resend` and applies neither
  its state nor its notes; one that is not grows the notes held to its end (R4-B-04).
- `snp07.checkTemplate` check 3 is against `ctx.accepted` only (reason `version` for any other version, before the
  outputs); the reason `announcement` (an unknown version) is gone (R4-C-10).
- `snp08.RigConfig.maxAhead`: absent, 0 or less is no bound, as SNP-08 §Expiration now says and as go-sharenote and
  sharenotelib do; before, 0 refused every ask with a future expiration (R4-A-07).
- The vectors CLI covers the `snp06` status `from` and the customer's `resend`, `snp07` `versions` (against
  `accepted_announcement`) and `snp08` `ahead_bounds`.

## [5.4.0] - 2026-11-15

Follows snps R3, the spec track (`snps` vectors at `r3-spec`: SNP-03 Pay and SNP-04 offer relay lists at most 8;
SNP-08 no queue bound set is unbounded; new sections `snp01` `one_algorithm`, `snp07` `share_targets` and
`headers`, `snp08` `queue_bounds`; `snp06` quotes each with its order). **Breaking**: `snp01.tally` throws for a
note in another algorithm instead of leaving it out; `snp08.Rig`'s queue is unbounded unless `maxQueue` is set (it
was 8, and `maxQueue: 0` refused every ask); `snp06.termsOf` takes a parsed announcement (with its `event`), and the
`Customer` and `checkQuote` throw for terms of another version than the order names; Pay announcements and offers
with more than 8 relays are not valid.

### Added

- `snp03.MAX_RELAYS` (8) and `snp03.validRelays(relays)`: the relay bound of a Pay announcement, an offer and an
  order — at most 8, each `wss://`. A list past it is refused, never truncated (R3-A-03).
- `snp04` offer rule `max-relays` ("at most 8 relays"), after `relay` (R3-A-03).
- `snp06.Terms.version` and `address`, set by `termsOf`; `snp06.termsForOrder(terms, order)` and
  `TermsVersionError` (R3-A-09).
- `snp01.MixedAlgorithmsError` (R3-A-14).
- `snp07.shareTarget(z, bits)`, `Job.shareTarget()` and `snp07.classifyHeader(hash, z, bits)` (`HeaderOutcome`:
  `share`, `block`, `submit`): a job's share target is the easier of T(z) and the parent target, and every header
  that clears `bits` is submitted, share or not (R3-A-16).

### Changed

- `snp03.parsePay` refuses more than 8 relay tags; `snp04.validateOffer` more than 8 relays; `snp06.MAX_RELAYS` is
  `snp03.MAX_RELAYS` (R3-A-03).
- `snp06.Customer` and `snp06.checkQuote` throw `TermsVersionError` for terms that are not those of the announcement
  version the order names (its `e` and `a`), before any other check (R3-A-09).
- `snp01.tally` throws `MixedAlgorithmsError` for an `ATTRIBUTED` note in another algorithm, as go-sharenote and
  sharenotelib; it no longer leaves the note out silently (R3-A-14).
- `snp08.RigConfig.maxQueue`: absent, 0 or less is no bound, as SNP-08 §Queue now says and as go-sharenote and
  sharenotelib do; before, absent was 8 and 0 refused every ask (R3-A-15).
- `scripts/vectors-cli.mjs` covers `snp01` `one_algorithm`, `snp07` `share_targets`, `headers` and
  `job.share_target`, `snp08` `queue_bounds`, and takes each `snp06` quote's own `order`.

## [5.3.0] - 2026-11-15

Follows snps R2 part A (SNP-07 blocks whatever the Z-bit, template ids unique per NSP, a block sent again answers
its earlier result; SNP-08 `want` lowered below the progress; SNP-03 newest version and `min` units; `snps` vectors
at `r2-spec`) and R2-B-02 (SNP-06: a payment settled by the quote's expiration counts whenever it is matched).
**Breaking**: `selectPayAnnouncement` takes events, not parsed announcements, and `OrderBook.paid` takes the
settle time, `expire` is gone and `IssueError` has no `messages` (type errors in TypeScript, not silent changes).

### Added

- `snp03.newestVersion(events, address)`, `currentAnnouncement(events, address)`, `isVersion(e, address)` and
  `parseAnnouncement(e)` (`Announcement`): the versions of an address are its author's events of its kind with its
  first `d` whose id and signature check; the newest (`created_at`, then lowest id) is the announcement, and an
  invalid newest leaves the address without one — never an older version (R2-A-06).
- `snp03.minDue(pay, amount, unit)` (`Due`: `pay`, `carry`, `none`): `min` compared only in the payment's unit, or
  between `sat` and `msat`; a `min` it cannot compare is `none`, and the payer does not pay by it (R2-A-08).
- `snp07.parseBlock(record)` and `checkSubmission(template, record)` (`Block`, `SubmissionCheck`): the NSP's checks
  of a `BlockSubmission` — a merged record passing SNP-02 checks 1–3 whose header clears `bits` and lies in the
  rolling range, share or not; `Block.id` finds a block already submitted before the template lookup (R2-A-01,
  R2-A-03).
- `snp06.OrderBook.expired(now)` and `unpaid(id, now)`: `expired` lists the orders whose quote has expired unpaid, in
  arrival order, and ends none; the caller looks each payment up, then calls `paid` with its settle time or
  `unpaid`, which ends the order `failed` `unpaid` (R2-B-02).

### Changed

- `snp03.selectPayAnnouncement(identity, events, chain?)` picks each address's `currentAnnouncement` from raw
  events; before, it took parsed announcements, so an invalid newest version was dropped before the pick and the
  older, overwritten destination was paid (R2-A-06).
- `snp08.Rig` ends an ask `done` at once when a version lowers `want` to or below its progress, running or queued;
  before, it stayed live until its next note and, queued, ended `expired` at its expiration (R2-A-05).
- `snp07.maxZBitForBits` and `clampZBit` are for a Z-bit the client chooses itself; `isBlock` holds for any header
  clearing `bits`, share or not.
- `snp06.OrderBook.paid(id, settledAt, now)` takes the payment's settle time and queues the order when it settled at
  or before the quote's expiration, even when `now` is past it; a payment settled later changes nothing. Before,
  `paid(id, now)` expired quotes first, so a payment made in time but matched after the expiration — a restart, a
  lookup in flight — ended the order `failed` `unpaid` and the customer paid for nothing (R2-B-02).
- `snp06.OrderBook.expire` is removed, and no method expires quotes first any more: an order ends `unpaid` only by
  `unpaid`, after its lookup. An expired quote not yet looked up stays quoted, counts toward `maxOpen` and is the
  answer to a resend; `unpaid` stays final. `IssueError` loses `messages` (it only ever held orders ended `unpaid`
  on the way in): nothing is sent when an issuer fails (R2-B-02).
- `scripts/vectors-cli.mjs`: `snp03` `versions` and `min_payments`, `snp07` `nsp`, and the `versions`, `min_due` and
  `submissions` extra kinds; `snp06` `provider_script` steps `paid` (with `settled_at`), `expired` (the ids) and
  `unpaid`, `tick` gone.

## [5.2.0] - 2026-11-15

Follows snps R1 part A (one number rule, SNP-03 `horizon`, SNP-06 `over-limit` and invoice expiry, SNP-05
equivocation over the cutoff; `snps` vectors at 9c75ec2). Stricter in places: inputs it accepted before are now
refused, as listed under Changed. No public signature changes; every new parameter is optional.

### Added

- `bytes.parseNumber(s, min?)` and `bytes.MAX_NUMBER`: an SNP number counting seconds or items (a decimal without
  sign or leading zeros, at most 2^53 − 1).
- `snp03`: the provider `horizon` (`Provider.horizon`, `DEFAULT_HORIZON` 86400), read and written; failure reason
  `"horizon"`.
- `snp05.latestCutoff(offer, receipts)`; `AuditInput.cutoff` to audit against it; `equivocates(a, b, offer?)` — with
  the offer, two receipts whose cutoffs differ equivocate (R1-A-05).
- `snp06`: `invoiceExpiry(invoice)` (BOLT11 `timestamp` plus the first `x`, 3600 s without one; `undefined` when not
  in form or above 2^53 − 1); `MAX_RELAYS` (8); refusal `over-limit` and `isOverLimit(order, terms, now)`;
  `Terms.horizon`; `Decision.quoteExpiration` (what the invoice issuer must not outlive); `KEEP_REFUSED` (600 s).
- Stores (R1-A-12, R1-A-13, M13.2/M13.3): `ProviderStore` / `MemoryProviderStore` with `ProviderConfig.store` and
  `OrderBook.entries()` (`ProviderEntry`, with its arrival); `ReceivedStore` / `MemoryReceived` and `CheckedStore` /
  `MemoryChecked` (`CheckedNote`, `CheckResult`) for `new DeliveryLedger(registry?, { received?, checked? })`;
  `PhaseStore` / `MemoryPhases` with `CustomerConfig.store`; `RigStore` / `MemoryRigStore` (`RigEntry`) with
  `RigConfig.store` and `Rig.entries()`. Each type resumes from its store: a new instance over the same store answers
  as the old one would. The stores are synchronous; the memory ones are the defaults.
- `snp08`: `MAX_ASK_BINDING` (65 535 bytes); `parseReport` also returns `workerCount`.
- `snp09`: `verifyCallerProof` (check 9, also used by `checkPayment`) and `EpochClock.recoveringFrom` (R1-A-28).
- `scripts/vectors-cli.mjs`: `snp03` `tag_edges`, `snp04` `offer_edges`, `snp05` `equivocation_pairs`, `snp06`
  `provider_invoices`, `snp08` `ask_edges`, `report_requests` and `reports`, `snp09` `keyed` and `sessions`; extra
  kinds `offer`, `ask`, `report`, `receipt`, `caller_proof`.

### Changed

- `snp03`: `max` is read with the number rule (1 to 2^53 − 1); NSP `fee` must be at most `1000000` written in at most
  seven digits.
- `snp04`: `closes` at most 2^53 − 1 by the number rule (R1-A-03).
- `snp05.parseReceipt`: a `reward` of `0` is malformed (positive, as the offer's).
- `snp06`: check 8 refuses more than 8 `relay` tags (R1-A-10); new check 9 refuses `over-limit` an `expiration` more
  than the service's `horizon` after receipt, `busy` is check 10 (R1-A-06); `OrderBook.forget` forgets a refused
  order at its expiration or 600 s after the refusal, whichever is first; `quoteTtl` must be an integer of at least
  1; an issued invoice not in BOLT11 form or expiring after its quote rejects `receive` with an `IssueError` (the
  order is not held); `checkQuote` refuses such an invoice with `invoice` (R1-A-11).
- `snp08`: `priority` is a number, 0 to 2^53 − 1 — **negative priorities are refused `invalid-tag`** (R1-A-04); `b`
  at most 65 535 bytes (R1-A-21); `every`, `queue`, `workers`, last shares, `part` and `progress` notes by the number
  rule (R1-A-16); a report needs exactly one `workers`, `mining` and `queue` and at most one `d`, one `rate` per
  algorithm, and `workers` equal to the worker tags (at least them in one of several parts).

## [5.1.0] - 2026-11-14

Follows snps SNP-05's receipt `closed` and late notes (M10.6; `vectors/snp05.json` gains `relay_shown_at`, `cutoffs`
and `malformed`): a receipt of an offer without `closes` may say when the issuer stopped counting, and a note left
out is an omission only when shown on the offer's relays before the receipt's cutoff. Byte-identical outcomes with
go-sharenote 3.1.0 and sharenotelib 6.1.0 on every vector file and go-sharenote's `scripts/parity/extra.json`.

### Added

- `snp05.Receipt.closed` (`closed`, Unix seconds) and `MAX_CLOSED` ($2^{53}-1$); `receiptTemplate(offer, counted,
  createdAt, closed?)` writes it as the last tag, and throws for an offer with `closes` or a value out of range.
  `parseReceipt` reads it and refuses (reason `"closed"`) a `closed` repeated, without a value, not a decimal
  without leading zeros of at most `MAX_CLOSED`, or on an offer with `closes`.
- `snp05.cutoff(offer, receipt)`: the offer's `closes`, else the receipt's `closed`, never later than its
  `created_at`.
- `snp05.FoundNote` (`record`, `shown`): `AuditInput.records` takes a record or a `FoundNote` — `shown` the earliest
  time the auditor knows the note was on one of the offer's relays; a note found several times counts by its
  earliest.
- The `late` finding (`FINDING_KIND.late` = `"late"`) and `Audit.late`.
- `scripts/vectors-cli.mjs`: the `cutoffs` and `malformed` outcomes of `snp05.json`; `receipts` audited with
  `relay_shown_at`.

### Changed

- `snp05.audit`: an unlisted note that answers the offer is an `omission` only when its `shown` is before the
  receipt's `cutoff`; otherwise — at or after it, or unknown (a bare record) — it is `late`. Before, every such note
  was an omission; callers that passed bare records now get `late`.

## [5.0.0] - 2026-11-14

Follows snps SNP-06 over relays only and SNP-03 §Provider without `url` (M13.1; `vectors/snp06.json` rebuilt,
`vectors/snp03.json` gains `provider_url`): a customer orders notes with a gift-wrapped `kind:1724` rumor to the
provider's `kind:10050` inbox, the provider answers with a `kind:1725` quote (a BOLT11 invoice) and `kind:1731`
statuses carrying the notes. Byte-identical outcomes with go-sharenote and sharenotelib on every vector file and
go-sharenote's `scripts/parity/extra.json`.

### Removed (breaking)

- The SNP-06 HTTP transport: `orderRequest`, `ordersUrl`, `orderUrl`, `orderStatusAuth`, `parseOrderResponse`,
  `OrderResponse`, `parseOrderStatus`, `OrderStatus`, `OrderStatusName`, `isOrderId`, `OrderErrorCode`, the JSON
  `validateOrder(body, provider)` and the `402` `checkQuote(due, …)`. `nip98` stays (SNP-07 and SNP-09 use it).
- `snp03.Provider.url`: a provider announcement has no `url`. `parseProvider` refuses one with a `url` tag (reason
  `"url"`), and `providerTemplate` writes none.

### Added

- `snp06` rumors: `KIND_ORDER`, `KIND_QUOTE`, `KIND_STATUS`; `orderTemplate` / `orderRumor` / `parseOrder` (check 1
  and the expiration), `validateOrder(order, provider, services)` and `validateOrderTerms` (checks 2–8), `Order`
  (`binding` absent for unbound notes; an empty `b` is read and refused `invalid-binding`), `parseService`,
  `orderProvider`; `quoteTemplate` / `parseQuote`; `statusTemplate` / `parseStatus` / `statusRumors` (split into
  `part`s for a size limit); `REFUSALS`, `REASONS`, `isReason`, `STATES`, `isFinal`, `parseNumber`,
  `rumorExpiration`, `MAX_NUMBER`.
- `snp06.termsOf(provider)`, `Terms` and `orderCap(terms, order)`: an announcement's terms and an order's cost cap.
- `snp06.checkQuote({quote, order, orderId, terms, now, network, margin, paidBefore})`: the customer's checks before
  paying, reasons `not-for-order`, `invalid`, `paid-before`, `expiring`, `invoice`, `unit`, `over-cap`;
  `invoiceMsat(invoice, network)` reads the amount from the human-readable part on a BOLT11 prefix (`lnbc`, `lntb`,
  `lntbs`, `lnbcrt`).
- `snp06.decide(cfg, held, rumor, now, open)`: the provider's pure decision — `drop`, `repeat`, `refuse` (with the
  reason), `quote` or `take`.
- `snp06.OrderBook`: the provider's order book — `receive` (async, issuing the invoice through a callback),
  `paid`, `start`, `mined`, `stop`, `expire`, `forget`, `get`, `open` — returning `ProviderMessage`s
  (`messageTemplate`); quotes expiring unpaid end their orders `failed`, `unpaid` before any input; `KEEP`.
- `snp06.Customer`: one order's phases (`placed`, `quoted`, `paid`, then the provider's state, never moving back),
  its one paid quote, and the statuses of its provider, every listed note checked once through a shared
  `DeliveryLedger`.

### Changed

- `snp06.DeliveryLedger` keeps received keys per identity (`has(identity, key)` replaces `hasReceived`) and marks a
  passing note past `count` `filled` (was `surplus`); `checkDeliveredNote` takes the new `Order` and a `ReceivedKeys`
  of `has(identity, key)`.
- `nostr.isWssUrl` and `nostr.isHttpsUrl` take the scheme as written: `WSS://…` is not a `wss://` URL, as in
  go-sharenote and the snps reference.
- `scripts/vectors-cli.mjs`: the new `snp06.json` outcomes, `provider_url` of `snp03.json`, no `url` in a provider's
  outcome, and the `order_decision`, `order_quote` and `order_status` case kinds; `delivery` cases take order rumors.

## [4.1.0] - 2026-11-14

Follows snps SNP-03 §Withdrawal (M5.3a; `vectors/snp03.json` gains `withdrawal` and `expiration_edges`): an author
withdraws an announcement with a NIP-09 deletion (`kind:5`) naming its address in an `a` tag, every version whose
`created_at` is at most the deletion's; an announcement may carry one NIP-40 `expiration`. Byte-identical outcomes
with go-sharenote and sharenotelib on every vector file and go-sharenote's `scripts/parity/extra.json`.

### Added

- `snp03.withdrawalTemplate`, `snp03.parseWithdrawal`, `snp03.withdraws`, `snp03.KIND_DELETION`,
  `snp03.isAnnouncementKind` and the `Withdrawal` / `WithdrawalEvent` types: the deletion that withdraws
  announcements of its own key; `a` tags naming another key's address, another kind or a malformed address withdraw
  nothing.
- `snp03.isWithdrawn(event, deletions)` and `snp03.isLive(event, deletions, now)`: whether a client still lists an
  announcement — neither withdrawn by a validly signed deletion it holds nor expired.
- `snp03.announcementExpiration`, `snp03.isExpired`, `snp03.MAX_EXPIRATION` (2^53 − 1); an optional `expiration` on
  `Provider`, `Nsp` and `Pay`, written by the templates as the last tag and read by the parsers.
- `scripts/vectors-cli.mjs`: the `withdrawal` and `expiration_edges` outcomes of `snp03.json`; the `withdrawal` and
  `deletion` case kinds.

### Changed

- `parseProvider`, `parseNsp` and `parsePay` refuse an announcement with more than one `expiration` tag or one that
  is not a decimal without leading zeros of at most 2^53 − 1 (reason `"expiration"`, a new `AnnouncementFailure`);
  such a tag was ignored before.

## [4.0.0] - 2026-11-14

Follows snps SNP-09 §MCP and SNP-06 numbers as written (M0.20; `vectors/snp09.json` gains `mcp_errors`,
`vectors/snp06.json` gains `order_bodies`): the MCP error's numbers, `code` included, count only as JSON integers in
digits — `7`, never `7.0`, `7e0` or `-0` — and a `code` written otherwise is neither `402` nor `503`; SNP-06 `count`
and `expires` are JSON integers without fraction or exponent. `JSON.parse` turns `503.0` and `5.03e2` into `503`, so
on parsed values this SDK took a `503.0` as no price and a `402.0` as payment required, where go-sharenote and
sharenotelib did not. Every reader below now takes the JSON text and reads each number as written. Byte-identical
outcomes with go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Changed (breaking)

- `snp09.parseMcpPaymentError(json)` and `snp09.isMcpNoPriceError(json)` take the JSON-RPC error as JSON text (was:
  a parsed value). A code counts only written `402` or `503`; a `data.prices` number goes through the header's
  number rule as written (`7.0`, `7e0`, `-0` refused); an absent, `null` or mistyped price field, or a `data.error`
  `null`, leaves no usable price; `g` with `=` is refused (as go-sharenote).
- `snp06.validateOrder(body, provider)`, `snp06.parseOrderResponse(status, body)` and `snp06.parseOrderStatus(body)`
  take the body as JSON text (was: a parsed value): `count` and `expires` written `3.0` or `3e0` are refused.
  `parseOrderStatus` returns the `OrderStatus` fields only and refuses `relays` or `quote` of the wrong type.

### Fixed

- `snp09.parsePriceHeader` refuses a `g` containing `=` (`g=a=b`), as go-sharenote.
- `nip98.decodeHttpAuth` and the SNP-08 gift-wrap readers (`snp08.unwrap`, `unwrapWith`) read a `kind` or `created_at` written with
  a fraction or exponent as no NIP-01 integer, so the event fails verification, as in go-sharenote and sharenotelib.
- `scripts/vectors-cli.mjs`: the `mcp_errors` outcome of `snp09.json`, `order_bodies` of `snp06.json`, and the
  `mcp_error` case kind as JSON text (`json`) with `no_price`, `price_header`, `error`.

## [3.7.0] - 2026-11-14

Follows snps SNP-09 answer past the last epoch (M0.19; `vectors/snp09.json` gains `no_price`): a service with no
epoch to advertise answers each charged call that no session covers `503 Service Unavailable`, without
`Sharenote-Price`; over MCP `{"code": 503, "message": "Service Unavailable"}`. Byte-identical outcomes with
go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Added

- `snp09.answerCall` takes `prices: null` for a service with no price (its `EpochClock` threw `EpochRangeError`;
  `epochs` then `[]`): a call a valid session token covers is served, any other gets `{ status: 503 }`, paid or not,
  and nothing is spent. `CallAnswer` gains that variant and `snp09.NO_PRICE_STATUS` (503) names it; code that
  switches exhaustively on `status` sees the new case only when it passes `null`.
- `snp09.mcpNoPriceError()` (`McpNoPriceError`): the 503 JSON-RPC error, without `data`;
  `snp09.isMcpNoPriceError(e)`: whether a JSON-RPC error is it (code 503), so a client tells "no price" from a
  malformed 402 (`parseMcpPaymentError` still returns `undefined` for both).
- `scripts/vectors-cli.mjs`: the `no_price` outcome of `snp09.json` and the `mcp_error` case kind.

## [3.6.0] - 2026-11-14

Follows snps SNP-09 epoch schedule (M0.18; `vectors/snp09.json` gains `schedule_edges`). Byte-identical outcomes
with go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Added

- `snp09.validSchedule(e0, period)`: `e0` and `period` integers, `e0` at least 0, `period` at least 1, and
  `e0 + period` (the end of epoch 0) at most 2^53 − 1.
- `snp09.EpochRangeError` (a `RangeError`, with the `epoch`): an epoch that cannot be advertised, numbered 2^32 or
  more (`snp09.EPOCH_LIMIT`) or ending after 2^53 − 1. A service that reaches one must stop accepting payments.
- `scripts/vectors-cli.mjs`: the `schedule_edges` outcome of `snp09.json` and the `epochs` case kind.

### Changed

- `EpochClock` throws a `RangeError` at construction for an invalid schedule (was: only a period below 1 or an
  unsafe integer; a negative `e0` was accepted), a `highest` that is not an epoch below 2^32, or a `lostAfter` whose
  `h + 2` cannot be advertised.
- `EpochClock.until(e)` is exact (BigInt) and throws `EpochRangeError` when `e` is 2^32 or more or the end is above
  2^53 − 1 (was: unchecked, returning an `until` above 2^53 − 1, inexact there).
- `EpochClock.current`, `advertised` and `accepted` throw `EpochRangeError` when the epoch is 2^32 or more or the
  `until` to advertise is above 2^53 − 1, raising nothing (was: `current` raised `highest` before `advertised`
  computed an out-of-range `until`); `lost(h)` throws it when `h + 2` cannot be advertised, recording nothing.
## [3.5.0] - 2026-11-14

Follows snps SNP-09 number bounds (M0.16; `vectors/snp09.json` gains `price_edges`). Byte-identical outcomes with
go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Added

- `snp09.MAX_NUMBER` (2^53 − 1) and `snp09.MAX_SESSION` (2^32 − 1).
- `scripts/vectors-cli.mjs`: the `price_edges` outcome of `snp09.json`.

### Changed

- A `session` above 2^32 − 1 is out of range (SNP-09 §Price): `parsePriceHeader` refuses it (`range`), and so do
  `formatPriceHeader` and `parseMcpPaymentError`; it was accepted up to 2^53 − 1, where `now + session` lost
  precision. Every other number was already bounded at 2^53 − 1, now the spec's rule.
- `answerCall` throws a `RangeError` for a `session` that is not an integer from 1 to `MAX_SESSION`, before any
  check.

## [3.4.0] - 2026-11-14

Follows snps SNP-08 expiration bound and forgetting (M6.4; `vectors/snp08.json` updated), and gift wraps over a key
that keeps its secret (M6.5). Byte-identical outcomes with go-sharenote on every vector file and its
`scripts/parity/extra.json`.

### Added

- `snp08.Sealer` — nostr-tools' `Signer` shape with NIP-46's `nip44Encrypt` / `nip44Decrypt`, so a `BunkerSigner`
  is one; `snp08.wrapWith(template, sender, recipient, opts)` and `snp08.unwrapWith(wrap, recipient)` (async);
  `snp08.secretKeySealer(secretKey)`. `snp08.Unwrapped`: a `decrypt` failure carries its `cause` (such as a locked
  key).
- `snp08.MAX_EXPIRATION` (2^53 − 1) and `snp08.parseExpiration`.
- `scripts/vectors-cli.mjs`: the `forget` rig step and the `report_request` case kind.

### Changed

- `snp08.parseReportRequest` rejects an `expiration` above 2^53 − 1, as `parseAsk` and `Rig.ask` already did
  (SNP-08 §Expiration).
- `snp08.Rig.forget` forgets a final ask once its expiration has come (expiration ≤ now); it waited one second more.
- `snp08.unwrap` requires the wrap's `p` tag to name the recipient (`reason: "wrap"`; a wrap for someone else was a
  `decrypt` failure), and `wrap` throws a `TypeError` for a recipient that is not an x-only key.

## [3.3.0] - 2026-11-14

Follows snps SNP-08 progress and expiration (M6.3, from hashub's asks engine; `vectors/snp08.json` updated).
Byte-identical outcomes with go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Changed

- `snp08.Rig`: once an ask has notes every status it returns carries `progress` — queued after preemption, refused
  later version, done, expired, failed, and a final status answered again — not only `progressStatus()`.
- `snp08.Rig.ask`: an ask without a valid `expiration` (a decimal, a safe integer) is dropped without a status, like
  one without a valid `d`, whatever the ask's state; it was refused `invalid-tag`.
- `snp08.Rig.mined`: `notes` notes weigh at least `notes` × 1z00's weight (SNP-01: z ≥ 1); less, or `notes` < 1, is
  no notes and adds nothing (`progressStatus()` threw a `RangeError` on a total below 1z00).

### Fixed

- A refused first version was forgotten by `Rig.forget` at once; it is kept, final, until its expiration.

### Added

- `snp08.Status.progress` (the rig decides it); `StatusExtras.progress` is deprecated and, when given, replaces it.
  `snp08.HeldAsk.expiration`.

## [3.2.0] - 2026-11-14

Follows the snps clarifications "batch 4" (snps `main` 9d22a4e) and SNP-07 time rolling (3b50fac). Byte-identical
outcomes with go-sharenote on every vector file and its `scripts/parity/extra.json`.

### Changed

- `snp09.serializeOrigin` parses a payable URL by RFC 3986, no longer by WHATWG: `https` only (`http` is not
  payable), a domain-name host; IP literals (bracketed, or a host ending in a number: `127.1`, `0x7f.1`,
  `2130706433`), user information, percent-encoding in the host, whitespace, controls, backslashes and ports above
  65535 are refused.
- `uts46`: UTS #46 on the Unicode 15.0 tables — the mapping and the code-point validity use `src/uts46/table.ts`,
  generated from IdnaMappingTable.txt 15.0.0 by `scripts/gen-uts46-table.mjs` (replaces `gen-idna2008.mjs`);
  `tr46` (Unicode 17.0) applies the label rules only. `U+1E9E` maps to `ss`; code points assigned after 15.0 are
  refused. `UNICODE_VERSION` is `15.0.0`.
- `snp07.buildJob` throws a `MarkerError` (a `TypeError`) naming the aux root or the extra-nonce that would put a
  second `FA BE 6D 6D` in the coinbase; `Job.header` refuses a time outside `time` … `time` + 600
  (`TimeRollError`, a `RangeError`).

### Added

- `snp07.maxZBitForBits` and `snp07.clampZBit`: the largest Z-bit whose target is at least the parent target
  (every block is a share; `1z00` on regtest).
- `snp07.MAX_TIME_ROLL` and `snp07.inRollingRange`: the header-time rolling range, for clients and NSPs.
- `scripts/vectors-cli.mjs`: extra kinds `block_zbit` and `time_roll`.

## [3.1.1] - 2026-11-14

Follows the snps clarifications "batch 3" (snps `main` bea5d83); vectors synced (`snp08.json`: two asks expiring
together, a rumor without `d`). Byte-identical outcomes with go-sharenote on every vector file and its
`scripts/parity/extra.json`.

### Changed

- `snp09.serializeOrigin`: the host goes through UTS #46 non-transitional processing with CheckHyphens, CheckBidi,
  CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength (`tr46`), and IDNA2008 validity (NV8/XV8 code points refused,
  ranges generated from IdnaMappingTable.txt 18.0.0 by `scripts/gen-idna2008.mjs`). WHATWG URL's lax host
  processing let `under_score`, `-lead`, `ab--cd`, `a..b`, overlong labels and `☃` through.
- `snp08.Rig`: an ask without a valid `d` (missing, not 64 lowercase hex) is dropped without any status (was refused
  `invalid-tag` with an empty `d`).
- `snp09.parsePriceHeader` skips empty parameters (RFC 9110 §5.6.6); an unknown key may repeat.
- `scripts/vectors-cli.mjs`: extra price cases report the re-serialized header.

### Added

- Dependency `tr46` (^6.0.0, Node ≥ 20).
- Tests: recovery refuses at check 4, after checks 1–3; the pinned host rules.

## [3.1.0] - 2026-11-14

Follows the snps clarifications (`main` 45d4374: "Clarifications from the SDK redesign" and "Clarifications,
batch 2"), and adds the cross-SDK parity CLI. Byte-identical to go-sharenote's on every vector file and on its
`scripts/parity/extra.json`.

### Added

- `scripts/vectors-cli.mjs`: the parity CLI (canonical JSON of the SDK's outcomes per vector file), its test, and a
  CI `parity` job running go-sharenote's `scripts/parity/run.sh` over the three SDKs.
- `snp01.MAX_READBACK_Z` (247).
- `snp04.OFFER_RULE_TEXT`, `answerFailureText`, `rewardMode`; offer rules `method-once` and `via-once`.
- `snp05.FINDING_KIND`, `findingKinds`, `parseDestinationRequest`.
- `snp06.ReceivedKeys`.
- `snp08.Rig.progressStatus()`, `isReasonOf`.
- `snp09.sameService` (exported).

### Changed

- SNP-01: check 1 needs `SN4U` and a version byte (a 4-byte record is `REJECT` at check 1, not 4); a note event
  without `id` fails check 6 with reason `id`; the read-back is out of range above `247z` (`zbitOfTarget`,
  `zbitOfWeight` and `addZBits` throw).
- SNP-03: a provider `price` only for an algorithm a `g` tag lists; a Pay announcement's `content` may describe it
  (`Pay.content`, `PayAnnouncement.content`); the `content` announcement failure is gone.
- SNP-04: via event checks run signed, identity, kind, target; `countsForReward` takes any `{ closes }`.
- SNP-05: BOLT11 amounts without leading zeros (`lnbc0100n` has none).
- SNP-06: a note is received once it passes check 1, whether or not it then counts; `checkDeliveredNote` takes
  any `{ has }`.
- SNP-08: `parseStatus` enforces the status shape per state (`g`/`z` while queued or running, `queue` while queued,
  `rate` only while running, `progress` with at least one note, `reason` a code of its state, `d` required) and
  `statusTemplate` refuses what would not parse; `Status.d` is a string, empty when a refused rumor had no `d`
  (was `null`); `parseReport` requires `1 ≤ i ≤ n`; asks expiring at once all end before the queue moves, so none
  is started.
- SNP-09: service fields compared after defaults (a price without `size` and one with `size=256` agree); `size`
  kept, formatted and sent in MCP `data.prices` only when it is not 256; empty `;` parameters are skipped (RFC 9110
  §5.6.6) and unknown keys ignored even when repeated.

## [3.0.0] - 2026-11-14

A new SDK, rebuilt from the Sharenote Proposals (snps `main`, SNP-01 … SNP-09) only. The API is new: one namespace
per SNP (`snp01` … `snp09`) plus the shared `bytes`, `nostr` and `nip98` helpers.

### Added

- `snp01` Proof of Energy: the SN4U record (encode, parse, record checks 1–5 with verdict, check and reason), a
  pluggable algorithm registry (`sha256d`, `scrypt`), exact `bigint` Z-arithmetic (scale table, target, weight,
  read-back, sums, split with the min-H tie-break), the unsigned `kind:1723` note and relay acceptance (check 6).
- `snp02` Z-Chain: `sha256d-aux` / `scrypt-aux` (check 5 as 5.1–5.4), z-chain header and hash, slot (chain id
  `0x534E`), branches and aux trees, the commitment, proof pack/unpack, coinbase and header codecs, merged-note
  building, hashrate from shares.
- `snp03` Announcement: provider `31724`, NSP `31725` and pay `31726` (build, parse, validate), addresses, filters,
  the payer's choice of destination and announcement.
- `snp04` Work Offer: `kind:1726` validation (first broken rule), answering checks (offer id, target, `via`
  events), contributions, the reward split and window.
- `snp05` Payout Receipts: `kind:1727` build/parse, the audit with every finding, equivocation, the destination
  request DM and the BOLT11 exact-amount rule.
- `snp06` Mining Providers: orders and their `400` codes, the cost cap, responses, quote checks, delivery checks
  1–4 and a delivery ledger.
- `snp07` Node Service Providers: the `snp07.v1` message types, call auth, job building, client checks 1–4, block
  detection, tip tracking (no gRPC client).
- `snp08` Ask: ask/status/report rumors, the rig state machine (equivalent to the snps reference model), the report
  schedule, NIP-59 gift wraps over NIP-44 (nostr-tools).
- `snp09` Access Paid in Work: `Sharenote-Price` (incl. the `-aux` size rule), the payment binding, the caller
  proof, service checks 1–10 against an atomic spent-set interface, epochs with recovery, sessions, MCP.
- Conformance: `test/fixtures/vectors` are byte copies of snps `vectors/*.json` (MANIFEST + `npm run
  vectors:check`); every module is tested against them, with unit, property (fast-check) and fuzz tests.

### Removed

- Every pre-series module: the old snp01 difficulty/label/exact/hashrate core, snp02 Identity (`10500`), the
  `1734` Work Offer, snp04 Accounting (`1735`), snp05 Telemetry (`20500`), the registry/verify/validate layer, and
  the legacy `snip00_tests.json` / `sdk_edge_tests.json` suites.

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
