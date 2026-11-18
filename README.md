# SharenoteJS

The TypeScript SDK for the **Sharenote Proposals** (SNP-01 … SNP-09): proof of energy on Nostr — notes that prove
work, merged-mined shares, work offers and receipts, mining providers, node service providers, asks to a rig, and
access paid in work. Built from the spec text of [soprinter/snps](https://github.com/soprinter/snps) and tested
against its conformance vectors, like its siblings go-sharenote (Go) and sharenotelib (Python).

```bash
npm install @soprinter/sharenotejs
```

Runtime dependencies: `@noble/hashes` (SHA-256, scrypt), `@noble/curves` (BIP-340), `nostr-tools` (NIP-44, for
gift wraps), `tr46` (UTS #46, for SNP-09 origins). ESM and CJS, with types.

## Modules

One namespace per SNP:

| Namespace | SNP | What it holds |
|---|---|---|
| `snp01` | Proof of Energy | SN4U record encode/parse, verdicts (checks 1–6), algorithm registry, exact Z-arithmetic, `kind:1723`; every decimal bounded by its length before conversion (§Decimals: `bytes.parseBig`, 20 digits unless its SNP names another bound) |
| `snp02` | Z-Chain | `-aux` algorithms, z-chain header/hash, slot, commitment, proofs, coinbase, merged notes, hashrate |
| `types` | sharenote.types.v1 | chain registry by ChainId, payout addresses (P2PKH / P2WPKH), `checkGroup`, chain-tagged `Amount` |
| `snp03` | Announcement | provider `31724` (no `url`, `payment` tags), NSP `31725` (NspTerms protojson, usable groups, auto-accept), pay `31726` (`d` = `lightning` only): build, parse, validate, addresses, expiration; withdrawal by `kind:5` deletion (`isLive`); the payer's dial guard (`payerFetch`: public addresses only, at dial time, one deadline and a byte cap per fetch) |
| `snp04` | Work Offer | `kind:1726` offers, answering checks, contributions, reward split |
| `snp05` | Payout Receipts | `kind:1727` pot receipts and per_note parts, audits, equivocation, zaps (canonical request, invoice and received checks), settles judged in payment order, each payment by its one counting zap receipt (read in full by `readZapReceipt`, its `bolt11` by SNP-05's grammar `readBolt11`, signed by a server key the ledger holds, its `e` the request's one `e`; each payout naming its offer by its `e` tag, `payoutZap`; a payout request a reader would not read held, `checkPayoutInvoice` over `payoutRead`, the judges' zap level; a receipt past 2^53 − 1 never read; a zap amount at most `MAX_ZAP_MSAT`; paid at the first lightning destination only, `payoutDestination`), as one pure function (`judgePayouts`); the issuer's next payout planned from its own wallet (`planSettles`, `planLnPeriods`), the LNURL callback grammar (`isUsableCallback`) |
| `snp06` | Mining Providers | over relays: order `1724` / quote `1725` / status `1731` rumors, cost cap, quote checks, the provider's `decide` and `OrderBook`, the `Customer`, delivery checks and ledger |
| `snp07` | Node Service Providers | `snp07.v1` types, jobs from templates, client checks, blocks, tips |
| `snp08` | Ask | ask/status/report rumors, reports scoped to owners and guests, the rig state machine and its report side (authorize, intervals, subscriptions, rig view), the `kind:1732` found event with its AuxPoW check, NIP-59 gift wraps |
| `snp09` | Access Paid in Work | price header, binding, caller proof, service checks 1–10, epochs, sessions, MCP |

Shared: `bytes` (strict hex, integers), `nostr` (NIP-01 ids, BIP-340 signing/verification, x-only keys), `nip98`
(HTTP Auth).

Events from a relay or any other wire are read from their text with `nostr.readEvent` (SNP-01 §Reading an event:
exact keys once, integer literals, strict UTF-8, at most 65 536 values) before any typed reader sees them: a lenient
decoder (`JSON.parse`, which keeps the last of two keys) can read one text as another event than the other SDKs.
`verifyEvent` refuses objects no strict text gives (a key outside the seven, kind past 65535, a lone surrogate).
A gift wrap's seal and rumor are read with `nostr.readPlaintext`, which also refuses U+FFFD in any string: a remote
signer may already have replaced bad bytes. NSP call auth headers (`snp07.readAuthHeader`) and SNP-09
`Sharenote-Auth` values (`snp09.readCallerAuth`) are read by one strict base64 reader (`nip98.readBase64Event`),
never a lenient NIP-98 parser, and an NSP takes only the canonical protobuf of a submission within its list bounds
(`snp07.readSubmission`). Relay, stratum and LNURL hosts follow SNP-03's one host rule, checked byte for byte.

## Examples

Verify a note and value it exactly:

```ts
import { bytes, snp01, snp02 } from "@soprinter/sharenotejs";

const v = snp01.verifyRecord(bytes.fromHex(hex), snp02.REGISTRY); // sha256d, scrypt, sha256d-aux, scrypt-aux
if (v.verdict === "ATTRIBUTED") {
  const w = snp01.weight(v.fields!.zbit);                       // floor(2^384 / T), a bigint
  console.log(snp01.formatZBit(v.fields!.zbit), snp01.noteKey(v.fields!.algorithm, v.hash!));
} else {
  console.log(v.verdict, "at check", v.check, v.reason);
}
```

Add notes and split a reward:

```ts
const total = snp01.addZBits([snp01.parseZBit("8z00")!, snp01.parseZBit("9z00")!]); // 9z58
const shares = snp01.split(1000n, [
  { key: "alice", weight: aliceWeight, minH: aliceMinH },
  { key: "bob", weight: bobWeight, minH: bobMinH },
]);
```

Charge an API call in work (SNP-09):

```ts
const { value: prices } = snp09.parsePriceHeader(res.headers.get("Sharenote-Price")!) as { ok: true; value: snp09.PriceList };
const binding = snp09.paymentBinding(snp09.serializeOrigin(url), prices.service.epoch);
// service side
const r = await snp09.checkPayment({ notes, prices, origin, epochs: clock.accepted(now), spent });
```

## Tests

```bash
npm test               # vitest: vectors, unit, property and fuzz tests
npm run vectors:check  # fixtures equal snps' committed vectors/*.json (needs ../snps or SNPS_DIR; SNPS_REF, default HEAD)
npm run build          # tsup: dist/ (ESM, CJS, .d.ts)
```

`test/fixtures/vectors` is exactly the snps `vectors/` set (12 files, `types.json` among them), byte for byte;
`MANIFEST` holds their SHA-256 and `npm run vectors:sync` refreshes them. `test/fixtures/legacy/snp06.json` is snps'
pre-P3 SNP-06 file, frozen (never synced): unit tests of `snp06.test.ts` take their inputs from it.

## Cross-SDK parity

`scripts/vectors-cli.mjs` runs the built package over one vector file (or go-sharenote's
`scripts/parity/extra.json`) and prints the canonical JSON of what it computes — every outcome from the public API,
never an expected value:

```bash
npm run build
node scripts/vectors-cli.mjs "$PWD/test/fixtures/vectors/snp08.json"
```

go-sharenote's [`scripts/parity/run.sh`](https://github.com/soprinter/go-sharenote/tree/main/scripts/parity) runs
this CLI, go-sharenote's and sharenotelib's over the same files and fails on any byte of difference. With the three
repositories side by side (`soprinter/go-sharenote`, `soprinter/sharenotejs`, `soprinter/sharenotelib`):

```bash
(cd ../sharenotejs && npm ci && npm run build)
(cd ../sharenotelib && python -m venv .venv && .venv/bin/pip install -e . idna)
cd ../go-sharenote && JS_DIR=../sharenotejs PY_DIR=../sharenotelib scripts/parity/run.sh
```

CI's `parity` job does the same, checking out go-sharenote and sharenotelib next to this repository in its
workspace. `test/vectors-cli.test.ts` checks the CLI's outcomes against the vectors' own.

## License

CC0-1.0
