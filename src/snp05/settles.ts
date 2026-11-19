/**
 * SNP-05 §Settling: a payout zap names what it settles — `settles` tags, one receipt each, or one range of periods.
 * The issuer plans its next payout from its own wallet's payments, never from zap receipts ({@link Sent},
 * {@link planSettles}, {@link planLnPeriods}; P3F8-1); every reader judges a payee's payout payments as one pure
 * function of the payments and the receipts it holds ({@link judgePayouts}, {@link judgeLnPayouts}): in the payment
 * order, each by its one counting zap receipt ({@link paidBefore}, {@link ReceiptError}; P3F8-2), nothing settled
 * twice.
 *
 * @module
 */
import { MAX_NUMBER, isDecimal, isLowerHexOf, parseNumber } from "../bytes.js";
import type { Tag } from "../nostr.js";
import { isLightningAddress } from "../snp03/index.js";
import { MAX_IDENTITY } from "../snp04/username.js";
import { SpanSet } from "./spanset.js";
import { MAX_ZAP_MSAT, type ZapRefusal, type ZapRequest, payoutOfferOf } from "./zap.js";

/** The most `settles` tags one payout zap carries. */
export const MAX_SETTLES = 24;

/** A `settles` tag: one receipt with the msat it pays, or with `last`, a range of periods from `first`'s to `last`'s. */
export interface Settles {
  readonly first: string;
  readonly msat: bigint;
  readonly last?: string;
}

/** The tag. */
export function settlesTag(s: Settles): Tag {
  return ["settles", s.first, s.msat.toString(), ...(s.last ? [s.last] : [])];
}

/** A payout zap whose settles tags break SNP-05 §Settling. */
export class SettlesError extends Error {
  constructor(message: string) {
    super(`snp05: settles tags: ${message}`);
    this.name = "SettlesError";
  }
}

/**
 * The `settles` tags of a zap request's tags: 1 to {@link MAX_SETTLES}, each `["settles", <receipt id>, <msat>]` or
 * `["settles", <first id>, <msat>, <last id>]` with 64-hex ids and a decimal msat (a 4th element always makes a range;
 * elements after it are ignored), at most one a range, no receipt named twice, their msat adding up to `amount`. Throws {@link SettlesError}.
 */
export function parseSettles(tags: readonly Tag[], amount: bigint): Settles[] {
  const out: Settles[] = [];
  let sum = 0n;
  let ranges = 0;
  const named = new Set<string>();
  for (const t of tags) {
    if (t[0] !== "settles") continue;
    const s = readSettles(t);
    if (!s) throw new SettlesError(`${JSON.stringify(t)} not in form`);
    if (s.last) ranges++;
    for (const id of [s.first, s.last]) {
      if (id === undefined) continue;
      if (named.has(id)) throw new SettlesError(`receipt ${id} named twice`);
      named.add(id);
    }
    sum += s.msat;
    out.push(s);
  }
  if (out.length === 0 || out.length > MAX_SETTLES) throw new SettlesError(`${out.length} settles tags, want 1 to ${MAX_SETTLES}`);
  if (ranges > 1) throw new SettlesError(`${ranges} range tags, at most 1`);
  if (sum !== amount) throw new SettlesError(`settles add up to ${sum} msat, the zap's amount is ${amount}`);
  return out;
}

/**
 * One `settles` tag in form: `["settles", <receipt id>, <msat>]` or `["settles", <first id>, <msat>, <last id>]`,
 * 64-hex ids and a decimal msat (a 4th element always makes a range; elements after it are ignored); undefined when
 * not. {@link parseSettles} and the issuer's books (`named`) read a tag alike (N2SF-32).
 */
function readSettles(t: Tag): Settles | undefined {
  if (t.length < 3 || t[0] !== "settles" || !isLowerHexOf(t[1]!, 32) || !isDecimal(t[2]!) || (t.length > 3 && !isLowerHexOf(t[3]!, 32))) return undefined;
  return { first: t[1]!, msat: BigInt(t[2]!), ...(t.length > 3 ? { last: t[3]! } : {}) };
}

/**
 * One settlement a payee is owed: a pot receipt, or a period (by index) whose final part is `receipt`. What it pays is
 * the ledger's ({@link Ledger} `owed`), never the caller's (P3F9-4): a planned tag always carries what its judges
 * compare it with.
 */
export interface Due {
  readonly receipt: string;
  readonly period: number;
}

/** A {@link Due} with the msat the ledger says the payee is owed for it. */
interface OwedDue extends Due {
  readonly msat: bigint;
}

/**
 * One payout zap planned over a list of open periods (SNP-05 §Settling): the range [a, b] (indices into the list, a =
 * -1 for none), the indices named by one tag each, oldest first, the zap's sum and the indices owing something it
 * leaves for a later zap.
 */
interface ZapPlan {
  readonly a: number;
  readonly b: number;
  readonly singles: number[];
  readonly sum: bigint;
  readonly left: number[];
}

/**
 * Plans one payout zap over `xs` — the payee's open periods of one offer, oldest first, each owing at most `zapMax`
 * ({@link planBounded} holds the others) — where `msat` is what a period owes and `next` reports whether a period
 * directly follows another (a range settles every period between its ends, so it never spans a gap: a period paid
 * already, held, or not open). `zapMax` is the most one zap to the payee carries ({@link zapBounds}). A period owing
 * nothing (0 msat) may be listed to join two runs; it is only ever named inside a range, never by a single tag or as a
 * range end (P3R2-COR-03), and never left over. With `fold`, past {@link MAX_SETTLES} periods owed something, one
 * range folds a contiguous run: the run with the most periods owed something, the oldest on a tie, trimmed to ends
 * owed something (P3R2-COR-01), then cut after its last period that keeps its msat within `zapMax`; a run left with
 * fewer than two periods owed something is no range. The other periods owed something follow one tag each, oldest
 * first, each one that keeps the zap within {@link MAX_SETTLES} tags and `zapMax` msat; the rest are left. Without
 * `fold` there is no range.
 */
function planOwed<T>(xs: readonly T[], msat: (x: T) => bigint, next: (prev: T, cur: T) => boolean, zapMax: bigint, fold: boolean): ZapPlan {
  let n = 0;
  for (const x of xs) if (msat(x) > 0n) n++;
  const [a, b] = fold && n > MAX_SETTLES ? foldRun(xs, msat, next, zapMax) : [-1, -1];
  let sum = 0n;
  if (a >= 0) for (let i = a; i <= b; i++) sum += msat(xs[i]!);
  let tags = a >= 0 ? 1 : 0;
  const singles: number[] = [];
  const left: number[] = [];
  xs.forEach((x, i) => {
    const m = msat(x);
    if (m === 0n || (a >= 0 && i >= a && i <= b)) return;
    if (tags < MAX_SETTLES && sum + m <= zapMax) {
      singles.push(i);
      sum += m;
      tags++;
    } else left.push(i);
  });
  return { a, b, singles, sum, left };
}

/**
 * The range {@link planOwed} folds, as indices [a, b] into `xs`, or [-1, -1] for none: the contiguous run with the
 * most periods owed something (the oldest on a tie), from its first period owed something to its last one whose
 * running msat is within `zapMax`, when that holds at least two periods owed something. No period of `xs` owes more
 * than `zapMax` on its own ({@link planBounded} holds those), so the cut keeps the run's first period.
 */
function foldRun<T>(xs: readonly T[], msat: (x: T) => bigint, next: (prev: T, cur: T) => boolean, zapMax: bigint): [number, number] {
  let bestA = -1;
  let bestN = 0;
  for (let start = 0; start < xs.length; ) {
    let end = start;
    while (end + 1 < xs.length && next(xs[end]!, xs[end + 1]!)) end++;
    let first = -1;
    let n = 0;
    for (let i = start; i <= end; i++) {
      if (msat(xs[i]!) > 0n) {
        if (first < 0) first = i;
        n++;
      }
    }
    if (n >= 2 && n > bestN) [bestA, bestN] = [first, n];
    start = end + 1;
  }
  if (bestA < 0) return [-1, -1];
  let sum = 0n;
  let last = -1;
  let n = 0;
  for (let i = bestA; i < xs.length && (i === bestA || next(xs[i - 1]!, xs[i]!)); i++) {
    const m = msat(xs[i]!);
    sum += m;
    if (sum > zapMax) break;
    if (m > 0n) [last, n] = [i, n + 1];
  }
  return n < 2 ? [-1, -1] : [bestA, last];
}

/**
 * The least and the most one zap to a payee carries (SNP-05 §Settling, P3R14-MON-01, N2SF-1, N2SF-4): its LNURL
 * server's `minSendable`, at least 1 msat (a zap's amount is positive; a missing one is 1), and its `maxSendable`, at
 * most {@link MAX_ZAP_MSAT}. A missing or non-positive `maxSendable`, or a `minSendable` above it, is a server no zap
 * can pay: `hi` is 0, so every period owing something is held at the destination (SNP-08 `no-pay-address`) — never an
 * error of the caller. A value that is not a bigint is missing.
 */
function zapBounds(minSendable: bigint | undefined, maxSendable: bigint | undefined): { lo: bigint; hi: bigint } {
  let lo = 1n;
  let hi = 0n;
  if (typeof minSendable === "bigint" && minSendable > lo) lo = minSendable;
  if (typeof maxSendable === "bigint" && maxSendable > 0n) hi = maxSendable > MAX_ZAP_MSAT ? MAX_ZAP_MSAT : maxSendable;
  if (lo > hi) hi = 0n;
  return { lo, hi };
}

/**
 * The outcome of {@link planBounded} over a list of open periods, as indices into it: the zap's range [a, b] (a = -1
 * for none) and its periods named one tag each (none: nothing is sent), and the periods owing something it leaves for
 * a later zap (`rest`), holds at the destination (`held`) or carries below the least (`carried`), each ascending.
 */
interface Bounded {
  readonly a: number;
  readonly b: number;
  readonly singles: number[];
  readonly rest: number[];
  readonly held: number[];
  readonly carried: number[];
}

/**
 * SNP-05 §Settling's frame around one zap's plan (N2SF-3, N2SF-10, N2SF-14, N2SF-21): one linear pass, at most two
 * plans. `xs` are the open periods, ascending; `msat` is what each owes, `next` whether one directly follows another. A
 * period owing more than `hi` on its own is held — no zap to this destination carries it (`hi` 0, a server taking no
 * zap, holds every period owing something) — and left out before planning (a gap, as a paid period). The zap is
 * planned oldest first ({@link planOwed}, folding past {@link MAX_SETTLES}); a plan reaching `lo` is sent, and what it
 * leaves waits (`rest`). A plan below `lo` is planned again, without a range, from the oldest period owing at least
 * `lo` on its own (it fits: none owes more than `hi`) and sent; with none, nothing is sent. Every other period owing
 * something — each owes less than `lo` — is carried to a later zap (SNP-08 `below-min`). So whether a period is held
 * depends only on its own msat and the server's bounds, never on what else is owed (N2SF-21). A period owing nothing is
 * never in `rest`, `held` or `carried`.
 */
function planBounded<T>(xs: readonly T[], msat: (x: T) => bigint, next: (prev: T, cur: T) => boolean, lo: bigint, hi: bigint): Bounded {
  const cand: number[] = []; // indices of the periods owing at most hi
  const held = new Array<boolean>(xs.length).fill(true);
  xs.forEach((x, i) => {
    if (msat(x) <= hi) {
      held[i] = false;
      cand.push(i);
    }
  });
  const from = (k: number): T[] => cand.slice(k).map((i) => xs[i]!);
  let start = -1; // the position in cand the sent zap is planned from
  let p = planOwed(from(0), msat, next, hi, true);
  if (p.sum >= lo) start = 0;
  else {
    const k = cand.findIndex((i) => msat(xs[i]!) >= lo);
    if (k >= 0) [start, p] = [k, planOwed(from(k), msat, next, hi, false)];
  }
  const out: Bounded = { a: -1, b: -1, singles: [], rest: [], held: [], carried: [] };
  const left = new Set<number>();
  let range: [number, number] = [-1, -1];
  if (start >= 0) {
    const at = (j: number): number => cand[start + j]!;
    if (p.a >= 0) range = [at(p.a), at(p.b)];
    for (const j of p.singles) out.singles.push(at(j));
    for (const j of p.left) left.add(at(j));
  }
  const sent = new Set(out.singles);
  xs.forEach((x, i) => {
    if (msat(x) === 0n || (range[0] >= 0 && i >= range[0] && i <= range[1]) || sent.has(i)) return;
    if (held[i]) out.held.push(i);
    else if (left.has(i)) out.rest.push(i);
    else out.carried.push(i);
  });
  return { ...out, a: range[0], b: range[1] };
}

/**
 * A payout zap whose amount — the sum of its tags — is past {@link MAX_ZAP_MSAT}: no reader reads its receipt
 * (P3R14-AUD-01), so {@link payoutZap} and {@link lnGuestPayout} never build one. `reason` is the zap refusal
 * {@link parseZapRequest} gives it.
 */
export class ZapAmountError extends RangeError {
  readonly reason: ZapRefusal = "not exactly one amount, a positive number of msat at most 922337203685477580";
  constructor(readonly amountMsat: bigint) {
    super(`a payout zap of ${amountMsat} msat: not exactly one amount, a positive number of msat at most 922337203685477580`);
    this.name = "ZapAmountError";
  }
}

/** What a receipt id names for a payout judgement. */
export interface ReceiptRef {
  readonly offer: string;
  readonly pot: boolean;
  readonly period: number;
  readonly final: boolean;
}

/** Settlements of one offer: its pot (`from` = `to` = 0), or its periods `from` to `to`, both included. */
export interface Span {
  readonly offer: string;
  readonly pot: boolean;
  readonly from: number;
  readonly to: number;
}

/**
 * What a payout judgement reads about one payee's receipts. It holds no payments: what is paid follows from the zaps
 * themselves ({@link judgePayouts}).
 */
export interface Ledger {
  /** The key of the receipts' issuer: only a zap request it signed is a payout. */
  issuer(): string;
  /**
   * Whether `key` is the `nostrPubkey` of an LNURL-pay server the payee's payouts are paid at (P3F9-1): what the
   * payee's Lightning address answered (LUD-06, the destination of its lightning Pay announcement), never a key taken
   * from a zap or a receipt. A set, not one key: a reader MUST keep every server key it ever learned for the payee and
   * never drop one on a new lookup (P3F10-7; after an address change, receipts under both count): `<paid>` is a
   * function of the payments, the receipts and these keys.
   */
  serverKey(key: string): boolean;
  /** The identity the ledger is kept for: the one a payout's `payee` tag must name. */
  payee(): string;
  /**
   * Resolves a receipt id the zap names to what it is — the offer, its pot or the period, and whether it is the
   * period's final part. Ids of receipts with the same tags resolve to the same thing (a part re-signed unchanged is
   * the same part): paid-ness is per (offer, period, payee), never per id.
   */
  receipt(id: string): ReceiptRef | undefined;
  /** Whether every period of a span of periods has its final part published. */
  allFinal(s: Span): boolean;
  /**
   * The payee's msat over a span: the pot receipt's amount converted with `snp04.potMsat` (sat ×1000, msat ×1; another
   * unit is never settled by zap), or the sum of its amounts over the parts of the span's periods (0 for a period
   * without any).
   */
  owed(s: Span): bigint;
}

/** A payout zap without exactly one `payee` tag naming the ledger's payee. */
export class PayeeError extends SettlesError {
  constructor() {
    super("payee tag");
    this.name = "PayeeError";
  }
}

/** A payout zap whose zap request the receipts' issuer did not sign: a gift, which settles nothing and blocks nothing. */
export class PayoutSignerError extends SettlesError {
  constructor() {
    super("a payout zap request is signed by the issuer");
    this.name = "PayoutSignerError";
  }
}

/**
 * A zap request as a payout judgement reads it (`ParsedZapRequest.zap`): `signer` the key that signed it, `id` its
 * event id and `createdAt` its `created_at`. A payout's payments are ordered by their zap receipts, never by the
 * request ({@link PaidZap}, {@link paidBefore}, P3F7-4).
 */
export interface PayoutZap {
  readonly id?: string;
  readonly createdAt?: number;
  readonly signer?: string;
  /** The zap request's `p`: the payee's key (for an `ln:` guest, its LNURL server's `nostrPubkey`); never judged (P3F10-4). */
  readonly payee?: string;
  readonly amountMsat: bigint;
  readonly tags: readonly Tag[];
}

/**
 * A payout zap's one `["payee", <identity>]` tag in form — the one payee reader of the planners, the builders, the
 * judges and the payer's check (SNP-05 §Settling, N2SF-34, N2SF-36, N2SF-39; Go `ReadPayee`): exactly one `payee` tag
 * whose value is a 64 lowercase hex key, or `ln:` and a Lightning address as SNP-04 row 3 writes it — ASCII, no byte
 * A–Z, `<name>@<domain>` with a name of `a-z 0-9 - _ . +` and a lower-case DNS name ({@link isLightningAddress}), at
 * most {@link MAX_IDENTITY} bytes in all (the value SNP-04 `parseUsername` returns for that username, never a runtime's
 * Unicode case tables). Elements after the 2nd are ignored. Any other — none, two, empty, renamed (`payee2`),
 * mis-cased, not an address — throws {@link PayeeError}: no reader or the issuer's books can read it.
 */
export function readPayee(tags: readonly Tag[]): string {
  const out: string[] = [];
  for (const t of tags) {
    if (t[0] !== "payee") continue;
    if (t.length < 2) throw new PayeeError();
    out.push(t[1]!);
  }
  if (out.length !== 1) throw new PayeeError();
  const p = out[0]!;
  if (typeof p !== "string") throw new PayeeError();
  if (p.startsWith("ln:")) {
    if (utf8Len(p) > MAX_IDENTITY || !isLightningAddress(p.slice(3))) throw new PayeeError();
    return p;
  }
  if (!isLowerHexOf(p, 32)) throw new PayeeError();
  return p;
}

/** The UTF-8 length of `s` in bytes. */
const utf8Len = (s: string): number => new TextEncoder().encode(s).length;

/**
 * The `payee` tag value of an `ln:` guest at address `guest`; throws {@link PayeeError} when {@link readPayee} would
 * not read it (N2SF-39: a guest the readers cannot read is refused at the call, never paid or planned under a payee no
 * reader counts).
 */
const lnPayee = (guest: string): string => readPayee([["payee", `ln:${guest}`]]);

/**
 * A payout zap without exactly one `["e", <offer id>]` tag (64 lowercase hex) naming the offer of what it settles
 * (SNP-05 §Settling, P3F10-5): readers find a payout's receipts by that tag, so a zap without it settles nothing for
 * any reader.
 */
export class PayoutOfferError extends SettlesError {
  constructor() {
    super("a payout zap request carries one e tag, the id of the offer it pays");
    this.name = "PayoutOfferError";
  }
}

/** The zap-level refusal of a single `settles` tag of 0 msat. */
const ZERO_SINGLE = "a single tag of 0 msat names nothing owed to the payee";

/**
 * The zap level of a payout judgement that needs no ledger (SNP-05 §Settling, P3F12-3), the same functions
 * {@link judgePayouts} and {@link judgeLnPayouts} run: exactly one `payee` tag in form ({@link readPayee}: 64 lowercase
 * hex, or an `ln:` guest's `ln:<address>` as SNP-04 row 3 writes it; else {@link PayeeError}); for a key payee its `settles` tags ({@link parseSettles}),
 * each single tag of a positive msat, and exactly one `e` tag ({@link PayoutOfferError}); for an `ln:` guest its
 * `period` tags and their one `e` ({@link parseLnPeriods}). The error, or `undefined` when it reads: a zap that fails
 * it settles nothing for any reader, so a payer never pays it ({@link checkPayoutInvoice}, `payout-unreadable`).
 */
export function payoutRead(z: { readonly amountMsat: bigint; readonly tags: readonly Tag[] }): SettlesError | undefined {
  try {
    const p = readPayee(z.tags);
    if (p.startsWith("ln:")) {
      parseLnPeriods(z.tags, z.amountMsat);
      return undefined;
    }
    for (const t of parseSettles(z.tags, z.amountMsat)) if (!t.last && t.msat === 0n) throw new SettlesError(ZERO_SINGLE);
    payoutOffer(z.tags);
    return undefined;
  } catch (e) {
    if (e instanceof SettlesError) return e;
    throw e;
  }
}

/** A payout zap's one `["e", <offer id>]` tag (elements after the 2nd ignored). Throws {@link PayoutOfferError}. */
function payoutOffer(tags: readonly Tag[]): string {
  const offer = payoutOfferOf(tags);
  if (offer === undefined) throw new PayoutOfferError();
  return offer;
}

/**
 * The payout zap request to `payee` — a 64-hex identity, the receipt's pay identity — for the settles tags of one
 * offer ({@link planSettles}): `p` the payee's key (NIP-57's recipient, P3F10-4), the amount the tags' sum, one
 * `["payee", payee]`, one `["e", offer]` (P3F10-5: readers fetch `{"kinds":[9735],"authors":[<server keys>],"#e":[offer]}`),
 * then the settles tags. The issuer signs it (`zapRequestTemplate`, then the issuer's key). Throws
 * {@link PayeeError} for a payee and {@link PayoutOfferError} for an offer not 64 lowercase hex, {@link ZapAmountError}
 * for a sum past {@link MAX_ZAP_MSAT} (no reader reads its receipt, P3R14-AUD-01: it builds only what
 * {@link parseZapRequest} reads), {@link SettlesError} for tags that would not parse.
 */
export function payoutZap(payee: string, offer: string, settles: readonly Settles[], relays: readonly string[], createdAt: number): ZapRequest {
  if (!isLowerHexOf(payee, 32)) throw new PayeeError();
  if (!isLowerHexOf(offer, 32)) throw new PayoutOfferError();
  const tags: Tag[] = [["payee", payee], ["e", offer], ...settles.map(settlesTag)];
  const amountMsat = settles.reduce((sum, t) => sum + t.msat, 0n);
  if (amountMsat > MAX_ZAP_MSAT) throw new ZapAmountError(amountMsat);
  parseSettles(tags, amountMsat);
  return { payee, amountMsat, relays: [...relays], tags, content: "", createdAt };
}

/**
 * Why a payout tag settles nothing while the other tags of its zap are judged on their own (SNP-05 §Settling,
 * P3F5-4), checked in this order — the first that applies is the tag's reason: `unknown` (names no receipt the reader
 * holds; for an `ln:` guest, no period of the offer by its bounds), `not-final` (names a period by a part that is not
 * its final part, or a range spans such a period), `range-end` (a range end is a period owing the payee nothing),
 * `already-paid` (settles a period or pot a good tag of a zap earlier in the judging order settled; P3R7-UX-L02),
 * `amount` (its msat is not what the payee is owed for what it names).
 */
export type TagReason = "unknown" | "not-final" | "range-end" | "already-paid" | "amount";

/**
 * One payout tag that settles nothing: `index` counts the zap's `settles` tags (for an `ln:` guest, its `period` tags)
 * from 0 in the order they are written.
 */
export interface TagRefusal {
  readonly index: number;
  readonly reason: TagReason;
}

/**
 * One payment of a payout zap as {@link judgePayouts} judged it (P3F5-4, P3F7-4). `error` is the refusal of the
 * payment as a whole (`spans` and `refused` empty): its receipt does not count (a {@link ReceiptError}, P3F8-2: the
 * payment is not judged) or the zap settles nothing (zap level, a {@link SettlesError}); otherwise `spans` are what its
 * good tags settle — single tags first, in tag order, then the range's spans — and `refused` the tags that settle
 * nothing. `paidMsat` is what it adds to the payee's SNP-08 `<paid>`: the good tags' msat, each tag once (a range's
 * msat once, never once per period; P3F4-7); 0 when `error` is set.
 */
export interface PayoutVerdict {
  readonly paid: PaidZap;
  readonly error?: SettlesError | ReceiptError;
  readonly spans: readonly Span[];
  readonly refused: readonly TagRefusal[];
  readonly paidMsat: bigint;
}

/**
 * One payment of a payout zap as a reader holds it (SNP-05 §Settling, P3F7-4, P3F8-2): the zap request, and the zap
 * receipt (kind:9735) published for that payment — the receipt whose `description` tag is the zap request — with its
 * id, its signer, its `created_at` and the payment hash of its bolt11, read from the receipt event by
 * {@link readZapReceipt} (P3F9-1), which checks its signature, its one description and its one bolt11. The judges
 * trust a `PaidZap`'s fields as {@link readZapReceipt} reads them (a payment hash of 64 lowercase hex, a `created_at`
 * at most 2^53 − 1) and check neither: a `PaidZap` built from the event's fields by hand checks none of this
 * (P3F12F-1, P3R13-AUD-02). The receipt's
 * `created_at` and id place the payment in the judging order ({@link paidBefore}). The payee holds the payments its
 * wallet received, each with the receipt whose bolt11 carries that payment hash; anyone else the receipts it holds, as
 * claims. A payment whose receipt the reader has not seen yet is not judged (P3F7O-2). An issuer judges its own payouts
 * from its wallet instead ({@link Sent}, {@link planSettles}), never from receipts.
 */
export interface PaidZap {
  readonly zap: PayoutZap;
  /** The payment hash of the receipt's bolt11: 64 lowercase hex. */
  readonly paymentHash: string;
  /** The zap receipt's event id, lowercase hex. */
  readonly receiptId: string;
  /** The zap receipt's signer: counts only as a key the ledger's `serverKey` names. */
  readonly receiptPubkey: string;
  /**
   * The zap receipt's `created_at`, Unix seconds: at most 2^53 − 1, since {@link readZapReceipt} refuses a receipt past
   * it (P3F12-1).
   */
  readonly receiptCreatedAt: number;
}

/**
 * Why a zap receipt does not count, in the order checked (SNP-05 §Settling, P3F8-2, P3F9-1); `receipt-invalid` is
 * {@link readZapReceipt}'s only refusal, of an event that does not read as a zap receipt at all.
 */
export type ReceiptReason = "receipt-invalid" | "receipt-signer" | "receipt-duplicate";

/**
 * A payment whose zap receipt does not count (SNP-05 §Settling, P3F8-2, P3F9-1): the payment is not judged, settles
 * nothing and blocks nothing. `reason`, checked in this order: `receipt-signer` (not signed by a key the ledger's `serverKey` names —
 * the key is the ledger's, learned from the payee's Lightning address, never the zap request's `p`, which its signer
 * chooses: P3F10-4); then a zap request the issuer did not sign is refused at zap level ({@link PayoutSignerError}) and never
 * takes its payment hash's one receipt; then `receipt-duplicate` (another counting receipt of an issuer-signed zap
 * request with the same payment hash comes first in (created_at, id)).
 */
export class ReceiptError extends Error {
  constructor(readonly reason: ReceiptReason) {
    super(`snp05: zap receipt: ${reason}`);
    this.name = "ReceiptError";
  }
}

/** What the receipt rule reads of a ledger: the issuer and the payee's LNURL server keys. */
interface Readers {
  issuer(): string;
  serverKey(key: string): boolean;
}

/**
 * Why `pz` is not judged on its own: a {@link ReceiptError}, or a {@link PayoutSignerError} for a zap request the
 * issuer did not sign (`receipt-duplicate` is decided over the others).
 */
function receiptError(pz: PaidZap, l: Readers): ReceiptError | PayoutSignerError | undefined {
  if (!pz.zap || !pz.receiptPubkey || !l.serverKey(pz.receiptPubkey)) return new ReceiptError("receipt-signer");
  if (!pz.zap.signer || pz.zap.signer !== l.issuer()) return new PayoutSignerError();
  return undefined;
}

/**
 * Whether payment `a` comes before `b` in the judging order of SNP-05 §Settling (P3F7-4): the payment order — the lower
 * zap receipt `created_at`, then the lower receipt id (lowercase hex). The first zap actually paid settles a period,
 * and one zap request paid twice is two payments (two payment hashes), each with its own receipt.
 */
export function paidBefore(a: PaidZap, b: PaidZap): boolean {
  if (a.receiptCreatedAt !== b.receiptCreatedAt) return a.receiptCreatedAt < b.receiptCreatedAt;
  return a.receiptId < b.receiptId;
}

/**
 * The payments in the order a reader's verdicts come back (P3F8-2), each with the reason it is not judged
 * (`undefined`: it is): the judging order ({@link paidBefore}; equal keys — one receipt held twice — keep their input
 * order). Of the issuer-signed payments whose receipts count on their own, only the first of each payment hash counts (P3F9-1:
 * a stranger's zap request never takes a payout's hash).
 */
function readerOrder(paid: readonly PaidZap[], l: Readers): { pz: PaidZap; why: ReceiptError | PayoutSignerError | undefined }[] {
  const order = [...paid].sort((a, b) => (paidBefore(a, b) ? -1 : paidBefore(b, a) ? 1 : 0)); // stable
  const seen = new Set<string>();
  return order.map((pz) => {
    let why = receiptError(pz, l);
    if (why === undefined) {
      if (seen.has(pz.paymentHash)) why = new ReceiptError("receipt-duplicate");
      seen.add(pz.paymentHash);
    }
    return { pz, why };
  });
}

/**
 * What the good tags judged so far settled: per offer, its pot and its spans of periods. The spans of one offer are
 * disjoint — a span is added only once `has` found it free, and one zap's spans never overlap (its singles name
 * distinct periods, its range is cut around them) — so they are kept sorted by `from` in a chunked list
 * ({@link SpanSet}, P3F7-8, P3F10-6).
 */
class Settled {
  readonly #pot = new Set<string>();
  readonly #spans = new Map<string, SpanSet>();
  has(sp: Span): boolean {
    if (sp.pot) return this.#pot.has(sp.offer);
    return this.#spans.get(sp.offer)?.overlaps(sp) ?? false;
  }
  add(sp: Span): void {
    if (sp.pot) {
      this.#pot.add(sp.offer);
      return;
    }
    let set = this.#spans.get(sp.offer);
    if (!set) this.#spans.set(sp.offer, (set = new SpanSet()));
    set.insert(sp);
  }
}

/**
 * Judges every payment of a payout zap a reader holds for the ledger's payee, as one pure function of the payments
 * and the receipts the ledger holds (SNP-05 §Settling, P3F6-4). The payments are judged in the payment order
 * ({@link paidBefore}, P3F7-4), never in the order they arrived, and the verdicts come back in that order; a reader
 * that learns a payment or a receipt judges again, so every reader holding the same payments and receipts gives the
 * same verdicts and the same `<paid>`. A payment counts only through its zap receipt (P3F8-2, P3F9-1), read by
 * {@link readZapReceipt} (`created_at` at most 2^53 − 1, P3F12-1; a payment hash of 64 lowercase hex, P3R13-AUD-02):
 * signed by a key the ledger's `serverKey` names
 * (`receipt-signer`), its zap request signed by the issuer (else {@link PayoutSignerError},
 * before any receipt competes for its hash), and the first such receipt of its payment hash in (created_at, id)
 * (`receipt-duplicate`); a payment whose receipt does not count is not judged ({@link ReceiptError}).
 * Give it the payments that count: for the payee, the ones its wallet received, each with the receipt whose bolt11
 * carries its payment hash; for anyone else, the zap receipts it holds as claims. The issuer does not judge its own
 * books with it ({@link planSettles}, P3F8-1).
 *
 * Zap level — any failure is the verdict's `error` and the whole zap settles nothing: its zap request signed by the
 * receipts' issuer ({@link PayoutSignerError}); exactly one `payee` tag in form, the ledger's 64-hex payee ({@link readPayee},
 * {@link PayeeError}); the settles tags in form for the zap's amount ({@link parseSettles}); exactly one `e` tag ({@link PayoutOfferError},
 * P3F10-5), and every receipt the ledger holds that a tag names of that offer; every single tag a positive msat; no pot or period named by two single tags; a range whose two ends the ledger both
 * holds being from an earlier period to a strictly later one, neither a pot; and no range end's period named by a
 * single tag of the zap, both through the period's final part (a range end that is not final is refused `not-final`,
 * P3F7-5).
 * A single tag names a period only through the period's final part (two ids of one re-signed final part are one
 * period); a single tag through a part that is not final names nothing — it is refused `not-final`, never counts as
 * naming its period twice and is never cut out of a range.
 *
 * Tag level — each tag on its own, the first {@link TagReason} that applies: a single tag names a receipt the ledger
 * holds, a pot or a period's final part, not settled by an earlier zap's good tag, for exactly the payee's amount; a
 * range's ends are held final parts, every period between them has its final part, its ends owe the payee something,
 * and the periods it settles — those between its ends that no single tag of the zap names — are none settled before
 * and owe the payee exactly its msat. A refused tag settles nothing.
 */
export function judgePayouts(payments: readonly PaidZap[], l: Ledger): PayoutVerdict[] {
  const done = new Settled();
  return readerOrder(payments, l).map(({ pz, why }) => {
    if (why) return { paid: pz, error: why, spans: [], refused: [], paidMsat: 0n };
    return { paid: pz, ...judgeOne(pz.zap, l, done) };
  });
}

/** One zap judged against `done`, its good spans then added to `done`: the verdict's fields. */
function judgeOne(z: PayoutZap, l: Ledger, done: Settled): Omit<PayoutVerdict, "paid"> {
  let v: { spans: Span[]; refused: TagRefusal[] };
  try {
    v = judgePayout(z, l, done);
  } catch (e) {
    if (e instanceof SettlesError) return { error: e, spans: [], refused: [], paidMsat: 0n };
    throw e;
  }
  let paidMsat = 0n;
  for (const sp of v.spans) {
    done.add(sp);
    paidMsat += l.owed(sp);
  }
  return { ...v, paidMsat };
}

/** One zap against what the good tags of the zaps before it settled; throws {@link SettlesError} at zap level. */
function judgePayout(z: PayoutZap, l: Ledger, done: Settled): { spans: Span[]; refused: TagRefusal[] } {
  if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
  const p = readPayee(z.tags);
  if (p !== l.payee() || !isLowerHexOf(p, 32)) throw new PayeeError(); // a key payee: ln: is judgeLnPayouts'

  const ss = parseSettles(z.tags, z.amountMsat);
  const offer = payoutOffer(z.tags);
  const refs = new Map<string, ReceiptRef | undefined>();
  for (const t of ss) {
    for (const id of [t.first, t.last]) {
      if (id === undefined || id === "") continue;
      const r = l.receipt(id);
      refs.set(id, r);
      if (r && r.offer !== offer) throw new SettlesError("a receipt of another offer than the zap's e");
    }
  }
  const singles = new Set<number>(); // periods named by a single tag through a held final part: cut out of the range
  let pot = false;
  let range: Settles | undefined;
  let rangeAt = 0;
  ss.forEach((t, i) => {
    if (t.last) {
      const f = refs.get(t.first);
      const la = refs.get(t.last);
      if (f && la && (f.pot || la.pot || la.period <= f.period)) throw new SettlesError(`range ${t.first}..${t.last} is not from an earlier period to a later one`);
      range = t;
      rangeAt = i;
      return;
    }
    if (t.msat === 0n) throw new SettlesError(ZERO_SINGLE);
    const h = refs.get(t.first);
    if (!h) return;
    if (h.pot) {
      if (pot) throw new SettlesError("the pot named twice");
      pot = true;
    } else if (h.final) {
      if (singles.has(h.period)) throw new SettlesError(`period ${h.period} named twice`);
      singles.add(h.period);
    }
  });
  if (range) {
    for (const id of [(range as Settles).first, (range as Settles).last!]) {
      const h = refs.get(id);
      if (h && h.final && singles.has(h.period)) throw new SettlesError(`range end period ${h.period} also named by a single tag`);
    }
  }
  const out = { spans: [] as Span[], refused: [] as TagRefusal[] };
  ss.forEach((t, i) => {
    if (t.last) return;
    const h = refs.get(t.first);
    const sp: Span = h?.pot ? { offer, pot: true, from: 0, to: 0 } : { offer, pot: false, from: h?.period ?? 0, to: h?.period ?? 0 };
    let reason: TagReason | undefined;
    if (!h) reason = "unknown";
    else if (!h.pot && !h.final) reason = "not-final";
    else if (done.has(sp)) reason = "already-paid";
    else if (l.owed(sp) !== t.msat) reason = "amount";
    if (reason) out.refused.push({ index: i, reason });
    else out.spans.push(sp);
  });
  if (range) {
    const r: Settles = range;
    const v = checkRange(l, done, offer, refs.get(r.first), refs.get(r.last!), singles, r.msat);
    if (v.reason) out.refused.push({ index: rangeAt, reason: v.reason });
    else out.spans.push(...v.spans);
  }
  return out;
}

/**
 * A range tag's tag-level verdict: the spans it settles, or the reason it settles nothing — in SNP-05's order:
 * unknown, not-final (an end, then a period inside), range-end, already-paid, amount.
 */
function checkRange(l: Ledger, done: Settled, offer: string, first: ReceiptRef | undefined, last: ReceiptRef | undefined, singles: ReadonlySet<number>, msat: bigint): { spans: Span[]; reason?: TagReason } {
  const no = (reason: TagReason) => ({ spans: [], reason });
  if (!first || !last) return no("unknown");
  if (!first.final || !last.final || !l.allFinal({ offer, pot: false, from: first.period, to: last.period })) return no("not-final");
  for (const p of [first.period, last.period]) if (l.owed({ offer, pot: false, from: p, to: p }) === 0n) return no("range-end");
  const inside = [...singles].filter((p) => p > first.period && p < last.period).sort((a, b) => a - b);
  const cut: Span[] = [];
  let from = first.period;
  for (const p of inside) {
    if (p > from) cut.push({ offer, pot: false, from, to: p - 1 });
    from = p + 1;
  }
  if (from <= last.period) cut.push({ offer, pot: false, from, to: last.period });
  let owed = 0n;
  let paid = false;
  for (const sp of cut) {
    paid ||= done.has(sp);
    owed += l.owed(sp);
  }
  if (paid) return no("already-paid");
  return owed === msat ? { spans: cut } : no("amount");
}

// ---------------------------------------------------------------------------------------------- ln: guests

/**
 * What one period tag of an `ln:` guest's payout zap pays: the offer, the bounds [start, end) — one period's, or from
 * the start of one period to the end of a later one, a range of consecutive periods (N2SF-11) — and the msat paid for
 * them.
 */
export interface LnPeriod {
  readonly offer: string;
  readonly start: number;
  readonly end: number;
  readonly msat: bigint;
}

/** `["period", <offer id>, <start>, <end>, <msat>]`. */
export function lnPeriodTag(p: LnPeriod): Tag {
  return ["period", p.offer, String(p.start), String(p.end), p.msat.toString()];
}

/**
 * One `period` tag in form: `["period", <offer id>, <start>, <end>, <msat>]`, a 64-hex offer, start < end numbers of
 * at most 2^53 − 1, msat a positive decimal; undefined when not. {@link parseLnPeriods} and the issuer's books
 * (`lnNamed`) read a tag alike (N2SF-32).
 */
function readLnPeriod(t: Tag): LnPeriod | undefined {
  if (t.length < 5 || t[0] !== "period" || !isLowerHexOf(t[1]!, 32) || !isDecimal(t[4]!) || t[4] === "0") return undefined;
  const start = parseNumber(t[2]);
  const end = parseNumber(t[3]);
  if (start === undefined || end === undefined || start >= end) return undefined;
  return { offer: t[1]!, start, end, msat: BigInt(t[4]!) };
}

/**
 * An `ln:` guest payout's `period` tags: each `["period", <offer id>, <start>, <end>, <msat>]`, a 64-hex offer, start <
 * end numbers of at most 2^53 − 1, msat a positive decimal; 1 to {@link MAX_SETTLES} of them, all of one offer (P3F5-5,
 * as `settles` tags name receipts of one offer), no two overlapping in time (N2SF-11: a tag may name a range of
 * consecutive periods, so two tags sharing a second would name one period twice), adding
 * up to `amount` (a positive zap amount), no `settles` tag beside them, and exactly one `e` tag naming that offer
 * ({@link PayoutOfferError}, P3F10-5). Throws {@link SettlesError}.
 */
export function parseLnPeriods(tags: readonly Tag[], amount: bigint): LnPeriod[] {
  const out: LnPeriod[] = [];
  let sum = 0n;
  for (const t of tags) {
    if (t.length === 0) continue;
    if (t[0] === "settles") throw new SettlesError("an ln: payout carries no settles tag");
    if (t[0] !== "period") continue;
    const p = readLnPeriod(t);
    if (!p) throw new SettlesError(`${JSON.stringify(t)} not in form`);
    if (out.length > 0 && p.offer !== out[0]!.offer) throw new SettlesError("period tags of two offers (an ln: payout names one offer, P3F5-5)");
    sum += p.msat;
    out.push(p);
  }
  if (out.length === 0 || out.length > MAX_SETTLES) throw new SettlesError(`${out.length} period tags, want 1 to ${MAX_SETTLES}`);
  if (amount <= 0n || sum !== amount) throw new SettlesError(`periods add up to ${sum} msat, the zap's amount is ${amount}`);
  const byStart = [...out].sort((a, b) => a.start - b.start);
  for (let i = 1; i < byStart.length; i++) {
    const [p, q] = [byStart[i - 1]!, byStart[i]!];
    if (q.start < p.end) throw new SettlesError(`period tags ${p.start}..${p.end} and ${q.start}..${q.end} overlap`);
  }
  if (payoutOffer(tags) !== out[0]!.offer) throw new PayoutOfferError();
  return out;
}

/**
 * The tags and amount of a payout zap to an `ln:` guest at Lightning address `guest` (SNP-04 §Lightning-address
 * guests): one `["payee", "ln:<guest>"]`, one `["e", <offer id>]` (P3F10-5) and one `period` tag per period paid
 * (each a positive msat), the amount their sum; the zap request's `p` is the guest's LNURL server's `nostrPubkey`. The offers' issuer signs the zap request: one any other key signs pays nothing. Throws
 * {@link PayeeError} first for a guest whose `ln:<guest>` {@link readPayee} does not read (mis-cased, not SNP-04 row
 * 3's address, N2SF-39: every reader would refuse the zap), then {@link ZapAmountError} for a sum past {@link MAX_ZAP_MSAT} (P3R14-AUD-01), then {@link SettlesError} when they would
 * not parse.
 */
export function lnGuestPayout(guest: string, periods: readonly LnPeriod[]): { amountMsat: bigint; tags: Tag[] } {
  const tags: Tag[] = [["payee", lnPayee(guest)], ...(periods.length > 0 ? [["e", periods[0]!.offer]] : []), ...periods.map(lnPeriodTag)];
  const amountMsat = periods.reduce((s, p) => s + p.msat, 0n);
  if (amountMsat > MAX_ZAP_MSAT) throw new ZapAmountError(amountMsat);
  parseLnPeriods(tags, amountMsat);
  return { amountMsat, tags };
}

/**
 * What an `ln:` guest payout judgement reads about one guest's pay under one issuer's offers. It holds no payments:
 * what is paid follows from the zaps themselves ({@link judgeLnPayouts}).
 */
export interface LnLedger {
  /** The offers' issuer: only a zap request it signed is a payout. */
  issuer(): string;
  /**
   * Whether `key` is the `nostrPubkey` of the LNURL-pay server the guest's Lightning address answered (P3F9-1), never
   * a key taken from a zap or a receipt; every key it ever learned for the guest is kept (P3F10-7).
   */
  serverKey(key: string): boolean;
  /**
   * The guest's pay over [`start`, `end`) of the issuer's offer, when `start` and `end` are the bounds of one of the
   * offer's ENDED periods or of a range of its consecutive ended periods (SNP-04 §Per note: the offer's period grid);
   * `undefined` otherwise: another offer, bounds off the grid, or an end past the last period that has ended (a period
   * still running, or one in the future, has no pay yet). It answers in one step by grid arithmetic, summing only the
   * periods that owe the guest something, never one step per period: a paid, issuer-signed range may span 2^40
   * periods, and every reader resolves it (N2SF-17). A share counts in the period holding the time the issuer accepted
   * it, its acceptance time the time the ledger records it; a period has ended once no share accepted inside it can
   * still be recorded, and only then does `owed` answer it, so an ended period's pay is fixed: the issuer's ledger never
   * changes it and never un-ends a period (SNP-04 §Lightning-address guests, N2SF-24, N2SF-29).
   */
  owed(offer: string, start: number, end: number): bigint | undefined;
  /**
   * The end of the offer's ended period that starts at `start`, by grid arithmetic (SNP-04 §Per note); `undefined` when
   * `start` is not the start of one of the offer's ended periods (N2SF-25).
   */
  periodEnd(offer: string, start: number): number | undefined;
}

/**
 * One payment of an `ln:` guest's payout zap as {@link judgeLnPayouts} judged it: `error` the refusal of the payment as
 * a whole (its receipt does not count, a {@link ReceiptError}, or the zap level); otherwise the periods its good tags
 * settle, in tag order, and the period tags that settle nothing. `paidMsat` is what it adds to the guest's SNP-08
 * `<paid>`: the good tags' msat, each once; 0 when `error` is set.
 */
export interface LnPayoutVerdict {
  readonly paid: PaidZap;
  readonly error?: SettlesError | ReceiptError;
  readonly periods: readonly LnPeriod[];
  readonly refused: readonly TagRefusal[];
  readonly paidMsat: bigint;
}

/**
 * Judges every payment of a payout zap a reader holds for an `ln:` guest, as one pure function of the payments and the
 * ledger (SNP-05 §Settling, P3F6-4): a payment counts only through its zap receipt, as for {@link judgePayouts}
 * (P3F8-2, P3F9-1: signed by the guest's Lightning-address server key, the ledger's); the others in the payment order ({@link paidBefore}, P3F7-4), the verdicts in that order. Zap level — any
 * failure is the verdict's `error`: its zap request signed by the offers' issuer, its `payee` tag `ln:<guest>`, its
 * period tags in form for its amount, all of one offer, its one `e` tag ({@link parseLnPeriods}, P3F5-5, P3F10-5). Tag level, each period tag on
 * its own, the first reason that applies: `unknown` when its bounds are not those of one of the issuer's periods or of
 * a range of its consecutive periods, ended (a wrong end, or one past the last ended period, included: N2SF-11,
 * N2SF-17), `already-paid` when a good tag of a zap earlier in the judging order paid one of its periods, `amount` when
 * its msat is not the guest's pay over its periods. A tag is resolved in one step ({@link LnLedger} `owed`): an `ln:`
 * guest's periods are the ledger's own, no receipt names them. The issuer does not judge its own books with it
 * ({@link planLnPeriods}, P3F8-1).
 */
export function judgeLnPayouts(payments: readonly PaidZap[], guest: string, l: LnLedger): LnPayoutVerdict[] {
  const paid = new Settled(); // the time of each offer a good tag settled
  return readerOrder(payments, l).map(({ pz, why }) => {
    if (why) return { paid: pz, error: why, periods: [], refused: [], paidMsat: 0n };
    return { paid: pz, ...judgeLnOne(pz.zap, guest, l, paid) };
  });
}

/** The time an `ln:` period tag names, as a {@link Span}: from its start to the last second before its end. */
const lnSpan = (p: LnPeriod): Span => ({ offer: p.offer, pot: false, from: p.start, to: p.end - 1 });

/** One `ln:` payout zap judged against `paid`, the periods its good tags settle then added to `paid`. */
function judgeLnOne(z: PayoutZap, guest: string, l: LnLedger, paid: Settled): Omit<LnPayoutVerdict, "paid"> {
  let ps: LnPeriod[];
  try {
    if (!z.signer || z.signer !== l.issuer()) throw new PayoutSignerError();
    if (readPayee(z.tags) !== `ln:${guest}`) throw new PayeeError();
    ps = parseLnPeriods(z.tags, z.amountMsat);
  } catch (e) {
    if (e instanceof SettlesError) return { error: e, periods: [], refused: [], paidMsat: 0n };
    throw e;
  }
  const periods: LnPeriod[] = [];
  const refused: TagRefusal[] = [];
  ps.forEach((p, i) => {
    const owed = l.owed(p.offer, p.start, p.end);
    let reason: TagReason | undefined;
    if (typeof owed !== "bigint") reason = "unknown";
    else if (paid.has(lnSpan(p))) reason = "already-paid";
    else if (owed !== p.msat) reason = "amount";
    if (reason) refused.push({ index: i, reason });
    else periods.push(p);
  });
  let paidMsat = 0n;
  for (const p of periods) {
    paid.add(lnSpan(p));
    paidMsat += p.msat;
  }
  return { periods, refused, paidMsat };
}

// ---------------------------------------------------------------------------------------------- the issuer's books

/**
 * What the issuer's own wallet shows of a payout payment it made (SNP-05 §Settling, P3F8-1, P3F9-3): `pending` — its
 * outcome not seen: in flight, not yet reconciled with the wallet after a crash, or a pay call that returned an error
 * or timed out (a held HTLC can still settle after the payer gave up on it); it names what its zap request names, as a
 * settled payment does, until the wallet, asked again by payment hash, shows it settled or failed; `settled` — the
 * wallet saw it settle: it names what its zap request names, never judged (N2SF-29); `failed` — final: the wallet
 * reports that payment hash failed with no part of it in flight, or — once the invoice has expired — does not know that
 * payment hash at all (N2SF-42: the pay call never left the wallet, refused for balance, say, and nothing can pay that
 * invoice any more). It names nothing paid, whatever zap receipt later names it. A pay call that errors or times out
 * is never `failed`: it stays `pending` until the wallet shows the outcome — or, its invoice expired, has never heard
 * of it.
 */
export type SentState = "pending" | "settled" | "failed";

/**
 * One payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1): a payment the issuer's
 * payout path recorded as a payout before its pay call (N2SF-41), never one recognised from its tags. The zap request
 * it paid, the payment hash (64 lowercase hex, one `Sent` per hash) and what the wallet shows of it. Zap receipts never enter
 * the issuer's books: a receipt is the payee's server's claim, and that server chooses its `created_at`.
 */
export interface Sent {
  readonly zap: PayoutZap;
  readonly paymentHash: string;
  readonly state: SentState;
}

/**
 * A list of the issuer's payments that is not a wallet's (Go `ErrSent`): a payment without a zap request or whose
 * signer is not 64 lowercase hex (N2SF-34, N2SF-38: the books tell the issuer's own payments by it, so a `Sent` built
 * from wallet rows carries it in that form — an npub, upper case or an empty column would make every own payment name
 * nothing), a payment hash that is not 64 lowercase hex or listed twice, an unknown state — or an issuer key
 * ({@link Ledger} `issuer`, {@link LnLedger} `issuer`) that is not 64 lowercase hex. A sibling of {@link SettlesError}, never a
 * kind of it (P3R9-UX-L03, as Go's `ErrSent` is not `ErrSettles`): corrupt wallet books are not a refused plan.
 */
export class SentError extends Error {
  constructor(message: string) {
    super(`snp05: sent payments: ${message}`);
    this.name = "SentError";
  }
}

/** Checks that `sent` is a wallet's list of payments; throws {@link SentError}. */
function checkSent(sent: readonly Sent[]): void {
  const seen = new Set<string>();
  sent.forEach((s, i) => {
    if (!s || !s.zap) throw new SentError(`payment ${i} has no zap request`);
    if (typeof s.zap.signer !== "string" || !isLowerHexOf(s.zap.signer, 32)) throw new SentError(`payment ${i}: zap request signer not 64 lowercase hex`);
    if (typeof s.paymentHash !== "string" || !isLowerHexOf(s.paymentHash, 32)) throw new SentError(`payment ${i}: payment hash not 64 lowercase hex`);
    if (seen.has(s.paymentHash)) throw new SentError(`payment hash ${s.paymentHash} listed twice (one hash is one payment)`);
    if (s.state !== "pending" && s.state !== "settled" && s.state !== "failed") throw new SentError(`payment ${i}: unknown state ${JSON.stringify(s.state)}`);
    seen.add(s.paymentHash);
  });
}

/**
 * A plan refused because the issuer's books cannot read one of its own payments (SNP-05 §Settling, N2SF-32, N2SF-34;
 * Go `*BooksBehindError`): a settled or pending payout zap it signed names a receipt its ledger does not hold (a
 * replica or a restore behind its own receipts), its `payee` tag cannot be read (none, two, renamed, mis-cased: it may
 * have paid this payee), or the msat of the tags its books read does not add up to the zap's amount (a tag of a later
 * version, such as `settles2`, or one not in form). Planning then could pay a period that payment paid, so nothing is
 * planned until it clears — an own payment whose `payee` tag cannot be read refuses every payee's plan
 * ({@link splitSent}: the books cannot tell whose it was), the others the payee's, on any offer; the caller alerts its
 * operator. Receipts clear when the ledger
 * holds them (re-fetch the receipt from the relays it was published to); payments clear only when an SDK reads that
 * zap, so a payment whose tags no version reads (the issuer's own bug) stays books-behind for good (N2SF-35). The
 * operator MUST NOT mark a payment failed, or leave it out of `sent`, unless its wallet shows it failed: either names
 * nothing, so the next plan pays its periods again. `receipts` are the receipt ids the ledger lacks, `payments` the
 * payment hashes read short or with an unreadable payee; each ascending, each once. A sibling of {@link SentError} and {@link SettlesError}, never a kind of either.
 */
export class BooksBehindError extends Error {
  readonly receipts: string[];
  readonly payments: string[];
  constructor(receipts: readonly string[], payments: readonly string[]) {
    super(`snp05: books behind: receipts the ledger lacks [${receipts.join(" ")}], payments it cannot read [${payments.join(" ")}]`);
    this.name = "BooksBehindError";
    this.receipts = [...receipts];
    this.payments = [...payments];
  }
}

/** What the issuer's books cannot read, collected over all its payments before refusing. */
class Behind {
  readonly receipts = new Set<string>();
  readonly payments = new Set<string>();
  /** Throws the {@link BooksBehindError} of what was collected, if anything. */
  check(): void {
    if (this.receipts.size + this.payments.size === 0) return;
    const sorted = (xs: Set<string>): string[] => [...xs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    throw new BooksBehindError(sorted(this.receipts), sorted(this.payments));
  }
}

/** Whether the zap's amount is present and equals `sum`. */
const addsUp = (z: PayoutZap, sum: bigint): boolean => typeof z.amountMsat === "bigint" && z.amountMsat === sum;

/**
 * The issuer's wallet read once for a payout round (SNP-05 §Settling, N2SF-37, N2SF-43; Go `SplitSent`). `sent` is
 * every payout payment the issuer's wallet made — to any payee, never filtered by the caller. A payout payment is one
 * the issuer's payout path recorded as a payout before its pay call (N2SF-41), never one recognised from its tags: a
 * filter by tags drops exactly the payments it cannot read (a `payee2` payout, paid twice) or takes in a payment that
 * is no payout (a tip whose `payee` tag is mis-cased, stopping every payee). A non-payout payment (a tip, an order, an
 * access payment) is never listed. It returns the issuer's own payments that are not failed by payee
 * ({@link readPayee}: the 64-hex key, or `ln:<address>`), each in `sent`'s order. Call it once per round and give each
 * planner its payee's bucket — {@link planSettles} the bucket of its ledger's payee, {@link planLnPeriods} the bucket
 * of `ln:<guest>` (a missing bucket is a payee never paid) —, so a round costs one pass over the wallet; the whole
 * wallet given to every planner call gives the same plan at O(payees × wallet). A payment another key signed,
 * and a failed one, names nothing and is in no bucket. Throws {@link SentError} for books that are not a wallet's or
 * an issuer not 64 lowercase hex, and a {@link BooksBehindError} (no receipts) naming every own payment that is not
 * failed and whose `payee` tag {@link readPayee} cannot read (none, two, renamed, mis-cased): it may have paid any
 * payee, so the whole round — every payee, every offer — is refused until it clears.
 */
export function splitSent(sent: readonly Sent[], issuer: string): Map<string, Sent[]> {
  const { own, b } = split(sent, issuer);
  b.check();
  return own;
}

/**
 * {@link splitSent} with the unreadable own payments returned in `b` rather than thrown, so a planner can refuse a
 * payee it cannot read before the books (N2SF-44: sent, payee form, books-behind, due).
 */
function split(sent: readonly Sent[], issuer: string): { own: Map<string, Sent[]>; b: Behind } {
  checkSent(sent);
  if (typeof issuer !== "string" || !isLowerHexOf(issuer, 32)) throw new SentError("issuer key not 64 lowercase hex");
  const out = new Map<string, Sent[]>();
  const b = new Behind();
  for (const s of sent) {
    if (s.state === "failed" || s.zap.signer !== issuer) continue;
    let p: string;
    try {
      p = readPayee(s.zap.tags);
    } catch (e) {
      if (!(e instanceof PayeeError)) throw e;
      b.payments.add(s.paymentHash);
      continue;
    }
    const xs = out.get(p);
    if (xs) xs.push(s);
    else out.set(p, [s]);
  }
  return { own: out, b };
}

/** One held receipt as a span: its pot, or its period. */
const refSpan = (r: ReceiptRef): Span => (r.pot ? { offer: r.offer, pot: true, from: 0, to: 0 } : { offer: r.offer, pot: false, from: r.period, to: r.period });

/**
 * Every span the issuer's own payment `s` to the ledger's payee (its {@link splitSent} bucket) names, for its books
 * (SNP-05 §Settling, N2SF-29): each
 * `settles` tag in form (`readSettles`) on its own, whatever the rest of the zap (its count, its `e` tag) — a single
 * tag its receipt's pot or period, a range its periods from one end's to the other's (ends of another shape: each end
 * alone). What the books cannot read goes to `b` (N2SF-32): a receipt id the ledger does not hold (both ends of a
 * range are looked up), and the payment when its tags in form do not add up to its zap's amount.
 */
function named(s: Sent, l: Ledger, b: Behind): Span[] {
  const z = s.zap;
  const out: Span[] = [];
  let sum = 0n;
  const held = (id: string): ReceiptRef | undefined => {
    const r = l.receipt(id);
    if (!r) b.receipts.add(id);
    return r;
  };
  for (const t of z.tags) {
    const st = readSettles(t);
    if (!st) continue;
    sum += st.msat;
    const f = held(st.first);
    const la = st.last !== undefined ? held(st.last) : undefined;
    if (f && la && !f.pot && !la.pot && f.offer === la.offer) {
      out.push({ offer: f.offer, pot: false, from: Math.min(f.period, la.period), to: Math.max(f.period, la.period) });
      continue;
    }
    for (const r of [f, la]) if (r) out.push(refSpan(r));
  }
  if (!addsUp(z, sum)) b.payments.add(s.paymentHash);
  return out;
}

/**
 * Every span the `period` tags of the issuer's own `ln:` payment `s` name, for its books (SNP-05 §Settling,
 * N2SF-29): each tag in form (`readLnPeriod`, msat included) on its own, whatever the rest of its zap (its count, its
 * `e` tag). When the tags in form do not add up to the zap's amount (a tag of a later version, or one not in form) the
 * payment goes to `b` (N2SF-32).
 */
function lnNamed(s: Sent, b: Behind): Span[] {
  const out: Span[] = [];
  let sum = 0n;
  for (const t of s.zap.tags) {
    const p = readLnPeriod(t);
    if (!p) continue;
    sum += p.msat;
    out.push(lnSpan(p));
  }
  if (!addsUp(s.zap, sum)) b.payments.add(s.paymentHash);
  return out;
}

/** What is paid in the issuer's books: per offer its pot, and its periods as spans (searched by {@link Settled}). */
function paidOf(spans: readonly Span[]): Settled {
  const s = new Settled();
  const byOffer = new Map<string, Span[]>();
  for (const sp of spans) {
    if (sp.pot) s.add(sp);
    else {
      const xs = byOffer.get(sp.offer);
      if (xs) xs.push(sp); // in place (P3R9-LAT-01): planning stays O(n log n) in the payee's paid history
      else byOffer.set(sp.offer, [sp]);
    }
  }
  for (const xs of byOffer.values()) {
    xs.sort((a, b) => a.from - b.from);
    const merged: Span[] = [];
    for (const x of xs) {
      const last = merged.at(-1);
      if (last && x.from <= last.to + 1) merged[merged.length - 1] = { ...last, to: Math.max(last.to, x.to) };
      else merged.push(x);
    }
    for (const m of merged) s.add(m); // disjoint and ascending: Settled keeps them sorted
  }
  return s;
}

/**
 * The settles tags of the issuer's next payout zap to the ledger's payee, the periods left for a later zap (`rest`),
 * the periods held at the destination (`held`) and the periods carried below the least (`carried`) (SNP-05 §Settling,
 * P3F8-1). `due` is the pot receipt alone, or the periods of one offer whose final part is published, that are unpaid
 * to the payee and owe it something (each a final part the ledger holds), ascending — never a pot and periods together
 * (N2SF-29: a pot is no period, and no range ends at it); each pays what the ledger says the payee is owed for it ({@link Ledger} `owed`, P3F9-4: the amount the judges compare the tag with), a pot a positive msat (a
 * pot in a unit not settled by zap is refused). A run spans the periods between two due ones that the ledger answers
 * as all final, owing the payee nothing and unpaid (N2SF-27: one ledger call per pair of neighbours), so a payee owed
 * in alternate periods folds like one owed in every period; a period owing nothing may also be listed. `sent` is the
 * ledger's payee's bucket of the round's one {@link splitSent} call (N2SF-37, N2SF-43: one pass over the wallet per
 * round, never the whole wallet per payee); the planner reads it again with {@link splitSent} as a guard — the whole
 * wallet gives the same plan, at O(wallet) per call. The issuer's books are its own wallet, never zap receipts. The ledger's payee is 64 lowercase hex (else {@link SettlesError}) and its issuer too
 * (else {@link SentError}). The issuer never
 * judges its own payments (N2SF-29, as N2SF-24 for `ln:`): every period and pot named by a zap request it signed for
 * the payee whose payment the wallet does not show failed — settled or pending — is left out of `due`, each `settles`
 * tag in form on its own whatever the rest of its zap, so a ledger that answers otherwise later never makes it pay one
 * period twice, and a retry never folds a period that may be paid into a range. A failed payment names nothing. Books
 * it cannot read refuse the plan ({@link BooksBehindError}, N2SF-32, N2SF-34): such a payment names a receipt the
 * ledger does not hold, its `payee` tag cannot be read (every payee and every offer stops: {@link splitSent}),
 * or its tags in form do not add up to its zap's amount.
 *
 * Then, of the open periods: with at most
 * {@link MAX_SETTLES} owed something, one tag each; past that one range folds the contiguous run with the most periods
 * owed something, the oldest on a tie, trimmed to ends owed something, and the other periods follow one tag each,
 * oldest first, up to {@link MAX_SETTLES} tags in all, the rest left. `minSendable` and `maxSendable` are the payee's
 * LNURL-pay server's ({@link zapBounds}: one zap carries at least `minSendable` and at most `maxSendable` and
 * {@link MAX_ZAP_MSAT}, P3R14-MON-01, N2SF-1): a period owing more than the most on its own is held — no zap to this
 * destination carries it, it is left out before folding, as a gap (N2SF-3): SNP-08 `no-pay-address`, the payee's
 * action (N2SF-4; a missing or non-positive `maxSendable` holds every period); the range is cut and the other periods
 * join only while the sum stays within the most, and what does not fit waits for a later zap (`rest`). One linear pass,
 * at most two plans ({@link planBounded}, N2SF-10, N2SF-14, N2SF-21): a plan below `minSendable` is planned again
 * without a range from the oldest period owing at least `minSendable` on its own; every other period owing something —
 * each below `minSendable` — is carried (SNP-08 `below-min`). Only a period over the most, or every period at a server
 * taking no zap, is held. A period owing nothing (0 msat) is only ever named inside the range and never in `rest`, `held` or `carried`. Nothing
 * open owed something is no error (P3F9-5): no tags, nothing left, held or carried — a paid-up payee. A throw is always
 * the caller's input, in this order (N2SF-44): {@link SentError} for books that are not a wallet's, {@link SettlesError}
 * for a ledger payee not 64 lowercase hex (checked before the books, so a payee in another form is never reported
 * books-behind), {@link BooksBehindError} for books it cannot read ({@link splitSent}'s, then the payee's own), and
 * {@link SettlesError} for a due list that is not the ledger's — a due receipt that is not a held pot receipt or
 * final part of its period, a pot beside other receipts, due receipts of two offers, periods not ascending, a ledger amount below 0, or a pot owing
 * no msat (P3F9P-9).
 */
export function planSettles(
  due: readonly Due[],
  sent: readonly Sent[],
  l: Ledger,
  minSendable: bigint | undefined,
  maxSendable: bigint | undefined,
): { tags: Settles[]; rest: Due[]; held: Due[]; carried: Due[] } {
  const { own, b } = split(sent, l.issuer());
  // readPayee's key form: planSettles pays a receipt's 64-hex pay identity (N2SF-39); checked before the books (N2SF-44)
  if (!isLowerHexOf(l.payee(), 32)) throw new SettlesError("the ledger's payee is not 64 lowercase hex");
  const blocked: Span[] = [];
  for (const s of own.get(l.payee()) ?? []) blocked.push(...named(s, l, b));
  b.check();
  const paid = paidOf(blocked);
  const open: OwedDue[] = [];
  let offer = "";
  due.forEach((d, i) => {
    const r = l.receipt(d.receipt);
    if (!r || (!r.pot && (!r.final || r.period !== d.period))) throw new SettlesError(`due ${d.receipt} is not a held pot receipt or final part of period ${d.period}`);
    if (r.pot && due.length > 1) throw new SettlesError("due holds a pot and other receipts (a pot is planned alone)");
    if (offer !== "" && r.offer !== offer) throw new SettlesError("due receipts of two offers");
    if (i > 0 && !(d.period > due[i - 1]!.period)) throw new SettlesError("due periods not in ascending order");
    offer = r.offer;
    const sp: Span = r.pot ? { offer: r.offer, pot: true, from: 0, to: 0 } : { offer: r.offer, pot: false, from: d.period, to: d.period };
    const msat = l.owed(sp);
    if (typeof msat !== "bigint" || msat < 0n) throw new SettlesError(`due ${d.receipt}: the ledger owes no msat for it`);
    if (r.pot && msat === 0n) throw new SettlesError(`due pot ${d.receipt}: not settled by zap (no msat)`);
    if (!paid.has(sp)) open.push({ receipt: d.receipt, period: d.period, msat });
  });
  const { lo, hi } = zapBounds(minSendable, maxSendable);
  const next = (a: OwedDue, b: OwedDue): boolean => {
    // b directly follows a, or every period between them folds (N2SF-27): one ledger call per pair of neighbours
    if (b.period === a.period + 1) return true;
    const gap: Span = { offer, pot: false, from: a.period + 1, to: b.period - 1 };
    if (paid.has(gap) || !l.allFinal(gap)) return false;
    return l.owed(gap) === 0n;
  };
  const pb = planBounded(open, (d) => d.msat, next, lo, hi);
  const tags: Settles[] = [];
  if (pb.a >= 0) {
    let sum = 0n;
    for (let i = pb.a; i <= pb.b; i++) sum += open[i]!.msat;
    tags.push({ first: open[pb.a]!.receipt, msat: sum, last: open[pb.b]!.receipt });
  }
  for (const i of pb.singles) tags.push({ first: open[i]!.receipt, msat: open[i]!.msat });
  const dues = (idx: readonly number[]): Due[] => idx.map((i) => ({ receipt: open[i]!.receipt, period: open[i]!.period }));
  return { tags, rest: dues(pb.rest), held: dues(pb.held), carried: dues(pb.carried) };
}

/**
 * One ended period of an offer an issuer plans an `ln:` guest's payout over: the offer and the period's start (SNP-04
 * §Per note). Its end is the ledger's ({@link LnLedger} `periodEnd`: the offer's grid), so a due entry is one period by
 * construction (N2SF-25), and the guest's pay for it is the ledger's ({@link LnLedger} `owed`), never the caller's
 * (P3R10-MON-02, as {@link Due} for {@link planSettles}).
 */
export interface LnDue {
  readonly offer: string;
  readonly start: number;
}

/**
 * The period tags of the issuer's next payout zap to an `ln:` guest (for {@link lnGuestPayout}), the periods left for a
 * later zap (`rest`), the periods held at the destination (`held`) and the periods carried below the least
 * (`carried`) (SNP-05 §Settling, P3F8-1). `due` is the ended periods of one offer unpaid to the guest and owing it
 * something, by their starts, ascending; each pays the ledger's msat (P3R10-MON-02). A run spans the periods between
 * two due ones that the ledger answers as owing the guest nothing and that no payment names (N2SF-27: one
 * {@link LnLedger} `owed` call per pair of neighbours), so a guest owed in alternate periods folds like one owed in
 * every period; a period owing nothing may also be listed. `sent` is the bucket of `ln:<guest>` of the round's one
 * {@link splitSent} call (N2SF-37, N2SF-43), as for {@link planSettles}; a guest whose
 * `ln:<guest>` {@link readPayee} does not read is a {@link SettlesError} (N2SF-39). The issuer never re-judges its own payments against its ledger (N2SF-24): every period named by a zap request
 * it signed for the guest whose payment the wallet does not show failed — settled or pending —, each `period` tag on
 * its own whatever the rest of its zap (N2SF-29), is left out of `due`, whatever a judge would answer for that tag now;
 * a payment whose `payee` tag cannot be read or whose tags in form do not add up to its zap's amount refuses the plan
 * ({@link BooksBehindError}, N2SF-32, N2SF-34). An ended period's pay is fixed
 * (SNP-04 §Lightning-address guests), so the issuer's own good tag stays good; a ledger that later changes an ended
 * period's pay or un-ends a period (a replica or a restore behind the clock) can never make the issuer
 * pay one period twice. A failed payment names nothing. The open periods are planned as {@link planSettles} plans them
 * ({@link planBounded}, N2SF-10, N2SF-14, N2SF-21): one tag each, and past {@link MAX_SETTLES} owing something one
 * tag folds the contiguous run with the most periods owing something into a range (N2SF-11: `["period", <offer>,
 * <first start>, <last end>, <sum>]`, first in the list); a period owing nothing joins a run and is never in `rest`,
 * `held` or `carried`. Nothing open is no error (P3F9-5): no periods, nothing left, held or carried. Throws, in this
 * order (N2SF-44), {@link SentError} for books that are not a wallet's, {@link SettlesError} for a guest
 * {@link readPayee} does not read (before the books), {@link BooksBehindError} for books it cannot read, and
 * {@link SettlesError} for a due list that is not the ledger's: a start that is not one of the offer's ended periods,
 * two offers, not strictly ascending.
 */
export function planLnPeriods(
  due: readonly LnDue[],
  sent: readonly Sent[],
  guest: string,
  l: LnLedger,
  minSendable: bigint | undefined,
  maxSendable: bigint | undefined,
): { periods: LnPeriod[]; rest: LnPeriod[]; held: LnPeriod[]; carried: LnPeriod[] } {
  const { own, b } = split(sent, l.issuer());
  let payee: string;
  try {
    payee = lnPayee(guest);
  } catch (e) {
    if (!(e instanceof PayeeError)) throw e;
    // N2SF-39, N2SF-44: a guest the readers cannot read (mis-cased), before the books: its own payments would name nothing
    throw new SettlesError(`guest ${JSON.stringify(guest)} is not an ln: address readPayee reads`);
  }
  const named: Span[] = [];
  for (const s of own.get(payee) ?? []) named.push(...lnNamed(s, b));
  b.check();
  const paid = paidOf(named);
  const open: LnPeriod[] = [];
  due.forEach((d, i) => {
    const end = l.periodEnd(d.offer, d.start);
    const msat = typeof end === "number" && end > d.start ? l.owed(d.offer, d.start, end) : undefined;
    if (end === undefined || typeof msat !== "bigint" || msat < 0n) throw new SettlesError(`due period ${d.offer}:${d.start} is not one of the issuer's ended periods`);
    if (i > 0 && (d.offer !== due[0]!.offer || !(d.start > due[i - 1]!.start))) throw new SettlesError("due periods not of one offer, ascending");
    const p: LnPeriod = { offer: d.offer, start: d.start, end, msat };
    if (!paid.has(lnSpan(p))) open.push(p);
  });
  const { lo, hi } = zapBounds(minSendable, maxSendable);
  const next = (a: LnPeriod, b: LnPeriod): boolean => {
    // b directly follows a, or every period between them folds (N2SF-27): one ledger call per pair of neighbours
    if (b.start === a.end) return true;
    if (b.start < a.end || paid.has({ offer: a.offer, pot: false, from: a.end, to: b.start - 1 })) return false;
    return l.owed(a.offer, a.end, b.start) === 0n;
  };
  const pb = planBounded(open, (p) => p.msat, next, lo, hi);
  const periods: LnPeriod[] = [];
  if (pb.a >= 0) {
    let sum = 0n;
    for (let i = pb.a; i <= pb.b; i++) sum += open[i]!.msat;
    periods.push({ offer: open[pb.a]!.offer, start: open[pb.a]!.start, end: open[pb.b]!.end, msat: sum });
  }
  const pick = (idx: readonly number[]): LnPeriod[] => idx.map((i) => open[i]!);
  periods.push(...pick(pb.singles));
  return { periods, rest: pick(pb.rest), held: pick(pb.held), carried: pick(pb.carried) };
}
