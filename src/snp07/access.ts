/**
 * Access as pure functions (SNP-07 §Paying, §Crediting): the order-fit rule, crediting (the version rule with the
 * 20-minute grace and its budget, seconds and carry, the cap, the entitlement, held reasons), the fold of next and
 * the access zap request. Every amount and time is a `bigint` (msat, Unix seconds); nothing passes through a float.
 *
 * @module
 */
import { bytesEqual } from "../bytes.js";
import { Snp07Error } from "./errors.js";
import { HeldReason } from "./messages.js";

/** The margin an order keeps below the cap, and the skew allowed for a fold (seconds). */
export const CLOCK_MARGIN = 60n;
/** How long after a newer version's effective time a payment at the older one is still credited at its price (U-4). */
export const OLD_PRICE_GRACE = 20n * 60n;
/** What an adjustment adds to the held credit_seq. */
export const ADJUSTMENT_HEADROOM = 1n << 16n;
/** The bounds of credit_cap_seconds when known (31 to 400 days). */
export const MIN_CAP_SECONDS = 31n * 86400n;
export const MAX_CAP_SECONDS = 400n * 86400n;

const U64 = (1n << 64n) - 1n;
const max = (a: bigint, b: bigint) => (a > b ? a : b);

function u64(name: string, v: bigint): void {
  if (typeof v !== "bigint" || v < 0n || v > U64) throw new RangeError(`snp07: ${name} is not a uint64`);
}

// ---------------------------------------------------------------------------------------------- order fit

/** A purchase a client considers: times in Unix seconds on the NSP's clock. */
export interface Order {
  readonly now: bigint;
  /** ChainInfo.credit_cap_seconds; 0 = unknown. */
  readonly capSeconds: bigint;
  /** The entitlement's paid_until (0 = none). */
  readonly paidUntil: bigint;
  /** The paid_until the client expects from payments not yet credited (0 = none). */
  readonly expected: bigint;
  /** The version's price per hour. */
  readonly priceMsat: bigint;
  readonly minHours: bigint;
  /** What the client would pay. */
  readonly msat: bigint;
  /**
   * The version the client would pay at (its accepted version, the zap's e); `next` and `nextFrom` the entitlement's
   * pending next (absent or "" = none). While a next is pending (nextFrom > now) a payment at any other version would
   * be held next-pending (SNP-07 §Crediting step 4), so it does not fit.
   */
  readonly version?: string;
  readonly next?: string;
  readonly nextFrom?: bigint;
}

/** The verdict of {@link orderFit}. */
export type FitKind = "pay" | "offer" | "renew-from" | "cannot-be-bought" | "cap-unknown" | "next-pending";

/** The order-fit answer. */
export interface Fit {
  readonly kind: FitKind;
  /** Time already paid, seconds. */
  readonly paid: bigint;
  /** The whole hours that fit now (offer: at least min_hours; renew-from: fewer). */
  readonly hours: bigint;
  /** renew-from: Unix seconds. */
  readonly renewFrom: bigint;
}

/**
 * The order-fit rule (U-2): with paid = max(0, max(paid_until, expected) − now) and asked = msat × 3600 / price, a
 * client pays only when paid + asked ≤ cap − 60 s (exactly, on integers); else it offers ⌊(cap − paid − 60) / 3600⌋
 * hours when that is at least min_hours, else renewal from max(paid_until, expected) − cap + min_hours × 3600 + 60.
 * When ⌊(cap − 60) / 3600⌋ < min_hours nothing ever fits; a cap of 0 or outside 31…400 days is unknown (do not pay).
 * A pending next at another version than `version` comes next: next-pending, renewal from next.from.
 */
export function orderFit(o: Order): Fit {
  for (const k of ["now", "capSeconds", "paidUntil", "expected", "priceMsat", "minHours", "msat"] as const) u64(k, o[k]);
  if (o.minHours > 0xffffffffn) throw new RangeError("snp07: min_hours is a uint32");
  const none = { paid: 0n, hours: 0n, renewFrom: 0n };
  const nextFrom = o.nextFrom ?? 0n;
  u64("nextFrom", nextFrom);
  if (o.capSeconds < MIN_CAP_SECONDS || o.capSeconds > MAX_CAP_SECONDS) return { kind: "cap-unknown", ...none }; // 0, or outside 31…400 days
  if (o.next && nextFrom > o.now && (o.version ?? "") !== o.next) return { kind: "next-pending", ...none, renewFrom: nextFrom };
  const base = max(o.paidUntil, o.expected);
  const paid = base > o.now ? base - o.now : 0n;
  const room = o.capSeconds >= CLOCK_MARGIN + paid ? o.capSeconds - CLOCK_MARGIN - paid : 0n;
  if (o.priceMsat === 0n || o.minHours === 0n || (o.capSeconds - CLOCK_MARGIN) / 3600n < o.minHours) return { kind: "cannot-be-bought", ...none, paid };
  if (o.capSeconds >= CLOCK_MARGIN + paid && o.msat * 3600n <= room * o.priceMsat) return { kind: "pay", ...none, paid };
  const h = room / 3600n;
  if (h >= o.minHours) return { kind: "offer", paid, hours: h, renewFrom: 0n };
  const from = base + o.minHours * 3600n + CLOCK_MARGIN;
  return { kind: "renew-from", paid, hours: h, renewFrom: from > o.capSeconds ? from - o.capSeconds : 0n };
}

// ---------------------------------------------------------------------------------------------- crediting

/** One version of a group's terms as the crediting rule needs it. */
export interface Version {
  readonly id: string;
  readonly createdAt: bigint;
  /** When the NSP published it. */
  readonly effectiveAt: bigint;
  readonly hourly: boolean;
  readonly priceMsat: bigint;
  readonly minHours: bigint;
  /** The signed kind:31725 event, as JSON, for HeldPayment.superseded_by. */
  readonly event?: string;
}

/** Whether `a` is older than `b` in the version order (created_at, then the lower event id). */
export function versionBefore(a: Version, b: Version): boolean {
  return a.createdAt < b.createdAt || (a.createdAt === b.createdAt && a.id < b.id);
}

/** A group's versions and the auto-accept relation between them for the group. */
export interface Book {
  readonly versions: readonly Version[];
  /** Whether `newer` is auto-acceptable from `old` for the group; absent: never. */
  readonly autoAcceptable?: (old: string, newer: string) => boolean;
}

/** Compares two version ids by the version order; an unknown id sorts first. */
export function bookOrder(book: Book, x: string, y: string): number {
  if (x === y) return 0;
  const vx = book.versions.find((v) => v.id === x);
  const vy = book.versions.find((v) => v.id === y);
  if (!vx || !vy) return (vx ? 1 : 0) - (vy ? 1 : 0);
  return versionBefore(vx, vy) ? -1 : 1;
}

/** A newer version bought while paid time ran, in force from `from`. */
export interface Next {
  readonly announcement: string;
  readonly from: bigint;
}

/** A key's paid time in a group. */
export interface Entitlement {
  readonly announcement: string;
  readonly paidUntil: bigint;
  readonly next?: Next;
}

/** The version a renewal extends: next's when set. */
export function lastVersion(e: Entitlement): string {
  return e.next ? e.next.announcement : e.announcement;
}

/** The entitlement with a passed next folded in (from ≤ now); paid_until never changes. */
export function fold(e: Entitlement, now: bigint): Entitlement {
  if (!e.next || e.next.from > now) return e;
  return { announcement: e.next.announcement, paidUntil: e.paidUntil };
}

/** One zap credit of a key in a group. */
export interface ZapRecord {
  readonly settledAt: bigint;
  readonly seconds: bigint;
}

/**
 * A payment an account took — credited, or held whole — by its hash (SNP-07 §Crediting: a payment is credited once, by
 * payment hash). It is kept while settled_at + the largest cap (MAX_CAP_SECONDS; credit refuses a larger one) lies
 * ahead of the time of crediting — never by the current cap, which the NSP may raise (P3F3-6).
 */
export interface PaymentRecord {
  /** 32 bytes. */
  readonly hash: Uint8Array;
  readonly settledAt: bigint;
}

/** The crediting state of one (key, group). Immutable: {@link credit} returns a new one. */
export interface Account {
  readonly entitlement?: Entitlement;
  readonly creditSeq: bigint;
  /** Units of 1/3600 msat, applied at the next credit whatever its price. */
  readonly carry: bigint;
  readonly zaps: readonly ZapRecord[];
  /** Seconds credited in the grace of each superseding version. */
  readonly graceUsed: Readonly<Record<string, bigint>>;
  /** The hashes taken, over the cap horizon (absent: none). */
  readonly payments?: readonly PaymentRecord[];
  /** The orders booked, over the same horizon (absent: none): a later payment of one is a surplus. */
  readonly orders?: readonly OrderRecord[];
}

/** An order an account booked a payment of (SNP-07 §Crediting, Orders), kept as long as a {@link PaymentRecord}. */
export interface OrderRecord {
  /** 16 bytes. */
  readonly order: Uint8Array;
  readonly settledAt: bigint;
}

/**
 * A settled zap for access: its hash, its amount — the zap request's amount, which the invoice is for — what the
 * payee wallet received (at least `msat`; absent or 0n meaning exactly `msat`; any more is held for refund,
 * HELD_REASON_OVERPAID), the wallet's settlement time and the version its zap request's e names.
 */
export interface Payment {
  readonly hash: Uint8Array;
  readonly msat: bigint;
  readonly receivedMsat?: bigint;
  readonly settledAt: bigint;
  /** The version its zap request's e names. */
  readonly version: string;
  /** The zap request's order id (16 bytes); absent or all zero is no order: credit refuses it (`access-zap`). */
  readonly order?: Uint8Array;
}

/** The part of a payment not credited. */
export interface Held {
  readonly reason: number;
  readonly msat: bigint;
  /** version-superseded: the superseding version. */
  readonly supersededBy?: Version;
  /** over-cap: the cap applied. */
  readonly capSeconds: bigint;
  /** Worth at least one hour at the price of the payment's version: listed in held[]. */
  readonly listed: boolean;
  /** No credit for this hash. */
  readonly whole: boolean;
}

/** What crediting one payment does. */
export interface CreditOutcome {
  readonly credited: boolean;
  readonly seconds: bigint;
  readonly uncreditedMsat: bigint;
  readonly held?: Held;
  /** The part received above the zap request's amount, HELD_REASON_OVERPAID; absent when none. */
  readonly excess?: Held;
  /** A later payment of an order the account booked before (SNP-07 §Crediting, Orders). */
  readonly surplus: boolean;
  readonly account: Account;
  /**
   * `unmappable` when the payment names no hourly version of the group; `overflow` when a value would pass 2^64 − 1
   * (a version price included, or a stored value that is no uint64); `cap-range` for a cap outside 31 to 400 days;
   * `duplicate` for a hash the account already took; `payment-horizon` for a payment
   * settled a cap or more before now; `received` when less was received than the amount. All but `unmappable` leave
   * the account unchanged.
   */
  readonly error?: Snp07Error;
}

const isU64 = (v: unknown): boolean => typeof v === "bigint" && v >= 0n && v <= U64;

/**
 * Whether every integer {@link credit} reads is a uint64 (SNP-07 §Crediting step 2: an input outside refuses the credit
 * `overflow`): the payment's msat, received msat and settled_at, now, the cap, and the stored account — carry,
 * credit_seq, the entitlement's paid_until and next.from, each zap's seconds and settled_at, each grace_used value and
 * each payment record's settled_at (P3R4-MON-03: corrupted state never credits a full cap inside a grace budget).
 */
function creditInputsInRange(acc: Account, p: Payment, now: bigint, capSeconds: bigint): boolean {
  const vals: unknown[] = [p.msat, p.receivedMsat ?? 0n, p.settledAt, now, capSeconds, acc.carry, acc.creditSeq];
  if (acc.entitlement) {
    vals.push(acc.entitlement.paidUntil);
    if (acc.entitlement.next) vals.push(acc.entitlement.next.from);
  }
  for (const z of acc.zaps) vals.push(z.seconds, z.settledAt);
  for (const v of Object.values(acc.graceUsed)) vals.push(v);
  for (const r of acc.payments ?? []) vals.push(r.settledAt);
  return vals.every(isU64);
}

/**
 * The crediting rule of SNP-07 §Crediting for one payment of (key, group) at `now` under the cap. Pure.
 *
 * 0. A passed next is folded first.
 * 1. Version: among the group's versions newer than e and not auto-acceptable from it, one effective earlier than
 *    settled_at − 20 min holds the payment version-superseded (by the earliest-effective such version); else it is
 *    credited at e's price, and while such a version is effective at settled_at, at most the grace budget
 *    max(seconds of the key's last zap credit settled before its effective time, min_hours × 3600), shared.
 * 2. Seconds: s = ⌊(msat × 3600 + carry) / price⌋, carry ← the remainder.
 * 3. Cap: paid_until never passes now + cap; a binding limit credits the smaller one, the rest held (over-cap, or
 *    version-superseded when the grace budget is the smaller), carry ← rest mod 3600. A limit of 0 s holds the payment whole at its own msat, carry unchanged; a payment
 *    worth 0 s by its price alone (below price / 3600) is credited 0 s into carry.
 * 4. Entitlement: e = last ⇒ extend from max(paid_until, now); e older ⇒ version-superseded; e newer and lapsed ⇒
 *    replace; e newer, running, no next ⇒ next = {e, paid_until}; e newer than a pending next ⇒ next-pending.
 * 5. A held part is listed when worth at least one hour at e's price.
 *
 * The refusals come in one order, SNP-07 §Crediting's (P3F5-7): `cap-range` (a cap outside
 * {@link MIN_CAP_SECONDS}…{@link MAX_CAP_SECONDS}), `overflow` (an input outside 0…2^64 − 1), `duplicate`,
 * `payment-horizon`, `unmappable`, then `received`. A payment is taken once, by payment hash: a hash the account holds
 * is `duplicate`, whatever its age (P3F4-4), then a payment settled a cap or more before now is `payment-horizon`,
 * each with the account unchanged. A payment naming no hourly version is `unmappable` before the received amount is
 * weighed: it is held whole at what the wallet received, at most the request's amount; a mappable one received short
 * is `received`. The account keeps each hash until {@link MAX_CAP_SECONDS}
 * (400 d) after its settled_at — a fixed horizon, so a cap raised later never reopens a replay (P3F3-6). Received msat above the zap request's amount is the `excess`, held for refund
 * (overpaid) whatever the payment's fate — unmappable and whole holds included (unlisted when unmappable: there is no
 * price to weigh it by); below it, `received`. On `unmappable` the returned account holds the new hash and MUST be
 * stored, or the payment re-delivered is held again.
 *
 * Money math never wraps (B-12): a credit whose now + cap, paid_until, grace seconds, held msat or credit_seq would
 * pass 2^64 − 1, or whose version is priced above 2^64 − 1 msat, is refused with error `overflow`, the account
 * returned unchanged, the payment left to the operator.
 */
export function credit(acc0: Account, p: Payment, book: Book, now: bigint, capSeconds: bigint): CreditOutcome {
  // no access payment without an order (the callback refuses such a zap request): refused first, account unchanged
  const order = p.order && p.order.length === ORDER_ID_SIZE && p.order.some((b) => b !== 0) ? p.order : undefined;
  if (!order) return { credited: false, seconds: 0n, uncreditedMsat: 0n, account: acc0, error: new Snp07Error("access-zap"), surplus: false };
  const r = creditPayment(acc0, p, book, now, capSeconds);
  // An order is fulfilled once (SNP-07 §Crediting, Orders): a later payment of a booked order is a surplus, booked by
  // the same steps. A refusal books nothing, nor does an unmappable payment (no version, no receipt).
  if (r.error) return { ...r, surplus: false };
  const keep = MAX_CAP_SECONDS;
  const orders = (acc0.orders ?? []).filter((o) => !(o.settledAt + keep <= U64 && o.settledAt + keep <= now));
  const surplus = orders.some((o) => bytesEqual(o.order, order));
  if (!surplus) orders.push({ order: order.slice(), settledAt: p.settledAt });
  return { ...r, surplus, account: { ...r.account, orders } };
}

type Booked = Omit<CreditOutcome, "surplus">;

function creditPayment(acc0: Account, p: Payment, book: Book, now: bigint, capSeconds: bigint): Booked {
  const refuse = (code: "overflow" | "cap-range" | "duplicate" | "payment-horizon" | "received"): Booked => ({ credited: false, seconds: 0n, uncreditedMsat: 0n, account: acc0, error: new Snp07Error(code) });
  const overflow = () => refuse("overflow");
  // the refusals, in one order (SNP-07 §Crediting, P3F5-7): cap-range, overflow, duplicate, payment-horizon,
  // unmappable, then received
  if (capSeconds < MIN_CAP_SECONDS || capSeconds > MAX_CAP_SECONDS) return refuse("cap-range");
  // every amount, time, carry and credit_seq of the rule — the stored state included (P3R4-MON-03) — is a uint64
  if (!creditInputsInRange(acc0, p, now, capSeconds)) return overflow();
  const e = book.versions.find((v) => v.id === p.version);
  // the payment's hourly version priced outside 0…2^64 − 1 is an input no Prepaid can carry: overflow, before
  // duplicate (P3F5-7, P3R6-MON-04)
  if (e !== undefined && e.hourly && !isU64(e.priceMsat)) return overflow();
  const received = p.receivedMsat === undefined || p.receivedMsat === 0n ? p.msat : p.receivedMsat;
  // a hash the account holds first, whatever its age: a re-delivery past the horizon is a duplicate, never a payment
  // left for a manual credit, which would pay it twice
  const taken = acc0.payments ?? [];
  if (taken.some((r) => bytesEqual(r.hash, p.hash))) return refuse("duplicate");
  if (p.settledAt + capSeconds <= now) return refuse("payment-horizon");
  const mappable = e !== undefined && e.hourly && e.priceMsat !== 0n;
  if (mappable && received < p.msat) return refuse("received");
  // the hashes kept: those whose settled_at + 400 d (capSeconds ≤ MAX_CAP_SECONDS) lies ahead of now, and this payment's
  const keep = MAX_CAP_SECONDS;
  const payments = [...taken.filter((r) => !(r.settledAt + keep <= U64 && r.settledAt + keep <= now)), { hash: p.hash.slice(), settledAt: p.settledAt }];
  let ent = acc0.entitlement ? fold(acc0.entitlement, now) : undefined;
  let acc: Account = { ...acc0, entitlement: ent, zaps: [...acc0.zaps], graceUsed: { ...acc0.graceUsed }, payments };
  // the excess, before the version lookup: held overpaid whatever the payment's fate; an unmappable payment may
  // arrive short — never a negative excess
  const x = received > p.msat ? received - p.msat : 0n;
  if (!mappable) {
    return {
      credited: false,
      seconds: 0n,
      uncreditedMsat: 0n,
      // held whole at what the wallet received, at most the request's amount: never more than arrived (P3F5-7)
      held: { reason: HeldReason.UNMAPPABLE, msat: received < p.msat ? received : p.msat, capSeconds: 0n, listed: false, whole: true },
      ...(x > 0n ? { excess: { reason: HeldReason.OVERPAID, msat: x, capSeconds: 0n, listed: false, whole: false } } : {}),
      account: acc,
      error: new Snp07Error("unmappable"),
    };
  }
  const excess: Held | undefined = x > 0n ? { reason: HeldReason.OVERPAID, msat: x, capSeconds: 0n, listed: x >= e.priceMsat, whole: false } : undefined;
  const withExcess = (o: Booked): Booked => (excess && !o.error ? { ...o, excess } : o);
  const whole = (reason: number, by?: Version): Booked =>
    withExcess({
      credited: false,
      seconds: 0n,
      uncreditedMsat: 0n,
      held: { reason, msat: p.msat, supersededBy: by, capSeconds: 0n, listed: p.msat >= e.priceMsat, whole: true },
      account: acc,
    });

  // 1. Version.
  let superseding: Version | undefined;
  for (const v of book.versions) {
    if (!versionBefore(e, v) || book.autoAcceptable?.(e.id, v.id)) continue;
    if (!superseding || v.effectiveAt < superseding.effectiveAt || (v.effectiveAt === superseding.effectiveAt && versionBefore(v, superseding))) superseding = v;
  }
  let grace: Version | undefined;
  if (superseding) {
    if (superseding.effectiveAt + OLD_PRICE_GRACE < p.settledAt) return whole(HeldReason.VERSION_SUPERSEDED, superseding);
    if (superseding.effectiveAt <= p.settledAt) grace = superseding;
  }

  // 4, the holds: decided before any seconds are counted.
  let move: "create" | "extend" | "replace" | "setNext" = "create";
  if (ent) {
    const last = book.versions.find((v) => v.id === lastVersion(ent!));
    if (lastVersion(ent) === e.id) move = "extend";
    else if (last && versionBefore(e, last)) return whole(HeldReason.VERSION_SUPERSEDED, last);
    else if (ent.paidUntil <= now) move = "replace";
    else if (!ent.next) move = "setNext";
    else return whole(HeldReason.NEXT_PENDING);
  }

  // 2. Seconds.
  const total = p.msat * 3600n + acc.carry;
  const s = total / e.priceMsat;
  const rem = total % e.priceMsat;

  // 3. Cap and grace budget.
  let start = now;
  if (ent && ent.paidUntil > now) start = ent.paidUntil;
  if (move === "replace") start = now;
  const horizon = now + capSeconds;
  if (horizon > U64) return overflow();
  const capLimit = horizon > start ? horizon - start : 0n;
  let limit = capLimit;
  let reason: number = HeldReason.OVER_CAP;
  if (grace) {
    let budget = e.minHours * 3600n;
    let last: ZapRecord | undefined;
    for (const z of acc.zaps) if (z.settledAt < grace.effectiveAt && (!last || z.settledAt >= last.settledAt)) last = z;
    if (last) budget = max(budget, last.seconds);
    const used = acc.graceUsed[grace.id] ?? 0n;
    const left = used < budget ? budget - used : 0n;
    if (left < limit) {
      limit = left;
      reason = HeldReason.VERSION_SUPERSEDED;
    }
  }
  if (limit === 0n) {
    // Nothing fits: held whole at the payment's own msat, the carry untouched (as the other whole holds) — whatever
    // its worth, a payment below price / 3600 msat included (P3F2-6)
    const over = reason === HeldReason.OVER_CAP;
    return withExcess({
      credited: false,
      seconds: 0n,
      uncreditedMsat: 0n,
      held: { reason, msat: p.msat, listed: p.msat >= e.priceMsat, whole: true, capSeconds: over ? capSeconds : 0n, supersededBy: over ? undefined : grace },
      account: acc,
    });
  }
  let seconds: bigint;
  let held: Held | undefined;
  let uncredited = 0n;
  if (s <= limit) {
    seconds = s;
    acc = { ...acc, carry: rem };
  } else {
    seconds = limit;
    const rest = total - limit * e.priceMsat;
    const heldMsat = rest / 3600n;
    if (heldMsat > U64) return overflow();
    acc = { ...acc, carry: rest % 3600n };
    held = {
      reason,
      msat: heldMsat,
      listed: heldMsat >= e.priceMsat,
      whole: false,
      capSeconds: reason === HeldReason.OVER_CAP ? capSeconds : 0n,
      supersededBy: reason === HeldReason.OVER_CAP ? undefined : grace,
    };
    uncredited = heldMsat;
  }
  if (grace) {
    const used = (acc.graceUsed[grace.id] ?? 0n) + seconds;
    if (used > U64) return overflow();
    acc = { ...acc, graceUsed: { ...acc.graceUsed, [grace.id]: used } };
  }

  // 4. Entitlement: every new paid_until is at most now + cap (the cap limit), checked anyway.
  const until = start + seconds;
  const seq = acc.creditSeq + 1n;
  if (until > U64 || seq > U64) return overflow();
  switch (move) {
    case "create":
    case "replace":
      ent = { announcement: e.id, paidUntil: until };
      break;
    case "extend":
      ent = { ...ent!, paidUntil: until };
      break;
    case "setNext":
      ent = { announcement: ent!.announcement, paidUntil: until, next: { announcement: e.id, from: ent!.paidUntil } };
      break;
  }
  acc = { ...acc, entitlement: ent, creditSeq: seq, zaps: [...acc.zaps, { settledAt: p.settledAt, seconds }] };
  return withExcess({ credited: true, seconds, uncreditedMsat: uncredited, held, account: acc });
}

/** Whether a held payment of `msat` is listed in Prepaid.held[]: worth at least one hour at its version's price. */
export function heldListed(msat: bigint, priceMsat: bigint): boolean {
  return priceMsat > 0n && msat >= priceMsat;
}

/** A payer's check of a ZapCredit: |seconds × price − (msat − uncredited) × 3600| < max(price, prevPrice). */
export function creditPlausible(seconds: bigint, priceMsat: bigint, msat: bigint, uncredited: bigint, prevPriceMsat: bigint): boolean {
  if (uncredited > msat || priceMsat === 0n) return false;
  let d = seconds * priceMsat - (msat - uncredited) * 3600n;
  if (d < 0n) d = -d;
  return d < max(priceMsat, prevPriceMsat);
}

// ---------------------------------------------------------------------------------------------- access zaps

/**
 * The tags of an access zap request: p = the announcer, amount, relays (the Zap's relays first, then up to 8 of the
 * payer's own not already listed), e = the accepted version, group.
 */
export function accessZapTags(announcer: string, version: string, group: string, order: string, msat: bigint, zapRelays: readonly string[], own: readonly string[]): string[][] {
  u64("msat", msat);
  const relays = ["relays", ...zapRelays];
  let n = 0;
  for (const r of own) {
    if (n === 8 || relays.slice(1).includes(r)) continue;
    relays.push(r);
    n++;
  }
  return [["p", announcer], ["amount", msat.toString()], relays, ["e", version], ["group", group], ["order", order]];
}

/** The size of an order id: 16 random bytes, 32 lowercase hex characters in a zap request (SNP-07 §Paying). */
export const ORDER_ID_SIZE = 16;

/** Draws an order id, once per purchase: never all zero. */
export function newOrderId(): Uint8Array {
  for (;;) {
    const o = globalThis.crypto.getRandomValues(new Uint8Array(ORDER_ID_SIZE));
    if (o.some((b) => b !== 0)) return o;
  }
}

/** Reads an order tag's value: exactly 32 lowercase hex characters, not all zero (no order); else undefined. */
export function parseOrderId(s: string): Uint8Array | undefined {
  if (!/^[0-9a-f]{32}$/.test(s) || /^0{32}$/.test(s)) return undefined;
  return Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16)));
}

/**
 * What an access zap request pays for: its e, group and order, when it has exactly one p equal to the announcer and
 * exactly one e, one group and one order of 32 lowercase hex characters; else `access-zap`.
 */
export function accessZapTarget(tags: readonly (readonly string[])[], announcer: string): { version: string; group: string; order: Uint8Array } {
  const p: string[] = [];
  const e: string[] = [];
  const g: string[] = [];
  const o: string[] = [];
  for (const t of tags) {
    if (t.length < 2) continue;
    if (t[0] === "p") p.push(t[1]!);
    else if (t[0] === "e") e.push(t[1]!);
    else if (t[0] === "group") g.push(t[1]!);
    else if (t[0] === "order") o.push(t[1]!);
  }
  if (p.length !== 1 || p[0] !== announcer || e.length !== 1 || g.length !== 1 || o.length !== 1) throw new Snp07Error("access-zap");
  const order = parseOrderId(o[0]!);
  if (!order) throw new Snp07Error("access-zap");
  return { version: e[0]!, group: g[0]!, order };
}
