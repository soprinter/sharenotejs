#!/usr/bin/env node
// Runs this SDK over one SNP vector file (or the parity harness's extra.json) and prints the canonical JSON of what
// it computes, for the cross-SDK parity check (go-sharenote scripts/parity; see its README for each file's output).
// Every outcome is computed with the package's public API, from the built package (npm run build); no expected value
// of a vector file is read.
//
//   node scripts/vectors-cli.mjs /abs/path/to/snp01.json
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { bytes, nostr, types, snp01, snp02, snp03, snp04, snp05, snp06, snp07, snp08, snp09 } from "../dist/index.js";
import { isP3, p3File } from "./vectors-cli-p3.mjs";
import { requestAnswer, runRig } from "./vectors-cli-snp08.mjs";
import { descriptorsFile, typesFile } from "./vectors-cli-types.mjs";

const { fromHex, toHex } = bytes;
const REG = snp02.REGISTRY; // every algorithm this SDK knows, SNP-01 and SNP-02
const hex64 = (n) => n.toString(16).padStart(64, "0");
// A Go nil slice prints null: the lists the reference CLI builds by appending print null when empty.
const list = (a) => (a.length > 0 ? a : null);

// ------------------------------------------------------------------------------------------------ canonical JSON

/** Keys sorted (by UTF-8 bytes), no whitespace, non-ASCII as is (U+2028/U+2029 escaped, as Go does), newline. */
export function canonical(v) {
  return `${enc(v)}\n`;
}

function enc(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new TypeError(`not an integer: ${v}`);
    return String(v);
  }
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "string") return JSON.stringify(v).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  if (Array.isArray(v)) return `[${v.map(enc).join(",")}]`;
  if (typeof v === "object") {
    const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    return `{${keys.map((k) => `${enc(k)}:${enc(v[k])}`).join(",")}}`;
  }
  throw new TypeError(`cannot encode ${typeof v}`);
}

// ------------------------------------------------------------------------------------------------ snp01

/** SNP-01 checks 1–5: the verdict, the deciding check (null when ATTRIBUTED) and H (hex when ATTRIBUTED). */
export function verdict(raw) {
  const v = snp01.verifyRecord(raw, REG);
  if (v.verdict === "ATTRIBUTED") return { verdict: v.verdict, check: null, H: toHex(v.hash) };
  return { verdict: v.verdict, check: v.check ?? null, H: null };
}

function eventVerdict(ev) {
  const v = snp01.relayAccept(ev, REG);
  return { verdict: v.verdict, check: v.verdict === "ATTRIBUTED" ? null : (v.check ?? null) };
}

function snp01File(v) {
  const zbits = v.zbits.map((c) => {
    const z = mustZ(c.zbit);
    return { zbit: snp01.formatZBit(z), target: hex64(snp01.target(z)), weight: snp01.weight(z).toString() };
  });
  const readback = v.readback.map((c) => ({ zbit: snp01.formatZBit(snp01.zbitOfTarget(BigInt(`0x${c.target}`))) }));
  const adding = v.adding.map((c) => {
    const sum = snp01.sumWeights(c.notes.map((s) => snp01.weight(mustZ(s))));
    return { weight: sum.toString(), zbit: snp01.formatZBit(snp01.zbitOfWeight(sum)) };
  });
  const records = v.records.map((c) => ({ case: c.case, ...verdict(fromHex(c.record)) }));
  const w = verdict(fromHex(v.worked_example.record));
  const events = v.events.map((c) => ({ case: c.case, ...eventVerdict(c.event) }));
  const split = v.split.map((c) => {
    // recipient i has the weight of notes[i] and smallest H the integer i
    const rs = c.notes.map((s, i) => ({ key: i, weight: snp01.weight(mustZ(s)), minH: BigInt(i) }));
    return { shares: snp01.split(BigInt(c.reward), rs).map(Number) };
  });
  // the notes verified and summed in order in the first note's algorithm: a note in another is mixed-algorithms
  const oneAlgorithm = (v.one_algorithm ?? []).map((c) => {
    const vs = c.notes.map((n) => snp01.verifyRecord(fromHex(n)));
    try {
      return { case: c.case, weight: snp01.tally(vs[0].fields.algorithm, vs).weight.toString(), error: null };
    } catch (e) {
      if (e instanceof snp01.MixedAlgorithmsError) return { case: c.case, weight: null, error: "mixed-algorithms" };
      throw e;
    }
  });
  return {
    zbits: list(zbits),
    readback: list(readback),
    adding: list(adding),
    records: list(records),
    worked_example: { verdict: w.verdict, H: w.H },
    events: list(events),
    split: list(split),
    one_algorithm: list(oneAlgorithm),
  };
}

function mustZ(s) {
  const z = snp01.parseZBit(s);
  if (!z) throw new TypeError(`not a Z-bit: ${s}`);
  return z;
}

// ------------------------------------------------------------------------------------------------ snp02

function snp02File(v) {
  const vectors = v.vectors.map((c) => {
    const n = snp01.verifyRecord(fromHex(c.record), REG);
    if (n.verdict !== "ATTRIBUTED") throw new Error(`vector does not verify: ${n.reason}`);
    const zh = snp02.zchainHash(n.fields);
    const p = snp02.unpackProof(n.fields.nonce);
    const rejects = c.rejects.map((r) => {
      const x = snp01.verifyRecord(fromHex(r.record), REG);
      return { case: r.case, verdict: x.verdict, check: x.check === 5 ? x.reason : "5.0" };
    });
    return {
      algorithm: n.fields.algorithm,
      verdict: n.verdict,
      H: toHex(n.hash),
      zchain_hash: toHex(zh),
      slot: p.auxMask,
      aux_root: toHex(snp02.branchRoot(zh, p.auxBranch, p.auxMask)),
      rejects: list(rejects),
    };
  });
  return { vectors: list(vectors), skip: { verdict: verdict(fromHex(v.skip.record)).verdict } };
}

// ------------------------------------------------------------------------------------------------ snp03

function providerOut(ev) {
  const p = snp03.parseProvider(ev);
  if (!p.ok) return { valid: false };
  const x = p.value;
  return {
    valid: true,
    address: snp03.address(ev),
    max: x.max,
    g: x.algorithms.map((a) => [a.algorithm, snp01.formatZBit(a.max)]),
    price: x.prices.map((q) => [q.amount.toString(), q.unit, q.algorithm, snp01.formatZBit(q.zbit)]),
  };
}

/** An NSP announcement parsed (NspTerms content) and the ids of the groups a v1 reader uses. */
export function nspOut(ev) {
  const n = snp03.parseNsp(ev);
  if (!n.ok) return { valid: false, address: null, usable: null };
  return { valid: true, address: snp03.address(ev), usable: snp03.usableGroups(n.value, snp03.defaultReader()) };
}

function payOut(ev) {
  const p = snp03.parsePay(ev);
  if (!p.ok) return { valid: false };
  const x = p.value;
  return {
    valid: true,
    address: snp03.address(ev),
    pay: x.pay.map((d) => [d.method, d.destination]),
    relays: [...x.relays],
    content: x.content,
  };
}

function announcementValid(ev) {
  if (ev.kind === snp03.KIND_PROVIDER) return snp03.parseProvider(ev, REG).ok;
  if (ev.kind === snp03.KIND_NSP) return snp03.parseNsp(ev).ok;
  return snp03.parsePay(ev).ok;
}

function withdrawalOut(ev, deletions, now) {
  const exp = snp03.announcementExpiration(ev);
  return {
    withdrawn: snp03.isWithdrawn(ev, deletions ?? []),
    expired: exp.ok && snp03.isExpired({ expiration: exp.value }, now),
    live: snp03.isLive(ev, deletions ?? [], now),
  };
}

function snp03File(v) {
  return {
    provider: providerOut(v.provider),
    nsp: nspOut(v.nsp),
    pay: payOut(v.pay),
    withdrawal: v.withdrawal.map((c) => ({ case: c.case, ...withdrawalOut(c.announcement, c.deletions, c.now) })),
    expiration_edges: v.expiration_edges.map((c) => ({ case: c.case, valid: announcementValid(c.announcement) })),
    provider_url: (v.provider_url ?? []).map((c) => ({ case: c.case, valid: announcementValid(c.announcement) })),
    tag_edges: list((v.tag_edges ?? []).map((c) => ({ case: c.case, valid: announcementValid(c.announcement) }))),
    versions: (v.versions ?? []).map((c) => ({ case: c.case, ...versionsOut(c.address, c.events) })),
  };
}

/** The newest version at the address (its id, null when none) and whether the address has a valid announcement. */
function versionsOut(addr, events) {
  return { newest: snp03.newestVersion(events, addr)?.id ?? null, valid: snp03.currentAnnouncement(events, addr, REG)?.ok ?? false };
}

// ------------------------------------------------------------------------------------------------ snp04

export function mustOffer(ev) {
  const r = snp04.validateOffer(ev, REG);
  if (!r.ok) throw new Error(`invalid offer: ${r.rule}`);
  return r.offer;
}

/** The answering checks: whether it answers, the failing check in the spec's words, and H. */
export function answer(o, record, event) {
  const a = snp04.answers(o, fromHex(record), event ?? undefined, REG);
  if (a.ok) return { answers: true, fails: null, H: toHex(a.note.hash) };
  return { answers: false, fails: snp04.answerFailureText(o, a.failure), H: null };
}

function snp04File(v) {
  const first = snp04.validateOffer(v.offer, REG);
  if (!first.ok)
    // the file's offers predate the pricing tag: not valid now (the current rules are in snp04-pricing.json)
    return {
      offer: { valid: false, rule: snp04.OFFER_RULE_TEXT[first.rule] },
      ...Object.fromEntries(["invalid_offers", "offer_edges", "notes", "not_answering", "duplicate", "contributions", "split", "on_target", "via_events"].map((k) => [k, null])),
    };
  const o = first.offer;
  const offer = {
    valid: true,
    mode: snp04.rewardMode(o),
    algorithm: o.algorithm,
    z: snp01.formatZBit(o.zbit),
    reward: o.reward ? [o.reward.amount.toString(), o.reward.unit] : null,
  };
  const invalid = v.invalid_offers.map((c) => {
    const r = snp04.validateOffer(c.offer, REG);
    return { case: c.case, rule: r.ok ? "" : snp04.OFFER_RULE_TEXT[r.rule] };
  });
  const notes = v.notes.map((c) => {
    const a = answer(o, c.record);
    return { worker: c.worker, answers: a.answers, H: a.H };
  });
  const notAnswering = v.not_answering.map((c) => {
    const a = answer(o, c.record);
    return { case: c.case, answers: a.answers, fails: a.fails };
  });
  const recs = v.notes.map((c) => fromHex(c.record));
  const before = snp04.contributions(o, recs, [], REG);
  const after = snp04.contributions(o, [...recs, fromHex(v.duplicate.record)], [], REG);
  const keys = (cs) => [...cs.values()].reduce((n, c) => n + c.keys.length, 0);
  const contributions = {};
  for (const c of after.values())
    contributions[c.identity] = { weight: c.weight.toString(), zbit: snp01.formatZBit(snp01.zbitOfWeight(c.weight)), count: c.keys.length };
  const split = {};
  for (const [id, amount] of snp04.splitReward(o, after) ?? []) split[id] = Number(amount);
  const cases = (offer, cs, named) =>
    list(
      cs.map((c) => {
        const a = answer(offer, c.record, c.event);
        return named ? { case: c.case, answers: a.answers, fails: a.fails } : { answers: a.answers };
      }),
    );
  const ot = mustOffer(v.on_target.offer);
  const ov = mustOffer(v.via_events.offer);
  return {
    offer,
    invalid_offers: list(invalid),
    offer_edges: list((v.offer_edges ?? []).map((c) => ({ case: c.case, valid: snp04.validateOffer(c.offer, REG).ok }))),
    notes: list(notes),
    not_answering: list(notAnswering),
    duplicate: { counted: keys(after) > keys(before) },
    contributions,
    split,
    on_target: { mode: snp04.rewardMode(ot), answering: cases(ot, v.on_target.answering, false) },
    via_events: { mode: snp04.rewardMode(ov), answering: cases(ov, v.via_events.answering, false), not_answering: cases(ov, v.via_events.not_answering, true) },
  };
}

// ------------------------------------------------------------------------------------------------ snp05

function snp05File(v) {
  const first = snp04.validateOffer(v.offer, REG);
  if (!first.ok || first.offer.pricing?.case !== "pot")
    // the file's offer predates the pricing tag: no receipt of it is well-formed
    return { offer_valid: first.ok, receipts: null, cutoffs: null, malformed: null, equivocation: null, equivocation_pairs: null };
  const o = first.offer;
  const foundAt = (shown) => {
    if (shown.length !== v.relay_notes.length) throw new Error(`${shown.length} shown times for ${v.relay_notes.length} relay notes`);
    return v.relay_notes.map((h, i) => (shown[i] === null ? fromHex(h) : { record: fromHex(h), shown: shown[i] }));
  };
  const relay = foundAt(v.relay_shown_at);
  const receipt = (ev, name, of = o) => {
    const r = snp05.parseReceipt(ev, of);
    if (!r.ok) throw new Error(`${name}: malformed receipt: ${r.reason}`);
    return r.receipt;
  };
  const audit = (r, records, cutoff) => snp05.findingKinds(snp05.audit({ offer: o, receipt: r, records, registry: REG, ...(cutoff !== undefined ? { cutoff } : {}) }));
  const kinds = (r) => audit(r, relay);
  const receipts = v.receipts.map((c) => ({ case: c.case, findings: kinds(receipt(c.receipt, c.case)) }));
  const cutoffs = v.cutoffs.map((c) => {
    const r = receipt(c.receipt, c.case);
    return { case: c.case, cutoff: snp05.cutoff(o, r), findings: audit(r, foundAt(c.shown_at)) };
  });
  const malformed = v.malformed.map((c) => ({ case: c.case, malformed: !snp05.parseReceipt(c.receipt, c.offer ? mustOffer(c.offer) : o).ok }));
  const [a, b] = v.equivocation.receipts.map((e, i) => receipt(e, `equivocation ${i}`));
  return {
    offer_valid: true,
    receipts: list(receipts),
    cutoffs: list(cutoffs),
    malformed: list(malformed),
    equivocation: { equivocated: snp05.equivocates(a, b, o), second_receipt_alone: kinds(b) },
    equivocation_pairs: list(
      (v.equivocation_pairs ?? []).map((c) => {
        const rs = c.receipts.map((e, i) => receipt(e, `${c.case} ${i}`));
        const cutoff = snp05.latestCutoff(o, rs);
        return { case: c.case, equivocation: snp05.equivocates(rs[0], rs[1], o), cutoff, findings: rs.map((r) => audit(r, foundAt(c.shown_at), cutoff)) };
      }),
    ),
  };
}

// ------------------------------------------------------------------------------------------------ snp06

/** A delivery outcome: the failing check, "filled" for a passing note after count passing ones, or null. */
export function deliveryCheck(d) {
  if (d.failed !== undefined) return d.failed;
  return d.filled ? "filled" : null;
}

export function termsOf(ev) {
  const p = snp03.parseProvider(ev, REG);
  if (!p.ok) throw new Error(`invalid announcement: ${p.reason}`);
  return snp06.termsOf(p.value);
}

export function mustOrder(r) {
  const p = snp06.parseOrder(r);
  if (!p.ok) throw new Error(`invalid order: ${p.error}`);
  return p.order;
}

/** A provider message as the vectors write it. */
export function message(m) {
  if (m.type === "quote") return { kind: snp06.KIND_QUOTE, e: m.quote.order, amount: m.quote.amountMsat.toString(), expiration: m.quote.expiration };
  const s = m.status;
  return { kind: snp06.KIND_STATUS, e: s.order, state: s.state, notes: [...s.notes], ...(s.from ? { from: s.from } : {}), ...(s.reason ? { reason: s.reason } : {}) };
}

export function decisionOut(d) {
  return { action: d.action, reason: d.reason ?? null };
}

/** A quote case's `max_msat`, the customer's own limit, as the reference reads it (a signed base-10 integer); absent or unreadable: none. */
export function maxMsatOf(s) {
  return typeof s === "string" && /^[+-]?[0-9]+$/.test(s) ? BigInt(s) : undefined;
}

export function quoteOut(r) {
  return { pay: r.pay, reason: r.pay ? null : r.reason };
}

/**
 * A provider script's "paid" step: the provider's wallet confirms, at now, a new payment (its hash sha256 of
 * "<order>/<settled_at>/<now>") settled at settledAt, of the order's quoted amount (1 msat when it has none), whose
 * zap request (signed by key 0x5c41) names the order in one e. It goes through OrderBook.payment, the only way an
 * order becomes paid (P3R3-MON-03); a payment that takes no order is held, which sends nothing.
 */
export function scriptPayment(book, order, settledAt, now) {
  const amountMsat = book.get(order)?.quote?.amountMsat ?? 1n;
  const tpl = snp05.zapRequestTemplate({ payee: book.pubkey, amountMsat, relays: ["wss://r.example"], tags: [["e", order]], content: "", createdAt: settledAt });
  const zr = nostr.signEvent(tpl, bytes.fromHex((0x5c41).toString(16).padStart(64, "0")));
  const paymentHash = createHash("sha256").update(`${order}/${settledAt}/${now}`).digest("hex");
  const s = { paymentHash, amountMsat, receivedMsat: amountMsat, descriptionHash: snp05.descriptionHash(zr), settledAt };
  return book.payment(zr, s, now).messages;
}

export async function providerStep(book, i) {
  switch (i.kind) {
    case "order":
      return book.receive(i.rumor, i.now, () => BigInt(i.amount));
    case "paid":
      return scriptPayment(book, i.order, i.settled_at, i.now);
    case "start":
      return book.start(i.order, i.now);
    case "mined":
      return book.mined(i.order, fromHex(i.record), i.now);
    case "stop":
      return book.stop(i.order, i.reason, i.now);
    case "expired":
      return book.expired(i.now);
    case "unpaid":
      return book.unpaid(i.order, i.now);
    case "forget":
      book.forget(i.now);
      return [];
  }
  throw new Error(`step kind ${i.kind}`);
}

export function customerStep(c, i) {
  if (i.kind === "quote") {
    const r = c.quote(i.rumor, i.now);
    return { pay: r.pay, state: c.phase, ...(r.pay ? {} : { reason: r.reason }) };
  }
  if (i.kind === "paid") {
    c.paid();
    return { state: c.phase };
  }
  const r = c.status(i.rumor);
  if (!r) return null;
  return { state: r.phase, checks: r.notes.map(deliveryCheck), ...(r.reason ? { reason: r.reason } : {}), ...(r.resend ? { resend: true } : {}) };
}

export function mustStatus(r) {
  const s = snp06.parseStatus(r);
  if (!s) throw new Error(`not a valid status: ${r.id}`);
  return s;
}

/** The status replacing `a` by `b` (SNP-06 §Statuses): state, reason, from and notes; null when they do not merge. */
export function mergedOut(a, b) {
  try {
    const m = snp06.mergeStatus(a, b);
    return { state: m.state, reason: m.reason ?? null, from: m.from ?? 0, notes: [...m.notes] };
  } catch (e) {
    if (e instanceof snp06.StatusMergeError) return null;
    throw e;
  }
}

/** The rumors a status is sent as under maxBytes (null: no limit): per part its from, part and number of notes; null when one note alone does not fit. */
export function partsOut(r, maxBytes) {
  let rs;
  try {
    rs = snp06.statusRumors(mustStatus(r), r.pubkey, r.created_at, maxBytes ?? undefined);
  } catch (e) {
    if (e instanceof RangeError) return null;
    throw e;
  }
  return rs.map((x) => {
    const p = mustStatus(x);
    return { from: p.from ?? 0, part: p.part ? [p.part.i, p.part.n] : null, notes: p.notes.length };
  });
}

async function snp06File(v) {
  const main = termsOf(v.announcement);
  const services = new Map([
    ["main", main],
    ["free", termsOf(v.announcement_free)],
  ]);
  const o = mustOrder(v.order);
  const cap = snp06.orderCap(main, o);
  const order = {
    id: nostr.eventId(v.order),
    valid: snp06.validateOrder(o, v.provider, new Map([["main", main]])) === undefined,
    cost: cap ? Number(cap.amount) : null,
    unit: cap ? cap.unit : null,
  };
  const cfg = { pubkey: v.provider, services, quoteTtl: 1 };
  const decisions = v.decisions.map((c) => ({ case: c.case, ...decisionOut(snp06.decide(cfg, false, c.rumor, c.now, 0)) }));
  const ps = v.provider_script;
  const hasTag = (r, name) => Boolean(r?.tags?.some((t) => t[0] === name));
  // a file written before SNP-06 quotes carried an amount (an order step with an invoice, a quote with an invoice
  // tag): those sections are null until snps regenerates it; the current rules are in snp06-zap.json
  let providerScript = null;
  if (!ps.steps.some((s) => s.input.invoice !== undefined && s.input.invoice !== null)) {
    const book = new snp06.OrderBook({ ...cfg, maxOpen: ps.max_open, quoteTtl: ps.quote_ttl });
    providerScript = [];
    for (const s of ps.steps) {
      const out = await providerStep(book, s.input);
      providerScript.push({ case: s.case, messages: s.input.kind === "expired" ? out : out.map(message) }); // expired: the ids
    }
  }
  const quotes = v.quotes.some((c) => hasTag(c.quote, "invoice")) ? null : v.quotes.map((c) => ({
    case: c.case,
    ...quoteOut(
      snp06.checkQuote({
        quote: c.quote,
        order: mustOrder(c.order),
        orderId: nostr.eventId(c.order),
        terms: termsOf(c.announcement),
        now: c.now,
        margin: c.margin,
        paidBefore: c.paid_before,
        maxMsat: maxMsatOf(c.max_msat),
      }),
    ),
  }));
  const statuses = v.statuses.map((c) => ({ case: c.case, valid: snp06.parseStatus(c.rumor) !== undefined }));
  const statusMerge = (v.status_merge ?? []).map((c) => ({ case: c.case, merged: mergedOut(mustStatus(c.earlier), mustStatus(c.later)) }));
  const statusSplit = (v.status_split ?? []).map((c) => ({ case: c.case, parts: partsOut(c.rumor, c.max_bytes) }));
  const cs = v.customer_script;
  const shared = new snp06.DeliveryLedger(REG); // one received store for the customer's orders
  const customers = new Map(
    Object.entries(cs.orders).map(([name, r]) => [
      name,
      new snp06.Customer({ order: mustOrder(r), orderId: nostr.eventId(r), terms: main, ledger: shared, margin: cs.margin }),
    ]),
  );
  const customerScript = cs.steps.some((s) => s.input.kind === "quote" && hasTag(s.input.rumor, "invoice")) ? null : cs.steps.map((s) => {
    const c = customers.get(s.order);
    if (!c) throw new Error(`${s.case}: no order ${s.order}`);
    return { case: s.case, result: customerStep(c, s.input) };
  });
  const ledger = new snp06.DeliveryLedger(REG); // one received store for every checker
  const delivered = ledger.receive("order", o, v.delivered.map((d) => d.record)).map((d) => {
    const check = deliveryCheck(d);
    return { passes: check === null, H: check === null ? toHex(d.note.hash) : "0".repeat(64) };
  });
  const rejected = v.rejected.map((r, i) => ({ case: r.case, check: deliveryCheck(ledger.receive(`rejected ${i}`, { ...o, count: 10 }, [r.record])[0]) }));
  return {
    order,
    decisions,
    provider_script: providerScript,
    quotes,
    statuses,
    status_merge: statusMerge,
    status_split: statusSplit,
    customer_script: customerScript,
    delivered: list(delivered),
    rejected: list(rejected),
  };
}

// ------------------------------------------------------------------------------------------------ snp07

// The reference reads fixed-size arrays with copy(): a shorter hex is zero-padded, a longer one cut.
const fixedHex = (s, n) => {
  const out = new Uint8Array(n);
  out.set(fromHex(s).subarray(0, n));
  return out;
};
/** A uint64 as the reference prints it: a JSON number (every vector value is below 2^53). */
const num = (b) => {
  const n = Number(b);
  if (!Number.isSafeInteger(n)) throw new Error(`integer ${b} past 2^53`);
  return n;
};
/** A State enum value's name, as protobuf names it (the number for a value the enum lacks). */
function stateName07(n) {
  const e = Object.entries(snp07.State).find(([, v]) => v === n);
  return e ? `STATE_${e[0]}` : String(n);
}

/** A uint64 of order_fit and credits: a canonical decimal string. */
const dec = (b) => BigInt(b).toString();
const nullable = (s) => (s === "" || s === undefined ? null : s);
const ALGORITHM = "scrypt-aux";

function template07(j) {
  return {
    id: fromHex(j.id),
    token: fromHex(j.token),
    announcement: j.announcement,
    chain: j.chain,
    handle: fromHex(j.handle),
    height: BigInt(j.height),
    version: j.version | 0,
    prevBlock: fixedHex(j.prev_block, 32),
    time: j.time,
    bits: j.bits,
    versionMask: j.version_mask,
    clean: j.clean,
    coinbaseHead: fromHex(j.coinbase_head),
    coinbaseMiddle: fromHex(j.coinbase_middle),
    coinbaseTail: fromHex(j.coinbase_tail),
    extranonceSize: j.extranonce_size,
    coinbaseBranch: (j.coinbase_branch ?? []).map(fromHex),
    tree: { treeSize: j.tree.tree_size, merkleNonce: j.tree.merkle_nonce, slot: j.tree.slot, auxBranch: (j.tree.aux_branch ?? []).map(fromHex) },
    aux: (j.aux ?? []).map((a) => ({
      chain: a.chain,
      scheme: a.scheme,
      slot: a.slot,
      height: BigInt(a.height),
      header: fixedHex(a.header, 80),
      coinbase: fromHex(a.coinbase),
      coinbaseBranch: (a.coinbase_branch ?? []).map(fromHex),
      handle: fromHex(a.handle),
    })),
    omitted: (j.omitted ?? []).map((o) => ({ chain: o.chain, code: o.code, reason: o.reason, since: BigInt(o.since) })),
    features: j.features ?? [],
  };
}

function template07Json(t) {
  return {
    id: toHex(t.id),
    token: toHex(t.token),
    announcement: t.announcement,
    chain: t.chain,
    handle: toHex(t.handle),
    height: num(t.height),
    version: t.version >>> 0,
    prev_block: toHex(t.prevBlock),
    time: t.time,
    bits: t.bits,
    version_mask: t.versionMask,
    clean: t.clean,
    coinbase_head: toHex(t.coinbaseHead),
    coinbase_middle: toHex(t.coinbaseMiddle),
    coinbase_tail: toHex(t.coinbaseTail),
    extranonce_size: t.extranonceSize,
    coinbase_branch: t.coinbaseBranch.map(toHex),
    tree: { tree_size: t.tree.treeSize, merkle_nonce: t.tree.merkleNonce, slot: t.tree.slot, aux_branch: t.tree.auxBranch.map(toHex) },
    aux: t.aux.map((a) => ({
      chain: a.chain,
      scheme: a.scheme,
      slot: a.slot,
      height: num(a.height),
      header: toHex(a.header),
      coinbase: toHex(a.coinbase),
      coinbase_branch: a.coinbaseBranch.map(toHex),
      handle: toHex(a.handle),
    })),
    omitted: t.omitted.map((o) => ({ chain: o.chain, code: o.code, reason: o.reason, since: num(o.since) })),
    features: [...t.features],
  };
}

function versionTerms(j) {
  return {
    id: j.id,
    parent: j.parent,
    aux: j.aux ?? [],
    fees: new Map(Object.entries(j.fees ?? {}).map(([c, f]) => [c, { ppm: f.ppm, script: fromHex(f.script) }])),
  };
}

function terms07(j) {
  const auto = new Map((j.auto_accept ?? []).map((a) => [a.id, versionTerms(a)]));
  const tips = j.tips ?? {};
  return {
    accepted: versionTerms(j.accepted),
    autoAccept: (id) => auto.get(id),
    payouts: new Map(Object.entries(j.payouts ?? {}).map(([c, s]) => [c, fromHex(s)])),
    tips: {
      mineable(chain, prev) {
        const t = tips[chain];
        if (!t) return true;
        const p = toHex(prev);
        return p === t.tip || !(t.known ?? []).includes(p);
      },
      nextHeight(chain, prev) {
        const t = tips[chain];
        if (!t || t.height === undefined || t.height === null || toHex(prev) !== t.tip) return undefined;
        return BigInt(t.height) + 1n;
      },
    },
  };
}

/** Unknown fields' wire bytes, appended to a message ("" or absent: none). */
const withUnknown = (m, hex) => {
  if (hex) m.$unknown = fromHex(hex);
  return m;
};

function receipt07(j) {
  return snp07.pb.SubmitReceipt.create({
    body: withUnknown(snp07.pb.ReceiptBody.create({
      instanceId: j.instance_id,
      receiptPubkey: fromHex(j.receipt_pubkey),
      announcer: fromHex(j.announcer),
      group: j.group,
      submitter: fromHex(j.submitter),
      templateId: fromHex(j.template_id),
      tokenDigest: fromHex(j.token_digest),
      receivedAt: BigInt(j.received_at),
      chains: (j.chains ?? []).map((c) =>
        withUnknown(
          snp07.pb.ChainResult.create({ chain: c.chain, block: fromHex(c.block), height: BigInt(c.height), state: c.state, reason: c.reason, delivered: c.delivered, tipHeight: BigInt(c.tip_height ?? 0) }),
          c.unknown,
        ),
      ),
      journalSeq: BigInt(j.journal_seq),
      templateDigest: fromHex(j.template_digest ?? ""),
      submissionDigest: fromHex(j.submission_digest ?? ""),
    }), j.unknown),
    sig: fromHex(j.sig),
  });
}

function status07(j) {
  return snp07.pb.StatusReceipt.create({
    body: withUnknown(snp07.pb.StatusBody.create({
      receiptPubkey: fromHex(j.receipt_pubkey), announcer: fromHex(j.announcer), group: j.group, submitter: fromHex(j.submitter),
      chain: j.chain, block: fromHex(j.block), height: BigInt(j.height), state: j.state, reason: j.reason, recordedAt: BigInt(j.recorded_at),
    }), j.unknown),
    sig: fromHex(j.sig),
    tag: j.tag ?? "",
  });
}

/** A ProvenState as the reference prints it. */
const proven07 = (p) => ({
  signed: p.signed, state: p.state, reason: p.reason, at: p.at.toString(), index: p.index, refused: p.refused, ignored: p.ignored,
  conflicts: p.conflicts.map((c) => ({ index: c.index, from: c.from, to: c.to })),
});

const versions07 = (js) =>
  (js ?? []).map((v) => ({ announcer: fixedHex(v.announcer, 32), service: v.service, id: v.id, createdAt: BigInt(v.created_at), groups: v.groups ?? [], receiptKeys: (v.receipt_keys ?? []).map((k) => fixedHex(k, 32)) }));

function prepaid07(j) {
  return snp07.pb.Prepaid.create({
    announcement: j.announcement,
    paidUntil: BigInt(j.paid_until),
    next: j.next ? snp07.pb.NextVersion.create({ announcement: j.next.announcement, from: BigInt(j.next.from) }) : undefined,
    graceUntil: BigInt(j.grace_until),
    creditSeq: BigInt(j.credit_seq),
    credits: (j.credits ?? []).map((c) =>
      snp07.pb.CreditEntry.create({
        creditSeq: BigInt(c.credit_seq),
        settledAt: BigInt(c.settled_at),
        seconds: BigInt(c.seconds),
        uncreditedMsat: BigInt(c.uncredited_msat),
        source:
          c.zap !== undefined && c.zap !== ""
            ? { case: "zap", value: snp07.pb.ZapCredit.create({ paymentHash: fromHex(c.zap) }) }
            : { case: "manual", value: snp07.pb.ManualCredit.create({ reason: c.manual_reason ?? "", paymentHash: fromHex(c.manual_hash ?? "") }) },
      }),
    ),
    held: (j.held ?? []).map((h) =>
      snp07.pb.HeldPayment.create({
        paymentHash: fromHex(h.payment_hash),
        amount: snp07.pb.Amount.create({ unit: snp07.Unit.LIGHTNING_MSAT, value: String(h.msat) }),
        reason: h.reason,
        heldAt: BigInt(h.held_at),
        settledAt: BigInt(h.settled_at),
        capSeconds: BigInt(h.cap_seconds),
      }),
    ),
    carry: BigInt(j.carry),
  });
}

function body07(j) {
  return snp07.pb.AdjustmentBody.create({
    adjustId: j.adjust_id,
    key: fromHex(j.key),
    group: j.group,
    entitlement: { case: "prepaid", value: prepaid07(j.prepaid) },
    creditSeq: BigInt(j.credit_seq),
    reason: j.reason,
    createdAt: BigInt(j.created_at),
    previousPaidUntil: BigInt(j.previous_paid_until ?? 0),
    seconds: BigInt(j.seconds ?? 0),
    counterpart: fromHex(j.counterpart ?? ""),
  });
}

function account07(j) {
  return {
    entitlement: j.entitlement
      ? {
          announcement: j.entitlement.announcement,
          paidUntil: BigInt(j.entitlement.paid_until),
          next: j.entitlement.next ? { announcement: j.entitlement.next.announcement, from: BigInt(j.entitlement.next.from) } : undefined,
        }
      : undefined,
    creditSeq: BigInt(j.credit_seq),
    carry: BigInt(j.carry),
    zaps: (j.zaps ?? []).map((z) => ({ settledAt: BigInt(z.settled_at), seconds: BigInt(z.seconds) })),
    graceUsed: Object.fromEntries(Object.entries(j.grace_used ?? {}).map(([k, v]) => [k, BigInt(v)])),
    payments: (j.payments ?? []).map((r) => ({ hash: fixedHex(r.hash, 32), settledAt: BigInt(r.settled_at) })),
    orders: (j.orders ?? []).map((r) => ({ order: fixedHex(r.order, 16), settledAt: BigInt(r.settled_at) })),
  };
}

function account07Json(a) {
  const e = a.entitlement;
  return {
    entitlement: e ? { announcement: e.announcement, paid_until: dec(e.paidUntil), next: e.next ? { announcement: e.next.announcement, from: dec(e.next.from) } : null } : null,
    credit_seq: dec(a.creditSeq),
    carry: dec(a.carry),
    zaps: a.zaps.map((z) => ({ settled_at: dec(z.settledAt), seconds: dec(z.seconds) })),
    grace_used: Object.fromEntries(Object.entries(a.graceUsed).map(([k, v]) => [k, dec(v)])),
    payments: (a.payments ?? []).map((r) => ({ hash: toHex(r.hash), settled_at: dec(r.settledAt) })),
    // absent when none (go-sharenote's omitempty)
    ...((a.orders ?? []).length > 0 ? { orders: a.orders.map((r) => ({ order: toHex(r.order), settled_at: dec(r.settledAt) })) } : {}),
  };
}

/** A message holding only field n (an empty length-delimited value), 0: none — a case this reader may not know. */
const fieldBytes = (n) => (n === 0 ? new Uint8Array() : Uint8Array.of(...varint((n << 3) | 2), 0));
function varint(v) {
  const out = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return out;
}

const HELD_NAMES = { 0: "unspecified", 1: "version-superseded", 2: "over-cap", 3: "next-pending", 4: "unmappable", 5: "overpaid" };

/** The canonical submission of a decode case's `share` on `t` (the template's own version and time), null when none can be made. */
function shareSubmission07(t, share) {
  if (share === undefined || share === null) return null;
  try {
    const job = new snp07.Job(t, { algorithm: share.record.algorithm, identity: fixedHex(share.record.identity, 32), zbit: mustZ(share.record.zbit), binding: fromHex(share.record.binding) });
    const cb = job.coinbase(fromHex(share.extranonce));
    const hdr = job.header(job.merkleRoot(cb), t.version, share.nonce ?? 0, t.time);
    return toHex(snp07.submissionBytes(snp07.submission(job, share.group ?? "", cb, hdr)));
  } catch {
    return null;
  }
}

const SNP07_SECTIONS = {
  job(i) {
    const t = template07(i.template);
    const job = new snp07.Job(t, { algorithm: i.record.algorithm, identity: fixedHex(i.record.identity, 32), zbit: mustZ(i.record.zbit), binding: fromHex(i.record.binding) });
    const cb = job.coinbase(fromHex(i.extranonce));
    const mr = job.merkleRoot(cb);
    const hdr = job.header(mr, i.version | 0, i.nonce, i.time);
    const c = snp07.cleared(t, i.record.algorithm, hdr);
    const note = job.note(cb, hdr);
    const sub = snp07.submission(job, i.group, cb, hdr);
    return {
      zchain_hash: toHex(job.zchainHash),
      aux_root: toHex(job.auxRoot),
      commitment: toHex(job.commitment),
      coinbase: toHex(cb),
      merkle_root: toHex(mr),
      header: toHex(hdr),
      pow: toHex(c.pow),
      cleared: c.chains.map((x) => ({ chain: x.chain, block: toHex(x.block), height: num(x.height) })),
      note: toHex(note),
      note_valid: job.noteValid(note),
      submission: toHex(snp07.pb.BlockSubmission.encode(sub)),
    };
  },
  checks(i) {
    try {
      const v = snp07.check(template07(i.template), terms07(i.terms));
      return { check: null, error: null, version: v.id };
    } catch (e) {
      return { check: snp07.checkOf(e), error: snp07.errName(e), version: null };
    }
  },
  decode(i) {
    const s = new snp07.Stream(i.requested ?? []);
    return i.messages.map((m) => {
      let msg;
      try {
        msg = snp07.pb.Template.decode(fromHex(m));
      } catch (e) {
        if (e instanceof snp07.WireError) return { error: "wire", reopen: false, template: null, check: null, template_digest: null, submission: null };
        throw e;
      }
      let t;
      try {
        t = s.apply(msg);
      } catch (e) {
        return { error: snp07.errName(e), reopen: snp07.reopens(e), template: null, check: null, template_digest: null, submission: null };
      }
      // what protojson cannot show (P3R6-EXT-01): the CheckedTemplate digest and the submission bytes, so a decoder
      // that kept an unknown AuxCommit field in either fails here
      let digest = null;
      try {
        digest = toHex(snp07.templateDigestOf(t));
      } catch {
        digest = null;
      }
      const o = { error: null, reopen: false, template: template07Json(t), check: null, template_digest: digest, submission: shareSubmission07(t, i.share) };
      if (i.terms) {
        try {
          snp07.check(t, terms07(i.terms));
        } catch (e) {
          o.check = snp07.errName(e);
        }
      }
      return o;
    });
  },
  outputs(i) {
    const outs = i.outputs.map((o) => ({ value: BigInt(o.value), script: fromHex(o.script) }));
    try {
      snp07.checkOutputs(outs, { payout: fromHex(i.payout), fee: { ppm: i.fee.ppm, script: fromHex(i.fee.script) }, parent: i.parent, segwit: !!i.segwit, floor: BigInt(i.floor) });
      return { error: null };
    } catch (e) {
      return { error: snp07.errName(e) };
    }
  },
  fee_of: (i) => ({ fee: snp07.feeOf(BigInt(i.value), i.ppm).toString() }),
  tips(i) {
    const k = new snp07.TipTracker(i.parent, ALGORITHM);
    for (const e of i.events)
      k.apply(
        snp07.pb.ChainEvent.create({ chain: e.chain, kind: e.kind, height: BigInt(e.height), block: fromHex(e.block), prevBlock: fromHex(e.prev_block), header: fromHex(e.header) }),
        e.at * 1000,
      );
    return { mineable: i.ask.map((a) => k.mineable(a.chain, fixedHex(a.prev_block, 32))), reopen: k.needsReopen(i.at * 1000) };
  },
  negotiation(i) {
    switch (i.row) {
      case "omitted":
        return { reaction: snp07.omittedReaction({ code: i.code, reason: i.reason }) };
      case "state":
        return { reaction: snp07.stateName(i.value) };
      case "event-kind":
        return { reaction: snp07.eventKindReaction(i.value) };
      case "refusal":
        return { reaction: snp07.codeReaction(i.code) };
      case "chain":
        return { reaction: types.defaultChainRegistry().lookup(i.chain) ? "accept" : "ignore" };
      case "entitlement": // value: the AccountInfo field number set (0 none; 4 prepaid; 5 fee_only; another unknown)
        return { reaction: snp07.entitlementReaction(snp07.pb.AccountInfo.decode(fieldBytes(i.value))) };
      case "credit-source": // value: the CreditEntry field number set (2 zap, 3 manual, 4 adjustment; 0 none; another unknown)
        return { reaction: snp07.creditSourceReaction(snp07.pb.CreditEntry.decode(fieldBytes(i.value))) };
      case "held-reason":
        return { reaction: snp07.heldReasonReaction(i.value) };
      case "manual-reason":
        return { reaction: snp07.creditReasonReaction(i.reason, false) };
      case "adjustment-reason":
        return { reaction: snp07.creditReasonReaction(i.reason, true) };
      case "block-reason":
        return { reaction: snp07.blockReasonReaction(i.reason) };
      case "feature-list": // list: a signed WorkRequest.features
        return { reaction: snp07.parseFeatureList(i.list ?? []) };
      case "features":
        return { reaction: snp07.parseFeatures(i.code) };
    }
    throw new Error(`row ${i.row}`);
  },
  auth(i) {
    // the seen ids pre-recorded under the event's key (an event id commits to its pubkey)
    // a header (the authorization value as sent) is read with readAuthHeader: none read is no event (why header);
    // neither a header nor an event is no value at all (why header too)
    const ev = i.header ? snp07.readAuthHeader(i.header) : i.event ?? undefined;
    const replay = new snp07.ReplayGuard();
    for (const id of i.seen ?? []) replay.use(ev?.pubkey ?? "", id, i.now + snp07.REPLAY_MEMORY, i.now);
    const req = fromHex(i.request);
    const started = i.started_ms ? i.started_ms / 1000 : i.started;
    // the highest created_at accepted before the start: this event's key's, or another key's (highest_other)
    const highestBefore = i.highest ? (k) => (i.highest_other || k !== ev?.pubkey ? 0 : i.highest) : undefined;
    const r = snp07.verifyAuth({ endpointUrl: i.endpoint, started, replay, now: () => i.now, ...(highestBefore ? { highestBefore } : {}) }, ev, i.method, req);
    const o = { key: null, code: null, why: null, payload: snp07.payloadHash(req) };
    if ("key" in r) o.key = nullable(r.key);
    else [o.code, o.why] = [r.refusal.code, r.refusal.metadata.why ?? null];
    return o;
  },
  block_checks(i) {
    // step 1: the size, then the canonical bytes (P3F4-1)
    const s = snp07.readSubmission(fromHex(i.submission));
    if ("refusal" in s) return { code: s.refusal.code, signable: false, chains: [] };
    const r = snp07.checkBlock(template07(i.template), ALGORITHM, s.submission);
    return {
      code: r.refusal ? r.refusal.code : null,
      signable: r.refusal ? r.refusal.signable() : false,
      chains: r.check.chains.map((c) => ({ chain: c.chain, block: toHex(c.block), height: num(c.height), reason: nullable(c.reason) })),
    };
  },
  receipts(i) {
    const r = receipt07(i.receipt);
    const s = i.submitted;
    const sub = {
      receiptPubkey: fixedHex(s.receipt_pubkey ?? "", 32),
      submitter: fixedHex(s.submitter, 32),
      announcer: fixedHex(s.announcer ?? "", 32),
      group: s.group ?? "",
      templateId: fromHex(s.template_id),
      templateDigest: fixedHex(s.template_digest ?? "", 32),
      submissionDigest: fixedHex(s.submission_digest ?? "", 32),
      token: fromHex(s.token),
      blocks: (s.blocks ?? []).map((b) => ({ chain: b.chain, block: fixedHex(b.block, 32), height: BigInt(b.height ?? 0), reason: b.reason ?? "" })),
      refusal: s.refusal ?? "",
      sentAt: BigInt(s.sent_at ?? 0),
      answeredAt: BigInt(s.answered_at ?? 0),
    };
    const err = (f) => {
      try {
        f();
        return null;
      } catch (e) {
        return snp07.errName(e);
      }
    };
    const o = { canonical: null, digest: null, valid: err(() => snp07.verifyReceipt(r, versions07(i.versions))), names: err(() => snp07.receiptNames(r, sub)) };
    try {
      const enc = snp07.receiptBytes(r.body);
      [o.canonical, o.digest] = [toHex(enc), bytes.sha256Hex(enc)];
    } catch (e) {
      if (snp07.errName(e) !== "receipt-shape") throw e;
    }
    return o;
  },
  reports(i) {
    const versions = versions07(i.versions);
    // the reader's main-chain view: a block not listed is unknown
    const landed = new Map((i.chain_view ?? []).map((l) => [`${l.chain}/${l.block}`, l.landed === "yes" || l.landed === "no" ? l.landed : "unknown"]));
    const view = (chain, block) => landed.get(`${chain}/${toHex(block)}`) ?? "unknown";
    // the event as SNP-01 §Reading an event reads its JSON text
    const read = (ev) => {
      const r = nostr.readEvent(JSON.stringify(ev));
      if (!r.ok) throw new Error(`report event: ${r.error}`);
      return { id: "", sig: "", ...r.event };
    };
    const one = (ev) => {
      try {
        const r = snp07.verifyBlockReport(read(ev), versions);
        const o = {
          valid: true,
          why: null,
          claim_backed: true,
          claims: r.claims.map((c) => ({ chain: c.chain, block: toHex(c.block), claim: c.claim, state: stateName07(c.state), delivered: c.delivered, still_held: c.stillHeld, standing: snp07.standing(c, view), text: snp07.standingText(c, snp07.standing(c, view)) })),
          unknown_claims: r.unknown.map((c) => ({ chain: c.chain, block: toHex(c.block), claim: c.claim })),
          receipt_digest: toHex(r.receiptDigest),
          author_is_submitter: r.authorIsSubmitter,
          unknown_version: false,
        };
        return [o, r];
      } catch (e) {
        if (!(e instanceof snp07.ReportError)) throw e;
        return [{ valid: false, why: snp07.errName(e), claim_backed: !(e instanceof snp07.ReportClaimError), claims: null, unknown_claims: null, receipt_digest: null, author_is_submitter: null, unknown_version: snp07.isUnknownVersion(e) }, undefined];
      }
    };
    if (i.events === undefined || i.events === null) return one(i.event)[0];
    const reps = [];
    const valid = i.events.map((ev) => {
      const r = one(ev)[1];
      if (r) reps.push(r);
      return r !== undefined;
    });
    const j = snp07.judge(reps, view); // pure: the reports in any order, re-run whenever the view changes (P3F6-3)
    const an = fixedHex(i.against, 32);
    return {
      valid,
      blocks: j.map((b) => ({ announcer: toHex(b.announcer), chain: b.claim.chain, block: toHex(b.claim.block), claim: b.claim.claim, receipt_digest: toHex(b.receiptDigest), standing: b.standing, text: b.text })),
      against: snp07.against(j, an),
      handed_on: snp07.countStanding(j, an, "handed-on"),
      unconfirmed: snp07.countStanding(j, an, "unconfirmed"),
      unverified: snp07.countStanding(j, an, "unverified"),
      landed: snp07.countStanding(j, an, "landed"),
    };
  },
  order_fit(i) {
    const f = snp07.orderFit({
      now: BigInt(i.now),
      capSeconds: BigInt(i.cap_seconds),
      paidUntil: BigInt(i.paid_until),
      expected: BigInt(i.expected),
      priceMsat: BigInt(i.price_msat),
      minHours: BigInt(i.min_hours),
      msat: BigInt(i.msat),
      version: i.version ?? "",
      next: i.next ?? "",
      nextFrom: BigInt(i.next_from ?? 0),
    });
    return { kind: f.kind, paid: dec(f.paid), hours: dec(f.hours), renew_from: dec(f.renewFrom) };
  },
  credits(i) {
    const pairs = i.auto_acceptable ?? [];
    const book = {
      versions: i.versions.map((v) => ({ id: v.id, createdAt: BigInt(v.created_at), effectiveAt: BigInt(v.effective_at), hourly: v.hourly, priceMsat: BigInt(v.price_msat), minHours: BigInt(v.min_hours) })),
      autoAcceptable: (old, newer) => pairs.some((p) => p[0] === old && p[1] === newer),
    };
    let acc = account07(i.account);
    return i.steps.map((s) => {
      const p = s.payment;
      const r = snp07.credit(acc, { hash: fixedHex(p.hash, 32), msat: BigInt(p.msat), receivedMsat: BigInt(p.received_msat ?? 0), settledAt: BigInt(p.settled_at), version: p.version, ...(p.order ? { order: fixedHex(p.order, 16) } : {}) }, book, BigInt(s.now), BigInt(s.cap_seconds));
      acc = r.account;
      const h = r.held;
      return {
        credited: r.credited,
        seconds: dec(r.seconds),
        uncredited_msat: dec(r.uncreditedMsat),
        surplus: r.surplus,
        error: snp07.errName(r.error),
        held: h ? { reason: HELD_NAMES[h.reason], msat: dec(h.msat), superseded_by: h.supersededBy ? h.supersededBy.id : null, cap_seconds: dec(h.capSeconds), listed: h.listed, whole: h.whole } : null,
        excess: r.excess ? { reason: HELD_NAMES[r.excess.reason], msat: dec(r.excess.msat), listed: r.excess.listed } : null,
        account: account07Json(r.account),
      };
    });
  },
  adjust(i) {
    try {
      const b = snp07.verifyAdjustment(i.event, fromHex(i.body), i.announcer, i.operators ?? []);
      return { error: null, adjust_id: b.adjustId, credit_seq: num(b.creditSeq) };
    } catch (e) {
      return { error: snp07.errName(e), adjust_id: null, credit_seq: null };
    }
  },
  transfer_request(i) {
    try {
      const r = snp07.verifyTransferRequest(i.event, i.announcer, Number(i.now));
      return { error: null, from: r.from, to: r.to, id: r.id };
    } catch (e) {
      return { error: snp07.errName(e), from: null, to: null, id: null };
    }
  },
  adjust_check(i) {
    const order = (a, b) => i.order.indexOf(a) - i.order.indexOf(b);
    const body = body07(i.body);
    let canon = null;
    try {
      canon = toHex(snp07.adjustmentBytes(body));
    } catch (e) {
      if (snp07.errName(e) !== "adjust-body") throw e;
    }
    return { verdict: snp07.checkAdjustment(BigInt(i.held_credit_seq), prepaid07(i.entry), body, BigInt(i.now), order), body: canon };
  },
  fold(i) {
    const e = { announcement: i.held.announcement, paidUntil: BigInt(i.held.paid_until), next: i.held.next ? { announcement: i.held.next.announcement, from: BigInt(i.held.next.from) } : undefined };
    const f = snp07.fold(e, BigInt(i.now));
    return { is_fold: snp07.isFold(prepaid07(i.held), prepaid07(i.entry), BigInt(i.now)), folds_at_now: f !== e, announcement: f.announcement };
  },
  digest(i) {
    const d = new snp07.StateDigest();
    let removed;
    const entries = i.entries.map((e, k) => {
      const p = prepaid07(e.prepaid);
      const h = snp07.entryHash(fixedHex(e.key, 32), e.group, p);
      d.add(h);
      if (k === i.remove) removed = h;
      return { prepaid: toHex(snp07.pb.Prepaid.canonical(p)), hash: toHex(h) };
    });
    const full = toHex(d.bytes());
    d.remove(removed ?? new Uint8Array(32));
    return { entries, digest: full, after_remove: toHex(d.bytes()) };
  },
  zap(i) {
    const tags = snp07.accessZapTags(i.announcer, i.version, i.group, i.order ?? "", BigInt(i.msat), i.zap_relays ?? [], i.own_relays ?? []);
    try {
      const t = snp07.accessZapTarget(i.read ?? tags, i.announcer);
      return { tags, e: t.version, group: t.group, order: toHex(t.order), error: null };
    } catch (e) {
      return { tags, e: null, group: null, order: null, error: snp07.errName(e) };
    }
  },
  heartbeat(i) {
    const s = new snp07.Stream();
    return i.messages.map((m) => {
      let msg;
      try {
        msg = snp07.pb.Template.decode(fromHex(m));
      } catch (e) {
        if (e instanceof snp07.WireError) return { kind: null, error: "wire", reopen: false, template_id: null, heartbeat: null, canonical: null };
        throw e;
      }
      try {
        const r = s.read(msg);
        if (r.template) return { kind: "template", error: null, reopen: false, template_id: toHex(r.template.id), heartbeat: null, canonical: null };
        const h = r.heartbeat;
        return { kind: "heartbeat", error: null, reopen: false, template_id: null,
          heartbeat: { template_id: toHex(h.templateId), height: num(h.height), tip: toHex(h.tip), tip_age: h.tipAge }, canonical: toHex(snp07.appendHeartbeat(h)) };
      } catch (e) {
        return { kind: null, error: snp07.errName(e), reopen: snp07.reopens(e), template_id: null, heartbeat: null, canonical: null };
      }
    });
  },
  freshness(i) {
    const c = types.defaultChainRegistry().lookup(i.chain);
    const f = new snp07.Freshness({ ...c, targetInterval: i.interval }, i.opened);
    const o = { stale: [], unproven: [], clean: [], backoff: [] };
    for (const e of i.events) {
      if (e.full) f.template(BigInt(e.full.height), fixedHex(e.full.prev, 32), e.at);
      else if (e.heartbeat) f.heartbeat({ height: BigInt(e.heartbeat.height), tip: fixedHex(e.heartbeat.tip, 32), tipAge: e.heartbeat.tip_age }, e.at);
      else if (e.reopen) f.reopen(e.at);
      else if (e.ask) {
        o.stale.push(f.stale(e.at));
        o.unproven.push(f.unproven() !== null);
        o.clean.push(f.clean(e.at));
        o.backoff.push(f.reopenBackoff());
      }
    }
    return o;
  },
  late(i) {
    const l = new snp07.Lateness(i.parent);
    const o = { since: [], tip: [], overdue: [], stale: [], work: [] };
    for (const x of i.events) {
      const flaps = x.flaps ?? 0;
      if (x.event) {
        const e = x.event;
        l.event(snp07.pb.ChainEvent.create({ chain: e.chain, kind: e.kind, height: BigInt(e.height), block: fromHex(e.block), prevBlock: fromHex(e.prev_block), header: fromHex(e.header) }), flaps, x.at);
      } else if (x.full) l.template(fixedHex(x.full, 32), flaps, x.at);
      else if (x.resync) l.resync();
      else if (x.reopen) l.reopen();
      else if (x.ask) {
        const late = l.late();
        const w = l.work();
        o.since.push(late ? late.since : null);
        o.tip.push(late ? toHex(late.tip) : null);
        o.overdue.push(l.overdue(x.at));
        o.stale.push(l.stale(x.at));
        o.work.push(w ? { tip: toHex(w.tip), tip_prev: toHex(w.tipPrev), prev_block: toHex(w.prevBlock) } : null);
      }
    }
    return o;
  },
  status_receipts(i) {
    const r = status07(i.receipt);
    const st = { chain: i.state.chain, block: fromHex(i.state.block), height: BigInt(i.state.height), state: i.state.state, reason: i.state.reason };
    const a = i.asked;
    const asked = { submitter: fixedHex(a.submitter, 32), announcer: fixedHex(a.announcer, 32), group: a.group, sentAt: BigInt(a.sent_at), answeredAt: BigInt(a.answered_at) };
    const o = { canonical: null, digest: null, valid: errOf(() => snp07.verifyStatus(r, versions07(i.versions))), names: errOf(() => snp07.statusNames(r, st, asked)) };
    try {
      const enc = snp07.statusBytes(r.body);
      [o.canonical, o.digest] = [toHex(enc), bytes.sha256Hex(enc)];
    } catch (e) {
      if (snp07.errName(e) !== "receipt-shape") throw e;
    }
    return o;
  },
  payment_receipts(i) {
    const j = i.receipt;
    const r = snp07.pb.PaymentReceipt.create({
      body: withUnknown(snp07.pb.PaymentBody.create({
        receiptPubkey: fromHex(j.receipt_pubkey), announcer: fromHex(j.announcer), group: j.group, key: fromHex(j.key), orderId: fromHex(j.order_id),
        paymentHash: fromHex(j.payment_hash), announcement: j.announcement, msat: BigInt(j.msat), receivedMsat: BigInt(j.received_msat),
        settledAt: BigInt(j.settled_at), seconds: BigInt(j.seconds), heldMsat: BigInt(j.held_msat), heldReason: j.held_reason,
        overpaidMsat: BigInt(j.overpaid_msat), surplus: j.surplus, paidUntil: BigInt(j.paid_until), bookedAt: BigInt(j.booked_at),
      }), j.unknown),
      sig: fromHex(j.sig),
      tag: j.tag ?? "",
    });
    const od = i.order;
    const order = { key: fixedHex(od.key, 32), announcer: fixedHex(od.announcer, 32), group: od.group, orderId: fixedHex(od.order_id, 16),
      invoices: od.invoices.map((v) => ({ paymentHash: fixedHex(v.payment_hash, 32), announcement: v.announcement, msat: BigInt(v.msat) })) };
    const o = { canonical: null, digest: null, valid: errOf(() => snp07.verifyPayment(r, versions07(i.versions))), names: errOf(() => snp07.paymentNames(r, order)) };
    try {
      const enc = snp07.paymentBytes(r.body);
      [o.canonical, o.digest] = [toHex(enc), bytes.sha256Hex(enc)];
    } catch (e) {
      if (snp07.errName(e) !== "receipt-shape") throw e;
    }
    return o;
  },
  can_move(i) {
    return { allowed: snp07.canMove(i.from, i.to) };
  },
  proven(i) {
    return proven07(snp07.proven(i.verdicts.map((v) => ({ state: v.state, reason: v.reason, at: BigInt(v.at) }))));
  },
  block_rows(i) {
    const j = i.row;
    const row = {
      chain: j.chain, block: fixedHex(j.block, 32), height: BigInt(j.height), announcer: fixedHex(j.announcer, 32), group: j.group,
      submitter: fixedHex(j.submitter, 32), submissionDigest: fixedHex(j.submission_digest, 32),
      receipts: (j.receipts ?? []).map((x) => ({ submit: x.submit ? receipt07(x.submit) : undefined, status: x.status ? status07(x.status) : undefined })),
      claimSigned: j.claim_signed, claimState: j.claim_state, claimReason: j.claim_reason,
    };
    try {
      return { error: null, index: null, proven: proven07(snp07.verifyBlockRow(row, versions07(i.versions), BigInt(i.exported_at))) };
    } catch (e) {
      if (!(e instanceof snp07.RowError)) return { error: snp07.errName(e), index: null, proven: null };
      return { error: snp07.errName(e), index: e.index, proven: e.index < 0 ? proven07(e.proven) : null };
    }
  },
  jcs(i) {
    let c;
    try {
      c = snp07.jcs(i.json);
    } catch (e) {
      const code = snp07.errName(e);
      return { canonical: null, digest: null, error: code === "other" ? "jcs-json" : code };
    }
    return { canonical: c, digest: bytes.sha256Hex(bytes.utf8ToBytes(i.tag + c)), error: null };
  },
  refusals(i) {
    const md = i.metadata ?? {};
    const r = new snp07.Refusal(i.code, "x", { ...md });
    const back = snp07.parseRefusal(r.statusBytes());
    if (!back) throw new Error("refusal did not round-trip");
    const o = { class: snp07.classOf(i.code, md), grpc: r.grpcCode(), downgrade: snp07.downgrade(i.code, i.features ?? []), round_trip: back.code === i.code };
    if (i.method) {
      // own: SubmitBlock's own check's refusal code ("" none), when given
      const re = i.own !== undefined && i.own !== null ? snp07.submitReactionOf(i.code, md, i.own) : snp07.reactionOf(i.method, i.code, md);
      o.reaction = { class: re.class, resubmit: re.resubmit, retry_after: num(re.retryAfter) };
    }
    return o;
  },
};

function errOf(f) {
  try {
    f();
    return null;
  } catch (e) {
    return snp07.errName(e);
  }
}

function snp07File(v) {
  const out = {};
  for (const [s, f] of Object.entries(SNP07_SECTIONS)) out[s] = v[s].map((c) => ({ case: c.case, outcome: f(c.input) }));
  return out;
}

// ------------------------------------------------------------------------------------------------ snp08

function snp08File(v) {
  return {
    steps: runRig(v.rig, v.steps),
    ask_edges: list((v.ask_edges ?? []).map((c) => ({ case: c.case, valid: snp08.parseAsk(c.rumor).ok }))),
    report_requests: list((v.report_requests ?? []).map((c) => ({ case: c.case, answer: requestAnswer(c.rumor, c.now) }))),
    reports: list((v.reports ?? []).map((c) => ({ case: c.case, valid: snp08.parseReport(c.rumor, "owner").ok }))),
    queue_bounds: list((v.queue_bounds ?? []).map((c) => ({ case: c.case, steps: runRig(c.rig, c.steps) }))),
    ahead_bounds: (v.ahead_bounds ?? []).map((c) => ({ case: c.case, steps: runRig(c.rig, c.steps) })),
  };
}

// ------------------------------------------------------------------------------------------------ snp09

function priceOut(l) {
  const s = l.service;
  return {
    valid: true,
    prices: l.prices.map((p) => [p.g, snp01.formatZBit(p.z)]),
    epoch: s.epoch,
    until: s.until,
    period: s.period,
    max: s.max,
    size: snp09.sizeOf(s),
    keyed: !!s.keyed,
    session: s.session ?? 0,
  };
}

function mustPrice(header) {
  const r = snp09.parsePriceHeader(header);
  if (!r.ok) throw new Error(`price header: ${r.reason}`);
  return r.value;
}

/** One call's answer: status, Sharenote-Error and the check that answered. */
async function payOutcome(prices, origin, epoch, notes, spent) {
  const epochs = epoch > 0 ? [epoch, epoch - 1] : [epoch];
  const a = await snp09.answerCall({ prices, origin, epochs, spent, notes, now: 1731000000 });
  return { status: a.status, error: a.error ?? null, check: a.payment && !a.payment.ok ? a.payment.check : null };
}

/** One step on an epoch clock: a recovery from h gives {ok}, a window at now {advertised} (null when refused); each also gives the highest epoch issued. */
function epochStep(clock, st) {
  let r;
  if (st.recover !== undefined) {
    try {
      clock.lost(st.recover);
      r = { ok: true };
    } catch (e) {
      if (!(e instanceof snp09.EpochRangeError)) throw e;
      r = { ok: false };
    }
  } else {
    try {
      const { epoch, until } = clock.advertised(st.now);
      r = { advertised: { epoch, until, accepting: clock.accepted(st.now).length > 0 } };
    } catch (e) {
      if (!(e instanceof snp09.EpochRangeError)) throw e;
      r = { advertised: null };
    }
  }
  return { ...r, highest: clock.highestIssued };
}

/** A schedule edge: the until of an epoch, or what a fresh clock advertises at now (after a recovery). */
function scheduleEdge(c) {
  const valid = snp09.validSchedule(c.e0, c.period);
  if (c.epoch !== undefined) {
    let until = null;
    if (valid) {
      try {
        until = new snp09.EpochClock({ e0: c.e0, period: c.period }).until(c.epoch);
      } catch (e) {
        if (!(e instanceof snp09.EpochRangeError)) throw e;
      }
    }
    return { case: c.case, valid, until };
  }
  let advertised = null;
  if (valid) {
    const clock = new snp09.EpochClock({ e0: c.e0, period: c.period });
    if (c.recover === undefined || epochStep(clock, { recover: c.recover }).ok) advertised = epochStep(clock, { now: c.now }).advertised;
  }
  return { case: c.case, valid, advertised };
}

/** A service past its last epoch: calls in order on one clock and spent-set; no epoch to advertise gives prices null, so 503. */
async function noPrice(np, origin) {
  const clock = new snp09.EpochClock({ e0: np.e0, period: np.period });
  const spent = new snp09.MemorySpentSet();
  const calls = [];
  for (const c of np.calls) {
    let prices = null;
    let epochs = [];
    try {
      const { epoch, until } = clock.advertised(c.now);
      epochs = clock.accepted(c.now);
      prices = { prices: [{ g: np.price.g, z: mustZ(np.price.z) }], service: { epoch, until, period: np.period, max: np.price.max } };
    } catch (e) {
      if (!(e instanceof snp09.EpochRangeError)) throw e;
    }
    const a = await snp09.answerCall({ prices, origin, epochs, spent, notes: c.notes, now: c.now });
    calls.push({ case: c.case, status: a.status, price_header: a.status === 402 ? snp09.formatPriceHeader(prices) : null });
  }
  return { status: snp09.NO_PRICE_STATUS, mcp: snp09.mcpNoPriceError(), calls: list(calls) };
}

async function snp09File(v) {
  const l = mustPrice(v.price_header);
  const price = { ...priceOut(l), header: snp09.formatPriceHeader(l) };
  const edges = (v.price_edges ?? []).map((c) => ({ case: c.case, valid: snp09.parsePriceHeader(c.header).ok }));
  const spent = new snp09.MemorySpentSet();
  const payments = [];
  for (const c of v.payments) {
    const prices = { prices: l.prices, service: { ...l.service, size: c.size, epoch: c.now_epoch } };
    payments.push({ case: c.case, ...(await payOutcome(prices, v.origin, c.now_epoch, c.notes, spent)) });
  }
  const keyedPrices = v.keyed ? mustPrice(v.keyed.price_header) : null;
  const keyedSpent = new snp09.MemorySpentSet();
  const keyed = [];
  for (const c of v.keyed?.calls ?? []) {
    const call = { ...(c.auth !== "" ? { auth: c.auth } : {}), requestTarget: c.target, method: c.method, now: c.now, ...(c.body !== null ? { body: fromHex(c.body) } : {}) };
    const a = await snp09.answerCall({ prices: keyedPrices, origin: v.origin, epochs: [7, 6], spent: keyedSpent, notes: c.notes, now: c.now, call });
    keyed.push({ case: c.case, status: a.status, error: a.error ?? null, check: a.payment && !a.payment.ok ? a.payment.check : null });
  }
  const sessionPrices = v.sessions ? mustPrice(v.sessions.price_header) : null;
  const sessionSpent = new snp09.MemorySpentSet();
  const live = new Map();
  const store = {
    issue: (expiresAt) => {
      const t = `t${live.size}`;
      live.set(t, expiresAt);
      return t;
    },
    valid: (token, now) => (live.get(token) ?? -1) > now,
  };
  const issued = [];
  const sessions = [];
  for (const c of v.sessions?.calls ?? []) {
    const token = c.token_from !== null ? issued[c.token_from] : (c.token ?? undefined);
    const a = await snp09.answerCall({ prices: sessionPrices, origin: v.origin, epochs: [7, 6], spent: sessionSpent, sessions: store, notes: c.notes, now: c.now, ...(token !== undefined ? { session: token } : {}) });
    const session = a.status === 200 ? a.session : undefined;
    issued.push(session);
    sessions.push({ case: c.case, status: a.status, error: a.error ?? null, issued: session !== undefined, covered: a.status === 200 && a.payment === undefined });
  }
  return {
    price,
    price_edges: edges,
    keyed: list(keyed),
    sessions: list(sessions),
    schedule_edges: (v.schedule_edges ?? []).map(scheduleEdge),
    binding: toHex(snp09.paymentBinding(v.binding.origin, v.binding.epoch)),
    origin: snp09.serializeOrigin(`${v.origin}/v1/call?x=1`),
    payments: list(payments),
    no_price: await noPrice(v.no_price, v.origin),
    mcp_errors: (v.mcp_errors ?? []).map((c) => ({ case: c.case, ...mcpErrorOut(c.json) })),
  };
}

/** A JSON-RPC error read from its text as a client does: no_price, or the usable price as a header and its data.error. */
function mcpErrorOut(json) {
  const r = snp09.parseMcpPaymentError(json);
  return { no_price: snp09.isMcpNoPriceError(json), price_header: r ? snp09.formatPriceHeader(r.prices) : null, error: r?.error ?? null };
}

// ------------------------------------------------------------------------------------------------ extra.json

async function extraCase(c) {
  switch (c.kind) {
    case "record": {
      const r = verdict(fromHex(c.hex));
      return { verdict: r.verdict, check: r.check };
    }
    case "note_event":
      return eventVerdict(c.event);
    case "readback":
      try {
        return { zbit: snp01.formatZBit(snp01.zbitOfTarget(BigInt(`0x${c.target}`))) };
      } catch {
        return { zbit: null };
      }
    case "origin":
      try {
        return { origin: snp09.serializeOrigin(c.url) };
      } catch {
        return { origin: null };
      }
    case "price": {
      const r = snp09.parsePriceHeader(c.header);
      if (!r.ok) return { valid: false };
      return { ...priceOut(r.value), header: snp09.formatPriceHeader(r.value), mcp: snp09.mcpPaymentError("https://api.example", r.value).data.prices };
    }
    case "provider":
      return { valid: snp03.parseProvider(c.event, REG).ok };
    case "nsp":
      return nspOut(c.event);
    case "pay":
      return { valid: snp03.parsePay(c.event).ok };
    case "withdrawal":
      return withdrawalOut(c.announcement, c.deletions, c.now);
    case "deletion": {
      const w = snp03.parseWithdrawal(c.event);
      return w.ok ? { valid: true, addresses: [...w.value.addresses] } : { valid: false, addresses: null };
    }
    case "counts_for_reward":
      return { counts: snp04.countsForReward(c.closes === null ? {} : { closes: c.closes }, c.first_seen, c.published) };
    case "delivery": {
      const ledger = new snp06.DeliveryLedger(REG); // one checker per order, one received store for all
      const orders = c.orders.map(mustOrder);
      return { checks: c.deliveries.map((d) => deliveryCheck(ledger.receive(String(d.order), orders[d.order], [d.record])[0])) };
    }
    case "order_decision": {
      const p = snp03.parseProvider(c.announcement, REG);
      if (!p.ok) throw new Error(`invalid announcement: ${p.reason}`);
      const cfg = { pubkey: c.announcement.pubkey, services: new Map([[p.value.d, snp06.termsOf(p.value)]]), quoteTtl: 1 };
      return decisionOut(snp06.decide(cfg, false, c.rumor, c.now, 0));
    }
    case "order_quote":
      return quoteOut(
        snp06.checkQuote({
          quote: c.quote,
          order: mustOrder(c.order),
          orderId: nostr.eventId(c.order),
          terms: termsOf(c.announcement),
          now: c.now,
          margin: c.margin,
          paidBefore: c.paid_before,
          maxMsat: maxMsatOf(c.max_msat),
        }),
      );
    case "order_status":
      return { valid: snp06.parseStatus(c.rumor) !== undefined };
    case "status":
      return { valid: snp08.parseStatus(c.rumor) !== undefined };
    case "report_request":
      return { valid: snp08.parseReportRequest(c.rumor) !== undefined };
    case "rig":
      return { steps: runRig(c.rig, c.steps) };
    case "offer":
      return { valid: snp04.validateOffer(c.event, REG).ok };
    case "ask":
      return { valid: snp08.parseAsk(c.rumor).ok };
    case "report":
      return { valid: snp08.parseReport(c.rumor, "owner").ok };
    case "receipt": {
      const o = snp04.validateOffer(c.offer, REG);
      return { malformed: !o.ok || !snp05.parseReceipt(c.receipt, o.offer).ok };
    }
    case "caller_proof": {
      const records = [];
      for (const h of c.notes) {
        if (!bytes.isLowerHex(h)) return { ok: false };
        records.push(fromHex(h));
      }
      const ok = snp09.verifyCallerProof({
        ...(c.auth !== "" ? { auth: c.auth } : {}),
        origin: c.origin,
        requestTarget: c.target,
        method: c.method,
        ...(c.body !== null && c.body !== undefined ? { body: fromHex(c.body) } : {}),
        records,
        now: c.now,
        registry: REG,
      });
      return { ok };
    }
    case "block_zbit": {
      const m = snp07.maxZBitForBits(c.bits);
      const cl = snp07.clampZBit(mustZ(c.zbit), c.bits);
      return { max: m ? snp01.formatZBit(m) : null, clamped: cl ? snp01.formatZBit(cl) : null };
    }
    case "versions":
      return versionsOut(c.address, c.events);
    case "time_roll":
      return { in_range: snp07.inRollingRange(c.template_time, c.time) };
    case "epochs": {
      if (!snp09.validSchedule(c.e0, c.period)) return { valid: false, steps: [] };
      const clock = new snp09.EpochClock({ e0: c.e0, period: c.period });
      return { valid: true, steps: c.steps.map((st) => epochStep(clock, st)) };
    }
    case "mcp_error":
      return mcpErrorOut(c.json);
    case "unpaid": {
      const l = mustPrice(c.price_header);
      const r = await payOutcome(l, c.origin, l.service.epoch, [], new snp09.MemorySpentSet());
      return { status: r.status, error: r.error };
    }
  }
  throw new Error(`unknown kind ${c.kind}`);
}

async function extraFile(v) {
  const out = [];
  for (const c of v.cases) {
    let r;
    try {
      r = await extraCase(c);
    } catch (e) {
      throw new Error(`${c.case}: ${e.message}`);
    }
    out.push({ ...r, case: c.case, kind: c.kind });
  }
  return { cases: list(out) };
}

// ------------------------------------------------------------------------------------------------ main

const FILES = {
  snp01: snp01File,
  "snp02-merged": snp02File,
  snp03: snp03File,
  snp04: snp04File,
  snp05: snp05File,
  snp06: snp06File,
  snp07: snp07File,
  snp08: snp08File,
  snp09: snp09File,
  types: typesFile,
  descriptors: descriptorsFile,
  extra: extraFile,
};

/** The outcomes of one file, dispatched on its base name. */
export async function run(path) {
  const name = basename(path, ".json");
  const text = readFileSync(path, "utf8");
  const v = JSON.parse(text);
  // a file of cases with expectations (the P3 layout), whatever its name: snps may ship it as snpNN.json
  if (isP3(v)) return p3File(v, text);
  const f = FILES[name];
  if (!f) throw new Error(`no outcomes defined for ${basename(path)}`);
  return f(v);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) {
    console.error("usage: vectors-cli.mjs <vector file>");
    process.exit(2);
  }
  try {
    process.stdout.write(canonical(await run(process.argv[2])));
  } catch (e) {
    console.error(`vectors-cli: ${e.message}`);
    process.exit(1);
  }
}
