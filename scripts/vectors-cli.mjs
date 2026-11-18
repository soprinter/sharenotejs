#!/usr/bin/env node
// Runs this SDK over one SNP vector file (or the parity harness's extra.json) and prints the canonical JSON of what
// it computes, for the cross-SDK parity check (go-sharenote scripts/parity; see its README for each file's output).
// Every outcome is computed with the package's public API, from the built package (npm run build); no expected value
// of a vector file is read.
//
//   node scripts/vectors-cli.mjs /abs/path/to/snp01.json
import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { bytes, nostr, snp01, snp02, snp03, snp04, snp05, snp06, snp07, snp08, snp09 } from "../dist/index.js";
import { isP3, p3File } from "./vectors-cli-p3.mjs";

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
    d: x.d,
    pay: x.pay.map((d) => [d.method, d.destination]),
    min: x.min ? [x.min.amount.toString(), x.min.unit] : null,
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
    pay_lightning: payOut(v.pay_lightning),
    withdrawal: v.withdrawal.map((c) => ({ case: c.case, ...withdrawalOut(c.announcement, c.deletions, c.now) })),
    expiration_edges: v.expiration_edges.map((c) => ({ case: c.case, valid: announcementValid(c.announcement) })),
    provider_url: (v.provider_url ?? []).map((c) => ({ case: c.case, valid: announcementValid(c.announcement) })),
    tag_edges: list((v.tag_edges ?? []).map((c) => ({ case: c.case, valid: announcementValid(c.announcement) }))),
    versions: (v.versions ?? []).map((c) => ({ case: c.case, ...versionsOut(c.address, c.events) })),
    min_payments: (v.min_payments ?? []).map((c) => ({ case: c.case, due: minDueOut(c.announcement, c.payment) })),
  };
}

/** The newest version at the address (its id, null when none) and whether the address has a valid announcement. */
function versionsOut(addr, events) {
  return { newest: snp03.newestVersion(events, addr)?.id ?? null, valid: snp03.currentAnnouncement(events, addr, REG)?.ok ?? false };
}

function minDueOut(announcement, [amount, unit]) {
  const p = snp03.parsePay(announcement);
  if (!p.ok) throw new Error(`pay announcement: ${p.reason}`);
  return snp03.minDue(p.value, BigInt(amount), unit);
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

export function quoteOut(r) {
  return { pay: r.pay, reason: r.pay ? null : r.reason };
}

export async function providerStep(book, i) {
  switch (i.kind) {
    case "order":
      return book.receive(i.rumor, i.now, () => BigInt(i.amount));
    case "paid":
      return book.paid(i.order, i.settled_at, i.now);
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

/** The vector's template, hex as bytes. */
function template(j) {
  return {
    id: j.id,
    announcement: j.announcement,
    height: BigInt(j.height),
    version: j.version,
    prevBlock: fromHex(j.prev_block),
    time: j.time,
    bits: j.bits,
    versionMask: j.version_mask,
    clean: j.clean,
    coinbaseHead: fromHex(j.coinbase_head),
    coinbaseMiddle: fromHex(j.coinbase_middle),
    coinbaseTail: fromHex(j.coinbase_tail),
    extranonceSize: j.extranonce_size,
    coinbaseBranch: j.coinbase_branch.map(fromHex),
    treeSize: j.tree_size,
    merkleNonce: j.merkle_nonce,
    slot: j.slot,
    auxBranch: j.aux_branch.map(fromHex),
  };
}

function snp07File(v) {
  // the tip as ChainEvents gives it (display order); the version the client accepted, with the vector's fee
  const ctx = { payoutScript: fromHex(v.payout_script), accepted: { id: v.accepted_announcement, fee: v.announcement_fee_ppm }, tip: v.tip };
  const check = (j, c = ctx) => snp07.checkTemplate(template(j), c)?.check ?? null;
  const dropped = v.dropped.map((d) => ({ case: d.case, check: check(d.template) }));
  const versions = (v.versions ?? []).map((c) => ({ case: c.case, check: check(c.template, { ...ctx, accepted: { id: c.accepted, fee: c.fee_ppm } }) }));
  const t = template(v.template);
  const j = v.job;
  const job = snp07.buildJob(t, { algorithm: j.algorithm, identity: fromHex(j.identity), zbit: mustZ(j.zbit), binding: fromHex(j.binding) }, fromHex(j.extranonce));
  const nonce = bytes.readU32le(fromHex(j.header), 76); // the miner's input
  const header = job.header(nonce);
  const note = job.note(header);
  const n = verdict(note);
  return {
    template: { check: check(v.template) },
    dropped: list(dropped),
    versions,
    job: {
      zchain_hash: toHex(job.zchainHash),
      aux_root: toHex(job.auxRoot),
      commitment: toHex(job.commitment),
      coinbase: toHex(job.coinbase),
      merkle_root: toHex(job.merkleRoot),
      header: toHex(header),
      note: toHex(note),
      verdict: n.verdict,
      H: n.H,
      is_block: n.H !== null && snp07.isBlock(fromHex(n.H), t.bits),
      share_target: hex64(job.shareTarget()),
    },
    nsp: nspOutcomes(v.nsp?.templates ?? {}, v.nsp?.submissions ?? []),
    share_targets: list(
      (v.share_targets ?? []).map((c) => ({
        case: c.case,
        share_target: hex64(snp07.shareTarget(mustZ(c.zbit), c.bits)),
        block_target: hex64(snp07.bitsToTarget(c.bits)),
      })),
    ),
    headers: list(
      (v.headers ?? []).map((c) => {
        const o = snp07.classifyHeader(fromHex(c.H), mustZ(c.zbit), c.bits);
        return { case: c.case, share: o.share, block: o.block, submit: o.submit };
      }),
    ),
  };
}

/**
 * One NSP answering the submissions in order: a record that is not a merged one is INVALID_ARGUMENT; a block it
 * already submitted answers its earlier result (earlier), whatever its template; an unserved template is NOT_FOUND;
 * checkSubmission's refusals are INVALID_ARGUMENT; else submit.
 */
function nspOutcomes(templates, submissions) {
  const submitted = new Set();
  return submissions.map((c) => {
    const rec = fromHex(c.record);
    const out = { case: c.case, answer: "INVALID_ARGUMENT", block: null, share: null };
    const p = snp07.parseBlock(rec);
    if (!p.ok) return out;
    if (submitted.has(p.block.id)) return { ...out, answer: "earlier", block: p.block.id, share: p.block.share };
    if (!Object.hasOwn(templates, c.template_id) || !c.served.includes(c.template_id)) return { ...out, answer: "NOT_FOUND" };
    const r = snp07.checkSubmission(template(templates[c.template_id]), rec);
    if (!r.ok) return out;
    submitted.add(r.block.id);
    return { ...out, answer: "submit", block: r.block.id, share: r.block.share };
  });
}

// ------------------------------------------------------------------------------------------------ snp08

function statusOut(s) {
  const m = { d: s.d, e: s.e, state: s.state };
  if (s.g !== undefined) m.g = s.g;
  if (s.z !== undefined) m.z = s.z;
  if (s.queue !== undefined) m.queue = s.queue;
  if (s.progress !== undefined) m.progress = [s.progress.notes, snp01.formatZBit(s.progress.zbit)];
  if (s.rate !== undefined) m.rate = s.rate.toString();
  if (s.reason !== undefined) m.reason = s.reason;
  return m;
}

function runRig(cfg, steps) {
  // an absent (null) max_queue is no bound
  const rig = new snp08.Rig({ owners: cfg.owners, algorithms: cfg.algorithms, defaultZ: cfg.default_z, ...(cfg.max_queue != null ? { maxQueue: cfg.max_queue } : {}), ...(cfg.max_ahead != null ? { maxAhead: cfg.max_ahead } : {}) });
  return list(
    steps.map((s) => {
      const i = s.input;
      let got;
      if (i.kind === "ask") got = rig.ask(i.rumor, i.now);
      else if (i.kind === "tick") got = rig.tick(i.now);
      else if (i.kind === "mined") got = rig.mined(BigInt(i.weight), i.now);
      else if (i.kind === "stop") got = rig.stop(i.owner, i.d, i.now);
      else if (i.kind === "forget") {
        rig.forget(i.now);
        got = [];
      } else if (i.kind === "progress") {
        const st = rig.progressStatus();
        got = st ? [st] : [];
      } else throw new Error(`${s.case}: input kind ${i.kind}`);
      return { case: s.case, statuses: got.map(statusOut) };
    }),
  );
}

/** A report request as a rig receives it at now: valid (answered), invalid or expired (both dropped). */
function requestAnswer(r, now) {
  const q = snp08.parseReportRequest(r);
  return q === undefined ? "invalid" : q.expiration <= now ? "expired" : "valid";
}

function snp08File(v) {
  return {
    steps: runRig(v.rig, v.steps),
    ask_edges: list((v.ask_edges ?? []).map((c) => ({ case: c.case, valid: snp08.parseAsk(c.rumor).ok }))),
    report_requests: list((v.report_requests ?? []).map((c) => ({ case: c.case, answer: requestAnswer(c.rumor, c.now) }))),
    reports: list((v.reports ?? []).map((c) => ({ case: c.case, valid: snp08.parseReport(c.rumor) !== undefined }))),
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
      return { valid: snp08.parseReport(c.rumor) !== undefined };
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
    case "min_due":
      return { due: minDueOut(c.announcement, c.payment) };
    case "submissions":
      return { submissions: nspOutcomes(c.templates, c.submissions) };
    case "time_roll":
      return { in_range: snp07.inRollingRange({ time: c.template_time }, c.time) };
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
  extra: extraFile,
};

/** The outcomes of one file, dispatched on its base name. */
export async function run(path) {
  const name = basename(path, ".json");
  const v = JSON.parse(readFileSync(path, "utf8"));
  // a file of cases with expectations (the P3 layout), whatever its name: snps may ship it as snpNN.json
  if (isP3(v)) return p3File(v);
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
