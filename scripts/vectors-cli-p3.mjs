// The P3 vector files (go-sharenote testdata/vectors-p3: snp03-nsp, snp04-pricing, snp05-zaps, snp06-zap,
// snp08-reports, snp08-asks — the SNP-08 kinds in vectors-cli-snp08.mjs; snps may
// ship them as snpNN.json): {"snp", "about", "cases": [{"case", "kind", …inputs, "expect"}]}. The outcome is
// {"cases": [{"case", "kind", …outcome}]} in input order, each outcome holding exactly the keys of its expect; no
// expected value is read. See go-sharenote scripts/parity/README.md, "The P3 files".
import { bytes, nostr, snp01, snp03, snp04, snp05, snp06 } from "../dist/index.js";
import { snp08P3Outcome } from "./vectors-cli-snp08.mjs";
import { answer, customerStep, decisionOut, deliveryCheck, maxMsatOf, mergedOut, message, mustOrder, mustStatus, partsOut, providerStep, quoteOut, termsOf } from "./vectors-cli.mjs";

const { fromHex } = bytes;
const REG = undefined; // each SDK call's default registry: every algorithm this SDK knows

/**
 * The text of each case's `receipt` member, by case index (undefined where a case has none), as the file writes it:
 * the reference reads a `zap_receipt` from its JSON text (P3R12-ATT-03), never from what JSON.parse made of it. Of a
 * key written twice the last counts, as JSON.parse and the reference's decoder do.
 */
export function receiptTexts(text) {
  let i = 0;
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) i++;
  };
  const str = () => {
    const s = i++;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    i++;
    return JSON.parse(text.slice(s, i));
  };
  // one JSON value (the file already parsed as JSON): its span, an object's members, an array's items
  const value = () => {
    ws();
    const s = i;
    if (text[i] === '"') {
      str();
      return { s, e: i };
    }
    if (text[i] === "{" || text[i] === "[") {
      const obj = text[i++] === "{";
      const members = new Map();
      const items = [];
      ws();
      if (text[i] === (obj ? "}" : "]")) return i++, { s, e: i, members, items };
      for (;;) {
        ws();
        if (obj) {
          const k = str();
          ws();
          i++; // ':'
          members.set(k, value());
        } else items.push(value());
        ws();
        if (text[i++] !== ",") return { s, e: i, members, items };
      }
    }
    while (i < text.length && !",]} \t\n\r".includes(text[i])) i++;
    return { s, e: i };
  };
  const cases = value().members?.get("cases")?.items ?? [];
  return cases.map((c) => {
    const r = c.members?.get("receipt");
    return r === undefined ? undefined : text.slice(r.s, r.e);
  });
}

/** Whether a parsed vector file is in the P3 layout: cases with a kind and an expectation on the first. */
export function isP3(v) {
  const c = v && Array.isArray(v.cases) ? v.cases[0] : undefined;
  return Boolean(c && typeof c.kind === "string" && c.kind !== "" && c.expect !== undefined && c.expect !== null);
}

const LONE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** The value as the reference decoder reads JSON: a lone surrogate escape is U+FFFD. */
function wellFormed(v) {
  if (typeof v === "string") return v.replace(LONE, "�");
  if (Array.isArray(v)) return v.map(wellFormed);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [wellFormed(k), wellFormed(x)]));
  return v;
}

/** An event as the reference reads one: absent fields at their zero value. */
function ev(e) {
  if (e === null || e === undefined) return e;
  return { id: "", pubkey: "", created_at: 0, kind: 0, tags: [], content: "", sig: "", ...e };
}

/** A harness input number (what an LNURL server or a decoded invoice said): a canonical decimal, else the file fails. */
function harnessDecimal(name, s) {
  if (typeof s !== "string" || !/^(?:0|[1-9][0-9]*)$/.test(s)) throw new Error(`${name}: not a canonical decimal: ${JSON.stringify(s)}`);
  return BigInt(s);
}

/** A plan's server bound (N2SF-1/4): a canonical decimal of any length, or absent (`undefined`). */
const sendable = (name, s) => (s === undefined || s === "" ? undefined : harnessDecimal(name, s));

const big = (s) => {
  if (s === undefined || s === null || s === "") return 0n;
  if (!/^-?[0-9]+$/.test(s)) throw new Error(`not a decimal: ${JSON.stringify(s)}`);
  return BigInt(s);
};

/** A judge_payouts / judge_ln_payouts case's zaps (P3F6-4), in the order the file lists them (the judgement ignores it). */
function payoutZaps(c) {
  // P3F7-4, P3F8-2: each payment with its zap receipt — id, signer, created_at, its bolt11's payment hash — which
  // places it in the judging order.
  return (c.zaps ?? []).map((z) => ({
    zap: payoutZap(z),
    paymentHash: z.payment_hash ?? "",
    receiptId: z.receipt_id ?? "",
    receiptPubkey: z.receipt_pubkey ?? "",
    receiptCreatedAt: z.receipt_created_at ?? 0,
  }));
}

/** A zaps[] or sent[] entry's zap request. */
const payoutZap = (z) => ({ id: z.id ?? "", createdAt: z.created_at ?? 0, signer: z.signer ?? "", payee: z.p ?? "", amountMsat: big(z.amount), tags: z.tags ?? [] });

/** A plan case's sent payments (P3F8-1): the issuer's own wallet's. */
const sentOf = (c) => (c.sent ?? []).map((s) => ({ zap: payoutZap(s), paymentHash: s.payment_hash ?? "", state: s.state ?? "" }));

/** The case's server_keys (P3F9-1): the nostrPubkeys of the LNURL-pay servers the payee's payouts are paid at. */
const serverKeyOf = (c) => (k) => (c.server_keys ?? []).includes(k);

/** A plan case's ledger (the fields of judge_payouts). */
function payoutLedger(c) {
  const receipts = c.receipts ?? {};
  return {
    issuer: () => c.issuer ?? "",
    serverKey: serverKeyOf(c),
    payee: () => c.payee ?? "",
    allFinal: (s) => !(c.not_final ?? []).some((p) => p >= s.from && p <= s.to),
    receipt: (id) => (Object.hasOwn(receipts, id) ? { offer: receipts[id].offer ?? "", pot: Boolean(receipts[id].pot), period: receipts[id].period ?? 0, final: Boolean(receipts[id].final) } : undefined),
    owed: (s) => (s.pot ? big(c.pot_owed) : Object.entries(c.period_owed ?? {}).reduce((sum, [k, v]) => (Number(k) >= s.from && Number(k) <= s.to ? sum + big(v) : sum), 0n)),
  };
}

/**
 * An ln: case's ledger: ln_owed lists the issuer's ended periods [offer, start, end, msat] (consecutive: each next one
 * starts at the previous one's end), the last ended period last. owed takes those listed from start, so it costs what
 * the list does, never what the span does (N2SF-17).
 */
function lnLedger(c) {
  return {
    issuer: () => c.issuer ?? "",
    serverKey: serverKeyOf(c),
    owed: (offer, start, end) => {
      let [sum, at, inside] = [0n, start, false];
      for (const o of c.ln_owed ?? []) {
        if (o.length !== 4 || o[0] !== offer) continue;
        const [s, e] = [Number(o[1]), Number(o[2])];
        if (!inside && s !== start) continue;
        if (s !== at || e > end) return undefined;
        inside = true;
        sum += big(String(o[3]));
        if ((at = e) === end) return sum;
      }
      return undefined;
    },
    // N2SF-25: the end of the ln_owed period starting at start
    periodEnd: (offer, start) => {
      const o = (c.ln_owed ?? []).find((o) => o.length === 4 && o[0] === offer && String(o[1]) === String(start));
      return o ? harnessNumber("ln_owed end", o[2]) : undefined;
    },
  };
}

/** A harness integer of at most 2^53 − 1 written as a string or a number. */
function harnessNumber(name, v) {
  const s = String(v);
  if (!/^[0-9]+$/.test(s) || BigInt(s) > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`${name}: not a number: ${JSON.stringify(v)}`);
  return Number(s);
}

/**
 * A planner's refusal of its input (P3F9-5): {"error": "sent"} for books that are not a wallet's, {"error":
 * "books-behind", "receipts": [...], "payments": [...]} for books the ledger cannot read (N2SF-32: the receipt ids it
 * lacks and the payment hashes read short, each ascending), {"error": "settles"} for a due list that is not the
 * ledger's. Nothing owed is no error.
 */
function planError(e) {
  if (e instanceof snp05.SentError) return { error: "sent" };
  if (e instanceof snp05.BooksBehindError) return { error: "books-behind", receipts: e.receipts, payments: e.payments };
  if (e instanceof snp05.SettlesError) return { error: "settles" };
  throw e;
}

/** The verdict's "receipt" outcome (P3F8-2): null when the payment's receipt counts, else why it does not. */
const receiptOut = (v) => (v.error instanceof snp05.ReceiptError ? v.error.reason : null);

function mustOffer(e) {
  const r = snp04.validateOffer(ev(e), REG);
  if (!r.ok) throw new Error(`invalid offer: ${r.rule}`);
  return r.offer;
}

function mustNsp(e) {
  const r = snp03.parseNsp(ev(e));
  if (!r.ok) throw new Error(`invalid NSP: ${r.reason}`);
  return r.value;
}

function mustProvider(e) {
  const r = snp03.parseProvider(ev(e));
  if (!r.ok) throw new Error(`invalid provider: ${r.reason}`);
  return r.value;
}

function mustReceipt(e, o) {
  const r = snp05.parseReceipt(ev(e), o);
  if (!r.ok) throw new Error(`malformed receipt: ${r.reason}`);
  return r.receipt;
}

function mustZ(s) {
  const z = snp01.parseZBit(s);
  if (!z) throw new Error(`not a Z-bit: ${s}`);
  return z;
}

function id32(s) {
  if (!bytes.isLowerHexOf(s, 32)) throw new Error(`identity ${s}`);
  return s;
}

function providerConfig(c) {
  const services = new Map();
  let pubkey = "";
  for (const a of c.announcements) {
    const p = mustProvider(a);
    pubkey = p.event.pubkey;
    services.set(p.d, snp06.termsOf(p));
  }
  return { pubkey, services, quoteTtl: 600 };
}

const potFound = (c) => (c.found ?? []).map((f) => (f.shown === null || f.shown === undefined ? { record: fromHex(f.record) } : { record: fromHex(f.record), shown: f.shown }));

async function outcome(c, raw) {
  switch (c.kind) {
    // ------------------------------------------------------------ SNP-01
    case "event_id": {
      // the event as SNP-01 §Reading an event reads its text (an unpaired surrogate escape becomes U+FFFD), its
      // NIP-01 serialization and id, and whether it verifies (never an exception)
      const r = nostr.readEvent(c.event_json);
      if (!r.ok) throw new Error(`event_id: ${r.error}`);
      const e = ev(r.event);
      return { id: nostr.eventId(e), serialized: nostr.serializeEvent(e), valid: nostr.verifyEvent(e) };
    }
    case "event_read": {
      // SNP-01 §Reading an event: malformed, created-at-range (no id computed), or the event read: its id, its
      // content and whether it verifies
      // The text is event_json, or the bytes of event_hex (a text that may not be UTF-8, P3R3-PAR-01).
      const r = nostr.readEvent(c.event_hex ? bytes.fromHex(c.event_hex) : c.event_json);
      if (!r.ok) return { read: r.error };
      const e = ev(r.event);
      return { read: "ok", id: nostr.eventId(e), content: e.content, valid: nostr.verifyEvent(e) };
    }
    case "plaintext_read": {
      // A seal or rumor plaintext as its bytes (P3F4-10): event_read's outcome, U+FFFD in any string malformed.
      const r = nostr.readPlaintext(bytes.fromHex(c.event_hex));
      if (!r.ok) return { read: r.error };
      const e = ev(r.event);
      return { read: "ok", id: nostr.eventId(e), content: e.content, valid: nostr.verifyEvent(e) };
    }
    case "event_verify":
      // An event given as an object (P3R3-ATT-03, PAR-05): verifyEvent on the object itself, keys and types strict.
      return { valid: nostr.verifyEvent(c.event_object) };
    // ------------------------------------------------------------ SNP-03
    case "nsp": {
      const n = snp03.parseNsp(ev(c.event));
      return n.ok
        ? { valid: true, usable: snp03.usableGroups(n.value, snp03.defaultReader()), unknowns: n.value.unknowns.map((u) => u.path) }
        : { valid: false, usable: null, unknowns: null };
    }
    case "nsp_group": {
      const u = snp03.usable(mustNsp(c.event), c.group, snp03.defaultReader());
      return u.ok
        ? { usable: true, reason: null, aux: u.value.aux.map((a) => a.id), endpoints: u.value.endpoints.map((e) => e.url) }
        : { usable: false, reason: u.reason, aux: null, endpoints: null };
    }
    case "auto_accept": {
      const why = snp03.autoAccept(mustNsp(c.old), mustNsp(c.new), c.group, snp03.defaultReader());
      return { auto_acceptable: why === undefined, reason: why ?? null };
    }
    case "group_id": {
      const vs = c.versions.map(mustNsp);
      return { taken: snp03.groupIdTaken(vs[c.index ?? 0], vs, c.group) };
    }
    case "group_newest":
      return { newest: snp03.groupNewest(c.versions.map(mustNsp), c.group)?.id ?? null };
    case "provider_payment": {
      const p = snp03.parseProvider(ev(c.event));
      return p.ok ? { valid: true, zap: snp03.providerZap(p.value)?.address ?? null } : { valid: false, zap: null };
    }
    case "public_addr": {
      if (!snp03.parseIpAddr(c.ip ?? "")) throw new Error(`not an IP address: ${JSON.stringify(c.ip)}`);
      return { public: snp03.publicAddr(c.ip) };
    }
    case "pay": {
      const p = snp03.parsePay(ev(c.event));
      return p.ok ? { valid: true, lightning: snp03.lightningDestination(p.value)?.destination ?? null } : { valid: false, lightning: null };
    }
    // ------------------------------------------------------------ SNP-04
    case "offer": {
      const r = snp04.validateOffer(ev(c.event), REG);
      if (!r.ok) return { valid: false, rule: snp04.OFFER_RULE_TEXT[r.rule], pays: false, per_note: false };
      return { valid: true, rule: null, pays: snp04.pays(r.offer), per_note: snp04.perNote(r.offer) };
    }
    case "period_of": {
      const o = mustOffer(c.offer);
      const k = snp04.periodOf(o, c.at ?? 0);
      if (k === undefined) return { period: null, start: null, end: null };
      const p = snp04.period(o, k);
      return { period: k, start: p.start, end: p.end };
    }
    case "part_amounts": {
      const w = snp01.weight(mustZ(c.z));
      const dues = (c.notes ?? []).map((n) => ({ identity: id32(n.identity), weight: snp01.weight(mustZ(n.zbit)) }));
      const s = snp04.spendCap(big(c.rate), big(c.cap), w, big(c.cap_applied), dues);
      const a = snp04.partAmounts(big(c.rate), big(c.cap), w, big(c.cap_applied), dues);
      return { paid: s.paid.map(String), spent: s.spent.toString(), amounts: a.amounts.map((x) => [x.identity, x.amount.toString()]) };
    }
    case "ln_guest": {
      const r = snp04.lnGuestPay(big(c.rate), snp01.weight(mustZ(c.z)), big(c.carry), (c.shares ?? []).map((s) => snp01.weight(mustZ(s))));
      return { pay: r.pay.toString(), rest: r.rest.toString() };
    }
    case "username": {
      const r = snp04.checkUsername(c.input);
      if (!r.ok) return { error: snp04.CODE_BAD_USERNAME, why: r.why, identity: null, key: null, name: null, worker: null };
      const u = r.username;
      return { error: null, why: null, identity: u.kind, key: u.kind === "key" ? u.key : null, name: u.kind === "key" ? null : u.name, worker: u.worker };
    }
    case "options": {
      const o = snp04.parseOptions(c.password ?? "", c.known ?? []);
      return o ? { error: null, options: o.map((x) => [x.key, x.value, x.critical]) } : { error: snp04.CODE_BAD_OPTION, options: null };
    }
    case "rig_auth": {
      // a rig-name connection on a server that takes rig names (it knows the option rig) with rig secret rig_secret:
      // the mining.authorize error message, or null when it connects
      const o = snp04.parseOptions(c.password ?? "", [snp04.OPTION_RIG]);
      const refusal = o === undefined ? { code: snp04.CODE_BAD_OPTION } : snp04.checkRig(o, c.rig_secret ?? "");
      return { error: refusal === undefined ? null : snp04.authorizeError(refusal)[1] };
    }
    case "answer": {
      const a = answer(mustOffer(c.offer), c.record, c.via_event ? ev(c.via_event) : undefined);
      return { answers: a.answers, fails: a.fails };
    }
    case "contributions": {
      const o = mustOffer(c.offer);
      const cs = new snp04.Contributions(o);
      for (const r of c.records) cs.add(fromHex(r));
      const ws = [...cs.workers().values()].sort((a, b) => (a.identity < b.identity ? -1 : 1));
      const shares = snp01.split(o.reward.amount, ws.map((w) => ({ key: w.identity, weight: w.weight, minH: BigInt(`0x${w.minH}`) })));
      return {
        workers: ws.map((w) => [w.identity, w.weight.toString(), snp01.formatZBit(snp01.zbitOfWeight(w.weight)), w.keys.length]),
        split: ws.map((w, i) => [w.identity, shares[i].toString()]),
      };
    }
    // ------------------------------------------------------------ SNP-05
    case "canonical": {
      const s = snp05.canonicalZapRequest(ev(c.event));
      return s === undefined ? { serialization: null, description_hash: null } : { serialization: s, description_hash: snp05.descriptionHash(ev(c.event)) };
    }
    case "lnurl_callback":
      return { usable: snp05.isUsableCallback(c.callback ?? "") };
    case "zap_request": {
      const r = snp05.parseZapRequest(ev(c.event));
      return { valid: r.ok, error: r.ok ? null : r.reason };
    }
    case "check_invoice": {
      // The LNURL-pay server and the invoice are harness inputs, not SDK inputs: their numbers must be canonical
      // decimals and the description hash 64 lowercase hex, else the harness fails (as in every SDK's CLI).
      const minSendable = harnessDecimal("min_sendable", c.server.min_sendable);
      const maxSendable = harnessDecimal("max_sendable", c.server.max_sendable);
      const server = { minSendable, maxSendable, allowsNostr: c.server.allows_nostr, nostrPubkey: c.server.nostr_pubkey ?? "" };
      const amount = c.invoice.amount === null || c.invoice.amount === undefined ? undefined : harnessDecimal("invoice amount", c.invoice.amount);
      if (!bytes.isLowerHexOf(c.invoice.description_hash, 32)) throw new Error("description_hash: not 64 lowercase hex");
      const inv = { descriptionHash: c.invoice.description_hash, network: c.invoice.network ?? "", paymentHash: c.invoice.payment_hash ?? "", ...(amount === undefined ? {} : { amountMsat: amount }) };
      const tried = new Set(c.tried ?? []); // P3F9-2: the payment hashes the payer already paid or tried
      const check = c.payout ? snp05.checkPayoutInvoice : snp05.checkInvoice; // P3F11-4: "payout": true
      const err = check(ev(c.zap_request), server, inv, c.network ?? "", (h) => tried.has(h));
      return { pay: err === undefined, error: err ?? null };
    }
    case "payout_destination": {
      // P3F11-5: the one destination a payout to payee pays at, from its lightning Pay announcement (null: held). An
      // announcement that is not a valid SNP-03 Pay gives none (P3R12-MON-01): the payout is held.
      let pay;
      if (c.pay !== null && c.pay !== undefined) {
        const r = snp03.parsePay(ev(c.pay));
        if (r.ok) pay = r.value;
      }
      return { destination: snp05.payoutDestination(c.payee ?? "", pay) ?? null };
    }
    case "bolt11": {
      // P3F10-2: a zap receipt's bolt11 read by SNP-05's grammar alone: its amount (null without one) and payment
      // hash, both null when it does not read.
      if (typeof c.bolt11 !== "string") throw new Error("bolt11: missing");
      const b = snp05.readBolt11(c.bolt11);
      if (!b) return { amount_msat: null, payment_hash: null };
      return { amount_msat: b.amountMsat === undefined ? null : b.amountMsat.toString(), payment_hash: b.paymentHash };
    }
    case "zap_receipt": {
      // P3F9-1: a kind:9735 read as a reader of payouts reads it; paid is the payment in the form of a judge_payouts
      // zaps entry. The receipt is read from its text as a relay delivers it (SNP-01 §Reading an event, P3R12-ATT-03):
      // a text the strict reader refuses, or one past the created_at bound, is no receipt.
      if (typeof raw !== "string") throw new Error("receipt: missing");
      const t = nostr.readEvent(raw);
      if (!t.ok) return { paid: null, error: "receipt-invalid" };
      const r = snp05.readZapReceipt(ev(t.event));
      if (!r.ok) return { paid: null, error: r.reason };
      const z = r.paid.zap;
      return {
        paid: { id: z.id, created_at: z.createdAt, signer: z.signer, p: z.payee, amount: z.amountMsat.toString(), tags: z.tags, payment_hash: r.paid.paymentHash, receipt_id: r.paid.receiptId, receipt_pubkey: r.paid.receiptPubkey, receipt_created_at: r.paid.receiptCreatedAt },
        error: null,
      };
    }
    case "part":
    case "receipt":
      return { malformed: !snp05.parseReceipt(ev(c.receipt), mustOffer(c.offer)).ok };
    case "audit_period": {
      const o = mustOffer(c.offer);
      const parts = c.parts.map((p) => mustReceipt(p, o));
      const found = (c.found ?? []).map((f) => ({ record: fromHex(f.record), ...(f.created_at === null || f.created_at === undefined ? {} : { createdAt: f.created_at }), minted: Boolean(f.minted) }));
      return { findings: snp05.auditPeriod(o, parts, found).map(snp05.reportKinds) };
    }
    case "equivocation": {
      const o = mustOffer(c.offer);
      return { equivocates: snp05.equivocates(mustReceipt(c.pair[0], o), mustReceipt(c.pair[1], o), o) };
    }
    case "plan_settles": {
      try {
        // P3F9-4: a due period is its receipt and index; what it pays is the ledger's (period_owed, pot_owed).
        const p = snp05.planSettles(
          (c.owed ?? []).map((d) => ({ receipt: d.receipt, period: d.period })),
          sentOf(c),
          payoutLedger(c),
          sendable("min_sendable", c.min_sendable), // N2SF-1/4: the payee server's minSendable and maxSendable
          sendable("max_sendable", c.max_sendable),
        );
        return { tags: p.tags.map(snp05.settlesTag), rest: p.rest.map((d) => d.period), held: p.held.map((d) => d.period), carried: p.carried.map((d) => d.period) };
      } catch (e) {
        return planError(e);
      }
    }
    case "plan_ln_periods": {
      const due = (c.ln_due ?? []).map((d) => {
        // [offer, start] (P3R10-MON-02, N2SF-25: the end and the msat are the ledger's)
        if (!Array.isArray(d) || d.length !== 2) throw new Error(`ln_due entry ${JSON.stringify(d)}`);
        return { offer: String(d[0]), start: harnessNumber("ln_due start", d[1]) };
      });
      const list = (xs) => xs.map((p) => [p.offer, p.start, p.end, p.msat.toString()]);
      const minSendable = sendable("min_sendable", c.min_sendable);
      const maxSendable = sendable("max_sendable", c.max_sendable);
      try {
        const p = snp05.planLnPeriods(due, sentOf(c), c.guest ?? "", lnLedger(c), minSendable, maxSendable);
        return { periods: list(p.periods), rest: list(p.rest), held: list(p.held), carried: list(p.carried) };
      } catch (e) {
        return planError(e);
      }
    }
    case "judge_payouts": {
      const vs = snp05.judgePayouts(payoutZaps(c), payoutLedger(c));
      return {
        verdicts: vs.map((v) => ({ id: v.paid.zap.id, receipt_id: v.paid.receiptId, receipt: receiptOut(v), ok: !v.error, spans: v.error ? null : v.spans.map((s) => [s.pot, s.from, s.to]), refused: v.error ? null : v.refused.map((r) => [r.index, r.reason]), paid_msat: v.paidMsat.toString() })),
        paid_msat: vs.reduce((sum, v) => sum + v.paidMsat, 0n).toString(),
      };
    }
    case "judge_ln_payouts": {
      const vs = snp05.judgeLnPayouts(payoutZaps(c), c.guest ?? "", lnLedger(c));
      return {
        verdicts: vs.map((v) => ({ id: v.paid.zap.id, receipt_id: v.paid.receiptId, receipt: receiptOut(v), ok: !v.error, periods: v.error ? null : v.periods.map((p) => [p.offer, p.start, p.end, p.msat.toString()]), refused: v.error ? null : v.refused.map((r) => [r.index, r.reason]), paid_msat: v.paidMsat.toString() })),
        paid_msat: vs.reduce((sum, v) => sum + v.paidMsat, 0n).toString(),
      };
    }
    case "pot_audit": {
      const o = mustOffer(c.offer);
      const r = mustReceipt(c.receipt, o);
      return { cutoff: snp05.cutoff(o, r), findings: snp05.findingKinds(snp05.audit({ offer: o, receipt: r, records: potFound(c) })) };
    }
    case "pot_pair":
    case "pot_equivocation": {
      const o = mustOffer(c.offer);
      const rs = c.pair.map((p) => mustReceipt(p, o));
      const eq = snp05.equivocates(rs[0], rs[1], o);
      if (c.kind === "pot_equivocation") return { equivocates: eq, second_alone: snp05.findingKinds(snp05.audit({ offer: o, receipt: rs[1], records: potFound(c) })) };
      const cut = snp05.latestCutoff(o, rs);
      return { equivocates: eq, cutoff: cut, findings: rs.map((r) => snp05.findingKinds(snp05.audit({ offer: o, receipt: r, records: potFound(c), cutoff: cut }))) };
    }
    // ------------------------------------------------------------ SNP-06
    case "quote":
      return quoteOut(
        snp06.checkQuote({
          quote: ev(c.quote),
          order: mustOrder(ev(c.order)),
          orderId: nostr.eventId(ev(c.order)),
          terms: snp06.termsOf(mustProvider(c.announcement)),
          now: c.now ?? 0,
          margin: c.margin ?? 0,
          paidBefore: Boolean(c.paid_before),
          maxMsat: maxMsatOf(c.max_msat),
        }),
      );
    case "where_to_pay": {
      const p = mustProvider(c.announcement);
      let pay;
      if (c.pay) {
        // P3R14-PAR-L04: a Pay announcement that is not valid is none, as payout_destination reads it
        const r = snp03.parsePay(ev(c.pay));
        if (r.ok) pay = r.value;
      }
      const to = snp06.whereToPay(p, pay);
      return to ? { address: to.address, relays: [...to.relays] } : { address: null, relays: null };
    }
    case "payment_script": {
      // steps: a payment the wallet confirms (no op; received absent: the amount); "refund" the operator refunding
      // payment_hash; "forget" the provider forgetting what it may at now (["forget", whether the order is still
      // held]); "unpaid" the order's lookup finding no payment at now (["unpaid", the state sent or null])
      const p = mustProvider(c.announcement);
      const book = new snp06.OrderBook({ pubkey: p.event.pubkey, services: new Map([[p.d, snp06.termsOf(p)]]), quoteTtl: 600 });
      const price = big(c.price);
      try {
        await book.receive(ev(c.order), c.now ?? 0, () => price);
      } catch (e) {
        // N2SF-2: a price the provider refuses (not positive, over the announced cap, past MAX_ZAP_MSAT) sends nothing
        // and holds nothing: the outcome is the refusal and whether the order is kept
        if (!(e instanceof snp06.PriceError)) throw e;
        return { refused: "ask", kept: book.get(c.order.id) !== undefined };
      }
      // a payment hash as the wallet reported it: 32 bytes of hex (either case), else none (the zero hash)
      const hashOf = (h) => (typeof h === "string" && /^(?:[0-9a-fA-F]{2}){32}$/.test(h) ? h.toLowerCase() : "0".repeat(64));
      const outcomes = [];
      for (const s of c.steps ?? []) {
        if (s.op === "refund") {
          outcomes.push([book.refunded(hashOf(s.payment_hash), s.now ?? 0), null]);
          continue;
        }
        if (s.op === "unpaid") {
          const m = book.unpaid(c.order.id, s.now ?? 0)[0];
          outcomes.push(["unpaid", m && m.type === "status" ? m.status.state : null]);
          continue;
        }
        if (s.op === "forget") {
          book.forget(s.now ?? 0);
          outcomes.push(["forget", book.get(c.order.id) !== undefined]);
          continue;
        }
        if (s.op !== undefined && s.op !== "") throw new Error(`payment step op ${JSON.stringify(s.op)}`);
        const zr = ev(s.zap_request);
        let hash = "0".repeat(64);
        if (s.description_hash !== null && s.description_hash !== undefined) {
          if (!bytes.isLowerHexOf(s.description_hash, 32)) throw new Error("hash");
          hash = s.description_hash;
        } else hash = snp05.descriptionHash(zr) ?? hash;
        const amount = big(s.amount);
        const receivedMsat = s.received !== undefined && s.received !== "" ? big(s.received) : amount;
        const r = book.payment(zr, { paymentHash: hashOf(s.payment_hash), amountMsat: amount, receivedMsat, descriptionHash: hash, settledAt: s.settled_at ?? 0 }, s.now ?? 0);
        const m = r.messages[0];
        outcomes.push([r.outcome, m && m.type === "status" ? m.status.state : null]);
      }
      const e = book.get(c.order.id);
      return { outcomes, held: book.heldFor(c.order.id).length, held_msat: book.held().map((r) => [r.paymentHash, r.heldMsat.toString()]), paid: e?.paid ?? false };
    }
    case "cost": {
      const cap = snp06.orderCap(termsOf(ev(c.announcement)), mustOrder(ev(c.order)));
      return cap ? { cost: cap.amount.toString(), unit: cap.unit } : { cost: null, unit: null };
    }
    case "order_decision":
      return decisionOut(snp06.decide(providerConfig(c), false, ev(c.rumor), c.now ?? 0, 0));
    case "status":
      return { valid: snp06.parseStatus(ev(c.rumor)) !== undefined };
    case "status_merge":
      return { merged: mergedOut(mustStatus(ev(c.earlier)), mustStatus(ev(c.later))) };
    case "status_split":
      return { parts: partsOut(ev(c.rumor), c.max_bytes) };
    case "provider_script": {
      const book = new snp06.OrderBook({ ...providerConfig(c), maxOpen: c.max_open ?? 0, quoteTtl: c.quote_ttl ?? 0 });
      const messages = [];
      for (const s of c.steps) {
        const out = await providerStep(book, s.input);
        messages.push(s.input.kind === "expired" ? out : out.map(message)); // expired: the ids
      }
      return { messages };
    }
    case "customer_script": {
      const terms = termsOf(ev(c.announcement));
      const ledger = new snp06.DeliveryLedger(); // one received store for the customer's orders
      const customers = new Map(
        Object.entries(c.orders).map(([name, r]) => [name, new snp06.Customer({ order: mustOrder(ev(r)), orderId: nostr.eventId(ev(r)), terms, ledger, margin: c.margin ?? 0 })]),
      );
      return {
        results: c.steps.map((s) => {
          const cu = customers.get(s.order);
          if (!cu) throw new Error(`${s.case}: no order ${s.order}`);
          return customerStep(cu, s.input);
        }),
      };
    }
    case "delivery": {
      const ledger = new snp06.DeliveryLedger(); // one checker per order, one received store for all
      const orders = c.orders.map((r, i) => {
        const o = mustOrder(ev(r));
        const n = (c.count ?? [])[i];
        return n === null || n === undefined ? o : { ...o, count: n };
      });
      return { checks: c.deliveries.map((d) => deliveryCheck(ledger.receive(String(d.order), orders[d.order], [d.record])[0])) };
    }
  }
  const o = snp08P3Outcome(c);
  if (o !== undefined) return o;
  throw new Error(`unknown kind ${c.kind}`);
}

/** The outcomes of a P3 file. */
export async function p3File(raw, text) {
  const v = wellFormed(raw);
  const receipts = text === undefined ? [] : receiptTexts(text);
  const cases = [];
  for (const [i, c] of v.cases.entries()) {
    let o;
    try {
      o = await outcome(c, receipts[i]);
    } catch (e) {
      throw new Error(`${c.case}: ${e.message}`);
    }
    cases.push({ ...o, case: c.case, kind: c.kind });
  }
  return { cases };
}
