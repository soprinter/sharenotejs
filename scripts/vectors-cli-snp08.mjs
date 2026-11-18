// The SNP-08 kinds of the P3 vector files (go-sharenote testdata/vectors-p3/snp08-reports.json; snps may ship it as
// snp08.json): {"snp", "about", "cases": [{"case", "kind", …inputs, "expect"}]}. The outcome is {"cases": [{"case",
// "kind", …outcome}]} in input order, each outcome holding exactly the keys of its expect; no expected value is read.
// See go-sharenote scripts/parity/README.md, "The P3 files" (kinds report, report_request, authorize, interval,
// subscriptions, rig_report, report_split, found).
import { snp01, snp08 } from "../dist/index.js";

/** An event as the reference reads one: absent fields at their zero value. */
function ev(e) {
  if (e === null || e === undefined) return e;
  return { id: "", pubkey: "", created_at: 0, kind: 0, tags: [], content: "", sig: "", ...e };
}

const big = (s) => {
  if (s === undefined || s === null || s === "") return 0n;
  if (!/^[+-]?[0-9]+$/.test(s)) throw new Error(`not a decimal: ${JSON.stringify(s)}`);
  return BigInt(s);
};

function scopeOf(s) {
  if (s === "owner" || s === "guest") return s;
  throw new Error(`scope ${JSON.stringify(s)}`);
}

/** A report request as a rig receives it at now: valid (answered), invalid or expired (both dropped). */
export function requestAnswer(r, now) {
  const q = snp08.parseReportRequest(r);
  return q === undefined ? "invalid" : q.expiration <= now ? "expired" : "valid";
}

const NULL_REPORT = { valid: false, state: null, work: null, workers: null, balances: null, found: null, skipped: null };

function reportOut(rumor, scope) {
  const p = snp08.parseReport(ev(rumor), scopeOf(scope));
  if (!p.ok) return NULL_REPORT;
  const rp = p.report;
  return {
    valid: true,
    state: rp.state ?? null,
    work: rp.work ?? null,
    workers: rp.workers.map((w) => w.name),
    balances: (rp.balances ?? []).map((b) => [b.unit, b.chain, b.earned.toString(), b.paid.toString(), b.unpaid.toString(), [...b.flags]]),
    found: (rp.found ?? []).map((f) => [f.chain, f.hash, f.state]),
    skipped: (rp.skipped ?? []).map((t) => t[0]),
  };
}

function subscriptionsOut(c) {
  const s = new snp08.Subscriptions(c.guest_every ?? 0);
  const results = [];
  for (const st of c.steps) {
    if (st.op === "add") {
      const q = snp08.readReportRequest(ev(st.rumor), st.now ?? 0);
      if (!q.ok) throw new Error(`report request: ${q.reason}`);
      results.push(s.add(q.request, scopeOf(st.scope), st.now ?? 0));
    } else if (st.op === "due") {
      const seen = st.last_seen ?? {};
      results.push(s.due(st.now ?? 0, (k) => (Object.hasOwn(seen, k) ? seen[k] : -1)).map((d) => d.request.from));
    } else throw new Error(`op ${JSON.stringify(st.op)}`);
  }
  return { results };
}

/** A rig_report case's rig as a RigView. */
function rigView(r) {
  const workers = (r.workers ?? []).map((w) => {
    const diff = w.diff ? snp01.parseZBit(w.diff) : undefined;
    if (w.diff && !diff) throw new Error(`diff ${w.diff}`);
    return {
      identity: w.identity ?? "",
      name: w.name ?? "",
      algorithm: w.algorithm ?? "",
      rate: big(w.rate),
      lastShare: w.last_share ?? 0,
      ...(w.since ? { since: w.since } : {}),
      ...(Array.isArray(w.shares) && w.shares.length === 3 ? { shares: { accepted: w.shares[0], rejected: w.shares[1], stale: w.shares[2] } } : {}),
      ...(w.reject && w.reject.length > 0 ? { rejects: w.reject.map(([reason, count]) => ({ reason, count })) } : {}),
      ...(diff ? { diff } : {}),
    };
  });
  const balances = new Map();
  for (const [id, bs] of Object.entries(r.balances ?? {})) {
    balances.set(
      id,
      bs.map((t) => {
        if (!snp08.UNIT_NAMES.includes(t[0]) || t.length < 5) throw new Error(`balance ${JSON.stringify(t)}`);
        return { unit: t[0], chain: t[1], earned: big(t[2]), paid: big(t[3]), unpaid: big(t[4]), flags: t.slice(5) };
      }),
    );
  }
  return {
    state: r.state ?? "",
    since: r.since ?? 0,
    work: r.work ?? "",
    askOwner: r.ask_owner ?? "",
    askD: r.ask_d ?? "",
    queue: r.queue ?? 0,
    workers,
    balances,
    found: (r.found ?? []).map((f) => ({ chain: f.chain ?? "", hash: f.hash ?? "", state: f.state ?? "", identities: f.identities ?? [] })),
  };
}

/** The outcome of one SNP-08 P3 case; undefined for a kind of another SNP. */
export function snp08P3Outcome(c) {
  switch (c.kind) {
    case "report":
      return reportOut(c.rumor, c.scope);
    case "report_request":
      return { answer: requestAnswer(ev(c.rumor), c.now ?? 0) };
    case "authorize": {
      const guests = new Set(c.guests ?? []);
      const scope = snp08.authorize(new Set(c.owners ?? []), ev(c.rumor), (k) => guests.has(k));
      return { from: scope ?? null };
    }
    case "interval":
      return { interval: snp08.interval(c.every ?? 0, scopeOf(c.scope), c.own ?? 0) };
    case "subscriptions":
      return subscriptionsOut(c);
    case "rig_report": {
      const rp = snp08.rigReport(rigView(c.rig), c.e ?? "", c.requester ?? "", scopeOf(c.scope));
      return { tags: snp08.reportRumors(rp, c.requester ?? "", 0, 0)[0].tags };
    }
    case "report_split": {
      const rp = snp08.rigReport(rigView(c.rig), c.e ?? "", c.requester ?? "", scopeOf(c.scope));
      let rs;
      try {
        rs = snp08.reportRumors(rp, c.requester ?? "", 0, c.max_bytes ?? 0);
      } catch (e) {
        if (e instanceof snp08.ReportItemSizeError) return { error: snp08.REPORT_ITEM_SIZE, parts: null };
        throw e;
      }
      return { error: null, parts: rs.map((r) => r.tags.flatMap((t) => (t[0] === "worker" ? [t[1]] : t[0] === "found" ? [t[2]] : []))) };
    }
    case "found": {
      const r = snp08.verifyFound(ev(c.event));
      return { valid: r.ok, error: r.ok ? null : r.error };
    }
  }
  return undefined;
}

/** Whether a parsed vector file is in the P3 layout: cases with a kind and an expectation on the first. */
export function isP3(v) {
  const c = v && Array.isArray(v.cases) ? v.cases[0] : undefined;
  return Boolean(c && typeof c.kind === "string" && c.kind !== "" && c.expect !== undefined && c.expect !== null);
}

/** A P3 file of SNP-08 cases: per case its outcome, with its case and kind. */
export function snp08P3File(v) {
  const out = [];
  for (const c of v.cases) {
    let o;
    try {
      o = snp08P3Outcome(c);
    } catch (e) {
      throw new Error(`${c.case}: ${e.message}`);
    }
    if (o === undefined) throw new Error(`${c.case}: unknown kind ${c.kind}`);
    out.push({ ...o, case: c.case, kind: c.kind });
  }
  return { cases: out };
}
