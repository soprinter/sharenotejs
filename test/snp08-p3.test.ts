// SNP-08 P3 (plan-nspd P3.7 part C): scoped reports (owner / guest), state and work (R-0: no mining tag),
// per-worker tags, balances with units and flags, found states, the extension rule, the 256-worker cap, parts; the
// rig's side (authorize, interval, subscriptions, rigReport); the kind:1732 found event with its AuxPoW check. Parity
// with go-sharenote p3/snp08 through test/fixtures/vectors/snp08.json (snps vectors/, a byte copy of its
// testdata/vectors-p3/snp08-reports.json).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import fc from "fast-check";
import { fromHex, toHex } from "../src/bytes.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import { type ZBit, parseZBit } from "../src/snp01/index.js";
import { defaultChainRegistry } from "../src/types/index.js";
import {
  type AuxPoW,
  type Balance,
  type Report,
  type RigView,
  type RigWorker,
  KIND_FOUND,
  MAX_AUXPOW,
  MAX_GUEST_WORKERS,
  ReportItemSizeError,
  Subscriptions,
  auxPowBytes,
  authorize,
  checkReport,
  interval,
  parseAuxPoW,
  parseFound,
  parseReport,
  readReportRequest,
  reportRequestTemplate,
  reportRumors,
  rigReport,
  verifyFound,
} from "../src/snp08/index.js";
import { NOW, SK, pk, sk } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Case = any;
const P3 = JSON.parse(readFileSync(join(__dirname, "fixtures", "vectors", "snp08.json"), "utf8")) as { cases: Case[] };
const byKind = (k: string): Case[] => P3.cases.filter((c) => c.kind === k);
const named = (name: string): Case => {
  const c = P3.cases.find((x) => x.case === name);
  if (!c) throw new Error(`no case ${name}`);
  return c;
};

const E = "ee".repeat(32);
const OF = "0f".repeat(32); // an SNP-04 offer id
const D = "aa".repeat(32);
const A = pk(SK.ALICE);
const B = pk(SK.BOB);
const C = pk(SK.CAROL);
const M = pk(SK.MALLORY);
const viewOf = (r: Case): RigView => ({
  state: r.state,
  since: r.since ?? 0,
  work: r.work,
  askOwner: r.ask_owner ?? "",
  askD: r.ask_d ?? "",
  queue: r.queue ?? 0,
  workers: (r.workers ?? []).map((w: Case) => ({
    identity: w.identity ?? "",
    name: w.name,
    algorithm: w.algorithm,
    rate: BigInt(w.rate || "0"),
    lastShare: w.last_share ?? 0,
    ...(w.since ? { since: w.since } : {}),
    ...(w.shares?.length === 3 ? { shares: { accepted: w.shares[0], rejected: w.shares[1], stale: w.shares[2] } } : {}),
    ...(w.reject?.length ? { rejects: w.reject.map(([reason, count]: [string, number]) => ({ reason, count })) } : {}),
    ...(w.diff ? { diff: parseZBit(w.diff)! } : {}),
  })),
  balances: new Map(Object.entries(r.balances ?? {}).map(([k, bs]) => [k, (bs as string[][]).map((t) => ({ offer: t[0]!, unit: t[1] as Balance["unit"], chain: t[2]!, earned: BigInt(t[3]!), paid: BigInt(t[4]!), unpaid: BigInt(t[5]!), flags: t.slice(6) as Balance["flags"] }))])),
  found: (r.found ?? []).map((f: Case) => ({ chain: f.chain, hash: f.hash, state: f.state, ...(f.reason ? { reason: f.reason } : {}), identities: f.identities ?? [] })),
});
const zev = (e: Case) => ({ id: "", pubkey: "", created_at: 0, kind: 0, tags: [], content: "", sig: "", ...e });

const owner = (extra: string[][] = []) => ({
  kind: 1730,
  created_at: NOW,
  tags: [["e", E], ["state", "mining", String(NOW)], ["work", "ask"], ["d", D], ["queue", "1"], ["rate", "scrypt-aux", "3"], ["workers", "1"], ["worker", "w1", "scrypt-aux", "3", String(NOW)], ...extra],
});
const guest = (extra: string[][] = []) => ({
  kind: 1730,
  created_at: NOW,
  tags: [["e", E], ["state", "mining", String(NOW)], ["rate", "scrypt-aux", "3"], ["workers", "1"], ["worker", "w1", "scrypt-aux", "3", String(NOW)], ...extra],
});

describe("snp08.json: every case's exact outcome", () => {
  it("has the cases go-sharenote p3/integration writes (196: auxpow cap, report_split, P3 R1 balances, P3 R2 found reasons, P3 R11 digit bounds, the upper-case found sig, the P3 R12 skipped 41- and 4400-digit balances and the P3 R13 chain-sat unknown-flag skips included)", () => {
    expect(P3.cases.length).toBe(196);
    expect(byKind("report_split").some((c) => c.expect.error === "report-item-size")).toBe(true);
    expect(byKind("found").some((c) => c.expect.error === "auxpow-size")).toBe(true);
  });

  it.each(byKind("report"))("$case", (c) => {
    const p = parseReport(zev(c.rumor), c.scope);
    if (!p.ok) {
      expect(c.expect).toEqual({ valid: false, state: null, work: null, workers: null, balances: null, found: null, skipped: null });
      return;
    }
    const r = p.report;
    expect({
      valid: true,
      state: r.state ?? null,
      work: r.work ?? null,
      workers: r.workers.map((w) => w.name),
      balances: (r.balances ?? []).map((b) => [b.offer, b.unit, b.chain, String(b.earned), String(b.paid), String(b.unpaid), [...b.flags]]),
      found: (r.found ?? []).map((f) => (f.reason !== undefined ? [f.chain, f.hash, f.state, f.reason] : [f.chain, f.hash, f.state])),
      skipped: (r.skipped ?? []).map((t) => t[0]),
    }).toEqual(c.expect);
  });

  it.each(byKind("report_split"))("$case", (c) => {
    const rp = rigReport(viewOf(c.rig), c.e, c.requester, c.scope);
    let got;
    try {
      const rs = reportRumors(rp, c.requester, 0, c.max_bytes);
      got = { error: null, parts: rs.map((r) => r.tags.flatMap((t) => (t[0] === "worker" ? [t[1]] : t[0] === "found" ? [t[2]] : []))) };
    } catch (e) {
      if (!(e instanceof ReportItemSizeError)) throw e;
      got = { error: e.code, parts: null };
    }
    expect(got).toEqual(c.expect);
  });

  it("an oversized item is refused in every position (first, middle, last)", () => {
    const pos = byKind("report_split").filter((c) => c.expect.error === "report-item-size");
    expect(pos.length).toBeGreaterThanOrEqual(3);
  });

  it.each(byKind("found"))("$case", (c) => {
    const r = verifyFound(zev(c.event));
    expect({ valid: r.ok, error: r.ok ? null : r.error }).toEqual(c.expect);
  });

  it.each(byKind("authorize"))("$case", (c) => {
    const guests = new Set<string>(c.guests);
    expect({ from: authorize(new Set(c.owners), zev(c.rumor), (k) => guests.has(k)) ?? null }).toEqual(c.expect);
  });

  it.each(byKind("interval"))("$case", (c) => {
    expect({ interval: interval(c.every, c.scope, c.own ?? 0) }).toEqual(c.expect);
  });

  it.each(byKind("report_request"))("$case", (c) => {
    const q = readReportRequest(zev(c.rumor), c.now);
    expect({ answer: q.ok ? "valid" : q.reason }).toEqual(c.expect);
  });

  it.each(byKind("subscriptions"))("$case", (c) => {
    const s = new Subscriptions(c.guest_every);
    const results = c.steps.map((st: Case) => {
      if (st.op === "add") {
        const q = readReportRequest(zev(st.rumor), st.now);
        if (!q.ok) throw new Error(q.reason);
        return s.add(q.request, st.scope, st.now);
      }
      return s.due(st.now, (k) => st.last_seen?.[k]).map((d) => d.request.from);
    });
    expect({ results }).toEqual(c.expect);
  });
});

describe("snp08 reports: scope rules", () => {
  it("an owner's report: one work, one queue, at most one d (only with ask), no balance", () => {
    expect(parseReport(owner(), "owner")).toMatchObject({ ok: true, report: { scope: "owner", state: "mining", work: "ask", d: D, queue: 1, count: 1 } });
    expect(parseReport(owner(), "guest").ok).toBe(false); // work, d and queue are owners' only
    expect(parseReport(owner([["work", "usual"]]), "owner").ok).toBe(false);
    const usual = owner().tags.map((t) => (t[0] === "work" ? ["work", "usual"] : t));
    expect(parseReport({ ...owner(), tags: usual }, "owner").ok).toBe(false); // d with no ask running
    expect(parseReport(owner([["balance", OF, "lightning-msat", "", "1", "0", "1"]]), "owner").ok).toBe(false);
    expect(parseReport(owner([["balance", OF, "sat-of-the-future", "", "1", "0", "1"]]), "owner").ok).toBe(false); // even skipped, a balance is guests'
  });

  it("R-0: the old mining tag is unknown — skipped — and a report without state is not valid", () => {
    const old = { kind: 1730, tags: [["e", E], ["mining", "ask"], ["d", D], ["queue", "0"], ["workers", "0"]] };
    expect(parseReport(old, "owner").ok).toBe(false);
    const both = owner([["mining", "ask"]]);
    expect(parseReport(both, "owner")).toMatchObject({ ok: true, report: { skipped: [["mining", "ask"]] } });
  });

  it("a guest's report: no work, d or queue; balances; at most 256 workers", () => {
    const g = parseReport(guest([["balance", OF, "chain-sat", "dogecoin", "10", "4", "6", "no-pay-address", "cap-reached", "below-min"], ["balance", OF, "lightning-msat", "", "0", "0", "0"]]), "guest");
    expect(g).toMatchObject({ ok: true, report: { scope: "guest", balances: [{ offer: OF, unit: "chain-sat", chain: "dogecoin", earned: 10n, paid: 4n, unpaid: 6n, flags: ["no-pay-address", "cap-reached", "below-min"] }, { offer: OF, unit: "lightning-msat", chain: "" }] } });
    for (const t of [["work", "usual"], ["d", D], ["queue", "0"]]) expect(parseReport(guest([t]), "guest").ok, t[0]).toBe(false);
    const many = (n: number) => ({
      kind: 1730,
      tags: [["e", E], ["state", "mining", "1"], ["workers", String(n)], ...Array.from({ length: n }, (_, i) => ["worker", `w${i}`, "scrypt-aux", "1", "1"])],
    });
    expect(parseReport(many(256), "guest").ok).toBe(true);
    expect(parseReport(many(257), "guest").ok).toBe(false);
    expect(parseReport({ ...many(1), tags: [...many(1).tags.map((t) => (t[0] === "workers" ? ["workers", "257"] : t)), ["part", "1", "2"]] }, "guest").ok).toBe(false); // the count, across parts
    expect(parseReport(many(257), "owner").ok).toBe(false); // an owner's needs work and queue
  });

  it("balances: unpaid = earned − paid, a ChainId for chain units only, distinct flags, one per offer, unit and chain", () => {
    const b = (...t: string[]) => parseReport(guest([["balance", OF, ...t]]), "guest").ok;
    // SNP-01 §Decimals (P3F11-1, P3F11D-2): an amount is at most 40 digits; past it the report is not valid
    expect(b("chain-msat", "flokicoin-regtest", "9".repeat(40), "1", `${"9".repeat(39)}8`)).toBe(true);
    expect(b("chain-msat", "flokicoin-regtest", `1${"0".repeat(40)}`, "1", "9".repeat(40))).toBe(false);
    expect(b("chain-msat", "flokicoin-regtest", "1".repeat(4400), "0", "1".repeat(4400))).toBe(false);
    expect(b("chain-sat", "dogecoin", "10", "4", "5")).toBe(false);
    expect(b("chain-sat", "", "1", "0", "1")).toBe(false);
    expect(b("chain-sat", "Dogecoin", "1", "0", "1")).toBe(false);
    expect(b("lightning-msat", "dogecoin", "1", "0", "1")).toBe(false);
    expect(b("chain-sat", "dogecoin", "01", "0", "1")).toBe(false);
    expect(b("chain-sat", "dogecoin", "-1", "0", "-1")).toBe(false);
    expect(b("chain-sat", "dogecoin", "1", "0", "1", "below-min", "below-min")).toBe(false);
    expect(b("chain-sat", "dogecoin", "1", "0")).toBe(false);
    const two = parseReport(guest([["balance", OF, "chain-sat", "dogecoin", "1", "0", "1"], ["balance", OF, "chain-sat", "dogecoin", "2", "0", "2"]]), "guest");
    expect(two.ok).toBe(false);
    // unknown units and flags are values this reader does not know: the tag is skipped
    expect(parseReport(guest([["balance", OF, "chain-btc", "x", "y", "z", "w"]]), "guest")).toMatchObject({ ok: true, report: { balances: [], skipped: [["balance", OF, "chain-btc", "x", "y", "z", "w"]] } });
    expect(parseReport(guest([["balance", OF, "chain-sat", "dogecoin", "1", "0", "1", "frozen"]]), "guest")).toMatchObject({ ok: true, report: { balances: [] } });
    // P3 R1 UX-05/13: held is no longer a flag (an SNP-07 held payment is not the guest's to act on): skipped
    expect(parseReport(guest([["balance", OF, "chain-sat", "dogecoin", "1", "0", "1", "held"]]), "guest")).toMatchObject({ ok: true, report: { balances: [] } });
  });

  it("attack: a balance names its offer — a malformed offer id makes the report invalid whatever the unit; one balance per (offer, unit, chain)", () => {
    const r = (...ts: string[][]) => parseReport(guest(ts), "guest");
    for (const bad of ["", "0F".repeat(32), "0f".repeat(31), "0f".repeat(33), `${"0f".repeat(31)}0g`])
      for (const unit of ["chain-sat", "unit-of-the-future"]) expect(r(["balance", bad, unit, "dogecoin", "1", "0", "1"]).ok, `${bad} ${unit}`).toBe(false);
    // the pre-R1 layout (no offer) is not read as a balance under another offer
    expect(r(["balance", "chain-sat", "dogecoin", "1", "0", "1"]).ok).toBe(false);
    // the same (unit, chain) under two offers: two balances, never added
    const OG = "1e".repeat(32);
    const two = r(["balance", OF, "chain-sat", "dogecoin", "1", "0", "1"], ["balance", OG, "chain-sat", "dogecoin", "2", "1", "1"]);
    expect(two).toMatchObject({ ok: true, report: { balances: [{ offer: OF, earned: 1n }, { offer: OG, earned: 2n }] } });
    // a replayed tag (same offer, unit and chain) is refused, even with other amounts
    expect(r(["balance", OF, "chain-sat", "dogecoin", "1", "0", "1"], ["balance", OF, "chain-sat", "dogecoin", "1", "0", "1"]).ok).toBe(false);
    // checkReport refuses what parseReport refuses
    const base: Report = { scope: "guest", e: E, state: "mining", since: 1, rates: [], workers: [], count: 0 };
    const bal = { offer: OF, unit: "chain-sat" as const, chain: "dogecoin", earned: 1n, paid: 0n, unpaid: 1n, flags: [] };
    expect(checkReport({ ...base, balances: [bal] })).toBeUndefined();
    expect(checkReport({ ...base, balances: [{ ...bal, offer: "0F".repeat(32) }] })).toMatch(/offer/);
    expect(checkReport({ ...base, balances: [bal, { ...bal, earned: 2n, unpaid: 2n }] })).toMatch(/two balances/);
    expect(checkReport({ ...base, balances: [{ ...bal, flags: ["held" as never] }] })).toMatch(/a value no reader knows/); // the reader would skip the tag (P3R13-UX-L03)
  });

  it("per-worker tags name a worker of this report, once each; reject once per reason; unknown reasons skipped", () => {
    const ok = (t: string[][]) => parseReport(owner(t), "owner");
    expect(ok([["since", "w1", "5"], ["shares", "w1", "1", "2", "3"], ["reject", "w1", "low-diff", "4"], ["reject", "w1", "stale", "1"], ["diff", "w1", "12z00"]])).toMatchObject({
      ok: true,
      report: { workers: [{ name: "w1", since: 5, shares: { accepted: 1, rejected: 2, stale: 3 }, rejects: [{ reason: "low-diff", count: 4 }, { reason: "stale", count: 1 }], diff: parseZBit("12z00") }] },
    });
    for (const t of [
      [["since", "w2", "5"]],
      [["since", "w1", "5"], ["since", "w1", "6"]],
      [["shares", "w1", "1", "2"]],
      [["reject", "w1", "low-diff", "1"], ["reject", "w1", "low-diff", "2"]],
      [["reject", "w1", "low-diff"]],
      [["diff", "w1", "12z"]],
      [["since", "w1", "9007199254740992"]],
      [["worker", "w1", "scrypt-aux", "1", "1"]],
    ])
      expect(ok(t).ok, JSON.stringify(t)).toBe(false);
    expect(ok([["reject", "w1", "Low-Diff", "1"]])).toMatchObject({ ok: true, report: { skipped: [["reject", "w1", "Low-Diff", "1"]] } });
    // a reject with a malformed count is not valid, whatever its reason
    expect(ok([["reject", "w1", "Low-Diff", "x"]]).ok).toBe(false);
  });

  it("found: a reason code is kept (known or not); a value that is not a code is dropped, never the block (P3R2-UX-03)", () => {
    const H = "44".repeat(32);
    const one = (t: string[]) => {
      const r = parseReport(guest([t]), "guest");
      return r.ok ? r.report.found : r;
    };
    expect(one(["found", "dogecoin", H, "stale", "not-delivered"])).toEqual([{ chain: "dogecoin", hash: H, state: "stale", reason: "not-delivered" }]);
    expect(one(["found", "dogecoin", H, "rejected", "brand-new-code"])).toEqual([{ chain: "dogecoin", hash: H, state: "rejected", reason: "brand-new-code" }]);
    for (const bad of ["", "Not-Delivered", "not delivered", "x\u0000", "not_delivered", "ünknown"])
      expect(one(["found", "dogecoin", H, "stale", bad]), JSON.stringify(bad)).toEqual([{ chain: "dogecoin", hash: H, state: "stale" }]);
    expect(one(["found", "dogecoin", H, "stale", "untracked", "extra"])).toEqual([{ chain: "dogecoin", hash: H, state: "stale", reason: "untracked" }]);
    // a rig never writes a reason that is not a code
    expect(checkReport({ scope: "guest", e: E, state: "mining", since: 1, rates: [], workers: [], found: [{ chain: "dogecoin", hash: H, state: "stale", reason: "Bad Reason" }] } as Report)).toBe("found: reason");
  });

  it("found: a ChainId, 64 hex, distinct; an unknown state skipped, but still distinct", () => {
    const H = "11".repeat(32);
    expect(parseReport(guest([["found", "dogecoin", H, "matured"]]), "guest")).toMatchObject({ ok: true, report: { found: [{ chain: "dogecoin", hash: H, state: "matured" }] } });
    expect(parseReport(guest([["found", "dogecoin", H, "lost-in-space"]]), "guest")).toMatchObject({ ok: true, report: { found: [], skipped: [["found", "dogecoin", H, "lost-in-space"]] } });
    expect(parseReport(guest([["found", "dogecoin", H, "pending"], ["found", "dogecoin", H, "lost-in-space"]]), "guest").ok).toBe(false);
    expect(parseReport(guest([["found", "dogecoin", H, "pending"], ["found", "pepecoin", H, "pending"]]), "guest").ok).toBe(true);
    expect(parseReport(guest([["found", "DOGE", H, "pending"]]), "guest").ok).toBe(false);
    expect(parseReport(guest([["found", "dogecoin", "AB".repeat(32), "pending"]]), "guest").ok).toBe(false);
  });

  it("the extension rule: unknown tags and values skipped; malformed known ones refused", () => {
    expect(parseReport(owner([["x-future", "1"], ["state", "overclocking", "1"]]), "owner").ok).toBe(false); // two state tags
    const s = owner().tags.map((t) => (t[0] === "state" ? ["state", "overclocking"] : t));
    expect(parseReport({ ...owner(), tags: [...s, ["x-future", "1"], []] }, "owner")).toMatchObject({ ok: true, report: { skipped: [["state", "overclocking"], ["x-future", "1"]] } });
    expect(parseReport({ ...owner(), tags: [...s] }, "owner").ok && (parseReport({ ...owner(), tags: s }, "owner") as { report: Report }).report.state).toBeUndefined();
    expect(parseReport(owner().tags.length ? { ...owner(), tags: owner().tags.map((t) => (t[0] === "state" ? ["state", "mining", "x"] : t)) } : owner(), "owner").ok).toBe(false);
  });

  it("created_at past 2^53 − 1 is refused (JS-1): numbers and bigints", () => {
    expect(parseReport({ ...owner(), created_at: Number.MAX_SAFE_INTEGER }, "owner").ok).toBe(true);
    expect(parseReport({ ...owner(), created_at: 2 ** 53 }, "owner")).toEqual({ ok: false, reason: "created-at-range" });
    expect(parseReport({ ...owner(), created_at: (2n ** 53n) as unknown as number }, "owner").ok).toBe(false);
    // duplicate JSON keys: the last wins, as in Go's decoder
    const text = JSON.stringify(owner()).replace('"created_at":', '"created_at":1,"created_at":');
    expect(JSON.parse(text.replace(`"created_at":${NOW}`, '"created_at":9007199254740992')).created_at).toBe(2 ** 53);
    expect(parseReport(JSON.parse(text.replace(`"created_at":${NOW}`, '"created_at":9007199254740992')), "owner").ok).toBe(false);
  });

  it("hostile shapes never throw: non-string tag elements, prototype names, huge numbers", () => {
    expect(parseReport({ kind: 1730, tags: [["e", 1 as unknown as string]] }, "owner").ok).toBe(false);
    expect(parseReport({ kind: 1730, tags: "x" as unknown as string[][] }, "owner").ok).toBe(false);
    expect(parseReport(owner([["since", "__proto__", "1"]]), "owner").ok).toBe(false);
    expect(parseReport(owner([["since", "constructor", "1"]]), "owner").ok).toBe(false);
    expect(parseReport(owner(), "admin" as "owner").ok).toBe(false);
    fc.assert(
      fc.property(fc.array(fc.array(fc.oneof(fc.constantFrom("e", "state", "work", "d", "queue", "rate", "workers", "worker", "since", "shares", "reject", "diff", "balance", "found", "part", "mining", "w1", "1", "0", E, "chain-sat", "dogecoin"), fc.string()), { maxLength: 7 }), { maxLength: 14 }), fc.constantFrom("owner", "guest"), (tags, scope) => {
        const r = parseReport({ kind: 1730, tags }, scope as "owner");
        if (r.ok && r.report.skipped?.length === 0 && r.report.state !== undefined) expect(checkReport({ ...r.report, count: r.report.workers.length }), JSON.stringify(tags)).toBeUndefined();
      }),
    );
  });
});

describe("snp08 reports: building", () => {
  const W = (i: number, extra: object = {}): RigWorker => ({ identity: i % 2 ? C : "", name: `w${i}`, algorithm: i % 3 ? "scrypt-aux" : "sha256d-aux", rate: BigInt(i), lastShare: NOW + i, ...extra });

  it("checkReport refuses what SNP-08 cannot write: the rumor it writes must read back (P3R13-UX-L03, COR-02)", () => {
    const base: Report = { scope: "owner", e: E, state: "mining", since: 1, work: "usual", queue: 0, rates: [], workers: [] };
    expect(checkReport(base)).toBeUndefined();
    // the reader's refusals, from the read-back
    expect(checkReport({ ...base, d: D })).toBe("d with no ask running");
    expect(checkReport({ ...base, state: "idle" as "mining" })).toMatch(/a value no reader knows/); // the reader skips it
    expect(checkReport({ ...base, queue: 2 ** 53 })).toBe("queue");
    expect(checkReport({ ...base, rates: [{ algorithm: "scrypt-aux", rate: 1n }, { algorithm: "scrypt-aux", rate: 2n }] })).toBe("rate");
    expect(checkReport({ ...base, rates: [{ algorithm: "scrypt-aux", rate: 1.5 as unknown as bigint }] })).toBe("rate");
    expect(checkReport({ ...base, workers: [W(1), W(1)] })).toBe("two workers of one name");
    expect(checkReport({ ...base, workers: [{ ...W(1), lastShare: -1 }] })).toBe("worker last share");
    expect(checkReport({ ...base, workers: [{ ...W(1), shares: { accepted: 1, rejected: 2 ** 53, stale: 0 } }] })).toBe("shares");
    // a value written as the same decimal reads back: the rumor is what counts, not the JS type it came from
    expect(checkReport({ ...base, since: 1n as unknown as number })).toBeUndefined();
    expect(checkReport({ ...base, workers: [{ ...W(1), rejects: [{ reason: "x", count: 1n as unknown as number }] }] })).toBeUndefined();
    // what the rumor cannot show
    expect(checkReport({ ...base, balances: [{ offer: OF, unit: "lightning-msat", chain: "", earned: 1n, paid: 0n, unpaid: 1n, flags: [] }] })).toBe("an owner's report: no balance");
    expect(checkReport({ ...base, workers: [{ ...W(1), since: -1 }] })).toMatch(/since/);
    expect(checkReport({ ...base, workers: [{ ...W(1), since: Number.NaN }] })).toMatch(/since/); // never written: refused, not dropped
    expect(checkReport({ ...base, workers: [W(1), W(2)], count: 1 })).toBe("workers count");
    // a shape no tag is written from
    expect(checkReport({ ...base, rates: null as unknown as [] })).toBe("report");
    expect(checkReport({ ...base, workers: [{ ...W(1), diff: { z: "x" } as unknown as ZBit }] })).toBe("report");
    const g: Report = { scope: "guest", e: E, state: "mining", since: 1, rates: [], workers: [] };
    const bal = (b: Partial<Balance>): Report => ({ ...g, balances: [{ offer: OF, unit: "chain-sat", chain: "dogecoin", earned: 3n, paid: 1n, unpaid: 2n, flags: [], ...b }] });
    expect(checkReport(bal({}))).toBeUndefined();
    expect(checkReport(bal({ unpaid: 1n }))).toBe("balance: unpaid is earned less paid");
    expect(checkReport(bal({ earned: 10n ** 40n, paid: 0n, unpaid: 10n ** 40n }))).toBe("balance: amounts are numbers of at most 40 digits");
    expect(checkReport({ ...g, work: "usual" })).toBe("a guest's report: no work, d or queue");
    expect(checkReport({ ...g, workers: Array.from({ length: 257 }, (_, i) => W(i)) })).toBe("a guest's report lists at most 256 workers");
  });

  it("property: reportRumors then parseReport gives the report back, whole or split for size", () => {
    const worker = fc.record({
      name: fc.stringMatching(/^[a-z0-9/<&]{1,6}$/),
      algorithm: fc.constantFrom("scrypt-aux", "sha256d-aux", ""),
      rate: fc.bigInt({ min: 0n, max: 10n ** 20n - 1n }), // SNP-01 §Decimals: at most 20 digits
      lastShare: fc.nat(),
      since: fc.option(fc.integer({ min: 1, max: 2 ** 40 }), { nil: undefined }),
      shares: fc.option(fc.record({ accepted: fc.nat(), rejected: fc.nat(), stale: fc.nat() }), { nil: undefined }),
      rejects: fc.option(fc.uniqueArray(fc.record({ reason: fc.stringMatching(/^[a-z-]{1,5}$/), count: fc.nat() }), { selector: (r) => r.reason, minLength: 1, maxLength: 3 }), { nil: undefined }),
      diff: fc.option(fc.integer({ min: 1, max: 60 }).map((z) => ({ z, cc: 0 })), { nil: undefined }),
    });
    fc.assert(
      fc.property(fc.uniqueArray(worker, { selector: (w) => w.name, maxLength: 8 }), fc.boolean(), fc.option(fc.integer({ min: 600, max: 2000 }), { nil: undefined }), (workers, isGuest, maxBytes) => {
        const rp: Report = isGuest
          ? { scope: "guest", e: E, state: "mining", since: 7, rates: [{ algorithm: "scrypt-aux", rate: 9n }], workers, balances: [{ offer: OF, unit: "lightning-msat", chain: "", earned: 5n, paid: 2n, unpaid: 3n, flags: ["no-pay-address"] }], found: [{ chain: "dogecoin", hash: "22".repeat(32), state: "pending" }] }
          : { scope: "owner", e: E, state: "standby", since: 7, work: "ask", d: D, queue: 3, rates: [], workers };
        let rumors;
        try {
          rumors = reportRumors(rp, A, NOW, maxBytes);
        } catch (e) {
          expect(e).toBeInstanceOf(ReportItemSizeError); // one worker alone does not fit
          expect((e as ReportItemSizeError).code).toBe("report-item-size");
          return;
        }
        const back = rumors.map((r) => {
          const p = parseReport(r, rp.scope);
          if (!p.ok) throw new Error(p.reason);
          return p.report;
        });
        expect(back.flatMap((b) => b.workers)).toEqual(workers.map((w) => Object.fromEntries(Object.entries(w).filter(([, v]) => v !== undefined))));
        expect(back.flatMap((b) => b.found ?? [])).toEqual(rp.found ?? []);
        for (const b of back) {
          expect([b.e, b.state, b.since, b.work, b.d, b.queue, b.count, b.balances]).toEqual([rp.e, rp.state, rp.since, rp.work, rp.d, rp.queue, workers.length, rp.balances ?? []]);
          if (rumors.length > 1) expect(b.part?.n).toBe(rumors.length);
        }
        if (maxBytes !== undefined) for (const r of rumors) expect(new TextEncoder().encode(JSON.stringify(r)).length).toBeLessThanOrEqual(maxBytes); // never a part above the limit
      }),
      { numRuns: 150 },
    );
  });

  const view = (workers: RigWorker[]): RigView => ({
    state: "mining",
    since: 1,
    work: "ask",
    askOwner: A,
    askD: D,
    queue: 2,
    workers,
    balances: new Map([[C, [{ offer: OF, unit: "chain-sat", chain: "dogecoin", earned: 3n, paid: 1n, unpaid: 2n, flags: [] }]], [M, [{ offer: OF, unit: "lightning-msat", chain: "", earned: 9n, paid: 0n, unpaid: 9n, flags: [] }]]]),
    found: [{ chain: "dogecoin", hash: "11".repeat(32), state: "pending", identities: [C] }, { chain: "pepecoin", hash: "33".repeat(32), state: "accepted", identities: [M] }],
  });

  it("rigReport: owners see all and d only for their own ask; guests only their own, never work, d or queue", () => {
    const v = view([1, 2, 3, 4].map((i) => W(i)));
    expect(rigReport(v, E, A, "owner")).toMatchObject({ d: D, work: "ask", queue: 2, count: 4 });
    expect(rigReport(v, E, B, "owner").d).toBeUndefined();
    const g = rigReport(v, E, C, "guest");
    expect(g.workers.map((w) => w.name)).toEqual(["w1", "w3"]);
    expect([g.work, g.d, g.queue]).toEqual([undefined, undefined, undefined]);
    expect(g.balances).toEqual([{ offer: OF, unit: "chain-sat", chain: "dogecoin", earned: 3n, paid: 1n, unpaid: 2n, flags: [] }]);
    expect(g.found).toEqual([{ chain: "dogecoin", hash: "11".repeat(32), state: "pending" }]);
    expect(g.rates).toEqual([{ algorithm: "scrypt-aux", rate: 1n }, { algorithm: "sha256d-aux", rate: 3n }]); // sorted by id
    expect(rigReport(v, E, "__proto__", "guest")).toMatchObject({ workers: [], balances: [], found: [] });
    expect(() => rigReport(v, E, C, "admin" as "guest")).toThrow(TypeError);
    const tags = reportRumors(g, A, 0)[0]!.tags;
    expect(tags.some((t) => ["work", "d", "queue"].includes(t[0]!))).toBe(false);
    expect(JSON.stringify(tags)).not.toContain(M);
  });

  it("property: a guest's report never shows another identity's worker, balance or block, and at most 256 workers", () => {
    fc.assert(
      fc.property(fc.array(fc.constantFrom(A, C, M, ""), { maxLength: 400 }), fc.constantFrom(A, C, M), (ids, who) => {
        const v = view(ids.map((id, i) => ({ ...W(i), identity: id })));
        const g = rigReport(v, E, who, "guest");
        const own = ids.map((id, i) => [id, `w${i}`]).filter(([id]) => id === who).map(([, n]) => n);
        expect(g.workers.map((w) => w.name)).toEqual(own.slice(0, MAX_GUEST_WORKERS));
        expect(g.found!.every((f) => v.found!.find((x) => x.hash === f.hash)!.identities.includes(who))).toBe(true);
        expect(parseReport(reportRumors(g, A, 0)[0]!, "guest").ok).toBe(true);
      }),
      { numRuns: 60 },
    );
  });
});

describe("snp08 rig side: authorize, interval, subscriptions", () => {
  const rq = (who: string, created: number, tags: string[][]) => ({ pubkey: who, created_at: created, kind: 1730, tags, content: "" });
  const ask = (who: string) => ({ pubkey: who, created_at: NOW, kind: 1728, tags: [["d", D]], content: "" });

  it("authorize: guests request, never ask; statuses and reports are dropped; an owner and guest is an owner", () => {
    const guests = (k: string) => k === C || k === A;
    expect(authorize({ [A]: 1 }, ask(A), guests)).toBe("owner");
    expect(authorize({ [A]: 1 }, ask(C), guests)).toBeUndefined();
    expect(authorize(new Map([[A, 0]]), rq(A, NOW, []), guests)).toBe("owner");
    expect(authorize(new Set([A]), rq(C, NOW, []), guests)).toBe("guest");
    expect(authorize(new Set([A]), rq(C, NOW, [["e", E]]), guests)).toBeUndefined();
    expect(authorize(new Set([A]), rq(M, NOW, []), guests)).toBeUndefined();
    expect(authorize(new Set([A]), { ...rq(A, NOW, []), kind: 1729 }, guests)).toBeUndefined();
    // inherited names are no owner of a record
    for (const k of ["__proto__", "constructor", "toString", "hasOwnProperty"]) expect(authorize({ [A]: 1 }, ask(k), guests), k).toBeUndefined();
    expect(authorize({ [A]: 1 }, ask(1 as unknown as string))).toBeUndefined();
  });

  it("interval: a guest's at the rig's own longer interval, at most 300 s; never shorter than asked", () => {
    expect(interval(60, "owner", 900)).toBe(60);
    expect(interval(60, "guest", 900)).toBe(300);
    expect(interval(60, "guest", 120)).toBe(120);
    expect(interval(600, "guest", 120)).toBe(600);
    expect(interval(600, "guest", 900)).toBe(600);
  });

  it("subscriptions: newest per key, replays and older versions ignored, once requests held until they expire", () => {
    const s = new Subscriptions();
    const r1 = readReportRequest(rq(A, NOW, [["expiration", String(NOW + 600)]]), NOW);
    if (!r1.ok) throw new Error();
    expect(s.add(r1.request, "owner", NOW)).toBe(true);
    expect(s.add(r1.request, "owner", NOW + 1)).toBe(false); // replay
    const older = readReportRequest(rq(A, NOW - 1, [["expiration", String(NOW + 600)], ["every", "60"]]), NOW);
    if (!older.ok) throw new Error();
    expect(s.add(older.request, "owner", NOW)).toBe(false);
    expect(s.due(NOW + 100, () => undefined)).toEqual([]); // once: answered when added
    const live = readReportRequest(rq(A, NOW + 1, [["expiration", String(NOW + 600)], ["every", "60"]]), NOW + 1);
    if (!live.ok) throw new Error();
    expect(s.add(live.request, "owner", NOW + 1)).toBe(true);
    expect(s.due(NOW + 60, () => undefined)).toEqual([]);
    expect(s.due(NOW + 61, () => undefined).map((x) => x.next)).toEqual([NOW + 121]);
    expect(s.due(NOW + 300, () => undefined).map((x) => x.next)).toEqual([NOW + 301]); // missed answers are not replayed
    expect(s.due(NOW + 600, () => undefined)).toEqual([]);
    expect(s.get(A)).toBeUndefined(); // expired: ended
    expect(readReportRequest(rq(A, NOW, [["expiration", String(NOW)]]), NOW)).toEqual({ ok: false, reason: "expired" });
    expect(readReportRequest({ ...rq(A, 2 ** 53, [["expiration", String(NOW + 9)]]) }, NOW)).toEqual({ ok: false, reason: "invalid" });
  });

  it("subscriptions: a guest's ends 600 s after its last connection, or at once when never connected", () => {
    const s = new Subscriptions(400);
    const q = readReportRequest(rq(C, NOW, [["expiration", String(NOW + 9000)], ["every", "60"]]), NOW);
    if (!q.ok) throw new Error();
    expect(s.add(q.request, "guest", NOW)).toBe(true);
    expect(s.get(C)?.interval).toBe(300);
    expect(s.due(NOW + 300, () => NOW + 299).length).toBe(1);
    expect(s.due(NOW + 899, () => NOW + 300).length).toBe(1); // idle 599 s: still held
    expect(s.due(NOW + 900, () => NOW + 300).length).toBe(0); // idle 600 s: ended
    expect(s.get(C)).toBeUndefined();
    const t = new Subscriptions();
    expect(t.add(q.request, "guest", NOW)).toBe(true);
    t.due(NOW + 1, () => -1);
    expect(t.get(C)).toBeUndefined();
  });

  it("report request templates still round-trip", () => {
    const t = reportRequestTemplate({ expiration: NOW + 600, every: 60 }, NOW);
    expect(readReportRequest({ ...t, pubkey: A }, NOW)).toMatchObject({ ok: true, request: { from: A, expiration: NOW + 600, every: 60, createdAt: NOW } });
  });
});

describe("snp08 found events", () => {
  const PARENT = named("found: a parent chain's block (flokicoin-regtest)").event as NostrEvent;
  const AUX = named("found: an aux chain's block (dogecoin-regtest under flokicoin-regtest)").event as NostrEvent;
  const tag = (ev: NostrEvent, n: string) => ev.tags.find((t) => t[0] === n)![1]!;
  const resign = (ev: NostrEvent, tags: string[][], extra: object = {}) => signEvent({ kind: ev.kind, created_at: ev.created_at, tags, content: "", ...extra }, sk(SK.ALICE));
  const withTag = (ev: NostrEvent, n: string, v: string) => ev.tags.map((t) => (t[0] === n ? [n, v] : t));
  const auxOf = (ev: NostrEvent): AuxPoW => {
    const a = parseAuxPoW(fromHex(tag(ev, "auxpow")));
    if (!a.ok) throw new Error(a.reason);
    return a.auxpow;
  };
  const withAux = (a: AuxPoW) => resign(AUX, withTag(AUX, "auxpow", toHex(auxPowBytes(a))));
  const err = (ev: unknown) => {
    const r = verifyFound(ev);
    return r.ok ? null : r.error;
  };

  it("the vectors' events verify, and re-signed by another key they still do", () => {
    expect(err(PARENT)).toBeNull();
    expect(err(AUX)).toBeNull();
    expect(err(resign(PARENT, PARENT.tags))).toBeNull();
    expect(verifyFound(PARENT)).toMatchObject({ ok: true, found: { chain: "flokicoin-regtest", rig: PARENT.pubkey } });
  });

  it("forged and tampered signatures; unsigned; another kind", () => {
    expect(err({ ...resign(PARENT, PARENT.tags), pubkey: PARENT.pubkey })).toBe("signature");
    expect(err({ ...PARENT, tags: withTag(PARENT, "c", "flokicoin") })).toBe("signature");
    expect(err({ ...PARENT, sig: "" })).toBe("signature");
    expect(err({ ...PARENT, id: PARENT.id.toUpperCase() })).toBe("signature");
    expect(err({ ...PARENT, pubkey: PARENT.pubkey.toUpperCase() })).toBe("signature");
    // P3F11-2: the sig is SNP-01's 128 lowercase hex; a re-cased copy (the signature's bytes unchanged) is no found event
    expect(err({ ...PARENT, sig: PARENT.sig.toUpperCase() })).toBe("signature");
    expect(err({ ...PARENT, kind: 1 })).toBe("malformed");
    expect(err(null)).toBe("malformed");
    expect(err({ ...PARENT, created_at: 2 ** 53 })).toBe("created-at-range");
    expect(err({ ...PARENT, created_at: 2n ** 60n })).toBe("created-at-range");
    expect(err({ ...PARENT, created_at: 1.5 })).toBe("signature");
  });

  it("tags: exactly one c, block, header; at most one auxpow; lowercase hex; unknown tags ignored", () => {
    expect(err(resign(PARENT, [...PARENT.tags, ["c", "flokicoin-regtest"]]))).toBe("malformed");
    expect(err(resign(PARENT, withTag(PARENT, "header", tag(PARENT, "header").toUpperCase())))).toBe("malformed");
    expect(err(resign(PARENT, withTag(PARENT, "header", "")))).toBe("malformed");
    expect(err(resign(PARENT, withTag(PARENT, "block", tag(PARENT, "block").toUpperCase())))).toBe("malformed");
    expect(err(resign(PARENT, PARENT.tags.filter((t) => t[0] !== "block")))).toBe("malformed");
    expect(err(resign(AUX, [...AUX.tags, ["auxpow", tag(AUX, "auxpow")]]))).toBe("malformed");
    expect(err(resign(AUX, withTag(AUX, "auxpow", "")))).toBe("malformed");
    expect(err(resign(AUX, withTag(AUX, "auxpow", `${tag(AUX, "auxpow")}0`)))).toBe("malformed");
    expect(err(resign(PARENT, [...PARENT.tags, ["x"], ["p", "q"]]))).toBeNull();
  });

  it("chains a reader cannot check; a header that does not hash to the block; work under its own bits", () => {
    expect(err(resign(PARENT, withTag(PARENT, "c", "unknowncoin")))).toBe("chain");
    expect(err(resign(PARENT, withTag(PARENT, "c", "zchain")))).toBe("chain");
    for (const n of ["__proto__", "constructor"]) expect(defaultChainRegistry().lookup(n)).toBeUndefined();
    const hdr = tag(PARENT, "header");
    expect(err(resign(PARENT, withTag(PARENT, "header", hdr.slice(0, -2))))).toBe("hash");
    expect(err(resign(PARENT, withTag(PARENT, "block", "ab".repeat(32))))).toBe("hash");
    // the parent header on a chain whose id field it lacks still hashes; litecoin takes no auxpow
    expect(err(resign(AUX, withTag(AUX, "c", "litecoin-regtest")))).toBe("auxpow");
    expect(err(resign(AUX, AUX.tags.filter((t) => t[0] !== "auxpow")))).toBe("auxpow"); // flag set, no proof
  });

  it("AuxPoW attacks: every link the nodes check", () => {
    const a = auxOf(AUX);
    expect(err(withAux(a))).toBeNull(); // re-serialized byte for byte
    expect(toHex(auxPowBytes(a))).toBe(tag(AUX, "auxpow"));
    expect(err(withAux({ ...a, coinbaseIndex: 1 }))).toBe("auxpow");
    expect(err(withAux({ ...a, auxIndex: a.auxIndex ^ 1 }))).toBe("auxpow");
    const flip = (h: Uint8Array) => Uint8Array.from(h, (x, i) => (i === 0 ? x ^ 1 : x));
    if (a.auxBranch.length > 0) expect(err(withAux({ ...a, auxBranch: [flip(a.auxBranch[0]!), ...a.auxBranch.slice(1)] }))).toBe("auxpow");
    expect(err(withAux({ ...a, coinbaseBranch: [...a.coinbaseBranch, new Uint8Array(32)] }))).toBe("auxpow");
    expect(err(withAux({ ...a, parentHash: new Uint8Array(32) }))).toBeNull(); // carried, not checked — as by the nodes
    const raw = fromHex(tag(AUX, "auxpow"));
    expect(err(resign(AUX, withTag(AUX, "auxpow", toHex(raw.subarray(0, raw.length - 1)))))).toBe("auxpow");
    expect(err(resign(AUX, withTag(AUX, "auxpow", `${toHex(raw)}00`)))).toBe("auxpow");
  });

  it("AuxPoW encoding: minimal compact sizes, at most 30 hashes a branch, at most 65 535 bytes (auxpow-size)", () => {
    const a = auxOf(AUX);
    const raw = auxPowBytes(a);
    const cbEnd = a.coinbase.length + 32;
    // the coinbase branch count as 0xfd 0x00 0x00 (not minimal)
    const nonMinimal = new Uint8Array([...raw.subarray(0, cbEnd), 0xfd, a.coinbaseBranch.length, 0, ...raw.subarray(cbEnd + 1)]);
    expect(parseAuxPoW(nonMinimal)).toMatchObject({ ok: false, error: "auxpow" });
    expect(() => auxPowBytes({ ...a, auxBranch: Array.from({ length: 31 }, () => new Uint8Array(32)) })).toThrow(RangeError);
    const long = new Uint8Array([...raw.subarray(0, cbEnd), 31, ...new Uint8Array(32 * 31 + 4), 0, 0, 0, 0, 0, ...a.parent]);
    expect(parseAuxPoW(long)).toMatchObject({ ok: false, error: "auxpow" });
    expect(parseAuxPoW(new Uint8Array(MAX_AUXPOW + 1))).toMatchObject({ ok: false, error: "auxpow-size" });
    expect(parseAuxPoW(new Uint8Array(MAX_AUXPOW))).toMatchObject({ ok: false, error: "auxpow" });
    // a size past the cap is refused from the tag's length, before decoding (even when it is not hex)
    expect(err(resign(AUX, withTag(AUX, "auxpow", "zz".repeat(MAX_AUXPOW + 1))))).toBe("auxpow-size");
    expect(err(resign(AUX, withTag(AUX, "auxpow", "é".repeat(MAX_AUXPOW + 1))))).toBe("auxpow-size"); // bytes, not UTF-16 units
    expect(err(resign(AUX, withTag(AUX, "auxpow", "zz".repeat(MAX_AUXPOW))))).toBe("malformed");
  });

  it("Uint8Array aliasing: parsed parts are copies; a caller's later writes change nothing it verified", () => {
    const raw = fromHex(tag(AUX, "auxpow"));
    const a = parseAuxPoW(raw);
    if (!a.ok) throw new Error();
    const before = toHex(auxPowBytes(a.auxpow));
    raw.fill(0);
    expect(toHex(auxPowBytes(a.auxpow))).toBe(before);
    const p = parseFound(AUX);
    if (!p.ok) throw new Error();
    expect(verifyFound(AUX).ok).toBe(true);
    p.found.header.fill(0);
    expect(verifyFound(AUX).ok).toBe(true); // a fresh parse, fresh bytes
    expect(p.found.header.buffer).not.toBe(p.found.auxpow!.buffer);
  });

  it("fuzz: parseAuxPoW and verifyFound never throw", () => {
    const raw = fromHex(tag(AUX, "auxpow"));
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 400 }), fc.nat(raw.length), fc.nat(255), (junk, at, x) => {
        expect(() => parseAuxPoW(junk)).not.toThrow();
        const m = raw.slice();
        m[at % m.length] ^= x;
        const r = parseAuxPoW(m);
        if (r.ok) expect(() => auxPowBytes(r.auxpow)).not.toThrow();
        const e = { ...AUX, tags: withTag(AUX, "auxpow", toHex(m)) };
        expect(() => verifyFound(e)).not.toThrow();
      }),
      { numRuns: 200 },
    );
    expect(KIND_FOUND).toBe(1732);
  });
});
