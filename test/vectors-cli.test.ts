// The parity CLI (scripts/vectors-cli.mjs, run on the built package) over the fixtures: its canonical output is
// deterministic, and the outcomes it computes agree with what each vector file states (as go-sharenote's
// cmd/sharenote-vectors main_test.go checks its own).
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FIXTURES, vector } from "./helpers.js";

const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

function cli(path: string) {
  return spawnSync(process.execPath, [CLI, path], { encoding: "utf8" });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function outcomes(name: string): any {
  const r = cli(join(FIXTURES, name));
  expect(r.stderr).toBe("");
  expect(r.status).toBe(0);
  expect(r.stdout.endsWith("}\n")).toBe(true);
  expect(r.stdout.slice(0, -1)).not.toMatch(/\s(?=(?:[^"]*"[^"]*")*[^"]*$)/); // no whitespace outside strings
  expect(cli(join(FIXTURES, name)).stdout).toBe(r.stdout); // deterministic
  const parsed = JSON.parse(r.stdout);
  expect(r.stdout).toBe(`${canonical(parsed)}\n`); // keys sorted at every level
  return parsed;
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v !== null && typeof v === "object")
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  return JSON.stringify(v);
}

/** The newest modification time of the files under dir, in ms. */
function newest(dir: string): number {
  return Math.max(...readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => statSync(join(e.parentPath, e.name)).mtimeMs));
}

describe("parity CLI over the vectors", () => {
  // R5-D-10: the CLI loads dist/; one older than src/ would test stale code (`yarn test` builds first: pretest)
  beforeAll(() => {
    const root = join(__dirname, "..");
    const dist = statSync(join(root, "dist", "index.js"), { throwIfNoEntry: false });
    if (!dist || dist.mtimeMs < newest(join(root, "src"))) throw new Error("dist/ is missing or older than src/: run yarn build (yarn test does, as pretest)");
  });

  it("snp01: records, events and splits", () => {
    const got = outcomes("snp01.json");
    const want = vector("snp01.json");
    want.records.forEach((r: { verdict: string }, i: number) => expect(got.records[i].verdict, `record ${i}`).toBe(r.verdict));
    want.events.forEach((r: { verdict: string }, i: number) => expect(got.events[i].verdict, `event ${i}`).toBe(r.verdict));
    want.split.forEach((r: { shares: number[] }, i: number) => expect(got.split[i].shares).toEqual(r.shares));
    want.zbits.forEach((z: { zbit: string }, i: number) => expect(got.zbits[i].zbit).toBe(z.zbit));
    expect(got.worked_example.verdict).toBe("ATTRIBUTED");
  });

  it("snp02: merged notes and their rejects", () => {
    const got = outcomes("snp02-merged.json");
    const want = vector("snp02-merged.json");
    want.vectors.forEach((w: { H: string; aux_root: string; rejects: { case: string; check: string }[] }, i: number) => {
      expect(got.vectors[i].H).toBe(w.H);
      expect(got.vectors[i].aux_root).toBe(w.aux_root);
      w.rejects.forEach((r, j) => expect(got.vectors[i].rejects[j].check, r.case).toBe(r.check));
    });
  });

  it("snp03: every announcement is valid, at its address", () => {
    const got = outcomes("snp03.json");
    const want = vector("snp03.json").addresses;
    for (const k of ["provider", "nsp", "pay", "pay_lightning"]) expect(got[k], k).toMatchObject({ valid: true, address: want[k] });
    const v = vector("snp03.json");
    v.withdrawal.forEach((c: { case: string; withdrawn: boolean; expired: boolean }, i: number) =>
      expect(got.withdrawal[i], c.case).toEqual({ case: c.case, withdrawn: c.withdrawn, expired: c.expired, live: !c.withdrawn && !c.expired }));
    v.expiration_edges.forEach((c: { case: string; valid: boolean }, i: number) => expect(got.expiration_edges[i], c.case).toEqual({ case: c.case, valid: c.valid }));
    expect(got.tag_edges).toEqual(v.tag_edges.map((c: { case: string; valid: boolean }) => ({ case: c.case, valid: c.valid })));
  });

  it("snp04: rules, failing checks and the split", () => {
    const got = outcomes("snp04.json");
    const want = vector("snp04.json");
    want.invalid_offers.forEach((r: { rule: string }, i: number) => expect(got.invalid_offers[i].rule).toBe(r.rule));
    want.not_answering.forEach((r: { fails_check: string }, i: number) => expect(got.not_answering[i].fails).toBe(r.fails_check));
    const amounts = want.split.amounts;
    for (const [name, c] of Object.entries<{ identity: string }>(want.contributions)) expect(got.split[c.identity], name).toBe(amounts[name]);
    expect(got.duplicate.counted).toBe(false);
    expect(got.offer_edges).toEqual(want.offer_edges.map((c: { case: string; valid: boolean }) => ({ case: c.case, valid: c.valid })));
  });

  it("snp05: audit findings and invoices", () => {
    const got = outcomes("snp05.json");
    const want = vector("snp05.json");
    want.receipts.forEach((r: { case: string; expect: string[] }, i: number) => expect(got.receipts[i].findings, r.case).toEqual([...r.expect].sort()));
    expect(got.equivocation.second_receipt_alone).toEqual(want.equivocation.second_receipt_alone);
    want.destination_request.invoices.forEach((c: { pay: boolean }, i: number) => expect(got.destination_request.invoices[i].pay).toBe(c.pay));
    expect(got.destination_request.owed_msat).toBe(want.destination_request.owed_msat);
    expect(got.malformed).toEqual(want.malformed.map((c: { case: string; malformed: boolean }) => ({ case: c.case, malformed: c.malformed })));
    expect(got.equivocation_pairs).toEqual(
      want.equivocation_pairs.map((c: { case: string; equivocation: boolean; cutoff: number; expect: string[][] }) => ({
        case: c.case,
        equivocation: c.equivocation,
        cutoff: c.cutoff,
        findings: c.expect.map((f) => [...f].sort()),
      })),
    );
  });

  it("snp06: delivery checks and the cost", () => {
    const got = outcomes("snp06.json");
    const want = vector("snp06.json");
    want.rejected.forEach((r: { case: string; check: number }, i: number) => expect(got.rejected[i].check, r.case).toBe(r.check));
    expect(got.order.cost).toBe(want.cost.amount);
    expect(got.delivered.every((d: { passes: boolean }) => d.passes)).toBe(true);
    expect(got.provider_invoices).toEqual(want.provider_invoices.map((c: { case: string; expiry: number | null; ok: boolean }) => ({ case: c.case, expiry: c.expiry, ok: c.ok })));
    want.decisions.forEach((c: { case: string; expect: { action: string; reason: string | null } }, i: number) => expect(got.decisions[i], c.case).toEqual({ case: c.case, ...c.expect }));
    want.provider_script.steps.forEach((c: { case: string; expect: unknown[] }, i: number) => expect(got.provider_script[i].messages, c.case).toEqual(c.expect));
    want.quotes.forEach((c: { case: string; expect: { pay: boolean; reason: string | null } }, i: number) => expect(got.quotes[i], c.case).toEqual({ case: c.case, ...c.expect }));
    // R5-D-11: the replacement rule and the split
    expect(got.status_merge).toEqual(want.status_merge.map((c: { case: string; expect: unknown }) => ({ case: c.case, merged: c.expect })));
    expect(got.status_split).toEqual(want.status_split.map((c: { case: string; expect: unknown }) => ({ case: c.case, parts: c.expect })));
  });

  it("snp07: dropped templates and the job", () => {
    const got = outcomes("snp07.json");
    const want = vector("snp07.json");
    want.dropped.forEach((r: { case: string; check: number }, i: number) => expect(got.dropped[i].check, r.case).toBe(r.check));
    want.versions.forEach((r: { case: string; check: number | null }, i: number) => expect(got.versions[i].check, r.case).toBe(r.check));
    for (const k of ["coinbase", "header", "merkle_root", "commitment"]) expect(got.job[k], k).toBe(want.job[k]);
    expect(got.job.note).toBe(want.note.record);
    expect(got.template.check).toBeNull();
  });

  it("snp08: every step's statuses", () => {
    const got = outcomes("snp08.json");
    const want = vector("snp08.json");
    want.steps.forEach((s: { case: string; expect: unknown[] }, i: number) => expect(got.steps[i].statuses, s.case).toEqual(s.expect));
    expect(got.ask_edges).toEqual(want.ask_edges.map((c: { case: string; valid: boolean }) => ({ case: c.case, valid: c.valid })));
    expect(got.report_requests).toEqual(want.report_requests.map((c: { case: string; expect: string }) => ({ case: c.case, answer: c.expect })));
    // R-0: a report with the old mining tag is not valid now (vectors-p3/snp08-reports.json ports them)
    const legacy = (c: { rumor: { tags: string[][] } }) => c.rumor.tags.some((t) => t[0] === "mining");
    expect(got.reports).toEqual(want.reports.map((c: { case: string; valid: boolean; rumor: { tags: string[][] } }) => ({ case: c.case, valid: legacy(c) ? false : c.valid })));
  });

  it("snp08-reports (P3): every case's outcome is exactly its expect", () => {
    const path = join(FIXTURES, "..", "vectors-p3", "snp08-reports.json");
    const r = cli(path);
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    const got = JSON.parse(r.stdout);
    expect(r.stdout).toBe(`${canonical(got)}\n`);
    const want = JSON.parse(readFileSync(path, "utf8")).cases;
    expect(got.cases.length).toBe(want.length);
    want.forEach((c: { case: string; kind: string; expect: Record<string, unknown> }, i: number) => expect(got.cases[i], c.case).toEqual({ case: c.case, kind: c.kind, ...c.expect }));
  });

  it("snp09: payments and the header", () => {
    const got = outcomes("snp09.json");
    const want = vector("snp09.json");
    want.payments.forEach((p: { case: string; status: number; error?: string; check?: number }, i: number) =>
      expect(got.payments[i], p.case).toMatchObject({ status: p.status, error: p.error ?? null, check: p.check ?? null }),
    );
    expect(got.price.header).toBe(want.price_header);
    expect(want.price_edges.length).toBeGreaterThan(0);
    expect(got.price_edges).toEqual(want.price_edges.map((e: { case: string; valid: boolean }) => ({ case: e.case, valid: e.valid })));
    expect(want.schedule_edges.length).toBeGreaterThan(0);
    expect(got.schedule_edges).toEqual(
      want.schedule_edges.map((e: { case: string; valid: boolean; epoch?: number; until?: number | null; advertised?: unknown }) =>
        e.epoch !== undefined ? { case: e.case, valid: e.valid, until: e.until } : { case: e.case, valid: e.valid, advertised: e.advertised },
      ),
    );
    expect(got.binding).toBe(want.binding.hex);
    expect(got.keyed).toEqual(want.keyed.calls.map((c: { case: string; status: number; error: string | null; check: number | null }) => ({ case: c.case, status: c.status, error: c.error, check: c.check })));
    expect(got.sessions).toEqual(
      want.sessions.calls.map((c: { case: string; status: number; error: string | null; issued: boolean; covered: boolean }) => ({
        case: c.case,
        status: c.status,
        error: c.error,
        issued: c.issued,
        covered: c.covered,
      })),
    );
    expect(want.no_price.calls.length).toBeGreaterThan(0);
    expect(got.no_price).toEqual({
      status: want.no_price.status,
      mcp: want.no_price.mcp,
      calls: want.no_price.calls.map((c: { case: string; status: number; price_header: string | null }) => ({ case: c.case, status: c.status, price_header: c.price_header })),
    });
  });

  it("an extra.json of each kind", () => {
    const dir = mkdtempSync(join(tmpdir(), "vectors-cli-"));
    const p = join(dir, "extra.json");
    writeFileSync(
      p,
      JSON.stringify({
        cases: [
          { case: "readback 248z", kind: "readback", target: "0000000000000000000000000000000000000000000000000000000000000100" },
          { case: "origin", kind: "origin", url: "https://BÜCHER.Example" },
          { case: "no origin", kind: "origin", url: "https://xn--zz.example" },
          { case: "invoice", kind: "invoice", hrp: "lnbcrt2220n", network: "lnbc", owed_msat: 222000 },
          { case: "unpaid", kind: "unpaid", origin: "https://api.example", price_header: vector("snp09.json").price_header },
          { case: "counts", kind: "counts_for_reward", closes: null, first_seen: 100, published: 100 },
          { case: "price", kind: "price", header: ["g=sha256d;z=12z00;epoch=7;until=1;period=1;max=16;size=256"] },
          { case: "epochs", kind: "epochs", e0: 0, period: 1, steps: [{ now: 2 ** 32 - 2 }, { now: 2 ** 32 }, { recover: 2 ** 32 - 2 }, { recover: 1 }] },
          { case: "no schedule", kind: "epochs", e0: -1, period: 1, steps: [{ now: 0 }] },
          { case: "no price", kind: "mcp_error", json: '{"code": 503, "message": "Service Unavailable"}' },
          { case: "503.0", kind: "mcp_error", json: '{"code": 503.0, "message": "Service Unavailable"}' },
          { case: "offer", kind: "offer", event: vector("snp04.json").offer },
          { case: "offer closes 2^53", kind: "offer", event: vector("snp04.json").offer_edges.find((c: { case: string }) => c.case === "closes 2^53").offer },
          { case: "ask -0", kind: "ask", rumor: vector("snp08.json").ask_edges.find((c: { case: string }) => c.case === "priority -0").rumor },
          { case: "ask", kind: "ask", rumor: vector("snp08.json").ask_edges[0].rumor },
          { case: "report", kind: "report", rumor: { kind: 1730, pubkey: "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102", created_at: 1000, tags: [["e", "e".repeat(64)], ["state", "mining", "999"], ["work", "usual"], ["workers", "0"], ["queue", "0"]], content: "" } },
          { case: "report mining (R-0)", kind: "report", rumor: vector("snp08.json").reports[0].rumor },
          { case: "receipt", kind: "receipt", offer: vector("snp05.json").offer, receipt: vector("snp05.json").receipts[0].receipt },
          { case: "receipt two e", kind: "receipt", offer: vector("snp05.json").offer, receipt: vector("snp05.json").malformed.find((c: { case: string }) => c.case === "two e tags").receipt },
          ...[0, 7].map((i) => {
            const k = vector("snp09.json").keyed.calls[i];
            return { case: `caller proof ${i}`, kind: "caller_proof", notes: k.notes, auth: k.auth, origin: vector("snp09.json").origin, target: k.target, method: k.method, body: k.body, now: k.now };
          }),
        ],
      }),
    );
    const r = cli(p);
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout).cases).toEqual([
      { case: "readback 248z", kind: "readback", zbit: null },
      { case: "origin", kind: "origin", origin: "https://xn--bcher-kva.example" },
      { case: "no origin", kind: "origin", origin: null },
      { case: "invoice", kind: "invoice", pay: false },
      { case: "unpaid", kind: "unpaid", status: 402, error: null },
      { case: "counts", kind: "counts_for_reward", counts: true },
      {
        case: "price",
        kind: "price",
        valid: true,
        prices: [["sha256d", "12z00"]],
        epoch: 7,
        until: 1,
        period: 1,
        max: 16,
        size: 256,
        keyed: false,
        session: 0,
        header: "g=sha256d;z=12z00;epoch=7;until=1;period=1;max=16", // size 256 is not sent
        mcp: [{ g: "sha256d", z: "12z00", epoch: 7, until: 1, period: 1, max: 16 }],
      },
      {
        case: "epochs",
        kind: "epochs",
        valid: true,
        steps: [
          { advertised: { epoch: 2 ** 32 - 2, until: 2 ** 32 - 1, accepting: true }, highest: 2 ** 32 - 2 },
          { advertised: null, highest: 2 ** 32 - 2 },
          { ok: false, highest: 2 ** 32 - 2 },
          { ok: true, highest: 2 ** 32 - 2 },
        ],
      },
      { case: "no schedule", kind: "epochs", valid: false, steps: [] },
      { case: "no price", kind: "mcp_error", no_price: true, price_header: null, error: null },
      { case: "503.0", kind: "mcp_error", no_price: false, price_header: null, error: null },
      { case: "offer", kind: "offer", valid: true },
      { case: "offer closes 2^53", kind: "offer", valid: false },
      { case: "ask -0", kind: "ask", valid: false },
      { case: "ask", kind: "ask", valid: true },
      { case: "report", kind: "report", valid: true },
      { case: "report mining (R-0)", kind: "report", valid: false },
      { case: "receipt", kind: "receipt", malformed: false },
      { case: "receipt two e", kind: "receipt", malformed: true },
      { case: "caller proof 0", kind: "caller_proof", ok: true },
      { case: "caller proof 7", kind: "caller_proof", ok: false },
    ]);
  });

  it("refuses a file it has no outcomes for, and wrong usage", () => {
    const dir = mkdtempSync(join(tmpdir(), "vectors-cli-"));
    const p = join(dir, "other.json");
    writeFileSync(p, "{}");
    const r = cli(p);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("no outcomes defined for other.json");
    expect(spawnSync(process.execPath, [CLI], { encoding: "utf8" }).status).toBe(2);
  });
});
