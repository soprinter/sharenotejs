// The parity CLI (scripts/vectors-cli.mjs, run on the built package) over the fixtures: its canonical output is
// deterministic, and the outcomes it computes agree with what each vector file states (as go-sharenote's
// cmd/sharenote-vectors main_test.go checks its own).
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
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

describe("parity CLI over the vectors", () => {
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
  });

  it("snp04: rules, failing checks and the split", () => {
    const got = outcomes("snp04.json");
    const want = vector("snp04.json");
    want.invalid_offers.forEach((r: { rule: string }, i: number) => expect(got.invalid_offers[i].rule).toBe(r.rule));
    want.not_answering.forEach((r: { fails_check: string }, i: number) => expect(got.not_answering[i].fails).toBe(r.fails_check));
    const amounts = want.split.amounts;
    for (const [name, c] of Object.entries<{ identity: string }>(want.contributions)) expect(got.split[c.identity], name).toBe(amounts[name]);
    expect(got.duplicate.counted).toBe(false);
  });

  it("snp05: audit findings and invoices", () => {
    const got = outcomes("snp05.json");
    const want = vector("snp05.json");
    want.receipts.forEach((r: { case: string; expect: string[] }, i: number) => expect(got.receipts[i].findings, r.case).toEqual([...r.expect].sort()));
    expect(got.equivocation.second_receipt_alone).toEqual(want.equivocation.second_receipt_alone);
    want.destination_request.invoices.forEach((c: { pay: boolean }, i: number) => expect(got.destination_request.invoices[i].pay).toBe(c.pay));
    expect(got.destination_request.owed_msat).toBe(want.destination_request.owed_msat);
  });

  it("snp06: delivery checks and the cost", () => {
    const got = outcomes("snp06.json");
    const want = vector("snp06.json");
    want.rejected.forEach((r: { case: string; check: number }, i: number) => expect(got.rejected[i].check, r.case).toBe(r.check));
    expect(got.order.cost).toBe(want.cost.amount);
    expect(got.delivered.every((d: { passes: boolean }) => d.passes)).toBe(true);
  });

  it("snp07: dropped templates and the job", () => {
    const got = outcomes("snp07.json");
    const want = vector("snp07.json");
    want.dropped.forEach((r: { case: string; check: number }, i: number) => expect(got.dropped[i].check, r.case).toBe(r.check));
    for (const k of ["coinbase", "header", "merkle_root", "commitment"]) expect(got.job[k], k).toBe(want.job[k]);
    expect(got.job.note).toBe(want.note.record);
    expect(got.template.check).toBeNull();
  });

  it("snp08: every step's statuses", () => {
    const got = outcomes("snp08.json");
    vector("snp08.json").steps.forEach((s: { case: string; expect: unknown[] }, i: number) => expect(got.steps[i].statuses, s.case).toEqual(s.expect));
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
