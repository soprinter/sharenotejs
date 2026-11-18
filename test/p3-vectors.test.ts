// The P3 vector files (go-sharenote testdata/vectors-p3, copied into test/fixtures/vectors-p3 with MANIFEST): the
// parity CLI, run on the built package, computes for every case exactly its `expect` — the same outcome names and
// values the Go reference states — and its output is canonical and deterministic.
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { P3_FIXTURES, p3Vector } from "./helpers.js";

const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

const FILES = { "snp03-nsp.json": 112, "snp04-pricing.json": 114, "snp05-zaps.json": 110, "snp06-zap.json": 170, "snp08-asks.json": 39 } as const;

describe.each(Object.entries(FILES))("%s", (name, count) => {
  it(`every one of its ${count} cases gives its expected outcome`, () => {
    const path = join(P3_FIXTURES, name);
    const run = () => spawnSync(process.execPath, [CLI, path], { encoding: "utf8", maxBuffer: 1 << 26 });
    const r = run();
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(run().stdout).toBe(r.stdout); // deterministic
    const got = JSON.parse(r.stdout).cases as Record<string, unknown>[];
    const v = p3Vector(name);
    expect(v.cases.length).toBe(count);
    expect(got.length).toBe(count);
    v.cases.forEach((c: { case: string; kind: string; expect: Record<string, unknown> }, i: number) => {
      expect(got[i], `${c.kind} ${c.case}`).toEqual({ ...c.expect, case: c.case, kind: c.kind });
    });
  });
});
