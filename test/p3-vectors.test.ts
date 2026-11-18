// The P3 vector files (go-sharenote testdata/vectors-p3, copied into test/fixtures/vectors-p3 with MANIFEST): the
// parity CLI, run on the built package, computes for every case exactly its `expect` — the same outcome names and
// values the Go reference states — and its output is canonical and deterministic.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { P3_FIXTURES, p3Vector } from "./helpers.js";

const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

const FILES = { "snp03-nsp.json": 110, "snp04-pricing.json": 113, "snp05-zaps.json": 108, "snp06-zap.json": 168 } as const;

/**
 * KNOWN MISMATCH with go-sharenote (reported, not hidden): this SDK refuses every event whose created_at is past
 * 2^53 − 1 (a JS number does not hold it exactly; verifyEvent requires a safe integer), so an offer created at 2^53 is
 * not valid here and the reference's "no period" outcome for it cannot be computed. The case is run on its own and its
 * refusal asserted; every other case must give exactly its expected outcome.
 */
const KNOWN_MISMATCH: Record<string, string[]> = { "snp04-pricing.json": ["period: an offer created at 2^53: no period"] };

function run(path: string) {
  return spawnSync(process.execPath, [CLI, path], { encoding: "utf8", maxBuffer: 1 << 26 });
}

describe.each(Object.entries(FILES))("%s", (name, count) => {
  const v = p3Vector(name);
  const skip = KNOWN_MISMATCH[name] ?? [];
  it(`every one of its ${count} cases gives its expected outcome${skip.length ? ` (${skip.length} known mismatch)` : ""}`, () => {
    expect(v.cases.length).toBe(count);
    let path = join(P3_FIXTURES, name);
    if (skip.length) {
      path = join(mkdtempSync(join(tmpdir(), "p3-")), name);
      writeFileSync(path, JSON.stringify({ ...v, cases: v.cases.filter((c: { case: string }) => !skip.includes(c.case)) }));
    }
    const r = run(path);
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(run(path).stdout).toBe(r.stdout);
    const got = JSON.parse(r.stdout).cases as Record<string, unknown>[];
    const want = v.cases.filter((c: { case: string }) => !skip.includes(c.case));
    expect(got.length).toBe(count - skip.length);
    want.forEach((c: { case: string; kind: string; expect: Record<string, unknown> }, i: number) => {
      expect(got[i], `${c.kind} ${c.case}`).toEqual({ ...c.expect, case: c.case, kind: c.kind });
    });
  });

  it.each(skip)("known mismatch: %s — refused here (created_at past 2^53 − 1)", (cs) => {
    const path = join(mkdtempSync(join(tmpdir(), "p3-")), name);
    writeFileSync(path, JSON.stringify({ ...v, cases: v.cases.filter((c: { case: string }) => c.case === cs) }));
    const r = run(path);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("invalid offer: signed");
  });
});
