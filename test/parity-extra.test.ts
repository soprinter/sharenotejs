// go-sharenote scripts/parity/extra.json (copied byte for byte into test/fixtures/parity at go-sharenote p3/integration
// 7b6e673; unchanged at 0e1d8b8 and 77fae94) and the Go reference CLI's canonical output over it (extra.go.json, `go run
// ./cmd/sharenote-vectors extra.json` at 0e1d8b8, P3 R2, byte-identical at 77fae94, P3 R3; both regenerated at go-sharenote
// p3/integration b980652, P3 R11, with its long digit-run cases; again at n2/sdk-followup 8278fac, N2, payment_msat;
// both SHA-256s in MANIFEST): this SDK's parity CLI prints exactly the same bytes, so the
// cross-SDK run's extra.json check holds even where go-sharenote is not checked out.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const DIR = join(__dirname, "fixtures", "parity");
const CLI = join(__dirname, "..", "scripts", "vectors-cli.mjs");

describe("extra.json", () => {
  it("the fixtures are untouched (MANIFEST)", () => {
    for (const line of readFileSync(join(DIR, "MANIFEST"), "utf8").trim().split("\n")) {
      const [sum, name] = line.split(/\s+/);
      expect(createHash("sha256").update(readFileSync(join(DIR, name!))).digest("hex"), name).toBe(sum);
    }
  });

  it("the parity CLI's output is byte-identical to the Go reference's", () => {
    const r = spawnSync(process.execPath, [CLI, join(DIR, "extra.json")], { encoding: "utf8", maxBuffer: 1 << 26 });
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    const want = readFileSync(join(DIR, "extra.go.json"), "utf8");
    if (r.stdout !== want) {
      const got = JSON.parse(r.stdout).cases as unknown[];
      const exp = JSON.parse(want).cases as unknown[];
      exp.forEach((c, i) => expect(got[i], JSON.stringify((c as { case: string }).case)).toEqual(c));
    }
    expect(r.stdout).toBe(want);
  });
});
