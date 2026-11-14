import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { FIXTURES } from "./helpers.js";

const sha = (p: string) => createHash("sha256").update(readFileSync(p)).digest("hex");
const snps = resolve(process.env.SNPS_DIR ?? join(__dirname, "..", "..", "snps"), "vectors");

describe("conformance fixtures", () => {
  const manifest = readFileSync(join(FIXTURES, "MANIFEST"), "utf8").trim().split("\n").map((l) => l.split(/\s+/));
  const files = readdirSync(FIXTURES).filter((n) => n.endsWith(".json")).sort();

  it("MANIFEST lists every fixture with its SHA-256", () => {
    expect(manifest.map(([, n]) => n).sort()).toEqual(files);
    for (const [h, n] of manifest) expect(sha(join(FIXTURES, n!)), n).toBe(h);
  });

  it("covers every snps vector file", () => {
    expect(files).toEqual([
      "snp01.json", "snp02-merged.json", "snp03.json", "snp04.json", "snp05.json",
      "snp06.json", "snp07.json", "snp08.json", "snp09.json",
    ]);
  });

  // The snps repository is a sibling checkout locally; where it is present, the copies must be byte-identical.
  it.runIf(existsSync(snps))("equals the snps repository's vectors byte for byte", () => {
    const theirs = readdirSync(snps).filter((n) => n.endsWith(".json")).sort();
    expect(files).toEqual(theirs);
    for (const n of theirs) expect(sha(join(FIXTURES, n)), n).toBe(sha(join(snps, n)));
  });
});
