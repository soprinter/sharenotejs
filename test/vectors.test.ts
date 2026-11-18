import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { FIXTURES, LEGACY } from "./helpers.js";

const sha = (p: string | Buffer) => createHash("sha256").update(typeof p === "string" ? readFileSync(p) : p).digest("hex");
const snps = resolve(process.env.SNPS_DIR ?? join(__dirname, "..", "..", "snps"));
const ref = process.env.SNPS_REF ?? "HEAD";
const git = (...args: string[]) => execFileSync("git", ["-C", snps, ...args], { maxBuffer: 1 << 26 });

describe("conformance fixtures", () => {
  const manifest = readFileSync(join(FIXTURES, "MANIFEST"), "utf8").trim().split("\n").map((l) => l.split(/\s+/));
  const files = readdirSync(FIXTURES).filter((n) => n.endsWith(".json")).sort();

  it("MANIFEST lists every fixture with its SHA-256", () => {
    expect(manifest.map(([, n]) => n).sort()).toEqual(files);
    for (const [h, n] of manifest) expect(sha(join(FIXTURES, n!)), n).toBe(h);
  });

  it("the frozen pre-P3 file matches its MANIFEST and nothing else is there", () => {
    const lines = readFileSync(join(LEGACY, "MANIFEST"), "utf8").trim().split("\n").map((l) => l.split(/\s+/));
    expect(lines.map(([, n]) => n)).toEqual(readdirSync(LEGACY).filter((n) => n.endsWith(".json")).sort());
    for (const [h, n] of lines) expect(sha(join(LEGACY, n!)), n).toBe(h);
  });

  it("covers every snps vector file", () => {
    expect(files).toEqual([
      "descriptors.json", "snp01-events.json", "snp01.json", "snp02-merged.json", "snp03-nsp.json", "snp03.json", "snp04.json", "snp05.json",
      "snp06.json", "snp07.json", "snp08-asks.json", "snp08.json", "snp09.json", "types.json",
    ]);
  });

  // The snps repository is a sibling checkout locally; where it is present, the copies must be byte-identical to
  // its committed $SNPS_REF (default HEAD, the branch checked out there; edits in progress in its working tree are not the spec yet).
  it.runIf(existsSync(join(snps, ".git")))("equals the snps repository's committed vectors byte for byte", () => {
    const theirs = git("ls-tree", "--name-only", `${ref}:vectors`).toString().split("\n").filter((n) => n.endsWith(".json")).sort();
    expect(files).toEqual(theirs);
    for (const n of theirs) expect(sha(join(FIXTURES, n)), n).toBe(sha(git("show", `${ref}:vectors/${n}`)));
  });
});
