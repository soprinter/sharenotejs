#!/usr/bin/env node
// Keep test/fixtures/vectors in step with the snps repository's vectors/*.json at the commit checked out there.
//
//   node scripts/vectors.mjs check [snps-dir]   # fail unless every fixture equals the snps copy
//   node scripts/vectors.mjs sync  [snps-dir]   # copy the snps files in and rewrite MANIFEST
//
// snps-dir defaults to $SNPS_DIR, then ../snps. The files are read from the committed ref $SNPS_REF (default
// "HEAD") with git, so edits in progress in the snps working tree never leak in. MANIFEST records the SHA-256 of
// each fixture, so the test suite proves the fixtures untouched even where snps is not checked out.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = join(root, "test", "fixtures", "vectors");
const [mode = "check", arg] = process.argv.slice(2);
const snps = resolve(arg ?? process.env.SNPS_DIR ?? join(root, "..", "snps"));
const ref = process.env.SNPS_REF ?? "HEAD";
const sha = (b) => createHash("sha256").update(b).digest("hex");
const git = (...args) => execFileSync("git", ["-C", snps, ...args], { maxBuffer: 1 << 26 });

if (!existsSync(join(snps, ".git"))) {
  console.error(`no snps git checkout at ${snps}`);
  process.exit(2);
}
const names = git("ls-tree", "--name-only", `${ref}:vectors`).toString().split("\n").filter((n) => n.endsWith(".json")).sort();
const theirs = (n) => git("show", `${ref}:vectors/${n}`);
if (mode === "sync") {
  for (const n of names) writeFileSync(join(fixtures, n), theirs(n));
  writeFileSync(join(fixtures, "MANIFEST"), names.map((n) => `${sha(readFileSync(join(fixtures, n)))}  ${n}\n`).join(""));
  console.log(`synced ${names.length} vector files from ${snps} ${ref}`);
} else if (mode === "check") {
  const local = readdirSync(fixtures).filter((n) => n.endsWith(".json")).sort();
  const bad = [];
  if (local.join() !== names.join()) bad.push(`file sets differ: ${local.join()} vs ${names.join()}`);
  for (const n of names) if (existsSync(join(fixtures, n)) && sha(readFileSync(join(fixtures, n))) !== sha(theirs(n))) bad.push(`${n} differs`);
  if (bad.length) {
    console.error(bad.join("\n"));
    process.exit(1);
  }
  console.log(`ok: ${names.length} vector files equal ${snps} ${ref}`);
} else {
  console.error("usage: vectors.mjs check|sync [snps-dir]");
  process.exit(2);
}
