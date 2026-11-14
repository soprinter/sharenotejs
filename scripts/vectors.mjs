#!/usr/bin/env node
// Keep test/fixtures/vectors in step with the snps repository's vectors/*.json.
//
//   node scripts/vectors.mjs check [snps-dir]   # fail unless every fixture equals the snps copy
//   node scripts/vectors.mjs sync  [snps-dir]   # copy the snps files in and rewrite MANIFEST
//
// snps-dir defaults to $SNPS_DIR, then ../snps. MANIFEST records the SHA-256 of each fixture, so the
// test suite can prove the fixtures are untouched even where the snps repository is not checked out.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = join(root, "test", "fixtures", "vectors");
const [mode = "check", arg] = process.argv.slice(2);
const snps = resolve(arg ?? process.env.SNPS_DIR ?? join(root, "..", "snps"));
const source = join(snps, "vectors");
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");

if (!existsSync(source)) {
  console.error(`no snps vectors at ${source}`);
  process.exit(2);
}
const names = readdirSync(source).filter((n) => n.endsWith(".json")).sort();
if (mode === "sync") {
  for (const n of names) copyFileSync(join(source, n), join(fixtures, n));
  writeFileSync(join(fixtures, "MANIFEST"), names.map((n) => `${sha(join(fixtures, n))}  ${n}\n`).join(""));
  console.log(`synced ${names.length} vector files from ${source}`);
} else if (mode === "check") {
  const local = readdirSync(fixtures).filter((n) => n.endsWith(".json")).sort();
  const bad = [];
  if (local.join() !== names.join()) bad.push(`file sets differ: ${local.join()} vs ${names.join()}`);
  for (const n of names) if (existsSync(join(fixtures, n)) && sha(join(fixtures, n)) !== sha(join(source, n))) bad.push(`${n} differs`);
  if (bad.length) {
    console.error(bad.join("\n"));
    process.exit(1);
  }
  console.log(`ok: ${names.length} vector files equal ${source}`);
} else {
  console.error("usage: vectors.mjs check|sync [snps-dir]");
  process.exit(2);
}
