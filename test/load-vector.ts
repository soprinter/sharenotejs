/**
 * Load a conformance vector, preferring the canonical copy in the sibling `nips`
 * repo and falling back to the bundled copy under `test/vectors/`, so the
 * package suite runs standalone. Returns the parsed data plus whether the
 * bundled copy is byte-identical to the canonical source (`null` when the
 * canonical copy is absent) — mirroring the cross-SDK fixture convention.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));

export function loadVector<T = unknown>(name: string): {
  data: T;
  canonicalMatches: boolean | null;
} {
  const bundled = path.resolve(dir, "vectors", name);
  const canonical = path.resolve(dir, "../../nips/vectors", name);
  const hasCanonical = fs.existsSync(canonical);
  const source = hasCanonical ? canonical : bundled;
  const data = JSON.parse(fs.readFileSync(source, "utf8")) as T;
  const canonicalMatches = hasCanonical
    ? fs.readFileSync(bundled, "utf8") === fs.readFileSync(canonical, "utf8")
    : null;
  return { data, canonicalMatches };
}
