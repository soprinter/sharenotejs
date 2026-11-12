/**
 * SNP-10 header-class **Tier-2** attribution (`sha256d-btcheader-id`).
 *
 * Reproduces `vectors/header-class-tier2.json`: the inclusion-proof verifier
 * returns `ATTRIBUTED` for the main case (and recomputes the vector's `H`),
 * `REJECT` for a non-folding branch and a tampered identity commitment, and
 * `UNATTRIBUTED` for the Tier-1 variant of the same header. Mirrors check.py's
 * `verify_tier2`.
 */
import { describe, expect, it } from "vitest";

import { verifySharenote } from "../src/index";
import { loadVector } from "./load-vector";

interface Attributed {
  g: string;
  pubkey: string;
  header: string;
  coinbase: string;
  branch: string[];
  target: string;
  o: string;
  c: string;
  b: string;
  merkle_root: string;
  H: string;
  verdict: string;
}

interface Vector {
  attributed: Attributed;
  negatives: {
    bad_branch: { branch: string[]; verdict: string };
    tier1_same_header: { g: string; verdict: string };
    tampered_identity: { committed_pubkey: string; verdict: string };
  };
}

const { data: v, canonicalMatches } = loadVector<Vector>("header-class-tier2.json");
const at = v.attributed;

/** Build a kind-1733 header-class event from the attributed case, with overrides. */
function buildEvent(over: { g?: string; branch?: string[]; coinbase?: string } = {}) {
  const branch = over.branch ?? at.branch;
  return {
    pubkey: at.pubkey,
    content: at.header,
    tags: [
      ["v", "1"],
      ["g", over.g ?? at.g],
      ["target", at.target],
      ["o", at.o],
      ["c", at.c],
      ["b", at.b],
      ["coinbase", over.coinbase ?? at.coinbase],
      ["branch", ...branch],
    ] as string[][],
  };
}

describe("header-class-tier2.json conformance", () => {
  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  it("recomputes H and the header merkle-root field from the vector", () => {
    const res = verifySharenote(buildEvent());
    expect(res.H).toBe(at.H);
    // header[36:68] is the merkle-root field the inclusion proof folds to.
    expect(at.header.slice(72, 136)).toBe(at.merkle_root);
  });

  it("ATTRIBUTED when all three inclusion-proof steps pass", () => {
    const res = verifySharenote(buildEvent());
    expect(res.verdict).toBe(at.verdict); // ATTRIBUTED
    expect(res.algorithm).toBe("sha256d-btcheader-id");
    expect(res.H).toBe(at.H);
  });

  it("REJECT for a branch that does not fold to the header merkle root", () => {
    const res = verifySharenote(buildEvent({ branch: v.negatives.bad_branch.branch }));
    expect(res.verdict).toBe(v.negatives.bad_branch.verdict); // REJECT
  });

  it("REJECT when the coinbase commits a pubkey != the share signer", () => {
    // Splice the tampered commitment in after the SNID marker (53 4e 49 44),
    // keeping the real signer: committed != signer ⇒ fail-closed REJECT.
    const marker = "534e4944";
    const idx = at.coinbase.indexOf(marker);
    const committed = v.negatives.tampered_identity.committed_pubkey;
    const tampered =
      at.coinbase.slice(0, idx + marker.length) +
      committed +
      at.coinbase.slice(idx + marker.length + committed.length);
    const res = verifySharenote(buildEvent({ coinbase: tampered }));
    expect(res.verdict).toBe(v.negatives.tampered_identity.verdict); // REJECT
  });

  it("UNATTRIBUTED for the Tier-1 (sha256d-btcheader) variant of the same header", () => {
    const res = verifySharenote(buildEvent({ g: v.negatives.tier1_same_header.g }));
    expect(res.verdict).toBe(v.negatives.tier1_same_header.verdict); // UNATTRIBUTED
    expect(res.algorithm).toBe("sha256d-btcheader");
  });
});
