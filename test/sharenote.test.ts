import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  SNOT_MAGIC,
  encodeSharenotePreimage,
  decodeSharenotePreimage,
  proofHash,
  difficultyFromHash,
  verifySharenote,
  buildSharenoteTags,
  achievedLabel,
  targetFromLabel,
  TWO_256,
} from "../src/index";
import { loadVector } from "./load-vector";

describe("sharenote core (kind 1733)", () => {
  it("is the regular immutable kind 1733", () => {
    expect(SharenoteKind.Sharenote).toBe(1733);
    expect(SNOT_MAGIC).toBe("SNOT");
  });

  it("round-trips a SNOT preimage and rejects non-canonical input", () => {
    const hex = encodeSharenotePreimage({
      algorithm: "sha256d",
      identity: "11".repeat(32),
      target: targetFromLabel("20z00"),
      binding: "",
      nonce: "000d3981",
    });
    const pre = decodeSharenotePreimage(hex);
    expect(pre.version).toBe(1);
    expect(pre.algorithm).toBe("sha256d");
    expect(pre.identity).toBe("11".repeat(32));
    expect(pre.binding).toBe("");
    expect(pre.nonce).toBe("000d3981");

    // Trailing bytes / bad magic / empty nonce are all canonical violations.
    expect(() => decodeSharenotePreimage(hex + "00")).toThrow(/trailing/);
    expect(() => decodeSharenotePreimage("deadbeef" + hex.slice(8))).toThrow(/MAGIC/);
    expect(() => encodeSharenotePreimage({ algorithm: "sha256d", identity: "11".repeat(32), target: 1n, nonce: "" })).toThrow(SharenoteError);
  });

  it("builds advisory v/g/z tags with a lowercase achieved-floor label", () => {
    const tags = buildSharenoteTags({ algorithm: "sha256d", target: targetFromLabel("34z10") });
    expect(tags).toEqual([["v", "1"], ["g", "sha256d"], ["z", "34z10"]]);
  });

  it("difficultyFromHash is D = 2^256 / to_int(H)", () => {
    const H = "00".repeat(31) + "02"; // to_int = 2
    expect(difficultyFromHash(H)).toBe(TWO_256 / 2n);
  });
});

describe("sharenote-1733.json conformance", () => {
  interface Vector {
    identity: string;
    target_label: string;
    target_hex: string;
    binding_hex: string;
    nonce_hex: string;
    preimage_hex: string;
    H_hex: string;
    achieved_label: string;
    algorithm: string;
    commits_identity: boolean;
    pubkey: string;
    verdict: string;
    negative_wrong_pubkey: string;
  }
  const { data: v, canonicalMatches } = loadVector<Vector>("sharenote-1733.json");

  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  it("reproduces the preimage_hex byte-for-byte", () => {
    const hex = encodeSharenotePreimage({
      algorithm: v.algorithm,
      identity: v.identity,
      target: v.target_hex,
      binding: v.binding_hex,
      nonce: v.nonce_hex,
    });
    expect(hex).toBe(v.preimage_hex);
    // The target label and achieved label both derive by the exact integer map.
    const pre = decodeSharenotePreimage(hex);
    expect(pre.target).toBe(v.target_hex);
  });

  it("recomputes H and the achieved label", () => {
    expect(proofHash(v.preimage_hex, v.algorithm)).toBe(v.H_hex);
    expect(achievedLabel(v.H_hex)).toBe(v.achieved_label);
  });

  it("returns the ATTRIBUTED verdict, and REJECT on a re-wrap under another key", () => {
    const ok = verifySharenote({ pubkey: v.pubkey, content: v.preimage_hex });
    expect(ok.verdict).toBe(v.verdict); // ATTRIBUTED
    expect(ok.H).toBe(v.H_hex);
    expect(ok.validEnergy).toBe(true);
    expect(ok.difficulty).toBe(TWO_256 / BigInt(`0x${v.H_hex}`));

    // Same proof, different signer → the committed identity no longer matches:
    // a forged-identity re-wrap is REJECT (fail-closed), never left uncredited.
    const bad = verifySharenote({ pubkey: v.negative_wrong_pubkey, content: v.preimage_hex });
    expect(bad.verdict).toBe("REJECT");
  });

  it("SKIPs an unknown algorithm and an unknown version", () => {
    const unknownAlgo = encodeSharenotePreimage({ algorithm: "made-up-algo", identity: v.identity, target: v.target_hex, nonce: "01" });
    expect(verifySharenote({ pubkey: v.pubkey, content: unknownAlgo }).verdict).toBe("SKIP");

    const v2 = encodeSharenotePreimage({ version: 2, algorithm: "sha256d", identity: v.identity, target: v.target_hex, nonce: "01" });
    expect(verifySharenote({ pubkey: v.pubkey, content: v2 }).verdict).toBe("SKIP");
  });
});
