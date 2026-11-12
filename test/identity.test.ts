import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  createIdentity,
  createMinerIdentity,
  createPoolIdentity,
  buildIdentityTags,
  buildIdentityContent,
  parseIdentityTags,
  parseIdentityContent,
  validateIdentityEvent,
  identityWorksAlgorithm,
  discoveryFilter,
  computeStanding,
  type StandingShare,
  type Tags,
} from "../src/index";
import { loadVector } from "./load-vector";

describe("identity (kind 10500, SNP-01)", () => {
  it("is the replaceable kind 10500", () => {
    expect(SharenoteKind.Identity).toBe(10500);
  });

  it("createMinerIdentity / createPoolIdentity default a role but stay role-neutral", () => {
    expect(createMinerIdentity().roles).toEqual(["minter"]);
    expect(createPoolIdentity().roles).toEqual(["issuer"]);
    expect(createMinerIdentity({ roles: ["minter", "issuer"] }).roles).toEqual(["minter", "issuer"]);
  });

  it("builds v/g/role/endpoint/addr tags so #g discovery is constructible", () => {
    const tags = buildIdentityTags(
      createIdentity({
        algorithms: ["sha256d", "scrypt-1024"],
        roles: ["minter", "issuer"],
        endpoints: [{ uri: "wss://a.example", type: "relay" }],
        addrs: [{ system: "21", address: "fc1qa0demo0addr" }],
      })
    );
    expect(tags).toEqual([
      ["v", "1"], ["g", "sha256d"], ["g", "scrypt-1024"],
      ["role", "minter"], ["role", "issuer"],
      ["endpoint", "wss://a.example", "relay"],
      ["addr", "21", "fc1qa0demo0addr"],
    ]);
  });

  it("round-trips tags and profile content; ignores unknown tags", () => {
    const identity = createIdentity({
      algorithms: ["sha256d"],
      roles: ["minter"],
      addrs: [{ system: "21", address: "fc1q" }],
      profile: { name: "DeltaWorks", about: "sha256d prover", picture: "", website: "https://delta.example" },
    });
    const content = buildIdentityContent(identity);
    const parsed = parseIdentityTags([...buildIdentityTags(identity), ["x-unknown", "ignored"]]);
    parseIdentityContent(content, parsed);
    expect(parsed.algorithms).toEqual(["sha256d"]);
    expect(parsed.addrs).toEqual([{ system: "21", address: "fc1q" }]);
    expect(parsed.profile.name).toBe("DeltaWorks");
    expect(parsed.profile.website).toBe("https://delta.example");
  });

  it("discoveryFilter builds the relay-native #g filter", () => {
    expect(discoveryFilter(["sha256d", "scrypt-1024"])).toEqual({
      kinds: [10500],
      "#g": ["sha256d", "scrypt-1024"],
    });
  });

  describe("validateIdentityEvent (V3)", () => {
    it("accepts a valid identity and rejects shape violations", () => {
      const ok: Tags = [["v", "1"], ["g", "sha256d"], ["addr", "21", "fc1q"]];
      expect(() => validateIdentityEvent("", ok)).not.toThrow();
      expect(() => validateIdentityEvent('{"name":"x"}', ok)).not.toThrow();
      expect(() => validateIdentityEvent("not json", ok)).toThrow(/JSON/);
      expect(() => validateIdentityEvent("", [["g", "sha256d"]])).toThrow(/one v/);
      expect(() => validateIdentityEvent("", [["v", "1"], ["g", "SHA256D"]])).toThrow(/lowercase/);
      expect(() => validateIdentityEvent("", [["v", "1"], ["addr", "2a", "fc1q"]])).toThrow(/decimal/);
    });
  });
});

describe("snp02-identity.json conformance", () => {
  interface Identity {
    pubkey: string;
    tags: Tags;
  }
  interface Share {
    signer: string;
    g: string;
    preimage_hex?: string;
    content_hex?: string;
    H_hex: string;
    expect: string;
    note: string;
  }
  interface Vector {
    identities: Identity[];
    discovery: Array<{ filter_g: string; expect_pubkeys: string[] }>;
    standing_algorithm: string;
    shares: Share[];
    expected_standing: Record<string, Record<string, { n: number; d_sum: string; label: string }>>;
  }
  const { data: v, canonicalMatches } = loadVector<Vector>("snp02-identity.json");

  it("bundled copy is byte-identical to the canonical nips vector", () => {
    if (canonicalMatches !== null) expect(canonicalMatches).toBe(true);
  });

  it("#g discovery returns exactly the identities that declare the algorithm", () => {
    const parsed = v.identities.map((i) => ({ pubkey: i.pubkey, identity: parseIdentityTags(i.tags) }));
    for (const d of v.discovery) {
      const matched = parsed.filter((p) => identityWorksAlgorithm(p.identity, d.filter_g)).map((p) => p.pubkey);
      expect(matched.sort()).toEqual([...d.expect_pubkeys].sort());
    }
  });

  it("each share verdict and recomputed H match the vector", async () => {
    const { verifySharenote, proofHash } = await import("../src/index");
    for (const s of v.shares) {
      const content = s.preimage_hex ?? s.content_hex!;
      const result = verifySharenote({ pubkey: s.signer, content, tags: [["g", s.g]] });
      expect(result.verdict, s.note).toBe(s.expect);
      expect(proofHash(content, s.g), s.note).toBe(s.H_hex);
    }
  });

  it("computes standing: ATTRIBUTED-only, one algorithm, dedup by H, exact D-sum", () => {
    const alg = v.standing_algorithm;
    for (const [pubkey, perAlg] of Object.entries(v.expected_standing)) {
      const expected = perAlg[alg];
      const shares: StandingShare[] = v.shares
        .filter((s) => s.signer === pubkey)
        .map((s) => ({ pubkey, content: s.preimage_hex ?? s.content_hex!, tags: [["g", s.g]] }));
      const standing = computeStanding(shares, alg);
      expect(standing.n).toBe(expected.n);
      expect(standing.dSum.toString()).toBe(expected.d_sum);
      expect(standing.label).toBe(expected.label);
    }
  });
});

// `SharenoteError` is the single error type surfaced across identity helpers.
it("throws SharenoteError on an invalid identity event", () => {
  expect(() => validateIdentityEvent("", [["g", "sha256d"]])).toThrow(SharenoteError);
});
