/**
 * The SNP-01 validation union ({@link validateEvent}) against the redesigned
 * kinds. The prior shared `validation_tests.json` fixture encoded the removed
 * mining-specific kinds (`355xx`/`1052x`); this suite exercises the new family
 * (`1733`/`1734`/`1735`/`10500`/`20500`) with constructed events — accept cases
 * it MUST pass and forged cases it MUST reject.
 */
import { describe, expect, it } from "vitest";

import {
  SharenoteError,
  SharenoteKind,
  validateEvent,
  encodeSharenotePreimage,
  buildWorkOfferTags,
  buildAggregateTags,
  buildSplitTags,
  buildPayoutTags,
  buildIdentityTags,
  buildTelemetryTags,
  createWorkOffer,
  createAggregate,
  createSplit,
  createPayout,
  createIdentity,
  createTelemetry,
  createTelemetryUnit,
  templateMarker,
  targetFromLabel,
  type Tags,
} from "../src/index";

const PRE = encodeSharenotePreimage({
  algorithm: "sha256d",
  identity: "11".repeat(32),
  target: targetFromLabel("20z00"),
  nonce: "000d3981",
});

interface Case {
  name: string;
  expect: "accept" | "reject";
  event: { kind: number; content: string; tags: Tags };
}

const CASES: Case[] = [
  // ── Sharenote 1733 — canonical preimage ────────────────────────────────────
  { name: "sharenote: canonical SNOT preimage", expect: "accept", event: { kind: SharenoteKind.Sharenote, content: PRE, tags: [] } },
  { name: "sharenote: trailing bytes (non-canonical)", expect: "reject", event: { kind: SharenoteKind.Sharenote, content: `${PRE}00`, tags: [] } },
  { name: "sharenote: bad magic", expect: "reject", event: { kind: SharenoteKind.Sharenote, content: "deadbeef", tags: [] } },

  // ── Work Offer 1734 ─────────────────────────────────────────────────────────
  { name: "offer: valid g/z", expect: "accept", event: { kind: SharenoteKind.WorkOffer, content: "", tags: buildWorkOfferTags(createWorkOffer({ algorithm: "sha256d", floor: "16z00" })) } },
  { name: "offer: two g tags", expect: "reject", event: { kind: SharenoteKind.WorkOffer, content: "", tags: [["v", "1"], ["g", "sha256d"], ["g", "scrypt-1024"], ["z", "16z00"]] } },
  { name: "offer: addressable (d tag) forbidden", expect: "reject", event: { kind: SharenoteKind.WorkOffer, content: "", tags: [["v", "1"], ["g", "sha256d"], ["z", "16z00"], ["d", "x"]] } },

  // ── Accounting 1735 ─────────────────────────────────────────────────────────
  { name: "aggregate: valid", expect: "accept", event: { kind: SharenoteKind.Accounting, content: "", tags: buildAggregateTags(createAggregate({ algorithm: "sha256d", notes: ["n1"], n: "1", total: "34z00" })) } },
  { name: "split: valid, Σ == reward", expect: "accept", event: { kind: SharenoteKind.Accounting, content: "", tags: buildSplitTags(createSplit({ algorithm: "sha256d", reward: 100n, slices: [{ id: "A", amount: 60n, noteIds: ["na"] }, { id: "B", amount: 40n, noteIds: ["nb"] }] })) } },
  { name: "split: Σ != reward", expect: "reject", event: { kind: SharenoteKind.Accounting, content: "", tags: [["acct", "split"], ["g", "sha256d"], ["reward", "100"], ["slice", "A", "60", "na"], ["slice", "B", "39", "nb"]] } },
  { name: "payout: valid", expect: "accept", event: { kind: SharenoteKind.Accounting, content: "", tags: buildPayoutTags(createPayout({ payee: "fc1q", amount: 990n, fee: 10n, settle: { ref: "tx", height: "1", blockHash: "bh" } })) } },
  { name: "accounting: non-empty content", expect: "reject", event: { kind: SharenoteKind.Accounting, content: "x", tags: buildAggregateTags(createAggregate({ algorithm: "sha256d", notes: ["n1"], n: "1", total: "34z00" })) } },

  // ── Identity 10500 ──────────────────────────────────────────────────────────
  { name: "identity: valid v/g/role/addr", expect: "accept", event: { kind: SharenoteKind.Identity, content: "", tags: buildIdentityTags(createIdentity({ algorithms: ["sha256d"], roles: ["minter"], addrs: [{ system: "21", address: "fc1q" }] })) } },
  { name: "identity: non-decimal addr system", expect: "reject", event: { kind: SharenoteKind.Identity, content: "", tags: [["v", "1"], ["g", "sha256d"], ["addr", "2a", "fc1q"]] } },
  { name: "identity: non-JSON content", expect: "reject", event: { kind: SharenoteKind.Identity, content: "not json", tags: [["v", "1"], ["g", "sha256d"]] } },

  // ── Telemetry 20500 ─────────────────────────────────────────────────────────
  { name: "telemetry: valid gauge", expect: "accept", event: { kind: SharenoteKind.Telemetry, content: "", tags: buildTelemetryTags(createTelemetry({ algorithm: "sha256d", units: [createTelemetryUnit({ id: "u", rate: "5" })] })) } },
  { name: "telemetry: non-empty content", expect: "reject", event: { kind: SharenoteKind.Telemetry, content: "x", tags: [["v", "1"], ["g", "sha256d"], ["unit", "u", "rate:5"]] } },
  { name: "telemetry: no rate/unit", expect: "reject", event: { kind: SharenoteKind.Telemetry, content: "", tags: [["v", "1"], ["g", "sha256d"]] } },

  // ── Unknown kind ────────────────────────────────────────────────────────────
  { name: "unsupported kind", expect: "reject", event: { kind: 42, content: "", tags: [] } },
];

describe("validation union (redesigned SNP-01 kinds)", () => {
  for (const c of CASES) {
    it(`${c.expect}: ${c.name}`, () => {
      const run = (): void => validateEvent(c.event);
      if (c.expect === "reject") expect(run).toThrow(SharenoteError);
      else expect(run).not.toThrow();
    });
  }
});
