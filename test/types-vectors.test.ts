// The cross-SDK vectors of sharenote.types.v1 (go-sharenote types/testdata/vectors/types.json, copied byte for byte
// into test/fixtures/vectors-p3 with its SHA-256 in MANIFEST): every case must give the outcome the Go reference
// gives, with the same error class.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "../src/bytes.js";
import * as T from "../src/types/index.js";
import { P3_FIXTURES, p3Vector } from "./helpers.js";


const reg = T.defaultChainRegistry();
const cls = (f: () => unknown): string | undefined => {
  try {
    f();
    return undefined;
  } catch (e) {
    if (e instanceof T.TypesError) return e.code;
    throw e;
  }
};

describe("P3 fixtures", () => {
  it("match their MANIFEST", () => {
    const lines = readFileSync(join(P3_FIXTURES, "MANIFEST"), "utf8").trim().split("\n");
    expect(lines.map((l) => l.split(/\s+/)[1]).sort()).toEqual(readdirSync(P3_FIXTURES).filter((n) => n.endsWith(".json")).sort());
    for (const l of lines) {
      const [sum, name] = l.split(/\s+/);
      expect(createHash("sha256").update(readFileSync(join(P3_FIXTURES, name!))).digest("hex"), name).toBe(sum);
    }
  });
});

describe("types.json", () => {
  const v = p3Vector("types.json");
  const amount = (m: { unit: number; chain: string; value: string }) => T.parseAmount(m);
  const msg = (a: T.Amount) => a.toMessage();

  it("chain_ids", () => {
    for (const c of v.chain_ids) expect(T.isChainId(c.id), JSON.stringify(c)).toBe(c.valid);
    expect(v.chain_ids.length).toBe(21);
  });

  it("addresses", () => {
    for (const c of v.addresses) {
      const chain = reg.lookup(c.chain)!;
      let script: Uint8Array | undefined;
      const err = cls(() => (script = T.parseAddress(chain, c.address)));
      expect(err, `${c.chain} ${c.address} (${c.note})`).toBe(c.error);
      if (!c.error) {
        expect(toHex(script!)).toBe(c.script);
        expect(T.addressOf(chain, script!).toLowerCase()).toBe(c.address.toLowerCase());
      }
    }
    expect(v.addresses.length).toBe(56);
  });

  it("payout_scripts", () => {
    for (const c of v.payout_scripts) {
      const chain = reg.lookup(c.chain)!;
      const s = fromHex(c.script);
      expect(cls(() => T.checkPayoutScript(chain, s)), c.note).toBe(c.error);
      if (!c.error) expect(T.addressOf(chain, s)).toBe(c.address);
    }
    expect(v.payout_scripts.length).toBe(12);
  });

  it("amounts", () => {
    for (const c of v.amounts) expect(cls(() => amount(c.amount)), JSON.stringify(c.amount)).toBe(c.error);
    expect(v.amounts.length).toBe(19);
  });

  it("amount_ops", () => {
    for (const c of v.amount_ops) {
      const a = amount(c.a);
      let result: T.Amount | undefined;
      let remainder: T.Amount | undefined;
      let cmp: number | undefined;
      const err = cls(() => {
        switch (c.op) {
          case "add":
            result = a.add(amount(c.b));
            break;
          case "sub":
            result = a.sub(amount(c.b));
            break;
          case "cmp":
            cmp = a.cmp(amount(c.b));
            break;
          case "to_chain_msat":
            result = a.toChainMsat();
            break;
          case "floor_sat":
            ({ sat: result, remainder } = a.floorSat());
            break;
        }
      });
      expect(err, JSON.stringify(c)).toBe(c.error);
      expect(result && msg(result)).toEqual(c.result);
      expect(remainder && msg(remainder)).toEqual(c.remainder);
      expect(cmp).toBe(c.cmp);
    }
    expect(v.amount_ops.length).toBe(15);
  });

  it("groups", () => {
    for (const c of v.groups) {
      let g: T.Group | undefined;
      expect(cls(() => (g = T.checkGroup(reg, c.parent, c.aux, c.gates))), `${c.parent} ${c.aux} (${c.note})`).toBe(c.error);
      expect(g?.auxHeight).toBe(c.aux_height);
      expect(g?.versionMask).toBe(c.version_mask);
    }
    expect(v.groups.length).toBe(17);
  });
});
