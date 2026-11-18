// SNP-08 ask side as a P3 file (decision INT-2): every case of test/fixtures/vectors/snp08-asks.json (a byte copy of
// snps vectors/, its SHA-256 in MANIFEST) read through the package source, not the CLI glue — the rig scripts also on
// a rig restarted from its store before every step; a final state never changes. The CLI side is p3-vectors.test.ts.
import { formatZBit } from "../src/snp01/index.js";
import { type Status, MemoryRigStore, Rig, parseAsk, parseStatus, readReportRequest, statusTemplate } from "../src/snp08/index.js";
import { NOW, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const CASES = vector("snp08-asks.json").cases as Any[];
const of = (k: string) => CASES.filter((c) => c.kind === k);

/** A status as the vectors write it: progress as [notes, Z-bit], no e when it names no rumor (created-at-range). */
const asVector = (st: Status) => {
  const { e, ...rest } = st;
  const out: Any = e === "" ? rest : st;
  return st.progress ? { ...out, progress: [st.progress.notes, formatZBit(st.progress.zbit)] } : out;
};

function step(rig: Rig, i: Any): Status[] {
  switch (i.kind) {
    case "ask":
      return rig.ask(i.rumor, i.now);
    case "tick":
      return rig.tick(i.now);
    case "mined":
      return rig.mined(BigInt(i.weight), i.now); // one note of that weight
    case "stop":
      return rig.stop(i.owner, i.d, i.now);
    case "forget":
      rig.forget(i.now);
      return [];
    case "progress": {
      const st = rig.progressStatus();
      return st ? [st] : [];
    }
  }
  throw new Error(`input kind ${i.kind}`);
}

describe("snp08-asks.json", () => {
  it("has the 97 cases go-sharenote p3/integration writes: 7 rig scripts, 17 asks, 16 report requests, 57 statuses (P3 R11: 21- and 4400-digit rate and progress)", () => {
    expect(CASES.length).toBe(97);
    expect([of("rig").length, of("ask").length, of("report_request").length, of("ask_status").length]).toEqual([7, 17, 16, 57]);
  });

  describe.each([false, true])("rig scripts (restarted: %s)", (restart) => {
    it.each(of("rig").map((c) => [c.case, c]))("%s", (_name, c) => {
      const cfg = c.rig;
      const store = new MemoryRigStore();
      const make = () =>
        new Rig({
          owners: cfg.owners,
          algorithms: cfg.algorithms,
          defaultZ: cfg.default_z,
          ...(cfg.max_queue != null ? { maxQueue: cfg.max_queue } : {}),
          ...(cfg.max_ahead != null ? { maxAhead: cfg.max_ahead } : {}),
          store,
        });
      let rig = make();
      const final = new Map<string, string>();
      expect(c.steps.map((s: Any) => s.case)).toEqual(c.expect.steps.map((s: Any) => s.case));
      c.steps.forEach((s: Any, n: number) => {
        if (restart) rig = make();
        const got = step(rig, s.input);
        expect(got.map(asVector), s.case).toEqual(c.expect.steps[n].statuses);
        for (const st of got) expect(parseStatus(statusTemplate(st, NOW)), s.case).toEqual(st);
        for (const st of got) {
          if (st.state === "refused") continue;
          if (final.has(st.d!)) expect(st.state, s.case).toBe(final.get(st.d!));
          if (["done", "expired", "failed"].includes(st.state)) final.set(st.d!, st.state);
        }
        if (restart) {
          const again = make();
          expect(again.entries(), s.case).toEqual(rig.entries());
          expect(again.running?.d, s.case).toBe(rig.running?.d);
        }
      });
    });
  });

  it.each(of("ask").map((c) => [c.case, c]))("ask: %s", (_name, c) => {
    expect(parseAsk(c.rumor).ok).toBe(c.expect.valid);
  });

  // the status as an owner's client reads it (P3R3-PAR-04): a tag without its value is malformed, never "left out"
  it.each(of("ask_status").map((c) => [c.case, c]))("status: %s", (_name, c) => {
    const st = parseStatus(c.rumor);
    const out = st && asVector(st);
    if (out && st!.rate !== undefined) out.rate = st!.rate.toString(); // a decimal string, as SNP-08 writes it
    expect(st ? { valid: true, status: out } : { valid: false }).toEqual(c.expect);
  });

  it.each(of("report_request").map((c) => [c.case, c]))("report request: %s", (_name, c) => {
    const r = readReportRequest(c.rumor, c.now);
    expect(r.ok ? "valid" : r.reason).toBe(c.expect.answer);
  });

  // P3 R1 PAR-03, P3 R2 P3F2-1: an ask created after 2^53 − 1 is refused created-at-range before any tag is read, and
  // the status names no rumor (no id is computed over such a created_at: no e tag); a later in-range version is not
  // blocked by it, and a running ask is never displaced by one
  describe("attack: created_at past 2^53 − 1", () => {
    const OWNER = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102";
    const D = "dd".repeat(32);
    const ask = (createdAt: number, tags: string[][] = []) => ({
      kind: 1728,
      pubkey: OWNER,
      created_at: createdAt,
      tags: [["d", D], ["expiration", String(NOW + 3600)], ["b", ""], ...tags],
      content: "",
    });
    const rig = () => new Rig({ owners: { [OWNER]: 1 }, algorithms: ["scrypt-aux"], defaultZ: "10z00", store: new MemoryRigStore() });

    it("at 2^53 − 1 accepted, at 2^53 and past refused created-at-range naming no rumor", () => {
      const ok = rig();
      expect(ok.ask(ask(Number.MAX_SAFE_INTEGER), NOW).map((st) => st.state)).not.toContain("refused");
      expect(ok.running?.d).toBe(D);
      for (const c of [2 ** 53, 2 ** 53 + 2, 1e300]) {
        const [st] = rig().ask(ask(c), NOW);
        expect(st, String(c)).toMatchObject({ d: D, state: "refused", reason: "created-at-range" });
        expect(st!.e).toBe("");
        const t = statusTemplate(st!, NOW);
        expect(t.tags.some((x) => x[0] === "e")).toBe(false);
        expect(parseStatus(t)).toEqual(st);
      }
    });

    it("a status reader holds e to the reason: none exactly on a created-at-range refusal", () => {
      const status = (tags: string[][]) => ({ kind: 1729, tags: [["d", D], ...tags] });
      const E = ["e", "ee".repeat(32)];
      expect(parseStatus(status([["state", "refused"], ["reason", "created-at-range"]]))).toMatchObject({ e: "" });
      expect(parseStatus(status([E, ["state", "refused"], ["reason", "created-at-range"]]))).toBeUndefined(); // names a rumor it cannot have
      expect(parseStatus(status([["state", "refused"], ["reason", "invalid-tag"]]))).toBeUndefined(); // every other status names one
      expect(parseStatus(status([E, E, ["state", "refused"], ["reason", "invalid-tag"]]))).toBeUndefined();
      expect(parseStatus(status([["state", "done"]]))).toBeUndefined();
      expect(() => statusTemplate({ d: D, e: "", state: "done" }, NOW)).toThrow();
      expect(() => statusTemplate({ d: D, e: "ee".repeat(32), state: "refused", reason: "created-at-range" }, NOW)).toThrow();
    });

    it("refused even when its tags are also malformed: the bound is checked first", () => {
      const [st] = rig().ask(ask(2 ** 53, [["want", "not-a-zbit"]]), NOW);
      expect(st?.reason).toBe("created-at-range");
    });

    it("an out-of-range version of a running ask leaves it running, and a replay is answered alike", () => {
      const r = rig();
      expect(r.ask(ask(NOW), NOW).map((st) => st.state)).not.toContain("refused");
      expect(r.running?.d).toBe(D);
      for (let i = 0; i < 2; i++) expect(r.ask(ask(2 ** 53), NOW + 1)[0]).toMatchObject({ state: "refused", reason: "created-at-range" });
      expect(r.running?.d).toBe(D);
    });

    it("parseAsk refuses it as a rumor (no ask), and the reason is a refusal code only", () => {
      expect(parseAsk(ask(2 ** 53)).ok).toBe(false);
      expect(() => statusTemplate({ d: D, e: "ee".repeat(32), state: "failed", reason: "created-at-range" }, NOW)).toThrow();
    });
  });
});
