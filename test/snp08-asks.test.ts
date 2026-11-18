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

/** A status as the vectors write it: progress as [notes, Z-bit]. */
const asVector = (st: Status) => (st.progress ? { ...st, progress: [st.progress.notes, formatZBit(st.progress.zbit)] } : st);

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
  it("has the 39 cases go-sharenote p3/integration writes: 6 rig scripts, 17 asks, 16 report requests", () => {
    expect(CASES.length).toBe(39);
    expect([of("rig").length, of("ask").length, of("report_request").length]).toEqual([6, 17, 16]);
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

  it.each(of("report_request").map((c) => [c.case, c]))("report request: %s", (_name, c) => {
    const r = readReportRequest(c.rumor, c.now);
    expect(r.ok ? "valid" : r.reason).toBe(c.expect.answer);
  });
});
