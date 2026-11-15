import fc from "fast-check";
import { getConversationKey, encrypt } from "nostr-tools/nip44";
import { type UnsignedEvent, makeRumor, signEvent } from "../src/nostr.js";
import { formatZBit, weight } from "../src/snp01/index.js";
import {
  type Status,
  KIND_ASK,
  MemoryRigStore,
  ReportSchedule,
  Rig,
  askTemplate,
  inboxRelays,
  inboxRelaysFilter,
  parseAsk,
  parseReport,
  parseReportRequest,
  parseStatus,
  reportRequestTemplate,
  reportTemplates,
  statusTemplate,
  type Sealer,
  secretKeySealer,
  unwrap,
  unwrapWith,
  wrap,
  wrapWith,
} from "../src/snp08/index.js";
import { NOW, SK, pk, sk, vector } from "./helpers.js";

const V = vector("snp08.json");
const A = pk(SK.ALICE);
const B = pk(SK.BOB);
const M = pk(SK.MALLORY);
const D = (c: string) => c.repeat(64);
const BIND = "cd".repeat(32);
const rumor = (who: string, created: number, tags: string[][]): UnsignedEvent => ({ pubkey: who, created_at: created, kind: KIND_ASK, tags, content: "" });

describe("snp08 vectors", () => {
  it("replays the scripted rig: each step gives its statuses; a final state never changes", () => {
    const cfg = V.rig;
    const rig = new Rig({ owners: cfg.owners, algorithms: cfg.algorithms, defaultZ: cfg.default_z, maxQueue: cfg.max_queue });
    const final = new Map<string, string>();
    for (const s of V.steps) {
      const i = s.input;
      let got: Status[];
      if (i.kind === "ask") got = rig.ask(i.rumor, i.now);
      else if (i.kind === "tick") got = rig.tick(i.now);
      else if (i.kind === "mined") got = rig.mined(BigInt(i.weight), i.now);
      else if (i.kind === "forget") {
        rig.forget(i.now);
        got = [];
      } else got = rig.stop(i.owner, i.d, i.now);
      // the vectors write progress as [notes, Z-bit]
      const asVector = (st: Status) => (st.progress ? { ...st, progress: [st.progress.notes, formatZBit(st.progress.zbit)] } : st);
      expect(got.map(asVector), s.case).toEqual(s.expect);
      for (const st of got) expect(parseStatus(statusTemplate(st, NOW)), s.case).toEqual(st);
      for (const st of got) {
        if (st.state === "refused") continue;
        if (final.has(st.d!)) expect(st.state, s.case).toBe(final.get(st.d!));
        if (["done", "expired", "failed"].includes(st.state)) final.set(st.d!, st.state);
      }
    }
  });
});

describe("snp08 vectors: numbers and reports", () => {
  it("replays the scripted rig restarted from its store after every step", () => {
    const cfg = V.rig;
    const store = new MemoryRigStore();
    const make = () => new Rig({ owners: cfg.owners, algorithms: cfg.algorithms, defaultZ: cfg.default_z, maxQueue: cfg.max_queue, store });
    const asVector = (st: Status) => (st.progress ? { ...st, progress: [st.progress.notes, formatZBit(st.progress.zbit)] } : st);
    for (const s of V.steps) {
      const rig = make();
      const i = s.input;
      let got: Status[];
      if (i.kind === "ask") got = rig.ask(i.rumor, i.now);
      else if (i.kind === "tick") got = rig.tick(i.now);
      else if (i.kind === "mined") got = rig.mined(BigInt(i.weight), i.now);
      else if (i.kind === "forget") {
        rig.forget(i.now);
        got = [];
      } else got = rig.stop(i.owner, i.d, i.now);
      expect(got.map(asVector), s.case).toEqual(s.expect);
      const again = make();
      expect(again.entries(), s.case).toEqual(rig.entries());
      expect(again.running?.d, s.case).toBe(rig.running?.d);
    }
  });

  it.each<{ case: string; rumor: UnsignedEvent; valid: boolean }>(V.ask_edges)("ask edge: $case → $valid", (c) => {
    expect(parseAsk(c.rumor).ok).toBe(c.valid);
  });

  it.each<{ case: string; rumor: UnsignedEvent; now: number; expect: string }>(V.report_requests)("report request: $case → $expect", (c) => {
    const q = parseReportRequest(c.rumor);
    expect(q === undefined ? "invalid" : q.expiration <= c.now ? "expired" : "valid").toBe(c.expect);
  });

  it.each<{ case: string; rumor: UnsignedEvent; valid: boolean }>(V.reports)("report: $case → $valid", (c) => {
    expect(parseReport(c.rumor) !== undefined).toBe(c.valid);
  });
});

describe("snp08 ask rumors", () => {
  const base = [["d", D("a")], ["expiration", String(NOW + 60)], ["b", BIND]];
  it("reads every tag; the template round-trips", () => {
    const tags = [...base, ["relay", "wss://r.example"], ["want", "20z00"], ["z", "12z00"], ["g", "scrypt-aux"], ["identity", B], ["priority", "3"], ["x", "ignored"]];
    const p = parseAsk({ kind: KIND_ASK, tags });
    expect(p).toEqual({ ok: true, ask: { d: D("a"), expiration: NOW + 60, b: BIND, relays: ["wss://r.example"], want: { z: 20, cc: 0 }, z: { z: 12, cc: 0 }, g: "scrypt-aux", identity: B, priority: 3 } });
    if (!p.ok) throw new Error();
    expect(parseAsk(askTemplate(p.ask, NOW))).toEqual(p);
    expect(parseAsk({ kind: KIND_ASK, tags: base })).toMatchObject({ ok: true, ask: { priority: 0, relays: [] } });
    expect(parseAsk({ kind: KIND_ASK, tags: [...base.slice(0, 2), ["b", ""]] }).ok).toBe(true);
  });

  it.each<[string, string[][]]>([
    ["no d", base.slice(1)],
    ["d not 64 hex", [["d", "abc"], ...base.slice(1)]],
    ["two d", [...base, ["d", D("b")]]],
    ["no expiration", [base[0]!, base[2]!]],
    ["expiration not decimal", [base[0]!, ["expiration", "soon"], base[2]!]],
    ["expiration 2^53", [base[0]!, ["expiration", "9007199254740992"], base[2]!]],
    ["no b", base.slice(0, 2)],
    ["b uppercase", [...base.slice(0, 2), ["b", "AB"]]],
    ["relay not wss", [...base, ["relay", "http://r.example"]]],
    ["want not a Z-bit", [...base, ["want", "20"]]],
    ["z not a Z-bit", [...base, ["z", "0z00"]]],
    ["two z", [...base, ["z", "1z00"], ["z", "2z00"]]],
    ["g uppercase", [...base, ["g", "SHA256D"]]],
    ["identity not x-only", [...base, ["identity", "00".repeat(32)]]],
    ["priority not an integer", [...base, ["priority", "1.5"]]],
    ["priority with leading zero", [...base, ["priority", "01"]]],
  ])("invalid: %s", (_n, tags) => {
    expect(parseAsk({ kind: KIND_ASK, tags }).ok).toBe(false);
  });

  it("templates refuse what does not parse", () => {
    expect(() => askTemplate({ d: "x", expiration: 1, b: "", relays: [], priority: 0 }, NOW)).toThrow(TypeError);
    expect(parseAsk({ kind: 1, tags: base }).ok).toBe(false);
  });

  it("fuzz: parseAsk never throws", () => {
    const v = fc.oneof(fc.constantFrom("d", "expiration", "b", "z", "g", "want", "priority", "relay", "identity", D("a"), BIND, "12z00", "7", "-1", "wss://r.example"), fc.string({ maxLength: 4 }));
    fc.assert(fc.property(fc.array(fc.array(v, { minLength: 1, maxLength: 3 }), { maxLength: 10 }), (tags) => {
      parseAsk({ kind: KIND_ASK, tags });
    }));
  });
});

describe("snp08 rig", () => {
  const mk = (extra: Partial<ConstructorParameters<typeof Rig>[0]> = {}) => new Rig({ owners: { [A]: 2, [B]: 1 }, algorithms: ["scrypt-aux"], defaultZ: "12z00", ...extra });
  const ask = (who: string, created: number, d: string, more: string[][] = [], exp = NOW + 3600) => rumor(who, created, [["d", d], ["expiration", String(exp)], ["b", BIND], ...more]);

  it("refuses an ask without g on a rig of several algorithms, and an unsupported one", () => {
    const rig = mk({ algorithms: ["scrypt-aux", "sha256d-aux"] });
    expect(rig.ask(ask(A, NOW, D("a")), NOW)).toMatchObject([{ state: "refused", reason: "ambiguous-algorithm" }]);
    expect(rig.ask(ask(A, NOW, D("b"), [["g", "sha256d-aux"]]), NOW)).toMatchObject([{ state: "queued", g: "sha256d-aux" }, { state: "running" }]);
    expect(rig.ask(ask(A, NOW, D("c"), [["g", "scrypt"]]), NOW)).toMatchObject([{ state: "refused", reason: "unsupported-algorithm" }]);
  });

  it("a refused first version is final: later versions get it again", () => {
    const rig = mk();
    const first = rig.ask(ask(A, NOW, D("a"), [["g", "sha256d"]]), NOW);
    expect(first).toMatchObject([{ d: D("a"), state: "refused", reason: "unsupported-algorithm" }]);
    expect(rig.ask(ask(A, NOW + 1, D("a")), NOW + 1)).toEqual(first);
    expect(rig.running).toBeUndefined();
  });

  it("a rumor without a valid d is dropped without any status: none could name it", () => {
    const rig = mk();
    for (const tags of [
      [["expiration", String(NOW + 9)], ["b", BIND]],
      [["d", "abc"], ["expiration", String(NOW + 9)], ["b", BIND]],
      [["d", D("a").toUpperCase()], ["expiration", String(NOW + 9)], ["b", BIND]],
      [["d"], ["expiration", String(NOW + 9)], ["b", BIND]],
      [["d", "abc"]],
    ]) {
      expect(rig.ask(rumor(A, NOW, tags), NOW)).toEqual([]);
    }
    expect(rig.running).toBeUndefined();
  });

  it("a refused first version names the refused rumor; any later rumor, even older, gets the final status again", () => {
    const rig = mk();
    const r1 = ask(A, NOW, D("a"), [["g", "sha256d"]]);
    expect(rig.ask(r1, NOW)).toEqual([{ d: D("a"), e: makeRumor(r1, A).id, state: "refused", reason: "unsupported-algorithm" }]);
    expect(rig.ask(ask(A, NOW - 5, D("a")), NOW + 1)).toEqual([{ d: D("a"), e: makeRumor(r1, A).id, state: "refused", reason: "unsupported-algorithm" }]);
    const done = rig.ask(ask(A, NOW, D("b"), [], NOW + 10), NOW);
    expect(done.at(-1)).toMatchObject({ state: "running" });
    const ended = rig.tick(NOW + 10);
    expect(ended).toMatchObject([{ d: D("b"), state: "done" }]);
    expect(rig.ask(ask(A, NOW - 100, D("b"), [], NOW + 50), NOW + 11)).toEqual(ended); // an older version: done again
  });

  it("queue-full is not final: re-sent it is refused again with the new rumor id", () => {
    const rig = mk({ maxQueue: 1 });
    rig.ask(ask(A, NOW, D("a"), [], NOW + 100), NOW);
    const b1 = ask(B, NOW + 1, D("b"));
    const b2 = ask(B, NOW + 2, D("b"));
    expect(rig.ask(b1, NOW + 1)).toEqual([{ d: D("b"), e: makeRumor(b1, B).id, state: "refused", reason: "queue-full" }]);
    expect(rig.ask(b2, NOW + 2)).toEqual([{ d: D("b"), e: makeRumor(b2, B).id, state: "refused", reason: "queue-full" }]);
    const b3 = ask(B, NOW + 100, D("b"));
    expect(rig.ask(b3, NOW + 100)).toMatchObject([{ d: D("a"), state: "done" }, { d: D("b"), e: makeRumor(b3, B).id, state: "queued", queue: 1 }, { d: D("b"), state: "running" }]);
  });

  it("the running ask's progress status: progress once it has notes, on state changes too", () => {
    const rig = mk();
    expect(rig.progressStatus()).toBeUndefined();
    const out = rig.ask(ask(A, NOW, D("a"), [["want", "14z00"]]), NOW);
    for (const st of out) expect(st).not.toHaveProperty("progress");
    const e = out[0]!.e;
    expect(rig.progressStatus()).toEqual({ d: D("a"), e, state: "running", g: "scrypt-aux", z: "12z00" });
    rig.mined(weight({ z: 12, cc: 0 }), NOW);
    rig.mined(weight({ z: 12, cc: 0 }), NOW);
    const ps = rig.progressStatus()!;
    expect(ps).toEqual({ d: D("a"), e, state: "running", g: "scrypt-aux", z: "12z00", progress: { notes: 2, zbit: { z: 13, cc: 0 } } });
    expect(parseStatus(statusTemplate(ps, NOW, { rate: 5n }))).toEqual({ ...ps, rate: 5n });
    const ended = rig.mined(weight({ z: 13, cc: 0 }), NOW);
    expect(ended).toEqual([{ d: D("a"), e, state: "done", progress: { notes: 3, zbit: { z: 14, cc: 0 } } }]);
    expect(rig.progressStatus()).toBeUndefined();
  });

  it("once an ask has notes every status carries progress: preempted, refused later version, failed, final again", () => {
    const rig = mk();
    const w12 = weight({ z: 12, cc: 0 });
    const p = (notes: number, z: number, cc = 0) => ({ notes, zbit: { z, cc } });
    rig.ask(ask(B, NOW, D("a"), [["want", "14z00"]]), NOW);
    rig.mined(w12, NOW + 1);
    const pre = rig.ask(ask(A, NOW + 2, D("b")), NOW + 2); // Alice outranks Bob
    expect(pre).toMatchObject([{ d: D("b"), state: "queued" }, { d: D("a"), state: "queued", progress: p(1, 12) }, { d: D("b"), state: "running" }]);
    expect(pre[2]).not.toHaveProperty("progress");
    const refused = rig.ask(ask(B, NOW + 3, D("a"), [["identity", A]]), NOW + 3);
    expect(refused).toMatchObject([{ d: D("a"), state: "refused", reason: "immutable", progress: p(1, 12) }]);
    expect(rig.stop(A, D("b"), NOW + 4)).toMatchObject([{ d: D("b"), state: "failed" }, { d: D("a"), state: "running", progress: p(1, 12) }]);
    const failed = rig.fail(B, D("a"), "unavailable", NOW + 5);
    expect(failed).toMatchObject([{ d: D("a"), state: "failed", reason: "unavailable", progress: p(1, 12) }]);
    expect(rig.ask(ask(B, NOW + 6, D("a")), NOW + 6)).toEqual(failed);
    for (const st of [...pre, ...refused, ...failed]) expect(parseStatus(statusTemplate(st, NOW))).toEqual(st);
  });

  it("a weight below 1z00's is no note: nothing is added", () => {
    const rig = mk();
    const w1 = weight({ z: 1, cc: 0 });
    rig.ask(ask(A, NOW, D("a")), NOW);
    expect(rig.mined(1n, NOW)).toEqual([]);
    expect(rig.mined(w1 - 1n, NOW)).toEqual([]);
    expect(rig.mined(2n * w1 - 1n, NOW, 2)).toEqual([]);
    expect(rig.mined(w1, NOW, 0)).toEqual([]);
    expect(rig.progressStatus()).not.toHaveProperty("progress");
    expect(rig.progress(A, D("a"))).toBeUndefined();
    rig.mined(w1, NOW);
    expect(rig.progress(A, D("a"))).toEqual({ notes: 1, zbit: { z: 1, cc: 0 } });
    rig.mined(2n * w1, NOW, 2);
    expect(rig.progress(A, D("a"))).toEqual({ notes: 3, zbit: { z: 2, cc: 58 } });
  });

  it("a rumor without a valid expiration is dropped without any status, whatever the ask's state", () => {
    const rig = mk();
    const bad = (d: string, created: number, exp: string, more: string[][] = []) => rumor(A, created, [["d", d], ["expiration", exp], ["b", BIND], ...more]);
    for (const exp of ["soon", "+100", "0100", "-1", "", "1.5", String(2 ** 53)]) expect(rig.ask(bad(D("a"), NOW, exp), NOW), exp).toEqual([]);
    expect(rig.ask(rumor(A, NOW, [["d", D("a")], ["b", BIND]]), NOW)).toEqual([]);
    expect(rig.get(A, D("a"))).toBeUndefined();
    expect(rig.ask(ask(A, NOW + 1, D("a"), [], NOW + 10), NOW + 1)).toMatchObject([{ state: "queued" }, { state: "running" }]);
    expect(rig.ask(bad(D("a"), NOW + 2, "later", [["identity", B]]), NOW + 2)).toEqual([]); // not refused: dropped
    expect(rig.tick(NOW + 10)).toMatchObject([{ state: "done" }]);
    expect(rig.ask(bad(D("a"), NOW + 11, "x"), NOW + 11)).toEqual([]); // even a final ask is not answered
  });

  it("a refused first version is kept, final, until its expiration — even when an invalid tag precedes it", () => {
    const rig = mk();
    const r1 = rumor(A, NOW, [["d", D("a")], ["want", "x"], ["expiration", String(NOW + 50)], ["b", BIND]]);
    const first = rig.ask(r1, NOW);
    expect(first).toEqual([{ d: D("a"), e: makeRumor(r1, A).id, state: "refused", reason: "invalid-tag" }]);
    rig.forget(NOW + 49);
    expect(rig.get(A, D("a"))).toMatchObject({ state: "refused", expiration: NOW + 50 });
    expect(rig.ask(ask(A, NOW + 1, D("a")), NOW + 1)).toEqual(first);
    rig.forget(NOW + 50);
    expect(rig.get(A, D("a"))).toBeUndefined();
  });

  it("over-limit and queue-full", () => {
    const rig = mk({ maxAhead: 600, maxQueue: 2 });
    expect(rig.ask(ask(A, NOW, D("a"), [], NOW + 601), NOW)).toMatchObject([{ state: "refused", reason: "over-limit" }]);
    rig.ask(ask(A, NOW, D("b"), [], NOW + 600), NOW);
    rig.ask(ask(A, NOW, D("c"), [], NOW + 600), NOW);
    expect(rig.ask(ask(B, NOW, D("d"), [], NOW + 600), NOW)).toMatchObject([{ state: "refused", reason: "queue-full" }]);
    expect(rig.get(B, D("d"))).toBeUndefined(); // queue-full is not kept: the owner may send it again
    rig.stop(A, D("b"), NOW);
    expect(rig.ask(ask(B, NOW + 1, D("d"), [], NOW + 600), NOW + 1)).toMatchObject([{ d: D("d"), state: "queued" }]);
  });

  it("asks expiring at once all end before the queue moves: none is started", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a"), [["want", "30z00"]], NOW + 10), NOW);
    rig.ask(ask(B, NOW, D("b"), [], NOW + 10), NOW);
    expect(rig.tick(NOW + 10)).toEqual([
      { d: D("a"), e: rig.get(A, D("a"))!.version[1], state: "expired" },
      { d: D("b"), e: rig.get(B, D("b"))!.version[1], state: "done" },
    ]);
    expect(rig.running).toBeUndefined();
    rig.ask(ask(A, NOW, D("c"), [], NOW + 30), NOW + 11);
    rig.ask(ask(B, NOW, D("d"), [], NOW + 30), NOW + 11);
    rig.ask(ask(B, NOW, D("e"), [], NOW + 99), NOW + 11);
    expect(rig.ask(ask(M, NOW, D("x")), NOW + 30).map((s) => [s.d, s.state])).toEqual([[D("c"), "done"], [D("d"), "done"], [D("e"), "running"]]);
  });

  it("expired asks end before any message is handled", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a"), [], NOW + 10), NOW);
    expect(rig.ask(ask(M, NOW + 20, D("x")), NOW + 20)).toMatchObject([{ d: D("a"), state: "done" }]);
    const rig2 = mk();
    rig2.ask(ask(A, NOW, D("a"), [["want", "30z00"]], NOW + 10), NOW);
    expect(rig2.mined(1n, NOW + 10)).toMatchObject([{ d: D("a"), state: "expired" }]);
  });

  it("versions: the latest created_at wins, ties to the larger rumor id; a refused later version keeps the ask", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a")), NOW);
    const x = ask(A, NOW + 5, D("a"), [["priority", "1"]]);
    const y = ask(A, NOW + 5, D("a"), [["priority", "2"]]);
    const [lo, hi] = [x, y].sort((p, q) => (makeRumor(p, p.pubkey).id < makeRumor(q, q.pubkey).id ? -1 : 1));
    expect(rig.ask(hi!, NOW + 5)).toMatchObject([{ state: "running", e: makeRumor(hi!, A).id }]);
    expect(rig.ask(lo!, NOW + 5)).toEqual([]);
    expect(rig.ask(ask(A, NOW + 6, D("a"), [["identity", B]]), NOW + 6)).toMatchObject([{ state: "refused", reason: "immutable" }]);
    expect(rig.get(A, D("a"))!.version[1]).toBe(makeRumor(hi!, A).id);
  });

  it("rank orders owners; priority orders only an owner's own asks", () => {
    const rig = mk();
    rig.ask(ask(B, NOW, D("b"), [["priority", "99"]]), NOW);
    const out = rig.ask(ask(A, NOW + 1, D("a")), NOW + 1);
    expect(out).toMatchObject([{ d: D("a"), state: "queued", queue: 1 }, { d: D("b"), state: "queued", queue: 2 }, { d: D("a"), state: "running" }]);
    expect(rig.queued().map((q) => q.d)).toEqual([D("a"), D("b")]);
  });

  it("an update that is received expired ends a held ask; an unknown one is dropped", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a")), NOW);
    expect(rig.ask(ask(A, NOW + 1, D("a"), [], NOW), NOW + 1)).toMatchObject([{ state: "expired" }]);
    expect(rig.ask(ask(A, NOW + 1, D("z"), [], NOW), NOW + 1)).toEqual([]);
  });

  it("want: done when reached, expired when the expiration comes first; progress is exact", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a"), [["want", "13z00"]], NOW + 100), NOW);
    expect(rig.mined(weight({ z: 12, cc: 0 }), NOW)).toEqual([]);
    expect(rig.progress(A, D("a"))).toEqual({ notes: 1, zbit: { z: 12, cc: 0 } });
    expect(rig.tick(NOW + 100)).toMatchObject([{ state: "expired" }]);
    expect(rig.mined(1n, NOW + 100)).toEqual([]); // nothing running
    expect(rig.progress(A, D("zz"))).toBeUndefined();
  });

  it("failed: unavailable, and the final status again with its reason", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a")), NOW);
    expect(rig.fail(A, D("a"), "unavailable", NOW)).toMatchObject([{ state: "failed", reason: "unavailable" }]);
    expect(rig.ask(ask(A, NOW + 1, D("a")), NOW + 1)).toMatchObject([{ state: "failed", reason: "unavailable" }]);
    expect(rig.fail(A, D("a"), "stopped", NOW + 1)).toEqual([]);
    expect(rig.stop(A, D("nope"), NOW + 1)).toEqual([]);
  });

  it("forgets final asks once expired", () => {
    const rig = mk();
    rig.ask(ask(A, NOW, D("a"), [], NOW + 10), NOW);
    rig.tick(NOW + 10);
    rig.forget(NOW + 9);
    expect(rig.get(A, D("a"))).toBeDefined();
    rig.forget(NOW + 10);
    expect(rig.get(A, D("a"))).toBeUndefined();
    expect(() => new Rig({ owners: new Map(), algorithms: [], defaultZ: "x" })).toThrow(TypeError);
  });

  it("only owners are answered, and other kinds are ignored", () => {
    const rig = mk();
    expect(rig.ask(ask(M, NOW, D("a")), NOW)).toEqual([]);
    expect(rig.ask({ ...ask(A, NOW, D("a")), kind: 1 }, NOW)).toEqual([]);
  });

  it("property: invariants under random inputs — one running at most, it heads the queue, finals stay final", () => {
    const step = fc.oneof(
      fc.record({ k: fc.constant("ask" as const), who: fc.constantFrom(A, B, M), d: fc.constantFrom(1, 2), dt: fc.integer({ min: -5, max: 5 }), exp: fc.integer({ min: -10, max: 100 }), pr: fc.integer({ min: -2, max: 2 }), want: fc.option(fc.constantFrom("12z00", "13z00")) }),
      fc.record({ k: fc.constant("tick" as const), dt: fc.integer({ min: 0, max: 30 }) }),
      fc.record({ k: fc.constant("mined" as const) }),
      fc.record({ k: fc.constant("stop" as const), who: fc.constantFrom(A, B), d: fc.constantFrom(1, 2) }),
    );
    // ask ids are distinct per owner, so a status's d names one ask
    const did = (who: string, i: number) => D(String((who === A ? 0 : who === B ? 2 : 4) + i));
    fc.assert(fc.property(fc.array(step, { maxLength: 30 }), (steps) => {
      const rig = mk();
      let now = NOW;
      const final = new Map<string, string>();
      for (const s of steps) {
        let out: Status[] = [];
        if (s.k === "ask") out = rig.ask(ask(s.who, now + s.dt, did(s.who, s.d), [["priority", String(s.pr)], ...(s.want ? [["want", s.want]] : [])], now + s.exp), now);
        else if (s.k === "tick") out = rig.tick((now += s.dt));
        else if (s.k === "mined") out = rig.mined(weight({ z: 12, cc: 0 }), now);
        else out = rig.stop(s.who, did(s.who, s.d), now);
        for (const st of out) {
          const key = st.d!;
          if (final.has(key) && st.state !== "refused") expect(st.state).toBe(final.get(key));
          if (["done", "expired", "failed"].includes(st.state)) final.set(key, st.state);
        }
        const q = rig.queued();
        expect(q.filter((a) => a.state === "running").length).toBeLessThanOrEqual(1);
        if (q.length) expect(q[0]!.state).toBe("running");
      }
    }));
  });
});

describe("snp08 status and report rumors", () => {
  it("status tags round-trip, with progress and rate", () => {
    const s: Status = { d: D("a"), e: "ab".repeat(32), state: "running", g: "scrypt-aux", z: "12z00" };
    const t = statusTemplate(s, NOW, { progress: { notes: 7, zbit: { z: 14, cc: 80 } }, rate: 123n });
    expect(t.tags).toEqual([["d", D("a")], ["e", "ab".repeat(32)], ["state", "running"], ["g", "scrypt-aux"], ["z", "12z00"], ["progress", "7", "14z80"], ["rate", "123"]]);
    expect(parseStatus(t)).toEqual({ ...s, progress: { notes: 7, zbit: { z: 14, cc: 80 } }, rate: 123n });
    const r: Status = { d: "", e: "ab".repeat(32), state: "refused", reason: "invalid-tag" };
    expect(parseStatus(statusTemplate(r, NOW))).toEqual(r);
    const q: Status = { d: D("a"), e: "ab".repeat(32), state: "queued", g: "g", z: "1z00", queue: 2 };
    expect(parseStatus(statusTemplate(q, NOW))).toEqual(q);
    expect(parseStatus({ kind: 1729, tags: [["d", D("a")], ["e", "ab".repeat(32)], ["state", "lost"]] })).toBeUndefined();
    expect(parseStatus({ kind: 1729, tags: [["e", "ab".repeat(32)], ["state", "failed"], ["reason", "bored"]] })).toBeUndefined();
    expect(parseStatus({ kind: 1729, tags: [["e", "ab".repeat(32)], ["state", "queued"], ["queue", "0"]] })).toBeUndefined();
    expect(parseStatus({ kind: 1729, tags: [["e", "ab".repeat(32)], ["state", "running"], ["progress", "x", "1z00"]] })).toBeUndefined();
    expect(parseStatus({ kind: 1729, tags: [["e", "ab".repeat(32)], ["state", "running"], ["rate", "-1"]] })).toBeUndefined();
    expect(parseStatus({ kind: 1, tags: [] })).toBeUndefined();
  });

  const E = "ab".repeat(32);
  const st = (state: string, ...more: string[][]) => ({ kind: 1729, tags: [["d", D("a")], ["e", E], ["state", state], ...more] });
  const GZ = [["g", "scrypt-aux"], ["z", "12z00"]];
  it.each<[string, { kind: number; tags: string[][] }, boolean]>([
    ["queued", st("queued", ...GZ, ["queue", "2"]), true],
    ["queued without queue", st("queued", ...GZ), false],
    ["queued with queue 0", st("queued", ...GZ, ["queue", "0"]), false],
    ["queued with queue 01", st("queued", ...GZ, ["queue", "01"]), false],
    ["running", st("running", ...GZ), true],
    ["running with progress and rate", st("running", ...GZ, ["progress", "2", "13z00"], ["rate", "1000"]), true],
    ["running without g", st("running", ["z", "12z00"]), false],
    ["running with a bad z", st("running", ["g", "scrypt-aux"], ["z", "12z0"]), false],
    ["running with a queue", st("running", ...GZ, ["queue", "1"]), false],
    ["queued with a rate", st("queued", ...GZ, ["queue", "1"], ["rate", "5"]), false],
    ["running with two rates", st("running", ...GZ, ["rate", "5"], ["rate", "6"]), false],
    ["done", st("done"), true],
    ["done with progress", st("done", ["progress", "1", "12z00"]), true],
    ["done with progress of 0 notes", st("done", ["progress", "0", "12z00"]), false],
    ["done with a progress without Z-bit", st("done", ["progress", "1"]), false],
    ["done with g and z", st("done", ...GZ), false],
    ["done with a rate", st("done", ["rate", "5"]), false],
    ["expired with a reason", st("expired", ["reason", "stopped"]), false],
    ["failed, stopped", st("failed", ["reason", "stopped"]), true],
    ["failed, unavailable", st("failed", ["reason", "unavailable"]), true],
    ["failed without a reason", st("failed"), false],
    ["failed with a refusal code", st("failed", ["reason", "queue-full"]), false],
    ["refused, queue-full", st("refused", ["reason", "queue-full"]), true],
    ["refused, over-limit", st("refused", ["reason", "over-limit"]), true],
    ["refused with a failure code", st("refused", ["reason", "stopped"]), false],
    ["refused with g", st("refused", ["g", "scrypt-aux"], ["reason", "invalid-tag"]), false],
    ["refused without a reason", st("refused"), false],
    ["no d", { kind: 1729, tags: [["e", E], ["state", "done"]] }, false],
    ["two d", st("done", ["d", D("b")]), false],
    ["e not 64 hex", { kind: 1729, tags: [["d", D("a")], ["e", "ab"], ["state", "done"]] }, false],
  ])("status shape: %s → %s", (_n, r, valid) => {
    expect(parseStatus(r) !== undefined).toBe(valid);
  });

  it("statusTemplate refuses tags that do not fit the state", () => {
    expect(() => statusTemplate({ d: D("a"), e: E, state: "done", g: "scrypt-aux", z: "12z00" }, NOW)).toThrow(TypeError);
    expect(() => statusTemplate({ d: D("a"), e: E, state: "queued", g: "scrypt-aux", z: "12z00" }, NOW)).toThrow(TypeError);
    expect(() => statusTemplate({ d: D("a"), e: E, state: "done" }, NOW, { rate: 1n })).toThrow(TypeError);
    expect(() => statusTemplate({ d: D("a"), e: E, state: "failed", reason: "invalid-tag" }, NOW)).toThrow(TypeError);
    expect(() => statusTemplate({ d: D("a"), e: E, state: "done" }, NOW, { progress: { notes: 0, zbit: { z: 1, cc: 0 } } })).toThrow(TypeError);
  });

  it("report parts are 1-based: 1 ≤ i ≤ n", () => {
    const rep = (part: string[]) => ({ kind: 1730, tags: [["e", E], ["workers", "0"], ["mining", "usual"], ["queue", "0"], ["part", ...part]] });
    expect(parseReport(rep(["1", "2"]))).toMatchObject({ part: { i: 1, n: 2 } });
    expect(parseReport(rep(["2", "2"]))).toMatchObject({ part: { i: 2, n: 2 } });
    for (const p of [["0", "2"], ["3", "2"], ["1", "0"], ["x", "2"], ["1"], ["01", "2"]]) expect(parseReport(rep(p)), p.join()).toBeUndefined();
    expect(parseReport({ ...rep(["1", "2"]), tags: [...rep(["1", "2"]).tags, ["part", "2", "2"]] })).toBeUndefined();
  });

  it("report requests: expiration, every at least 60", () => {
    const t = reportRequestTemplate({ expiration: NOW + 600, every: 60 }, NOW);
    expect(parseReportRequest(t)).toEqual({ expiration: NOW + 600, every: 60 });
    expect(parseReportRequest(reportRequestTemplate({ expiration: NOW }, NOW))).toEqual({ expiration: NOW });
    expect(() => reportRequestTemplate({ expiration: NOW, every: 59 }, NOW)).toThrow(TypeError);
    expect(parseReportRequest({ kind: 1730, tags: [] })).toBeUndefined();
    expect(parseReportRequest({ kind: 1730, tags: [["expiration", "9007199254740991"]] })).toEqual({ expiration: 9007199254740991 });
    expect(parseReportRequest({ kind: 1730, tags: [["expiration", "9007199254740992"]] })).toBeUndefined();
    expect(parseReportRequest({ kind: 1730, tags: [["expiration", "1"], ["e", "x"]] })).toBeUndefined();
    expect(parseReportRequest({ kind: 1730, tags: [["expiration", "1"], ["every", "60"], ["every", "61"]] })).toBeUndefined();
  });

  it("reports, and parts with the global tags repeated", () => {
    const rep = {
      e: "ab".repeat(32),
      rates: [{ algorithm: "scrypt-aux", rate: 1000n }],
      workers: [1, 2, 3].map((i) => ({ name: `w${i}`, algorithm: "scrypt-aux", rate: BigInt(i), lastShare: NOW - i })),
      mining: "ask" as const,
      d: D("a"),
      queue: 2,
    };
    const one = reportTemplates(rep, NOW);
    expect(one.length).toBe(1);
    expect(parseReport(one[0]!)).toEqual({ ...rep, workerCount: 3 });
    const parts = reportTemplates(rep, NOW, 2);
    expect(parts.length).toBe(2);
    const ps = parts.map((p) => parseReport(p)!);
    expect(ps.map((p) => p.part)).toEqual([{ i: 1, n: 2 }, { i: 2, n: 2 }]);
    expect(ps.flatMap((p) => p.workers)).toEqual(rep.workers);
    for (const p of ps) expect([p.e, p.mining, p.queue, p.d, p.rates]).toEqual([rep.e, rep.mining, rep.queue, rep.d, rep.rates]);
    expect(() => reportTemplates(rep, NOW, 0)).toThrow(RangeError);
    const none = { ...rep, workers: [], d: undefined, mining: "standby" as const };
    expect(parseReport(reportTemplates(none, NOW)[0]!)).toMatchObject({ workers: [], mining: "standby" });
    expect(parseReport({ kind: 1730, tags: [["e", "ab".repeat(32)], ["mining", "idle"], ["queue", "0"]] })).toBeUndefined();
    expect(parseReport({ kind: 1730, tags: [["e", "ab".repeat(32)], ["mining", "usual"], ["queue", "0"], ["worker", "x", "g", "1"]] })).toBeUndefined();
  });

  it("the report schedule: owners only, newest per owner, expired dropped, once or every", () => {
    const sched = new ReportSchedule(new Set([A]));
    const req = (who: string, created: number, tags: string[][]) => ({ pubkey: who, created_at: created, kind: 1730, tags, content: "" });
    expect(sched.receive(req(M, NOW, [["expiration", String(NOW + 600)]]), NOW)).toBe(false);
    expect(sched.receive(req(A, NOW, [["expiration", String(NOW)]]), NOW)).toBe(false);
    expect(sched.receive(req(A, NOW, [["expiration", String(NOW + 600)]]), NOW)).toBe(true);
    expect(sched.due(NOW).length).toBe(1);
    expect(sched.due(NOW + 1).length).toBe(0); // once
    expect(sched.receive(req(A, NOW + 2, [["expiration", String(NOW + 200)], ["every", "60"]]), NOW + 2)).toBe(true);
    expect(sched.receive(req(A, NOW + 1, [["expiration", String(NOW + 900)]]), NOW + 3)).toBe(false); // older
    expect(sched.due(NOW + 2).length).toBe(1);
    expect(sched.due(NOW + 61).length).toBe(0);
    expect(sched.due(NOW + 62).length).toBe(1);
    expect(sched.due(NOW + 200).length).toBe(0); // expired
    expect(sched.due(NOW + 300).length).toBe(0);
  });
});

describe("snp08 gift wraps", () => {
  const tpl = askTemplate({ d: D("a"), expiration: NOW + 60, b: BIND, relays: [], priority: 0 }, NOW);

  it("wraps and unwraps; the wrap carries p and the expiration, not the author", () => {
    const w = wrap(tpl, sk(SK.ALICE), B, { expiration: NOW + 60, now: NOW });
    expect(w.kind).toBe(1059);
    expect(w.tags).toEqual([["p", B], ["expiration", String(NOW + 60)]]);
    expect(w.pubkey).not.toBe(A);
    expect(w.created_at).toBeLessThanOrEqual(NOW);
    expect(w.created_at).toBeGreaterThan(NOW - 2 * 86400);
    const u = unwrap(w, sk(SK.BOB));
    expect(u).toMatchObject({ ok: true, rumor: { pubkey: A, kind: KIND_ASK, tags: tpl.tags } });
    expect(wrap(tpl, sk(SK.ALICE), B).tags).toEqual([["p", B]]);
  });

  it("drops a wrap for someone else, a bad wrap, and a seal whose author differs from the rumor's", () => {
    const w = wrap(tpl, sk(SK.ALICE), B, { now: NOW });
    expect(unwrap(w, sk(SK.CAROL))).toEqual({ ok: false, reason: "wrap" }); // its p tag names Bob
    expect(unwrap({ ...signEvent({ ...w, tags: [["p", pk(SK.CAROL)]] }, sk(0x99n)) }, sk(SK.CAROL))).toMatchObject({ ok: false, reason: "decrypt" });
    expect(unwrap({ ...w, sig: "00".repeat(64) }, sk(SK.BOB))).toEqual({ ok: false, reason: "wrap" });
    // Mallory seals a rumor claiming Alice as its author
    const rumorA = makeRumor(tpl, A);
    const seal = signEvent({ kind: 13, created_at: NOW, tags: [], content: encrypt(JSON.stringify(rumorA), getConversationKey(sk(SK.MALLORY), B)) }, sk(SK.MALLORY));
    const eph = sk(0x1234n);
    const forged = signEvent({ kind: 1059, created_at: NOW, tags: [["p", B]], content: encrypt(JSON.stringify(seal), getConversationKey(eph, B)) }, eph);
    expect(unwrap(forged, sk(SK.BOB))).toEqual({ ok: false, reason: "author" });
    // a seal that is not signed
    const badSeal = { ...seal, sig: "00".repeat(64) };
    const w2 = signEvent({ kind: 1059, created_at: NOW, tags: [["p", B]], content: encrypt(JSON.stringify(badSeal), getConversationKey(eph, B)) }, eph);
    expect(unwrap(w2, sk(SK.BOB))).toEqual({ ok: false, reason: "seal" });
    // a rumor whose id is wrong
    const badRumor = { ...rumorA, id: "00".repeat(32) };
    const seal3 = signEvent({ kind: 13, created_at: NOW, tags: [], content: encrypt(JSON.stringify(badRumor), getConversationKey(sk(SK.ALICE), B)) }, sk(SK.ALICE));
    const w3 = signEvent({ kind: 1059, created_at: NOW, tags: [["p", B]], content: encrypt(JSON.stringify(seal3), getConversationKey(eph, B)) }, eph);
    expect(unwrap(w3, sk(SK.BOB))).toEqual({ ok: false, reason: "rumor" });
  });

  it("wraps and unwraps with a Sealer that never shows its secret, both ways with the secret-key functions", async () => {
    let locked = false;
    const keyring = (secret: Uint8Array): Sealer => {
      const inner = secretKeySealer(secret);
      const gate = <T>(f: () => Promise<T>) => (locked ? Promise.reject(new Error("key locked")) : f());
      return {
        getPublicKey: () => inner.getPublicKey(),
        signEvent: (t) => gate(() => inner.signEvent(t)),
        nip44Encrypt: (p, x) => gate(() => inner.nip44Encrypt(p, x)),
        nip44Decrypt: (p, x) => gate(() => inner.nip44Decrypt(p, x)),
      };
    };
    const alice = keyring(sk(SK.ALICE));
    const bob = keyring(sk(SK.BOB));
    const w = await wrapWith(tpl, alice, B, { expiration: NOW + 60, now: NOW });
    expect(w.tags).toEqual([["p", B], ["expiration", String(NOW + 60)]]);
    expect(unwrap(w, sk(SK.BOB))).toMatchObject({ ok: true, rumor: { pubkey: A, tags: tpl.tags } });
    expect(await unwrapWith(wrap(tpl, sk(SK.ALICE), B), bob)).toMatchObject({ ok: true, rumor: { pubkey: A, tags: tpl.tags } });
    expect(await unwrapWith(w, alice)).toEqual({ ok: false, reason: "wrap" });
    await expect(wrapWith(tpl, alice, "zz")).rejects.toThrow(TypeError);
    locked = true;
    expect(await unwrapWith(w, bob)).toMatchObject({ ok: false, reason: "decrypt", cause: new Error("key locked") });
    await expect(wrapWith(tpl, alice, B)).rejects.toThrow("key locked");
  });

  it("inbox relays", () => {
    const list = signEvent({ kind: 10050, created_at: NOW, tags: [["relay", "wss://in.example"], ["relay", "http://bad"]], content: "" }, sk(SK.BOB));
    expect(inboxRelays(list)).toEqual(["wss://in.example"]);
    expect(inboxRelays({ ...list, kind: 3 })).toEqual([]);
    expect(inboxRelaysFilter(B)).toEqual({ kinds: [10050], authors: [B] });
  });
});

// R3-A-15: a rig with no queue bound set (absent, or 0) takes every ask; one with a bound refuses past it with
// queue-full (SNP-08 §Queue), as go and py.
describe("R3-A-15 queue bounds", () => {
  it("replays queue_bounds; absent and 0 are no bound", () => {
    expect(V.queue_bounds.length).toBe(2);
    for (const c of V.queue_bounds) {
      const rig = new Rig({ owners: c.rig.owners, algorithms: c.rig.algorithms, defaultZ: c.rig.default_z, ...(c.rig.max_queue != null ? { maxQueue: c.rig.max_queue } : {}) });
      for (const s of c.steps) expect(rig.ask(s.input.rumor, s.input.now), `${c.case}: ${s.case}`).toEqual(s.expect);
    }
    const u = V.queue_bounds[0];
    for (const maxQueue of [undefined, 0]) {
      const rig = new Rig({ owners: u.rig.owners, algorithms: u.rig.algorithms, defaultZ: u.rig.default_z, ...(maxQueue !== undefined ? { maxQueue } : {}) });
      for (const s of u.steps) for (const st of rig.ask(s.input.rumor, s.input.now)) expect(st.state, `${maxQueue}: ${s.case}`).not.toBe("refused");
    }
  });
});

// R4-A-07: a rig with no expiration bound set (absent, 0 or less) accepts any expiration; one with a bound refuses past
// it with over-limit (SNP-08 §Expiration), as go and py.
describe("R4-A-07 expiration bounds", () => {
  it("replays ahead_bounds; absent, 0 and -1 are no bound", () => {
    expect(V.ahead_bounds.length).toBe(3);
    for (const c of V.ahead_bounds) {
      const rig = new Rig({ owners: c.rig.owners, algorithms: c.rig.algorithms, defaultZ: c.rig.default_z, ...(c.rig.max_ahead != null ? { maxAhead: c.rig.max_ahead } : {}) });
      for (const s of c.steps) expect(rig.ask(s.input.rumor, s.input.now), `${c.case}: ${s.case}`).toEqual(s.expect);
    }
    const u = V.ahead_bounds[0];
    for (const maxAhead of [undefined, 0, -1]) {
      const rig = new Rig({ owners: u.rig.owners, algorithms: u.rig.algorithms, defaultZ: u.rig.default_z, ...(maxAhead !== undefined ? { maxAhead } : {}) });
      for (const s of u.steps) for (const st of rig.ask(s.input.rumor, s.input.now)) expect(st.state, `${maxAhead}: ${s.case}`).not.toBe("refused");
    }
  });
});
