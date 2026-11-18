// P3 R2 attack, bypass and property cases specific to this SDK (plan-nspd P3, Definition of done): the replay guard
// (P3F2-7: per-key quota, priority reserve, time-bucketed expiry, live counting, 150 s memory — P3R2-ATT-07,
// LAT-02), strict seal/rumor reading in gift wraps (P3F2-1), an empty tag on money-relevant events (ATT-03), the
// stream's features (EXT-02), report content strictness and receipt versions (EXT-01, ATT-05), the endpoint url
// grammar (ATT-08).
import { encrypt, getConversationKey } from "nostr-tools/nip44";
import fc from "fast-check";
import { type EventTemplate, makeRumor, signEvent, verifyEvent } from "../src/nostr.js";
import * as snp03 from "../src/snp03/index.js";
import * as snp07 from "../src/snp07/index.js";
import { pb } from "../src/snp07/index.js";
import { unwrap } from "../src/snp08/index.js";
import { NOW, SK, pk, sk, vector } from "./helpers.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

// ---------------------------------------------------------------------------------------------- replay guard

describe("replay guard (P3F2-7, P3R2-ATT-07, LAT-02)", () => {
  const T = 1_800_000_000;
  const forget = T + snp07.REPLAY_MEMORY;

  it("a flood of throwaway keys fills only the room outside the reserve; a served key still gets in, up to its quota", () => {
    const g = new snp07.ReplayGuard({ capacity: 1000, reserve: 100, priority: (k) => k === "honest" });
    let refused = 0;
    for (let i = 0; i < 2000; i++) {
      const u = g.use(`junk-${i}`, `id-${i}`, forget, T);
      if (u !== "ok") {
        expect(u).toBe("nearly-full");
        refused++;
      }
    }
    expect(refused).toBe(2000 - 900);
    for (let i = 0; i < snp07.DEFAULT_PER_KEY_IDS; i++) expect(g.use("honest", `h-${i}`, forget, T), `h-${i}`).toBe("ok");
    expect(g.use("honest", "h-64", forget, T)).toBe("key-quota"); // the 65th live id of one key
    expect(g.use("honest", "h-3", forget, T)).toBe("replayed");
    expect(g.use("honest", "h-65", forget + 1 + snp07.REPLAY_MEMORY, forget + 1)).toBe("ok"); // after the memory, served again
    expect(g.live()).toBe(1);
  });

  it("past the capacity every key is refused full; once the flood's ids expire a fresh key gets in", () => {
    const g = new snp07.ReplayGuard({ capacity: 100, reserve: 50 });
    for (let i = 0; i < 50; i++) expect(g.use(`k${i}`, "id", forget, T)).toBe("ok");
    expect(g.use("fresh", "id", forget, T)).toBe("nearly-full");
    expect(g.use("fresh", "id", forget + snp07.REPLAY_MEMORY, forget)).toBe("ok");
    expect(g.live()).toBe(1);
    const full = new snp07.ReplayGuard({ capacity: 4, reserve: 2, priority: () => true });
    for (let i = 0; i < 4; i++) expect(full.use(`p${i}`, "id", forget, T)).toBe("ok");
    expect(full.use("p9", "id", forget, T)).toBe("full");
  });

  it("an id is remembered 150 s: replayed until then, a new id from then on (never forgotten early)", () => {
    const g = new snp07.ReplayGuard();
    expect(g.use("k", "id", T + snp07.REPLAY_MEMORY, T)).toBe("ok");
    expect(g.use("k", "id", T + 149 + snp07.REPLAY_MEMORY, T + 149)).toBe("replayed");
    expect(g.use("k", "id", T + 150 + snp07.REPLAY_MEMORY, T + 150)).toBe("ok");
    // a fractional forget time rounds up: forgotten at the next whole second, not before
    const h = new snp07.ReplayGuard();
    expect(h.use("k", "x", T + 10.2, T)).toBe("ok");
    expect(h.use("k", "x", T + 20, T + 10.9)).toBe("replayed");
    expect(h.use("k", "x", T + 20, T + 11)).toBe("ok");
    expect(snp07.REPLAY_MEMORY).toBe(150);
  });

  it("an event id commits to its key: the same id under another key is another id; per-key sets find every replay", () => {
    const g = new snp07.ReplayGuard();
    expect(g.use("a", "id", forget, T)).toBe("ok");
    expect(g.use("b", "id", forget, T)).toBe("ok");
    expect(g.use("a", "id", forget, T)).toBe("replayed");
  });

  it("churn: two steady keys and a fresh one-shot key every 50 ms for 1 000 s keep only the live keys held (ATT-04 shape)", () => {
    const g = new snp07.ReplayGuard();
    for (let i = 0; i < 20_000; i++) {
      const at = T + i * 0.05;
      if (i % 1000 === 0) for (const k of ["steady-a", "steady-b"]) expect(g.use(k, String(i), at + snp07.REPLAY_MEMORY, at)).toBe("ok");
      expect(g.use(`once-${i}`, "id", at + snp07.REPLAY_MEMORY, at)).toBe("ok");
    }
    const live = snp07.REPLAY_MEMORY / 0.05;
    expect(g.keyCount()).toBeLessThanOrEqual(live + live / 10 + 2);
  });

  it("a mass expiry costs no call more than a bounded sweep (no full scan on the event loop)", () => {
    const g = new snp07.ReplayGuard({ capacity: 1 << 19 });
    const n = 1 << 18;
    for (let i = 0; i < n; i++) g.use(`k${i}`, "id", forget, T);
    expect(g.live()).toBe(n);
    const later = forget + 1;
    const times: number[] = [];
    for (let i = 0; i < 100; i++) {
      const t0 = performance.now();
      expect(g.use(`after${i}`, "id", later + snp07.REPLAY_MEMORY, later)).toBe("ok");
      times.push(performance.now() - t0);
      // the work per call is bounded, not timed alone: exactly SWEEP_BATCH expired ids freed per call
      expect(g.keyCount()).toBe(n - snp07.SWEEP_BATCH * (i + 1) + (i + 1));
    }
    expect(g.live()).toBe(100); // the live count exact at once
    times.sort((a, b) => a - b);
    expect(times[50]!).toBeLessThan(5); // ms, the median: no call rescans the 2^18 ids (a scan costs tens of ms)
  });

  it("property: an id accepted is replayed until its second, whatever other keys do; live never exceeds the capacity", () => {
    fc.assert(
      fc.property(fc.array(fc.tuple(fc.integer({ min: 0, max: 9 }), fc.integer({ min: 0, max: 30 }), fc.integer({ min: 0, max: 400 })), { maxLength: 300 }), (ops) => {
        const g = new snp07.ReplayGuard({ capacity: 64, reserve: 8, perKey: 4 });
        const until = new Map<string, number>();
        let now = T;
        for (const [k, id, dt] of ops) {
          now += dt % 7;
          const key = `k${k}`;
          const name = `i${id}`;
          const u = g.use(key, name, now + snp07.REPLAY_MEMORY, now);
          const w = until.get(`${key}|${name}`);
          if (w !== undefined && now < w) expect(u).toBe("replayed");
          if (u === "ok") until.set(`${key}|${name}`, Math.ceil(now + snp07.REPLAY_MEMORY));
          expect(g.live()).toBeLessThanOrEqual(64);
        }
      }),
      { numRuns: 100 },
    );
  });

  it("verifyAuth answers each guard refusal rate-limited with its own message, and records nothing for a forged event", () => {
    const ok = vector("snp07.json").auth.find((c: Any) => c.case === "NIP-98 over the exact request bytes").input;
    const req = Uint8Array.from(Buffer.from(ok.request, "hex"));
    const msg = (replay: snp07.ReplayGuard) => {
      const r = snp07.verifyAuth({ endpointUrl: ok.endpoint, started: ok.started, replay, now: () => ok.now }, ok.event, ok.method, req);
      return "refusal" in r ? [r.refusal.code, r.refusal.message, r.refusal.metadata.retry_after] : ["ok"];
    };
    const quota = new snp07.ReplayGuard({ perKey: 1 });
    quota.use(ok.event.pubkey, "other", ok.now + 150, ok.now);
    expect(msg(quota)).toEqual(["rate-limited", "this key's auth quota is used up", "1"]);
    const nearly = new snp07.ReplayGuard({ capacity: 4, reserve: 2 });
    nearly.use("a", "1", ok.now + 150, ok.now);
    nearly.use("b", "1", ok.now + 150, ok.now);
    expect(msg(nearly)).toEqual(["rate-limited", "auth replay memory nearly full: only keys this NSP serves get in until ids expire", "1"]);
    const served = new snp07.ReplayGuard({ capacity: 4, reserve: 2, priority: (k) => k === ok.event.pubkey });
    served.use("a", "1", ok.now + 150, ok.now);
    served.use("b", "1", ok.now + 150, ok.now);
    expect(msg(served)).toEqual(["ok"]);
    const fresh = new snp07.ReplayGuard();
    const forged = { ...ok.event, sig: "00".repeat(64) };
    expect("refusal" in snp07.verifyAuth({ endpointUrl: ok.endpoint, started: ok.started, replay: fresh, now: () => ok.now }, forged, ok.method, req)).toBe(true);
    expect(fresh.live()).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------- gift wraps

describe("gift wraps read the seal and the rumor strictly (P3F2-1)", () => {
  const A = pk(SK.ALICE);
  const B = pk(SK.BOB);
  const eph = sk(0x4242n);
  const wrapText = (rumorText: string, sealer = sk(SK.ALICE)) => {
    const seal = signEvent({ kind: 13, created_at: NOW, tags: [], content: encrypt(rumorText, getConversationKey(sealer, B)) }, sealer);
    return signEvent({ kind: 1059, created_at: NOW, tags: [["p", B]], content: encrypt(JSON.stringify(seal), getConversationKey(eph, B)) }, eph);
  };
  const tpl: EventTemplate = { kind: 1728, created_at: NOW, tags: [["d", "dd".repeat(32)]], content: "" };
  const rumor = makeRumor(tpl, A);
  const text = JSON.stringify(rumor);

  it("the canonical rumor opens; one without an id opens with its id computed", () => {
    expect(unwrap(wrapText(text), sk(SK.BOB))).toEqual({ ok: true, rumor });
    const { id: _id, ...noId } = rumor;
    expect(unwrap(wrapText(JSON.stringify(noId)), sk(SK.BOB))).toEqual({ ok: true, rumor });
  });

  it("a rumor another SDK could read as another event is dropped: duplicate or case-variant keys, non-integer numbers, upper-case hex", () => {
    const variants = [
      text.slice(0, -1) + ',"content":"x"}',
      text.slice(0, -1) + ',"Content":"x"}',
      text.replace('"kind":1728', '"kind":1728.0'),
      text.replace(`"created_at":${NOW}`, `"created_at":${NOW}e0`),
      text.replace(A, A.toUpperCase()),
      text.replace('"tags":', '"extra":1,"tags":'),
    ];
    for (const v of variants) expect(unwrap(wrapText(v), sk(SK.BOB)), v.slice(0, 80)).toEqual({ ok: false, reason: "rumor" });
  });

  it("a rumor past the created_at bound opens with no id (a rig refuses it naming no rumor); a forged author still fails", () => {
    const far = text.replace(`"created_at":${NOW}`, '"created_at":18446744073709551616').replace(/"id":"[0-9a-f]+",/, "");
    const r = unwrap(wrapText(far), sk(SK.BOB));
    expect(r.ok && r.rumor.id).toBe("");
    expect(r.ok && r.rumor.created_at > Number.MAX_SAFE_INTEGER).toBe(true);
    expect(unwrap(wrapText(far, sk(SK.MALLORY)), sk(SK.BOB))).toEqual({ ok: false, reason: "author" });
  });

  it("a seal read loosely by another SDK is no seal here", () => {
    const seal = signEvent({ kind: 13, created_at: NOW, tags: [], content: encrypt(text, getConversationKey(sk(SK.ALICE), B)) }, sk(SK.ALICE));
    const sealText = JSON.stringify(seal).replace('"kind":13', '"kind":13,"Kind":13');
    const w = signEvent({ kind: 1059, created_at: NOW, tags: [["p", B]], content: encrypt(sealText, getConversationKey(eph, B)) }, eph);
    expect(unwrap(w, sk(SK.BOB))).toEqual({ ok: false, reason: "seal" });
  });
});

// ---------------------------------------------------------------------------------------------- empty tags

describe("an empty tag [] on a money-relevant event is a tag: hashed, matching no name (P3R2-ATT-03)", () => {
  it("a signed NSP announcement with an extra [] stays valid with every group usable, as in Go and Python", () => {
    const c = vector("snp03-nsp.json").cases[0];
    const base = snp03.parseNsp(c.event);
    expect(base.ok).toBe(true);
    const ev = signEvent({ kind: c.event.kind, created_at: c.event.created_at, tags: [...c.event.tags, []], content: c.event.content }, sk(SK.SERVICE));
    expect(verifyEvent(ev)).toBe(true);
    const r = snp03.parseNsp(ev);
    expect(r.ok).toBe(true);
    if (r.ok && base.ok) expect(snp03.usableGroups(r.value)).toEqual(snp03.usableGroups(base.value));
  });
});

// ---------------------------------------------------------------------------------------------- features

describe("Template.features: only on the first Full, a subset of the request, no repeat (EXT-02)", () => {
  const full = (features: string[], id = 1) => {
    const d = vector("snp07.json").decode.find((c: Any) => c.case === "first Full naming a requested feature: in effect");
    const m = pb.Template.decode(Uint8Array.from(Buffer.from(d.input.messages[0], "hex")));
    if (m.body?.case === "full") m.body.value.features = features;
    m.id = Uint8Array.of(id);
    return m;
  };

  it("a requested feature is in effect; an unrequested one, a repeat or one outside the grammar reopens the stream", () => {
    const s = new snp07.Stream(["snp07.client-tree"]);
    s.apply(full(["snp07.client-tree"]));
    expect(s.features()).toEqual(["snp07.client-tree"]);
    for (const fs of [["snp07.other"], ["snp07.client-tree", "snp07.client-tree"], ["SNP07.client-tree"], ["snp07.client-tree "]]) {
      const t = new snp07.Stream(["snp07.client-tree"]);
      let err: unknown;
      try {
        t.apply(full(fs));
      } catch (e) {
        err = e;
      }
      expect(snp07.errName(err), JSON.stringify(fs)).toBe("features");
      expect(snp07.reopens(err)).toBe(true);
    }
    const v1 = new snp07.Stream(); // a v1 client requested nothing: any feature is a stream it did not ask for
    expect(() => v1.apply(full(["snp07.client-tree"]))).toThrow(snp07.Snp07Error);
  });

  it("parseFeatureList: each element one name, never split or trimmed; only the first 32 elements are read", () => {
    expect(snp07.parseFeatureList(["snp07.a,snp07.b", " snp07.c", "snp07.d", "snp07.d"])).toEqual(["snp07.d"]);
    const many = [...Array.from({ length: 32 }, () => "bad name"), "snp07.late"];
    expect(snp07.parseFeatureList(many)).toEqual([]); // skipped elements count toward the 32
  });
});

// ---------------------------------------------------------------------------------------------- report content

describe("block report content: one reading in every SDK (EXT-01, ATT-05)", () => {
  const ev = vector("snp07.json").reports.find((c: Any) => c.case.startsWith("withheld on both chains")).input.event;
  const content: string = ev.content;

  it("an unknown receipt tag is unknown-version, judged before any unknown in the receipt subtree", () => {
    const tagged = content.replace('"sig":', '"tag":"snp07-receipt-v2","sig":');
    let err: unknown;
    try {
      snp07.decodeReportContent(tagged.replace('"instance_id":', '"future_field":"x","instance_id":'));
    } catch (e) {
      err = e;
    }
    expect(snp07.codeOf(err)).toBe("report");
    expect(snp07.errName(err)).toBe("receipt-version"); // its why: the receipt's own code
    expect(snp07.isUnknownVersion(err)).toBe(true);
    expect(() => snp07.decodeReportContent(content.replace('"sig":', '"tag":"snp07-receipt-v1","sig":'))).not.toThrow();
  });

  it("outside the receipt an unknown key is ignored, inside it the content is invalid", () => {
    expect(() => snp07.decodeReportContent(content.replace('{"receipt":', '{"note":"hi","receipt":'))).not.toThrow();
    expect(() => snp07.decodeReportContent(content.replace('"instance_id":', '"instanceId2":1,"instance_id":'))).toThrow(snp07.Snp07Error);
  });

  it("property: any content string never throws anything but a report error", () => {
    fc.assert(
      fc.property(fc.oneof(fc.json(), fc.string()), (s) => {
        try {
          snp07.decodeReportContent(s);
        } catch (e) {
          expect(snp07.errName(e)).toBe("report");
        }
      }),
      { numRuns: 300 },
    );
  });
});

// ---------------------------------------------------------------------------------------------- endpoint url

describe("endpoint url: the LDH / RFC 5952 grammar, byte for byte (ATT-08)", () => {
  it("accepts what Go accepts and refuses spellings a general URL parser takes", () => {
    for (const ok of ["https://nsp.example.com", "https://nsp.example.com:443", "https://a", "https://1.2.3.4", "https://[2001:db8::1]:8443", "https://[::1]", "https://[::]", "https://xn--bcher-kva.example"])
      expect(snp03.isEndpointUrl(ok), ok).toBe(true);
    for (const bad of [
      "https://NSP.example.com",
      "https://nsp.exаmple.com", // Cyrillic а
      "https://hé.com",
      "https://nsp.example.com.",
      "https://nsp..example.com",
      "https://-nsp.example.com",
      "https://nsp.example.com:0",
      "https://nsp.example.com:065",
      "https://nsp.example.com:65536",
      "https://nsp.example.com:+443",
      "https://nsp.example.com:",
      "https://nsp.example.com/",
      "https://nsp.example.com#",
      "https://user@nsp.example.com",
      "https://nsp%2Eexample.com",
      "https://[fe80::1%25eth0]",
      "https://[2001:DB8::1]",
      "https://[2001:db8:0:0:0:0:0:1]",
      "https://[::ffff:1.2.3.4]",
      "https://[::ffff:102:304]",
      "https://[2001:db8::1:0:0:1]".replace("::1:0:0:1", ":0:0:1:0:0:1"),
      "http://nsp.example.com",
      "HTTPS://nsp.example.com",
      `https://${"a".repeat(64)}.com`,
      `https://${Array.from({ length: 64 }, () => "abc").join(".")}`,
    ])
      expect(snp03.isEndpointUrl(bad), bad).toBe(false);
  });

  it("property: an IPv6 literal is accepted exactly when it is its own RFC 5952 text", () => {
    fc.assert(
      fc.property(fc.array(fc.integer({ min: 0, max: 0xffff }), { minLength: 8, maxLength: 8 }), (g) => {
        const full = g.map((x) => x.toString(16)).join(":");
        if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return; // IPv4-mapped: refused anyway
        const hasRun = g.some((x, i) => x === 0 && g[i + 1] === 0);
        expect(snp03.isCanonicalIPv6(full)).toBe(!hasRun); // no run of two zero groups: the full form is canonical
      }),
    );
  });
});
