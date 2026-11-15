import fc from "fast-check";
import { MAX_RELAYS, RelayListError, checkRelays, validRelays } from "../src/snp03/index.js";
import { snp03 } from "../src/index.js";
import { type NostrEvent, signEvent } from "../src/nostr.js";
import {
  KIND_DELETION,
  KIND_NSP,
  KIND_PAY,
  KIND_PROVIDER,
  MAX_EXPIRATION,
  address,
  announcementExpiration,
  isAnnouncementKind,
  isExpired,
  isLive,
  isWithdrawn,
  parseWithdrawal,
  withdrawalTemplate,
  withdraws,
  chooseDestination,
  isChainId,
  isLightningDestination,
  nspAddress,
  nspTemplate,
  nspsFilter,
  parseNsp,
  parsePay,
  parseProvider,
  payFilter,
  currentAnnouncement,
  isVersion,
  minDue,
  newestVersion,
  parseAnnouncement,
  payTemplate,
  providerTemplate,
  providersFilter,
  selectPayAnnouncement,
} from "../src/snp03/index.js";
import { NOW, SK, pk, sk, vector } from "./helpers.js";

const V = vector("snp03.json");
const GENESIS = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2";
const resign = (e: NostrEvent, tags: string[][], content = e.content, kind = e.kind) =>
  signEvent({ kind, created_at: e.created_at, tags, content }, sk(SK.ALICE));

describe("snp03 vectors", () => {
  it("each announcement parses, with its address", () => {
    const prov = parseProvider(V.provider);
    expect(prov).toMatchObject({ ok: true, value: { d: "main", max: 100, algorithms: [{ algorithm: "sha256d", max: { z: 24, cc: 0 } }] } });
    expect(prov.ok && prov.value.prices).toEqual([{ amount: 1n, unit: "sat", algorithm: "sha256d", zbit: { z: 16, cc: 0 } }]);
    expect(parseNsp(V.nsp)).toMatchObject({ ok: true, value: { d: "main", chains: [GENESIS], algorithms: ["scrypt-aux"], url: "https://nsp.example", fee: 10000 } });
    expect(parsePay(V.pay)).toMatchObject({ ok: true, value: { d: GENESIS, pay: [{ method: "lightning", destination: "alice@ln.example" }], min: { amount: 100n, unit: "sat" }, relays: ["wss://alice.example"] } });
    expect(parsePay(V.pay_lightning)).toMatchObject({ ok: true, value: { d: "lightning" } });
    for (const k of ["provider", "nsp", "pay", "pay_lightning"]) expect(address(V[k]), k).toBe(V.addresses[k]);
    expect(nspAddress(V.nsp.pubkey, "main")).toBe(V.addresses.nsp);
  });

  it.each<{ case: string; announcement: NostrEvent; valid: boolean }>(V.tag_edges)("tag edge: $case → $valid", (c) => {
    const a = c.announcement;
    const r = a.kind === 31724 ? parseProvider(a) : a.kind === 31725 ? parseNsp(a) : parsePay(a);
    expect(r.ok).toBe(c.valid);
  });

  it("horizon: read from the announcement, absent when not announced", () => {
    const h = (V.tag_edges as { case: string; announcement: NostrEvent }[]).find((c) => c.case === "provider: horizon 1, the smallest")!;
    const r = parseProvider(h.announcement);
    expect(r.ok && r.value.horizon).toBe(1);
    const p = parseProvider(V.provider);
    expect(p.ok && p.value.horizon).toBeUndefined();
  });

  it("provider_url: a provider with a url tag is not valid (an NSP keeps its url)", () => {
    expect(V.provider_url.length).toBeGreaterThan(0);
    for (const c of V.provider_url as { case: string; announcement: NostrEvent; valid: boolean }[]) {
      const e = c.announcement;
      const r = e.kind === KIND_PROVIDER ? parseProvider(e) : e.kind === KIND_NSP ? parseNsp(e) : parsePay(e);
      expect(r.ok, c.case).toBe(c.valid);
      if (!c.valid && c.announcement.tags.some((t) => t[0] === "url")) expect(r, c.case).toEqual({ ok: false, reason: "url" });
    }
  });

  it("the templates rebuild the vector events", () => {
    const p = parseProvider(V.provider);
    const n = parseNsp(V.nsp);
    const y = parsePay(V.pay);
    if (!p.ok || !n.ok || !y.ok) throw new Error("vectors must parse");
    const strip = <T extends { event: unknown }>(x: T) => {
      const { event: _e, ...rest } = x;
      return rest;
    };
    expect(signEvent(providerTemplate(strip(p.value), NOW), sk(SK.PROVIDER)).id).toBe(V.provider.id);
    expect(signEvent(nspTemplate(strip(n.value), NOW), sk(SK.SERVICE)).id).toBe(V.nsp.id);
    expect(signEvent(payTemplate(strip(y.value), NOW), sk(SK.ALICE)).id).toBe(V.pay.id);
  });
});

describe("snp03 provider", () => {
  const base = [["d", "main"], ["g", "sha256d", "24z00"], ["max", "100"]];
  const make = (tags: string[][]) => signEvent({ kind: KIND_PROVIDER, created_at: NOW, tags, content: "" }, sk(SK.PROVIDER));

  it("accepts the minimal announcement and -aux algorithms", () => {
    expect(parseProvider(make(base)).ok).toBe(true);
    expect(parseProvider(make([...base, ["g", "scrypt-aux", "12z00"], ["price", "0", "msat", "scrypt-aux", "1z00"]])).ok).toBe(true);
  });

  it.each([
    ["bad signature", { ...make(base), sig: "00".repeat(64) }, "signature"],
    ["wrong kind", signEvent({ kind: 1, created_at: NOW, tags: base, content: "" }, sk(SK.PROVIDER)), "kind"],
    ["no d", make(base.slice(1)), "d"],
    ["two d", make([...base, ["d", "x"]]), "d"],
    ["a url (SNP-06 has no HTTP transport)", make([...base, ["url", "https://prov.example"]]), "url"],
    ["a url without a value", make([...base, ["url"]]), "url"],
    ["no g", make(base.filter((t) => t[0] !== "g")), "g"],
    ["g without Z-bit", make([...base.filter((t) => t[0] !== "g"), ["g", "sha256d"]]), "g"],
    ["g with unknown algorithm", make([...base, ["g", "blake3", "1z00"]]), "g"],
    ["g twice for one algorithm", make([...base, ["g", "sha256d", "12z00"]]), "g"],
    ["no max", make(base.filter((t) => t[0] !== "max")), "max"],
    ["max 0", make([...base.slice(0, 2), ["max", "0"]]), "max"],
    ["max with leading zero", make([...base.slice(0, 2), ["max", "010"]]), "max"],
    ["two max", make([...base, ["max", "5"]]), "max"],
    ["price amount not decimal", make([...base, ["price", "1.5", "sat", "sha256d", "16z00"]]), "price"],
    ["price without unit", make([...base, ["price", "1", "", "sha256d", "16z00"]]), "price"],
    ["price with bad Z-bit", make([...base, ["price", "1", "sat", "sha256d", "16z0"]]), "price"],
    ["a price for an algorithm no g lists", make([...base, ["price", "1", "sat", "scrypt", "16z00"]]), "price"],
    ["two prices for one algorithm", make([...base, ["price", "1", "sat", "sha256d", "16z00"], ["price", "2", "sat", "sha256d", "17z00"]]), "price"],
  ])("refuses %s (%s)", (_n, e, reason) => {
    expect(parseProvider(e)).toEqual({ ok: false, reason });
  });

  it("templates refuse what would not validate", () => {
    expect(() => providerTemplate({ d: "m", algorithms: [{ algorithm: "sha256d", max: { z: 1, cc: 0 } }], max: 0, prices: [], content: "" }, NOW)).toThrow(TypeError);
    expect(providerTemplate({ d: "m", algorithms: [{ algorithm: "sha256d", max: { z: 1, cc: 0 } }], max: 1, prices: [], content: "" }, NOW).tags.some((t) => t[0] === "url")).toBe(false);
    expect(() => nspTemplate({ d: "m", chains: [GENESIS], algorithms: ["sha256d"], url: "https://x.example", content: "" }, NOW)).toThrow(TypeError);
    expect(() => payTemplate({ d: "lightning", pay: [{ method: "onchain", destination: "bc1q" }], relays: [] }, NOW)).toThrow(TypeError);
    expect(providersFilter("sha256d")).toEqual({ kinds: [31724], "#g": ["sha256d"] });
  });
});

describe("snp03 NSP", () => {
  const base = [["d", "main"], ["c", GENESIS], ["g", "scrypt-aux"], ["url", "https://nsp.example"]];
  const make = (tags: string[][]) => signEvent({ kind: KIND_NSP, created_at: NOW, tags, content: "a node service" }, sk(SK.SERVICE));

  it("fee is optional, at most 1,000,000 ppm", () => {
    expect(parseNsp(make(base))).toMatchObject({ ok: true, value: { content: "a node service" } });
    expect(parseNsp(make(base)).ok && "fee" in (parseNsp(make(base)) as { value: object }).value).toBe(false);
    expect(parseNsp(make([...base, ["fee", "1000000"]]))).toMatchObject({ ok: true, value: { fee: 1000000 } });
    expect(parseNsp(make([...base, ["fee", "0"]]))).toMatchObject({ ok: true, value: { fee: 0 } });
  });

  it.each([
    ["no c", base.filter((t) => t[0] !== "c"), "c"],
    ["c not a genesis id", [...base, ["c", GENESIS.toUpperCase()]], "c"],
    ["c twice", [...base, ["c", GENESIS]], "c"],
    ["no g", base.filter((t) => t[0] !== "g"), "g"],
    ["g not an SNP-02 algorithm", [...base, ["g", "sha256d"]], "g"],
    ["no url", base.filter((t) => t[0] !== "url"), "url"],
    ["fee above 1,000,000", [...base, ["fee", "1000001"]], "fee"],
    ["fee with leading zero", [...base, ["fee", "01"]], "fee"],
    ["two fees", [...base, ["fee", "1"], ["fee", "2"]], "fee"],
    ["no d", base.slice(1), "d"],
  ])("refuses %s (%s)", (_n, tags, reason) => {
    expect(parseNsp(make(tags))).toEqual({ ok: false, reason });
  });

  it("filter and kind", () => {
    expect(nspsFilter(GENESIS)).toEqual({ kinds: [31725], "#c": [GENESIS] });
    expect(parseNsp(V.provider)).toEqual({ ok: false, reason: "kind" });
  });
});

describe("snp03 pay", () => {
  const base = [["d", GENESIS], ["pay", "lightning", "alice@ln.example"]];
  const make = (tags: string[][], content = "") => signEvent({ kind: KIND_PAY, created_at: NOW, tags, content }, sk(SK.ALICE));

  it("content is a description, and round-trips", () => {
    const p = parsePay(make(base, "pay me"));
    expect(p).toMatchObject({ ok: true, value: { content: "pay me" } });
    expect(parsePay(make(base))).toMatchObject({ ok: true, value: { content: "" } });
    const t = payTemplate({ d: GENESIS, pay: [{ method: "lightning", destination: "alice@ln.example" }], relays: [], content: "tips welcome" }, NOW);
    expect(t.content).toBe("tips welcome");
    expect(parsePay(signEvent(t, sk(SK.ALICE)))).toMatchObject({ ok: true, value: { content: "tips welcome" } });
    expect(payTemplate({ d: GENESIS, pay: [{ method: "lightning", destination: "alice@ln.example" }], relays: [] }, NOW).content).toBe("");
  });

  it("onchain, unknown methods for a chain, LNURL", () => {
    expect(parsePay(make([...base, ["pay", "onchain", "fc1qexample"]])).ok).toBe(true);
    expect(parsePay(make([...base, ["pay", "ecash", "anything"]])).ok).toBe(true);
    expect(parsePay(make([["d", "lightning"], ["pay", "lightning", "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS"]])).ok).toBe(true);
  });

  it.each([
    ["no d", make(base.slice(1)), "d"],
    ["d neither a chain nor lightning", make([["d", "main"], base[1]!]), "d"],
    ["no pay", make(base.slice(0, 1)), "pay"],
    ["pay without destination", make([...base, ["pay", "onchain"]]), "pay"],
    ["onchain on a lightning announcement", make([["d", "lightning"], ["pay", "onchain", "fc1q"]]), "pay"],
    ["a wallet connection (a secret)", make([["d", "lightning"], ["pay", "lightning", "nostr+walletconnect://abc?secret=1"]]), "pay"],
    ["a secret on an onchain destination", make([...base, ["pay", "onchain", "addr?secret=abc"]]), "pay"],
    ["a wallet connection under another method", make([...base, ["pay", "nwc", "NOSTR+WALLETCONNECT://abc"]]), "pay"],
    ["two min", make([...base, ["min", "1", "sat"], ["min", "2", "sat"]]), "min"],
    ["min without unit", make([...base, ["min", "1"]]), "min"],
    ["min not decimal", make([...base, ["min", "-1", "sat"]]), "min"],
    ["relay not wss", make([...base, ["relay", "https://r.example"]]), "relay"],
  ])("refuses %s (%s)", (_n, e, reason) => {
    expect(parsePay(e)).toEqual({ ok: false, reason });
  });

  it("lightning destinations", () => {
    expect(isLightningDestination("alice@ln.example")).toBe(true);
    for (const s of ["alice", "alice@", "@ln.example", "Alice@ln.example", "lnurl1", "LnUrl1dp68", "lnbc1..."]) expect(isLightningDestination(s), s).toBe(false);
    expect(isChainId(GENESIS)).toBe(true);
    expect(isChainId("main")).toBe(false);
  });

  it("chooses the first supported destination", () => {
    const p = parsePay(make([...base, ["pay", "onchain", "fc1q"]]));
    if (!p.ok) throw new Error();
    expect(chooseDestination(p.value, ["onchain"])).toEqual({ method: "onchain", destination: "fc1q" });
    expect(chooseDestination(p.value, ["onchain", "lightning"])).toEqual({ method: "lightning", destination: "alice@ln.example" });
    expect(chooseDestination(p.value, ["ecash"])).toBeUndefined();
  });

  it("selects the chain's announcement first, then lightning; only the payee's, newest version", () => {
    const chain = V.pay as NostrEvent;
    const ln = V.pay_lightning as NostrEvent;
    const newer = resign(V.pay, [["d", GENESIS], ["pay", "onchain", "fc1qnew"]], "");
    const forged = signEvent({ kind: KIND_PAY, created_at: NOW + 99, tags: [["d", GENESIS], ["pay", "onchain", "evil"]], content: "" }, sk(SK.MALLORY));
    const alice = pk(SK.ALICE);
    expect(selectPayAnnouncement(alice, [chain, ln], GENESIS)?.event).toBe(chain);
    expect(selectPayAnnouncement(alice, [ln], GENESIS)?.event).toBe(ln);
    expect(selectPayAnnouncement(alice, [chain, ln])?.event).toBe(ln);
    expect(selectPayAnnouncement(alice, [chain])).toBeUndefined();
    expect(selectPayAnnouncement(alice, [forged, ln], GENESIS)?.event).toBe(ln);
    // same created_at: the lower id is kept (NIP-01 replaceable events)
    const pick = selectPayAnnouncement(alice, [chain, newer], GENESIS)!;
    expect(pick.event.id).toBe([chain.id, newer.id].sort()[0]);
    // an invalid newest version voids its address: no fallback to the older one (R2-A-06)
    const broken = signEvent({ kind: KIND_PAY, created_at: NOW + 10, tags: [...chain.tags, ["min", "2", "sat"]], content: "" }, sk(SK.ALICE));
    expect(selectPayAnnouncement(alice, [chain, broken], GENESIS)).toBeUndefined();
    expect(selectPayAnnouncement(alice, [chain, broken, ln], GENESIS)?.event).toBe(ln);
    expect(payFilter(alice, GENESIS)).toEqual({ kinds: [31726], authors: [alice], "#d": [GENESIS, "lightning"] });
  });
});

describe("snp03 versions and min (R2-A-06, R2-A-08)", () => {
  it("the newest signed version of an address is the announcement; an invalid newest leaves none", () => {
    expect(V.versions.length).toBeGreaterThan(0);
    for (const c of V.versions) {
      expect(newestVersion(c.events, c.address)?.id ?? null, c.case).toBe(c.newest);
      const cur = currentAnnouncement(c.events, c.address);
      expect(cur?.ok ?? false, c.case).toBe(c.valid);
    }
  });

  it("min is compared in the payment's unit or between sat and msat; any other is not paid by it", () => {
    expect(V.min_payments.length).toBeGreaterThan(0);
    for (const c of V.min_payments) {
      const p = parsePay(c.announcement);
      if (!p.ok) throw new Error(c.case);
      expect(minDue(p.value, BigInt(c.payment[0]), c.payment[1]), c.case).toBe(c.expect);
    }
    expect(minDue({ d: "lightning", pay: [], relays: [], min: { amount: 1n, unit: "sat" } }, -1n, "sat")).toBe("none");
  });

  it("parses an announcement by its kind", () => {
    for (const k of ["provider", "nsp", "pay", "pay_lightning"]) expect(parseAnnouncement(V[k]).ok, k).toBe(true);
    expect(parseAnnouncement({ ...V.pay, kind: 1 })).toEqual({ ok: false, reason: "kind" });
    expect(isVersion(V.pay, V.addresses.pay)).toBe(true);
    expect(isVersion({ ...V.pay, content: "altered" }, V.addresses.pay)).toBe(false);
  });
});

describe("snp03 fuzz", () => {
  const tag = fc.array(fc.oneof(fc.constantFrom("d", "url", "g", "max", "price", "c", "fee", "pay", "min", "relay", "lightning", "sha256d", "scrypt-aux", "1z00", "1", GENESIS, "https://a.example", "wss://r.example", "a@b.example"), fc.string({ maxLength: 6 })), { minLength: 1, maxLength: 5 });
  it("parsers never throw on arbitrary tags, and what they accept rebuilds to the same tags' meaning", () => {
    fc.assert(fc.property(fc.array(tag, { maxLength: 8 }), fc.constantFrom(KIND_PROVIDER, KIND_NSP, KIND_PAY), (tags, kind) => {
      const e = signEvent({ kind, created_at: NOW, tags, content: "" }, sk(SK.BOB));
      for (const parse of [parseProvider, parseNsp, parsePay]) {
        const r = parse(e);
        if (r.ok) expect(address(e)).toBe(`${kind}:${e.pubkey}:${r.value.d}`);
      }
    }), { numRuns: 200 });
  });
});

describe("snp03 withdrawal and expiration", () => {
  const byKind = (e: NostrEvent) => (e.kind === KIND_PROVIDER ? parseProvider(e) : e.kind === KIND_NSP ? parseNsp(e) : parsePay(e));

  it("each withdrawal vector: withdrawn, expired, live", () => {
    expect(V.withdrawal.length).toBeGreaterThan(0);
    for (const c of V.withdrawal) {
      const r = byKind(c.announcement);
      if (!r.ok) throw new Error(`${c.case}: ${r.reason}`);
      expect(isWithdrawn(c.announcement, c.deletions), c.case).toBe(c.withdrawn);
      expect(isExpired(r.value, c.now), c.case).toBe(c.expired);
      expect(isLive(c.announcement, c.deletions, c.now), c.case).toBe(!c.withdrawn && !c.expired);
    }
  });

  it("each expiration edge: valid or not", () => {
    for (const c of V.expiration_edges) {
      const r = byKind(c.announcement);
      expect(r.ok, c.case).toBe(c.valid);
      if (!r.ok) expect(r.reason, c.case).toBe("expiration");
      expect(announcementExpiration(c.announcement).ok, c.case).toBe(c.valid);
    }
  });

  it("builds a withdrawal that parses back and withdraws up to its created_at", () => {
    const service = pk(SK.SERVICE);
    const addr = V.addresses.nsp as string;
    const other = `${KIND_NSP}:${service}:other`;
    const t = withdrawalTemplate({ pubkey: service, addresses: [addr, other, `${KIND_PROVIDER}:${service}:main`], content: "closed" }, NOW + 10);
    expect(t.kind).toBe(KIND_DELETION);
    expect(t.tags).toEqual([["a", addr], ["a", other], ["a", `31724:${service}:main`], ["k", "31725"], ["k", "31724"]]);
    const e = signEvent(t, sk(SK.SERVICE));
    const w = parseWithdrawal(e);
    if (!w.ok) throw new Error(w.reason);
    expect(w.value).toMatchObject({ pubkey: service, content: "closed", created_at: NOW + 10 });
    expect(withdraws(w.value, addr, NOW)).toBe(true);
    expect(withdraws(w.value, addr, NOW + 10)).toBe(true);
    expect(withdraws(w.value, addr, NOW + 11)).toBe(false);
    expect(isWithdrawn(V.nsp, [e])).toBe(true);
    expect(isLive(V.nsp, [e], NOW)).toBe(false);
    expect(isAnnouncementKind(KIND_PAY) && !isAnnouncementKind(30023)).toBe(true);
  });

  it("ignores tampered deletions, other kinds, and a tags naming anything but the author's announcements", () => {
    const service = pk(SK.SERVICE);
    const addr = V.addresses.nsp as string;
    const e = signEvent({ kind: KIND_DELETION, created_at: NOW + 10, tags: [["a", addr]], content: "" }, sk(SK.SERVICE));
    const tampered = { ...e, sig: (e.sig[0] === "0" ? "1" : "0") + e.sig.slice(1) };
    expect(parseWithdrawal(tampered)).toEqual({ ok: false, reason: "signature" });
    expect(isWithdrawn(V.nsp, [tampered, "junk", null])).toBe(false);
    const k1 = signEvent({ kind: 1, created_at: NOW + 10, tags: [["a", addr]], content: "" }, sk(SK.SERVICE));
    expect(parseWithdrawal(k1)).toEqual({ ok: false, reason: "kind" });
    const mixed = signEvent({
      kind: KIND_DELETION, created_at: NOW + 10, content: "",
      tags: [["a", `31725:${pk(SK.PROVIDER)}:main`], ["a", `30023:${service}:main`], ["a", `031725:${service}:main`], ["a", `31725:${service}`],
        ["a"], ["e", V.nsp.id], ["a", addr, "wss://relay.example"], ["a", addr]],
    }, sk(SK.SERVICE));
    const w = parseWithdrawal(mixed);
    expect(w.ok && w.value.addresses).toEqual([addr]);
    expect(() => withdrawalTemplate({ pubkey: service, addresses: [] }, NOW)).toThrow(TypeError);
    expect(() => withdrawalTemplate({ pubkey: service, addresses: [`31725:${pk(SK.PROVIDER)}:main`] }, NOW)).toThrow(TypeError);
    expect(() => withdrawalTemplate({ pubkey: service, addresses: [`30023:${service}:main`] }, NOW)).toThrow(TypeError);
  });

  it("templates write expiration, parsers read it, isExpired from that second", () => {
    const n = parseNsp(V.nsp);
    if (!n.ok) throw new Error();
    const { event: _e, ...nsp } = n.value;
    const e = signEvent(nspTemplate({ ...nsp, expiration: NOW + 1000 }, NOW), sk(SK.SERVICE));
    expect(e.tags.at(-1)).toEqual(["expiration", String(NOW + 1000)]);
    const back = parseNsp(e);
    expect(back).toMatchObject({ ok: true, value: { expiration: NOW + 1000 } });
    expect(back.ok && isExpired(back.value, NOW + 999)).toBe(false);
    expect(back.ok && isExpired(back.value, NOW + 1000)).toBe(true);
    expect(isLive(e, [], NOW + 999) && !isLive(e, [], NOW + 1000)).toBe(true);
    expect("expiration" in n.value).toBe(false);
    expect(isExpired({}, MAX_EXPIRATION)).toBe(false);
    expect(() => payTemplate({ d: GENESIS, pay: [{ method: "lightning", destination: "alice@ln.example" }], relays: [], expiration: MAX_EXPIRATION + 1 }, NOW)).toThrow(TypeError);
    const p = parseProvider(V.provider);
    if (!p.ok) throw new Error();
    const { event: _p, ...prov } = p.value;
    expect(parseProvider(signEvent(providerTemplate({ ...prov, expiration: 0 }, NOW), sk(SK.PROVIDER)))).toMatchObject({ ok: true, value: { expiration: 0 } });
    const broken = signEvent({ ...V.nsp, tags: [...V.nsp.tags, ["expiration", "01"]] }, sk(SK.SERVICE));
    expect(isLive(broken, [], 0)).toBe(false);
  });
});

// R3-A-03: a pay announcement carries at most 8 relay tags, each wss; one with more is not valid (never truncated).
describe("R3-A-03 pay relays", () => {
  const V3 = vector("snp03.json");
  it("validRelays and parsePay bound the list at 8", () => {
    const rs = (n: number) => Array.from({ length: n }, (_, i) => `wss://r${i}.example`);
    expect(MAX_RELAYS).toBe(8);
    expect(validRelays(rs(8))).toBe(true);
    expect(validRelays(rs(9))).toBe(false);
    expect(validRelays(["https://r.example"])).toBe(false);
    const edge = (name: string) => V3.tag_edges.find((c: { case: string }) => c.case === name).announcement;
    const eight = parsePay(edge("pay: 8 relays, the most"));
    expect(eight.ok && eight.value.relays.length).toBe(8);
    expect(parsePay(edge("pay: 9 relays"))).toEqual({ ok: false, reason: "relay" });
  });
});

// R4-A-09: checkRelays throws why a list is refused (as go's CheckRelays and py's check_relays); validRelays stays the
// yes-or-no check.
describe("R4-A-09 checkRelays", () => {
  const rs = (n: number) => Array.from({ length: n }, (_, i) => `wss://r${i}.example`);
  it("passes a list within the bound and throws RelayListError saying why otherwise", () => {
    expect(snp03.checkRelays).toBe(checkRelays);
    expect(() => checkRelays([])).not.toThrow();
    expect(() => checkRelays(rs(8))).not.toThrow();
    expect(() => checkRelays(rs(9))).toThrow(RelayListError);
    expect(() => checkRelays(rs(9))).toThrow("9 relay tags, at most 8");
    expect(() => checkRelays(["wss://a.example", "https://r.example"])).toThrow('relay "https://r.example" is not a wss:// URL');
    expect(() => checkRelays(["WSS://r.example"])).toThrow(RelayListError);
    try {
      checkRelays(rs(9));
    } catch (e) {
      expect(e).toBeInstanceOf(TypeError);
      expect((e as RelayListError).reason).toBe("relay");
    }
  });
  it("agrees with validRelays", () => {
    fc.assert(
      fc.property(fc.array(fc.oneof(fc.constant("wss://r.example"), fc.constant("ws://r.example"), fc.string()), { maxLength: 12 }), (list) => {
        let threw = false;
        try {
          checkRelays(list);
        } catch {
          threw = true;
        }
        expect(threw).toBe(!validRelays(list));
      }),
    );
  });
});
