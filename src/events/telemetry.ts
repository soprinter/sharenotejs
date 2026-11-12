/**
 * **Telemetry** — a live work-rate gauge (kind `20500`, SNP-04).
 *
 * A reporter streams its current rate and mean difficulty so operators and
 * dashboards watch contribution in real time. It is **advisory**, **ephemeral**,
 * and **never valued** — a dashboard MUST verify the signature before display
 * (T1) and MUST NOT let any value here influence accounting (T2). `content` is
 * empty; every value rides a tag.
 *
 * The `rate` / `unit` tags are **self-describing**: element `[1]` is a
 * positional head (the bare total / the unit-id), and every element after it is
 * a `<prefix>:<value>` sub-field split on the **first** colon. Unknown
 * sub-fields and unknown top-level tags are **ignored, never rejected**
 * (forward-compatibility), and a duplicate prefix keeps the **first**.
 */
import { SharenoteError } from "../errors.js";
import { type Tags } from "../kinds.js";

/** One unit's live stats (a `unit` tag). */
export interface TelemetryUnit {
  /** The unit id — element `[1]`, positional (MUST be non-empty). */
  id: string;
  /** `rate:` — current work-rate, a non-negative decimal integer of units/s. */
  rate: string;
  /** `msn:` — mean-difficulty label `NNzcc` (lowercase), or empty. */
  msn: string;
  /** `n:` — accepted-proof count, or empty. */
  n: string;
  /** `rej:` — rejected count; **omitted when zero**, read back as `""` (→ 0). */
  rej: string;
  /** `last:` — Unix seconds of the last accepted proof, or empty. */
  last: string;
  /** `ua:` — the software-agent string (opaque; may itself contain `:`). */
  ua: string;
  /** Unknown sub-fields, captured but never interpreted (forward-compat). */
  unknown: Record<string, string>;
}

/** The aggregate `rate` total (a `rate` tag). */
export interface TelemetryTotal {
  /** The bare total rate — element `[1]`, positional. */
  rate: string;
  /** `msn:` — inline mean-difficulty label, or empty. */
  msn: string;
  /** Unknown sub-fields on the total, captured but never interpreted. */
  unknown: Record<string, string>;
}

/** A Telemetry gauge: one algorithm, an optional total, and zero+ units. */
export interface Telemetry {
  /** The schema version (the `v` tag). */
  version: string;
  /** The algorithm the work-rate is measured in (the `g` tag, lowercase). */
  algorithm: string;
  /** The aggregate total rate, or `null` when only units are reported. */
  total: TelemetryTotal | null;
  /** Per-unit stats. */
  units: TelemetryUnit[];
}

/** Create a {@link TelemetryUnit}, filling defaults for omitted fields. */
export function createTelemetryUnit(
  partial: Partial<TelemetryUnit> & { id: string }
): TelemetryUnit {
  return {
    rate: "0",
    msn: "",
    n: "",
    rej: "",
    last: "",
    ua: "",
    unknown: {},
    ...partial,
  };
}

/** Create a {@link Telemetry} gauge, filling defaults for omitted fields. */
export function createTelemetry(partial?: Partial<Telemetry>): Telemetry {
  return {
    version: "1",
    algorithm: "",
    total: null,
    units: [],
    ...partial,
  };
}

const PREFIX_RE = /^[a-z][a-z0-9_]*$/;

/** Append a `<prefix>:<value>` sub-field to `tag` when `value` is non-empty. */
function pushSubField(tag: string[], prefix: string, value: string): void {
  if (value !== "") tag.push(`${prefix}:${value}`);
}

/**
 * Encode a {@link Telemetry} gauge as Nostr event tags. Emits `["v",…]`,
 * `["g",…]`, an optional `["rate",<total>,…]`, and one `["unit",<id>,…]` per
 * unit — each sub-field as `<prefix>:<value>`, a zero `rej:` and any empty field
 * **omitted**. Labels (`msn:`) are lowercased on the wire.
 *
 * @throws a {@link SharenoteError} when `algorithm` is empty, there is neither a
 *   total nor a unit, or a unit id is blank.
 */
export function buildTelemetryTags(telemetry: Telemetry): Tags {
  if (!telemetry.algorithm) {
    throw new SharenoteError("telemetry requires an algorithm (g)");
  }
  if (!telemetry.total && telemetry.units.length === 0) {
    throw new SharenoteError("telemetry requires at least one of a rate total or a unit");
  }

  const tags: string[][] = [
    ["v", telemetry.version || "1"],
    ["g", telemetry.algorithm.toLowerCase()],
  ];

  if (telemetry.total) {
    const tag = ["rate", telemetry.total.rate];
    pushSubField(tag, "msn", telemetry.total.msn.toLowerCase());
    for (const [k, v] of Object.entries(telemetry.total.unknown)) pushSubField(tag, k, v);
    tags.push(tag);
  }

  for (const unit of telemetry.units) {
    const id = unit.id.trim();
    if (!id) {
      throw new SharenoteError("telemetry unit id must be non-empty");
    }
    const tag = ["unit", id];
    pushSubField(tag, "rate", unit.rate);
    pushSubField(tag, "msn", unit.msn.toLowerCase());
    pushSubField(tag, "n", unit.n);
    // A zero rejected count is omitted (SNP-04 T5), read back as 0.
    if (unit.rej !== "" && unit.rej !== "0") pushSubField(tag, "rej", unit.rej);
    pushSubField(tag, "last", unit.last);
    pushSubField(tag, "ua", unit.ua);
    for (const [k, v] of Object.entries(unit.unknown)) pushSubField(tag, k, v);
    tags.push(tag);
  }

  return tags;
}

/**
 * Parse the sub-fields of a `rate` / `unit` tag (the elements after the
 * positional head at `[1]`). Splits each on the **first** colon; ignores an
 * element with no colon or an invalid prefix; keeps the **first** on a duplicate
 * prefix. Returns a `prefix → value` map.
 */
function parseSubFields(elements: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const element of elements) {
    const colon = element.indexOf(":");
    if (colon === -1) continue; // not a sub-field
    const prefix = element.slice(0, colon);
    if (!PREFIX_RE.test(prefix)) continue; // invalid prefix — ignore
    if (Object.prototype.hasOwnProperty.call(out, prefix)) continue; // keep first
    out[prefix] = element.slice(colon + 1);
  }
  return out;
}

const KNOWN_UNIT = new Set(["rate", "msn", "n", "rej", "last", "ua"]);
const KNOWN_TOTAL = new Set(["msn"]);

/** Split a sub-field map into the known keys and the leftover unknowns. */
function splitUnknown(
  fields: Record<string, string>,
  known: ReadonlySet<string>
): Record<string, string> {
  const unknown: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (!known.has(k)) unknown[k] = v;
  }
  return unknown;
}

/**
 * Decode Nostr event tags into a {@link Telemetry} gauge. Reads the first `v`
 * and `g`, the `rate` total if present, and each `unit`; unknown sub-fields and
 * unknown top-level tags are ignored (captured in `unknown`). Labels (`msn`) are
 * normalized to lowercase.
 */
export function parseTelemetryTags(tags: Tags): Telemetry {
  const telemetry = createTelemetry({ version: "", algorithm: "" });

  for (const tag of tags) {
    if (!tag.length) continue;
    const key = tag[0];

    if (key === "v") {
      if (telemetry.version === "" && tag.length >= 2) telemetry.version = tag[1];
    } else if (key === "g") {
      if (telemetry.algorithm === "" && tag.length >= 2) telemetry.algorithm = tag[1].toLowerCase();
    } else if (key === "rate") {
      if (telemetry.total) continue; // keep the first total
      const fields = parseSubFields(tag.slice(2));
      telemetry.total = {
        rate: tag[1] ?? "",
        msn: (fields.msn ?? "").toLowerCase(),
        unknown: splitUnknown(fields, KNOWN_TOTAL),
      };
    } else if (key === "unit") {
      const id = tag[1] ?? "";
      if (!id) continue; // a unit id MUST be non-empty
      const fields = parseSubFields(tag.slice(2));
      telemetry.units.push({
        id,
        rate: fields.rate ?? "",
        msn: (fields.msn ?? "").toLowerCase(),
        n: fields.n ?? "",
        rej: fields.rej ?? "",
        last: fields.last ?? "",
        ua: fields.ua ?? "",
        unknown: splitUnknown(fields, KNOWN_UNIT),
      });
    }
    // Any other top-level tag is ignored (forward-compatibility).
  }

  return telemetry;
}

/**
 * The gauge's effective total rate as an exact `bigint`: the declared `rate`
 * total if present, else the big-integer sum of the unit `rate:` values
 * (SNP-04 "Building each app"). A non-integer rate contributes `0`.
 */
export function effectiveTotalRate(telemetry: Telemetry): bigint {
  if (telemetry.total && /^\d+$/.test(telemetry.total.rate)) {
    return BigInt(telemetry.total.rate);
  }
  let sum = 0n;
  for (const unit of telemetry.units) {
    if (/^\d+$/.test(unit.rate)) sum += BigInt(unit.rate);
  }
  return sum;
}

/**
 * Validate a Telemetry (kind 20500) event against SNP-04's shape rules (T3, T5):
 * `content` MUST be empty; **exactly one** `v` and **exactly one** `g`; **at
 * least one** of a `rate` total or a `unit` tag; and every `unit`'s id
 * (element `[1]`) MUST be non-empty with a `rate:` sub-field present. Unknown
 * sub-fields / tags are **never** a rejection (T4).
 *
 * @throws a {@link SharenoteError} on the first violation.
 */
export function validateTelemetryEvent(content: string, tags: Tags): void {
  if (content !== "") {
    throw new SharenoteError("telemetry content must be empty (T3)");
  }
  let vCount = 0;
  let gCount = 0;
  let hasRate = false;
  const units: (readonly string[])[] = [];

  for (const tag of tags) {
    if (!tag.length) continue;
    if (tag[0] === "v") vCount += 1;
    else if (tag[0] === "g") gCount += 1;
    else if (tag[0] === "rate") hasRate = true;
    else if (tag[0] === "unit") units.push(tag);
  }

  if (vCount !== 1) {
    throw new SharenoteError("telemetry requires exactly one v tag (T3)");
  }
  if (gCount !== 1) {
    throw new SharenoteError("telemetry requires exactly one g tag (T3)");
  }
  if (!hasRate && units.length === 0) {
    throw new SharenoteError("telemetry requires at least one of a rate or a unit tag (T3)");
  }
  for (const unit of units) {
    if (!(unit[1] ?? "").trim()) {
      throw new SharenoteError("telemetry unit id (element 1) must be non-empty (T5)");
    }
    const hasRateSub = unit.slice(2).some((f) => {
      const colon = f.indexOf(":");
      return colon > 0 && f.slice(0, colon) === "rate";
    });
    if (!hasRateSub) {
      throw new SharenoteError(`telemetry unit "${unit[1]}" is missing its rate: sub-field (T5)`);
    }
  }
}
