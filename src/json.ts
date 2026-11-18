/**
 * JSON read as sent. `JSON.parse` turns `503`, `503.0`, `5.03e2` and `5030e-1` into the same number, so a rule about
 * how a number is written — a JSON integer without fraction or exponent (SNP-06 §Ordering, NIP-01), or digits only
 * (SNP-09 §MCP) — cannot be checked on its result. This reader is strict RFC 8259 JSON, as `JSON.parse`, and keeps
 * each number's token.
 *
 * @internal
 * @module
 */

/** A JSON number as written: its token, e.g. `503`, `503.0`, `-0` or `5.03e2`. */
export class JsonNumber {
  constructor(readonly source: string) {}
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const INTEGER = /^-?(?:0|[1-9][0-9]*)$/;

/**
 * What an integer literal of more than 20 digits reads as in `"integers"` mode (SNP-01 §Decimals, P3F11-1): ±10^20,
 * exact as a double and at least as large as every 20-digit value, so a range check refuses it as it would the
 * literal; the literal itself is never converted.
 */
const PAST_BOUND = 10 ** 20;

/**
 * Parses JSON text. With `numbers: "tokens"` every number is a {@link JsonNumber}; with `"integers"` (the default) a
 * number written as an integer — optional `-`, digits, no fraction or exponent — is a `number` and any other stays a
 * {@link JsonNumber}, so a field that must be a JSON integer fails a `typeof … === "number"` check; an integer of more
 * than 20 digits is never converted and reads as ±10^20 (SNP-01 §Decimals: past every bound). Duplicate keys:
 * the last wins, as `JSON.parse`. Throws a `SyntaxError` on text that is not JSON.
 */
export function parseJson(text: string, numbers: "integers" | "tokens" = "integers"): unknown {
  const r = new Reader(text, numbers === "integers");
  let v: unknown;
  try {
    v = r.value();
  } catch (e) {
    throw e instanceof SyntaxError ? e : new SyntaxError("JSON nested too deeply");
  }
  r.ws();
  if (r.i !== text.length) throw r.fail();
  return v;
}

class Reader {
  i = 0;
  constructor(
    readonly s: string,
    readonly integers: boolean,
  ) {}

  fail(): SyntaxError {
    return new SyntaxError(`not JSON at position ${this.i}`);
  }

  ws(): void {
    for (let c = this.s.charCodeAt(this.i); c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d; c = this.s.charCodeAt(++this.i));
  }

  value(): unknown {
    this.ws();
    const c = this.s[this.i];
    if (c === "{") return this.object();
    if (c === "[") return this.array();
    if (c === '"') return this.string();
    for (const [word, v] of [["true", true], ["false", false], ["null", null]] as const) {
      if (this.s.startsWith(word, this.i)) {
        this.i += word.length;
        return v;
      }
    }
    NUMBER.lastIndex = this.i;
    const m = NUMBER.exec(this.s);
    if (!m) throw this.fail();
    this.i += m[0].length;
    if (!this.integers || !INTEGER.test(m[0])) return new JsonNumber(m[0]);
    const digits = m[0].length - (m[0][0] === "-" ? 1 : 0);
    if (digits > 20) return m[0][0] === "-" ? -PAST_BOUND : PAST_BOUND; // by length, never converted (P3F11-1)
    return Number(m[0]);
  }

  string(): string {
    const start = this.i++;
    for (;;) {
      const c = this.s[this.i++];
      if (c === undefined) throw this.fail();
      if (c === "\\") this.i++;
      else if (c === '"') break;
    }
    try {
      return JSON.parse(this.s.slice(start, this.i)) as string; // validates escapes and control characters
    } catch {
      throw this.fail();
    }
  }

  object(): Record<string, unknown> {
    const o: Record<string, unknown> = {};
    this.i++;
    this.ws();
    if (this.s[this.i] === "}") {
      this.i++;
      return o;
    }
    for (;;) {
      this.ws();
      if (this.s[this.i] !== '"') throw this.fail();
      const k = this.string();
      this.ws();
      if (this.s[this.i++] !== ":") throw this.fail();
      // an own property even for "__proto__", as JSON.parse
      Object.defineProperty(o, k, { value: this.value(), writable: true, enumerable: true, configurable: true });
      this.ws();
      const c = this.s[this.i++];
      if (c === "}") return o;
      if (c !== ",") throw this.fail();
    }
  }

  array(): unknown[] {
    const a: unknown[] = [];
    this.i++;
    this.ws();
    if (this.s[this.i] === "]") {
      this.i++;
      return a;
    }
    for (;;) {
      a.push(this.value());
      this.ws();
      const c = this.s[this.i++];
      if (c === "]") return a;
      if (c !== ",") throw this.fail();
    }
  }
}

// ---------------------------------------------------------------------------------------------- strict reading

/** A JSON value as read: objects keep their key order, numbers their token. */
export type JsonValue = null | boolean | string | JsonNumber | JsonValue[] | JsonObject;

/** A JSON object as read: each key once, in order. */
export class JsonObject {
  readonly vals = new Map<string, JsonValue>();
  get keys(): string[] {
    return [...this.vals.keys()];
  }
  get(k: string): JsonValue | undefined {
    return this.vals.get(k);
  }
  has(k: string): boolean {
    return this.vals.has(k);
  }
}

/** The deepest nesting of objects and arrays any SNP JSON text may have, the outermost value at depth 1 (SNP-01 §Reading JSON). */
export const MAX_DEPTH = 64;
/**
 * The most JSON values one SNP JSON text may hold (SNP-01 §Reading JSON, P3F3-7): objects, arrays, strings, numbers,
 * `true`, `false` and `null`, the outermost value included, object keys not; the 65 537th refuses the text.
 */
export const MAX_VALUES = 65536;

// ignoreBOM keeps a leading U+FEFF in the text (the strict reader then refuses it), as every SDK reads the bytes
const fatalUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * The text of UTF-8 bytes, read strictly: `undefined` for bytes that are not valid UTF-8 — never a U+FFFD in their
 * place (SNP-01 §Reading JSON, P3F3-4), so one byte string is never read as another's text. A leading BOM is kept.
 */
export function decodeUtf8(b: Uint8Array): string | undefined {
  try {
    return fatalUtf8.decode(b);
  } catch {
    return undefined;
  }
}

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/**
 * Text that is not strict JSON: not exactly one RFC 8259 value, a duplicate key, nesting past {@link MAX_DEPTH}, more
 * than {@link MAX_VALUES} values, or bytes that are not UTF-8.
 */
export class StrictJsonError extends SyntaxError {
  constructor(message: string) {
    super(`not strict JSON: ${message}`);
    this.name = "StrictJsonError";
  }
}

/**
 * Reads JSON text the one way every Sharenote SDK reads it (SNP-01 §Reading JSON): exactly one RFC 8259 value and
 * nothing after it; object keys compared exactly (case-sensitive), each at most once per object; nesting at most
 * {@link MAX_DEPTH}; objects as {@link JsonObject} (a `Map`, so no key reaches a prototype), numbers as
 * {@link JsonNumber} (their literal, never rounded); at most {@link MAX_VALUES} values. A lone surrogate escape
 * decodes to U+FFFD, as the reference decoder reads it. Bytes are read as UTF-8 strictly ({@link decodeUtf8}): invalid
 * UTF-8 is refused, never replaced. Iterative: deep text never exhausts the stack. Throws {@link StrictJsonError}.
 */
export function parseStrictJson(input: string | Uint8Array): JsonValue {
  const decoded = typeof input === "string" ? input : decodeUtf8(input);
  if (decoded === undefined) throw new StrictJsonError("not UTF-8");
  const text = decoded;
  let i = 0;
  let values = 0;
  const fail = (m = "syntax error"): never => {
    throw new StrictJsonError(`${m} at ${i}`);
  };
  const ws = () => {
    for (let c = text.charCodeAt(i); c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d; c = text.charCodeAt(++i));
  };
  const str = (): string => {
    const start = i++;
    for (;;) {
      const c = text[i++];
      if (c === undefined) fail("unterminated string");
      if (c === "\\") i++;
      else if (c === '"') break;
    }
    let s: string;
    try {
      s = JSON.parse(text.slice(start, i)) as string;
    } catch {
      return fail("bad string");
    }
    return s.replace(LONE_SURROGATE, "�");
  };
  const scalar = (): JsonValue => {
    const c = text[i];
    if (c === '"') return str();
    for (const [w, v] of [["true", true], ["false", false], ["null", null]] as const)
      if (text.startsWith(w, i)) {
        i += w.length;
        return v;
      }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m) return fail();
    i += m[0].length;
    return new JsonNumber(m[0]);
  };
  // containers under construction; for an object, the key awaiting its value
  type Frame = { c: JsonValue[] | JsonObject; key?: string };
  const stack: Frame[] = [];
  let root: JsonValue | undefined;
  const put = (v: JsonValue) => {
    if (++values > MAX_VALUES) fail(`more than ${MAX_VALUES} values`);
    const top = stack[stack.length - 1];
    if (!top) root = v;
    else if (Array.isArray(top.c)) top.c.push(v);
    else top.c.vals.set(top.key!, v);
  };
  const open = (): boolean => {
    ws();
    const c = text[i];
    if (c === "{" || c === "[") {
      if (stack.length >= MAX_DEPTH) fail("nested too deeply");
      i++;
      const f: Frame = { c: c === "{" ? new JsonObject() : [] };
      put(f.c);
      stack.push(f);
      return true;
    }
    put(scalar());
    return false;
  };
  const key = (f: Frame) => {
    ws();
    if (text[i] !== '"') fail();
    const k = str();
    if ((f.c as JsonObject).has(k)) fail(`duplicate key ${JSON.stringify(k)}`);
    ws();
    if (text[i++] !== ":") fail();
    f.key = k;
    (f.c as JsonObject).vals.set(k, null); // reserves the key in order
  };
  // the first value
  let opened = open();
  for (;;) {
    const f = stack[stack.length - 1];
    if (!f) break;
    ws();
    const isObj = !Array.isArray(f.c);
    const empty = isObj ? (f.c as JsonObject).vals.size === 0 : (f.c as JsonValue[]).length === 0;
    if (opened && empty) {
      // just opened: either closes at once or holds a first element
      if (text[i] === (isObj ? "}" : "]")) {
        i++;
        stack.pop();
        opened = false;
        continue;
      }
      if (isObj) key(f);
      opened = open();
      continue;
    }
    const c = text[i++];
    if (c === (isObj ? "}" : "]")) {
      stack.pop();
      opened = false;
      continue;
    }
    if (c !== ",") fail();
    if (isObj) key(f);
    opened = open();
  }
  ws();
  if (i !== text.length) fail("data after the value");
  return root!;
}

/** Whether `s` is an unsigned integer literal: `0`, or 1–9 followed by digits — no sign, fraction, exponent or leading zero. */
export function isUintLiteral(s: string): boolean {
  return /^(?:0|[1-9][0-9]*)$/.test(s);
}

/** Whether `s` is an integer literal: {@link isUintLiteral}, or `-` followed by a non-zero one (`-0` is not one). */
export function isIntLiteral(s: string): boolean {
  return isUintLiteral(s) || /^-[1-9][0-9]*$/.test(s);
}

/** Whether every number in `v` (a {@link parseStrictJson} value) is an integer literal. Iterative. */
export function allIntegers(v: JsonValue): boolean {
  const todo: JsonValue[] = [v];
  while (todo.length > 0) {
    const x = todo.pop()!;
    if (x instanceof JsonNumber) {
      if (!isIntLiteral(x.source)) return false;
    } else if (Array.isArray(x)) for (const e of x) todo.push(e);
    else if (x instanceof JsonObject) for (const e of x.vals.values()) todo.push(e);
  }
  return true;
}
