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
 * Parses JSON text. With `numbers: "tokens"` every number is a {@link JsonNumber}; with `"integers"` (the default) a
 * number written as an integer — optional `-`, digits, no fraction or exponent — is a `number` and any other stays a
 * {@link JsonNumber}, so a field that must be a JSON integer fails a `typeof … === "number"` check. Duplicate keys:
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
    return this.integers && INTEGER.test(m[0]) ? Number(m[0]) : new JsonNumber(m[0]);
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
