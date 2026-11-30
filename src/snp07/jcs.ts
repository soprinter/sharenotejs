/**
 * RFC 8785 JSON Canonicalization Scheme for a signed export over JSON (SNP-07 §Error codes `jcs-number`, H5S5-14 /
 * H5S5R1-ATT-08): hashub's evidence bundle hub_sig signs SHA-256("hashub-bundle-v2" ‖ JCS of the bundle).
 *
 * @module
 */
import { Snp07Error } from "./errors.js";

/** A parsed JSON value; a number keeps its token text (JSON.parse would round integers past 2^53). */
type Value = null | boolean | string | { num: string } | Value[] | Map<string, Value>;

const MAX_DEPTH = 10000;
const LIMIT = 1n << 53n;

/**
 * The RFC 8785 canonical form of the JSON text `text`: objects with their members sorted by the UTF-16 code units of
 * their names (a name given twice: the last value), no whitespace, strings escaped as ECMAScript's JSON.stringify
 * does (only `"`, `\` and the controls; `\b \f \n \r \t`, others `\u00xx`), numbers in their shortest ECMAScript form
 * — here integers only, within ±2^53: any other number is refused, never rounded (`jcs-number`). A lone surrogate
 * reads as U+FFFD. A text that is no JSON throws a SyntaxError (not an SDK error).
 */
export function jcs(text: string): string {
  const v = new Parser(text).document();
  const out: string[] = [];
  write(out, v);
  return out.join("");
}

function write(out: string[], v: Value): void {
  if (v === null) out.push("null");
  else if (typeof v === "boolean") out.push(v ? "true" : "false");
  else if (typeof v === "string") out.push(quote(v));
  else if (Array.isArray(v)) {
    out.push("[");
    v.forEach((e, i) => {
      if (i > 0) out.push(",");
      write(out, e);
    });
    out.push("]");
  } else if (v instanceof Map) {
    const keys = [...v.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code units
    out.push("{");
    keys.forEach((k, i) => {
      if (i > 0) out.push(",");
      out.push(quote(k), ":");
      write(out, v.get(k)!);
    });
    out.push("}");
  } else {
    const t = v.num;
    if (/[.eE]/.test(t)) throw new Snp07Error("jcs-number", t);
    const n = BigInt(t);
    if (n > LIMIT || n < -LIMIT) throw new Snp07Error("jcs-number", t);
    out.push(n.toString());
  }
}

const ESC: Record<string, string> = { '"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t" };

function quote(s: string): string {
  let o = '"';
  for (const ch of s) {
    const e = ESC[ch];
    if (e !== undefined) o += e;
    else if (ch.charCodeAt(0) < 0x20) o += "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
    else o += ch;
  }
  return o + '"';
}

/** Every lone surrogate as U+FFFD (Go's and Python's JSON decoders read one so). */
const wellFormed = (s: string) => s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "�");

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/** A strict RFC 8259 reader of one JSON value with nothing but whitespace after it. */
class Parser {
  private i = 0;
  constructor(private readonly s: string) {}

  document(): Value {
    const v = this.value(0);
    this.ws();
    if (this.i !== this.s.length) this.fail("trailing data after the JSON value");
    return v;
  }

  private fail(why: string): never {
    throw new SyntaxError(`snp07: JCS: ${why} at offset ${this.i}`);
  }

  private ws(): void {
    while (this.i < this.s.length) {
      const c = this.s[this.i];
      if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") break;
      this.i++;
    }
  }

  private lit(word: string): void {
    if (!this.s.startsWith(word, this.i)) this.fail("invalid literal");
    this.i += word.length;
  }

  private value(depth: number): Value {
    if (depth > MAX_DEPTH) this.fail("nested too deep");
    this.ws();
    const c = this.s[this.i];
    switch (c) {
      case "{": {
        this.i++;
        const m = new Map<string, Value>();
        this.ws();
        if (this.s[this.i] === "}") {
          this.i++;
          return m;
        }
        for (;;) {
          this.ws();
          if (this.s[this.i] !== '"') this.fail("expected a member name");
          const k = this.string();
          this.ws();
          if (this.s[this.i] !== ":") this.fail("expected ':'");
          this.i++;
          m.delete(k);
          m.set(k, this.value(depth + 1));
          this.ws();
          const d = this.s[this.i++];
          if (d === "}") return m;
          if (d !== ",") this.fail("expected ',' or '}'");
        }
      }
      case "[": {
        this.i++;
        const a: Value[] = [];
        this.ws();
        if (this.s[this.i] === "]") {
          this.i++;
          return a;
        }
        for (;;) {
          a.push(this.value(depth + 1));
          this.ws();
          const d = this.s[this.i++];
          if (d === "]") return a;
          if (d !== ",") this.fail("expected ',' or ']'");
        }
      }
      case '"':
        return this.string();
      case "t":
        this.lit("true");
        return true;
      case "f":
        this.lit("false");
        return false;
      case "n":
        this.lit("null");
        return null;
      default: {
        NUMBER.lastIndex = this.i;
        const m = NUMBER.exec(this.s);
        if (!m) this.fail(c === undefined ? "unexpected end of JSON" : "invalid value");
        this.i += m[0].length;
        return { num: m[0] };
      }
    }
  }

  private string(): string {
    this.i++; // the opening quote
    let o = "";
    for (;;) {
      if (this.i >= this.s.length) this.fail("unterminated string");
      const c = this.s[this.i++]!;
      if (c === '"') return wellFormed(o);
      if (c.charCodeAt(0) < 0x20) this.fail("a control character in a string");
      if (c !== "\\") {
        o += c;
        continue;
      }
      const e = this.s[this.i++];
      switch (e) {
        case '"':
        case "\\":
        case "/":
          o += e;
          break;
        case "b":
          o += "\b";
          break;
        case "f":
          o += "\f";
          break;
        case "n":
          o += "\n";
          break;
        case "r":
          o += "\r";
          break;
        case "t":
          o += "\t";
          break;
        case "u": {
          const h = this.s.slice(this.i, this.i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) this.fail("invalid \\u escape");
          o += String.fromCharCode(parseInt(h, 16));
          this.i += 4;
          break;
        }
        default:
          this.fail("invalid escape");
      }
    }
  }
}
