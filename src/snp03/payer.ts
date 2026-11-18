/**
 * SNP-03 §Pay, SNP-05 §Zaps (P3F7-2): the payer's dial guard. Every connection of a payout — the destination's lookup
 * (the LNURL or Lightning-address URL), the LNURL-pay `callback` and every redirect — dials only public addresses
 * ({@link publicAddr}), checked on the address actually dialled, after DNS resolution (so DNS rebinding cannot turn a
 * checked name into an internal address), never through a proxy (which would dial for it), and follows a redirect only
 * to https, at most {@link MAX_PAYER_REDIRECTS} times. A connection it refuses fails, and the payout is held.
 *
 * {@link payerFetch} needs Node (`node:https`, `node:dns`), loaded only when it is called; a browser cannot choose the
 * address it dials, so a browser payer leaves payouts to a server that can.
 *
 * @module
 */
import { parseIpAddr, publicAddr } from "./publicaddr.js";

/** The most redirects a payer follows on one connection of a payout. */
export const MAX_PAYER_REDIRECTS = 5;

/** The most bytes {@link payerFetch} reads of an answer by default: an LNURL-pay answer or an invoice is small. */
export const MAX_PAYER_ANSWER = 64 << 10;

/** Why the dial guard refused a connection of a payout (the payout is then held). */
export type PayerRefusal = "scheme" | "not-public" | "redirect" | "too-large" | "timeout";

/** A connection of a payout the dial guard refused. */
export class PayerDialError extends Error {
  constructor(
    readonly reason: PayerRefusal,
    message: string,
  ) {
    super(`snp03: ${message}`);
    this.name = "PayerDialError";
  }
}

/**
 * Whether a payer follows a redirect (SNP-03 §Pay, P3F7-2; Go `CheckPayerRedirect`): only to an `https:` URL, and only
 * while fewer than {@link MAX_PAYER_REDIRECTS} were followed (`followed` counts those before this one). The address it
 * leads to is checked when dialling, like every other.
 */
export function checkPayerRedirect(location: URL, followed: number): boolean {
  return location.protocol === "https:" && followed < MAX_PAYER_REDIRECTS;
}

/** One address a name resolved to, as `dns.lookup` gives it. */
export interface LookupAddress {
  readonly address: string;
  readonly family: number;
}

/** The options Node passes a socket's `lookup` (a subset of `dns.LookupOptions`). */
export interface LookupOptions {
  readonly all?: boolean;
  readonly family?: number | string;
  readonly hints?: number;
}

/** A `dns.lookup`-shaped resolver: every address of `hostname`. */
export type Resolver = (hostname: string, options: LookupOptions & { all: true }, callback: (err: Error | null, addresses: LookupAddress[]) => void) => void;

type LookupCallback = (err: Error | null, address: string | LookupAddress[], family?: number) => void;

/**
 * The `lookup` option of a payer's connections: resolves with `resolve` and keeps only the addresses
 * {@link publicAddr} allows — the address the socket then dials, so no second resolution can differ. A name with no
 * public address fails with {@link PayerDialError} `not-public`.
 */
export function guardLookup(resolve: Resolver): (hostname: string, options: LookupOptions, callback: LookupCallback) => void {
  return (hostname, options, callback) => {
    resolve(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err, []);
      const ok = addresses.filter((a) => publicAddr(a.address));
      if (ok.length === 0) return callback(new PayerDialError("not-public", `${hostname}: a payer dials only public addresses`), []);
      if (options.all) return callback(null, ok);
      callback(null, ok[0]!.address, ok[0]!.family);
    });
  };
}

/** An answer {@link payerFetch} read. */
export interface PayerAnswer {
  readonly status: number;
  /** Header names lower-cased; a repeated header joined with `, `. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
  /** The URL that answered, after the redirects followed. */
  readonly url: string;
}

/** Options of {@link payerFetch}. */
export interface PayerFetchOptions {
  /** The time for the whole fetch, redirects included, in ms. */
  readonly timeoutMs: number;
  /** The most bytes read of the answer; default {@link MAX_PAYER_ANSWER}. */
  readonly maxBytes?: number;
  readonly headers?: Readonly<Record<string, string>>;
  /** The resolver behind the guard; default `dns.lookup`. Whatever it answers still goes through {@link guardLookup}. */
  readonly resolve?: Resolver;
}

/** The host of a URL without its IPv6 brackets. */
function bareHost(u: URL): string {
  return u.hostname.startsWith("[") ? u.hostname.slice(1, -1) : u.hostname;
}

/**
 * GETs `url` through the dial guard (SNP-03 §Pay, SNP-05 §Zaps, P3F7-2; Go `PayerClient`): the payer's one way to make
 * every connection of a payout — the destination's lookup, the LNURL-pay callback (after {@link isUsableCallback} of
 * SNP-05) and every redirect. `https:` only; an IP-literal host is checked as it is ({@link publicAddr}), a name on
 * every address it resolves to at connect time ({@link guardLookup}); a fresh agent per connection, never a proxy;
 * redirects followed only to https, at most {@link MAX_PAYER_REDIRECTS}. Throws {@link PayerDialError} for a
 * connection it refuses — the payout is then held — and the transport's error for one that fails.
 */
export async function payerFetch(url: string, opts: PayerFetchOptions): Promise<PayerAnswer> {
  const [https, dns] = await Promise.all([import("node:https"), import("node:dns")]);
  const lookup = guardLookup(opts.resolve ?? (dns.lookup as unknown as Resolver));
  const maxBytes = opts.maxBytes ?? MAX_PAYER_ANSWER;
  const deadline = Date.now() + opts.timeoutMs;
  let u = new URL(url);
  if (u.protocol !== "https:") throw new PayerDialError("scheme", `a payer calls only https URLs: ${u.protocol}`);
  for (let followed = 0; ; followed++) {
    const host = bareHost(u);
    const ip = parseIpAddr(host);
    if (ip && !publicAddr(ip)) throw new PayerDialError("not-public", `${host}: a payer dials only public addresses`);
    if (u.username !== "" || u.password !== "") throw new PayerDialError("scheme", "a payer never sends user info");
    const left = deadline - Date.now();
    if (left <= 0) throw new PayerDialError("timeout", "payout connection timed out");
    const answer = await new Promise<PayerAnswer>((resolve, reject) => {
      const req = https.request(
        {
          protocol: "https:",
          host,
          port: u.port === "" ? 443 : Number(u.port),
          path: `${u.pathname}${u.search}`,
          method: "GET",
          headers: { ...opts.headers },
          agent: false, // a fresh agent: no pooled socket, no proxy agent installed globally
          lookup: lookup as never,
          timeout: left,
          ...(ip ? {} : { servername: host }),
        },
        (res) => {
          const chunks: Uint8Array[] = [];
          let n = 0;
          res.on("data", (c: Uint8Array) => {
            n += c.length;
            if (n > maxBytes) {
              req.destroy(new PayerDialError("too-large", `an answer past ${maxBytes} bytes`));
              return;
            }
            chunks.push(c);
          });
          res.on("end", () => {
            const headers: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) headers[k] = Array.isArray(v) ? v.join(", ") : v;
            const body = new Uint8Array(n);
            let o = 0;
            for (const c of chunks) {
              body.set(c, o);
              o += c.length;
            }
            resolve({ status: res.statusCode ?? 0, headers, body, url: u.href });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => req.destroy(new PayerDialError("timeout", "payout connection timed out")));
      req.on("error", reject);
      req.end();
    });
    const loc = answer.headers.location;
    if (answer.status < 300 || answer.status > 399 || loc === undefined) return answer;
    const next = new URL(loc, u);
    if (!checkPayerRedirect(next, followed)) throw new PayerDialError("redirect", `a payer follows a redirect only to https, at most ${MAX_PAYER_REDIRECTS} times`);
    u = next;
  }
}
