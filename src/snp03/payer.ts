/**
 * SNP-03 §Pay, SNP-05 §Zaps (P3F7-2): the payer's dial guard. Every connection of a payout — the destination's lookup
 * (the LNURL or Lightning-address URL), the LNURL-pay `callback` and every redirect — dials only public addresses
 * ({@link publicAddr}), checked on the address actually dialled, after DNS resolution (so DNS rebinding cannot turn a
 * checked name into an internal address), never through a proxy (which would dial for it), and follows a redirect only
 * to https, at most {@link MAX_PAYER_REDIRECTS} times, the whole fetch within its deadline and each answer within its
 * byte cap (P3F8-4). A connection it refuses fails, and the payout is held.
 *
 * {@link payerFetch} needs Node (`node:https`, `node:dns`), loaded only when it is called; a browser cannot choose the
 * address it dials, so a browser payer leaves payouts to a server that can.
 *
 * @module
 */
import { type PayerAnswer, PayerDialError, fetchHops } from "./payerhops.js";
import { publicAddr } from "./publicaddr.js";

export { MAX_PAYER_ANSWER, MAX_PAYER_REDIRECTS, PAYER_REDIRECT_STATUSES, PayerDialError, checkPayerRedirect } from "./payerhops.js";
export type { PayerAnswer, PayerRefusal } from "./payerhops.js";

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

/** Options of {@link payerFetch}. */
export interface PayerFetchOptions {
  /**
   * The time for the whole fetch, in ms: every connection, redirects and the answer's body included — as Go's
   * `http.Client.Timeout` (P3F8-4). A server that answers slowly, a byte at a time, fails `timeout` when it runs out.
   */
  readonly timeoutMs: number;
  /** The most bytes read of each answer, a redirect's included; default {@link MAX_PAYER_ANSWER}. Past it: `too-large`. */
  readonly maxBytes?: number;
  readonly headers?: Readonly<Record<string, string>>;
  /** The resolver behind the guard; default `dns.lookup`. Whatever it answers still goes through {@link guardLookup}. */
  readonly resolve?: Resolver;
}

/**
 * GETs `url` through the dial guard (SNP-03 §Pay, SNP-05 §Zaps, P3F7-2, P3F8-4; Go `PayerClient`): the payer's one way
 * to make every connection of a payout — the destination's lookup, the LNURL-pay callback (after
 * {@link isUsableCallback} of SNP-05) and every redirect. `https:` only; an IP-literal host is checked as it is
 * ({@link publicAddr}), a name on every address it resolves to at connect time ({@link guardLookup}); a fresh agent per
 * connection, never a proxy; a redirect (301, 302, 303, 307 or 308 with a `Location`) followed only to https, at most
 * {@link MAX_PAYER_REDIRECTS} — the 5th is followed, the 6th refused, each hop of a loop counted; the whole fetch
 * bounded by `timeoutMs` and each answer by `maxBytes`. Any other status, 3xx included, is the answer. Throws
 * {@link PayerDialError} for a connection it refuses — the payout is then held — and the transport's error for one
 * that fails.
 */
export async function payerFetch(url: string, opts: PayerFetchOptions): Promise<PayerAnswer> {
  const [https, dns] = await Promise.all([import("node:https"), import("node:dns")]);
  const lookup = guardLookup(opts.resolve ?? (dns.lookup as unknown as Resolver));
  return fetchHops(url, opts, (o, cb) => https.request({ ...o, agent: false, lookup: lookup as never }, cb)); // a fresh agent: no pooled socket, no proxy agent installed globally
}
