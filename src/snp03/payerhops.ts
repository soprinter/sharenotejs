/**
 * The payer's fetch loop (SNP-03 §Pay, P3F7-2, P3F8-4) behind {@link payerFetch}: the scheme and IP-literal checks,
 * the redirect rule, the whole-fetch deadline and the byte cap, over one request function. `payerFetch` gives it Node's
 * `https.request` through the dial guard; tests give it a loopback server.
 *
 * @internal
 * @module
 */
import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
import { parseIpAddr, publicAddr } from "./publicaddr.js";

/** The most redirects a payer follows on one connection of a payout (SNP-03 §Pay): the 5th is followed, the 6th refused. */
export const MAX_PAYER_REDIRECTS = 5;

/** The most bytes a payer reads of one answer by default: an LNURL-pay answer or an invoice is small. */
export const MAX_PAYER_ANSWER = 64 << 10;

/** The statuses whose `Location` a payer follows (P3R8-COR-08, as Go and Python): any other status is the answer. */
export const PAYER_REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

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
 * Whether a payer follows a redirect (SNP-03 §Pay, P3F7-2, P3F8-4; Go `CheckPayerRedirect`): only to an `https:` URL,
 * and only while fewer than {@link MAX_PAYER_REDIRECTS} were followed (`followed` counts those before this one, every
 * hop of a loop included): the 5th is followed, the 6th refused. The address it leads to is checked when dialling,
 * like every other.
 */
export function checkPayerRedirect(location: URL, followed: number): boolean {
  return location.protocol === "https:" && followed < MAX_PAYER_REDIRECTS;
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

/** One request, as `https.request(options, callback)`. */
export type RequestFn = (options: RequestOptions, callback: (res: IncomingMessage) => void) => ClientRequest;

/** The host of a URL without its IPv6 brackets. */
function bareHost(u: URL): string {
  return u.hostname.startsWith("[") ? u.hostname.slice(1, -1) : u.hostname;
}

/** One exchange: `request` for `u`, its whole answer read before `deadline` (ms since the epoch) and within `maxBytes`. */
function hop(request: RequestFn, u: URL, host: string, sni: boolean, headers: Readonly<Record<string, string>>, deadline: number, maxBytes: number): Promise<PayerAnswer> {
  return new Promise<PayerAnswer>((resolve, reject) => {
    let res: IncomingMessage | undefined;
    let done = false;
    const fail = (e: unknown) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const err = e instanceof Error ? e : new Error(String(e));
      res?.destroy(err);
      req.destroy(err);
      reject(err);
    };
    // P3F8-4 (P3R8-ATT-02): one timer for the whole exchange, body included — a socket idle timeout alone lets a
    // server dripping a byte at a time hold the payout for days.
    const timer = setTimeout(() => fail(new PayerDialError("timeout", "payout fetch timed out")), Math.max(0, deadline - Date.now()));
    const req = request(
      {
        protocol: "https:",
        host,
        port: u.port === "" ? 443 : Number(u.port),
        path: `${u.pathname}${u.search}`,
        method: "GET",
        headers: { ...headers },
        ...(sni ? { servername: host } : {}),
      },
      (r) => {
        res = r;
        const big = () => fail(new PayerDialError("too-large", `an answer past ${maxBytes} bytes`));
        const declared = Number(r.headers["content-length"]);
        if (Number.isFinite(declared) && declared > maxBytes) return big();
        const chunks: Uint8Array[] = [];
        let n = 0;
        r.on("data", (c: Uint8Array) => {
          if (done) return;
          n += c.length;
          if (n > maxBytes) return big();
          chunks.push(c);
        });
        r.on("end", () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          const hs: Record<string, string> = {};
          for (const [k, v] of Object.entries(r.headers)) if (v !== undefined) hs[k] = Array.isArray(v) ? v.join(", ") : v;
          const body = new Uint8Array(n);
          let o = 0;
          for (const c of chunks) {
            body.set(c, o);
            o += c.length;
          }
          resolve({ status: r.statusCode ?? 0, headers: hs, body, url: u.href });
        });
        r.on("error", fail);
        r.on("aborted", () => fail(new Error("snp03: payout answer aborted")));
      },
    );
    req.on("error", fail);
    req.end();
  });
}

/**
 * The payer's fetch of `url` over `request` (P3F7-2, P3F8-4): `https:` only, no user info, an IP-literal host only
 * when {@link publicAddr}; every hop within one deadline `timeoutMs` from the start and one answer within `maxBytes`;
 * a 301, 302, 303, 307 or 308 with a `Location` followed only to https, at most {@link MAX_PAYER_REDIRECTS} times.
 */
export async function fetchHops(url: string, opts: { readonly timeoutMs: number; readonly maxBytes?: number; readonly headers?: Readonly<Record<string, string>> }, request: RequestFn): Promise<PayerAnswer> {
  const maxBytes = opts.maxBytes ?? MAX_PAYER_ANSWER;
  const deadline = Date.now() + opts.timeoutMs;
  let u = new URL(url);
  if (u.protocol !== "https:") throw new PayerDialError("scheme", `a payer calls only https URLs: ${u.protocol}`);
  for (let followed = 0; ; followed++) {
    const host = bareHost(u);
    const ip = parseIpAddr(host);
    if (ip && !publicAddr(ip)) throw new PayerDialError("not-public", `${host}: a payer dials only public addresses`);
    if (u.username !== "" || u.password !== "") throw new PayerDialError("scheme", "a payer never sends user info");
    if (deadline - Date.now() <= 0) throw new PayerDialError("timeout", "payout fetch timed out");
    const answer = await hop(request, u, host, !ip, opts.headers ?? {}, deadline, maxBytes);
    const loc = answer.headers.location;
    if (!PAYER_REDIRECT_STATUSES.has(answer.status) || loc === undefined) return answer;
    const next = new URL(loc, u);
    if (!checkPayerRedirect(next, followed)) throw new PayerDialError("redirect", `a payer follows a redirect only to https, at most ${MAX_PAYER_REDIRECTS} times`);
    u = next;
  }
}
