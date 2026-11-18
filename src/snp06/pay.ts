/**
 * SNP-06 §Paying: where a customer pays a provider's quote ({@link whereToPay}) and the zap request that pays it
 * ({@link orderZap}).
 *
 * @module
 */
import type { NostrEvent } from "../nostr.js";
import { type Pay, type ProviderAnnouncement, lightningDestination, providerZap } from "../snp03/index.js";
import { type ZapRequest, zapRelays } from "../snp05/zap.js";
import type { Quote } from "./quote.js";

/** Where a customer pays a quote: the Lightning address the provider's key signed, the relays its zap receipts go to, the payee key the zap request names. */
export interface PayTo {
  readonly payee: string;
  readonly address: string;
  readonly relays: readonly string[];
  /** The event id of the announcement naming the address: the provider announcement version, or its lightning Pay announcement. */
  readonly announcement: string;
}

/**
 * Where to pay a quote for an order relying on announcement version `ann` (SNP-06 §Pricing, §Paying): the first
 * payment entry of `ann` whose case the customer knows (v1: zap), its receipts to that entry's relays; with none, the
 * first lightning destination of `pay` — the provider key's own `kind:31726` (its `d` lightning, the only one
 * `parsePay` reads, P3F13-3), any other key's ignored — its receipts to that announcement's relays. `undefined` when the provider names nowhere to pay it: it can take only
 * orders with nothing due.
 */
export function whereToPay(ann: ProviderAnnouncement, pay?: Pay & { readonly event: NostrEvent }): PayTo | undefined {
  const z = providerZap(ann);
  if (z) return { payee: ann.event.pubkey, address: z.address!, relays: [...(z.relays ?? [])], announcement: ann.event.id };
  if (pay && pay.event.pubkey === ann.event.pubkey) {
    const d = lightningDestination(pay);
    if (d) return { payee: ann.event.pubkey, address: d.destination, relays: [...pay.relays], announcement: pay.event.id };
  }
  return undefined;
}

/**
 * The zap request that pays quote `q` at `to` (SNP-06 §Paying, step 2): p the provider, the quote's amount, relays the
 * payee's then at most 8 of the payer's own, and exactly one `["e", <order id>]`. Any key may sign it
 * (`snp05.zapRequestTemplate`). `undefined` when the relay lists are out of bounds or empty.
 */
export function orderZap(q: Quote, to: PayTo, payerRelays: readonly string[], createdAt: number): ZapRequest | undefined {
  const relays = zapRelays(to.relays, payerRelays);
  if (!relays || relays.length === 0) return undefined;
  return { payee: to.payee, amountMsat: q.amountMsat, relays, tags: [["e", q.order]], content: "", createdAt };
}
