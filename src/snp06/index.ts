/**
 * SNP-06 Mining Providers, over relays: a customer orders notes from a provider, the provider quotes the order in
 * msat, the customer pays it by zap (SNP-05 §Zaps), the provider mines it once its own wallet confirms the payment and
 * delivers the notes, and the customer checks every note. No message carries an invoice.
 *
 * The three rumors — the order (`kind:1724`), the quote (`kind:1725`) and the status (`kind:1731`) — with build,
 * parse and validate; the order's cost cap and the customer's quote check ({@link checkQuote}); the provider's pure
 * decision on one received order ({@link decide}) and its order book ({@link OrderBook}); the customer's view of one
 * order ({@link Customer}); and the delivery checks ({@link DeliveryLedger}). The rumors travel as NIP-59 gift wraps
 * to the recipient's `kind:10050` inbox relays: wrap and unwrap them with `snp08.wrap` / `snp08.unwrap`, which drop a
 * message whose seal author is not its rumor's. The provider's announcement (SNP-03 `kind:31724`) is read by
 * `snp03.parseProvider`; {@link termsOf} turns it into {@link Terms}.
 *
 * @module
 */
export * from "./order.js";
export * from "./quote.js";
export * from "./status.js";
export * from "./provider.js";
export * from "./customer.js";
export * from "./delivery.js";
export * from "./pay.js";
