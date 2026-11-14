/**
 * SNP-06 §Checking a delivery: the four checks on a delivered note, and the customer's ledger of received notes
 * across orders and ordering keys.
 *
 * @module
 */
import { fromHex, isLowerHex, toHex } from "../bytes.js";
import { type Registry, type Verification, noteKey, parseZBit, target, verifyRecord } from "../snp01/index.js";
import { REGISTRY } from "../snp02/index.js";
import type { Order } from "./order.js";

/** The delivery check a note fails (SNP-06 §Checking a delivery), numbered as the spec's table. */
export type DeliveryCheck = 1 | 2 | 3 | 4;

/** What an order asks of its notes. */
export type OrderedNotes = Pick<Order, "g" | "z" | "identity" | "binding" | "count">;

/** One delivered note's outcome. */
export interface DeliveredNote {
  /** The record, lowercase hex. */
  readonly record: string;
  /** Passed every check and counted toward the order. */
  readonly counted: boolean;
  /** The check it failed, when it did. */
  readonly failed?: DeliveryCheck;
  /** Passed every check, but the order already had `count` counted notes. */
  readonly filled?: boolean;
  /** Its key `<algorithm>:<H>`, once it passed check 1. */
  readonly key?: string;
  readonly note: Verification;
}

/** The note keys a customer has received (delivery check 4), per credited identity. */
export interface ReceivedKeys {
  has(identity: string, key: string): boolean;
}

/**
 * Checks one delivered note against an order, in order: (1) record checks 1–5 give `ATTRIBUTED`; (2) its algorithm,
 * identity and binding equal the order's; (3) its Z-bit is at least the order's; (4) its key was not received
 * before. `key` is set once the note passed check 1: from then on the note counts as received, whether or not it
 * passes 2–4. It records nothing; {@link DeliveryLedger} does.
 */
export function checkDeliveredNote(
  order: OrderedNotes,
  record: string,
  received: ReceivedKeys,
  reg: Registry = REGISTRY,
): { failed?: DeliveryCheck; key?: string; note: Verification } {
  const note = isLowerHex(record) ? verifyRecord(fromHex(record), reg) : ({ verdict: "REJECT" } as Verification);
  if (note.verdict !== "ATTRIBUTED") return { failed: 1, note };
  const f = note.fields!;
  const key = noteKey(f.algorithm, note.hash!);
  if (f.algorithm !== order.g || toHex(f.identity) !== order.identity || toHex(f.binding) !== (order.binding ?? "")) return { failed: 2, key, note };
  const z = parseZBit(order.z);
  if (!z || target(f.zbit) > target(z)) return { failed: 3, key, note };
  if (received.has(toHex(f.identity), key)) return { failed: 4, key, note };
  return { key, note };
}

/**
 * A customer's delivery ledger: the note keys received, per identity across orders and ordering keys, and per order
 * the notes already checked and the ones counted. A note is received once it passes check 1 (`ATTRIBUTED`), whether
 * or not it then passes checks 2–4 or counts. A note listed again by a later status of the same order is the same
 * note, checked once; at most `count` passing notes count.
 */
export class DeliveryLedger implements ReceivedKeys {
  /** Received note keys, by identity. */
  private readonly received = new Map<string, Set<string>>();
  private readonly orders = new Map<string, { counted: string[]; checked: Map<string, DeliveredNote> }>();

  constructor(private readonly registry: Registry = REGISTRY) {}

  /** Whether a note of this identity with this key was received. */
  has(identity: string, key: string): boolean {
    return this.received.get(identity)?.has(key) ?? false;
  }

  /** Checks the notes one status of an order lists (record hex, in delivery order); returns each note's outcome. */
  receive(orderId: string, order: OrderedNotes, notes: readonly string[]): DeliveredNote[] {
    const o = this.orders.get(orderId) ?? { counted: [], checked: new Map<string, DeliveredNote>() };
    this.orders.set(orderId, o);
    return notes.map((record) => {
      const prior = o.checked.get(record);
      if (prior) return prior;
      const r = checkDeliveredNote(order, record, this, this.registry);
      if (r.key !== undefined) {
        const id = toHex(r.note.fields!.identity);
        const keys = this.received.get(id) ?? new Set<string>();
        keys.add(r.key);
        this.received.set(id, keys);
      }
      let out: DeliveredNote;
      if (r.failed) out = { record, counted: false, failed: r.failed, ...(r.key ? { key: r.key } : {}), note: r.note };
      else if (o.counted.length >= order.count) out = { record, counted: false, filled: true, key: r.key!, note: r.note };
      else {
        o.counted.push(r.key!);
        out = { record, counted: true, key: r.key!, note: r.note };
      }
      o.checked.set(record, out);
      return out;
    });
  }

  /** The keys counted toward an order so far, in the order they passed. */
  counted(orderId: string): readonly string[] {
    return this.orders.get(orderId)?.counted ?? [];
  }
}
