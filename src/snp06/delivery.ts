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

/** A store of received note keys a {@link DeliveryLedger} records into (delivery check 4), per credited identity. */
export interface ReceivedStore extends ReceivedKeys {
  add(identity: string, key: string): void;
}

/** An in-memory {@link ReceivedStore}, the default. */
export class MemoryReceived implements ReceivedStore {
  private readonly keys = new Map<string, Set<string>>();
  has(identity: string, key: string): boolean {
    return this.keys.get(identity)?.has(key) ?? false;
  }
  add(identity: string, key: string): void {
    const k = this.keys.get(identity) ?? new Set<string>();
    k.add(key);
    this.keys.set(identity, k);
  }
}

/** A checked note's outcome as a store keeps it: counted, the delivery check it failed, or `filled` (passed, past `count`). */
export type CheckResult = "counted" | "filled" | DeliveryCheck;

/** One note an order's checks met, in the order they met it. */
export interface CheckedNote {
  /** The record, lowercase hex. */
  readonly record: string;
  readonly result: CheckResult;
}

/** The notes each order's checks met: what a {@link DeliveryLedger} needs to resume an order. */
export interface CheckedStore {
  /** The notes checked for an order, in check order; empty when none. */
  checked(orderId: string): readonly CheckedNote[];
  /** Records one more note checked for an order. */
  addChecked(orderId: string, note: CheckedNote): void;
}

/** An in-memory {@link CheckedStore}, the default. */
export class MemoryChecked implements CheckedStore {
  private readonly orders = new Map<string, CheckedNote[]>();
  checked(orderId: string): readonly CheckedNote[] {
    return [...(this.orders.get(orderId) ?? [])];
  }
  addChecked(orderId: string, note: CheckedNote): void {
    const o = this.orders.get(orderId) ?? [];
    o.push({ ...note });
    this.orders.set(orderId, o);
  }
}

/** Where a {@link DeliveryLedger} keeps its state; each absent store is a fresh memory one. */
export interface DeliveryStores {
  /** The received note keys, shared across orders and ordering keys. */
  readonly received?: ReceivedStore;
  /** The notes checked per order. */
  readonly checked?: CheckedStore;
}

/**
 * A customer's delivery ledger: the note keys received, per identity across orders and ordering keys, and per order
 * the notes already checked and the ones counted. A note is received once it passes check 1 (`ATTRIBUTED`), whether
 * or not it then passes checks 2–4 or counts. A note listed again by a later status of the same order is the same
 * note, checked once; at most `count` passing notes count. Its state lives in its stores, so a new ledger over the
 * same stores resumes where the old one stopped.
 */
export class DeliveryLedger implements ReceivedKeys {
  private readonly received: ReceivedStore;
  private readonly checkedStore: CheckedStore;
  private readonly orders = new Map<string, { counted: string[]; checked: Map<string, DeliveredNote> }>();

  constructor(
    private readonly registry: Registry = REGISTRY,
    stores: DeliveryStores = {},
  ) {
    this.received = stores.received ?? new MemoryReceived();
    this.checkedStore = stores.checked ?? new MemoryChecked();
  }

  /** Whether a note of this identity with this key was received. */
  has(identity: string, key: string): boolean {
    return this.received.has(identity, key);
  }

  /** The order's checked notes, rebuilt from the store the first time (each record verified again for its outcome). */
  private order(orderId: string): { counted: string[]; checked: Map<string, DeliveredNote> } {
    let o = this.orders.get(orderId);
    if (o) return o;
    o = { counted: [], checked: new Map<string, DeliveredNote>() };
    for (const c of this.checkedStore.checked(orderId)) {
      const note = isLowerHex(c.record) ? verifyRecord(fromHex(c.record), this.registry) : ({ verdict: "REJECT" } as Verification);
      const key = note.verdict === "ATTRIBUTED" ? noteKey(note.fields!.algorithm, note.hash!) : undefined;
      const k = key === undefined ? {} : { key };
      const d: DeliveredNote =
        c.result === "counted"
          ? { record: c.record, counted: true, ...k, note }
          : c.result === "filled"
            ? { record: c.record, counted: false, filled: true, ...k, note }
            : { record: c.record, counted: false, failed: c.result, ...k, note };
      if (d.counted) o.counted.push(key!);
      o.checked.set(c.record, d);
    }
    this.orders.set(orderId, o);
    return o;
  }

  /** Checks the notes one status of an order lists (record hex, in delivery order); returns each note's outcome. */
  receive(orderId: string, order: OrderedNotes, notes: readonly string[]): DeliveredNote[] {
    const o = this.order(orderId);
    return notes.map((record) => {
      const prior = o.checked.get(record);
      if (prior) return prior;
      const r = checkDeliveredNote(order, record, this, this.registry);
      if (r.key !== undefined) this.received.add(toHex(r.note.fields!.identity), r.key);
      let out: DeliveredNote;
      if (r.failed) out = { record, counted: false, failed: r.failed, ...(r.key ? { key: r.key } : {}), note: r.note };
      else if (o.counted.length >= order.count) out = { record, counted: false, filled: true, key: r.key!, note: r.note };
      else {
        o.counted.push(r.key!);
        out = { record, counted: true, key: r.key!, note: r.note };
      }
      o.checked.set(record, out);
      this.checkedStore.addChecked(orderId, { record, result: out.counted ? "counted" : out.filled ? "filled" : out.failed! });
      return out;
    });
  }

  /** The keys counted toward an order so far, in the order they passed. */
  counted(orderId: string): readonly string[] {
    return this.order(orderId).counted;
  }
}
