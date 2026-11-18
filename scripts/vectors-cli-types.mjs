// types.json (sharenote.types.v1, SNP-03 §Shared types) and descriptors.json for the parity CLI: every input computed
// against this SDK's built-in registry, never echoing an expectation (go-sharenote scripts/parity/README.md).
import { bytes, descriptors, types } from "../dist/index.js";

const { fromHex, toHex } = bytes;

/** The error class of a refusal (types.json's `error`); an error outside the list fails the run. */
function cls(f) {
  try {
    return { v: f(), error: null };
  } catch (e) {
    const code = types.errorCode(e);
    if (code === "") throw e;
    return { v: undefined, error: code };
  }
}

const amount = (a) => types.parseAmount(a);
const amountOut = (a) => (a === undefined ? null : a.toMessage());

/** types.json: per section, in input order; `registry` the SDK's own records, whatever the file holds. */
export function typesFile(v) {
  const reg = types.defaultChainRegistry();
  const lookup = (id) => {
    const c = reg.lookup(id);
    if (!c) throw new Error(`chain ${JSON.stringify(id)} not in the registry`);
    return c;
  };
  const out = {};
  out.chain_ids = v.chain_ids.map((c) => ({ id: c.id, valid: cls(() => types.parseChainId(c.id)).error === null }));
  out.addresses = v.addresses.map((c) => {
    const r = cls(() => types.parseAddress(lookup(c.chain), c.address));
    return { chain: c.chain, address: c.address, script: r.error === null ? toHex(r.v) : null, error: r.error };
  });
  out.payout_scripts = v.payout_scripts.map((c) => {
    const ch = lookup(c.chain);
    const raw = fromHex(c.script);
    const r = cls(() => types.checkPayoutScript(ch, raw));
    return { chain: c.chain, script: c.script, address: r.error === null ? types.addressOf(ch, raw) : null, error: r.error };
  });
  out.amounts = v.amounts.map((c) => ({ error: cls(() => amount(c.amount)).error }));
  out.amount_ops = v.amount_ops.map((c) => {
    const a = amount(c.a);
    const b = () => {
      if (!c.b) throw new Error(`amount_ops ${c.op}: no b`);
      return amount(c.b);
    };
    let res, rem;
    let cmp = null;
    const r = cls(() => {
      switch (c.op) {
        case "add":
          res = a.add(b());
          break;
        case "sub":
          res = a.sub(b());
          break;
        case "cmp":
          cmp = a.cmp(b());
          break;
        case "to_chain_msat":
          res = a.toChainMsat();
          break;
        case "floor_sat":
          ({ sat: res, remainder: rem } = a.floorSat());
          break;
        default:
          throw new Error(`amount_ops: unknown op ${JSON.stringify(c.op)}`);
      }
    });
    if (r.error !== null) return { op: c.op, result: null, remainder: null, cmp: null, error: r.error };
    return { op: c.op, result: amountOut(res), remainder: amountOut(rem), cmp, error: null };
  });
  out.groups = v.groups.map((c) => {
    const r = cls(() => types.checkGroup(reg, c.parent, c.aux ?? [], c.gates ?? []));
    return r.error === null ? { aux_height: r.v.auxHeight, version_mask: r.v.versionMask, error: null } : { aux_height: null, version_mask: null, error: r.error };
  });
  out.registry = types.registryRecords(reg);
  return out;
}

/** descriptors.json: the SDK's own descriptors of the shared protos, whatever the file holds. */
export function descriptorsFile() {
  return { files: descriptors() };
}
