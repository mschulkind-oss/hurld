// Pure, testable interval aggregator for hurld.

export const OP_NAMES = {
  1: "unlink",
  2: "rename",
  3: "create",
  4: "exec",
  5: "fsync",
  6: "btrfs_wlock",
  7: "cpu_us",
  8: "ctx_switch",
};

export function decodeComm(raw) {
  if (typeof raw === "string") {
    const nul = raw.indexOf("\0");
    return nul >= 0 ? raw.slice(0, nul) : raw;
  }
  if (Array.isArray(raw) || ArrayBuffer.isView(raw)) {
    const bytes = [];
    for (let i = 0; i < raw.length; i++) {
      const b = raw[i];
      if (b === 0) break;
      bytes.push(b);
    }
    return String.fromCharCode(...bytes);
  }
  return String(raw ?? "");
}

export function normalizeCgroupId(raw) {
  if (typeof raw === "bigint") return raw.toString();
  if (typeof raw === "number") return Math.trunc(raw).toString();
  return String(raw ?? "0");
}

function emptyRow(cgroupId, comm) {
  return {
    cgroup_id: cgroupId,
    comm,
    unlink: 0,
    rename: 0,
    create: 0,
    exec: 0,
    fsync: 0,
    btrfs_wlock: 0,
    cpu_us: 0,
    ctx_switch: 0,
    stalls_50ms: 0,
    stall_total_ms: 0,
    max_stall_ms: 0,
  };
}

function hotspotScore(r) {
  return (
    r.stalls_50ms * 5000 +
    r.max_stall_ms * 10 +
    r.btrfs_wlock * 2 +
    r.unlink +
    r.rename * 5 +
    r.create +
    r.exec * 20 +
    r.fsync * 10 +
    Math.trunc(r.cpu_us / 1000) +
    Math.trunc(r.ctx_switch / 10)
  );
}

export const DEFAULT_MAX_ROWS = 16_384;
export const DEFAULT_MAX_DRAIN_BATCHES = 16;

function unwrapBatchField(raw) {
  if (raw && typeof raw === "object" && "value" in raw) {
    return raw.value;
  }
  return raw;
}

/**
 * Drain a yeet:bpf HashMap in a bounded loop until drainBatch() returns empty
 * so partial batches never leave stale entries accumulating across ticks.
 */
export async function drainMapIntoAgg(
  map,
  agg,
  { maxBatches = DEFAULT_MAX_DRAIN_BATCHES } = {},
) {
  let batches = 0;
  let items = 0;
  for (let i = 0; i < maxBatches; i++) {
    const drained = await map.drainBatch();
    if (!Array.isArray(drained) || drained.length === 0) break;
    batches += 1;
    items += drained.length;
    for (const item of drained) {
      const k = unwrapBatchField(Array.isArray(item) ? item[0] : item?.key);
      const v = unwrapBatchField(Array.isArray(item) ? item[1] : item?.value);
      if (k) {
        agg.addCounter(k.cgroup_id, k.op, k.comm, v);
      }
    }
  }
  return { batches, items };
}

export class PerfAggregator {
  constructor({ maxRows = DEFAULT_MAX_ROWS } = {}) {
    this.rows = new Map();
    this.maxRows = maxRows;
    this.droppedRows = 0;
  }

  _getRow(cgroupId, comm) {
    const cg = normalizeCgroupId(cgroupId);
    const c = decodeComm(comm) || "?";
    const key = `${cg}\0${c}`;
    let row = this.rows.get(key);
    if (!row) {
      if (this.rows.size >= this.maxRows) {
        this.droppedRows += 1;
        return null;
      }
      row = emptyRow(cg, c);
      this.rows.set(key, row);
    }
    return row;
  }

  addCounter(cgroupId, op, comm, count) {
    const field = OP_NAMES[Number(op)];
    if (!field) return;
    const n = Number(count);
    if (!Number.isFinite(n) || n <= 0) return;
    const row = this._getRow(cgroupId, comm);
    if (row) row[field] += n;
  }

  addStall(cgroupId, comm, durationMs) {
    const ms = Number(durationMs);
    if (!Number.isFinite(ms) || ms <= 0) return;
    const row = this._getRow(cgroupId, comm);
    if (!row) return;
    row.stalls_50ms += 1;
    row.stall_total_ms += ms;
    if (ms > row.max_stall_ms) row.max_stall_ms = ms;
  }

  reset() {
    this.rows.clear();
    this.droppedRows = 0;
  }

  flush(tsIso, intervalMs, topN = 25) {
    const totals = {
      unlink: 0,
      rename: 0,
      create: 0,
      exec: 0,
      fsync: 0,
      btrfs_wlock: 0,
      cpu_us: 0,
      ctx_switch: 0,
      stalls_50ms: 0,
      max_stall_ms: 0,
    };

    const all = [];
    for (const row of this.rows.values()) {
      totals.unlink += row.unlink;
      totals.rename += row.rename;
      totals.create += row.create;
      totals.exec += row.exec;
      totals.fsync += row.fsync;
      totals.btrfs_wlock += row.btrfs_wlock;
      totals.cpu_us += row.cpu_us;
      totals.ctx_switch += row.ctx_switch;
      totals.stalls_50ms += row.stalls_50ms;
      if (row.max_stall_ms > totals.max_stall_ms) {
        totals.max_stall_ms = row.max_stall_ms;
      }
      all.push(row);
    }

    all.sort((a, b) => hotspotScore(b) - hotspotScore(a));
    this.reset();

    return {
      schema: "hurld/v1",
      ts: tsIso,
      interval_ms: intervalMs,
      totals,
      hotspots: all.slice(0, topN),
    };
  }
}
