// yeetd entrypoint for always-on host performance telemetry.
// Emits one content-free NDJSON record per interval to stdout.

import { BpfObject, HashMap, RingBuf } from "yeet:bpf";
import { PerfAggregator } from "./aggregator.js";

function parseArgs(args = {}) {
  let intervalMs = 10_000;
  let topN = 25;
  if (Array.isArray(args)) {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--interval-ms" && args[i + 1]) {
        const v = Number(args[++i]);
        if (Number.isFinite(v) && v >= 500) intervalMs = Math.trunc(v);
      } else if (args[i] === "--top" && args[i + 1]) {
        const v = Number(args[++i]);
        if (Number.isFinite(v) && v >= 1) topN = Math.trunc(v);
      }
    }
  } else if (args && typeof args === "object") {
    const rawInterval = args["interval-ms"] ?? args.interval_ms ?? args.intervalMs;
    if (rawInterval !== undefined) {
      const v = Number(rawInterval);
      if (Number.isFinite(v) && v >= 500) intervalMs = Math.trunc(v);
    }
    const rawTop = args.top;
    if (rawTop !== undefined) {
      const v = Number(rawTop);
      if (Number.isFinite(v) && v >= 1) topN = Math.trunc(v);
    }
  }
  return { intervalMs, topN };
}

function unwrapKey(rawKey) {
  if (rawKey && typeof rawKey === "object" && "value" in rawKey) {
    return rawKey.value;
  }
  return rawKey;
}

function unwrapVal(rawVal) {
  if (rawVal && typeof rawVal === "object" && "value" in rawVal) {
    return rawVal.value;
  }
  return rawVal;
}

async function main() {
  const { intervalMs, topN } = parseArgs(yeet.args || []);
  const agg = new PerfAggregator();

  const obj = new BpfObject({
    exe: "../bin/host_perf.bpf.o",
    base: import.meta.dirname,
  })
    .bind("perf_counts", { kind: "hash", btf_key: "perf_key" })
    .bind("stall_rb", { kind: "ringbuf", btf_struct: "perf_stall_event" });

  const control = await obj.start();
  const perfCounts = new HashMap(control, "perf_counts");

  let btrfsCounts = null;
  try {
    const btrfsObj = new BpfObject({
      exe: "../bin/btrfs_perf.bpf.o",
      base: import.meta.dirname,
    }).bind("perf_counts", { kind: "hash", btf_key: "perf_key" });
    const btrfsControl = await btrfsObj.start();
    btrfsCounts = new HashMap(btrfsControl, "perf_counts");
    console.error("[hurld] attached optional btrfs_perf.bpf.o");
  } catch (err) {
    console.error(
      `[hurld] optional btrfs_perf.bpf.o skipped: ${err?.message || err}`,
    );
  }

  await new RingBuf(control, "stall_rb").subscribe(
    (wrapper) => {
      try {
        const ev =
          (wrapper && (wrapper.perf_stall_event || wrapper.value)) || wrapper;
        if (!ev || ev.duration_ms === undefined) return;
        agg.addStall(ev.cgroup_id, ev.comm, ev.duration_ms);
      } catch (err) {
        console.error(`[hurld] stall_rb decode error: ${err?.message || err}`);
      }
    },
    (err) => {
      console.error(`[hurld] stall_rb stream error: ${err?.message || err}`);
    },
  );

  console.error(
    `[hurld] attached host_perf.bpf.o (interval=${intervalMs}ms, top=${topN})`,
  );

  async function drainIntoAgg(map) {
    const drained = await map.drainBatch();
    if (!Array.isArray(drained)) return;
    for (const item of drained) {
      const k = unwrapKey(Array.isArray(item) ? item[0] : item?.key);
      const v = unwrapVal(Array.isArray(item) ? item[1] : item?.value);
      if (k) {
        agg.addCounter(k.cgroup_id, k.op, k.comm, v);
      }
    }
  }

  let flushing = false;
  setInterval(async () => {
    if (flushing) return;
    flushing = true;
    try {
      await drainIntoAgg(perfCounts);
      if (btrfsCounts) {
        await drainIntoAgg(btrfsCounts);
      }
      const record = agg.flush(new Date().toISOString(), intervalMs, topN);
      console.log(JSON.stringify(record));
    } catch (err) {
      console.error(`[hurld] flush error: ${err?.message || err}`);
      if (agg.rows.size > 0) {
        agg.reset();
      }
    } finally {
      flushing = false;
    }
  }, intervalMs);
}

main().catch((err) => {
  console.error(`[hurld] fatal: ${err?.message || err}`);
  yeet.exit();
});
