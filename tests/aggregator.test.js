import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PerfAggregator, decodeComm, drainMapIntoAgg } from "../yeet/aggregator.js";

test("decodeComm strips trailing NULs from strings and byte arrays", () => {
  assert.equal(decodeComm("git\0\0\0"), "git");
  assert.equal(decodeComm([103, 105, 116, 0, 65]), "git");
});

test("PerfAggregator sums counters, tracks stalls, ranks hotspots, and resets on flush", () => {
  const agg = new PerfAggregator();
  agg.addCounter(101n, 1, "git\0", 5000); // unlink
  agg.addCounter(101n, 6, "git\0", 2000); // btrfs_wlock
  agg.addCounter(202n, 4, "stat", 300);   // exec
  agg.addStall(101n, "git", 120);
  agg.addStall(101n, "git", 340);

  const rec = agg.flush("2026-12-10T04:20:00Z", 10000, 10);
  assert.equal(rec.schema, "hurld/v1");
  assert.equal(rec.totals.unlink, 5000);
  assert.equal(rec.totals.btrfs_wlock, 2000);
  assert.equal(rec.totals.exec, 300);
  assert.equal(rec.totals.stalls_50ms, 2);
  assert.equal(rec.totals.max_stall_ms, 340);
  assert.equal(rec.hotspots[0].comm, "git");
  assert.equal(rec.hotspots[0].cgroup_id, "101");
  assert.equal(rec.hotspots[0].max_stall_ms, 340);

  const empty = agg.flush("2026-12-10T04:20:10Z", 10000, 10);
  assert.equal(empty.totals.unlink, 0);
  assert.equal(empty.totals.cpu_us, 0);
  assert.equal(empty.totals.ctx_switch, 0);
  assert.equal(empty.hotspots.length, 0);
});

test("PerfAggregator decodes cpu_us and ctx_switch and weights them in hotspotScore", () => {
  const agg = new PerfAggregator();
  // Pure VFS process: score = 1000
  agg.addCounter(101n, 1, "cleaner", 1000);
  // Pure CPU churn process: 20_000_000 us -> trunc(20_000_000 / 1000) = 20_000
  agg.addCounter(102n, 7, "rustc", 20_000_000);
  // Context-switch storm process: 500_000 switches -> trunc(500_000 / 10) = 50_000
  agg.addCounter(103n, 8, "spinner", 500_000);

  const rec = agg.flush("2026-12-10T04:21:00Z", 10000, 10);
  assert.equal(rec.totals.cpu_us, 20_000_000);
  assert.equal(rec.totals.ctx_switch, 500_000);
  assert.deepEqual(
    rec.hotspots.map((r) => r.comm),
    ["spinner", "rustc", "cleaner"],
  );
  assert.equal(rec.hotspots[0].ctx_switch, 500_000);
  assert.equal(rec.hotspots[0].cpu_us, 0);
  assert.equal(rec.hotspots[1].cpu_us, 20_000_000);
  assert.equal(rec.hotspots[1].ctx_switch, 0);
});

test("PerfAggregator caps tracked rows at maxRows and resets on flush", () => {
  const agg = new PerfAggregator({ maxRows: 2 });
  agg.addCounter(1n, 1, "a", 10);
  agg.addCounter(2n, 1, "b", 20);
  agg.addCounter(3n, 1, "c", 30);
  // Existing row still updates even at cap.
  agg.addCounter(1n, 1, "a", 5);
  agg.addStall(4n, "d", 100);

  assert.equal(agg.rows.size, 2);
  assert.equal(agg.droppedRows, 2);

  const rec = agg.flush("2026-12-10T04:22:00Z", 10000, 10);
  assert.equal(rec.totals.unlink, 35);
  assert.equal(rec.totals.stalls_50ms, 0);
  assert.equal(agg.rows.size, 0);
  assert.equal(agg.droppedRows, 0);
});

test("BPF sources avoid __builtin_memcpy and split optional btrfs kprobe", () => {
  const hostBpf = readFileSync(new URL("../bpf/host_perf.bpf.c", import.meta.url), "utf8");
  const btrfsBpf = readFileSync(new URL("../bpf/btrfs_perf.bpf.c", import.meta.url), "utf8");

  assert.equal(hostBpf.includes("__builtin_memcpy"), false);
  assert.equal(hostBpf.includes("btrfs_tree_lock_nested"), false);
  assert.equal(btrfsBpf.includes("__builtin_memcpy"), false);
  assert.equal(btrfsBpf.includes('SEC("kprobe/btrfs_tree_lock_nested")'), true);
});

test("drainMapIntoAgg drains multiple batches until empty and respects maxBatches", async () => {
  const batches = [
    [[{ value: { cgroup_id: 1n, op: 7, comm: "restic" } }, { value: 500 }]],
    [{ key: { cgroup_id: 1n, op: 8, comm: "restic" }, value: 42 }],
    [],
  ];
  let idx = 0;
  const map = { drainBatch: async () => batches[idx++] ?? [] };
  const agg = new PerfAggregator();
  const res = await drainMapIntoAgg(map, agg, { maxBatches: 5 });
  assert.deepEqual(res, { batches: 2, items: 2 });
  const rec = agg.flush("2026-12-29T20:12:25Z", 10000, 10);
  assert.equal(rec.totals.cpu_us, 500);
  assert.equal(rec.totals.ctx_switch, 42);

  // Respects maxBatches even if the map keeps returning entries.
  const infiniteMap = {
    drainBatch: async () => [[{ cgroup_id: 2n, op: 1, comm: "busy" }, 1]],
  };
  const agg2 = new PerfAggregator();
  const capped = await drainMapIntoAgg(infiniteMap, agg2, { maxBatches: 3 });
  assert.deepEqual(capped, { batches: 3, items: 3 });
  assert.equal(agg2.flush("2026-12-29T20:12:35Z", 10000, 10).totals.unlink, 3);
});

test("hotspotScore ranks a long D-state stall above high VFS noise", () => {
  const agg = new PerfAggregator();
  agg.addCounter(1n, 1, "noisy-rm", 10_000); // score 10_000
  agg.addStall(2n, "stalled", 2_000);        // score 5_000 + 20_000 = 25_000

  const rec = agg.flush("2026-12-29T21:00:00Z", 10000, 10);
  assert.equal(rec.hotspots[0].comm, "stalled");
});
