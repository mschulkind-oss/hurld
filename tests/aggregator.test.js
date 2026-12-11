import test from "node:test";
import assert from "node:assert/strict";
import { PerfAggregator, decodeComm } from "../yeet/aggregator.js";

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
