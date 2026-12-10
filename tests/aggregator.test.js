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
  assert.equal(empty.hotspots.length, 0);
});
