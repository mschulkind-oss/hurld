import test from "node:test";
import assert from "node:assert/strict";
import {
  DeepProbeAggregator,
  SCHEMA,
  formatHexPc,
  isKernelIp,
  normalizeSymbol,
  parseDeepProbeArgs,
  redactReport,
} from "../yeet/deep_probe_lib.js";

test("parseDeepProbeArgs parses defaults, argv arrays, and minimist objects", () => {
  const def = parseDeepProbeArgs({});
  assert.deepEqual(def, {
    cgroupPath: null,
    cgroupId: null,
    durationMs: 5000,
    freq: 499,
    top: 10,
    redactCgroups: false,
    debugSyms: false,
  });

  const fromArr = parseDeepProbeArgs([
    "--cgroup-path",
    "/sys/fs/cgroup/user.slice/jail-a.scope",
    "--cgroup-id",
    "9007199254740993",
    "--duration-ms",
    "2500",
    "--freq",
    "997",
    "--top",
    "5",
    "--redact-cgroups",
    "--debug-syms",
  ]);
  assert.deepEqual(fromArr, {
    cgroupPath: "/sys/fs/cgroup/user.slice/jail-a.scope",
    cgroupId: "9007199254740993",
    durationMs: 2500,
    freq: 997,
    top: 5,
    redactCgroups: true,
    debugSyms: true,
  });

  const fromObj = parseDeepProbeArgs({
    "cgroup-path": "/sys/fs/cgroup/system.slice",
    "cgroup-id": 42,
    "duration-ms": 1500,
    freq: 250,
    top: 3,
    "redact-cgroups": true,
    "debug-syms": true,
  });
  assert.deepEqual(fromObj, {
    cgroupPath: "/sys/fs/cgroup/system.slice",
    cgroupId: "42",
    durationMs: 1500,
    freq: 250,
    top: 3,
    redactCgroups: true,
    debugSyms: true,
  });

  // Invalid values fall back to defaults.
  const bad = parseDeepProbeArgs({
    "cgroup-id": "not-a-number",
    "duration-ms": 10,
    freq: -5,
    top: 0,
  });
  assert.equal(bad.cgroupId, null);
  assert.equal(bad.durationMs, 5000);
  assert.equal(bad.freq, 499);
  assert.equal(bad.top, 10);
});

test("DeepProbeAggregator folds kernel+user stacks, handles zero-PC fallback, and ignores empty samples", () => {
  const agg = new DeepProbeAggregator();
  const kPc = 0xffffffff81001234n;
  const uPc1 = 0x555555551000n;
  const uPc2 = 0x555555552000n;

  assert.equal(isKernelIp(kPc), true);
  assert.equal(isKernelIp(uPc1), false);
  assert.equal(formatHexPc(kPc), "0xffffffff81001234");

  // Kernel interrupted PC tops the user stack.
  agg.addSample({
    pc: kPc,
    pid: 100,
    cgroup_id: 500n,
    comm: "git\0\0",
    depth: 2,
    ips: [uPc1, uPc2, 0n],
  });
  agg.addSample({
    pc: kPc,
    pid: 100,
    cgroup_id: 500n,
    comm: [103, 105, 116, 0],
    depth: 2,
    ips: [uPc1, uPc2],
  });

  // User interrupted PC does not duplicate ips[0].
  agg.addSample({
    pc: uPc1,
    pid: 100,
    cgroup_id: 500n,
    comm: "git",
    depth: 2,
    ips: [uPc1, uPc2],
  });

  // Zero PC falls back to ips[0].
  agg.addSample({
    pc: 0n,
    pid: 100,
    cgroup_id: 500n,
    comm: "git",
    depth: 1,
    ips: [uPc2],
  });

  // Completely empty sample is discarded.
  agg.addSample({
    pc: 0n,
    pid: 100,
    cgroup_id: 500n,
    comm: "git",
    depth: 0,
    ips: [],
  });

  assert.equal(agg.totalSamples, 4);

  const stacks = agg.getTopStacks(10);
  assert.equal(stacks.length, 3);
  assert.deepEqual(stacks[0].frames, [kPc, uPc1, uPc2]);
  assert.equal(stacks[0].count, 2);
  assert.deepEqual(stacks[1].frames, [uPc1, uPc2]);
  assert.equal(stacks[1].count, 1);
  assert.deepEqual(stacks[2].frames, [uPc2]);
  assert.equal(stacks[2].count, 1);
});

test("DeepProbeAggregator ranks top-N leaves, symbolizes with hex fallback, and caps results", () => {
  const agg = new DeepProbeAggregator();
  const kLock = 0xffffffff82000100n;
  const uHot = 0x401000n;
  const uWarm = 0x402000n;
  const uCold = 0x403000n;

  for (let i = 0; i < 5; i++) {
    agg.addSample({ pc: kLock, pid: 10, cgroup_id: 111n, comm: "btrfs-worker", depth: 1, ips: [uHot] });
  }
  for (let i = 0; i < 3; i++) {
    agg.addSample({ pc: uHot, pid: 10, cgroup_id: 111n, comm: "btrfs-worker", depth: 1, ips: [uHot] });
  }
  for (let i = 0; i < 2; i++) {
    agg.addSample({ pc: uWarm, pid: 20, cgroup_id: 222n, comm: "node", depth: 1, ips: [uWarm] });
  }
  agg.addSample({ pc: uCold, pid: 30, cgroup_id: 333n, comm: "rg", depth: 1, ips: [uCold] });

  const { kernelIps, userIpsByPid } = agg.collectIpsToSymbolize(2);
  assert.deepEqual(kernelIps, [kLock]);
  assert.deepEqual(userIpsByPid.get(10), [uHot]);
  assert.equal(userIpsByPid.has(30), false);

  const kernelSymbols = new Map([
    [kLock, normalizeSymbol({ name: "btrfs_tree_lock_nested" }, kLock)],
  ]);
  const userSymbols = new Map([
    [
      10,
      new Map([
        [
          uHot,
          normalizeSymbol(
            { name: "_Z4workv", demangled: "work()", file: "/build/src/worker.cc", line: 42 },
            uHot,
          ),
        ],
      ]),
    ],
  ]);

  const report = agg.buildReport({
    ts: "2026-12-10T05:00:00.000Z",
    durationMs: 5000,
    freq: 499,
    topN: 3,
    cgroupPath: "/sys/fs/cgroup/user.slice",
    cgroupId: null,
    kernelSymbols,
    userSymbols,
  });

  assert.equal(report.schema, SCHEMA);
  assert.equal(report.redacted, false);
  assert.equal(report.total_samples, 11);
  assert.equal(report.top_leaves.length, 3);

  assert.equal(report.top_leaves[0].symbol, "btrfs_tree_lock_nested");
  assert.equal(report.top_leaves[0].kind, "kernel");
  assert.equal(report.top_leaves[0].samples, 5);
  assert.equal(report.top_leaves[0].pct, 45.45);

  assert.equal(report.top_leaves[1].symbol, "work()");
  assert.equal(report.top_leaves[1].kind, "user");
  assert.equal(report.top_leaves[1].src, "worker.cc:42");
  assert.equal(report.top_leaves[1].samples, 3);

  // Missing user symbol gracefully falls back to hex PC.
  assert.equal(report.top_leaves[2].symbol, "0x402000");
  assert.equal(report.top_leaves[2].pc, "0x402000");
  assert.equal(report.top_leaves[2].samples, 2);

  // ARM mapping symbol also falls back to hex PC.
  assert.equal(normalizeSymbol({ name: "$x.0" }, uCold).symbol, "0x403000");
});

test("redactReport replaces cgroup paths and cgroup IDs with consistent opaque ws-N buckets", () => {
  const agg = new DeepProbeAggregator();
  agg.addSample({ pc: 0x401000n, pid: 10, cgroup_id: 7001n, comm: "claude", depth: 1, ips: [0x401000n] });
  agg.addSample({ pc: 0x402000n, pid: 11, cgroup_id: 7001n, comm: "claude", depth: 1, ips: [0x402000n] });
  agg.addSample({ pc: 0x403000n, pid: 20, cgroup_id: 8002n, comm: "git", depth: 1, ips: [0x403000n] });

  const raw = agg.buildReport({
    ts: "2026-12-10T05:00:00.000Z",
    durationMs: 5000,
    freq: 499,
    topN: 10,
    cgroupPath: "/sys/fs/cgroup/container-secret-project.scope",
    cgroupId: "7001",
    redactCgroups: false,
  });

  const redacted = redactReport(raw);
  assert.equal(raw.redacted, false);
  assert.equal(raw.target.cgroup_path, "/sys/fs/cgroup/container-secret-project.scope");

  assert.equal(redacted.redacted, true);
  assert.equal(redacted.target.cgroup_path, "ws-1");
  assert.equal(redacted.target.cgroup_id, "ws-2");

  // Both rows from cgroup 7001 share the same opaque bucket as target.cgroup_id.
  assert.equal(redacted.top_leaves[0].cgroup_id, "ws-2");
  assert.equal(redacted.top_leaves[1].cgroup_id, "ws-2");
  // Distinct cgroup 8002 gets a distinct opaque bucket.
  assert.equal(redacted.top_leaves[2].cgroup_id, "ws-3");
  assert.equal(redacted.top_stacks[0].cgroup_id, "ws-2");

  const serialized = JSON.stringify(redacted);
  assert.equal(serialized.includes("secret-project"), false);
  assert.equal(serialized.includes("7001"), false);
  assert.equal(serialized.includes("8002"), false);
});

test("DeepProbeAggregator bounds leaves, stacks, and symbolize PID count", () => {
  const agg = new DeepProbeAggregator({ maxLeaves: 2, maxStacks: 2 });
  agg.addSample({ pc: 0x401000n, pid: 10, cgroup_id: 1n, comm: "a", depth: 1, ips: [0x401000n] });
  agg.addSample({ pc: 0x402000n, pid: 20, cgroup_id: 1n, comm: "b", depth: 1, ips: [0x402000n] });
  agg.addSample({ pc: 0x403000n, pid: 30, cgroup_id: 1n, comm: "c", depth: 1, ips: [0x403000n] });
  // Existing entries still increment.
  agg.addSample({ pc: 0x401000n, pid: 10, cgroup_id: 1n, comm: "a", depth: 1, ips: [0x401000n] });

  assert.equal(agg.leafCounts.size, 2);
  assert.equal(agg.stackCounts.size, 2);
  assert.equal(agg.droppedLeaves, 1);
  assert.equal(agg.droppedStacks, 1);
  assert.equal(agg.getTopLeaves(5)[0].count, 2);

  const { userIpsByPid } = agg.collectIpsToSymbolize(5, 1);
  assert.equal(userIpsByPid.size, 1);
  assert.equal(userIpsByPid.has(10), true);
});
