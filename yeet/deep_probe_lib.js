// Pure, testable sample folding, top-N ranking, symbol formatting, and redaction
// helpers for Stage 2 on-alarm deep probing in hurld.

import { decodeComm, normalizeCgroupId } from "./aggregator.js";

export const SCHEMA = "hurld-deep-probe/v1";
export const KERNEL_BIT = 1n << 63n;
export const MAX_USER_FRAMES = 32;

const ARM_MAPPING_SYM_RE = /^\$[axtd](\.|$)/;

export function toBigInt(raw) {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) return 0n;
    return BigInt(Math.trunc(raw));
  }
  if (typeof raw === "string") {
    const s = raw.trim();
    if (!s) return 0n;
    try {
      const v = BigInt(s);
      return v >= 0n ? v : 0n;
    } catch {
      return 0n;
    }
  }
  return 0n;
}

export function isKernelIp(ip) {
  return (toBigInt(ip) & KERNEL_BIT) !== 0n;
}

export function formatHexPc(ip) {
  return `0x${toBigInt(ip).toString(16)}`;
}

function parsePositiveInt(raw, fallback, min = 1) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.trunc(n);
}

function parseCgroupId(raw) {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw === "bigint") return raw > 0n ? raw.toString() : null;
  if (typeof raw === "number") {
    return Number.isFinite(raw) && raw > 0 ? Math.trunc(raw).toString() : null;
  }
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) return null;
  const v = BigInt(s);
  return v > 0n ? v.toString() : null;
}

export function parseDeepProbeArgs(args = {}) {
  let cgroupPath = null;
  let cgroupId = null;
  let durationMs = 5000;
  let freq = 499;
  let top = 10;
  let redactCgroups = false;
  let debugSyms = false;

  if (Array.isArray(args)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "--cgroup-path" && args[i + 1]) {
        cgroupPath = String(args[++i]);
      } else if (a === "--cgroup-id" && args[i + 1]) {
        cgroupId = parseCgroupId(args[++i]);
      } else if (a === "--duration-ms" && args[i + 1]) {
        durationMs = parsePositiveInt(args[++i], durationMs, 100);
      } else if (a === "--freq" && args[i + 1]) {
        freq = parsePositiveInt(args[++i], freq, 1);
      } else if (a === "--top" && args[i + 1]) {
        top = parsePositiveInt(args[++i], top, 1);
      } else if (a === "--redact-cgroups") {
        redactCgroups = true;
      } else if (a === "--debug-syms") {
        debugSyms = true;
      }
    }
  } else if (args && typeof args === "object") {
    const rawPath = args["cgroup-path"] ?? args.cgroup_path ?? args.cgroupPath;
    if (typeof rawPath === "string" && rawPath.trim()) {
      cgroupPath = rawPath.trim();
    }
    const rawId = args["cgroup-id"] ?? args.cgroup_id ?? args.cgroupId;
    cgroupId = parseCgroupId(rawId);

    const rawDur = args["duration-ms"] ?? args.duration_ms ?? args.durationMs;
    durationMs = parsePositiveInt(rawDur, durationMs, 100);

    const rawFreq = args.freq ?? args["freq-hz"] ?? args.freqHz;
    freq = parsePositiveInt(rawFreq, freq, 1);

    const rawTop = args.top;
    top = parsePositiveInt(rawTop, top, 1);

    const rawRedact =
      args["redact-cgroups"] ?? args.redact_cgroups ?? args.redactCgroups;
    redactCgroups = Boolean(rawRedact);

    const rawDebug =
      args["debug-syms"] ?? args.debug_syms ?? args.debugSyms;
    debugSyms = Boolean(rawDebug);
  }

  return {
    cgroupPath,
    cgroupId,
    durationMs,
    freq,
    top,
    redactCgroups,
    debugSyms,
  };
}

export function normalizeSymbol(frame, ip) {
  let f = frame;
  if (f && typeof f.name === "string" && ARM_MAPPING_SYM_RE.test(f.name)) {
    f = null;
  }
  if (f && (f.demangled || f.name)) {
    let src = null;
    if (typeof f.file === "string" && f.file) {
      const base = f.file.slice(f.file.lastIndexOf("/") + 1);
      src = f.line ? `${base}:${f.line}` : base;
    }
    return {
      symbol: String(f.demangled || f.name),
      src,
      resolved: true,
    };
  }
  return {
    symbol: formatHexPc(ip),
    src: null,
    resolved: false,
  };
}

function redactBucket(value, buckets) {
  if (value === null || value === undefined || value === "") return value;
  const key = String(value);
  if (key === "host" || key === "all-jails") return key;
  let label = buckets.get(key);
  if (!label) {
    label = `ws-${buckets.size + 1}`;
    buckets.set(key, label);
  }
  return label;
}

export function redactReport(report, buckets = new Map()) {
  const target = {
    cgroup_path: report.target?.cgroup_path
      ? redactBucket(report.target.cgroup_path, buckets)
      : null,
    cgroup_id: report.target?.cgroup_id
      ? redactBucket(`cg:${report.target.cgroup_id}`, buckets)
      : null,
  };

  const mapRow = (row) => ({
    ...row,
    cgroup_id: redactBucket(`cg:${row.cgroup_id}`, buckets),
  });

  return {
    ...report,
    redacted: true,
    target,
    top_leaves: (report.top_leaves || []).map(mapRow),
    top_stacks: (report.top_stacks || []).map(mapRow),
  };
}

function roundPct(count, total) {
  if (!total) return 0;
  return Math.round((count * 10000) / total) / 100;
}

export const DEFAULT_MAX_LEAVES = 16_384;
export const DEFAULT_MAX_STACKS = 16_384;
export const DEFAULT_MAX_SYMBOLIZE_PIDS = 16;

export class DeepProbeAggregator {
  constructor({
    maxLeaves = DEFAULT_MAX_LEAVES,
    maxStacks = DEFAULT_MAX_STACKS,
  } = {}) {
    this.totalSamples = 0;
    this.leafCounts = new Map();
    this.stackCounts = new Map();
    this.maxLeaves = maxLeaves;
    this.maxStacks = maxStacks;
    this.droppedLeaves = 0;
    this.droppedStacks = 0;
  }

  addSample(sample) {
    if (!sample || typeof sample !== "object") return;

    const rawDepth = Number(sample.depth ?? 0);
    const depth = Number.isFinite(rawDepth)
      ? Math.max(0, Math.min(MAX_USER_FRAMES, Math.trunc(rawDepth)))
      : 0;
    const ips = sample.ips || [];

    let pc = toBigInt(sample.pc);
    if (pc === 0n && depth > 0 && ips.length > 0) {
      pc = toBigInt(ips[0]);
    }
    if (pc === 0n) return;

    const pid = Number.isFinite(Number(sample.pid))
      ? Math.trunc(Number(sample.pid))
      : 0;
    const cgroupId = normalizeCgroupId(sample.cgroup_id ?? 0);
    const comm = decodeComm(sample.comm) || "?";
    const kernel = isKernelIp(pc);

    this.totalSamples += 1;

    const leafKey = `${pid}\0${pc.toString(16)}`;
    let leaf = this.leafCounts.get(leafKey);
    if (!leaf) {
      if (this.leafCounts.size < this.maxLeaves) {
        leaf = {
          pc,
          pid,
          comm,
          cgroup_id: cgroupId,
          isKernel: kernel,
          count: 0,
        };
        this.leafCounts.set(leafKey, leaf);
      } else {
        this.droppedLeaves += 1;
      }
    }
    if (leaf) leaf.count += 1;

    const frames = [];
    if (kernel) {
      frames.push(pc);
    }
    for (let i = 0; i < depth && i < ips.length; i++) {
      const f = toBigInt(ips[i]);
      if (f === 0n) break;
      frames.push(f);
    }
    if (frames.length === 0) {
      frames.push(pc);
    }

    const stackKey = `${pid}\0${frames.map((f) => f.toString(16)).join(",")}`;
    let stack = this.stackCounts.get(stackKey);
    if (!stack) {
      if (this.stackCounts.size < this.maxStacks) {
        stack = {
          frames,
          pid,
          comm,
          cgroup_id: cgroupId,
          count: 0,
        };
        this.stackCounts.set(stackKey, stack);
      } else {
        this.droppedStacks += 1;
      }
    }
    if (stack) stack.count += 1;
  }

  getTopLeaves(topN = 10) {
    const all = Array.from(this.leafCounts.values());
    all.sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      if (a.pc !== b.pc) return a.pc < b.pc ? -1 : 1;
      return a.pid - b.pid;
    });
    return all.slice(0, topN);
  }

  getTopStacks(topN = 10) {
    const all = Array.from(this.stackCounts.values());
    all.sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      if (a.pid !== b.pid) return a.pid - b.pid;
      return b.frames.length - a.frames.length;
    });
    return all.slice(0, topN);
  }

  collectIpsToSymbolize(topN = 10, maxPids = DEFAULT_MAX_SYMBOLIZE_PIDS) {
    const kernelSet = new Set();
    const userByPid = new Map();

    const addIp = (pid, ip) => {
      if (isKernelIp(ip)) {
        kernelSet.add(ip);
      } else if (pid > 0) {
        let s = userByPid.get(pid);
        if (!s) {
          if (userByPid.size >= maxPids) return;
          s = new Set();
          userByPid.set(pid, s);
        }
        s.add(ip);
      }
    };

    for (const leaf of this.getTopLeaves(topN)) {
      addIp(leaf.pid, leaf.pc);
    }
    for (const stack of this.getTopStacks(topN)) {
      for (const ip of stack.frames) {
        addIp(stack.pid, ip);
      }
    }

    const userMap = new Map();
    for (const [pid, set] of userByPid.entries()) {
      userMap.set(pid, Array.from(set));
    }

    return {
      kernelIps: Array.from(kernelSet),
      userIpsByPid: userMap,
    };
  }

  buildReport({
    ts,
    durationMs,
    freq,
    topN = 10,
    cgroupPath = null,
    cgroupId = null,
    kernelSymbols = new Map(),
    userSymbols = new Map(),
    redactCgroups = false,
  }) {
    const resolveIp = (pid, ip) => {
      if (isKernelIp(ip)) {
        return kernelSymbols.get(ip) || normalizeSymbol(null, ip);
      }
      const pidMap = userSymbols.get(pid);
      return (pidMap && pidMap.get(ip)) || normalizeSymbol(null, ip);
    };

    const topLeaves = this.getTopLeaves(topN).map((leaf) => {
      const sym = resolveIp(leaf.pid, leaf.pc);
      return {
        symbol: sym.symbol,
        pc: formatHexPc(leaf.pc),
        kind: leaf.isKernel ? "kernel" : "user",
        pid: leaf.pid,
        comm: leaf.comm,
        cgroup_id: leaf.cgroup_id,
        samples: leaf.count,
        pct: roundPct(leaf.count, this.totalSamples),
        src: sym.src,
      };
    });

    const topStacks = this.getTopStacks(topN).map((stack) => ({
      frames: stack.frames.map((ip) => resolveIp(stack.pid, ip).symbol),
      pid: stack.pid,
      comm: stack.comm,
      cgroup_id: stack.cgroup_id,
      samples: stack.count,
      pct: roundPct(stack.count, this.totalSamples),
    }));

    const report = {
      schema: SCHEMA,
      ts,
      duration_ms: durationMs,
      freq_hz: freq,
      redacted: false,
      target: {
        cgroup_path: cgroupPath,
        cgroup_id: cgroupId,
      },
      total_samples: this.totalSamples,
      top_leaves: topLeaves,
      top_stacks: topStacks,
    };

    return redactCgroups ? redactReport(report) : report;
  }
}
