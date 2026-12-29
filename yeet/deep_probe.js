// Stage 2 on-alarm headless cgroup-scoped perf_event CPU stack sampler.
// Usage (via yeet):
//   yeet run -T yeet/deep_probe.js -- --cgroup-path /sys/fs/cgroup/... --duration-ms 5000 --freq 499 --top 10
//   yeet run -T yeet/deep_probe.js -- --cgroup-id 12345 --duration-ms 5000 --freq 499 --top 10
//
// Emits one JSON object (schema: "hurld-deep-probe/v1") to stdout and exits.

import { BpfObject, DataSec, RingBuf } from "yeet:bpf";
import { Inspector } from "yeet:sym";
import { normalizeCgroupId } from "./aggregator.js";
import {
  DeepProbeAggregator,
  normalizeSymbol,
  parseDeepProbeArgs,
} from "./deep_probe_lib.js";

const BSS_SECTION_NAME = "deep_pro.bss";
const DEFAULT_CGROUP_ROOT = "/sys/fs/cgroup";

async function symbolizeAll(kernelIps, userIpsByPid, debugSyms = false) {
  const kernelSymbols = new Map();
  const userSymbols = new Map();

  if (kernelIps.length > 0) {
    let kInsp = null;
    try {
      kInsp = await Inspector.kernel();
      const frames = await kInsp.symbolizeMany(kernelIps);
      for (let i = 0; i < kernelIps.length; i++) {
        kernelSymbols.set(kernelIps[i], normalizeSymbol(frames?.[i], kernelIps[i]));
      }
    } catch (err) {
      console.error(
        `[yeet-deep-probe] kernel symbolize fallback to hex PCs: ${err?.message || err}`,
      );
      for (const ip of kernelIps) {
        kernelSymbols.set(ip, normalizeSymbol(null, ip));
      }
    } finally {
      if (kInsp) await kInsp.close().catch(() => {});
    }
  }

  for (const [pid, ips] of userIpsByPid.entries()) {
    const pidMap = new Map();
    userSymbols.set(pid, pidMap);
    if (!ips.length) continue;

    let uInsp = null;
    try {
      uInsp = await Inspector.process(pid, { debugSyms });
      const frames = await uInsp.symbolizeMany(ips);
      for (let i = 0; i < ips.length; i++) {
        pidMap.set(ips[i], normalizeSymbol(frames?.[i], ips[i]));
      }
    } catch {
      // Process may have exited or lack debug symbols; fall back to hex PCs.
      for (const ip of ips) {
        pidMap.set(ip, normalizeSymbol(null, ip));
      }
    } finally {
      if (uInsp) await uInsp.close().catch(() => {});
    }
  }

  return { kernelSymbols, userSymbols };
}

async function main() {
  const opts = parseDeepProbeArgs(yeet.args || {});
  const agg = new DeepProbeAggregator();

  const target = opts.cgroupPath
    ? { kind: "cgroup", path: opts.cgroupPath }
    : { kind: "cgroup", path: DEFAULT_CGROUP_ROOT };

  const obj = new BpfObject({
    exe: "../bin/deep_probe.bpf.o",
    base: import.meta.dirname,
  })
    .bind("samples", { kind: "ringbuf", btf_struct: "deep_sample" })
    .bind(BSS_SECTION_NAME, { kind: "data" })
    .attach("on_sample", {
      kind: "perf",
      event: { kind: "software", name: "cpu_clock" },
      sample: { freq: opts.freq },
      target,
    });

  let control = null;
  let sub = null;
  try {
    control = await obj.start();

    if (opts.cgroupId) {
      await new DataSec(control, BSS_SECTION_NAME).patch({
        target_cgroup_id: BigInt(opts.cgroupId),
      });
    }

    const expectedCgroupId = opts.cgroupId ? String(opts.cgroupId) : null;
    const rb = new RingBuf(control, "samples");
    sub = await rb.subscribe(
      (wrapper) => {
        try {
          const ev = wrapper?.deep_sample ?? wrapper?.value ?? wrapper;
          if (!ev) return;
          if (expectedCgroupId && normalizeCgroupId(ev.cgroup_id) !== expectedCgroupId) {
            return;
          }
          agg.addSample(ev);
        } catch (err) {
          console.error(
            `[yeet-deep-probe] sample decode error: ${err?.message || err}`,
          );
        }
      },
      (err) => {
        console.error(
          `[yeet-deep-probe] ringbuf stream error: ${err?.message || err}`,
        );
      },
    );

    await new Promise((resolve) => setTimeout(resolve, opts.durationMs));
  } finally {
    if (sub) {
      try {
        await sub.unsubscribe();
      } catch {}
    }
    if (control) {
      try {
        await control.stop();
      } catch {}
    }
  }

  const { kernelIps, userIpsByPid } = agg.collectIpsToSymbolize(opts.top);
  const { kernelSymbols, userSymbols } = await symbolizeAll(
    kernelIps,
    userIpsByPid,
    opts.debugSyms,
  );

  const report = agg.buildReport({
    ts: new Date().toISOString(),
    durationMs: opts.durationMs,
    freq: opts.freq,
    topN: opts.top,
    cgroupPath: opts.cgroupPath,
    cgroupId: opts.cgroupId,
    kernelSymbols,
    userSymbols,
    redactCgroups: opts.redactCgroups,
  });

  console.log(JSON.stringify(report));
  yeet.exit();
}

main().catch((err) => {
  console.error(`[yeet-deep-probe] fatal: ${err?.message || err}`);
  if (typeof process !== "undefined") {
    process.exitCode = 1;
  }
  yeet.exit(1);
});
