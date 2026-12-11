# `hurld` Host Watchdog Design

## Purpose
A host-wide, eBPF-backed performance monitor and alarm watchdog: continuously monitors kernel-level host metrics via `yeet`, writes size-bounded NDJSON logs, evaluates declarative sustained-window alarm rules in a lightweight Rust daemon, optionally runs a targeted on-alarm deep probe, and dispatches structured alarm events to pluggable handlers (NDJSON log, generic command/webhook via `exec`, or desktop notification).

## Architecture

```
  [1. Collector: yeet + host_perf.bpf.o]  (~9 MiB RAM, 10s NDJSON)
                     │
                     ▼  stdout -> hurld run (in-process sink + watchdog)
  [2. Rust Engine: sink + rules.toml + watchdog]
                     │
          ┌──────────┴──────────┐
          ▼ (optional Stage 2)  ▼ (Stage 3: Event Dispatch)
  [Targeted Deep Probe]   [Pluggable Handlers]
  (5s cgroup perf_event   - log     (alarms.ndjson)
   + Inspector symbolize) - exec    (generic JSON-on-stdin hook)
                          - notify  (notify-send desktop alert)
```

## Key Design Properties
1. **Two-tier probing cost:**
   - **Always-on (Stage 1):** In-kernel BPF hash map aggregation (`drainBatch` every 10s) + `D`-state stall ringbuf (`>=50ms`). Near-zero CPU/RAM, content-free (no paths, argv, or secrets).
   - **On-alarm deep dive (Stage 2):** Only when a Stage 1 alarm fires, arm a bounded 5s cgroup-scoped `perf_event` (`cpu_clock`, 499 Hz) sampler and symbolize top user+kernel frames via `yeet`'s `Inspector.kernel()` / `Inspector.process(pid, { debugSyms: true })` to attach function-level hotspots to the alarm (`hurld-deep-probe/v1`).
2. **Sustained windows + cooldown dedupe:**
   - Rules require `consecutive` samples above threshold (e.g. 3 × 10s = 30s) so transient spikes never fire.
   - Cooldown (`cooldown_sec`, e.g. 1800s) prevents repeating the identical `(rule_id, scope, comm)` alert on every 10s tick.
3. **Security boundary & redaction:**
   - The collector and watchdog run on the host; containers never see host state or other containers.
   - Routes with `redact_cgroups = true` replace container names with opaque `ws-1`/`ws-2` buckets before emitting to handlers.
4. **Generic event hooks for standalone reuse:**
   - Any external consumer (Slack, Prometheus Alertmanager, local script) attaches via `actions = ["exec"]` with `exec_command = [...]` (receives `hurld-alarm/v1` JSON on stdin) or built-in `notify` / `log` handlers. See [docs/recipes/exec-agent-routing.md](recipes/exec-agent-routing.md) for the stdin schema, `timeout`-wrapped `exec_command` pattern, and a standalone bridge script.
