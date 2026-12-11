---
title: "Monitor disk headroom and CPU churn and document exec agent-alert routing"
status: accepted
stage: DECIDED
next: "Implement mountpoint disk headroom alerting, per-cgroup/comm CPU churn metrics, and the exec agent-alert routing recipe"
tags: [design, disk, cpu, bpf, watchdog, routing]
vantage:
  status-chip: true
---

# Monitor disk headroom and CPU churn and document exec agent-alert routing

**Status:** 2026-12-10. Nothing built. Evidence verified at `aca34e3`.

> **In short.** Sample configured mountpoints via `statvfs(2)` inside `hurld run` to alert on low free-space percentage and sustained GiB/min disk growth, extend the existing `sched_switch` eBPF tracepoint to track per-cgroup/comm on-CPU time and context-switch churn alongside VFS/D-state metrics, and publish a standalone `exec` route recipe for forwarding `hurld-alarm/v1` events to external agent or ticketing bridges.

**Why it matters.** Today `hurld` catches VFS storms and `D`-state stalls, but a runaway build or container log loop can exhaust a mountpoint or burn multiple CPU cores in user space without firing a single alarm, and operators integrating `hurld-alarm/v1` with external agents have no end-to-end `exec` routing recipe to copy.

**The shape.** Three backwards-compatible extensions: a `statvfs` disk sampler and sliding-window growth evaluator in Rust, two new `perf_counts` ops (`cpu_us` and `ctx_switch`) in the existing `sched_switch` BPF program plus summary/watchdog plumbing, and a standalone recipe under `docs/recipes/` linked from the README and overview doc.

**Cost.** Adds `libc::statvfs` calls once per 10-second tick per configured mountpoint, doubles `perf_counts` `max_entries` from `16384` to `32768` plus one 1-entry per-CPU array in `host_perf.bpf.c`, and adds two columns (`CPU%`, `CSW/s`) to `hurld summary`.

**Start at [§3](#3-proposed-design)** — the disk headroom/growth contract, CPU churn telemetry path, and `exec` routing recipe.

**Needs your ruling:** None.

**Reads with:** [design.md](../design.md) (overall two-tier architecture), [daemon-lifecycle-hardening.md](daemon-lifecycle-hardening.md) (`SIGHUP` live reload and `libc` dependency), [roadmap.md](../roadmap.md) (M4 priority).

---

## 1. Verdict and governing principles

Extend `hurld`'s always-on Stage 1 pipeline to cover **disk headroom and growth rate** and **per-cgroup/comm CPU churn**, and document a concrete, standalone **`exec` agent-alert routing recipe** for `hurld-alarm/v1`.

Four principles govern every trade-off below:

- **P1 — Single configuration source and replayable telemetry.** Monitored mountpoints are configured in [rules.toml](../../rules.toml) and recorded inside `hurld/v1` NDJSON records by `hurld run`, so `SIGHUP` reload updates mountpoints without restarting `yeet` and offline `hurld watch` replay reproduces disk alarms deterministically.
- **P2 — Reuse existing kernel hooks with zero new ringbuf traffic.** CPU churn is measured inside the already-attached `tracepoint/sched/sched_switch` handler in [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c) and aggregated into the existing `perf_counts` hash map drained via `drainBatch()`.
- **P3 — Backwards-compatible schemas and shadow-mode defaults.** All new `hurld/v1`, `hurld-alarm/v1`, and `rules.toml` fields carry safe defaults (`skip_serializing_if` / `#[serde(default)]`) so existing logs and configs continue working unchanged, and newly shipped default rules use `actions = ["log"]`.
- **P4 — Generic, standalone external integration.** The documented `exec` routing recipe uses only standard POSIX/JSON tooling and `hurld`'s `hurld-alarm/v1` stdin contract without coupling `hurld` to any private external tool.

## 2. What exists today

The current collector, watchdog, and documentation in [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c), [yeet/aggregator.js](../../yeet/aggregator.js), [src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/main.rs](../../src/main.rs), [src/summary.rs](../../src/summary.rs), and [rules.toml](../../rules.toml) have three gaps:

- **No mountpoint headroom or growth-rate telemetry:** `PerfRecord` in [src/schema.rs](../../src/schema.rs) records only per-`(cgroup_id, comm)` `hotspots`. `WatchdogEngine` in [src/watchdog.rs](../../src/watchdog.rs) supports only `"per_comm"` and `"comm_group"` scopes and hardcodes `val >= rule.threshold`, which cannot express low-headroom alerts (`disk_free_pct <= threshold`).
- **No CPU churn metrics:** `tp_sched_switch` in [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c) already runs on every context switch to measure uninterruptible `D`-state stalls, but discards on-CPU execution duration and context-switch counts. Neither [yeet/aggregator.js](../../yeet/aggregator.js) nor [src/summary.rs](../../src/summary.rs) tracks CPU usage or context switches.
- **No documented `exec` routing recipe:** `dispatch_alarm` in [src/watchdog.rs](../../src/watchdog.rs) already implements `actions = ["exec"]` by piping `hurld-alarm/v1` JSON to `exec_command`'s `stdin`, and [README.md](../../README.md) mentions it in one sentence, but no document specifies the JSON payload fields, redaction behavior, timeout wrapping, or a runnable agent-routing bridge recipe.

## 3. Proposed design

### 3.1 Mountpoint disk headroom and growth-rate monitoring

Separate the effectful `statvfs(2)` sampler (new `src/disk.rs`) from the pure sliding-window rate calculation and rule evaluation in [src/watchdog.rs](../../src/watchdog.rs):

```mermaid
flowchart LR
    cfg["rules.toml [defaults].mountpoints"] --> sampler["hurld run: statvfs(2) per tick"]
    sampler --> rec["PerfRecord.disks (hurld/v1)"]
    rec --> sink["RotatingSink (metrics.ndjson)"]
    rec --> engine["WatchdogEngine: per_mount rules"]
    engine --> free["disk_free_pct <= threshold"]
    engine --> growth["disk_growth_gib_per_min >= threshold"]
```

- **Configuration (`rules.toml`):**
  - Add `mountpoints: Vec<String>` (default `[]`) to `DefaultsConfig` in [src/schema.rs](../../src/schema.rs). When empty, `hurld run` performs zero `statvfs(2)` calls and omits `disks` from emitted `hurld/v1` records.
  - Add optional rule fields on `RuleConfig`:
    - `comparator: Option<String>` — `"gte"` or `"lte"`. When omitted, defaults to `"lte"` for `metric == "disk_free_pct"` and `"gte"` for all other metrics. Invalid comparator values fail `load_rules()` with `InvalidData`.
    - `mounts: Vec<String>` (default `[]`) — optional exact mountpoint path filter for `scope = "per_mount"` rules; empty matches every entry in `rec.disks`.
    - `growth_window_sec: Option<f64>` — lookback window in seconds for `disk_growth_gib_per_min` (default `60.0` s, clamped to `>= 10.0` s).
  - Ship [rules.toml](../../rules.toml) with `mountpoints = ["/"]` under `[defaults]` and three shadow-mode (`actions = ["log"]` via `default` route) rules:
    - `disk-headroom-low`: `metric = "disk_free_pct"`, `scope = "per_mount"`, `threshold = 15.0`, `consecutive = 3`, `severity = "major"`.
    - `disk-headroom-critical`: `metric = "disk_free_pct"`, `scope = "per_mount"`, `threshold = 5.0`, `consecutive = 1`, `severity = "blocker"`.
    - `disk-growth-surge`: `metric = "disk_growth_gib_per_min"`, `scope = "per_mount"`, `threshold = 1.0`, `consecutive = 3`, `severity = "major"`.
- **Sampling (`src/disk.rs` and `hurld run`):**
  - On each `hurld/v1` JSON line received in `cmd_run` ([src/main.rs](../../src/main.rs)), when `mountpoints` is non-empty, sample each configured path via `libc::statvfs` (behind a testable sampler closure so unit and integration tests inject synthetic samples without touching host mounts).
  - **Unprivileged headroom** *(defined here)*: bytes available to non-root processes (`f_bavail * block_size`), matching `df`'s `Avail` column rather than root-reserved `f_bfree`, because unprivileged workloads fail when `f_bavail` reaches zero. Use `f_frsize` as `block_size`, falling back to `f_bsize` only if `f_frsize == 0`.
  - Compute per-mount `DiskSample`:
    - `mount: String` — configured mountpoint path.
    - `total_bytes: u64` — `f_blocks.saturating_mul(block_size)`.
    - `avail_bytes: u64` — `f_bavail.saturating_mul(block_size)`.
    - `used_bytes: u64` — `total_bytes.saturating_sub(avail_bytes)` so `used_bytes` growth equals headroom consumed.
    - `free_pct: f64` — `((avail_bytes as f64 / total_bytes as f64) * 100.0)` rounded to 2 decimal places (`0.0` when `total_bytes == 0`).
  - Attach `disks: Vec<DiskSample>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`) to `PerfRecord` **before** serializing to `RotatingSink` and passing to `engine.process_record(&rec)`. Deduplicate identical paths in `mountpoints` preserving order.
  - **Failure handling:** If `statvfs(2)` fails for a mountpoint (`ENOENT`, `EACCES`, `ESTALE`, etc.), log a rate-limited diagnostic to `stderr` (at most once per mountpoint per `60 s`), omit that mountpoint from `rec.disks` for that tick, and continue normally.
  - **`SIGHUP` reload interaction:** When `rules.toml` reloads live (per [daemon-lifecycle-hardening.md](daemon-lifecycle-hardening.md)), `cmd_run` updates its active `mountpoints` list from `cfg.defaults.mountpoints`, and `WatchdogEngine::reload_config` prunes disk-history entries for mounts no longer configured.
- **Sliding-window growth rate and `per_mount` evaluation (`WatchdogEngine`):**
  - Maintain `disk_history: HashMap<String, VecDeque<(f64, u64)>>` mapping `mount -> (ts_epoch, used_bytes)`, bounded at `60` entries per mount (~10 minutes at 10 s intervals).
  - Before evaluating rules for a record, update `disk_history` for each `DiskSample` in `rec.disks`:
    - If the latest stored timestamp is `>= ts_epoch` (out-of-order/duplicate timestamp) or `ts_epoch - latest_ts > 600.0` s (daemon restart gap), clear that mount's queue before pushing `(ts_epoch, sample.used_bytes)`.
  - For a `disk_growth_gib_per_min` evaluation with lookback `W = growth_window_sec.unwrap_or(60.0).max(10.0)`:
    - Select the oldest entry `(t0, u0)` in `disk_history[mount]` with `ts_epoch - t0 <= W` (or the oldest entry if all entries are newer than `W`).
    - Let `dt_sec = ts_epoch - t0`. If `dt_sec < 5.0` s (fewer than two sufficiently spaced samples) or `sample.used_bytes <= u0` (flat or shrinking), the rate is `0.0`.
    - Otherwise compute `((sample.used_bytes - u0) as f64 / 1_073_741_824.0) / (dt_sec / 60.0)` (`1 GiB = 1024^3` bytes).
  - For `scope = "per_mount"` rules:
    - Set `raw_scope = "host"` (never redacted by `redact_scope`) and `comm = sample.mount.clone()`, so streak and cooldown keys are `(rule.id, "host", mount)`.
    - Populate optional `AlarmDetails` disk fields: `mount`, `free_pct`, `avail_gib`, `total_gib`, and `growth_gib_per_min` (all `Option` with `skip_serializing_if = "Option::is_none"`).
  - **Degenerate inputs:** Empty `rec.disks`, `total_bytes == 0`, single sample (`dt_sec < 5.0`), shrinking disk usage, and duplicate mount paths in `mountpoints` are all handled without panics, `NaN`, or negative growth rates.

### 3.2 Per-cgroup/comm CPU churn tracking

Extend the existing Stage 1 eBPF collector, JS aggregator, Rust watchdog, and CLI summary to measure two complementary CPU churn signals per `(cgroup_id, comm)`:

1. **On-CPU time (`cpu_us` → `cpu_pct`):** Microseconds spent running on CPU during the interval, projected to **Irix-mode CPU percentage** *(standard Unix `top`/`ps` convention where `100.0` equals one full CPU core saturated over the interval, and `400.0` equals four cores saturated)* via `(cpu_us / 10_000.0) / interval_sec`.
2. **Context-switch churn (`ctx_switch` → `ctx_switch_per_s`):** Off-CPU scheduling transitions per second (`ctx_switch / interval_sec`), capturing spin-wake, lock-bounce, and thread-thrashing loops even when total CPU percentage is moderate.

- **eBPF collector ([bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c)):**
  - Add `PERF_OP_CPU_US = 7` and `PERF_OP_CTX_SWITCH = 8` to `enum perf_op`, and increase `perf_counts` `max_entries` from `16384` to `32768`.
  - Add an internal 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY` map `cpu_run_start` storing `struct cpu_run_val { u64 start_ns; u32 pid; u32 _pad; }` (never bound or read by userspace; zero cross-CPU lock contention).
  - Add helper `bump_counter_comm(u64 cg_id, u32 op, const char comm[TASK_COMM_LEN], u64 delta)` that adds `delta` to `perf_counts` (reusing the same `struct perf_key`).
  - Inside the existing `tp_sched_switch` handler (where `current == prev`, so `bpf_get_current_cgroup_id()` belongs to `prev_pid`):
    - Look up key `0` in `cpu_run_start`.
    - When `prev_pid > 0`: bump `PERF_OP_CTX_SWITCH` by `1` for `(cg_id, prev_comm)`. If `run->pid == prev_pid && now > run->start_ns`, compute `delta_ns = now - run->start_ns`; if `delta_ns <= 60ULL * 1000000000ULL` (guard against stale/clock-jump entries) and `delta_us = delta_ns / 1000ULL` is `> 0`, bump `PERF_OP_CPU_US` by `delta_us` for `(cg_id, prev_comm)`.
    - Always update `run->pid = next_pid; run->start_ns = now;` (setting `pid = 0` when switching to idle swapper `next_pid == 0`).
- **JS aggregator ([yeet/aggregator.js](../../yeet/aggregator.js)):**
  - Add `7: "cpu_us"` and `8: "ctx_switch"` to `OP_NAMES`, initialize `cpu_us: 0` and `ctx_switch: 0` in `emptyRow()` and `totals` inside `PerfAggregator.flush()`.
  - Include CPU churn in `hotspotScore(r)` so pure-CPU or context-switch hogs make `topN` without drowning out VFS write-lock storms: add `Math.trunc(r.cpu_us / 1000) + Math.trunc(r.ctx_switch / 10)` (1 full core for 10 s = `10,000` points, comparable to 50 `exec/s`; 10k `ctx_switch/s` for 10 s = `10,000` points).
- **Watchdog & schema ([src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs)):**
  - Add `#[serde(default)] pub cpu_us: u64` and `#[serde(default)] pub ctx_switch: u64` to `Hotspot`.
  - Add `#[serde(skip_serializing_if = "Option::is_none")] pub cpu_pct: Option<f64>` and `#[serde(skip_serializing_if = "Option::is_none")] pub ctx_switch: Option<u64>` to `AlarmDetails`.
  - Support `"cpu_pct"` and `"ctx_switch_per_s"` in `metric_value()` and accumulate `agg.cpu_us` / `agg.ctx_switch` in `"comm_group"` rules.
  - Add two shadow-mode default rules in [rules.toml](../../rules.toml):
    - `cpu-churn-per-comm`: `metric = "cpu_pct"`, `scope = "per_comm"`, `threshold = 200.0`, `consecutive = 6`, `severity = "minor"`.
    - `ctx-switch-storm`: `metric = "ctx_switch_per_s"`, `scope = "per_comm"`, `threshold = 50000.0`, `consecutive = 3`, `severity = "major"`.
- **CLI summary ([src/summary.rs](../../src/summary.rs)):**
  - Accumulate `cpu_us` and `ctx_switch` in `AggRow`, add the same CPU churn weight (`v.cpu_us / 1000 + v.ctx_switch / 10`) to the summary sort score, and append `CPU%` (`(v.cpu_us as f64 / 10_000.0) / total_sec`) and `CSW/s` (`v.ctx_switch as f64 / total_sec`) columns to the summary table.

### 3.3 Documented `exec` agent-alert routing recipe

Create a dedicated, standalone recipe at `docs/recipes/exec-agent-routing.md` and link it from [README.md](../../README.md) and [docs/design.md](../design.md):

- **Payload contract (`hurld-alarm/v1`):** Document the exact JSON object piped to `exec_command`'s `stdin` (single UTF-8 JSON line followed by EOF), listing every field (`schema`, `ts`, `rule_id`, `description`, `severity`, `metric`, `value`, `threshold`, `consecutive`, `scope`, `comm`, `route`, `actions`, `redacted`, and `details` including VFS, D-state, disk, and CPU fields).
- **`rules.toml` route configuration:** Show a ready-to-copy `[[routes]]` block combining `actions = ["log", "exec"]`, `redact_cgroups = true` (when forwarding to a sandboxed or multi-tenant agent consumer so raw container names become `ws-1`/`ws-2`), and `exec_command = ["timeout", "5", "/usr/local/bin/hurld-agent-bridge"]` so a stalled downstream endpoint can never block `dispatch_alarm`.
- **Copy-pasteable bridge script recipe:** Provide a concise, self-contained POSIX `sh` + `jq` (or Python 3) handler script that reads the single `hurld-alarm/v1` JSON line from `stdin`, filters by `severity` (`major` / `blocker`), builds a stable deduplication key (`"${rule_id}:${scope}:${comm}"`), forwards a compact structured alert payload to a configurable webhook or agent CLI command, and exits `0` cleanly on filtered events.
- **Dry-run verification procedure:** Document how an operator verifies the full `rules.toml` + `exec` bridge end-to-end without waiting for a real host incident by running `hurld watch --rules <path> --input <fixture.ndjson> --window-min 60` against a minimal 3-line `hurld/v1` fixture.
- **Commented example in [rules.toml](../../rules.toml):** Add a short commented `exec_command` example beneath the `[[routes]]` section pointing to `docs/recipes/exec-agent-routing.md`.

## 4. Non-goals and forbidden behavior

- **No host-only dependencies in `just check` or `just test`:** All disk headroom, CPU churn aggregator/watchdog/summary, and schema tests must pass deterministically in unprivileged containers and GitHub CI without `yeetd`, `clang`, `bpftool`, or kernel BTF. (Compiled BPF verification remains host-only via `make bpf` and `make check-load`.)
- **No external crate additions for disk sampling:** Use `libc::statvfs` (already in [Cargo.lock](../../Cargo.lock)) rather than pulling `sysinfo` or `nix`.
- **No private or pack-specific tool names in repository docs:** The `exec` routing recipe must remain generic and reusable by any external agent, webhook, or ticketing consumer.
- **No silent blocking on `statvfs` errors or empty mount lists:** Unreachable mountpoints log rate-limited diagnostics and degrade cleanly; empty `mountpoints` performs zero syscalls.
- **No per-`sched_switch` ringbuf events:** CPU churn must stay aggregated in-kernel inside `perf_counts` and never emit per-context-switch ringbuf records.

## 5. Alternatives considered

- **Sample mountpoints inside `yeet/main.js` instead of `hurld run`.** Rejected: splits mountpoint configuration between `yeet` CLI flags (`hurld.service.in`) and `rules.toml`, breaks `SIGHUP` live mountpoint reload, and relies on `yeet` JS runtime filesystem APIs that are not currently used by `yeet/main.js`.
- **Track CPU churn with an always-on `perf_event` CPU sampler instead of `sched_switch`.** Rejected: Stage 1 already attaches `tracepoint/sched/sched_switch` for `D`-state stalls; reusing it gives exact on-CPU microseconds and context-switch counts for every `(cgroup_id, comm)` at near-zero extra cost without opening per-CPU `perf_event` FDs always-on.
- **Use a separate `BPF_MAP_TYPE_PERCPU_HASH` map for CPU metrics.** Rejected: `yeet/main.js` already binds and batch-drains `perf_counts` as a `BPF_MAP_TYPE_HASH`; keeping `cpu_us` and `ctx_switch` in `perf_counts` avoids introducing an untested `yeet:bpf` map-drain path, while the internal `cpu_run_start` per-CPU array stays kernel-private.
- **Ship a hardcoded webhook or ticketing client inside `hurld`.** Rejected: contradicts [design.md](../design.md#key-design-properties) (generic event hooks for standalone reuse); keeping `hurld` focused on `exec` JSON-on-stdin plus a documented recipe keeps the binary small and dependency-free.

## 6. Risks

| Risk | Mitigation |
| :--- | :--- |
| High-frequency `sched_switch` updates contend on `perf_counts` hash buckets or fill `max_entries` | Double `perf_counts` `max_entries` to `32768`, keep `cpu_run_start` in a lock-free `BPF_MAP_TYPE_PERCPU_ARRAY`, and validate on a Linux host with `make check-load`. |
| `statvfs(2)` on a hung network mount (NFS/FUSE) stalls the `hurld run` loop | Document in `rules.toml` and `docs/recipes/` that `mountpoints` should target local filesystems (`/`, `/var/lib/containers`, `/home`); keep sampling synchronous and lightweight for local mounts. |
| Clock jump or daemon restart produces a bogus `disk_growth_gib_per_min` spike | Reset per-mount history when `ts_epoch <= latest_ts` or gap `> 600 s`, require `dt_sec >= 5.0 s`, and clamp negative deltas to `0.0`. |
| Pure-CPU hogs get dropped from `topN` hotspots by VFS-heavy processes | Weight `cpu_us / 1000` and `ctx_switch / 10` in `hotspotScore()` so sustained multi-core CPU churn or context-switch storms rank alongside VFS storms. |
| A slow `exec_command` handler blocks `dispatch_alarm` | Document wrapping handlers with `timeout 5 ...` in `exec_command` and keeping bridge scripts fast and bounded. |

## 7. Decision Ledger

*(All rows below are designer decisions grounded in [design.md](../design.md), [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c), [yeet/aggregator.js](../../yeet/aggregator.js), [src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/summary.rs](../../src/summary.rs), and standard Linux telemetry practice; the owner may overturn any row.)*

| ID | Ruling / Decision | Date | Settled in | Built |
| :--- | :--- | :--- | :--- | :--- |
| D1 | **Designer:** Sample configured `defaults.mountpoints` via `libc::statvfs` in `hurld run` (behind an injectable sampler for tests) and attach `disks` to `PerfRecord` (`hurld/v1`) before writing to `RotatingSink`, keeping `rules.toml` as the single config source and preserving deterministic `hurld watch` replay. | 2026-12-10 | [§3.1](#31-mountpoint-disk-headroom-and-growth-rate-monitoring) | No |
| D2 | **Designer:** Measure `disk_free_pct` from unprivileged headroom (`f_bavail * block_size / total_bytes * 100`) with default `comparator = "lte"`, and `disk_growth_gib_per_min` over a configurable `60 s` sliding window (`min_dt = 5 s`, `max_gap = 600 s`, clamped `>= 0.0`) with default `comparator = "gte"`. | 2026-12-10 | [§3.1](#31-mountpoint-disk-headroom-and-growth-rate-monitoring) | No |
| D3 | **Designer:** Track per-`(cgroup_id, comm)` CPU churn inside the existing `tp_sched_switch` tracepoint using a kernel-private 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY` (`cpu_run_start`) and two new `perf_counts` ops (`PERF_OP_CPU_US = 7`, `PERF_OP_CTX_SWITCH = 8`), exposing `cpu_pct` (Irix-mode %) and `ctx_switch_per_s` in `WatchdogEngine` and `CPU%` / `CSW/s` in `hurld summary`. | 2026-12-10 | [§3.2](#32-per-cgroupcomm-cpu-churn-tracking) | No |
| D4 | **Designer:** Publish a standalone, generic `exec` agent-alert routing recipe at `docs/recipes/exec-agent-routing.md` (linked from [README.md](../../README.md), [design.md](../design.md), and [rules.toml](../../rules.toml)) documenting `hurld-alarm/v1` stdin delivery, `redact_cgroups`, `timeout`-wrapped `exec_command`, a copy-pasteable bridge script, and `hurld watch` dry-run testing. | 2026-12-10 | [§3.3](#33-documented-exec-agent-alert-routing-recipe) | No |

## 8. Build Items

### Add disk headroom and growth-rate alerting for configured mountpoints

A runaway build, container image layer, or log loop can fill a host filesystem completely without triggering any VFS-rate or D-state stall rule. Sampling configured mountpoints on each telemetry tick and evaluating both low free-space percentage and sustained GiB-per-minute growth rate inside the watchdog lets operators catch disk exhaustion early while keeping offline replay deterministic.

<!-- tillr: item id="item-m4-disk-headroom-alerting" paths="src/,rules.toml,Cargo.toml,Cargo.lock,tests/,docs/design/disk-cpu-churn-and-exec-routing.md" from="item-idea-9a276f3881" prose="2" -->

- **Outcomes:**
  - Sample configured mountpoints via `statvfs` during live collection and record their headroom metrics inside each telemetry record before writing to the rotating log.
  - Evaluate per-mountpoint rules in the watchdog for both low free-space percentage (less-than-or-equal comparator) and sustained GiB-per-minute growth over a sliding lookback window.
  - Ship shadow-mode default disk headroom and growth-surge rules while degrading gracefully when a mountpoint is unreachable or no mountpoints are configured.
- **Agent Details:**
  - **Ref:** [§3.1 Mountpoint disk headroom and growth-rate monitoring](#31-mountpoint-disk-headroom-and-growth-rate-monitoring)
  - **Where:** [Cargo.toml](../../Cargo.toml) (`libc = "0.2"` on Unix if not yet declared), new `src/disk.rs`, [src/lib.rs](../../src/lib.rs), [src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/main.rs](../../src/main.rs), [rules.toml](../../rules.toml), [tests/watchdog_test.rs](../../tests/watchdog_test.rs)
  - **Verify:** `cargo test` and `just check` pass, covering unit tests for `DiskSample` calculation, `disk_free_pct` (`<=` default comparator), `disk_growth_gib_per_min` sliding window (normal growth, flat/shrinking clamped to `0.0`, `dt < 5s`, `> 600s` gap reset, out-of-order timestamps), explicit `comparator` validation, `mounts` filtering, `statvfs` error rate-limiting, and `hurld watch` replay from `metrics.ndjson` containing `disks`.
- **c1:** `DefaultsConfig` supports `mountpoints: Vec<String>` (default empty), `PerfRecord` supports optional `disks: Vec<DiskSample>` (`skip_serializing_if = "Vec::is_empty"`), and `RuleConfig` supports `scope = "per_mount"`, `mounts: Vec<String>`, `comparator: Option<String>` (defaulting to `"lte"` for `disk_free_pct` and `"gte"` otherwise, rejecting invalid values in `load_rules`), and `growth_window_sec: Option<f64>` (default `60.0`, clamped `>= 10.0`).
- **c2:** `src/disk.rs` samples unique configured mountpoints via `libc::statvfs` (behind an injectable sampler for tests) using unprivileged `f_bavail` headroom, logs rate-limited errors on `statvfs` failure without crashing, and skips sampling completely when `mountpoints` is empty.
- **c3:** `hurld run` attaches sampled `disks` to each `PerfRecord` before writing to `RotatingSink` and evaluating in `WatchdogEngine`, so `hurld watch` replays disk alarms identically from `metrics.ndjson`.
- **c4:** `WatchdogEngine` computes `disk_free_pct` and bounded sliding-window `disk_growth_gib_per_min` (cap 60 samples/mount, `dt >= 5.0 s`, reset on `ts <= prev` or gap `> 600 s`, negative deltas clamped to `0.0`), emits `per_mount` alarms with `scope = "host"`, `comm = mount`, and populated disk `AlarmDetails`, and never redacts `"host"`.
- **c5:** [rules.toml](../../rules.toml) configures `mountpoints = ["/"]` and shadow-mode `disk-headroom-low`, `disk-headroom-critical`, and `disk-growth-surge` rules.
- **c6:** Unit tests cover all disk sampling, comparator, growth-window, and degenerate edge cases without relying on host disk mutations, and `just check` passes.

### Add per-cgroup and comm CPU churn metrics and rules

Processes can saturate multiple CPU cores or thrash the scheduler with tens of thousands of context switches per second while doing almost no filesystem I/O, leaving them invisible to the current VFS and D-state rules. Reusing the existing `sched_switch` eBPF tracepoint to record on-CPU microseconds and context switches per cgroup and process name surfaces CPU churn in both sustained-window alarms and CLI summaries without adding ring-buffer traffic.

<!-- tillr: item id="item-m4-cpu-churn-tracking" paths="bpf/,yeet/,src/,rules.toml,tests/,docs/design/disk-cpu-churn-and-exec-routing.md" from="item-idea-9a276f3881" prose="2" -->

- **Outcomes:**
  - Accumulate on-CPU microseconds and context-switch counts per cgroup and process name inside the existing scheduler tracepoint and expose them in every telemetry interval.
  - Weight CPU churn in hotspot ranking and evaluate sustained-window watchdog rules for both Irix-mode CPU percentage and context switches per second.
  - Display CPU percentage and context-switch rate columns alongside VFS and D-state metrics in the CLI summary output.
- **Agent Details:**
  - **Ref:** [§3.2 Per-cgroup/comm CPU churn tracking](#32-per-cgroupcomm-cpu-churn-tracking)
  - **Where:** [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c), [yeet/aggregator.js](../../yeet/aggregator.js), [src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/summary.rs](../../src/summary.rs), [rules.toml](../../rules.toml), [tests/aggregator.test.js](../../tests/aggregator.test.js), [tests/watchdog_test.rs](../../tests/watchdog_test.rs), [tests/summary_test.rs](../../tests/summary_test.rs)
  - **Verify:** `just check` passes (`cargo test` and `node --test tests/*.test.js`), covering JS aggregator tests for `cpu_us` / `ctx_switch` op decoding and hotspot ranking, Rust watchdog tests for `cpu_pct` and `ctx_switch_per_s` in both `per_comm` and `comm_group` scopes, and summary tests asserting `CPU%` and `CSW/s` output formatting. (Note: `make bpf` / `make check-load` remain host-only verification.)
- **c1:** [bpf/host_perf.bpf.c](../../bpf/host_perf.bpf.c) defines `PERF_OP_CPU_US = 7` and `PERF_OP_CTX_SWITCH = 8`, increases `perf_counts` `max_entries` to `32768`, adds a 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY` (`cpu_run_start`), and updates `tp_sched_switch` to record off-CPU context switches and bounded (`<= 60 s`) on-CPU microseconds per `(cgroup_id, prev_comm)`.
- **c2:** [yeet/aggregator.js](../../yeet/aggregator.js) maps ops `7` and `8` to `cpu_us` and `ctx_switch` in rows and `totals`, and includes `Math.trunc(r.cpu_us / 1000) + Math.trunc(r.ctx_switch / 10)` in `hotspotScore`.
- **c3:** [src/schema.rs](../../src/schema.rs) and [src/watchdog.rs](../../src/watchdog.rs) deserialize `cpu_us` and `ctx_switch` (default `0`), evaluate `"cpu_pct"` (`(cpu_us / 10_000.0) / interval_sec`) and `"ctx_switch_per_s"` (`ctx_switch / interval_sec`) for both `per_comm` and `comm_group` scopes, and include optional `cpu_pct` and `ctx_switch` in `AlarmDetails`.
- **c4:** [src/summary.rs](../../src/summary.rs) aggregates `cpu_us` and `ctx_switch`, weights them in row sorting, and renders `CPU%` and `CSW/s` columns in `hurld summary`.
- **c5:** [rules.toml](../../rules.toml) includes shadow-mode default rules `cpu-churn-per-comm` (`cpu_pct >= 200.0`, `consecutive = 6`) and `ctx-switch-storm` (`ctx_switch_per_s >= 50000.0`, `consecutive = 3`).
- **c6:** JS and Rust unit tests verify `cpu_us`/`ctx_switch` aggregation, hotspot ranking, watchdog rule firing (`per_comm` and `comm_group`), and `hurld summary` output, and `just check` passes.


1. 💬 **OQ-OC2289870317262775043: QUESTION: How should the drain break the `build` <-> `design` post-gate review loop on `item-m4-cpu-churn-tracking` when the post-gate reviewer flags `docs/design/disk-cpu-churn-and-exec-routing.md` as stale against the unlanded candidate commit (`470c716` / `a8550c5`), while the design seat cannot mark D3 built on trunk (`c3c6c0c`) ahead of landing and the build item's `paths` (`bpf/,yeet/,src/,rules.toml,tests/`) excludes `docs/`?**

   <!-- vantage: question id=OQ-OC2289870317262775043 -->

   <!-- tillr-owner-question item="item-m4-cpu-churn-tracking" run="run-item-m4-cpu-churn-tracking-a4-n1" question="OQ-OC2289870317262775043" -->

   Report from run `run-item-m4-cpu-churn-tracking-a4-n1`, 2026-12-11:

   > # run report
   > 
   > backend: agy
   > model: unknown
   > route: unknown
   > effort: unknown
   > session: 2c5ebb79-3c9a-4302-99e4-4377cb6a9ae5
   > exit code: 0
   > started: unknown
   > finished: unknown
   > stream lines: 1
   > events: 1
   > unparseable lines: 0
   > tokens: 310542
   > cost usd: unknown
   > rate limit kind: unknown
   > fraction: unknown
   > status: unknown
   > reset: unknown
   > complete: yes
   > result: blocked
   > 
   > ---
   > OBSTACLE: owner
   > QUESTION: How should the drain break the `build` <-> `design` post-gate review loop on `item-m4-cpu-churn-tracking` when the post-gate reviewer flags `docs/design/disk-cpu-churn-and-exec-routing.md` as stale against the unlanded candidate commit (`470c716` / `a8550c5`), while the design seat cannot mark D3 built on trunk (`c3c6c0c`) ahead of landing and the build item's `paths` (`bpf/,yeet/,src/,rules.toml,tests/`) excludes `docs/`?
   > 
   > Evidence:
   > - This is the second identical cycle: `run-item-m4-cpu-churn-tracking-a2-n1` already answered the same three post-gate review objections from `a1-n2` (citing unlanded commit `dfd388e`) with `NEXT-ACTOR: build`, and `a3-n1` rebuilt the item (`470c716` / `a8550c5`) and hit the exact same three objections (`falsified-search-claim` on §2 and `stale-built-status` on Status and Decision Ledger row D3).
   > - Verified directly on `HEAD` (`c3c6c0c`, equal to `main`): `bpf/host_perf.bpf.c`, `yeet/aggregator.js`, `src/schema.rs`, `src/watchdog.rs`, `src/summary.rs`, and `rules.toml` contain none of `PERF_OP_CPU_US`, `PERF_OP_CTX_SWITCH`, `cpu_run_start`, `cpu_us`, `ctx_switch`, `cpu_pct`, `ctx_switch_per_s`, `CPU%`, `CSW/s`, `cpu-churn-per-comm`, or `ctx-switch-storm`; neither `src/disk.rs` nor `docs/recipes/exec-agent-routing.md` exists.
   > - Because early document landing forbids marking unbuilt work as built or citing branch-only commits on trunk, and editing `<!-- tillr: item ... -->` directives is forbidden in this run, returning `NEXT-ACTOR: build` again would repeat the same loop.
   > 
   > ## Options
   > 
   > 1. Waive or fix the post-gate design-doc staleness check for the item's own unlanded slice so `item-m4-cpu-churn-tracking` lands on trunk first, then reconcile `docs/design/disk-cpu-churn-and-exec-routing.md` on trunk afterward (matching commits `b1d6cab` and `e12ff72`).
   > 2. Update the `<!-- tillr: item id="item-m4-cpu-churn-tracking" ... -->` directive to include `docs/design/disk-cpu-churn-and-exec-routing.md` in `paths` so the build seat updates §2, Status, and Decision Ledger row D3 in the same candidate commit as the implementation.
   > 

   **Answer:**
   > Option 2: Added `docs/design/disk-cpu-churn-and-exec-routing.md` to `paths` for `item-m4-cpu-churn-tracking` and `item-m4-disk-headroom-alerting` so the build seat reconciles Status, §2, and Decision Ledger rows in the same candidate commit as the implementation. Upstream `tillr` bug filed as `TILLR-97-post-gate-audit-stale-built-status-deadlock`.

### Add documented exec agent-alert routing recipe for hurld alarms

The watchdog already supports piping `hurld-alarm/v1` JSON to an external command via `actions = ["exec"]`, but operators wiring alarms into an agent or ticketing bridge currently have to reverse-engineer the payload fields, redaction behavior, timeout safety, and local testing flow from source code. Publishing a standalone routing recipe makes external agent integration copy-pasteable and safe by default.

<!-- tillr: item id="item-m4-exec-agent-routing-recipe" paths="docs/,README.md,rules.toml" from="item-idea-9a276f3881" prose="2" -->

- **Outcomes:**
  - Document the complete `hurld-alarm/v1` stdin JSON contract, including VFS, D-state, disk, and CPU fields plus cgroup redaction behavior.
  - Provide a ready-to-copy `rules.toml` `exec` route configuration wrapped with a bounded timeout and a standalone bridge script recipe for forwarding alarms to an external agent or webhook.
  - Document an offline dry-run verification workflow using `hurld watch` and link the recipe from the repository README, architecture overview, and default rules file.
- **Agent Details:**
  - **Ref:** [§3.3 Documented exec agent-alert routing recipe](#33-documented-exec-agent-alert-routing-recipe)
  - **Where:** new `docs/recipes/exec-agent-routing.md`, [README.md](../../README.md), [docs/design.md](../design.md), [rules.toml](../../rules.toml)
  - **Verify:** `just check` passes (confirming `rules.toml` still parses cleanly in tests), and `uvx vantage-check docs/recipes/exec-agent-routing.md docs/design.md README.md` reports zero errors.
- **c1:** `docs/recipes/exec-agent-routing.md` documents the `hurld-alarm/v1` stdin JSON schema (all top-level and `details` fields) and explains `redact_cgroups = true` behavior for multi-tenant or agent consumers.
- **c2:** `docs/recipes/exec-agent-routing.md` includes a copy-pasteable `[[routes]]` snippet using `actions = ["log", "exec"]` and a `timeout`-wrapped `exec_command`, plus a standalone bridge script that reads stdin JSON, filters by severity, constructs a `(rule_id, scope, comm)` dedupe key, and forwards a structured payload.
- **c3:** `docs/recipes/exec-agent-routing.md` documents a local dry-run test using `hurld watch --rules ... --input ...` against a minimal `hurld/v1` fixture so operators can verify routing without triggering a live host incident.
- **c4:** [README.md](../../README.md), [docs/design.md](../design.md), and a commented `[[routes]]` example in [rules.toml](../../rules.toml) link to `docs/recipes/exec-agent-routing.md`, with zero references to private or non-standalone external tools.
- **c5:** `just check` and `uvx vantage-check docs/recipes/exec-agent-routing.md docs/design.md README.md` pass cleanly.
