---
status: accepted
stage: DECIDED
next: "Build mountpoint disk headroom and growth-rate alerting (Task s1)"
depends-on:
  - docs/design/disk-cpu-churn-and-exec-routing.md
planning-actions: none
---

# Plan: Monitor disk headroom and CPU churn and document exec agent-alert routing

**Status:** 2026-12-10. Completed against the tree, written against `413c01d`.
**Design:** [`disk-cpu-churn-and-exec-routing.md`](disk-cpu-churn-and-exec-routing.md).
Precedence: the design wins on behavior, the tree wins on fact (cosmetic drift only), this file is advice and is the first thing to be wrong.

**Stop and report; do not commit** if any of the following occur:
- a predicted failing test passes or fails for a different reason than stated;
- a file named in the task is dirty with someone else's work;
- a named symbol (`WatchdogEngine::process_record_with_context`, `load_rules`, `RotatingSink`, `PerfAggregator`, `summarize`, `tp_sched_switch`) is missing;
- the change requires editing a file outside the task's fence;
- a gate (`just check-ci`) fails outside the task's scope.

## Map

| Path | Change |
| :--- | :--- |
| `Cargo.toml` | Add `[target.'cfg(unix)'.dependencies] libc = "0.2"` (already locked in `Cargo.lock` as `0.2.191`) |
| `src/disk.rs` | **new** — `statvfs(2)` mountpoint sampler behind injectable closure + rate-limited (`60 s`) stderr diagnostics |
| `src/lib.rs` | Export `pub mod disk;` |
| `src/schema.rs` | Add `DiskSample`, `PerfRecord.disks`, `DefaultsConfig.mountpoints`, `RuleConfig.{comparator, mounts, growth_window_sec}`, `Hotspot.{cpu_us, ctx_switch}`, and `AlarmDetails` disk + CPU fields |
| `src/watchdog.rs` | Validate `comparator` in `load_rules()`; add `disk_history` sliding-window growth calculation, `per_mount` evaluation, `prune_disk_history()`, and `"cpu_pct"` / `"ctx_switch_per_s"` in `metric_value()` + `comm_group` |
| `src/main.rs` | In `cmd_run`, parse `PerfRecord`, attach `disks` via `src/disk.rs`, and write enriched JSON to `RotatingSink` before `engine.process_record_with_context()` |
| `src/summary.rs` | Accumulate `cpu_us` / `ctx_switch` in `AggRow`, weight in sort score, and render `CPU%` and `CSW/s` columns |
| `bpf/host_perf.bpf.c` | Add `PERF_OP_CPU_US = 7`, `PERF_OP_CTX_SWITCH = 8`, `cpu_run_start` `BPF_MAP_TYPE_PERCPU_ARRAY`, `bump_counter_comm()`, and `tp_sched_switch` CPU churn accounting; double `perf_counts` `max_entries` to `32768` |
| `yeet/aggregator.js` | Map ops `7` (`cpu_us`) and `8` (`ctx_switch`) in `OP_NAMES`, `emptyRow()`, `flush()` `totals`, and `hotspotScore()` |
| `rules.toml` | Add `mountpoints = ["/"]`, shadow-mode disk + CPU rules (`disk-headroom-low`, `disk-headroom-critical`, `disk-growth-surge`, `cpu-churn-per-comm`, `ctx-switch-storm`), and commented `exec_command` example |
| `docs/recipes/exec-agent-routing.md` | **new** — standalone `exec` agent-alert routing recipe (`hurld-alarm/v1` contract, `redact_cgroups`, `timeout`-wrapped bridge script, `hurld watch` dry-run) |
| `README.md`, `docs/design.md` | Link `docs/recipes/exec-agent-routing.md` and document disk/CPU metrics and `CPU%` / `CSW/s` summary columns |
| `tests/watchdog_test.rs`, `tests/summary_test.rs`, `tests/aggregator.test.js` | Update struct literals and add unit tests for disk headroom/growth, CPU churn, and summary columns |

## Reuse

- `src/watchdog.rs::load_rules()` (`~watchdog.rs:19-22`) — extend to reject invalid `RuleConfig.comparator` values with `io::ErrorKind::InvalidData`.
- `src/watchdog.rs::WatchdogEngine::redact_scope()` (`~watchdog.rs:125-137`) — already keeps `"host"` unredacted; `per_mount` sets `raw_scope = "host"` and `comm = sample.mount`.
- `src/watchdog.rs::WatchdogEngine::process_record_with_context()` (`~watchdog.rs:146-301`) — add `per_mount` branch alongside `per_comm` and `comm_group`; `process_record()` already delegates to it.
- `src/summary.rs::parse_iso()` (`~summary.rs:41-45`) — already imported in `src/watchdog.rs:17` for `ts_epoch`.
- `bpf/host_perf.bpf.c::bump_counter()` (`~host_perf.bpf.c:72-86`) — mirror for `bump_counter_comm(u64 cg_id, u32 op, const char comm[TASK_COMM_LEN], u64 delta)` reusing `struct perf_key`.
- `tests/watchdog_test.rs::make_record()` and `test_cfg()` (`~watchdog_test.rs:16-83`) — reuse for new unit tests.

## House style

- Rust 2024 edition (`Cargo.toml:4`); `cargo clippy --all-targets -- -D warnings` (`Justfile:17`).
- Optional serialized fields use `#[serde(default, skip_serializing_if = "Option::is_none")]` (or `skip_serializing_if = "Vec::is_empty"` for `PerfRecord.disks`) so existing `hurld/v1` and `hurld-alarm/v1` outputs remain byte-compatible when unset.
- `Cargo.lock` already locks `libc 0.2.191`; adding `libc = "0.2"` under `[target.'cfg(unix)'.dependencies]` needs no network fetch.

## Traps

- **`cmd_run` sink ordering (`src/main.rs:307-319`):** Currently writes raw `&buf` to `RotatingSink` *before* parsing `PerfRecord`. Task `s1` must parse `PerfRecord`, attach `disks` when `mountpoints` is non-empty, and write the enriched JSON line to `RotatingSink` before calling `engine.process_record_with_context(&rec)`; otherwise `hurld watch` replay misses `disks`.
- **`SIGHUP` reload not yet landed on `413c01d`:** `WatchdogEngine::reload_config` from `docs/design/daemon-lifecycle-hardening.md` is not in `src/watchdog.rs` yet. Task `s1` exposes `pub fn prune_disk_history(&mut self, active_mounts: &[String])` on `WatchdogEngine` so future `SIGHUP` reload can prune removed mounts cleanly.
- **Struct literals without `..Default::default()`:** `make_record()` (`tests/watchdog_test.rs:16-23`), `test_cfg()` (`tests/watchdog_test.rs:25-83`), `tests/summary_test.rs:8-32`, `AlarmEvent` literals (`tests/watchdog_test.rs:131-153, 415-436, 481-502`), and `AlarmDetails` in `src/watchdog.rs:181-189, 233-241` must be updated when adding fields to `PerfRecord`, `RuleConfig`, and `AlarmDetails`.
- **`tp_sched_switch` cgroup context (`bpf/host_perf.bpf.c:135`):** `current == prev` in `sched_switch`, so `bpf_get_current_cgroup_id()` belongs to `prev_pid` (not `next_pid`). Record `prev_pid`'s `cpu_us` and `ctx_switch` under `bpf_get_current_cgroup_id()` and `ctx->prev_comm`.
- **Host-only BPF verification:** `make bpf` and `make check-load` require kernel BTF, `clang`, `bpftool`, and `yeetd`; `just check` and `just check-ci` run Rust + JS tests in unprivileged containers without them.

## Tasks

### Task s1: Add mountpoint disk headroom and growth-rate alerting

- **After:** none
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `DefaultsConfig` supports `mountpoints: Vec<String>` (default empty), `PerfRecord` supports optional `disks: Vec<DiskSample>` (`skip_serializing_if = "Vec::is_empty"`), and `RuleConfig` supports `scope = "per_mount"`, `mounts: Vec<String>`, `comparator: Option<String>` (defaulting to `"lte"` for `disk_free_pct` and `"gte"` otherwise, rejecting invalid values in `load_rules`), and `growth_window_sec: Option<f64>` (default `60.0`, clamped `>= 10.0`).
  - **c2:** `src/disk.rs` samples unique configured mountpoints via `libc::statvfs` (behind an injectable sampler for tests) using unprivileged `f_bavail` headroom, logs rate-limited errors on `statvfs` failure without crashing, and skips sampling completely when `mountpoints` is empty.
  - **c3:** `hurld run` attaches sampled `disks` to each `PerfRecord` before writing to `RotatingSink` and evaluating in `WatchdogEngine`, so `hurld watch` replays disk alarms identically from `metrics.ndjson`.
  - **c4:** `WatchdogEngine` computes `disk_free_pct` and bounded sliding-window `disk_growth_gib_per_min` (cap 60 samples/mount, `dt >= 5.0 s`, reset on `ts <= prev` or gap `> 600 s`, negative deltas clamped to `0.0`), emits `per_mount` alarms with `scope = "host"`, `comm = mount`, and populated disk `AlarmDetails`, and never redacts `"host"`.
  - **c5:** `rules.toml` configures `mountpoints = ["/"]` and shadow-mode `disk-headroom-low`, `disk-headroom-critical`, and `disk-growth-surge` rules.
  - **c6:** Unit tests cover all disk sampling, comparator, growth-window, and degenerate edge cases without relying on host disk mutations, and `just check` passes.
- **Settled (do not re-open):**
  - Unprivileged headroom: `avail_bytes = f_bavail * block_size` (`f_frsize`, fallback `f_bsize` only if `f_frsize == 0`), `total_bytes = f_blocks * block_size`, `used_bytes = total_bytes - avail_bytes`, `free_pct = (avail_bytes / total_bytes) * 100.0` rounded to 2 decimal places (`0.0` when `total_bytes == 0`).
  - `RuleConfig.comparator`: `None`, `Some("gte")`, or `Some("lte")`; any other value fails `load_rules()` with `io::ErrorKind::InvalidData`. Default when `None`: `"lte"` for `disk_free_pct`, `"gte"` for all other metrics.
  - `disk_history`: `HashMap<String, VecDeque<(f64, u64)>>` bounded at `60` entries per mount. Clear queue before push if `latest_ts >= ts_epoch` or `ts_epoch - latest_ts > 600.0`. Lookback `W = growth_window_sec.unwrap_or(60.0).max(10.0)`; select oldest `(t0, u0)` with `ts_epoch - t0 <= W` (or oldest entry if all are newer than `W`). If `dt_sec < 5.0` or `sample.used_bytes <= u0`, growth rate is `0.0`; else `((used - u0) as f64 / 1_073_741_824.0) / (dt_sec / 60.0)`.
  - `statvfs` failure handling: rate-limit stderr diagnostics to at most once per mountpoint per `60 s`, omit failing mountpoint from `rec.disks` for that tick, and continue. Deduplicate identical paths in `mountpoints` preserving order.
  - `rules.toml` ships `mountpoints = ["/"]` and three shadow-mode rules (`actions = ["log"]` via `default` route): `disk-headroom-low` (`disk_free_pct <= 15.0`, `consecutive = 3`, `major`), `disk-headroom-critical` (`disk_free_pct <= 5.0`, `consecutive = 1`, `blocker`), `disk-growth-surge` (`disk_growth_gib_per_min >= 1.0`, `consecutive = 3`, `major`).
- **Preconditions:** `just check-ci` is green on `413c01d`; `Cargo.toml`, `src/`, `rules.toml`, and `tests/` are clean.
- **Tests first:** Update `make_record()` and `test_cfg()` (`tests/watchdog_test.rs:16-83`) and `tests/summary_test.rs:8-32` for new fields, append the unit tests below to `tests/watchdog_test.rs`, and run `cargo test --test watchdog_test` (red — `DiskSample`, `src/disk.rs`, and new fields/methods do not exist yet):

```rust
#[test]
fn disk_sample_sampling_dedup_and_error_rate_limit() {
    use std::cell::RefCell;
    use std::time::Duration;
    use hurld::disk::{DiskSampler, RawStatvfs};

    let calls = RefCell::new(Vec::new());
    let mut sampler = DiskSampler::new();
    let mounts = vec!["/".to_string(), "/".to_string(), "/missing".to_string()];
    let probe = |path: &str| -> std::io::Result<RawStatvfs> {
        calls.borrow_mut().push(path.to_string());
        if path == "/" {
            Ok(RawStatvfs { frsize: 4096, bsize: 4096, blocks: 1000, bavail: 250 })
        } else {
            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
        }
    };

    let samples = sampler.sample_with(&mounts, probe);
    assert_eq!(calls.borrow().as_slice(), &["/", "/missing"]);
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].mount, "/");
    assert_eq!(samples[0].total_bytes, 4_096_000);
    assert_eq!(samples[0].avail_bytes, 1_024_000);
    assert_eq!(samples[0].used_bytes, 3_072_000);
    assert_eq!(samples[0].free_pct, 25.0);
    assert!(sampler.should_log_error_at("/missing", std::time::Instant::now()));
    assert!(!sampler.should_log_error_at("/missing", std::time::Instant::now() + Duration::from_secs(10)));
    assert!(sampler.sample_with(&[], probe).is_empty());
}

#[test]
fn disk_free_pct_and_growth_window_edge_cases() {
    use hurld::schema::DiskSample;

    let mut cfg = test_cfg();
    cfg.rules = vec![
        RuleConfig {
            id: "disk-low".to_string(),
            description: "Low disk".to_string(),
            metric: "disk_free_pct".to_string(),
            scope: "per_mount".to_string(),
            group_scope: None,
            threshold: 15.0,
            consecutive: 2,
            severity: "major".to_string(),
            cooldown_sec: None,
            comms: Vec::new(),
            mounts: vec!["/".to_string()],
            comparator: None,
            growth_window_sec: None,
            route_owner: None,
            deep_probe: false,
            deep_probe_duration_ms: None,
        },
        RuleConfig {
            id: "disk-growth".to_string(),
            description: "Disk growth".to_string(),
            metric: "disk_growth_gib_per_min".to_string(),
            scope: "per_mount".to_string(),
            group_scope: None,
            threshold: 1.0,
            consecutive: 2,
            severity: "major".to_string(),
            cooldown_sec: None,
            comms: Vec::new(),
            mounts: Vec::new(),
            comparator: None,
            growth_window_sec: Some(60.0),
            route_owner: None,
            deep_probe: false,
            deep_probe_duration_ms: None,
        },
    ];
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let gib = 1_073_741_824_u64;
    let mk = |ts: &str, used_gib: u64, free_pct: f64| PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: ts.to_string(),
        interval_ms: 10_000,
        hotspots: Vec::new(),
        disks: vec![DiskSample {
            mount: "/".to_string(),
            total_bytes: 100 * gib,
            avail_bytes: (100 - used_gib) * gib,
            used_bytes: used_gib * gib,
            free_pct,
        }],
    };

    // t=0: single sample -> dt < 5s -> growth 0.0, disk-low streak 1
    assert!(eng.process_record(&mk("2026-12-10T04:00:00Z", 88, 12.0)).is_empty());
    // t=10s: +1 GiB in 10s = 6.0 GiB/min (growth streak 1), disk-low fires (streak 2)
    let a1 = eng.process_record(&mk("2026-12-10T04:00:10Z", 89, 11.0));
    assert_eq!(a1.len(), 1);
    assert_eq!(a1[0].rule_id, "disk-low");
    assert_eq!(a1[0].scope, "host");
    assert_eq!(a1[0].comm, "/");
    // t=20s: +1 GiB -> growth fires (streak 2)
    let a2 = eng.process_record(&mk("2026-12-10T04:00:20Z", 90, 10.0));
    assert_eq!(a2.len(), 1);
    assert_eq!(a2[0].rule_id, "disk-growth");
    assert!(a2[0].details.growth_gib_per_min.unwrap_or(0.0) >= 1.0);
    // Out-of-order / >600s gap / shrinking resets without panics or NaN
    assert!(eng.process_record(&mk("2026-12-10T04:20:00Z", 85, 15.0)).is_empty());
    eng.prune_disk_history(&[]);
}

#[test]
fn load_rules_rejects_invalid_comparator() {
    let td = TempDir::new().unwrap();
    let bad = td.path().join("bad.toml");
    fs::write(&bad, "[[rules]]\nid=\"r1\"\nmetric=\"disk_free_pct\"\nscope=\"per_mount\"\nthreshold=10.0\ncomparator=\"eq\"\n").unwrap();
    let err = load_rules(&bad).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
```

- **Change:**
  - `Cargo.toml`: add `[target.'cfg(unix)'.dependencies]\nlibc = "0.2"`.
  - `src/disk.rs` (new) + `src/lib.rs`: `RawStatvfs`, `DiskSampler::sample_mounts()` / `sample_with()` deduplicating `mountpoints`, using `libc::statvfs` on Unix, rate-limiting error logs to `stderr` (`60 s` per mount).
  - `src/schema.rs`: add `DiskSample { mount, total_bytes, avail_bytes, used_bytes, free_pct }`, `PerfRecord.disks`, `DefaultsConfig.mountpoints`, `RuleConfig.{mounts, comparator, growth_window_sec}`, and `AlarmDetails.{mount, free_pct, avail_gib, total_gib, growth_gib_per_min}`.
  - `src/watchdog.rs`: validate `comparator` in `load_rules()`; add `disk_history` + `prune_disk_history()` + `per_mount` branch in `process_record_with_context()`; add `comparator` evaluation (`"lte"` default for `"disk_free_pct"`, `"gte"` otherwise).
  - `src/main.rs` (`~main.rs:266-344`): keep `DiskSampler` in `cmd_run`; when `mountpoints` is non-empty, parse `PerfRecord`, attach `disks`, and write serialized JSON to `RotatingSink` before calling `engine.process_record_with_context(&rec)`.
  - `rules.toml`: add `mountpoints = ["/"]` and shadow-mode `disk-headroom-low`, `disk-headroom-critical`, `disk-growth-surge`.
- **Gates:** `cargo test --test watchdog_test`, `cargo test --test summary_test`, and `just check`.
- **Fences (tier-3):** Do not modify `bpf/`, `yeet/`, `src/summary.rs`, or `docs/recipes/`.
- **Commit message:** `feat(watchdog): add mountpoint disk headroom and growth-rate alerting`
- **Report:** Red `cargo test --test watchdog_test` output, green `just check` output, and any tree drift.

### Task s2: Add per-cgroup and comm CPU churn metrics and rules

- **After:** s1
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `bpf/host_perf.bpf.c` defines `PERF_OP_CPU_US = 7` and `PERF_OP_CTX_SWITCH = 8`, increases `perf_counts` `max_entries` to `32768`, adds a 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY` (`cpu_run_start`), and updates `tp_sched_switch` to record off-CPU context switches and bounded (`<= 60 s`) on-CPU microseconds per `(cgroup_id, prev_comm)`.
  - **c2:** `yeet/aggregator.js` maps ops `7` and `8` to `cpu_us` and `ctx_switch` in rows and `totals`, and includes `Math.trunc(r.cpu_us / 1000) + Math.trunc(r.ctx_switch / 10)` in `hotspotScore`.
  - **c3:** `src/schema.rs` and `src/watchdog.rs` deserialize `cpu_us` and `ctx_switch` (default `0`), evaluate `"cpu_pct"` (`(cpu_us / 10_000.0) / interval_sec`) and `"ctx_switch_per_s"` (`ctx_switch / interval_sec`) for both `per_comm` and `comm_group` scopes, and include optional `cpu_pct` and `ctx_switch` in `AlarmDetails`.
  - **c4:** `src/summary.rs` aggregates `cpu_us` and `ctx_switch`, weights them in row sorting, and renders `CPU%` and `CSW/s` columns in `hurld summary`.
  - **c5:** `rules.toml` includes shadow-mode default rules `cpu-churn-per-comm` (`cpu_pct >= 200.0`, `consecutive = 6`) and `ctx-switch-storm` (`ctx_switch_per_s >= 50000.0`, `consecutive = 3`).
  - **c6:** JS and Rust unit tests verify `cpu_us`/`ctx_switch` aggregation, hotspot ranking, watchdog rule firing (`per_comm` and `comm_group`), and `hurld summary` output, and `just check` passes.
- **Settled (do not re-open):**
  - `tp_sched_switch`: look up key `0` in `cpu_run_start` (`struct cpu_run_val { u64 start_ns; u32 pid; u32 _pad; }`). When `prev_pid > 0`: bump `PERF_OP_CTX_SWITCH` by `1` for `(cg_id, prev_comm)`; if `run->pid == prev_pid && now > run->start_ns`, compute `delta_ns = now - run->start_ns`; if `delta_ns <= 60ULL * 1000000000ULL` and `delta_us = delta_ns / 1000ULL` is `> 0`, bump `PERF_OP_CPU_US` by `delta_us` for `(cg_id, prev_comm)`. Always update `run->pid = next_pid; run->start_ns = now;` (`pid = 0` for idle swapper).
  - No per-`sched_switch` ringbuf traffic; all CPU churn stays in `perf_counts`.
  - Irix-mode CPU percentage: `(cpu_us / 10_000.0) / interval_sec`. Context-switch rate: `ctx_switch / interval_sec`.
  - `rules.toml` adds shadow-mode `cpu-churn-per-comm` (`metric = "cpu_pct"`, `scope = "per_comm"`, `threshold = 200.0`, `consecutive = 6`, `severity = "minor"`) and `ctx-switch-storm` (`metric = "ctx_switch_per_s"`, `scope = "per_comm"`, `threshold = 50000.0`, `consecutive = 3`, `severity = "major"`).
- **Preconditions:** Task `s1` landed; `just check-ci` is green; `bpf/`, `yeet/`, `src/`, `rules.toml`, and `tests/` are clean.
- **Tests first:** Append the tests below to `tests/aggregator.test.js`, `tests/watchdog_test.rs`, and `tests/summary_test.rs` and run `node --test tests/aggregator.test.js` and `cargo test --test watchdog_test --test summary_test` (red — ops `7`/`8`, `cpu_us`/`ctx_switch`, and `CPU%`/`CSW/s` do not exist yet):

```js
// Append to tests/aggregator.test.js
test("PerfAggregator decodes cpu_us and ctx_switch ops and weights CPU churn in hotspotScore", () => {
  const agg = new PerfAggregator();
  agg.addCounter(303n, 7, "rustc\0", 25_000_000); // 25s on-CPU => 250% over 10s
  agg.addCounter(303n, 8, "rustc\0", 120_000);   // 12k ctx_switch/s
  agg.addCounter(404n, 1, "rm", 100);            // low VFS noise

  const rec = agg.flush("2026-12-10T04:20:00Z", 10000, 10);
  assert.equal(rec.totals.cpu_us, 25_000_000);
  assert.equal(rec.totals.ctx_switch, 120_000);
  assert.equal(rec.hotspots[0].comm, "rustc");
  assert.equal(rec.hotspots[0].cpu_us, 25_000_000);
  assert.equal(rec.hotspots[0].ctx_switch, 120_000);
});
```

```rust
// Append to tests/watchdog_test.rs
#[test]
fn cpu_pct_and_ctx_switch_per_comm_and_comm_group() {
    let mut cfg = test_cfg();
    cfg.rules = vec![
        RuleConfig {
            id: "cpu-churn".to_string(),
            description: "CPU churn".to_string(),
            metric: "cpu_pct".to_string(),
            scope: "per_comm".to_string(),
            group_scope: None,
            threshold: 200.0,
            consecutive: 1,
            severity: "minor".to_string(),
            cooldown_sec: None,
            comms: Vec::new(),
            mounts: Vec::new(),
            comparator: None,
            growth_window_sec: None,
            route_owner: None,
            deep_probe: false,
            deep_probe_duration_ms: None,
        },
        RuleConfig {
            id: "csw-group".to_string(),
            description: "Context switch group".to_string(),
            metric: "ctx_switch_per_s".to_string(),
            scope: "comm_group".to_string(),
            group_scope: None,
            threshold: 50_000.0,
            consecutive: 1,
            severity: "major".to_string(),
            cooldown_sec: None,
            comms: vec!["worker".to_string()],
            mounts: Vec::new(),
            comparator: None,
            growth_window_sec: None,
            route_owner: None,
            deep_probe: false,
            deep_probe_duration_ms: None,
        },
    ];
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let alarms = eng.process_record(&make_record(
        "2026-12-10T04:20:00Z",
        vec![Hotspot {
            cgroup_id: "111".to_string(),
            comm: "worker".to_string(),
            cpu_us: 25_000_000, // 250% Irix over 10s
            ctx_switch: 600_000, // 60k/s over 10s
            ..Default::default()
        }],
    ));
    assert_eq!(alarms.len(), 2);
    assert_eq!(alarms[0].details.cpu_pct, Some(250.0));
    assert_eq!(alarms[0].details.ctx_switch, Some(600_000));
}
```

```rust
// Append to tests/summary_test.rs
#[test]
fn summary_renders_cpu_pct_and_csw_columns() {
    let records = vec![PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:20:00Z".to_string(),
        interval_ms: 10_000,
        hotspots: vec![Hotspot {
            cgroup_id: "111".to_string(),
            comm: "rustc".to_string(),
            cpu_us: 20_000_000, // 200.0%
            ctx_switch: 15_000, // 1500.0/s
            ..Default::default()
        }],
        disks: Vec::new(),
    }];
    let out = summarize(&records, &HashMap::new(), SummaryMode::Host);
    assert!(out.contains("CPU%"));
    assert!(out.contains("CSW/s"));
    assert!(out.contains("200.0"));
    assert!(out.contains("1500.0"));
}
```

- **Change:**
  - `bpf/host_perf.bpf.c`: add `PERF_OP_CPU_US = 7`, `PERF_OP_CTX_SWITCH = 8`, `perf_counts` `max_entries = 32768`, `cpu_run_start` `BPF_MAP_TYPE_PERCPU_ARRAY`, `bump_counter_comm()`, and `tp_sched_switch` CPU accounting.
  - `yeet/aggregator.js`: add `7: "cpu_us"` and `8: "ctx_switch"` to `OP_NAMES`, `emptyRow()`, `flush()` `totals`, and `hotspotScore()`.
  - `src/schema.rs`: add `cpu_us` / `ctx_switch` to `Hotspot`, and `cpu_pct` / `ctx_switch` to `AlarmDetails`.
  - `src/watchdog.rs`: add `"cpu_pct"` and `"ctx_switch_per_s"` to `metric_value()`, accumulate `agg.cpu_us` / `agg.ctx_switch` in `comm_group`, populate `AlarmDetails.{cpu_pct, ctx_switch}`.
  - `src/summary.rs`: accumulate `cpu_us` / `ctx_switch` in `AggRow`, add `v.cpu_us / 1000 + v.ctx_switch / 10` to sort score, and append `CPU%` and `CSW/s` columns.
  - `rules.toml`: add `cpu-churn-per-comm` and `ctx-switch-storm`.
- **Gates:** `node --test tests/aggregator.test.js`, `cargo test --test watchdog_test --test summary_test`, and `just check`. (Note: `make bpf` and `make check-load` are host-only.)
- **Fences (tier-3):** Do not modify `src/disk.rs`, `src/main.rs`, or `docs/recipes/`.
- **Commit message:** `feat(telemetry): add per-cgroup and comm CPU churn metrics`
- **Report:** Red test output, green `just check` output, and any tree drift.

### Task s3: Add documented exec agent-alert routing recipe

- **After:** s2
- **Seat:** docs
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `docs/recipes/exec-agent-routing.md` documents the `hurld-alarm/v1` stdin JSON schema (all top-level and `details` fields) and explains `redact_cgroups = true` behavior for multi-tenant or agent consumers.
  - **c2:** `docs/recipes/exec-agent-routing.md` includes a copy-pasteable `[[routes]]` snippet using `actions = ["log", "exec"]` and a `timeout`-wrapped `exec_command`, plus a standalone bridge script that reads stdin JSON, filters by severity, constructs a `(rule_id, scope, comm)` dedupe key, and forwards a structured payload.
  - **c3:** `docs/recipes/exec-agent-routing.md` documents a local dry-run test using `hurld watch --rules ... --input ...` against a minimal `hurld/v1` fixture so operators can verify routing without triggering a live host incident.
  - **c4:** `README.md`, `docs/design.md`, and a commented `[[routes]]` example in `rules.toml` link to `docs/recipes/exec-agent-routing.md`, with zero references to private or non-standalone external tools.
  - **c5:** `just check` and `uvx vantage-check docs/recipes/exec-agent-routing.md docs/design.md README.md` pass cleanly.
- **Settled (do not re-open):**
  - Generic and standalone: zero references to private or pack-specific tools; bridge script uses standard POSIX `sh` + `jq` (or Python 3) reading one `hurld-alarm/v1` JSON line from `stdin`.
  - Document `redact_cgroups = true` (container names become `ws-1`/`ws-2`, while `"host"` stays `"host"`), `exec_command = ["timeout", "5", "/usr/local/bin/hurld-agent-bridge"]`, severity filtering (`major` / `blocker`), and dedupe key `"${rule_id}:${scope}:${comm}"`.
  - Document all `hurld-alarm/v1` top-level fields (`schema`, `ts`, `rule_id`, `description`, `severity`, `metric`, `value`, `threshold`, `consecutive`, `scope`, `comm`, `route`, `actions`, `exec_command`, `redacted`, `details`, `deep_probe`, `deep_probe_error`) and `details` fields (VFS, D-state, disk, and CPU).
- **Preconditions:** Task `s2` landed; `just check-ci` is green.
- **Tests first:** Run `uvx vantage-check docs/recipes/exec-agent-routing.md docs/design.md README.md` (fails because `docs/recipes/exec-agent-routing.md` does not exist yet).
- **Change:**
  - `docs/recipes/exec-agent-routing.md` (**new**): write payload contract, `[[routes]]` snippet, standalone bridge script, and `hurld watch --rules <path> --input <fixture.ndjson> --window-min 60` dry-run procedure.
  - `README.md`, `docs/design.md`: link `docs/recipes/exec-agent-routing.md` and mention disk headroom + `CPU%` / `CSW/s` columns.
  - `rules.toml`: add commented `exec_command` example beneath `[[routes]]` pointing to `docs/recipes/exec-agent-routing.md`.
- **Gates:** `just check`, `uvx vantage-check docs/recipes/exec-agent-routing.md docs/design.md README.md`, and executing the documented `cargo run -- watch --rules ... --input ... --window-min 60` dry-run command against a temporary fixture.
- **Fences (tier-3):** Do not modify `src/`, `bpf/`, `yeet/`, or `tests/`.
- **Commit message:** `docs(routing): add standalone exec agent-alert routing recipe`
- **Report:** `just check` output, `vantage-check` output, and dry-run `hurld watch` output.

## Ships with

- **Unit tests:** `tests/watchdog_test.rs` (disk sampling, `disk_free_pct`, sliding-window `disk_growth_gib_per_min` + degenerate cases, `comparator` validation, `cpu_pct` + `ctx_switch_per_s` in `per_comm` and `comm_group`), `tests/summary_test.rs` (`CPU%` and `CSW/s` formatting), and `tests/aggregator.test.js` (ops `7`/`8` decoding and `hotspotScore`).
- **Docs & config:** `docs/recipes/exec-agent-routing.md`, `README.md`, `docs/design.md`, and `rules.toml` (`mountpoints = ["/"]`, 5 shadow-mode rules, commented `exec_command` route example).
- **Cheap and yours:** rate-limiter map structure in `src/disk.rs`, exact table column widths in `src/summary.rs`, and choice of POSIX `sh` + `jq` vs. Python 3 for the standalone bridge script in `docs/recipes/exec-agent-routing.md`.
- **Stop and ask:** none — all design rulings (`D1`–`D4`) are settled in `docs/design/disk-cpu-churn-and-exec-routing.md`.

## Don't

- Don't add external crates (`sysinfo`, `nix`) for disk sampling; use `libc::statvfs` already locked in `Cargo.lock`.
- Don't emit per-`sched_switch` ringbuf events; keep CPU churn aggregated in `perf_counts`.
- Don't include private or pack-specific tool names in `docs/recipes/exec-agent-routing.md` or `rules.toml`.
- Don't require `yeetd`, `clang`, `bpftool`, or kernel BTF in `just check` or `just test`.
