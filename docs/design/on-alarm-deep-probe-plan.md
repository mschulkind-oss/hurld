---
status: accepted
stage: DECIDED
next: "Build Stage 2 deep-probe wiring and unit tests (Task s1)"
depends-on:
  - docs/design/on-alarm-deep-probe.md
planning-actions: none
---

# Plan: Attach Stage 2 deep-probe hotspots to live alarms without stalling Stage 1

**Status:** 2026-12-10. Completed against the tree, written against `d1ef188`.
**Design:** [`on-alarm-deep-probe.md`](on-alarm-deep-probe.md).
Precedence: the design wins on behavior, the tree wins on fact, this file is advice and is the first thing to be wrong.

**Stop and report; do not commit** if any of the following occur:
- a predicted failing test passes or fails for a different reason than stated;
- a file named in the task is dirty with someone else's work;
- a named symbol (`WatchdogEngine::process_record`, `dispatch_alarm`, `LogTailer`, `RotatingSink`) is missing;
- the change requires editing a file outside the task's fence (for example `bpf/` or `yeet/`);
- a gate (`just check-ci`) fails outside the task's scope.

## Map

| Path | Change |
| :--- | :--- |
| `src/schema.rs` | Add `DefaultsConfig` deep-probe fields, `RuleConfig` `deep_probe` / `deep_probe_duration_ms`, and `AlarmEvent` `deep_probe` / `deep_probe_error` |
| `src/cgroup.rs` | Add `default_deep_probe_script()` |
| `src/watchdog.rs` | Add `TriggeredAlarm`, `WatchdogEngine::process_record_with_context()`, `scrub_deep_probe_redaction()`, and single-flight `DeepProbeRunner` |
| `src/main.rs` | Add `--deep-probe-script` (`Run`, `Watch`) and `--yeet-bin` (`Watch`); wire off-thread probe dispatch and output `Mutex` in `cmd_run` and `cmd_watch --follow`; join in-flight probe on `cmd_run` EOF |
| `tests/watchdog_test.rs` | Update struct literals in `test_cfg()` / `dispatch_log_and_exec()`; add unit tests for schema defaults, target selection, redaction scrubbing, single-flight skip, and failure/timeout fallback |
| `README.md`, `rules.toml` | Document `deep_probe` rule options and `--deep-probe-script` / `--yeet-bin` CLI flags |
| `tests/run_watch_e2e_test.rs` | **new** — binary E2E tests for `hurld run`, `hurld watch --follow` across rotation, and one-shot `hurld watch` using a mock `yeet` script |

## Reuse

- `src/cgroup.rs::default_yeet_script()` (`~cgroup.rs:39-45`) — mirror exact `~/.local/share/hurld/yeet/deep_probe.js` → `yeet/deep_probe.js` fallback for `default_deep_probe_script()`.
- `src/watchdog.rs::WatchdogEngine::process_record()` (`~watchdog.rs:123-256`) — keep its signature returning `Vec<AlarmEvent>` by delegating to `process_record_with_context()`. Existing unit tests call `process_record()` directly.
- `src/watchdog.rs::dispatch_alarm()` (`~watchdog.rs:259-278`) — reuse for `log` / `notify` / `exec`; serialize calls to `dispatch_alarm` and `println!` with a shared `Arc<Mutex<()>>`.
- `tests/watchdog_test.rs::make_record()` and `test_cfg()` (`~watchdog_test.rs:13-75`) — reuse for new unit tests.
- `tests/rotation_test.rs::cli_pipes_stdin_and_rotates()` (`~rotation_test.rs:93-123`) — mirror `Command::new(env!("CARGO_BIN_EXE_hurld"))` + `TempDir` pattern for `tests/run_watch_e2e_test.rs`.

## House style

- Rust 2024 edition (`Cargo.toml:4`); `cargo clippy --all-targets -- -D warnings` (`Justfile:17`).
- Optional serialized fields on `AlarmEvent` use `#[serde(skip_serializing_if = "Option::is_none")]`, matching `AlarmDetails` (`src/schema.rs:184-200`).
- No `tokio` or async runtime; use `std::thread::spawn`, `std::sync::atomic::AtomicBool`, and `std::sync::Mutex` (zero new crate dependencies).

## Traps

- **Struct literals in `tests/watchdog_test.rs`:** `test_cfg()` (`~watchdog_test.rs:22-75`, which already includes `group_scope: None`) and `dispatch_log_and_exec()` (`~watchdog_test.rs:121-143`) construct `DefaultsConfig`, `RuleConfig`, and `AlarmEvent` without `..Default::default()`. Adding fields breaks compilation until updated.
- **Redaction must scrub `top_leaves` and `top_stacks`, not only `target`:** `yeet/deep_probe_lib.js:330-370` emits `cgroup_id` on every `top_leaves` and `top_stacks` element in addition to `target.cgroup_path` and `target.cgroup_id`. Scrubbing only `target` leaves raw `cgroup_id`s if a probe script omits redaction.
- **`hurld watch --follow` seeks to EOF on first open (`src/tailer.rs:44-46`) and polls 1 s when missing (`src/main.rs:147-149`):** In `tests/run_watch_e2e_test.rs`, create `metrics.ndjson` *before* spawning `hurld watch --follow`, wait briefly after spawn so `LogTailer::open()` completes at offset 0, then append pre-rotation records, rotate, and append post-rotation records.
- **Timeout clamping:** Clamp `deep_probe_duration_ms >= 100`, `deep_probe_freq >= 1`, `deep_probe_top >= 1`, and `deep_probe_timeout_ms >= deep_probe_duration_ms + 2000` so a per-rule `deep_probe_duration_ms` override longer than 15 000 ms is never killed early.
- **Child cleanup on timeout:** Kill via `child.kill()` + `child.wait()` on the `Child` handle owned by the worker thread; never leave zombie `yeet` processes or kill by name.

## Tasks

### Task s1: Stage 2 deep-probe wiring and unit tests

- **After:** none
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `RuleConfig` supports `deep_probe` (default `false`) and optional `deep_probe_duration_ms`, `DefaultsConfig` supports `deep_probe_duration_ms` (5000), `deep_probe_freq` (499), `deep_probe_top` (10), and `deep_probe_timeout_ms` (15000), and existing `rules.toml` loads unchanged.
  - **c2:** `AlarmEvent` serializes optional `deep_probe` and `deep_probe_error` fields (omitted when `None`), and preserves byte-compatible output when `deep_probe = false`.
  - **c3:** `hurld run` and `hurld watch --follow` accept `--deep-probe-script` (and `hurld watch` accepts `--yeet-bin`), resolve the default script via `default_deep_probe_script()`, and invoke the deep probe off-thread with a single-flight guard and timeout without blocking Stage 1 reads.
  - **c4:** Redacted routes pass `--redact-cgroups` to the deep probe and scrub any raw `cgroup_path` or `cgroup_id` in Rust before attaching `deep_probe` to `AlarmEvent`.
  - **c5:** Probe spawn errors, timeouts, non-zero exits, invalid JSON, or single-flight skips record `deep_probe_error` and still dispatch the alarm; historical one-shot `hurld watch` (without `--follow`) never invokes the deep probe.
  - **c6:** Unit tests verify schema defaults, redaction scrubbing, single-flight skip, failure/timeout fallback, and hotspot attachment, and `just check` passes.
- **Settled (do not re-open):**
  - `[defaults]` adds `deep_probe_duration_ms: u64 = 5000`, `deep_probe_freq: u64 = 499`, `deep_probe_top: usize = 10`, `deep_probe_timeout_ms: u64 = 15000`. `[[rules]]` adds `deep_probe: bool = false`, `deep_probe_duration_ms: Option<u64> = None`.
  - `AlarmEvent` adds `deep_probe: Option<serde_json::Value>` and `deep_probe_error: Option<String>`, both `#[serde(skip_serializing_if = "Option::is_none")]`.
  - `per_comm` passes `--cgroup-id <id>` when `target_cgroup_id` is a positive numeric ID (`!= "0"`). `comm_group` passes `--cgroup-id <id>` if all matched hotspots in the firing tick share one positive `cgroup_id`, otherwise omits `--cgroup-id`.
  - When `alarm.redacted` is `true`, pass `--redact-cgroups` to `deep_probe.js` and scrub any non-null `target.cgroup_path`, `target.cgroup_id`, and `top_leaves[*].cgroup_id` / `top_stacks[*].cgroup_id` not matching `ws-*`, `host`, or `all-jails`, and force `redacted: true`.
  - Single-flight `Arc<AtomicBool>` allows at most one active Stage 2 probe per `hurld` process; concurrent `deep_probe = true` alarms dispatch immediately with `deep_probe_error = Some("skipped: probe already in flight".into())`.
  - Probe spawn errors, timeouts (`"timeout after <N>ms"`), non-zero exits, empty stdout, invalid JSON, or `schema != "hurld-deep-probe/v1"` record `deep_probe_error`, log to `stderr`, and still dispatch the alarm.
  - Live-only: `hurld run` and `hurld watch --follow` invoke Stage 2; one-shot `hurld watch` never spawns `yeet`. `cmd_run` joins any in-flight Stage 2 worker thread on Stage 1 EOF before exiting.
- **Preconditions:** `just check-ci` is green on `d1ef188`; `src/` and `tests/watchdog_test.rs` are clean.
- **Tests first:** Append the unit tests below to `tests/watchdog_test.rs` (update `test_cfg()` and `dispatch_log_and_exec()` for the new fields) and run `cargo test --test watchdog_test` (red — new symbols and fields do not exist yet):

```rust
#[test]
fn deep_probe_defaults_and_backwards_compat() {
    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    assert_eq!(cfg.defaults.deep_probe_duration_ms, 5000);
    assert_eq!(cfg.defaults.deep_probe_freq, 499);
    assert_eq!(cfg.defaults.deep_probe_top, 10);
    assert_eq!(cfg.defaults.deep_probe_timeout_ms, 15_000);
    assert!(cfg.rules.iter().all(|r| !r.deep_probe));

    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let alarms = eng.process_record(&make_record(
        "2026-12-10T04:00:00Z",
        vec![Hotspot {
            cgroup_id: "999".to_string(),
            comm: "nix-daemon".to_string(),
            max_stall_ms: 600,
            ..Default::default()
        }],
    ));
    let json = serde_json::to_value(&alarms[0]).unwrap();
    assert!(json.get("deep_probe").is_none());
    assert!(json.get("deep_probe_error").is_none());
}

#[test]
fn per_comm_and_comm_group_target_selection() {
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 1;
    cfg.rules[0].deep_probe = true;
    cfg.rules[1].consecutive = 1;
    cfg.rules[1].deep_probe = true;
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    // Single cgroup across comm_group -> both per_comm and comm_group target 111
    let triggered = eng.process_record_with_context(&make_record(
        "2026-12-10T04:00:00Z",
        vec![Hotspot {
            cgroup_id: "111".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        }],
    ));
    assert_eq!(triggered.len(), 2);
    assert!(triggered.iter().all(|t| t.target_cgroup_id.as_deref() == Some("111")));

    // Multiple cgroups in comm_group -> comm_group omits target_cgroup_id
    let triggered2 = eng.process_record_with_context(&make_record(
        "2026-12-10T04:20:00Z",
        vec![
            Hotspot { cgroup_id: "111".to_string(), comm: "worker".to_string(), btrfs_wlock: 100_000, ..Default::default() },
            Hotspot { cgroup_id: "222".to_string(), comm: "git".to_string(), btrfs_wlock: 100_000, ..Default::default() },
        ],
    ));
    let group = triggered2.iter().find(|t| t.event.rule_id == "container-budget").unwrap();
    assert_eq!(group.target_cgroup_id, None);
}

#[test]
fn redaction_scrubs_target_and_hotspots() {
    let mut report = serde_json::json!({
        "schema": "hurld-deep-probe/v1",
        "redacted": false,
        "target": { "cgroup_path": "/sys/fs/cgroup/yolo-secret", "cgroup_id": "12345" },
        "total_samples": 10,
        "top_leaves": [{ "symbol": "ext4_sync", "cgroup_id": "12345", "samples": 5 }],
        "top_stacks": [{ "frames": ["ext4_sync"], "cgroup_id": "ws-1", "samples": 5 }]
    });
    hurld::watchdog::scrub_deep_probe_redaction(&mut report);
    assert_eq!(report["redacted"], true);
    let dumped = serde_json::to_string(&report).unwrap();
    assert!(!dumped.contains("yolo-secret"));
    assert!(!dumped.contains("12345"));
    assert_eq!(report["top_stacks"][0]["cgroup_id"], "ws-1");
}

#[test]
fn single_flight_and_failure_fallback_still_dispatch() {
    use std::sync::{Arc, Mutex};
    use hurld::watchdog::{DeepProbeRunner, dispatch_triggered_alarm};

    let td = TempDir::new().unwrap();
    let log_path = td.path().join("alarms.ndjson");
    let runner = DeepProbeRunner::new(
        Path::new("/nonexistent-yeet-bin").to_path_buf(),
        Path::new("yeet/deep_probe.js").to_path_buf(),
        DefaultsConfig::default(),
    );
    let out_lock = Arc::new(Mutex::new(()));
    let triggered = hurld::watchdog::TriggeredAlarm {
        event: AlarmEvent {
            schema: SCHEMA_ALARM.to_string(),
            ts: "2026-12-10T04:00:00Z".to_string(),
            rule_id: "wlock-storm".to_string(),
            description: String::new(),
            severity: "major".to_string(),
            metric: "btrfs_wlock_per_s".to_string(),
            value: 20_000.0,
            threshold: 10_000.0,
            consecutive: 1,
            scope: "host".to_string(),
            comm: "worker".to_string(),
            route: "default".to_string(),
            actions: vec!["log".to_string()],
            exec_command: None,
            redacted: false,
            details: AlarmDetails::default(),
            deep_probe: None,
            deep_probe_error: None,
        },
        deep_probe: true,
        deep_probe_duration_ms: Some(200),
        target_cgroup_id: Some("111".to_string()),
    };

    let handle = dispatch_triggered_alarm(triggered.clone(), Some(&runner), &log_path, &out_lock, false);
    if let Some(h) = handle {
        h.join().unwrap();
    }
    let line = fs::read_to_string(&log_path).unwrap();
    let saved: AlarmEvent = serde_json::from_str(line.trim()).unwrap();
    assert!(saved.deep_probe.is_none());
    assert!(saved.deep_probe_error.is_some());
}
```

- **Change:**
  - `src/schema.rs` (`~lines 88-182`): extend `DefaultsConfig`, `RuleConfig`, and `AlarmEvent` (derive `Default` on `AlarmEvent` for test ergonomics).
  - `src/cgroup.rs` (`~line 45`): add `pub fn default_deep_probe_script() -> PathBuf` mirroring `default_yeet_script()`.
  - `src/watchdog.rs`:
    - Add `pub struct TriggeredAlarm { pub event: AlarmEvent, pub deep_probe: bool, pub deep_probe_duration_ms: Option<u64>, pub target_cgroup_id: Option<String> }`.
    - Add `WatchdogEngine::process_record_with_context(&mut self, rec: &PerfRecord) -> Vec<TriggeredAlarm>` tracking `target_cgroup_id` (`per_comm`: positive numeric `h.cgroup_id`; `comm_group`: single shared positive `cgroup_id` across matched hotspots, else `None`), and delegate `process_record()` to it.
    - Add `pub fn scrub_deep_probe_redaction(report: &mut serde_json::Value)` (cheap: any simple placeholder such as `"[redacted]"` for non-allowed `cgroup_path` / `cgroup_id` values).
    - Add `pub struct DeepProbeRunner` owning `yeet_bin`, `script_path`, `defaults`, and `in_flight: Arc<AtomicBool>`, plus `pub fn dispatch_triggered_alarm(triggered: TriggeredAlarm, runner: Option<&DeepProbeRunner>, alarms_log: &Path, out_lock: &Arc<Mutex<()>>, emit_stdout: bool) -> Option<JoinHandle<()>>`.
    - Worker thread polls `child.try_wait()` with short sleeps (cheap: ~20 ms) up to clamped `deep_probe_timeout_ms`, kills child on timeout, validates `schema == "hurld-deep-probe/v1"`, scrubs if `event.redacted`, then acquires `out_lock` to call `dispatch_alarm` and optionally `println!`.
  - `src/main.rs`:
    - Add `#[arg(long)] deep_probe_script: Option<PathBuf>` to `Commands::Run` and `Commands::Watch`, and `#[arg(long, default_value = "yeet")] yeet_bin: PathBuf` to `Commands::Watch`.
    - In `cmd_watch`: pass `None` for `runner` when `!follow`; pass `Some(&runner)` when `follow`.
    - In `cmd_run`: track `active_probe: Option<JoinHandle<()>>` (joining finished handle before spawning next or at EOF before `child.wait()`).
  - `README.md`, `rules.toml`: document `deep_probe` / `deep_probe_duration_ms` / `[defaults]` keys and `--deep-probe-script` / `--yeet-bin`.
- **Gates:** `cargo test --test watchdog_test` and `just check`.
- **Fences (tier-3):** Do not create `tests/run_watch_e2e_test.rs` (Task s2) and do not modify `bpf/` or `yeet/`.
- **Commit message:** `feat(watchdog): wire Stage 2 on-alarm deep probe`
- **Report:** Red `cargo test --test watchdog_test` output, green `just check` output, and any tree drift.

### Task s2: End-to-end binary tests for `hurld run` and `hurld watch --follow`

- **After:** s1
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** An E2E test runs `hurld run` with a temporary mock `yeet` executable that emits `hurld/v1` NDJSON, verifies `metrics.ndjson` rotates into `metrics.ndjson.1`, and verifies a sustained-window rule with `deep_probe = true` invokes the mock deep probe and attaches `hurld-deep-probe/v1` hotspots to `hurld-alarm/v1` on stdout and in `alarms.ndjson`.
  - **c2:** An E2E test verifies that a redacted route passes `--redact-cgroups` to the mock deep probe and emits no raw container name or cgroup path in the resulting `hurld-alarm/v1`.
  - **c3:** An E2E test verifies that when the mock deep probe exits non-zero, `hurld run` still dispatches the `hurld-alarm/v1` event with `deep_probe_error` populated and `deep_probe` absent.
  - **c4:** An E2E test runs `hurld watch --follow`, rotates `metrics.ndjson` (rename and create new inode) mid-stream, appends post-rotation records completing a sustained window, and verifies the enriched `hurld-alarm/v1` is emitted.
  - **c5:** An E2E test runs one-shot `hurld watch` (without `--follow`) on a rule with `deep_probe = true` and verifies the alarm fires without invoking the mock deep probe.
  - **c6:** `just test` and `just check` pass deterministically without kernel BTF, `clang`, or `yeetd`.
- **Settled (do not re-open):**
  - Mock `yeet` is an executable POSIX `sh` script in `TempDir` passed via `--yeet-bin`; tests must pass in unprivileged containers and CI without Linux BTF, `clang`, or `yeetd`.
  - `hurld run` E2E verifies `metrics.ndjson` + `metrics.ndjson.1` rotation, sustained-window firing, `--cgroup-id` and `--redact-cgroups` flags passed to Stage 2, hotspot attachment on stdout and `alarms.ndjson`, redaction scrubbing, and `deep_probe_error` fallback when Stage 2 exits non-zero.
  - `hurld watch --follow` E2E verifies rotation-safe live tailing across rename + new inode and enriched `hurld-alarm/v1` emission; one-shot `hurld watch` fires the alarm without invoking Stage 2.
- **Preconditions:** Task s1 landed; `cargo run -- run --help` and `cargo run -- watch --help` show `--deep-probe-script` (and `--yeet-bin` on `watch`).
- **Tests first:** Create `tests/run_watch_e2e_test.rs` covering all 5 cases below and run `cargo test --test run_watch_e2e_test`:
  1. `hurld_run_rotates_and_attaches_deep_probe` — mock `yeet` emits 3 `hurld/v1` lines (exceeding `--max-bytes` to trigger `metrics.ndjson.1`), Stage 2 records args to a sidecar file and prints `hurld-deep-probe/v1`; asserts `metrics.ndjson.1` exists, Stage 2 received `--cgroup-id`, and both stdout and `alarms.ndjson` contain the attached `deep_probe` hotspots.
  2. `hurld_run_redacts_deep_probe` — redacted route (`redact_cgroups = true`) verifies Stage 2 received `--redact-cgroups` and emitted `hurld-alarm/v1` contains neither the container name nor raw `cgroup_id`.
  3. `hurld_run_dispatches_alarm_on_probe_failure` — Stage 2 exits `1`; asserts `hurld-alarm/v1` is still written to stdout and `alarms.ndjson` with `deep_probe` absent and `deep_probe_error` populated.
  4. `hurld_watch_follow_across_rotation_attaches_deep_probe` — pre-create `metrics.ndjson`, spawn `hurld watch --follow`, sleep ~200 ms for `LogTailer::open()`, append pre-rotation line, rename to `metrics.ndjson.1` and create new `metrics.ndjson` with post-rotation line completing `consecutive = 2`, wait with bounded timeout for alarm on stdout / `alarms.ndjson`, then kill child cleanly via `child.kill()` + `child.wait()`.
  5. `hurld_watch_oneshot_never_invokes_deep_probe` — run `hurld watch` (no `--follow`) with `deep_probe = true`; assert alarm fires and Stage 2 sidecar marker file was never created.
- **Change:** `tests/run_watch_e2e_test.rs` (new).
- **Gates:** `cargo test --test run_watch_e2e_test` and `just check`.
- **Fences (tier-3):** Touch only `tests/run_watch_e2e_test.rs`; do not modify `src/`, `bpf/`, or `yeet/`.
- **Commit message:** `test(e2e): add hurld run and watch --follow integration tests`
- **Report:** `cargo test --test run_watch_e2e_test` output and `just check` output.

## Ships with

- **Unit tests (`tests/watchdog_test.rs`):** schema defaults & backwards compat, `per_comm` / `comm_group` target selection, Rust-side redaction scrubbing, single-flight skip, and failure/timeout fallback.
- **Integration tests (`tests/run_watch_e2e_test.rs`):** `hurld run` rotation + attachment, redaction, probe failure fallback, `hurld watch --follow` across inode rotation, and one-shot `hurld watch` no-probe.
- **Docs & config:** `README.md` (document `deep_probe` rule option and `--deep-probe-script` / `--yeet-bin` CLI flags) and `rules.toml` (document optional `[defaults]` and `[[rules]]` `deep_probe` keys in comments). `docs/design.md` already describes Stage 2 on-alarm deep probing and needs no edits.
- **CLI surfaces:** `hurld run --deep-probe-script`, `hurld watch --deep-probe-script`, `hurld watch --yeet-bin`.
- **Cheap and yours:** placeholder string used by `scrub_deep_probe_redaction()`, worker thread poll interval (~20 ms) for `child.try_wait()`, and mock `yeet` `sh` script structure in `tests/run_watch_e2e_test.rs`.
- **Stop and ask:** none — all design rulings (`D1`–`D5`) are settled in `docs/design/on-alarm-deep-probe.md`.

## Don't

- Don't modify `bpf/host_perf.bpf.c`, `bpf/deep_probe.bpf.c`, or `yeet/*.js`.
- Don't change `WatchdogEngine::process_record` return type (`Vec<AlarmEvent>`); keep it delegating to `process_record_with_context`.
- Don't add a `tokio` or async runtime; `std::thread::spawn` + `Arc<AtomicBool>` + `Arc<Mutex<()>>` matches the synchronous binary with zero new dependencies.
