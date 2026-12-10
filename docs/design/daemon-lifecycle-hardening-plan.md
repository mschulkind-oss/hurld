---
status: accepted
stage: DECIDED
next: "Build graceful signal shutdown and child process-group reaping (Task s1)"
depends-on:
  - docs/design/daemon-lifecycle-hardening.md
planning-actions: none
---

# Plan: Harden hurld daemon lifecycle with signal reaping, live rules reload, and cgroup backoff

**Status:** 2026-12-10. Completed against the tree, written against `413c01d`.
**Design:** [`daemon-lifecycle-hardening.md`](daemon-lifecycle-hardening.md).
Precedence: the design wins on behavior, the tree wins on fact, this file is advice and is the first thing to be wrong.

**Stop and report; do not commit** if any of the following occur:
- a predicted failing test passes or fails for a different reason than stated;
- a file named in the task is dirty with someone else's work;
- a named symbol (`WatchdogEngine`, `DeepProbeRunner`, `RotatingSink::flush`, `build_cgroup_map`, `LogTailer`) is missing;
- the change requires editing a file outside the task's fence (for example `bpf/` or `yeet/`);
- a gate (`just check-ci`) fails outside the task's scope.

## Map

| Path | Change |
| :--- | :--- |
| `Cargo.toml` | Add `[target.'cfg(unix)'.dependencies] libc = "0.2"` (already locked at `0.2.191` in `Cargo.lock`) |
| `src/signal.rs` | **new** — Unix self-pipe (`pipe2`, `sigaction`, `poll`) signal handler (`SignalPipe`, `SignalEvent`, `send_sigterm`, `send_sigkill`) |
| `src/lib.rs` | Export `pub mod signal;` |
| `src/watchdog.rs` | Add `ReloadSummary`, `WatchdogEngine::reload_config()`, `WatchdogEngine::cg_map()`, and `DeepProbeRunner::set_defaults()` |
| `src/cgroup.rs` | Add `CgroupRefreshPolicy` with virtual-clock `Instant` decision and recording API |
| `src/main.rs` | Wire `SignalPipe`, `process_group(0)`, non-blocking `poll` + 5000 ms grace / `SIGKILL` escalation, `SIGHUP` live reload, and `CgroupRefreshPolicy` into `cmd_run` and `cmd_watch --follow` |
| `hurld.service.in` | Add `ExecReload=/bin/kill -HUP $MAINPID` |
| `tests/signal_lifecycle_test.rs` | **new** — Process-level integration tests for `SIGTERM`/`SIGINT` process-group reaping, `SIGKILL` escalation, `RotatingSink` flush, crash exit `1`, `watch --follow` signal exit, and `SIGHUP` live reload |
| `tests/watchdog_test.rs` | Add unit tests for `WatchdogEngine::reload_config()` |
| `tests/cgroup_backoff_test.rs` | **new** — Deterministic virtual-clock unit tests for `CgroupRefreshPolicy` |

## Reuse

- `src/sink.rs::RotatingSink::flush()` (`~sink.rs:109-114`) — call explicitly before exit on `hurld run` graceful shutdown and unexpected collector EOF.
- `src/watchdog.rs::load_rules()` (`watchdog.rs:19-22`) — call on `SIGHUP` before `engine.reload_config(cfg)` so parse/I/O errors abort before mutating `WatchdogEngine`.
- `src/watchdog.rs::dispatch_triggered_alarm_checked()` (`watchdog.rs:571`) — preserve existing `active_probe` join and `broken_pipe` `Arc<AtomicBool>` checks in `cmd_run` and `cmd_watch --follow`.
- `src/cgroup.rs::default_alarms_log()` and `expand_tilde()` (`~cgroup.rs:13-29`) — reuse when recomputing `alarms_log` from `cfg.defaults.alarms_log` after `SIGHUP` reload.
- `tests/broken_pipe_test.rs::hurld_bin()`, `write_test_rules()`, `sample_metric_line()` (`~broken_pipe_test.rs:14-49`) — mirror `Command::new(env!("CARGO_BIN_EXE_hurld"))` + `TempDir` + POSIX `sh` mock `yeet` script pattern for `tests/signal_lifecycle_test.rs`.
- `tests/watchdog_test.rs::test_cfg()` and `make_record()` (`~watchdog_test.rs:16-83`) — reuse for `WatchdogEngine::reload_config()` unit tests.

## House style

- Rust 2024 edition (`Cargo.toml:4`); `cargo clippy --all-targets -- -D warnings` (`Justfile:17`).
- No `tokio` or async runtime; use `libc::{pipe2, sigaction, poll, kill}` directly with `std::os::unix::process::CommandExt::process_group(0)`.
- Confine `unsafe` blocks to `src/signal.rs` with concise `// SAFETY:` comments so `clippy` passes with `-D warnings`.

## Traps

- **Non-blocking stdout splits lines:** Setting `O_NONBLOCK` on `yeet`'s stdout pipe means a single `read(2)` can return a partial NDJSON line or `EAGAIN`. Accumulate bytes in a persistent `Vec<u8>` buffer and process only complete `\n`-terminated lines (flushing any non-empty trailing line at EOF).
- **`BufReader::read_until` swallows `EINTR`:** Remove `BufReader::read_until` from `cmd_run`; `poll([yeet_stdout_fd, sig_read_fd], timeout)` with `O_NONBLOCK` is required so `SIGTERM`/`SIGINT`/`SIGHUP` wake the loop immediately during a 10 s idle interval.
- **Grandchild processes holding stdout open in tests:** A mock `yeet` `sh` script that spawns `sleep 60` in the background inherits stdout. `process_group(0)` + `kill(-child_pgid, ...)` reaps both `sh` and `sleep`. Assert the grandchild PID is gone via `kill(pid, 0)` returning `ESRCH` — never use `pkill` or `killall`.
- **`SIGKILL` test race on `trap '' TERM`:** In POSIX `sh`, install `trap '' TERM` *before* emitting the first ready line so the test does not send `SIGTERM` before the trap is active.
- **`hurld watch --follow` sleep loops (`src/main.rs:184-186, 227-233`):** Both the 1 s wait while `!input_path.exists()` and the 500 ms idle wait on `LogTailer::readline() == Ok(None)` must poll `sig_read_fd` instead of calling `thread::sleep`, otherwise `SIGTERM`/`SIGINT`/`SIGHUP` stall up to 1 s.
- **Updating `DeepProbeRunner` defaults on `SIGHUP`:** `DeepProbeRunner` (`src/watchdog.rs:420-425`) holds `defaults: DefaultsConfig` alongside `in_flight: Arc<AtomicBool>`. Replacing `DeepProbeRunner` would reset `in_flight` while a Stage 2 probe runs; add `DeepProbeRunner::set_defaults(&mut self, defaults: DefaultsConfig)` (wrapping `defaults` in `Arc<std::sync::Mutex<DefaultsConfig>>` or updating in place).
- **Preserve `broken_pipe` handling (`src/main.rs:295-299, 336-340`):** When `broken_pipe` flips true in `cmd_run`, still terminate/reap the child process group cleanly before returning `Ok(())`.

## Tasks

### Task s1: Graceful signal shutdown and child process-group reaping

- **After:** none
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `hurld` installs a Unix self-pipe signal handler for `SIGTERM`, `SIGINT`, and `SIGHUP` using `libc` (`pipe2`, `sigaction`, `poll`) with no new crates beyond `libc = "0.2"` (already in `Cargo.lock`).
  - **c2:** `hurld run` spawns the `yeet` child with `process_group(0)` and reads its stdout via non-blocking `poll` with partial-line buffering so signals wake the loop immediately even when no lines arrive.
  - **c3:** On `SIGTERM` or `SIGINT`, `hurld run` sends `SIGTERM` to `-child_pgid`, drains remaining stdout lines into `RotatingSink` up to a 5000 ms grace deadline, escalates to `SIGKILL` on `-child_pgid` if the deadline expires or a second signal arrives, reaps the child, calls `sink.flush()`, and exits with status `0`.
  - **c4:** When `yeet` exits non-zero without a shutdown signal, `hurld run` still flushes the sink and exits with status `1`.
  - **c5:** `hurld watch --follow` wakes on `SIGTERM`/`SIGINT` (both while waiting for the input file to appear and while tailing) and exits cleanly with status `0`.
  - **c6:** Integration tests verify process-group reaping (including a grandchild process), `SIGKILL` escalation for a `SIGTERM`-ignoring child, flushed metrics in `metrics.ndjson`, and clean `watch --follow` shutdown, and `just check` passes.
- **Settled (do not re-open):**
  - Self-pipe (`pipe2(O_NONBLOCK | O_CLOEXEC)`) + `sigaction` (without `SA_RESTART`) for `SIGTERM` (`b'T'`), `SIGINT` (`b'I'`), `SIGHUP` (`b'H'`), ignoring `EAGAIN` on pipe write.
  - `hurld run` spawns `yeet` with `CommandExt::process_group(0)` (`child_pgid == child.id()`).
  - First `SIGTERM`/`SIGINT` logs `hurld: received <SIG>, shutting down child process group <pgid>` to `stderr`, sends `kill(-child_pgid, SIGTERM)` (ignoring `ESRCH`), sets `shutdown_deadline = now + 5000 ms` (`DEFAULT_SHUTDOWN_GRACE_MS = 5_000`).
  - Second `SIGTERM`/`SIGINT` or expired `shutdown_deadline` logs a warning to `stderr` and sends `kill(-child_pgid, SIGKILL)` (ignoring `ESRCH`).
  - On shutdown EOF/reap: flush trailing complete line, call `sink.flush()`, join `active_probe` if present, return `Ok(())` (`ExitCode::SUCCESS`).
  - On unexpected collector EOF (`shutdown_requested == false`): flush `sink`, reap `child`, and return `Err(...)` (`ExitCode::FAILURE`) when `!status.success()`.
  - `hurld watch --follow` replaces `thread::sleep(1 s)` and `thread::sleep(500 ms)` with `poll([sig_read_fd], timeout)`, returning `Ok(())` on `SIGTERM`/`SIGINT`.
- **Preconditions:** `just check-ci` is green on `413c01d`; `Cargo.toml`, `src/`, and `tests/` are clean.
- **Tests first:** Create `tests/signal_lifecycle_test.rs` with the tests below and run `cargo test --test signal_lifecycle_test` (red — `hurld run` does not reap process groups or exit `0` on `SIGTERM`):

```rust
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

fn write_rules(dir: &Path) -> PathBuf {
    let rules_path = dir.join("rules.toml");
    let alarms_path = dir.join("alarms.ndjson");
    fs::write(
        &rules_path,
        format!(
            "[defaults]\ncooldown_sec = 0.0\nalarms_log = \"{}\"\n\n[[rules]]\nid = \"wlock\"\nmetric = \"btrfs_wlock_per_s\"\nscope = \"per_comm\"\nthreshold = 1.0\nconsecutive = 3\nseverity = \"major\"\n\n[[routes]]\nname = \"default\"\nactions = [\"log\"]\n",
            alarms_path.display()
        ),
    )
    .unwrap();
    rules_path
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&p, perms).unwrap();
    p
}

fn send_signal(pid: u32, sig: &str) {
    let st = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(st.success(), "kill {sig} {pid} failed");
}

fn pid_alive(pid: i32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() && fs::read_to_string(path).map(|s| !s.is_empty()).unwrap_or(false) {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {}", path.display());
}

fn wait_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("child did not exit within {:?}", timeout);
}

#[test]
fn sigterm_reaps_child_process_group_and_flushes_sink() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let grandchild_pid_file = td.path().join("grandchild.pid");
    let mock_yeet = write_exec_script(
        td.path(),
        "mock-yeet.sh",
        &format!(
            "sleep 60 &\necho $! > \"{}\"\nprintf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[]}}\\n'\nwait",
            grandchild_pid_file.display()
        ),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_file(&grandchild_pid_file, Duration::from_secs(5));
    wait_for_file(&metrics, Duration::from_secs(5));
    let gpid: i32 = fs::read_to_string(&grandchild_pid_file).unwrap().trim().parse().unwrap();

    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(4));
    assert_eq!(st.code(), Some(0));
    thread::sleep(Duration::from_millis(100));
    assert!(!pid_alive(gpid), "grandchild {gpid} should be reaped");
    assert!(fs::read_to_string(&metrics).unwrap().contains("hurld/v1"));
}

#[test]
fn sigkill_escalates_when_child_ignores_sigterm() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let ready = td.path().join("ready");
    let mock_yeet = write_exec_script(
        td.path(),
        "stubborn-yeet.sh",
        &format!(
            "trap '' TERM\nprintf 'ready\\n' > \"{}\"\nwhile true; do sleep 1; done",
            ready.display()
        ),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_file(&ready, Duration::from_secs(5));
    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(8));
    assert_eq!(st.code(), Some(0));
}

#[test]
fn second_sigterm_escalates_to_sigkill_immediately() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let ready = td.path().join("ready");
    let mock_yeet = write_exec_script(
        td.path(),
        "stubborn-yeet.sh",
        &format!("trap '' TERM\nprintf 'ready\\n' > \"{}\"\nwhile true; do sleep 1; done", ready.display()),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    wait_for_file(&ready, Duration::from_secs(5));
    send_signal(child.id(), "-TERM");
    thread::sleep(Duration::from_millis(100));
    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(2));
    assert_eq!(st.code(), Some(0));
}

#[test]
fn unexpected_yeet_exit_flushes_and_returns_one() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let mock_yeet = write_exec_script(
        td.path(),
        "crash-yeet.sh",
        "printf '{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[]}\\n'\nexit 7",
    );

    let out = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(fs::read_to_string(&metrics).unwrap().contains("hurld/v1"));
}

#[test]
fn watch_follow_exits_cleanly_on_sigterm_while_waiting_and_tailing() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let missing_metrics = td.path().join("missing.ndjson");

    let mut waiting_child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&missing_metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    send_signal(waiting_child.id(), "-TERM");
    assert_eq!(wait_exit(&mut waiting_child, Duration::from_secs(2)).code(), Some(0));

    let metrics = td.path().join("metrics.ndjson");
    fs::write(&metrics, "").unwrap();
    let mut tailing_child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    send_signal(tailing_child.id(), "-INT");
    assert_eq!(wait_exit(&mut tailing_child, Duration::from_secs(2)).code(), Some(0));
}
```

- **Change:**
  - `Cargo.toml`: add `[target.'cfg(unix)'.dependencies]` with `libc = "0.2"`.
  - `src/signal.rs` (new):
    - `pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 5_000;`
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum SignalEvent { Term, Int, Hup }`
    - `pub struct SignalPipe` owning `(read_fd, write_fd)` via `pipe2(O_NONBLOCK | O_CLOEXEC)`, installing `sigaction` handlers for `SIGTERM`, `SIGINT`, `SIGHUP` (without `SA_RESTART`), restoring previous handlers on `Drop`.
    - `SignalPipe::read_fd(&self) -> RawFd`, `SignalPipe::drain_events(&self) -> Vec<SignalEvent>`, `pub fn poll_fds(fds: &[RawFd], timeout_ms: i32) -> io::Result<Vec<bool>>`, `pub fn set_nonblocking(fd: RawFd) -> io::Result<()>`, `pub fn send_pgid_signal(pgid: i32, sig: i32)` (ignoring `ESRCH`).
  - `src/lib.rs`: add `pub mod signal;`.
  - `src/main.rs`:
    - `cmd_run`: install `SignalPipe::new()`, spawn `yeet` with `.process_group(0)`, set stdout `O_NONBLOCK`, poll `[stdout_fd, sig_fd]`, buffer partial lines in `Vec<u8>`, handle `SIGTERM`/`SIGINT` grace window (5000 ms) + `SIGKILL` escalation + `sink.flush()` + `active_probe` join, and exit `0` on graceful signal or `1` on unexpected non-zero collector exit.
    - `cmd_watch` (`follow == true`): install `SignalPipe::new()`, replace `thread::sleep(1 s)` and `thread::sleep(500 ms)` with `poll_fds(&[sig_fd], ...)` and return `Ok(())` on `Term`/`Int`.
- **Gates:** `cargo test --test signal_lifecycle_test` and `just check`.
- **Fences (tier-3):** Do not add `WatchdogEngine::reload_config` or `SIGHUP` reload logic (Task s2), do not add `CgroupRefreshPolicy` (Task s3), and do not modify `hurld.service.in`, `bpf/`, or `yeet/`.
- **Commit message:** `feat(signal): add self-pipe shutdown and child process-group reaping`
- **Report:** Red `cargo test --test signal_lifecycle_test` output, green `just check` output, and any tree drift.

### Task s2: Live rules reload on SIGHUP without dropping state

- **After:** s1
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `WatchdogEngine::reload_config` updates `rules`, `routes`, and `default_cooldown`, retains `streaks` and `last_fired` for rule IDs present in the new config, prunes `streaks` and `last_fired` for removed rule IDs, and retains `redacted_buckets` unconditionally.
  - **c2:** On `SIGHUP`, `hurld run` and `hurld watch --follow` immediately reload `rules.toml` (without waiting for the next 10-second collector tick), update `alarms_log` from `defaults.alarms_log`, and log a summary line to `stderr`.
  - **c3:** If `rules.toml` is missing, unreadable, or contains invalid TOML during `SIGHUP`, `hurld` logs a diagnostic error to `stderr`, keeps running, and leaves the previous rules, routes, `alarms_log`, and watchdog state completely unchanged.
  - **c4:** `hurld.service.in` includes `ExecReload=/bin/kill -HUP $MAINPID`.
  - **c5:** Unit and integration tests verify in-progress streak preservation across a live `SIGHUP` reload (e.g., 2 pre-reload ticks + 1 post-reload tick fires a `consecutive = 3` rule), cooldown and redaction preservation, removed-rule pruning, and invalid-TOML resilience, and `just check` passes.
- **Settled (do not re-open):**
  - `WatchdogEngine::reload_config(&mut self, cfg: RulesConfig) -> ReloadSummary` returns loaded rules, loaded routes, retained streaks, and pruned streaks.
  - Retain `streaks` and `last_fired` entries whose `rule_id` is in the new `cfg.rules`; prune removed rule IDs; retain `redacted_buckets` unconditionally.
  - Degenerate valid config (`rules = []`): succeeds, clears `rules`, and prunes all `streaks` and `last_fired` entries.
  - On `SIGHUP` error (missing/unreadable/invalid TOML): log `hurld: SIGHUP reload failed for <path>: <err>; keeping previous rules` to `stderr` and leave `engine` and `alarms_log` unchanged.
  - On `SIGHUP` success: recompute `alarms_log` (`default_alarms_log()` if empty), call `engine.reload_config(cfg)`, update `runner` defaults, and log `hurld: reloaded rules from <path> (rules=<N>, routes=<M>, retained_streaks=<K>)` to `stderr`. `SIGHUP` does not trigger a synchronous `podman ps` cgroup walk.
  - `hurld.service.in` adds `ExecReload=/bin/kill -HUP $MAINPID` under `[Service]`.
- **Preconditions:** Task s1 landed; `SignalPipe` exists in `src/signal.rs`; `tests/watchdog_test.rs` is clean.
- **Tests first:**
  1. Append the unit tests below to `tests/watchdog_test.rs` and run `cargo test --test watchdog_test` (red — `reload_config` does not exist yet):

```rust
#[test]
fn reload_config_preserves_streaks_cooldowns_and_redaction_and_prunes_removed() {
    let cg = HashMap::from([
        ("111".to_string(), "container-secret-a".to_string()),
        ("222".to_string(), "container-secret-b".to_string()),
    ]);
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 3; // wlock-storm (per_comm)
    let mut early = cfg.rules[0].clone();
    early.id = "wlock-early".to_string();
    early.consecutive = 1;
    cfg.rules.push(early);
    let mut eng = WatchdogEngine::new(cfg.clone(), cg);

    let hot_both = vec![
        Hotspot {
            cgroup_id: "222".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        },
        Hotspot {
            cgroup_id: "111".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        },
    ];
    // Tick 1: wlock-early fires for "222" (ws-1) and "111" (ws-2), setting last_fired + redaction
    let fired1 = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot_both));
    assert_eq!(fired1.len(), 2);
    assert_eq!(fired1[0].scope, "ws-1");
    assert_eq!(fired1[1].scope, "ws-2");

    let hot_111 = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "worker".to_string(),
        btrfs_wlock: 200_000,
        ..Default::default()
    }];
    // Tick 2: wlock-storm streak=2, container-budget fires (streak=2), wlock-early in 600s cooldown
    let fired2 = eng.process_record(&make_record("2026-12-10T04:00:10Z", hot_111.clone()));
    assert_eq!(fired2.len(), 1);
    assert_eq!(fired2[0].rule_id, "container-budget");

    // Reload: keep wlock-storm + wlock-early, remove container-budget
    let mut new_cfg = cfg.clone();
    new_cfg.rules[0].threshold = 5_000.0;
    new_cfg.rules.retain(|r| r.id != "container-budget");
    let summary = eng.reload_config(new_cfg);
    assert_eq!(summary.rules_loaded, 2);
    assert_eq!(summary.routes_loaded, 2);
    assert_eq!(summary.retained_streaks, 2);
    assert_eq!(summary.pruned_streaks, 1);

    // Tick 3: wlock-storm hits consecutive=3 and retains ws-2 redaction; wlock-early still in cooldown
    let fired3 = eng.process_record(&make_record("2026-12-10T04:00:20Z", hot_111));
    assert_eq!(fired3.len(), 1);
    assert_eq!(fired3[0].rule_id, "wlock-storm");
    assert_eq!(fired3[0].scope, "ws-2");
}

#[test]
fn reload_config_prunes_removed_and_handles_empty_rules() {
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 3;
    let mut eng = WatchdogEngine::new(cfg.clone(), HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "worker".to_string(),
        btrfs_wlock: 200_000,
        ..Default::default()
    }];
    eng.process_record(&make_record("2026-12-10T04:00:00Z", hot.clone()));

    let mut empty_cfg = cfg;
    empty_cfg.rules.clear();
    let summary = eng.reload_config(empty_cfg);
    assert_eq!(summary.rules_loaded, 0);
    assert_eq!(summary.retained_streaks, 0);
    assert!(summary.pruned_streaks >= 1);
    assert!(eng.process_record(&make_record("2026-12-10T04:00:10Z", hot)).is_empty());
}
```

  2. Append `sighup_reloads_valid_rules_and_preserves_streak` and `sighup_invalid_toml_keeps_previous_rules` to `tests/signal_lifecycle_test.rs` (spawning `hurld run` with a mock `yeet` emitting lines on a FIFO or timed script, sending `-HUP`, verifying stderr reload log, alarm firing on tick 3, and survival on invalid TOML), then run `cargo test --test signal_lifecycle_test` (red — `SIGHUP` is ignored or does not reload).
- **Change:**
  - `src/watchdog.rs`:
    - Add `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct ReloadSummary { pub rules_loaded: usize, pub routes_loaded: usize, pub retained_streaks: usize, pub pruned_streaks: usize }`.
    - Add `WatchdogEngine::reload_config(&mut self, cfg: RulesConfig) -> ReloadSummary`.
    - Add `DeepProbeRunner::set_defaults(&mut self, defaults: DefaultsConfig)` (wrap `defaults` in `Arc<Mutex<DefaultsConfig>>` so `SIGHUP` updates it without resetting `in_flight`).
  - `src/main.rs`:
    - Extract a small `reload_rules_from_path(...)` helper shared by `cmd_run` and `cmd_watch --follow` on `SignalEvent::Hup`, coalescing multiple `Hup` events per wake into one reload.
  - `hurld.service.in`: add `ExecReload=/bin/kill -HUP $MAINPID` after `ExecStart=...`.
- **Gates:** `cargo test --test watchdog_test`, `cargo test --test signal_lifecycle_test`, and `just check`.
- **Fences (tier-3):** Do not add `CgroupRefreshPolicy` (Task s3), and do not modify `bpf/` or `yeet/`.
- **Commit message:** `feat(watchdog): add SIGHUP live rules reload preserving state`
- **Report:** Red `cargo test --test watchdog_test` / `signal_lifecycle_test` output, green `just check` output, and any tree drift.

### Task s3: Cgroup refresh exponential backoff policy

- **After:** s2
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `CgroupRefreshPolicy` in `src/cgroup.rs` implements steady-state exponential backoff starting at 60 s and doubling up to 1800 s when no unknown `cgroup_id`s appear since the last refresh.
  - **c2:** Observing a non-empty, non-`"0"` `cgroup_id` absent from both `cg_map` and the tracked unresolved set resets the unknown-retry interval to 5 s and triggers a refresh as soon as 5 s have elapsed since the last refresh.
  - **c3:** If an unknown `cgroup_id` remains absent from `cg_map` after a refresh, it is recorded in a bounded unresolved set (cap 1024) and retries back off exponentially (`5 s -> 10 s -> 20 s -> 40 s -> 60 s`) rather than spinning every 5 s; resolving at least one previously unknown ID resets both steady-state (`60 s`) and unknown (`5 s`) intervals.
  - **c4:** Both `hurld run` and `hurld watch --follow` consult `CgroupRefreshPolicy` before `engine.process_record(&rec)` (and on idle ticks in `watch --follow`) instead of the unconditional 60-second check.
  - **c5:** Deterministic unit tests verify all state transitions without sleeping or spawning `podman`, and `just check` passes.
- **Settled (do not re-open):**
  - Constants: `base_steady_interval = 60 s`, `max_steady_interval = 1800 s`, `min_unknown_interval = 5 s`, `max_unknown_interval = 60 s`, `max_unresolved_tracked = 1024`.
  - Unknown `cgroup_id` definition: any `Hotspot.cgroup_id` that is non-empty, `!= "0"`, and absent from `cg_map`. Empty `hotspots`, `"0"`, and `""` never trigger unknown refreshes.
  - Unseen unknown `cgroup_id` (absent from `cg_map` and `unresolved_unknowns`) resets `unknown_interval` to `5 s` and refreshes immediately when `now - last_refresh >= 5 s`.
  - Refreshing while an unknown ID stays absent from `cg_map` inserts it into `unresolved_unknowns` (up to `1024`) and doubles `unknown_interval` up to `60 s`.
  - Steady-state refresh with no unknowns doubles `steady_interval` up to `1800 s` and clears `unresolved_unknowns`.
  - Resolving at least one previously unknown ID resets `steady_interval` to `60 s` and `unknown_interval` to `5 s`, and removes resolved IDs from `unresolved_unknowns`.
- **Preconditions:** Task s2 landed; `src/cgroup.rs`, `src/watchdog.rs`, and `src/main.rs` are clean.
- **Tests first:** Create `tests/cgroup_backoff_test.rs` with the deterministic virtual-clock tests below and run `cargo test --test cgroup_backoff_test` (red — `CgroupRefreshPolicy` does not exist yet):

```rust
use std::collections::HashMap;
use std::time::{Duration, Instant};

use hurld::cgroup::CgroupRefreshPolicy;
use hurld::schema::{Hotspot, PerfRecord, SCHEMA_PERF};

fn rec_with(ids: &[&str]) -> PerfRecord {
    PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:00:00Z".to_string(),
        interval_ms: 10_000,
        hotspots: ids
            .iter()
            .map(|id| Hotspot {
                cgroup_id: (*id).to_string(),
                comm: "worker".to_string(),
                ..Default::default()
            })
            .collect(),
    }
}

#[test]
fn steady_state_backs_off_exponentially_to_1800s() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let known = HashMap::from([("111".to_string(), "c1".to_string())]);
    let rec = rec_with(&["111"]);

    let mut elapsed = Duration::ZERO;
    for expected_secs in [60u64, 120, 240, 480, 960, 1800, 1800] {
        assert!(!policy.should_refresh(t0 + elapsed + Duration::from_secs(expected_secs - 1), Some(&rec), &known));
        elapsed += Duration::from_secs(expected_secs);
        assert!(policy.should_refresh(t0 + elapsed, Some(&rec), &known));
        policy.record_refresh(t0 + elapsed, &known);
    }
}

#[test]
fn new_unknown_cgroup_triggers_after_5s_and_resets_on_resolution() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let mut map = HashMap::from([("111".to_string(), "c1".to_string())]);

    // Advance steady-state backoff to 120s
    let t1 = t0 + Duration::from_secs(60);
    assert!(policy.should_refresh(t1, Some(&rec_with(&["111"])), &map));
    policy.record_refresh(t1, &map);

    // Unknown ID "222" arrives 4s later -> wait until 5s
    let rec_unk = rec_with(&["222"]);
    assert!(!policy.should_refresh(t1 + Duration::from_secs(4), Some(&rec_unk), &map));
    let t2 = t1 + Duration::from_secs(5);
    assert!(policy.should_refresh(t2, Some(&rec_unk), &map));

    // Refresh resolves "222" -> steady interval resets to 60s
    map.insert("222".to_string(), "c2".to_string());
    policy.record_refresh(t2, &map);
    assert!(!policy.should_refresh(t2 + Duration::from_secs(59), Some(&rec_unk), &map));
    assert!(policy.should_refresh(t2 + Duration::from_secs(60), Some(&rec_unk), &map));
}

#[test]
fn persistent_unknown_cgroup_backs_off_5s_to_60s_and_caps_at_1024() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let empty = HashMap::new();
    let rec = rec_with(&["999"]);

    let mut now = t0;
    for wait_secs in [5u64, 10, 20, 40, 60, 60] {
        assert!(!policy.should_refresh(now + Duration::from_secs(wait_secs - 1), Some(&rec), &empty));
        now += Duration::from_secs(wait_secs);
        assert!(policy.should_refresh(now, Some(&rec), &empty));
        policy.record_refresh(now, &empty);
    }

    // Cap unresolved set at 1024 entries
    for i in 1000..2500 {
        let id = i.to_string();
        let r = rec_with(&[&id]);
        now += Duration::from_secs(60);
        let _ = policy.should_refresh(now, Some(&r), &empty);
        policy.record_refresh(now, &empty);
    }
    assert!(policy.unresolved_len() <= 1024);
}

#[test]
fn zero_empty_and_empty_hotspots_do_not_trigger_unknown_refresh() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let empty = HashMap::new();
    for rec in [rec_with(&[]), rec_with(&[""]), rec_with(&["0"])] {
        assert!(!policy.should_refresh(t0 + Duration::from_secs(5), Some(&rec), &empty));
    }
    assert!(policy.should_refresh(t0 + Duration::from_secs(60), None, &empty));
}
```

- **Change:**
  - `src/cgroup.rs`: add `pub struct CgroupRefreshPolicy` with `new(now: Instant)`, `should_refresh(&mut self, now: Instant, rec: Option<&PerfRecord>, cg_map: &HashMap<String, String>) -> bool`, `record_refresh(&mut self, now: Instant, cg_map: &HashMap<String, String>)`, and `unresolved_len(&self) -> usize`.
  - `src/watchdog.rs`: add `pub fn cg_map(&self) -> &HashMap<String, String> { &self.cg_map }` on `WatchdogEngine`.
  - `src/main.rs`: replace `last_cg_refresh.elapsed() > Duration::from_secs(60)` in `cmd_run` (before `engine.process_record_with_context(&rec)`) and `cmd_watch --follow` (before `engine.process_record_with_context(&rec)` and on idle ticks with `None`) with `CgroupRefreshPolicy`.
- **Gates:** `cargo test --test cgroup_backoff_test` and `just check`.
- **Fences (tier-3):** Do not modify `hurld.service.in`, `bpf/`, or `yeet/`.
- **Commit message:** `feat(cgroup): add exponential backoff policy for cgroup map refreshes`
- **Report:** Red `cargo test --test cgroup_backoff_test` output, green `just check` output, and any tree drift.

## Ships with

- **Unit tests:** `tests/watchdog_test.rs` (`WatchdogEngine::reload_config` streak/cooldown/redaction preservation, removed-rule pruning, empty rules) and `tests/cgroup_backoff_test.rs` (`CgroupRefreshPolicy` steady backoff, unseen unknown 5 s trigger, resolution reset, unresolved storm backoff, 1024-entry cap, `"0"`/empty ignore).
- **Integration tests:** `tests/signal_lifecycle_test.rs` (`SIGTERM` process-group + grandchild reaping and `RotatingSink` flush, `SIGKILL` escalation on `SIGTERM`-ignoring child, immediate second-signal `SIGKILL`, unexpected crash exit `1`, `watch --follow` clean signal exit while waiting and tailing, and `SIGHUP` live reload for valid and invalid `rules.toml`).
- **Systemd unit:** `hurld.service.in` (`ExecReload=/bin/kill -HUP $MAINPID`).
- **Cheap and yours:** exact `stderr` log wording for shutdown warnings (as long as `SIGTERM`/`SIGINT` log includes signal name and `<pgid>`, and `SIGHUP` logs match the §3.3 templates), unresolved-set eviction strategy when exceeding `1024` entries, and `Arc<Mutex<DefaultsConfig>>` vs. atomic swap inside `DeepProbeRunner`.
- **Stop and ask:** none — all design rulings (`D1`–`D5`) are settled in `docs/design/daemon-lifecycle-hardening.md`.

## Don't

- Don't add `tokio`, `async-std`, `signal-hook`, or any crate not already in `Cargo.lock`.
- Don't use `pkill`, `killall`, or name-based process killing; terminate only `-child_pgid`.
- Don't spawn `podman` or depend on `/sys/fs/cgroup` or kernel BTF in `cargo test` / `just check`.
- Don't trigger a synchronous `build_cgroup_map()` on `SIGHUP`.
