---
title: "Harden hurld daemon lifecycle with signal reaping, live rules reload, and cgroup backoff"
status: accepted
stage: DECIDED
next: "Implement cgroup refresh backoff policy (CgroupRefreshPolicy)"
tags: [design, daemon, signals, watchdog, cgroup]
vantage:
  status-chip: true
---

# Harden hurld daemon lifecycle with signal reaping, live rules reload, and cgroup backoff

**Status:** 2026-12-11. Partially built: graceful signal shutdown and child process-group reaping (D1–D2) landed in `f63ce0f`, and `SIGHUP` live rules reload with `ExecReload` (D3–D4) landed in `63c07ef`; cgroup refresh backoff (D5) remains unbuilt. Evidence verified at `b1d6cab`.

> **In short.** Isolate the Stage 1 `yeet` collector in its own process group driven by a Unix self-pipe signal loop so `SIGTERM`/`SIGINT` cleanly reap the subtree and flush logs, `SIGHUP` atomically reloads `rules.toml` while preserving sustained-window state, and an exponential backoff policy stops redundant `podman ps` and `/sys/fs/cgroup` walks when no unknown `cgroup_id`s appear.

**Why it matters.** Prior to this effort, `hurld run` exited abruptly on `SIGTERM`/`SIGINT` without reaping child process groups or flushing cleanly and required a full restart (dropping active sustained-window streaks and cooldowns) to tune `rules.toml`. With signal shutdown (`f63ce0f`) and `SIGHUP` live reload (`63c07ef`) now landed, `hurld` still spawns `podman ps` plus a full `/sys/fs/cgroup` walk every 60 seconds even on a quiet host.

**The shape.** A Unix self-pipe signal loop in `hurld` drives graceful process-group shutdown and `SIGHUP` hot-reloads on `WatchdogEngine`, paired with a pure `CgroupRefreshPolicy` state machine that backs off steady-state refreshes and reacts quickly to new unknown `cgroup_id`s.

**Cost.** Adds a direct `libc = "0.2"` Unix dependency (already present in `Cargo.lock`) for `sigaction`, `pipe2`, `poll`, and `kill`, plus a 5-second worst-case shutdown grace window when a child ignores `SIGTERM`.

**Start at [§3](#3-proposed-design)** — the signal self-pipe lifecycle, state-preserving reload contract, and cgroup backoff policy.

**Needs your ruling:** None.

**Reads with:** [design.md](../design.md) (overall two-tier architecture), [on-alarm-deep-probe.md](on-alarm-deep-probe.md) (Stage 2 worker drain on shutdown), [roadmap.md](../roadmap.md) (M3 priority).

---

## 1. Verdict and governing principles

Harden `hurld`'s long-running daemon loops (`hurld run` and `hurld watch --follow`) around three small, composable mechanisms: a Unix self-pipe for `SIGTERM`/`SIGINT`/`SIGHUP`, atomic state-preserving configuration reload in `WatchdogEngine`, and a pure exponential-backoff policy for cgroup discovery.

Four principles govern every trade-off below:

- **P1 — Never orphan Stage 1 subprocesses or lose buffered metrics on stop.** `hurld run` owns the Stage 1 `yeet` process group, forwards termination to the entire group, drains any remaining output within a bounded grace period, flushes `RotatingSink`, and exits `0` on graceful signals.
- **P2 — Bad config on reload never breaks a live daemon.** A `SIGHUP` pointing at invalid TOML or an unreadable `rules.toml` logs a clear diagnostic to `stderr` and leaves the running rules, routes, `alarms_log`, and sustained-window state untouched.
- **P3 — Preserve sustained-window and redaction continuity across reloads.** Reloading `rules.toml` keeps active streaks and cooldowns for every surviving rule ID and keeps `ws-*` redaction bucket assignments stable, while pruning state for removed rule IDs.
- **P4 — Do not pollute host telemetry with self-inflicted polling noise.** When all observed `cgroup_id`s are already known, `hurld` backs off `podman ps` and `/sys/fs/cgroup` walks exponentially instead of running them every 60 seconds.

## 2. What exists today

As of `b1d6cab` (after `f63ce0f` and `63c07ef` landed the first two slices of this design), [src/signal.rs](../../src/signal.rs), [src/main.rs](../../src/main.rs), [src/watchdog.rs](../../src/watchdog.rs), [hurld.service.in](../../hurld.service.in), and [src/cgroup.rs](../../src/cgroup.rs) have the following state:

- **Signal handling and process-group reaping (built in `f63ce0f`):** [src/signal.rs](../../src/signal.rs) implements `SignalPipe` (`libc::pipe2`, `libc::sigaction` for `SIGTERM`/`SIGINT`/`SIGHUP`), `poll_fds` (`libc::poll`), `set_nonblocking`, `send_pgid_signal`, and `DEFAULT_SHUTDOWN_GRACE_MS` (`5_000`), backed by `libc = "0.2"` in [Cargo.toml](../../Cargo.toml). In [src/main.rs](../../src/main.rs), `cmd_run` spawns `yeet` with `.process_group(0)`, reads non-blocking stdout via `stdout.read(&mut chunk)` multiplexed with `poll_fds`, forwards `SIGTERM` to `-child_pgid` with a 5-second grace deadline before `SIGKILL` escalation, drains remaining lines into `RotatingSink`, calls `sink.flush()`, reaps via `reap_child_with_grace`, and exits `0`; `cmd_watch --follow` polls `sig_pipe.read_fd()` via `poll_fds` and exits `Ok(())` on `SIGTERM`/`SIGINT`.
- **Live `SIGHUP` rules reload (built in `63c07ef`):** [src/watchdog.rs](../../src/watchdog.rs) implements `WatchdogEngine::reload_config` and `ReloadSummary`, retaining `streaks` and `last_fired` for surviving rule IDs, pruning removed rules, and retaining `redacted_buckets`. Both `cmd_run` and `cmd_watch --follow` in [src/main.rs](../../src/main.rs) handle `SignalEvent::Hup` via `reload_rules_from_path`, and [hurld.service.in](../../hurld.service.in) sets `ExecReload=/bin/kill -HUP $MAINPID`.
- **Unconditional 60-second cgroup walk (unbuilt):** Both `cmd_watch --follow` ([src/main.rs](../../src/main.rs#L405-L408)) and `cmd_run` via `process_yeet_line` ([src/main.rs](../../src/main.rs#L430-L433)) still check `last_cg_refresh.elapsed() > Duration::from_secs(60)` and unconditionally call `build_cgroup_map()` in [src/cgroup.rs](../../src/cgroup.rs), which spawns `podman ps` and recursively walks `/sys/fs/cgroup` 1,440 times per day even when zero unknown `cgroup_id`s appear, yet can still wait up to 60 seconds to identify a newly started container.

## 3. Proposed design

### 3.1 Signal delivery via a Unix self-pipe

Use a dedicated, small Unix signal helper module (e.g., `src/signal.rs`) backed by `libc` (already present in [Cargo.lock](../../Cargo.lock)) with zero async runtime:

- **Self-pipe setup:** Create a non-blocking, close-on-exec pipe (`pipe2(O_NONBLOCK | O_CLOEXEC)`). Register minimal async-signal-safe handlers via `libc::sigaction` for `SIGTERM`, `SIGINT`, and `SIGHUP` (without `SA_RESTART`) that write a single identifying byte (`b'T'`, `b'I'`, `b'H'`) to the write end of the pipe and ignore `EAGAIN` if the pipe buffer is full.
- **Single-writer event loop:** Both `cmd_run` and `cmd_watch --follow` remain single-threaded on the main loop and multiplex I/O with `libc::poll`. No signal handler mutates Rust state directly; all shutdown and reload actions run synchronously on the main thread when draining bytes from the self-pipe.
- **Signal coalescing:** Draining the pipe reads all pending bytes before acting, coalescing bursts of duplicate `SIGHUP`s into a single reload and detecting repeated `SIGTERM`/`SIGINT` deliveries for immediate escalation.

### 3.2 Graceful `SIGTERM`/`SIGINT` shutdown and process-group reaping

```mermaid
flowchart LR
    sig["SIGTERM / SIGINT"] --> pipe["Self-pipe wakes poll()"]
    pipe --> first{"First shutdown signal?"}
    first -->|Yes| term["kill(-child_pgid, SIGTERM); start 5000ms grace timer"]
    first -->|No| kill["kill(-child_pgid, SIGKILL) immediately"]
    term --> drain["Drain remaining yeet stdout lines into RotatingSink"]
    drain -->|EOF before deadline| reap["Reap child.wait()"]
    drain -->|Deadline expires| kill
    kill --> reap
    reap --> flush["sink.flush(); join any Stage 2 worker; exit 0"]
```

- **Child process-group isolation (`hurld run`):** Configure the Stage 1 `yeet` `Command` with `std::os::unix::process::CommandExt::process_group(0)` so `yeet` and any helpers it spawns run in their own process group (`child_pgid == child.id()`).
- **Non-blocking line reading:** Set the `yeet` stdout pipe read end to `O_NONBLOCK` and drive reads through `poll([yeet_stdout_fd, sig_read_fd], timeout)` into a line buffer. This avoids `BufReader::read_until` swallowing `EINTR` and ensures `SIGTERM`, `SIGINT`, and `SIGHUP` wake the loop within milliseconds even during a 10-second idle interval.
- **Graceful shutdown sequence (`hurld run`):**
  1. On first `SIGTERM` or `SIGINT`, record `shutdown_requested = true`, log `hurld: received <SIG>, shutting down child process group <pgid>` to `stderr`, send `kill(-child_pgid, SIGTERM)` (ignoring `ESRCH`), and set `shutdown_deadline = now + 5000 ms` (`DEFAULT_SHUTDOWN_GRACE_MS = 5_000` ms).
  2. Continue polling `[yeet_stdout_fd, sig_read_fd]` with timeout clamped to remaining grace time so any final NDJSON lines emitted by `yeet` before exiting are written to `RotatingSink` and evaluated.
  3. If a second `SIGTERM`/`SIGINT` arrives or `shutdown_deadline` expires before stdout closes, log a warning to `stderr` and send `kill(-child_pgid, SIGKILL)` (ignoring `ESRCH`).
  4. Reap `child` via bounded `try_wait()` up to any remaining grace time, escalating to `kill(-child_pgid, SIGKILL)` before final `child.wait()` so `hurld` can never hang on an unresponsive child.
  5. Flush any complete trailing line in the buffer, call `sink.flush()` (logging any I/O error to `stderr`), join any in-flight Stage 2 probe thread if present (per [on-alarm-deep-probe.md](on-alarm-deep-probe.md)), and return `Ok(())` (`ExitCode::SUCCESS`).
- **Unexpected collector exit:** If `yeet` reaches EOF while `shutdown_requested == false`, preserve existing behavior: reap `child`, flush `sink`, and return `Err(...)` (`ExitCode::FAILURE`) when `!status.success()`.
- **Graceful shutdown in `hurld watch --follow`:** Replace `thread::sleep(500 ms)` (and the 1 s startup wait while `!input_path.exists()`) with `poll([sig_read_fd], timeout)`. On `SIGTERM` or `SIGINT`, log a concise shutdown message to `stderr` and return `Ok(())` (`ExitCode::SUCCESS`).

### 3.3 `SIGHUP` live `rules.toml` reload without dropping state

Separate the pure state transition in [src/watchdog.rs](../../src/watchdog.rs) from the file I/O shell in [src/main.rs](../../src/main.rs):

- **Pure state transition (`WatchdogEngine::reload_config`):** Add `pub fn reload_config(&mut self, cfg: RulesConfig) -> ReloadSummary` (returning counts of loaded rules, loaded routes, retained streaks, and pruned streaks).
  - Replace `self.rules`, `self.routes`, and `self.default_cooldown` (plus any M1 probe defaults when present).
  - Build `new_rule_ids: HashSet<&str>` from `cfg.rules`.
  - **Retain** entries in `self.streaks` whose `rule_id` is in `new_rule_ids`; **prune** entries for removed rule IDs so deleted rules do not leak memory.
  - **Retain** entries in `self.last_fired` whose `rule_id` is in `new_rule_ids`; **prune** entries for removed rule IDs so active cooldowns prevent duplicate alarm storms across reloads.
  - **Retain** `self.redacted_buckets` unconditionally so `ws-1`, `ws-2`, … remain stable across reloads.
  - Degenerate valid config (`rules = []`): succeeds, clears `self.rules`, and prunes all `streaks` and `last_fired` entries.
- **Effectful reload shell (`hurld run` and `hurld watch --follow`):**
  - On `SIGHUP` from the self-pipe, call `load_rules(&rules_path)`.
  - **On error (missing file, permission error, invalid TOML):** Log `hurld: SIGHUP reload failed for <path>: <err>; keeping previous rules` to `stderr` and leave `engine` and `alarms_log` completely unchanged.
  - **On success:** Recompute `alarms_log` from `cfg.defaults.alarms_log` (falling back to `default_alarms_log()` if empty), call `engine.reload_config(cfg)`, and log `hurld: reloaded rules from <path> (rules=<N>, routes=<M>, retained_streaks=<K>)` to `stderr`.
  - `SIGHUP` does not trigger a synchronous `podman ps` cgroup walk.
- **Systemd integration:** Add `ExecReload=/bin/kill -HUP $MAINPID` to [hurld.service.in](../../hurld.service.in) so `systemctl --user reload hurld` reloads rules live without restarting the daemon.

### 3.4 Cgroup refresh backoff policy

Separate the pure scheduling decision in [src/cgroup.rs](../../src/cgroup.rs) from the effectful `build_cgroup_map()` call:

- **Pure policy (`CgroupRefreshPolicy`):** Tracks `last_refresh: Instant`, `steady_interval: Duration`, `unknown_interval: Duration`, `had_unknown_since_refresh: bool`, and `unresolved_unknowns: HashSet<String>` (bounded at `1024` entries).
- **Defaults (all units explicit):**

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `base_steady_interval` | `60 s` | Initial periodic refresh interval after startup or after resolving a new cgroup. |
| `max_steady_interval` | `1800 s` (30 min) | Ceiling for steady-state exponential backoff when no unknown `cgroup_id`s appear. |
| `min_unknown_interval` | `5 s` | Minimum cooldown between reactive refreshes triggered by a newly seen unknown `cgroup_id`. |
| `max_unknown_interval` | `60 s` | Ceiling for exponential backoff when the same unknown `cgroup_id`s remain unresolvable after a refresh. |
| `max_unresolved_tracked` | `1024` entries | Upper bound on tracked unresolved IDs to keep memory bounded under container churn. |

- **What counts as an unknown `cgroup_id`:** Any `Hotspot.cgroup_id` in a `PerfRecord` that is non-empty, `!= "0"`, and absent from `cg_map`.
- **Decision rules (evaluated before `engine.process_record(&rec)` in `hurld run` and `hurld watch --follow`, and on idle ticks in `hurld watch --follow`):**
  1. **New unseen unknown `cgroup_id` present** (absent from both `cg_map` and `unresolved_unknowns`): reset `unknown_interval` to `min_unknown_interval` (`5 s`). If `now.duration_since(last_refresh) >= unknown_interval`, trigger a refresh immediately before evaluating the record so the new container gets its real name on its first tick.
  2. **Previously unresolved unknown `cgroup_id` still present** (absent from `cg_map`, already in `unresolved_unknowns`): trigger a refresh only when `now.duration_since(last_refresh) >= unknown_interval`. After a refresh where an unknown ID remains unresolved, double `unknown_interval` up to `max_unknown_interval` (`5 s → 10 s → 20 s → 40 s → 60 s`) so ephemeral/exited containers or missing `podman` never cause a 5-second `podman ps` spin.
  3. **No unknown `cgroup_id`s observed (steady state):** Trigger a periodic refresh only when `now.duration_since(last_refresh) >= steady_interval`. After each steady-state refresh with no unknown IDs observed since the prior refresh, double `steady_interval` up to `max_steady_interval` (`60 s → 120 s → 240 s → 480 s → 960 s → 1800 s`) and clear `unresolved_unknowns`.
  4. **Recovery on resolution:** Whenever a refresh resolves at least one previously unknown `cgroup_id`, reset `steady_interval` to `base_steady_interval` (`60 s`), reset `unknown_interval` to `min_unknown_interval` (`5 s`), and remove resolved IDs from `unresolved_unknowns`.
- **Degenerate inputs:** Empty `rec.hotspots`, `cgroup_id == "0"`, or empty `cgroup_id` never trigger unknown-ID refreshes. When `podman` is absent or `/sys/fs/cgroup` is empty (such as in unprivileged containers), backoff naturally caps polling rather than spinning.

## 4. Non-goals and forbidden behavior

- **No async runtime (`tokio` / `async-std`):** `hurld` stays a lean synchronous binary using `libc::poll` and a self-pipe.
- **No external signal-handling crates required:** Using `libc` directly avoids pulling new transitive dependencies into [Cargo.lock](../../Cargo.lock).
- **No `pkill` / name-based child killing:** Termination targets only the spawned child's own process group (`-child_pgid`).
- **No silent config corruption on `SIGHUP`:** Invalid TOML or unreadable `rules.toml` must never partially apply rules or zero out `streaks` / `last_fired`.
- **No host-only dependencies in `just test`:** All signal, reload, and cgroup-backoff tests must pass deterministically in unprivileged containers and GitHub CI without `yeetd`, `podman`, or kernel BTF.

## 5. Alternatives considered

- **Use `signal-hook` crate with a background signal thread.** Rejected: adds a new crate not in [Cargo.lock](../../Cargo.lock), and still does not unblock `BufReader::read_until` on `SIGHUP` without a pollable descriptor. A 60-line `libc` self-pipe + `poll(2)` handles both shutdown and immediate `SIGHUP` reload on one thread with zero new dependencies.
- **Check `reload_requested` only after `read_until` returns a line.** Rejected: with the default 10-second `yeet` interval, `systemctl --user reload hurld` would appear hung for up to 10 seconds before logging reload success or failure.
- **Disable periodic cgroup refreshes completely once all IDs are known.** Rejected: if a container is recreated and the kernel reuses a cgroup inode ID, or a container is renamed, a bounded 30-minute steady-state cap still reconciles the map while cutting steady-state `podman ps` calls by 97%.
- **Reset all `streaks` on `SIGHUP` reload.** Rejected: explicitly contradicts the requirement to reload `rules.toml` without dropping sustained-window state.

## 6. Risks

| Risk | Mitigation |
| :--- | :--- |
| Child `yeet` or a grandchild ignores `SIGTERM` and holds stdout open | Spawn child in its own process group (`process_group(0)`), enforce a hard `5000 ms` grace deadline, and escalate to `kill(-child_pgid, SIGKILL)`. |
| Non-blocking read splits a single NDJSON line across multiple `read(2)` calls | Accumulate bytes in a persistent `Vec<u8>` buffer and only emit complete `\n`-delimited lines (plus any non-empty trailing bytes at EOF). |
| Ephemeral container exits before `build_cgroup_map()` runs, causing a 5 s `podman ps` loop | Track unresolved IDs in `unresolved_unknowns` and exponentially back off unknown-triggered retries from `5 s` to `60 s` until a brand-new ID appears. |
| Flaky timing in signal integration tests under CI CPU load | Synchronize tests on observable output files or sentinel lines before sending `SIGTERM`/`SIGINT`/`SIGHUP`, and assert bounded completion timeouts. |

## 7. Decision Ledger

*(All rows below are designer decisions grounded in [design.md](../design.md), [src/main.rs](../../src/main.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/cgroup.rs](../../src/cgroup.rs), and standard Unix daemon practice; the owner may overturn any row.)*

| ID | Ruling / Decision | Date | Settled in | Built |
| :--- | :--- | :--- | :--- | :--- |
| D1 | **Designer:** Use a `libc` self-pipe (`pipe2` + `sigaction` + `poll`) on the main loop for `SIGTERM`, `SIGINT`, and `SIGHUP`, avoiding an async runtime and avoiding new crates outside [Cargo.lock](../../Cargo.lock). | 2026-12-10 | [§3.1](#31-signal-delivery-via-a-unix-self-pipe) | Yes (`f63ce0f`) |
| D2 | **Designer:** Spawn `yeet` in its own process group (`process_group(0)`), forward `SIGTERM` to `-child_pgid` with a `5000 ms` grace deadline before `SIGKILL` escalation, drain remaining stdout into `RotatingSink`, flush the sink, and exit `0` on graceful signal. | 2026-12-10 | [§3.2](#32-graceful-sigtermsigint-shutdown-and-process-group-reaping) | Yes (`f63ce0f`) |
| D3 | **Designer:** On `SIGHUP`, atomically reload `rules.toml` in `hurld run` and `hurld watch --follow`, retaining `streaks` and `last_fired` for surviving rule IDs, pruning removed rule IDs, retaining `redacted_buckets` unconditionally, and keeping the prior config unchanged on parse/I/O error. | 2026-12-10 | [§3.3](#33-sighup-live-rulestoml-reload-without-dropping-state) | Yes (`63c07ef`) |
| D4 | **Designer:** Add `ExecReload=/bin/kill -HUP $MAINPID` to [hurld.service.in](../../hurld.service.in) so `systemctl --user reload hurld` triggers live reload. | 2026-12-10 | [§3.3](#33-sighup-live-rulestoml-reload-without-dropping-state) | Yes (`63c07ef`) |
| D5 | **Designer:** Replace the unconditional 60 s cgroup refresh with `CgroupRefreshPolicy`: steady-state exponential backoff (`60 s → 1800 s`) when no unknown `cgroup_id`s appear, and reactive unknown-ID refresh with storm-protection backoff (`5 s → 60 s`) for unresolvable IDs. | 2026-12-10 | [§3.4](#34-cgroup-refresh-backoff-policy) | No |

## 8. Build Items

### Add graceful signal shutdown and child process-group reaping

When the host service manager or an operator stops the daemon with `SIGTERM` or `SIGINT`, the runner currently exits abruptly without terminating the collector's child process group or draining buffered telemetry into the rotating log sink. Putting the collector in its own process group and multiplexing its output with a Unix signal self-pipe lets the daemon forward termination cleanly, escalate if the child refuses to exit, flush the log sink, and exit with status zero.

<!-- tillr: item id="item-m3-graceful-shutdown" paths="src/,Cargo.toml,Cargo.lock,tests/" from="item-idea-73cb500fcf" prose="2" -->

- **Outcomes:**
  - Isolate the spawned collector in its own process group, forward `SIGTERM` to that group on `SIGTERM` or `SIGINT`, and escalate to `SIGKILL` after a 5-second grace deadline or a second signal.
  - Drain any final collector output lines, flush the rotating log sink, reap the child process, and exit with status zero on graceful shutdown while preserving non-zero exit status on unexpected collector crashes.
  - Wake the live log follower immediately on `SIGTERM` or `SIGINT` and exit cleanly without waiting out its sleep interval.
- **Agent Details:**
  - **Ref:** [§3.1 Signal delivery via a Unix self-pipe](#31-signal-delivery-via-a-unix-self-pipe), [§3.2 Graceful SIGTERM/SIGINT shutdown and process-group reaping](#32-graceful-sigtermsigint-shutdown-and-process-group-reaping)
  - **Where:** [Cargo.toml](../../Cargo.toml) (`libc = "0.2"` on Unix), new `src/signal.rs`, [src/lib.rs](../../src/lib.rs), [src/main.rs](../../src/main.rs), `tests/` (signal shutdown integration tests)
  - **Verify:** `cargo test` and `just check` pass, including process tests covering `SIGTERM`/`SIGINT` process-group reaping (child + grandchild), `SIGKILL` escalation on a `SIGTERM`-ignoring mock collector, sink flush verification, clean exit `0` vs. unexpected crash exit `1`, and `hurld watch --follow` clean signal exit.
- **c1:** `hurld` installs a Unix self-pipe signal handler for `SIGTERM`, `SIGINT`, and `SIGHUP` using `libc` (`pipe2`, `sigaction`, `poll`) with no new crates beyond `libc = "0.2"` (already in `Cargo.lock`).
- **c2:** `hurld run` spawns the `yeet` child with `process_group(0)` and reads its stdout via non-blocking `poll` with partial-line buffering so signals wake the loop immediately even when no lines arrive.
- **c3:** On `SIGTERM` or `SIGINT`, `hurld run` sends `SIGTERM` to `-child_pgid`, drains remaining stdout lines into `RotatingSink` up to a 5000 ms grace deadline, escalates to `SIGKILL` on `-child_pgid` if the deadline expires or a second signal arrives, reaps the child, calls `sink.flush()`, and exits with status `0`.
- **c4:** When `yeet` exits non-zero without a shutdown signal, `hurld run` still flushes the sink and exits with status `1`.
- **c5:** `hurld watch --follow` wakes on `SIGTERM`/`SIGINT` (both while waiting for the input file to appear and while tailing) and exits cleanly with status `0`.
- **c6:** Integration tests verify process-group reaping (including a grandchild process), `SIGKILL` escalation for a `SIGTERM`-ignoring child, flushed metrics in `metrics.ndjson`, and clean `watch --follow` shutdown, and `just check` passes.

### Add live rules reload on SIGHUP without dropping state

Tuning an alarm threshold or enabling a route action currently forces an operator to restart the daemon, which wipes out every in-progress sustained-window streak, resets active cooldown timers, and reassigns redacted container buckets. Wiring `SIGHUP` through the signal self-pipe to an atomic reload method on the watchdog engine lets operators reload rules live while keeping sustained-window state intact and safely ignoring broken configuration files.

<!-- tillr: item id="item-m3-sighup-rules-reload" paths="src/,hurld.service.in,tests/" blocked_by="item-m3-graceful-shutdown" from="item-idea-73cb500fcf" prose="2" -->

- **Outcomes:**
  - Reload the rules configuration on `SIGHUP` in both the live runner and the live log follower without dropping active streaks, cooldown timestamps, or redacted workspace bucket assignments for surviving rules.
  - Prune streaks and cooldown state for rules removed from the configuration, and keep the previous configuration untouched with a clear error log if the reloaded file is missing or invalid.
  - Expose live reload to the user systemd unit so standard service reload commands deliver `SIGHUP`.
- **Agent Details:**
  - **Ref:** [§3.3 SIGHUP live rules.toml reload without dropping state](#33-sighup-live-rulestoml-reload-without-dropping-state)
  - **Where:** [src/watchdog.rs](../../src/watchdog.rs), [src/main.rs](../../src/main.rs), [hurld.service.in](../../hurld.service.in), [tests/watchdog_test.rs](../../tests/watchdog_test.rs), `tests/` (E2E `SIGHUP` reload test)
  - **Verify:** `cargo test` and `just check` pass, covering unit tests for `WatchdogEngine::reload_config` (retained streaks, retained cooldowns, retained `ws-*` buckets, pruned removed rules, empty rules list) and process-level `SIGHUP` tests for valid and invalid `rules.toml` in `hurld run` and `hurld watch --follow`.
- **c1:** `WatchdogEngine::reload_config` updates `rules`, `routes`, and `default_cooldown`, retains `streaks` and `last_fired` for rule IDs present in the new config, prunes `streaks` and `last_fired` for removed rule IDs, and retains `redacted_buckets` unconditionally.
- **c2:** On `SIGHUP`, `hurld run` and `hurld watch --follow` immediately reload `rules.toml` (without waiting for the next 10-second collector tick), update `alarms_log` from `defaults.alarms_log`, and log a summary line to `stderr`.
- **c3:** If `rules.toml` is missing, unreadable, or contains invalid TOML during `SIGHUP`, `hurld` logs a diagnostic error to `stderr`, keeps running, and leaves the previous rules, routes, `alarms_log`, and watchdog state completely unchanged.
- **c4:** `hurld.service.in` includes `ExecReload=/bin/kill -HUP $MAINPID`.
- **c5:** Unit and integration tests verify in-progress streak preservation across a live `SIGHUP` reload (e.g., 2 pre-reload ticks + 1 post-reload tick fires a `consecutive = 3` rule), cooldown and redaction preservation, removed-rule pruning, and invalid-TOML resilience, and `just check` passes.

### Prevent redundant cgroup refreshes when all cgroups are known

Both the live runner and the log follower currently spawn `podman ps` and walk the entire cgroup filesystem every 60 seconds even when every observed process already maps to a known cgroup, adding avoidable process-spawn and filesystem noise to the host being monitored. Introducing an explicit refresh backoff policy slows steady-state refreshes down to once every 30 minutes while reacting within seconds when a genuinely new unknown cgroup appears.

<!-- tillr: item id="item-m3-cgroup-refresh-backoff" paths="src/,tests/,docs/design/daemon-lifecycle-hardening.md" from="item-idea-73cb500fcf" prose="2" -->

- **Outcomes:**
  - Back off periodic cgroup map refreshes exponentially from 60 seconds up to 30 minutes when all observed cgroup IDs are already known.
  - Trigger a reactive refresh after a short 5-second floor when a newly seen unknown cgroup ID arrives, resolving new containers before evaluating their first alarm tick.
  - Guard against ephemeral or unresolvable cgroup IDs by backing off unknown-triggered retries from 5 seconds up to 60 seconds and bounding tracked unresolved IDs.
- **Agent Details:**
  - **Ref:** [§3.4 Cgroup refresh backoff policy](#34-cgroup-refresh-backoff-policy)
  - **Where:** [src/cgroup.rs](../../src/cgroup.rs), [src/main.rs](../../src/main.rs), `tests/` (unit tests for `CgroupRefreshPolicy`)
  - **Verify:** `cargo test` and `just check` pass, with deterministic virtual-clock unit tests covering steady-state doubling (`60s -> 120s -> ... -> 1800s`), immediate reactive refresh on unseen unknown `cgroup_id` after `5s`, reset to `60s` on resolution, storm backoff (`5s -> 10s -> ... -> 60s`) for persistently unresolvable IDs, and `"0"`/empty ignore rules.
- **c1:** `CgroupRefreshPolicy` in `src/cgroup.rs` implements steady-state exponential backoff starting at 60 s and doubling up to 1800 s when no unknown `cgroup_id`s appear since the last refresh.
- **c2:** Observing a non-empty, non-`"0"` `cgroup_id` absent from both `cg_map` and the tracked unresolved set resets the unknown-retry interval to 5 s and triggers a refresh as soon as 5 s have elapsed since the last refresh.
- **c3:** If an unknown `cgroup_id` remains absent from `cg_map` after a refresh, it is recorded in a bounded unresolved set (cap 1024) and retries back off exponentially (`5 s -> 10 s -> 20 s -> 40 s -> 60 s`) rather than spinning every 5 s; resolving at least one previously unknown ID resets both steady-state (`60 s`) and unknown (`5 s`) intervals.
- **c4:** Both `hurld run` and `hurld watch --follow` consult `CgroupRefreshPolicy` before `engine.process_record(&rec)` (and on idle ticks in `watch --follow`) instead of the unconditional 60-second check.
- **c5:** Deterministic unit tests verify all state transitions without sleeping or spawning `podman`, and `just check` passes.


1. 💬 **OQ-OC32286869617404365: QUESTION: How should the deadlock on `item-m3-cgroup-refresh-backoff` be broken when the post-gate review rejects the build candidate for `docs/design/daemon-lifecycle-hardening.md` still stating D5 is unbuilt on trunk (`1fcbd83`), while the build item is scoped to `paths="src/,tests/"` and the design seat is forbidden from marking unlanded code as built on trunk or editing the `tillr: item` directive?**

   <!-- vantage: question id=OQ-OC32286869617404365 -->

   <!-- tillr-owner-question item="item-m3-cgroup-refresh-backoff" run="run-item-m3-cgroup-refresh-backoff-a7-n1" question="OQ-OC32286869617404365" -->

   Report from run `run-item-m3-cgroup-refresh-backoff-a7-n1`, 2026-12-11:

   > # run report
   > 
   > backend: agy
   > model: unknown
   > route: unknown
   > effort: unknown
   > session: 26835f44-bf5b-4f84-951a-8c2ccb746abc
   > exit code: 0
   > started: unknown
   > finished: unknown
   > stream lines: 1
   > events: 1
   > unparseable lines: 0
   > tokens: 226152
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
   > QUESTION: How should the deadlock on `item-m3-cgroup-refresh-backoff` be broken when the post-gate review rejects the build candidate for `docs/design/daemon-lifecycle-hardening.md` still stating D5 is unbuilt on trunk (`1fcbd83`), while the build item is scoped to `paths="src/,tests/"` and the design seat is forbidden from marking unlanded code as built on trunk or editing the `tillr: item` directive?
   > 
   > Evidence on trunk (`1fcbd83`):
   > - `src/cgroup.rs` (lines 1–113) does not define `CgroupRefreshPolicy`.
   > - `src/main.rs` still contains `last_cg_refresh.elapsed() > Duration::from_secs(60)` at lines 405–408 (`cmd_watch`) and lines 430–433 (`process_yeet_line`), with no `maybe_refresh_cgroups`.
   > - Commit `1e09d19` (`feat(cgroup): add exponential backoff refresh policy`) cited in `conflict.json` is not on trunk (`1fcbd83`); it is the unlanded candidate from build run `run-item-m3-cgroup-refresh-backoff-a6-n1`, repeating the exact same refusal that occurred on `f53bbab` in `run-item-m3-cgroup-refresh-backoff-a4-n1`.
   > - Returning `NEXT-ACTOR: build` (as `run-item-m3-cgroup-refresh-backoff-a5-n1` already did) loops back into the same post-gate review refusal, because the build item (`paths="src/,tests/"`) cannot edit `docs/design/daemon-lifecycle-hardening.md`, while the design seat lands on trunk ahead of the code and cannot mark D5 as built or edit the `<!-- tillr: item ... -->` directive.
   > 
   > ### Options
   > 
   > 1. Land `item-m3-cgroup-refresh-backoff` (`paths="src/,tests/"`) by waiving or fixing the post-gate review check that compares trunk's `docs/design/daemon-lifecycle-hardening.md` against the unlanded candidate branch, and reconcile `docs/design/daemon-lifecycle-hardening.md` (marking D5 `Built: Yes` and updating frontmatter/§2) after the code lands on trunk, matching how `e12ff72` reconciled D1–D4 after `f63ce0f` and `63c07ef`.
   > 2. Expand the `tillr: item` directive for `item-m3-cgroup-refresh-backoff` in `docs/design/daemon-lifecycle-hardening.md` to include `docs/design/daemon-lifecycle-hardening.md` in `paths` so the build worker can update the design doc's built status in the same commit as the implementation.
   > 

   **Answer:**
   > Option 2: Already applied in `9c24912` (`docs/design/daemon-lifecycle-hardening.md` added to `paths` on `item-m3-cgroup-refresh-backoff` so the build seat updates Status, §2, and Decision Ledger row D5 in the same candidate commit). Upstream `tillr` bug filed as `TILLR-97-post-gate-audit-stale-built-status-deadlock`.
