---
title: "Attach Stage 2 deep-probe hotspots to live alarms without stalling Stage 1"
status: accepted
stage: DECIDED
next: "Build hurld run/watch E2E integration tests for Stage 2 deep-probe wiring"
tags: [design, watchdog, deep-probe, testing]
vantage:
  status-chip: true
---

# Attach Stage 2 deep-probe hotspots to live alarms without stalling Stage 1

**Status:** 2026-12-10. Stage 2 deep-probe wiring (D1–D5) built in `58e288b`; E2E integration tests (`tests/run_watch_e2e_test.rs`) remaining. Evidence verified at `58e288b`.

> **In short.** When a live alarm fires on a rule with `deep_probe = true`, `hurld` runs one bounded, off-thread Stage 2 `yeet` stack-sampling pass and attaches the `hurld-deep-probe/v1` report to the single `hurld-alarm/v1` event before dispatching it, while Stage 1 log ingestion and rule evaluation continue unblocked.

**Why it matters.** Stage 1 metrics identify which process class and cgroup crossed a threshold, and [yeet/deep_probe.js](../../yeet/deep_probe.js) captures and symbolizes 5-second CPU stacks. Wiring Stage 2 into `hurld` attaches those stacks directly to live alarms, and while [tests/broken_pipe_test.rs](../../tests/broken_pipe_test.rs) spawns `hurld run` and `hurld watch --follow` for `BrokenPipe` exit handling, neither command yet has end-to-end tests covering metrics rotation, sustained-window alarm firing, Stage 2 probe attachment, redaction, and probe-failure fallback.

**The shape.** A single-flight, timeout-bounded probe runner in the Rust daemon bridges `WatchdogEngine` alarm triggers to `yeet/deep_probe.js`, enriches `AlarmEvent` with optional `deep_probe` / `deep_probe_error` fields, and is exercised end-to-end by mock-collector binary tests.

**Cost.** Adds an optional `deep_probe` schema extension to `rules.toml` and `hurld-alarm/v1` (both backwards-compatible) and delays dispatch of only `deep_probe = true` alarms by one probe window (default 5 s).

**Start at [§3](#3-proposed-design)** — the non-blocking single-flight probe lifecycle and attachment contract.

**Needs your ruling:** None.

**Reads with:** [design.md](../design.md) (overall two-tier architecture), [roadmap.md](../roadmap.md) (M1 priority).

---

## 1. Verdict and governing principles

Wire Stage 2 deep probing directly into the live alarm dispatch path of `hurld run` and `hurld watch --follow` using a **single-flight, off-thread, timeout-bounded** subprocess runner, and verify both commands end-to-end with a mock `yeet` executable in Rust integration tests.

Four principles govern every trade-off below:

- **P1 — Stage 1 never blocks on Stage 2.** Reading `hurld/v1` lines from `yeet`, rotating `metrics.ndjson`, and evaluating sustained windows must never stall for a 5-second profiling pass.
- **P2 — Never drop an alarm because a probe failed.** If Stage 2 fails, times out, returns malformed JSON, or is skipped because another probe is already running, `hurld` still dispatches the `hurld-alarm/v1` event and records the reason in `deep_probe_error`.
- **P3 — Redaction holds across both stages.** When a matched route sets `redact_cgroups = true`, no raw cgroup path, container name, or raw cgroup inode ID may appear in the emitted `hurld-alarm/v1` event or its attached `deep_probe` payload.
- **P4 — Live-only probing.** Stage 2 profiles live kernel and user stacks; historical replay (`hurld watch` without `--follow`) never spawns a live probe.

## 2. What exists today

The Stage 1 collector, Stage 2 sampler script, and Stage 2 on-alarm wiring in `hurld` are built and unit-tested (`58e288b`), while binary-level E2E coverage for the full Stage 2 pipeline remains to be added:

- **Stage 2 script is ready:** [yeet/deep_probe.js](../../yeet/deep_probe.js) and [yeet/deep_probe_lib.js](../../yeet/deep_probe_lib.js) accept `--cgroup-path`, `--cgroup-id`, `--duration-ms` (default 5000), `--freq` (default 499), `--top` (default 10), and `--redact-cgroups`, and emit a single `hurld-deep-probe/v1` JSON object on stdout containing `target`, `total_samples`, `top_leaves`, and `top_stacks`.
- **Installation already ships Stage 2 assets:** [Makefile](../../Makefile) installs `yeet/*.js` and `bin/deep_probe.bpf.o` under `~/.local/share/hurld/`.
- **Watchdog schema includes Stage 2 fields:** In [src/schema.rs](../../src/schema.rs), `DefaultsConfig` defines `deep_probe_duration_ms` (`5000`), `deep_probe_freq` (`499`), `deep_probe_top` (`10`), and `deep_probe_timeout_ms` (`15000`); `RuleConfig` defines `deep_probe: bool` (default `false`) and `deep_probe_duration_ms: Option<u64>`; and `AlarmEvent` defines optional `deep_probe: Option<serde_json::Value>` and `deep_probe_error: Option<String>` (both omitted when `None`).
- **Trigger context preserves raw target cgroup IDs:** In [src/watchdog.rs](../../src/watchdog.rs), `WatchdogEngine::process_record_with_context` returns `Vec<TriggeredAlarm>`, where `TriggeredAlarm` carries `target_cgroup_id: Option<String>`, `deep_probe: bool`, and `deep_probe_duration_ms: Option<u64>` alongside `event: AlarmEvent` without exposing raw cgroup IDs in serialized alarm JSON.
- **Live dispatch runs Stage 2 probes off-thread:** In [src/main.rs](../../src/main.rs), `cmd_run` and `cmd_watch --follow` construct `DeepProbeRunner` and call `dispatch_triggered_alarm_checked` ([src/watchdog.rs](../../src/watchdog.rs)), which enforces a single-flight `AtomicBool` guard, hard subprocess timeout, non-dropping `deep_probe_error` fallback, and two-sided redaction (`--redact-cgroups` plus `scrub_deep_probe_redaction`). One-shot `cmd_watch` (without `--follow`) calls `dispatch_alarm` inline and never spawns a live probe.
- **Broken-pipe process tests exist, but Stage 2 E2E coverage is missing:** [tests/watchdog_test.rs](../../tests/watchdog_test.rs) and [tests/rotation_test.rs](../../tests/rotation_test.rs) unit-test the engine, `DeepProbeRunner`, redaction scrubbing, sink, tailer, and `hurld sink` CLI, and [tests/broken_pipe_test.rs](../../tests/broken_pipe_test.rs) spawns the compiled `hurld` binary (`CARGO_BIN_EXE_hurld`) for `hurld watch --follow` (`watch_follow_exits_cleanly_on_broken_pipe`) and `hurld run` with a mock `yeet` script (`run_exits_cleanly_on_broken_pipe`). No end-to-end process test yet verifies metrics rotation, sustained-window alarm firing, Stage 2 deep-probe attachment, redaction, and probe-failure fallback together.

## 3. Proposed design

### 3.1 Rule and defaults configuration

Extend [src/schema.rs](../../src/schema.rs) with backwards-compatible defaults (all units explicit in field names):

| Scope | Field | Type | Default | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| `[defaults]` | `deep_probe_duration_ms` | `u64` | `5000` | Sampling window passed to `--duration-ms` (minimum `100` ms). |
| `[defaults]` | `deep_probe_freq` | `u64` | `499` | Sampling frequency in Hz passed to `--freq` (minimum `1` Hz). |
| `[defaults]` | `deep_probe_top` | `usize` | `10` | Maximum leaves and stacks passed to `--top` (minimum `1`). |
| `[defaults]` | `deep_probe_timeout_ms` | `u64` | `15000` | Hard wall-clock deadline for the probe subprocess before `hurld` kills it; clamped to at least `deep_probe_duration_ms + 2000` ms. |
| `[[rules]]` | `deep_probe` | `bool` | `false` | Opt-in toggle enabling Stage 2 probing when this rule fires in live mode. |
| `[[rules]]` | `deep_probe_duration_ms` | `Option<u64>` | `None` | Optional per-rule override of the default duration in ms. |

Existing [rules.toml](../../rules.toml) files remain valid without changes; rules keep `deep_probe = false` unless explicitly opted in.

### 3.2 Target selection and redaction boundary

Keep the pure decision (`WatchdogEngine::process_record`) separate from the effectful probe shell:

- **Trigger metadata:** `WatchdogEngine` retains an internal (non-serialized) trigger context alongside each fired `AlarmEvent` — or a `TriggeredAlarm { event: AlarmEvent, deep_probe: bool, deep_probe_duration_ms: Option<u64>, target_cgroup_id: Option<String> }` wrapper — so `AlarmEvent`'s serialized JSON never exposes raw cgroup IDs.
- **Target for `per_comm` rules:** Pass `--cgroup-id <id>` when `target_cgroup_id` is a positive numeric ID (`!= "0"`). [yeet/deep_probe.js](../../yeet/deep_probe.js) attaches to `/sys/fs/cgroup` and patches `target_cgroup_id` in BPF `.bss`, which works reliably even if the container's cgroup directory path is not cached.
- **Target for `comm_group` rules:** If all matched hotspots in the firing tick share one positive `cgroup_id`, target that `--cgroup-id`; otherwise omit `--cgroup-id` so `deep_probe.js` samples host-wide `/sys/fs/cgroup` during the storm.
- **Redaction enforcement (P3):** When `alarm.redacted` is `true`, pass `--redact-cgroups` to `deep_probe.js` **and** scrub the parsed report in Rust before attaching it (replacing any non-null `target.cgroup_path` or `target.cgroup_id` that does not match `ws-*` / `host` / `all-jails`, and ensuring `redacted: true`). Even a misbehaving or older probe script cannot leak container names into a redacted `hurld-alarm/v1`.

### 3.3 Non-blocking single-flight execution and failure handling

```mermaid
flowchart LR
    reader["Stage 1 Loop (run / watch --follow)"] -->|alarm with deep_probe=false| dispatch1["Dispatch immediately"]
    reader -->|alarm with deep_probe=true| guard{"Single-flight guard free?"}
    guard -->|No| skip["Set deep_probe_error='skipped: probe already in flight'"]
    skip --> dispatch1
    guard -->|Yes| worker["Worker thread: spawn yeet deep_probe.js (bounded timeout)"]
    worker -->|Valid hurld-deep-probe/v1| attach["Attach alarm.deep_probe"]
    worker -->|Timeout / non-zero / invalid JSON| fail["Kill if needed; set alarm.deep_probe_error"]
    attach --> dispatch2["Dispatch enriched hurld-alarm/v1"]
    fail --> dispatch2
```

- **Trigger:** Fires strictly on live alarm emission in `hurld run` and `hurld watch --follow` when the rule has `deep_probe = true`. Never runs during historical one-shot `hurld watch` (without `--follow`).
- **Concurrency and ordering:** An `Arc<AtomicBool>` single-flight guard allows at most **one** Stage 2 probe in flight across the `hurld` process. A second `deep_probe = true` alarm arriving while a probe is active does not queue or spawn a concurrent `perf_event` sampler; it sets `deep_probe_error = Some("skipped: probe already in flight")` and dispatches immediately.
- **One writer for alarm outputs:** Serialize writes to `alarms_log` and `stdout` with a shared `Mutex` across the reader loop and the active probe worker thread so concurrent dispatches never interleave JSON lines.
- **Timeout and child cleanup:** The worker thread polls `child.try_wait()` (or waits with a bounded deadline thread) up to `deep_probe_timeout_ms`. On timeout, it kills the child process by its own PID (`child.kill()` + `child.wait()`), records `deep_probe_error = Some("timeout after <N>ms")`, and dispatches the alarm.
- **Other failure paths:** Spawn error (missing `yeet` or script), non-zero exit status, empty stdout, invalid JSON, or mismatched `schema != "hurld-deep-probe/v1"` each record a concise `deep_probe_error` string, log a diagnostic line to `stderr`, and dispatch the alarm with `deep_probe: None`.
- **Clean shutdown drain:** When `hurld run` reaches EOF on the Stage 1 `yeet` stdout stream, it joins any in-flight Stage 2 worker thread (already bounded by `deep_probe_timeout_ms`) before exiting so an in-flight enriched alarm is never dropped at exit.

### 3.4 `hurld-alarm/v1` attachment schema

Add two optional fields to `AlarmEvent` in [src/schema.rs](../../src/schema.rs):

- `deep_probe: Option<serde_json::Value>` (`#[serde(skip_serializing_if = "Option::is_none")]`) — holds the validated `hurld-deep-probe/v1` JSON object (including `total_samples`, `top_leaves`, `top_stacks`, `target`, `duration_ms`, `freq_hz`, `redacted`).
- `deep_probe_error: Option<String>` (`#[serde(skip_serializing_if = "Option::is_none")]`) — present only when `deep_probe = true` on the rule and the probe failed, timed out, or was skipped.

Alarms from rules with `deep_probe = false` omit both fields, preserving byte-for-byte compatibility with existing `hurld-alarm/v1` consumers.

### 3.5 CLI surface and script resolution

- Add `default_deep_probe_script()` in [src/cgroup.rs](../../src/cgroup.rs): returns `~/.local/share/hurld/yeet/deep_probe.js` if present, else `yeet/deep_probe.js` (mirroring `default_yeet_script()`).
- Add `--deep-probe-script <PATH>` to both `hurld run` and `hurld watch`.
- Add `--yeet-bin <PATH>` (default `"yeet"`) to `hurld watch` (matching `hurld run`).
- Subprocess invocation shape:
  ```text
  <yeet_bin> run -T <deep_probe_script> -- --duration-ms <ms> --freq <hz> --top <n> [--cgroup-id <id>] [--redact-cgroups]
  ```

### 3.6 End-to-end integration test strategy

Add Rust integration tests in `tests/` (e.g. `tests/run_watch_e2e_test.rs`) that run in unprivileged containers and GitHub CI without Linux BTF, `clang`, or `yeetd`:

- **Mock `yeet` binary:** Each test writes a small executable POSIX `sh` script into `TempDir` and passes it via `--yeet-bin`. The script inspects its arguments: when invoked with the Stage 1 script, it prints synthetic `hurld/v1` NDJSON lines; when invoked with the Stage 2 script, it records its CLI flags to a sidecar file and prints a synthetic `hurld-deep-probe/v1` JSON report (or exits non-zero in the failure case).
- **`hurld run` E2E coverage:** Verifies metrics ingestion, `RotatingSink` rotation (`metrics.ndjson` + `metrics.ndjson.1`), sustained-window alarm firing, Stage 2 invocation with `--cgroup-id` and `--redact-cgroups`, hotspot attachment on both stdout and `alarms.ndjson`, redaction scrubbing, and graceful `deep_probe_error` fallback on probe failure.
- **`hurld watch --follow` E2E coverage:** Starts `hurld watch --follow` against a `TempDir` metrics file, appends pre-rotation records, rotates the file (rename + create new inode), appends post-rotation records that complete a sustained window, asserts the enriched `hurld-alarm/v1` arrives on stdout and `alarms.ndjson`, and verifies one-shot `hurld watch` (without `--follow`) fires the alarm without invoking the mock deep probe.

## 4. Non-goals and forbidden behavior

- **No changes to eBPF C programs or `yeet/deep_probe.js`:** Stage 2 BPF sampling and symbolization are already built and tested; this design only wires them into `hurld`.
- **No concurrent probe storms:** `hurld` must never spawn multiple overlapping `deep_probe.js` subprocesses.
- **No silent alarm drops:** A Stage 2 error must never prevent `log`, `exec`, or `notify` actions from running.
- **No live probing on historical replay:** One-shot `hurld watch` must never spawn `yeet`.
- **No host-only dependencies in `just test`:** All new tests must pass in unprivileged containers and CI without kernel BTF or `yeetd`.

## 5. Alternatives considered

- **Run `deep_probe.js` synchronously on the Stage 1 reader loop.** Rejected: blocks `RotatingSink` and `WatchdogEngine` for 5–15 seconds per alarm, risking pipe backpressure and missed 10-second intervals during a storm.
- **Emit two separate events (Stage 1 alarm immediately, Stage 2 follow-up later).** Rejected: forces every downstream `exec` hook and `alarms.ndjson` consumer to correlate two events; contradicts the requirement to attach `hurld-deep-probe/v1` hotspots to `hurld-alarm/v1`.
- **Parse and re-model every nested field of `hurld-deep-probe/v1` into rigid Rust structs.** Rejected for v1: validating `schema == "hurld-deep-probe/v1"` plus top-level structure and redaction fields on `serde_json::Value` avoids schema drift between `yeet/deep_probe_lib.js` and Rust while keeping attachment lossless. Can tighten to typed structs later if Rust needs to inspect frames directly.

## 6. Risks

| Risk | Mitigation |
| :--- | :--- |
| Child `yeet` deep probe hangs past its sampling window | Hard wall-clock `deep_probe_timeout_ms` kills the child PID and records `deep_probe_error`. |
| Concurrent alarms from a multi-process storm trigger overlapping `perf_event` samplers | Single-flight `AtomicBool` guard allows at most one active probe; concurrent alarms dispatch immediately with `deep_probe_error`. |
| Unredacted cgroup path or ID leaks through a redacted route | Pass `--redact-cgroups` to `yeet/deep_probe.js` and enforce Rust-side redaction scrubbing on the parsed report before attachment. |
| Interleaved JSON lines when background probe thread and main loop dispatch simultaneously | Guard `alarms_log` appends and `stdout` alarm writes with a shared `Mutex`. |
| Flaky timing in `hurld watch --follow` rotation tests | Use short polling / deterministic synchronization (wait for file open or sentinel line before rotating) and explicit timeouts so tests never flake under CPU load. |

## 7. Decision Ledger

*(All rows below are designer decisions grounded in [design.md](../design.md), [yeet/deep_probe.js](../../yeet/deep_probe.js), and standard engineering practice; the owner may overturn any row.)*

| ID | Ruling / Decision | Date | Settled in | Built |
| :--- | :--- | :--- | :--- | :--- |
| D1 | **Designer:** Run Stage 2 probes off-thread with a single-flight `AtomicBool` guard and a hard `deep_probe_timeout_ms` deadline (default 15 000 ms), delaying dispatch of only that alarm so one enriched `hurld-alarm/v1` is emitted without stalling Stage 1. | 2026-12-10 | [§3.3](#33-non-blocking-single-flight-execution-and-failure-handling) | Yes (`58e288b`) |
| D2 | **Designer:** Never drop an alarm on Stage 2 failure, timeout, or single-flight skip; dispatch `hurld-alarm/v1` with `deep_probe: None` and a diagnostic `deep_probe_error` string. | 2026-12-10 | [§3.3](#33-non-blocking-single-flight-execution-and-failure-handling) | Yes (`58e288b`) |
| D3 | **Designer:** Keep `deep_probe = false` as the rule default and attach validated `hurld-deep-probe/v1` JSON under optional `AlarmEvent.deep_probe` (omitted when `None`) for full backwards compatibility. | 2026-12-10 | [§3.1](#31-rule-and-defaults-configuration), [§3.4](#34-hurld-alarmv1-attachment-schema) | Yes (`58e288b`) |
| D4 | **Designer:** Disable Stage 2 probing during historical one-shot `hurld watch` (without `--follow`); run it only in live `hurld run` and `hurld watch --follow`. | 2026-12-10 | [§3.3](#33-non-blocking-single-flight-execution-and-failure-handling) | Yes (`58e288b`) |
| D5 | **Designer:** Enforce redaction on both sides — pass `--redact-cgroups` to `yeet/deep_probe.js` and scrub raw cgroup fields in Rust when `route.redact_cgroups` is true. | 2026-12-10 | [§3.2](#32-target-selection-and-redaction-boundary) | Yes (`58e288b`) |

## 8. Build Items

### Add Stage 2 on-alarm deep probe wiring to hurld

Wiring the Stage 2 sampler script into `hurld run` and `hurld watch --follow` lets `hurld` attach function-level CPU hotspots directly to live `hurld-alarm/v1` events while keeping Stage 1 ingestion responsive and container redaction intact. This wiring (`DefaultsConfig` / `RuleConfig` / `AlarmEvent` fields, `TriggeredAlarm`, `DeepProbeRunner`, `dispatch_triggered_alarm_checked`, `scrub_deep_probe_redaction`, `default_deep_probe_script`, and unit tests in [tests/watchdog_test.rs](../../tests/watchdog_test.rs)) landed on trunk in `58e288b`.

<!-- tillr: item id="item-m1-deep-probe-wiring" paths="src/,tests/" from="item-idea-13d6228b2e" prose="2" -->

- **Outcomes:**
  - Trigger the Stage 2 deep probe off-thread whenever a live alarm fires on a rule configured with `deep_probe = true`, and attach the validated `hurld-deep-probe/v1` report to the emitted `hurld-alarm/v1` event.
  - Enforce a single-flight concurrency guard, a hard subprocess timeout, and two-sided cgroup redaction so Stage 1 never stalls and container identities never leak.
  - Dispatch alarms with a diagnostic `deep_probe_error` whenever the probe fails, times out, or is skipped, and never spawn live probes during historical one-shot `hurld watch`.
- **Agent Details:**
  - **Ref:** [§3 Proposed design](#3-proposed-design)
  - **Where:** [src/schema.rs](../../src/schema.rs), [src/watchdog.rs](../../src/watchdog.rs), [src/cgroup.rs](../../src/cgroup.rs), [src/main.rs](../../src/main.rs), [tests/watchdog_test.rs](../../tests/watchdog_test.rs)
  - **Verify:** `cargo test` and `cargo clippy --all-targets -- -D warnings` pass, covering schema defaults, redaction scrubbing, single-flight skip, timeout/error fallback, and mock probe attachment.
- **c1:** `RuleConfig` supports `deep_probe` (default `false`) and optional `deep_probe_duration_ms`, `DefaultsConfig` supports `deep_probe_duration_ms` (5000), `deep_probe_freq` (499), `deep_probe_top` (10), and `deep_probe_timeout_ms` (15000), and existing `rules.toml` loads unchanged.
- **c2:** `AlarmEvent` serializes optional `deep_probe` and `deep_probe_error` fields (omitted when `None`), and preserves byte-compatible output when `deep_probe = false`.
- **c3:** `hurld run` and `hurld watch --follow` accept `--deep-probe-script` (and `hurld watch` accepts `--yeet-bin`), resolve the default script via `default_deep_probe_script()`, and invoke the deep probe off-thread with a single-flight guard and timeout without blocking Stage 1 reads.
- **c4:** Redacted routes pass `--redact-cgroups` to the deep probe and scrub any raw `cgroup_path` or `cgroup_id` in Rust before attaching `deep_probe` to `AlarmEvent`.
- **c5:** Probe spawn errors, timeouts, non-zero exits, invalid JSON, or single-flight skips record `deep_probe_error` and still dispatch the alarm; historical one-shot `hurld watch` (without `--follow`) never invokes the deep probe.
- **c6:** Unit tests verify schema defaults, redaction scrubbing, single-flight skip, failure/timeout fallback, and hotspot attachment, and `just check` passes.

### Test hurld run and watch follow end-to-end

Unit tests cover the watchdog engine, `DeepProbeRunner`, rotating sink, and log tailer in isolation, and [tests/broken_pipe_test.rs](../../tests/broken_pipe_test.rs) spawns `hurld run` and `hurld watch --follow` for `BrokenPipe` exit handling, but no end-to-end process test yet verifies the full Stage 2 pipeline — log rotation, sustained-window alarm firing, Stage 2 deep-probe invocation, redaction, probe-failure fallback, and rotation-safe live tailing — inside unprivileged containers and CI without requiring kernel BTF or `yeetd`.

<!-- tillr: item id="item-m1-run-watch-e2e-tests" paths="tests/" blocked_by="item-m1-deep-probe-wiring" from="item-idea-13d6228b2e" prose="2" -->

- **Outcomes:**
  - Verify `hurld run` end-to-end against a mock `yeet` script, including `metrics.ndjson` rotation, sustained-window alarm emission, Stage 2 hotspot attachment, redaction, and probe-failure fallback.
  - Verify `hurld watch --follow` end-to-end across live log rotation (rename plus new inode) and confirm one-shot `hurld watch` does not invoke Stage 2 probing.
  - Keep the full test suite fast, deterministic, and runnable in unprivileged containers and GitHub CI without host eBPF.
- **Agent Details:**
  - **Ref:** [§3.6 End-to-end integration test strategy](#36-end-to-end-integration-test-strategy)
  - **Where:** `tests/` (new `tests/run_watch_e2e_test.rs` using `env!("CARGO_BIN_EXE_hurld")`)
  - **Verify:** `cargo test --test run_watch_e2e_test` and `just check` pass cleanly without host eBPF or `yeetd`.
- **c1:** An E2E test runs `hurld run` with a temporary mock `yeet` executable that emits `hurld/v1` NDJSON, verifies `metrics.ndjson` rotates into `metrics.ndjson.1`, and verifies a sustained-window rule with `deep_probe = true` invokes the mock deep probe and attaches `hurld-deep-probe/v1` hotspots to `hurld-alarm/v1` on stdout and in `alarms.ndjson`.
- **c2:** An E2E test verifies that a redacted route passes `--redact-cgroups` to the mock deep probe and emits no raw container name or cgroup path in the resulting `hurld-alarm/v1`.
- **c3:** An E2E test verifies that when the mock deep probe exits non-zero, `hurld run` still dispatches the `hurld-alarm/v1` event with `deep_probe_error` populated and `deep_probe` absent.
- **c4:** An E2E test runs `hurld watch --follow`, rotates `metrics.ndjson` (rename and create new inode) mid-stream, appends post-rotation records completing a sustained window, and verifies the enriched `hurld-alarm/v1` is emitted.
- **c5:** An E2E test runs one-shot `hurld watch` (without `--follow`) on a rule with `deep_probe = true` and verifies the alarm fires without invoking the mock deep probe.
- **c6:** `just test` and `just check` pass deterministically without kernel BTF, `clang`, or `yeetd`.
