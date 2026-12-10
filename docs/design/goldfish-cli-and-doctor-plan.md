---
status: accepted
stage: DECIDED
next: "Implement curated help, hurld docs, __schema, and summary --json (Task s1)"
depends-on:
  - docs/design/goldfish-cli-and-doctor.md
planning-actions: none
---

# Plan: Upgrade hurld CLI to Goldfish Level 3 and add zero-side-effect hurld doctor

**Status:** 2026-12-10. Completed against the tree, written against `6fa3ad7`.
**Design:** [`goldfish-cli-and-doctor.md`](goldfish-cli-and-doctor.md).
Precedence: the design wins on behavior, the tree wins on fact (cosmetic drift only), this file is advice and is the first thing to be wrong.

**Stop and report; do not commit** if any of the following occur:
- a predicted failing test passes or fails for a different reason than stated;
- a file named in the task is dirty with someone else's work;
- a named symbol (`Cli`, `Commands`, `write_stdout_line`, `summarize`, `SummaryMode`, `load_rules`, `default_metrics_log`, `default_rules_path`) is missing;
- the change requires editing a file outside the task's fence;
- a gate (`just check-ci`) fails outside the task's scope.

## Map

| Path | Change |
| :--- | :--- |
| `src/cli_docs.rs` | **new** — `Cli::command()` introspection, task-grouped `hurld docs`, `--reference`, `--output json`/`--json`, and Goldfish CLI Schema v1 (`__schema`) |
| `src/doctor.rs` | **new** — pure `evaluate_doctor` + read-only host probes (`btf`, `yeet`, `rules`, `state_dir`, `yeetd`, `clang`, `bpftool`) using `libc::access` ancestor checks |
| `src/explain.rs` | **new** — read-only preflight `hurld explain [--json] -- <command...>` emitting strict Goldfish `DecisionEnvelope` (`schema_version: 1`) |
| `src/summary.rs` | Extract `SummaryReport` (`hurld-summary/v1`), `SummaryRow`, `build_summary_report()`, and `format_summary_table()`; keep `summarize()` as thin wrapper |
| `src/lib.rs` | Export `pub mod cli_docs;`, `pub mod doctor;` (in `s2`), `pub mod explain;` (in `s3`) |
| `src/main.rs` | Curated `--help` (`after_help`, `ColorChoice::Never` on non-TTY / `NO_COLOR`), exit code mapping (`0`/`1`/`2`/`4`), `Docs`/`__Schema`/`Doctor`/`Explain` subcommands, `Summary` `--json`/`--output` |
| `Cargo.toml` | Add `[target.'cfg(unix)'.dependencies] libc = "0.2"` (already locked in `Cargo.lock` as `0.2.191`) |
| `goldfish.json` | **new** — repository-root Level 3 probe manifest (`discovery_args: ["__schema"]`, deterministic `explain` probes) |
| `Justfile` | Add `check-cli` recipe running `goldfish check ./target/release/hurld --level 3 --probes goldfish.json --good-citizen` |
| `README.md` | Document `hurld doctor`, `hurld docs`, `hurld explain`, and `hurld summary --json` |
| `tests/summary_test.rs` | Add `SummaryReport` (`hurld-summary/v1`), empty-window, and `--window-min <= 0` tests |
| `tests/cli_discovery_test.rs` | **new** — CLI integration tests for `--help` (examples, zero ANSI, `0555` `HOME`), `docs`, `docs --reference`, `docs --output json`, `__schema`, and `summary --json` |
| `tests/doctor_test.rs` | **new** — unit + CLI integration tests for `evaluate_doctor`, `state_dir` `access(2)` ancestor checks, `hurld doctor --json`, and zero-side-effect `HOME` |
| `tests/explain_test.rs` | **new** — unit + CLI integration tests for `hurld explain --json` strict `DecisionEnvelope` across `summary`, `watch`, `run`, and unknown subcommands |

## Reuse

- `src/main.rs::write_stdout_line()` (`~main.rs:117-121`) — handles `BrokenPipe` cleanly (`Ok(StdoutWrite::BrokenPipe)`); reuse for `docs`, `__schema`, `summary --json`, `doctor`, and `explain`.
- `src/cgroup.rs::default_metrics_log()` and `default_rules_path()` (`~cgroup.rs:23-35`) — reuse for `doctor` and `explain` default path resolution without duplicating XDG logic.
- `src/watchdog.rs::load_rules()` (`~watchdog.rs:19-22`) — reuse for `doctor`'s `rules` check and `explain`'s `watch`/`run` rules preflight.
- `src/summary.rs::summarize()` (`~summary.rs:86-181`) — keep `pub fn summarize(...) -> String` delegating to `format_summary_table(&build_summary_report(...))` so existing callers and `tests/summary_test.rs` stay compatible.
- `Cargo.lock:306` — `libc 0.2.191` is already locked; adding `libc = "0.2"` under `[target.'cfg(unix)'.dependencies]` requires no network fetch.

## House style

- Rust 2024 edition (`Cargo.toml:4`); `cargo clippy --all-targets -- -D warnings` (`Justfile:17`).
- `src/main.rs` returns `ExitCode` (`ExitCode::from(code)`); parse errors from `clap` already exit `2`.
- All JSON outputs on stdout use `serde_json::to_string` + `write_stdout_line`.

## Traps

- **`clap` `ColorChoice` on `--help` / errors (`src/main.rs:360`):** `Cli::parse()` runs before `main()` inspects flags, so `ColorChoice::Never` must be applied via `Cli::command().color(color_choice)` and `Command::get_matches()` (or `try_get_matches()`), checking `!io::stdout().is_terminal() || !io::stderr().is_terminal() || env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())`; otherwise `clap` can emit ANSI escapes on piped `--help` or error output.
- **`goldfish` Level 3 `DecisionEnvelope` strictness:** `goldfish 0.2.0-dev` decodes `explain --json` with `DisallowUnknownFields`; `DecisionEnvelope` must serialize only `schema_version`, `decision`, `layer`, `why`, `actor`, `agent_next`, `human_next`, `standing`, `side_effects` (`#[serde(deny_unknown_fields)]` in tests). Do not merge `doctor --json` fields into `DecisionEnvelope`.
- **Zero-side-effect `HOME` (`0555`):** Never call `create_dir_all` or write temp files in `doctor`, `explain`, `docs`, `__schema`, or `--help`. For `state_dir`, walk `ancestors()` to the first existing path and check `libc::access(c_path, libc::W_OK | libc::X_OK) == 0`.
- **Container-safe tests:** CI and jail containers lack `/sys/kernel/btf/vmlinux` and `yeet`. Never assert `hurld doctor` exits `0` against the ambient host in tests; inject probes or test `evaluate_doctor` directly, and test CLI `doctor` exit codes (`0` or `4`) + JSON schema shape.
- **`hurld doctor --output` vs `hurld run --output`:** `doctor` uses `--output <table|json>` for format selection and `--state-dir <PATH>` for the state directory override; `run`/`sink` keep `--output <PATH>`.

## Tasks

### Task s1: Add curated help, docs index, CLI schema, and summary JSON

- **After:** none
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `hurld --help` prints curated usage with an `Examples:` block containing at least three runnable commands, points to `hurld docs`, hides `__schema`, and emits zero ANSI escape sequences when stdout is piped or `NO_COLOR=1` is set.
  - **c2:** `hurld docs` prints a task-grouped index of all public commands, `hurld docs --reference` prints generated flag/default/example documentation from `Cli::command()`, and `hurld docs --output json` (and `--json`) emits valid JSON on stdout with exit `0`; `--reference` conflicts with `--output json`/`--json` (exit `2`).
  - **c3:** Hidden `hurld __schema` exits `0` and emits valid Goldfish CLI Schema v1 JSON with `schemaVersion: 1`, `name: "hurld"`, `version`, and `commands` derived from `Cli::command()`, with zero filesystem writes even under read-only (`0555`) `HOME` and `XDG_CACHE_HOME`.
  - **c4:** `src/summary.rs` exposes a typed `SummaryReport` (`schema: "hurld-summary/v1"`) that drives both human table formatting and `hurld summary --json` (including `mode: "redacted-tillr"` and empty-window `samples: 0, rows: []` exiting `0`), while rejecting `--window-min <= 0` with exit `2`.
  - **c5:** Unit and integration tests cover all discovery and `summary --json` behaviors, and `just check` passes cleanly.
- **Settled (do not re-open):**
  - Root `--help` lists daily commands (`run`, `watch`, `summary`, `sink`, `docs`), hides `__schema` (`#[command(hide = true)]`), and sets `after_help` with `Examples:` (>= 3 runnable commands) plus pointers to `hurld docs` and `hurld docs --output json`.
  - `ColorChoice::Never` whenever `!io::stdout().is_terminal() || !io::stderr().is_terminal()` or `NO_COLOR` is non-empty.
  - `hurld docs` groups: `Operate` (`run`, `watch`, `sink`), `Inspect` (`summary`), `Learn more` (`docs`). (`doctor` and `explain` join `Inspect` in Tasks `s2`/`s3`.)
  - `hurld __schema` JSON root: `schemaVersion: 1`, `name`, `version`, `about`, `commands: [{ name, group, about, usage, flags: [{ name, long, short, takes_value, value_name, default, possible_values }] }]`.
  - `SummaryReport`: `schema: "hurld-summary/v1"`, `mode`, `window_min`, `samples`, `span_sec`, `rows: Vec<SummaryRow>` (top 25 by existing score; `scope`, `comm`, `unlink_per_s`, `rename_per_s`, `exec_per_s`, `btrfs_wlock_per_s`, `stalls_50ms`, `max_stall_ms`). Empty window returns `samples: 0, span_sec: 0.0, rows: []` with exit `0` in `--json` and `"No hurld records in window."` in table mode. `--window-min <= 0.0` or `!is_finite()` exits `2`.
  - `docs --reference` conflicts with `--json` / `--output json` via `clap` `conflicts_with` (exit `2`).
- **Preconditions:** `just check-ci` is green on `6fa3ad7`; `src/main.rs`, `src/lib.rs`, `src/summary.rs`, and `tests/summary_test.rs` are clean.
- **Tests first:** Create `tests/cli_discovery_test.rs` with the test below and run `cargo test --test cli_discovery_test` (red — `__schema`, `docs`, and `summary --json` do not exist yet):

```rust
use std::process::Command;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

#[test]
fn help_and_schema_are_self_teaching_and_clean() {
    let help = Command::new(hurld_bin())
        .arg("--help")
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld --help");
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("Examples:"));
    assert!(stdout.contains("hurld docs"));
    assert!(!stdout.contains("__schema"));
    assert!(!stdout.contains("\x1b["));

    let schema = Command::new(hurld_bin())
        .arg("__schema")
        .output()
        .expect("run hurld __schema");
    assert!(schema.status.success());
    let v: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
    assert_eq!(v["schemaVersion"], 1);
    assert_eq!(v["name"], "hurld");
    assert!(v["commands"].as_array().is_some_and(|a| !a.is_empty()));
}
```

- **Change:**
  - `src/cli_docs.rs` (new): introspect `clap::Command` via `Cli::command()`, render `docs` (task-grouped index), `docs --reference`, `docs --output json`, and `__schema` (`CliSchemaV1`).
  - `src/lib.rs`: add `pub mod cli_docs;`.
  - `src/summary.rs`: add `SummaryReport` / `SummaryRow`, `build_summary_report()`, and `format_summary_table()`; keep `summarize()` delegating to them.
  - `src/main.rs`: add `OutputFormat` (`Table`, `Json`), `Docs` (`--reference`, `--json`, `--output`), hidden `__Schema`, `--json` / `--output` on `Summary`, `after_help` on `Cli`, `ColorChoice::Never` on non-TTY / `NO_COLOR`, and `ExitCode` helper (`0`, `1`, `2`, `4`).
  - `tests/summary_test.rs` and `tests/cli_discovery_test.rs`: cover `SummaryReport`, `redacted-tillr`, empty window, invalid `--window-min`, `docs` conflicts, `0555` `HOME` zero-side-effects, and zero ANSI escapes.
- **Gates:** `just check`
- **Fences:** Do not add `libc` to `Cargo.toml`, do not create `src/doctor.rs` or `src/explain.rs`, and do not edit `goldfish.json` or `README.md`.
- **Commit message:** `feat(cli): add curated help, docs/__schema discovery, and summary --json`
- **Report:** Paste the red `cargo test --test cli_discovery_test` output, the green `just check` output, and any cosmetic tree drift encountered.

### Task s2: Add zero-side-effect hurld doctor capability health check

- **After:** s1
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `hurld doctor [--json] [--output table|json] [--rules <PATH>] [--yeet-bin <PATH>] [--state-dir <PATH>]` evaluates `btf`, `yeet`, `rules`, `state_dir` (`required: true`) and `yeetd`, `clang`, `bpftool` (`required: false`) using read-only checks.
  - **c2:** `state_dir` writability checks never call `create_dir_all` or write temp probe files; when `--state-dir` does not exist yet, `doctor` walks to the nearest existing ancestor and verifies write/execute access via `libc::access(W_OK | X_OK)`.
  - **c3:** `hurld doctor --json` and `hurld doctor --output json` emit one valid UTF-8 `hurld-doctor/v1` JSON object (`schema`, `ok`, `required_failed`, `optional_warned`, `exit_code`, `checks`) on stdout, with zero ANSI escapes when piped or `NO_COLOR=1`.
  - **c4:** `hurld doctor` exits `0` when all required checks pass (even if optional checks warn) and exits `4` when any required check fails, while writing zero files to `HOME`, `XDG_*`, or `cwd`.
  - **c5:** Unit and CLI integration tests cover healthy, optional-warn, required-fail, invalid `rules.toml`, and read-only `HOME` cases, and `just check` passes cleanly.
- **Settled (do not re-open):**
  - Check IDs and required flags: `btf` (required), `yeet` (required), `rules` (required), `state_dir` (required), `yeetd` (optional), `clang` (optional), `bpftool` (optional).
  - Status values: `"ok"`, `"warn"` (optional missing), `"fail"` (required failed).
  - `DoctorReport`: `schema: "hurld-doctor/v1"`, `ok: required_failed == 0`, `required_failed`, `optional_warned`, `exit_code: if ok { 0 } else { 4 }`, `checks: Vec<DoctorCheck>` (`id`, `required`, `status`, `detail`, `fix`).
  - `state_dir` writability: never create directories or probe files; resolve existing dir or nearest existing ancestor and check `libc::access(c_path, libc::W_OK | libc::X_OK) == 0` on Unix.
- **Preconditions:** Task `s1` is landed; `just check-ci` is green; `Cargo.toml`, `src/`, and `tests/` are clean.
- **Tests first:** Create `tests/doctor_test.rs` with the test below and run `cargo test --test doctor_test` (red — `hurld::doctor` and `hurld doctor` do not exist yet):

```rust
use hurld::doctor::{DoctorCheck, DoctorStatus, evaluate_doctor};

#[test]
fn evaluate_doctor_maps_optional_warn_to_zero_and_required_fail_to_four() {
    let checks = vec![
        DoctorCheck::ok("btf", true, "present"),
        DoctorCheck::warn("clang", "missing", "install clang for make bpf"),
    ];
    let ok_report = evaluate_doctor(checks);
    assert!(ok_report.ok);
    assert_eq!(ok_report.exit_code, 0);
    assert_eq!(ok_report.optional_warned, 1);

    let fail_report = evaluate_doctor(vec![DoctorCheck::fail(
        "rules",
        true,
        "missing rules.toml",
        "pass --rules <PATH>",
    )]);
    assert!(!fail_report.ok);
    assert_eq!(fail_report.exit_code, 4);
    assert_eq!(fail_report.required_failed, 1);
    assert_eq!(fail_report.checks[0].status, DoctorStatus::Fail);
}
```

- **Change:**
  - `Cargo.toml`: add `[target.'cfg(unix)'.dependencies] libc = "0.2"`.
  - `src/doctor.rs` (new): define `DoctorStatus`, `DoctorCheck`, `DoctorReport`, `evaluate_doctor()`, `is_writable_path()` (using `libc::access`), `format_doctor_table()`, and read-only `run_doctor()` probes.
  - `src/lib.rs`: add `pub mod doctor;`.
  - `src/main.rs`: add `Commands::Doctor` (`--json`, `--output`, `--rules`, `--yeet-bin`, `--state-dir`) returning `ExitCode::from(report.exit_code)`.
  - `src/cli_docs.rs`: include `doctor` under `Inspect` task group.
  - `tests/doctor_test.rs`: cover `evaluate_doctor`, `state_dir` non-existent child under writable parent vs `0555` parent, invalid `rules.toml`, `doctor --json` / `doctor --output json`, and zero writes in isolated `HOME`.
- **Gates:** `just check`
- **Fences:** Do not create `src/explain.rs` or `goldfish.json`, and do not modify `Justfile` or `README.md`.
- **Commit message:** `feat(doctor): add zero-side-effect hurld doctor capability check`
- **Report:** Paste the red `cargo test --test doctor_test` output, the green `just check` output, and any cosmetic tree drift encountered.

### Task s3: Add hurld explain preflight and Goldfish Level 3 verification

- **After:** s2
- **Seat:** build
- **Waits on questions:** none
- **Criteria:**
  - **c1:** `hurld explain [--json] -- <command...>` performs read-only precondition evaluation for `summary`, `docs`, `doctor`, `explain`, `sink`, `watch`, `run`, and unknown subcommands without executing the command or writing any files.
  - **c2:** `hurld explain --json -- <command...>` emits a strict `DecisionEnvelope` JSON object (`schema_version`, `decision`, `layer`, `why`, `actor`, `agent_next`, `human_next`, `standing`, `side_effects` — no unknown fields), exiting `0` on `allow` and `4` on `blocked`.
  - **c3:** Repository-root `goldfish.json` configures `discovery_args: ["__schema"]` and deterministic Level 3 probes (`explain-summary-allow` and `explain-watch-missing-rules` with `allow_non_zero_exit: true`) that pass identically on Linux hosts and unprivileged containers.
  - **c4:** `Justfile` adds a `check-cli` recipe running `goldfish check` at `--level 3 --probes goldfish.json --good-citizen`, and `README.md` documents `hurld doctor`, `hurld docs`, `hurld explain`, and `hurld summary --json`.
  - **c5:** `just check` passes and `goldfish check <built-hurld> --level 3 --probes goldfish.json --good-citizen` reports `ok: true` with zero failed checks and zero advisory warnings.
- **Settled (do not re-open):**
  - `DecisionEnvelope` exact fields (`schema_version: 1`, `decision`, `layer`, `why`, `actor`, `agent_next`, `human_next`, `standing`, `side_effects`) — no extra fields.
  - `summary`, `docs`, `doctor`, `explain`, `sink`: `decision: "allow"`, `layer: "precondition"`, `actor: "agent"`, `standing: "active"`, `side_effects: "none"`, `agent_next: ["hurld <args...>"]`, exit `0`.
  - `watch [--rules <PATH>]`: `allow` (exit `0`) when `load_rules` succeeds; `blocked` (`actor: "agent"`, `standing: "missing"`, `agent_next: ["hurld doctor --json"]`, exit `4`) when missing/invalid.
  - `run [--rules <PATH>] [--yeet-bin <PATH>]`: `allow` (exit `0`) when `rules`, `yeet`, and `btf` pass; `blocked` (exit `4`) with `actor: "human"` and `human_next` when `btf` or `yeet` is missing, or `actor: "agent"` and `agent_next` when `--rules` is missing/invalid.
  - Unknown subcommand: `blocked`, `actor: "agent"`, `standing: "missing"`, `agent_next: ["hurld docs --output json"]`, exit `4`.
  - `goldfish.json`: `discovery_args: ["__schema"]` and probes `explain-summary-allow` + `explain-watch-missing-rules` (`allow_non_zero_exit: true`).
- **Preconditions:** Task `s2` is landed; `just check-ci` is green; `goldfish` is installed on `PATH` for `just check-cli`.
- **Tests first:** Create `tests/explain_test.rs` with the test below and run `cargo test --test explain_test` (red — `hurld explain` does not exist yet):

```rust
use std::process::Command;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

#[test]
fn explain_summary_allows_and_missing_watch_rules_blocks() {
    let allow = Command::new(hurld_bin())
        .args(["explain", "--json", "--", "summary"])
        .output()
        .expect("run hurld explain summary");
    assert!(allow.status.success());
    let v: serde_json::Value = serde_json::from_slice(&allow.stdout).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["decision"], "allow");
    assert_eq!(v["layer"], "precondition");
    assert_eq!(v["actor"], "agent");

    let blocked = Command::new(hurld_bin())
        .args([
            "explain",
            "--json",
            "--",
            "watch",
            "--rules",
            "/nonexistent/hurld-rules.toml",
        ])
        .output()
        .expect("run hurld explain watch");
    assert_eq!(blocked.status.code(), Some(4));
    let b: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(b["decision"], "blocked");
    assert_eq!(b["actor"], "agent");
}
```

- **Change:**
  - `src/explain.rs` (new): define `DecisionEnvelope`, `evaluate_explain(args: &[String]) -> (DecisionEnvelope, u8)`, and human formatter.
  - `src/lib.rs`: add `pub mod explain;`.
  - `src/main.rs`: add `Commands::Explain { json, output, command: Vec<String> }` (`#[arg(trailing_var_arg = true, allow_hyphen_values = true)]`).
  - `src/cli_docs.rs`: include `explain` under `Inspect` task group.
  - `goldfish.json` (new): add `discovery_args` and the two Level 3 probes.
  - `Justfile`: add `check-cli` recipe (`cargo build --release` then `goldfish check ./target/release/hurld --level 3 --probes goldfish.json --good-citizen`).
  - `README.md`: document `hurld doctor`, `hurld docs`, `hurld explain`, and `hurld summary --json`.
  - `tests/explain_test.rs`: cover `DecisionEnvelope` strict field set, `summary`/`docs`/`doctor`/`explain`/`sink`/`watch`/`run`/unknown subcommands, and zero side effects.
- **Gates:** `just check` and `just check-cli` (when `goldfish` is on `PATH`).
- **Fences:** Do not alter existing `run`, `sink`, `watch`, or default `summary` flags/outputs.
- **Commit message:** `feat(cli): add hurld explain preflight and Goldfish Level 3 probes`
- **Report:** Paste the red `cargo test --test explain_test` output, the green `just check` and `goldfish check` outputs, and any cosmetic tree drift encountered.

## Ships with

- Unit tests: `SummaryReport` (`hurld-summary/v1`), `evaluate_doctor` (`0` vs `4`), `state_dir` `access(2)` ancestor checks, `evaluate_explain` (`DecisionEnvelope` strict fields).
- Integration tests: `tests/cli_discovery_test.rs`, `tests/doctor_test.rs`, `tests/explain_test.rs` covering `--help` (`Examples:`, zero ANSI, `0555` `HOME`), `docs`, `__schema`, `summary --json`, `doctor --json`, `explain --json`, plus `goldfish check --level 3 --probes goldfish.json --good-citizen`.
- Docs: `README.md` Usage section for `doctor`, `docs`, `explain`, and `summary --json`.
- Config/manifests: `goldfish.json`, `Justfile` (`check-cli`), `Cargo.toml` (`libc = "0.2"` on Unix).
- Cheap and yours: internal struct/module layout of `src/cli_docs.rs`, `src/doctor.rs`, `src/explain.rs`, and exact human table spacing in `doctor`/`docs`/`explain`.
- **Stop and ask** if `goldfish check` rejects any `__schema` or `DecisionEnvelope` field not listed in `docs/design/goldfish-cli-and-doctor.md`.

## Don't

- Don't emit `DecisionEnvelope` fields inside `hurld doctor --json` — Goldfish `0.2.0-dev` rejects unknown fields on Level 3 probes.
- Don't test `state_dir` writability by creating and deleting a temp probe file — breaks zero-side-effect `0555` `HOME` invariants.
- Don't spawn `yeet` or load eBPF objects in `doctor` or `explain`.
- Don't make `just check-ci` depend on `goldfish` being installed on GitHub runners.
