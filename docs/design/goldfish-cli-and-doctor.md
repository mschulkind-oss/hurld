---
title: "Upgrade hurld CLI to Goldfish Level 3 and add zero-side-effect hurld doctor"
status: accepted
stage: DECIDED
next: "Complete — all M2 Goldfish Level 3 CLI, doctor, and explain items built"
tags: [design, cli, goldfish, doctor, ergonomics]
vantage:
  status-chip: true
---

# Upgrade hurld CLI to Goldfish Level 3 and add zero-side-effect hurld doctor

**Status:** 2026-12-11. Built: curated `--help`, `hurld docs`/`__schema`, and `hurld summary --json` landed in `edd9bac`; zero-side-effect `hurld doctor` (`hurld-doctor/v1`, exit `4` on required failure) landed in `1c187c0`; read-only `hurld explain` (`DecisionEnvelope`, exit `0`/`4`), repository-root `goldfish.json`, `just check-cli`, and `README.md` documentation are built in this change.

> **In short.** Give `hurld` a self-teaching, machine-inspectable command-line surface that passes Goldfish (the black-box CLI conformance runner) at Level 3 with `--good-citizen` hygiene: a curated `--help` with runnable examples, live-generated `hurld docs` and `__schema` discovery, structured `--json` output on `summary` and a new zero-side-effect `hurld doctor` capability check, and a read-only `hurld explain` preflight emitting a strict `DecisionEnvelope` (a structured JSON record separating what blocked a command from who acts next) verified by `goldfish.json`.

**Why it matters.** Prior to this effort, a human or coding agent picking up `hurld` cold got only `clap`'s bare subcommand list with no examples, could not inspect the command tree as JSON, and could not parse `hurld summary` without scraping a fixed-width table; with discovery, `summary --json` (`edd9bac`), and zero-side-effect `hurld doctor` (`1c187c0`) now landed, operators still lack a read-only `hurld explain` preflight emitting strict Goldfish `DecisionEnvelope` JSON and repository-level `goldfish.json` verification.

**The shape.** One `clap` command tree drives curated `--help`, `hurld docs [--output json | --reference]`, and hidden `hurld __schema`; typed report structs (`SummaryReport`, `DoctorReport`, and `DecisionEnvelope`) project identically to human tables, JSON stdout, and structured exit codes (`0`, `1`, `2`, `4`); and `goldfish.json` mechanically gates conformance.

**Cost.** Adds three new subcommands (`docs`, `doctor`, `explain`) plus hidden `__schema`, a `libc` `access(2)` call (or Unix permission check) for zero-side-effect directory writability, and a repository-root `goldfish.json` probe manifest.

**Start at [§3](#3-proposed-design)** — the discovery, `summary --json`, zero-side-effect `doctor`, and Level 3 `explain` contracts.

**Needs your ruling:** None.

**Reads with:** [design.md](../design.md) (overall two-tier architecture), [roadmap.md](../roadmap.md#m2--latest-goldfish-020-dev-level-23----good-citizen-cli--hurld-doctor) (M2 priority).

---

## 1. Verdict and governing principles

Upgrade `hurld`'s CLI surface in three small, sequential slices — curated discovery plus `summary --json`, zero-side-effect `hurld doctor`, and read-only `hurld explain` with `goldfish.json` — so both humans and agents can discover, diagnose, and script `hurld` cold without scraping prose or mutating host state.

Four principles govern every trade-off below:

- **P1 — Single-source CLI metadata.** Curated `--help`, `hurld docs`, `hurld docs --reference`, `hurld docs --output json`, and `hurld __schema` all derive command and flag definitions from the live `clap::CommandFactory` tree so help text and machine schemas can never drift.
- **P2 — Honest single-source projection.** Every reporting verb (`summary`, `doctor`, `explain`) computes one typed struct first and projects human output, `--json` stdout, and process exit code (`0` success, `1` runtime fault, `2` usage error, `4` precondition refusal) from that same value.
- **P3 — Zero side effects on read-only verbs.** `--help`, `--version`, `docs`, `__schema`, `doctor`, and `explain` must never create directories, touch log files, write temp probes, or mutate `HOME` / `XDG_*` / current working directory — even when `HOME` and `XDG_CACHE_HOME` are mounted read-only (`0555`).
- **P4 — Container-safe deterministic conformance.** `goldfish check <bin> --level 3 --probes goldfish.json --good-citizen` and all `just check` tests must pass deterministically on both full Linux hosts and unprivileged CI containers lacking `/sys/kernel/btf/vmlinux` or `yeet`.

### Definitions

- **Goldfish conformance levels (`--level 1|2|3`) and `--good-citizen`:** The black-box CLI probe tiers enforced by the `goldfish` (`0.2.0-dev`) runner: Level 1 checks `--help` usage, runnable examples, clean non-TTY pipes (no ANSI escapes), zero side effects, and non-zero exit on unknown subcommands; Level 2 adds machine-readable command discovery (`__schema` CLI Schema v1 or `docs --output json`); Level 3 adds preflight `DecisionEnvelope` probes via `--probes goldfish.json`; and `--good-citizen` adds advisory checks for read-only `HOME`/`XDG_CACHE_HOME` resilience and a `doctor --json` capability surface. (From the `goldfish` CLI tool.)
- **DecisionEnvelope:** A strict JSON preflight record (no unknown fields) defined by Goldfish (`pkg/decision`, `schema_version: 1`) that separates *what* blocked an operation (`layer`: `precondition | policy | downstream-hook | state-hold | runtime-fault`) from *who* moves next (`actor`: `agent | human | system`) and provides exact runnable next commands (`agent_next`, `human_next`), rather than returning a free-form error string. (From Goldfish `pkg/decision`.)

## 2. What exists today

As of this change (after `edd9bac` landed discovery and `summary --json` and `1c187c0` landed `hurld doctor`), [src/main.rs](../../src/main.rs) defines `ROOT_AFTER_HELP`, `struct Cli`, and `enum Commands` with eight subcommands (`Run`, `Watch`, `Summary`, `Doctor`, `Explain`, `Sink`, `Docs`, and hidden `Schema`):

- **Curated `--help` and discovery verbs (built in `edd9bac`):** `Cli` sets `after_help = ROOT_AFTER_HELP` ([src/main.rs](../../src/main.rs#L32-L53)) with an `Examples:` block and pointers to `hurld docs` and `hurld docs --output json`; `cli_color_choice()` ([src/main.rs](../../src/main.rs#L179)) disables ANSI escapes when stdout/stderr is non-TTY or `NO_COLOR` is set. [src/cli_docs.rs](../../src/cli_docs.rs) drives `hurld docs`, `hurld docs --reference`, `hurld docs --output json` / `--json`, and hidden `hurld __schema` (`#[command(name = "__schema", hide = true)]`) directly from `Cli::command()`.
- **Typed `hurld summary --json` (built in `edd9bac`):** [src/summary.rs](../../src/summary.rs#L79-L115) defines typed structs `SummaryRow` (`#L79-L91`) and `SummaryReport` (`#L93-L101`, `schema: "hurld-summary/v1"`) plus `build_summary_report`; `Commands::Summary` in [src/main.rs](../../src/main.rs#L92-L103) exposes `--json` and `--output` (`table|json`).
- **Zero-side-effect `hurld doctor` (built in `1c187c0`):** [src/doctor.rs](../../src/doctor.rs) implements `DOCTOR_SCHEMA` (`"hurld-doctor/v1"`, `#L12`), `evaluate_doctor` (`#L124-L151`, returning exit code `0` or `4`), and read-only `is_writable_path` (`#L156-L183`, checking `libc::access(W_OK | X_OK)` without creating files or directories), wired to `Commands::Doctor` in [src/main.rs](../../src/main.rs#L105-L116) and tested in [tests/doctor_test.rs](../../tests/doctor_test.rs).
- **Read-only `hurld explain`, `goldfish.json`, and `just check-cli` (built):** [src/explain.rs](../../src/explain.rs) implements `DecisionEnvelope` (`schema_version: 1`) and `evaluate_explain_with_env` (exit `0` on `allow`, `4` on `blocked`), wired to `Commands::Explain` in [src/main.rs](../../src/main.rs) and tested in [tests/explain_test.rs](../../tests/explain_test.rs). Repository-root [goldfish.json](../../goldfish.json) configures `discovery_args: ["__schema"]` and deterministic Level 3 probes (`explain-summary-allow`, `explain-watch-missing-rules`), gated by `just check-cli` in [Justfile](../../Justfile) and documented in [README.md](../../README.md).
- **Pre-implementation Goldfish baseline (2026-12-10, commit `413c01d`, `goldfish 0.2.0-dev`):**
  - `goldfish check <debug-hurld> --level 1 --output json` passed `5/5` (`l1-help-usage`, `l1-help-no-ansi`, `l1-help-no-side-effects`, `l1-help-examples`, `l1-unknown-subcommand-nonzero`), although `hurld --help` then omitted an explicit `Examples:` block and `hurld docs` pointer.
  - `goldfish check <debug-hurld> --level 2 --good-citizen --output json` **failed** `l2-discovery-json` (all four probes — `__schema`, `docs --output json`, `docs --json`, and `--schema` — exited `2`) and warned on `gc-doctor-json` (`doctor --json` and `doctor --output json` both exited `2`), while passing `gc-readonly-cache-home`.

## 3. Proposed design

### 3.1 Curated front-door `--help`, clean pipes, and exit codes

Update `Cli` in [src/main.rs](../../src/main.rs) so the bare binary teaches itself on the first invocation:

- **Curated root `--help`:** List daily commands in task order (`run`, `watch`, `summary`, `doctor`, `sink`, `docs`, `explain`) with concise one-line descriptions drawn from the live `clap` definitions, hide `__schema` via `#[command(hide = true)]`, and attach an `after_help` block containing:
  - an `Examples:` section with at least three runnable invocations (`hurld doctor`, `hurld summary --window-min 10 --json`, `hurld watch --rules rules.toml --window-min 10`), and
  - a footer pointing to `hurld docs` (full task-grouped index) and `hurld docs --output json` (machine-readable command tree).
- **Clean pipes (`NO_COLOR` and non-TTY):** Emit zero ANSI escape sequences when `stdout` (or `stderr` for errors) is not a terminal or when `NO_COLOR` is set. Configure `clap` with `ColorChoice::Never` whenever `!stdout.is_terminal()` or `NO_COLOR` is non-empty.
- **Standardized exit-code contract:**

| Exit code | Meaning | Where used |
| :--- | :--- | :--- |
| `0` | Success (including clean `BrokenPipe` on stdout) | All commands on normal completion; `summary` with empty window; `doctor` when all required checks pass; `explain` when `decision == "allow"`. |
| `1` | Runtime or I/O fault | Subprocess crash, sink I/O error, unreadable rules in `run`/`watch`, unexpected serialization failure. |
| `2` | CLI usage / parse error | Unknown subcommands, invalid flags, invalid `--max-bytes 0`, or invalid `--window-min <= 0` (`clap` default). |
| `4` | Precondition refusal | `hurld doctor` when any `required: true` capability check fails; `hurld explain` when `decision == "blocked"`. |

### 3.2 Machine-readable discovery: `hurld docs` and `hurld __schema`

Introduce a dedicated CLI metadata module (`src/cli_docs.rs`) that introspects `Cli::command()` via `clap::CommandFactory` and pairs each public subcommand with static task-group metadata (`Operate`, `Inspect`, `Learn more`) and runnable examples:

- **`hurld docs` (default human mode):** Prints every public subcommand grouped by task (`Operate`: `run`, `watch`, `sink`; `Inspect`: `summary`, `doctor`, `explain`; `Learn more`: `docs`), with usage and short description, ending with pointers to `hurld docs --reference` and `hurld docs --output json`.
- **`hurld docs --reference`:** Generates the complete flag-by-flag reference directly from `Cli::command()` (for every public subcommand: usage, description, each flag's long/short name, value name, default value, possible enum values, and examples).
- **`hurld docs --output json` (with `--json` shorthand alias and `--output table|json`):** Emits a single valid UTF-8 JSON object listing `name`, `version`, `about`, and `commands` (each with `name`, `group`, `short`, `usage`, `examples`, and `flags`).
- **`hurld __schema` (hidden subcommand):** Emits strict Goldfish CLI Schema v1 JSON on `stdout` and exits `0`:
  ```json
  {
    "schemaVersion": 1,
    "name": "hurld",
    "version": "0.1.0",
    "about": "Always-on eBPF host performance telemetry and sustained-window alarm watchdog",
    "commands": [
      {
        "name": "doctor",
        "group": "Inspect",
        "about": "Check host prerequisites and configuration without side effects",
        "usage": "hurld doctor [OPTIONS]",
        "flags": [
          { "name": "json", "long": "--json", "takes_value": false, "default": null }
        ]
      }
    ]
  }
  ```
- **Conflict handling:** `--reference` and `--output json` / `--json` are mutually exclusive (`clap` `conflicts_with` → exit `2`). Both `docs` and `__schema` perform zero filesystem reads or writes.

### 3.3 Machine-readable `hurld summary --json`

Refactor [src/summary.rs](../../src/summary.rs) to separate pure data aggregation from presentation:

- **Typed intermediate structs (`SummaryReport` and `SummaryRow`):**
  - `SummaryReport`: `schema` (`"hurld-summary/v1"`), `mode` (`"host"` or `"redacted-tillr"`), `window_min` (`f64`), `samples` (`usize`), `span_sec` (`f64`), `rows` (`Vec<SummaryRow>`, capped at top 25 using the existing ranking score).
  - `SummaryRow`: `scope`, `comm`, `unlink_per_s`, `rename_per_s`, `exec_per_s`, `btrfs_wlock_per_s`, `stalls_50ms`, `max_stall_ms` (plus raw counts if needed, keeping rate fields directly consumable by `jq`).
- **Single-source projection:** `build_summary_report(records, cg_map, mode, window_min) -> SummaryReport` feeds both:
  - `format_summary_table(&report) -> String` (preserving the exact existing human table layout and `"No hurld records in window."` message when `samples == 0`), and
  - `hurld summary --json` (and `--output table|json`, defaulting to `table`), which serializes `SummaryReport` as one compact UTF-8 JSON line to `stdout` via `write_stdout_line`.
- **Degenerate inputs:** Missing `metrics.ndjson`, empty file, or zero records inside `window_min` still exits `0`, printing `"No hurld records in window."` in table mode and `{"schema":"hurld-summary/v1","mode":"host","window_min":5.0,"samples":0,"span_sec":0.0,"rows":[]}` in JSON mode. `window_min <= 0.0` or non-finite fails with exit `2`.

### 3.4 Zero-side-effect `hurld doctor`

Add `hurld doctor [--json] [--output table|json] [--rules <PATH>] [--yeet-bin <PATH>] [--state-dir <PATH>]` backed by a pure evaluation layer and a read-only probe shell (`src/doctor.rs`), matching [the roadmap](../roadmap.md#m2--latest-goldfish-020-dev-level-23----good-citizen-cli--hurld-doctor):

- **Checks and required vs. optional classification:**

| Check ID | Required | Read-only probe | Failure / warning remediation |
| :--- | :--- | :--- | :--- |
| `btf` | Yes | Open `/sys/kernel/btf/vmlinux` read-only (`File::open`) | Kernel BTF unavailable (e.g., container or kernel built without `CONFIG_DEBUG_INFO_BTF`); run on a BTF-enabled Linux host. |
| `yeet` | Yes | Resolve `--yeet-bin` (explicit path, `PATH`, or `/usr/bin/yeet`) and verify regular executable file via `metadata` | Install `yeet` or pass `--yeet-bin <PATH>`. |
| `yeetd` | No | Read-only check for `yeetd` binary on `PATH` or existing `/run/yeetd.sock` / `/var/run/yeetd.sock` | Start `yeetd.service` on the host before running `hurld run`. |
| `rules` | Yes | Resolve `--rules` (default `default_rules_path()`) and parse via `load_rules(&path)` | Fix TOML syntax or create/pass a valid `--rules <PATH>`. |
| `state_dir` | Yes | Resolve `--state-dir` (default parent of `default_metrics_log()`). **Never `mkdir` or create probe files.** If the path exists, verify it is a directory and writable (`is_writable_path`). If it does not exist, walk up to the nearest existing ancestor and verify that ancestor is writable. | Grant write permission to the state directory or pass `--output` under a writable directory. |
| `clang` | No | Resolve `clang` on `PATH` (executable check) | Required only for building eBPF objects (`make bpf`); not needed if prebuilt `.bpf.o` files are installed. |
| `bpftool` | No | Resolve `bpftool` on `PATH` (executable check) | Required only for generating `bpf/vmlinux.h` (`make bpf`); not needed if prebuilt `.bpf.o` files are installed. |

- **Zero-side-effect writability check (`is_writable_path`):** Check permissions via `libc::access(c_path, libc::W_OK | libc::X_OK)` (or, without adding `libc` if not yet present, inspect `std::os::unix::fs::MetadataExt` mode bits against `uid`/`gid` or `access(2)` via `libc = "0.2"`, which is already in [Cargo.lock](../../Cargo.lock)). Using `access(2)` respects ACLs, read-only bind mounts (`EROFS`), and `0555` `HOME` directories with zero filesystem writes.
- **Pure report evaluator (`evaluate_doctor(checks: Vec<DoctorCheck>) -> DoctorReport`):**
  - `status` per check is `"ok"`, `"warn"` (optional check missing), or `"fail"` (required check failed).
  - `DoctorReport` (`schema: "hurld-doctor/v1"`): `{ schema, ok, required_failed, optional_warned, exit_code, checks: [...] }`.
  - `ok` is `true` iff `required_failed == 0`. `exit_code` is `0` when `ok` is `true`, and `4` (precondition refusal) when any required check fails.
- **Projection:** Human table mode prints one aligned line per check (`OK`, `WARN`, `FAIL`), its detail, and remediation `fix` for non-`OK` rows. `--json` (or `--output json`) emits one valid UTF-8 JSON object on `stdout` and exits with `report.exit_code` — satisfying Goldfish's `gc-doctor-json` probe both on healthy hosts (`exit 0`) and in isolated containers (`exit 4`).

### 3.5 Read-only `hurld explain` and Level 3 `goldfish.json` verification

Because Goldfish `0.2.0-dev` decodes Level 3 probe stdout strictly as a `DecisionEnvelope` (rejecting unknown fields like `checks`), `hurld doctor --json` and Level 3 preflight stay cleanly separated rather than conflated:

- **`hurld explain [--json] -- <command...>` (`src/explain.rs`):**
  - Evaluates whether a target `hurld` command's preconditions are satisfied without executing the command or writing any files.
  - Emits a strict Goldfish `DecisionEnvelope` (`schema_version: 1`, `decision`, `layer`, `why`, `actor`, `agent_next`, `human_next`, `standing`, `side_effects`) in `--json` mode, or a concise human summary in default mode.
  - **Precondition rules:**
    - Read-only / local commands (`summary`, `docs`, `doctor`, `explain`, `sink`): always `decision: "allow"`, `layer: "precondition"`, `actor: "agent"`, `standing: "active"`, `side_effects: "none"`, `agent_next: ["hurld <args...>"]`, exit `0`.
    - `watch [--rules <PATH>]`: checks `rules` via `load_rules`. Returns `allow` (exit `0`) when valid; returns `decision: "blocked"`, `layer: "precondition"`, `actor: "agent"`, `standing: "missing"`, `agent_next: ["hurld doctor --json"]`, exit `4` when missing or invalid.
    - `run [--rules <PATH>] [--yeet-bin <PATH>]`: checks `rules`, `yeet`, and `btf`. Returns `allow` (exit `0`) when all pass; returns `blocked` (exit `4`) with `actor: "human"` and `human_next` when host BTF or `yeet` is missing, or `actor: "agent"` and `agent_next` when `--rules` is missing/invalid.
    - Unknown subcommand: returns `decision: "blocked"`, `layer: "precondition"`, `actor: "agent"`, `standing: "missing"`, `agent_next: ["hurld docs --output json"]`, exit `4`.
- **Repository `goldfish.json`:**
  ```json
  {
    "discovery_args": ["__schema"],
    "probes": [
      {
        "name": "explain-summary-allow",
        "args": ["explain", "--json", "--", "summary"],
        "expect_decision": "allow",
        "expect_layer": "precondition",
        "expect_actor": "agent"
      },
      {
        "name": "explain-watch-missing-rules",
        "args": ["explain", "--json", "--", "watch", "--rules", "/nonexistent/hurld-rules.toml"],
        "expect_decision": "blocked",
        "expect_layer": "precondition",
        "expect_actor": "agent",
        "allow_non_zero_exit": true
      }
    ]
  }
  ```
- **Mechanical verification:**
  - Add a `just check-cli` recipe in [Justfile](../../Justfile) that builds `hurld` and runs `goldfish check ./target/release/hurld --level 3 --probes goldfish.json --good-citizen` when `goldfish` is installed.
  - Add Rust integration tests in `tests/` verifying Level 1/2/3/good-citizen invariants (`--help` examples + zero ANSI + zero side effects in empty/read-only `HOME`, `__schema` CLI Schema v1 root fields, `docs --output json` and `docs --reference`, `summary --json`, `doctor --json` zero side effects + exit `4` on missing required checks, and `explain --json` strict `DecisionEnvelope` fields) so `just check-ci` gates the contract even on GitHub runners without the `goldfish` binary.

## 4. Non-goals and forbidden behavior

- **No files created by read-only verbs:** `doctor`, `explain`, `docs`, `__schema`, and `--help` must never call `fs::create_dir_all`, `OpenOptions::create`, or write temp files to test writability.
- **No spawning `yeet` or loading BPF in `doctor` / `explain`:** Live BPF verifier checks remain `make check-load`'s job; `doctor` inspects prerequisites statically and completes in milliseconds.
- **No breaking changes to existing flags or default text outputs:** `hurld run`, `hurld sink`, `hurld watch`, and default `hurld summary` (without `--json`) preserve their existing flags and output contracts.
- **No hard CI dependency on external `goldfish` binary:** `just check-ci` stays self-contained in Rust + Node; `just check-cli` runs `goldfish check` wherever `goldfish` is available.

## 5. Alternatives considered

- **Emit `DecisionEnvelope` fields directly inside `hurld doctor --json`.** Rejected: empirically tested against `goldfish 0.2.0-dev` on 2026-12-10, Goldfish's Level 3 probe decoder rejects unknown JSON fields (`decode DecisionEnvelope: json: unknown field "checks"`), so `doctor --json` cannot carry both `checks` and a strict `DecisionEnvelope`. Keeping `doctor --json` as the capability report and `explain --json` as the strict `DecisionEnvelope` cleanly satisfies both `gc-doctor-json` and Level 3 probes.
- **Target only Level 2 without `explain` or `goldfish.json` probes.** Rejected: [the roadmap](../roadmap.md#m2--latest-goldfish-020-dev-level-23----good-citizen-cli--hurld-doctor) explicitly asks for Goldfish Level 2/3 + `--good-citizen` and `goldfish.json` verification.
- **Test state directory writability by creating and deleting a `.hurld-probe` temp file.** Rejected: violates P3 (zero side effects) and fails Goldfish's isolated-HOME side-effect check whenever a cleanup races or fails.
- **Hand-maintain static Markdown for `hurld docs --reference`.** Rejected: hand-maintained flag tables rot as soon as a flag is added to `enum Commands`; generating from `Cli::command()` eliminates drift by construction.

## 6. Risks

| Risk | Mitigation |
| :--- | :--- |
| `doctor --json` fails in CI containers lacking BTF/`yeet`, breaking `goldfish check` | Confirmed against `goldfish 0.2.0-dev` on 2026-12-10: `gc-doctor-json` treats a valid JSON object with non-zero exit (`4`) in an isolated HOME as passing; Level 3 probes target deterministic `explain` cases (`summary` and missing `--rules`). |
| `clap` emits ANSI color escapes when piped or under `NO_COLOR=1` | Explicitly configure `ColorChoice::Never` whenever `!stdout.is_terminal()` or `NO_COLOR` is set, and assert zero `\x1b[` bytes in integration tests. |
| `hurld doctor --output` flag name collides with `hurld run --output` (metrics file path) | Use `--output <table\|json>` for format selection on `doctor` (matching `goldfish check`'s `doctor --output json` probe) and `--state-dir <PATH>` for the state directory override. |
| Future `goldfish` releases tighten CLI Schema v1 fields | Keep `__schema` generated from a single typed struct in `src/cli_docs.rs` and gate against the installed `goldfish` binary via `just check-cli`. |

## 7. Decision Ledger

*(All rows below are designer decisions grounded in [src/main.rs](../../src/main.rs), [src/summary.rs](../../src/summary.rs), [roadmap.md](../roadmap.md#m2--latest-goldfish-020-dev-level-23----good-citizen-cli--hurld-doctor), and empirical testing against `goldfish 0.2.0-dev` on 2026-12-10; the owner may overturn any row.)*

| ID | Ruling / Decision | Date | Settled in | Built |
| :--- | :--- | :--- | :--- | :--- |
| D1 | **Designer:** Standardize CLI exit codes across `hurld`: `0` success, `1` runtime fault, `2` usage/parse error, and `4` precondition/health refusal (`doctor` and `explain`), disabling ANSI escapes when piped or `NO_COLOR` is set. | 2026-12-10 | [§3.1](#31-curated-front-door---help-clean-pipes-and-exit-codes) | Yes (`edd9bac`, `1c187c0`, `explain`) |
| D2 | **Designer:** Derive `hurld docs`, `hurld docs --reference`, `hurld docs --output json`, and hidden `hurld __schema` (CLI Schema v1 with `schemaVersion: 1`, `name`, `version`, `commands`) from `Cli::command()` via `clap::CommandFactory`. | 2026-12-10 | [§3.2](#32-machine-readable-discovery-hurld-docs-and-hurld-__schema) | Yes (`edd9bac`) |
| D3 | **Designer:** Refactor `src/summary.rs` around a typed `SummaryReport` (`hurld-summary/v1`) that projects both the existing human table and `hurld summary --json`, emitting an empty-rows JSON object (exit `0`) when no records fall in the window. | 2026-12-10 | [§3.3](#33-machine-readable-hurld-summary---json) | Yes (`edd9bac`) |
| D4 | **Designer:** Implement zero-side-effect `hurld doctor` checking required (`btf`, `yeet`, `rules`, `state_dir`) and optional (`yeetd`, `clang`, `bpftool`) capabilities using `access(2)` ancestor checks for `state_dir` without creating files or directories, emitting `hurld-doctor/v1` JSON with exit `0` (healthy) or `4` (required check failed). | 2026-12-10 | [§3.4](#34-zero-side-effect-hurld-doctor) | Yes (`1c187c0`) |
| D5 | **Designer:** Add read-only `hurld explain [--json] -- <command...>` emitting a strict Goldfish `DecisionEnvelope` (separate from `doctor --json` because Goldfish rejects unknown fields) and ship deterministic Level 3 probes in `goldfish.json`. | 2026-12-10 | [§3.5](#35-read-only-hurld-explain-and-level-3-goldfishjson-verification) | Yes (`src/explain.rs`, `goldfish.json`, `just check-cli`) |

## 8. Build Items

### Add curated help, docs index, CLI schema, and summary JSON

Anyone picking up `hurld` in a fresh terminal or coding-agent session currently sees only a minimal subcommand list with no examples, cannot inspect the command tree as JSON, and has to scrape fixed-width text from `hurld summary`. Adding curated front-door help, live-generated `docs` and `__schema` discovery from the single `clap` command tree, and a typed `--json` summary surface makes the CLI self-teaching and cleanly composable in pipes.

<!-- tillr: item id="item-m2-curated-help-docs-schema" paths="src/,tests/" from="item-idea-20c02e9fb3" prose="2" -->

- **Outcomes:**
  - Render curated front-door `--help` with runnable examples, task-ordered commands, a pointer to `hurld docs`, and zero ANSI escapes when piped or under `NO_COLOR`.
  - Serve `hurld docs`, `hurld docs --reference`, `hurld docs --output json` (and `--json`), and hidden `hurld __schema` (CLI Schema v1) directly from the live command definition with zero filesystem side effects.
  - Project `hurld summary` and `hurld summary --json` from one typed `SummaryReport` struct (`hurld-summary/v1`), returning valid empty JSON on zero matching records.
- **Agent Details:**
  - **Ref:** [§3.1 Curated front-door --help, clean pipes, and exit codes](#31-curated-front-door---help-clean-pipes-and-exit-codes), [§3.2 Machine-readable discovery: hurld docs and hurld __schema](#32-machine-readable-discovery-hurld-docs-and-hurld-__schema), [§3.3 Machine-readable hurld summary --json](#33-machine-readable-hurld-summary---json)
  - **Where:** new `src/cli_docs.rs`, [src/lib.rs](../../src/lib.rs), [src/main.rs](../../src/main.rs), [src/summary.rs](../../src/summary.rs), [tests/summary_test.rs](../../tests/summary_test.rs), new `tests/cli_discovery_test.rs`
  - **Verify:** `just check` passes, covering unit and CLI tests for curated `--help` (`Examples:`, `hurld docs`, zero ANSI, zero side effects in isolated and `0555` read-only `HOME`), `docs`, `docs --reference`, `docs --output json`, `__schema` (`schemaVersion == 1`, `name`, `version`, `commands`), and `summary --json` (populated, redacted, and empty-window cases).
- **c1:** `hurld --help` prints curated usage with an `Examples:` block containing at least three runnable commands, points to `hurld docs`, hides `__schema`, and emits zero ANSI escape sequences when stdout is piped or `NO_COLOR=1` is set.
- **c2:** `hurld docs` prints a task-grouped index of all public commands, `hurld docs --reference` prints generated flag/default/example documentation from `Cli::command()`, and `hurld docs --output json` (and `--json`) emits valid JSON on stdout with exit `0`; `--reference` conflicts with `--output json`/`--json` (exit `2`).
- **c3:** Hidden `hurld __schema` exits `0` and emits valid Goldfish CLI Schema v1 JSON with `schemaVersion: 1`, `name: "hurld"`, `version`, and `commands` derived from `Cli::command()`, with zero filesystem writes even under read-only (`0555`) `HOME` and `XDG_CACHE_HOME`.
- **c4:** `src/summary.rs` exposes a typed `SummaryReport` (`schema: "hurld-summary/v1"`) that drives both human table formatting and `hurld summary --json` (including `mode: "redacted-tillr"` and empty-window `samples: 0, rows: []` exiting `0`), while rejecting `--window-min <= 0` with exit `2`.
- **c5:** Unit and integration tests cover all discovery and `summary --json` behaviors, and `just check` passes cleanly.

### Add zero-side-effect hurld doctor capability health check

Diagnosing why `hurld` cannot start or build on a host currently requires checking kernel BTF, `yeet`, `rules.toml`, state directory permissions, and build tools by hand. Adding a read-only `hurld doctor` subcommand gives humans and agents a single fast check that reports required versus optional capabilities in table or JSON form without creating any files or directories.

<!-- tillr: item id="item-m2-doctor-subcommand" paths="src/,Cargo.toml,Cargo.lock,tests/,docs/design/goldfish-cli-and-doctor.md" blocked_by="item-m2-curated-help-docs-schema" from="item-idea-20c02e9fb3" prose="2" -->

- **Outcomes:**
  - Check required host prerequisites (`btf`, `yeet`, `rules`, `state_dir`) and optional capabilities (`yeetd`, `clang`, `bpftool`) without creating files, creating directories, or spawning `yeet`.
  - Render aligned human diagnostics with remediation hints by default and `hurld-doctor/v1` JSON under `--json` or `--output json`, exiting `0` when all required checks pass and `4` when any required check fails.
  - Keep state directory writability checks side-effect-free by inspecting the directory or its nearest existing ancestor via read-only permission checks.
- **Agent Details:**
  - **Ref:** [§3.4 Zero-side-effect hurld doctor](#34-zero-side-effect-hurld-doctor)
  - **Where:** [Cargo.toml](../../Cargo.toml) (`libc = "0.2"` on Unix if not yet declared; already in [Cargo.lock](../../Cargo.lock)), new `src/doctor.rs`, [src/lib.rs](../../src/lib.rs), [src/main.rs](../../src/main.rs), `src/cli_docs.rs`, new `tests/doctor_test.rs`
  - **Verify:** `just check` passes, covering unit tests for `evaluate_doctor` (all pass, optional-only warnings still exit `0`, required failure exits `4`), zero-side-effect `state_dir` ancestor writability tests (including non-existent child under writable dir and read-only `0555` parent), and CLI tests verifying `hurld doctor --json` and `hurld doctor --output json` write zero files in isolated `HOME`.
- **c1:** `hurld doctor [--json] [--output table|json] [--rules <PATH>] [--yeet-bin <PATH>] [--state-dir <PATH>]` evaluates `btf`, `yeet`, `rules`, `state_dir` (`required: true`) and `yeetd`, `clang`, `bpftool` (`required: false`) using read-only checks.
- **c2:** `state_dir` writability checks never call `create_dir_all` or write temp probe files; when `--state-dir` does not exist yet, `doctor` walks to the nearest existing ancestor and verifies write/execute access via `libc::access(W_OK | X_OK)`.
- **c3:** `hurld doctor --json` and `hurld doctor --output json` emit one valid UTF-8 `hurld-doctor/v1` JSON object (`schema`, `ok`, `required_failed`, `optional_warned`, `exit_code`, `checks`) on stdout, with zero ANSI escapes when piped or `NO_COLOR=1`.
- **c4:** `hurld doctor` exits `0` when all required checks pass (even if optional checks warn) and exits `4` when any required check fails, while writing zero files to `HOME`, `XDG_*`, or `cwd`.
- **c5:** Unit and CLI integration tests cover healthy, optional-warn, required-fail, invalid `rules.toml`, and read-only `HOME` cases, and `just check` passes cleanly.

### Add hurld explain preflight and Goldfish Level 3 verification

Goldfish Level 3 conformance verifies that a CLI can explain whether an operation is allowed or blocked using a strict machine-readable `DecisionEnvelope` before running it, and gates regressions mechanically with a `goldfish.json` probe manifest. Adding a read-only `hurld explain` verb and wiring `goldfish.json` into the repository keeps `hurld`'s CLI ergonomics verified automatically without breaking container or CI runs.

<!-- tillr: item id="item-m2-explain-and-goldfish-probes" paths="src/,goldfish.json,Justfile,README.md,tests/,docs/design/goldfish-cli-and-doctor.md" blocked_by="item-m2-doctor-subcommand" from="item-idea-20c02e9fb3" prose="2" -->

- **Outcomes:**
  - Add read-only `hurld explain [--json] -- <command...>` emitting a strict Goldfish `DecisionEnvelope` (`schema_version: 1`) with `allow` (exit `0`) or `blocked` (exit `4`) and concrete runnable next commands.
  - Commit a repository-root `goldfish.json` with deterministic Level 3 probes and a `just check-cli` recipe that runs `goldfish check --level 3 --probes goldfish.json --good-citizen`.
  - Document the new `doctor`, `docs`, `explain`, and `summary --json` commands in `README.md`, reconcile this design document's built status in the same commit, and gate all Level 1–3 invariants in Rust integration tests.
- **Agent Details:**
  - **Ref:** [§3.5 Read-only hurld explain and Level 3 goldfish.json verification](#35-read-only-hurld-explain-and-level-3-goldfishjson-verification)
  - **Where:** new `src/explain.rs`, [src/lib.rs](../../src/lib.rs), [src/main.rs](../../src/main.rs), `src/cli_docs.rs`, new `goldfish.json`, [Justfile](../../Justfile), [README.md](../../README.md), new `tests/explain_test.rs`, [docs/design/goldfish-cli-and-doctor.md](./goldfish-cli-and-doctor.md)
  - **Verify:** `just check` passes, and `goldfish check ./target/debug/hurld --level 3 --probes goldfish.json --good-citizen` exits `0` with all Level 1, Level 2, Level 3, and `--good-citizen` checks passing.
- **c1:** `hurld explain [--json] -- <command...>` performs read-only precondition evaluation for `summary`, `docs`, `doctor`, `explain`, `sink`, `watch`, `run`, and unknown subcommands without executing the command or writing any files.
- **c2:** `hurld explain --json -- <command...>` emits a strict `DecisionEnvelope` JSON object (`schema_version`, `decision`, `layer`, `why`, `actor`, `agent_next`, `human_next`, `standing`, `side_effects` — no unknown fields), exiting `0` on `allow` and `4` on `blocked`.
- **c3:** Repository-root `goldfish.json` configures `discovery_args: ["__schema"]` and deterministic Level 3 probes (`explain-summary-allow` and `explain-watch-missing-rules` with `allow_non_zero_exit: true`) that pass identically on Linux hosts and unprivileged containers.
- **c4:** [Justfile](../../Justfile) adds a `check-cli` recipe running `goldfish check` at `--level 3 --probes goldfish.json --good-citizen`, and [README.md](../../README.md) documents `hurld doctor`, `hurld docs`, `hurld explain`, and `hurld summary --json`.
- **c5:** `just check` passes and `goldfish check <built-hurld> --level 3 --probes goldfish.json --good-citizen` reports `ok: true` with zero failed checks and zero advisory warnings.
- **c6:** Reconcile [docs/design/goldfish-cli-and-doctor.md](./goldfish-cli-and-doctor.md) in the same commit — updating frontmatter `next`, the Status line, the "Why it matters" paragraph (removing the claim that operators still lack `hurld explain` and `goldfish.json` verification), §2 ("What exists today"), and §7 Decision Ledger rows `D1` and `D5` so no section claims `hurld explain`, `goldfish.json`, or `just check-cli` remain unbuilt.
