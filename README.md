# hurld

Always-on eBPF host performance telemetry and sustained-window alarm watchdog for `yeet`. `yeet` runs the lightweight kernel eBPF collector and on-alarm `perf_event` deep probe, while a single Rust `hurld` binary handles size-bounded NDJSON log rotation, sustained-window alarm evaluation, and summary reporting.

## Install

`hurld` is a Linux host utility requiring kernel BTF (`/sys/kernel/btf/vmlinux`), `clang`, `bpftool`, `yeet` / `yeetd`, Rust, Node 20+, and `systemd --user`.

### From source

```bash
git clone https://github.com/mschulkind-oss/hurld
cd hurld
mise install
just build
just install
systemctl --user daemon-reload
systemctl --user enable --now hurld.service
```

## Usage

### Summarize recent telemetry

```bash
hurld summary --window-min 10 --mode host
hurld summary --window-min 10 --mode redacted-tillr --json
```

Use `--mode redacted-tillr` to replace container names with opaque workspace buckets (`ws-1`, `ws-2`, ...), and `--json` (or `--output json`) for machine-readable `hurld-summary/v1` output.

### Inspect prerequisites, preflight checks, and command docs

```bash
hurld doctor
hurld doctor --json
hurld explain --json -- watch --rules rules.toml
hurld docs
hurld docs --reference
hurld docs --output json
```

- `hurld doctor` checks required (`btf`, `yeet`, `rules`, `state_dir`) and optional (`yeetd`, `clang`, `bpftool`) capabilities without creating files or directories, exiting `0` when all required checks pass and `4` when any required check fails.
- `hurld explain [--json] -- <command...>` evaluates a command's preconditions without executing it or writing any files, emitting a strict Goldfish `DecisionEnvelope` JSON object (`schema_version: 1`, exiting `0` on `allow` and `4` on `blocked`).
- `hurld docs` prints a task-grouped command index, `--reference` prints generated flag documentation, and `--output json` (or `--json`) emits the machine-readable command tree.

### Run the collector + watchdog together

```bash
hurld run --rules rules.toml
```

Use `--deep-probe-script <PATH>` to override the Stage 2 `deep_probe.js` script path.

### Run the alarm watchdog standalone

Evaluate rules once over recent samples or tail live NDJSON:

```bash
hurld watch --rules rules.toml --window-min 10
hurld watch --rules rules.toml --follow
```

In `--follow` mode, `--yeet-bin <PATH>` and `--deep-probe-script <PATH>` configure the Stage 2 deep probe.

Routes in [`rules.toml`](./rules.toml) support `actions = ["log"]`, `"notify"` (`notify-send`), and `"exec"` (pipes `hurld-alarm/v1` JSON to `exec_command` on stdin). See [docs/rules-guide.md](docs/rules-guide.md) for why each default rule exists and how to write custom rules and routes, and [docs/recipes/exec-agent-routing.md](docs/recipes/exec-agent-routing.md) for a standalone `exec` agent-alert routing recipe.

### On-alarm deep probe

Rules in [`rules.toml`](./rules.toml) can opt into Stage 2 stack sampling with `deep_probe = true` (and optional `deep_probe_duration_ms`). During live `hurld run` and `hurld watch --follow`, `hurld` runs one bounded off-thread probe and attaches the `hurld-deep-probe/v1` report to `hurld-alarm/v1` (or records `deep_probe_error` on failure/skip).

Capture a bounded 5-second cgroup-scoped `perf_event` CPU stack sample and symbolize top hotspots:

```bash
yeet run -T yeet/deep_probe.js -- --cgroup-path /sys/fs/cgroup/... --duration-ms 5000 --freq 499 --top 10
```

## Development

```bash
just check      # format, lint (clippy), and run Rust + JS unit tests
just check-ci   # read-only fmt/clippy + unit tests (used in CI and pre-commit)
just check-cli  # verify Goldfish Level 3 CLI conformance using goldfish.json
make bpf        # compile eBPF objects on a Linux host with clang + bpftool
make check-load # verify compiled BPF passes kernel verifier via yeet
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
