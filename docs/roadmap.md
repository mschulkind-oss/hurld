# `hurld` Roadmap

Living roadmap for `hurld` (eBPF host flight recorder via `yeet` + Rust watchdog & CLI).

> [!NOTE]
> Milestones M1–M4 below plus `hurld disk`, `hurld paths`, `exclude_comms`, and the pre-tag release gate have shipped in `src/`, `yeet/`, `bpf/`, and `tools/release-gate/`.

## M1 — Flight-Recorder Stage 2 On-Alarm Deep Probe & `hurld run` E2E Tests (shipped)

- **Two-tier flight recorder:** Always-on Stage 1 (`yeet` + `host_perf.bpf.o` → size-bounded rotating `metrics.ndjson`) records low-overhead host counters and `D`-state stalls, while Stage 2 (`yeet/deep_probe.js`) captures a bounded 5s cgroup-scoped `perf_event` CPU stack trace only when an alarm rule with `deep_probe = true` fires.
- [Attach Stage 2 deep-probe hotspots to live alarms and add runner E2E tests](design/on-alarm-deep-probe.md) — wires `yeet/deep_probe.js` into `hurld run` and `hurld watch --follow` when a rule sets `deep_probe = true`, attaches `hurld-deep-probe/v1` hotspots to `hurld-alarm/v1`, and adds end-to-end Rust integration tests for `hurld run` (with a mock collector script) and `hurld watch --follow` across log rotation.

## M2 — Latest Goldfish (`0.2.0-dev`) Level 2/3 + `--good-citizen` CLI & `hurld doctor`

- **Curated discovery & schema:** Curated front-door `--help` with runnable examples, plus `hurld docs [--output json | --reference]` and `__schema` so humans and agents can inspect the full command tree in one call.
- **`hurld doctor` subcommand:** Zero-side-effect health check verifying Linux BTF (`/sys/kernel/btf/vmlinux`), `clang`, `bpftool`, `yeet` / `yeetd`, `rules.toml` validity, and state directory writability (`--json` + structured exit codes).
- **Machine-readable summary:** Add `--json` output to `hurld summary`.
- **Mechanical anti-rot:** Add `goldfish.json` probes and verify with `goldfish check ./target/release/hurld --level 3 --probes goldfish.json --good-citizen`.
- [Upgrade hurld CLI to Goldfish Level 3 and add zero-side-effect hurld doctor](design/goldfish-cli-and-doctor.md) — adds curated front-door `--help` with examples, live-generated `hurld docs` and `__schema` discovery, typed `hurld summary --json`, zero-side-effect `hurld doctor` capability checks, and read-only `hurld explain` preflight verified by `goldfish.json`.

## M3 — Daemon Lifecycle & Operational Hardening

- **Graceful shutdown:** Handle `SIGTERM` and `SIGINT` in `hurld run`, forwarding termination to the child `yeet` process group and flushing `RotatingSink` before exiting.
- **Live rules reload:** Support `SIGHUP` in `hurld run` and `hurld watch --follow` to reload `rules.toml` without dropping sustained-window state.
- **Cgroup refresh backoff:** Avoid redundant `podman ps` + `/sys/fs/cgroup` walks when no new unknown `cgroup_id`s appear.
- [Harden daemon lifecycle with signal reaping, live rules reload, and cgroup backoff](design/daemon-lifecycle-hardening.md) — isolates the `yeet` collector in its own process group with a `libc` self-pipe for graceful `SIGTERM`/`SIGINT` reaping and `RotatingSink` flush, adds atomic state-preserving `SIGHUP` reload of `rules.toml` (with `ExecReload` in `hurld.service.in`), and replaces the fixed 60 s cgroup walk with exponential steady-state and unknown-ID backoff.

## M4 — Disk Headroom, CPU Churn & Exec Agent-Alert Routing

- **Disk headroom & growth rate:** Sample configured mountpoints via `statvfs(2)` inside `hurld run` and alert on low free-space percentage (`disk_free_pct`) and sustained GiB/min growth (`disk_growth_gib_per_min`).
- **Per-cgroup/comm CPU churn:** Track on-CPU time (`cpu_pct`) and context-switch rate (`ctx_switch_per_s`) inside the existing `sched_switch` BPF tracepoint alongside VFS and `D`-state metrics, surfaced in both `WatchdogEngine` and `hurld summary`.
- **Exec agent-alert routing recipe:** Publish a standalone `exec` route recipe for piping `hurld-alarm/v1` JSON to external agent or ticketing bridges with redaction and timeout safety.
- [Monitor disk headroom and CPU churn and document exec agent-alert routing](design/disk-cpu-churn-and-exec-routing.md) — specifies `statvfs` mountpoint sampling and sliding-window growth-rate evaluation, `sched_switch` CPU churn telemetry across BPF/aggregator/watchdog/summary, and the standalone `docs/recipes/exec-agent-routing.md` guide.
