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
```

Use `--mode redacted-tillr` to replace container names with opaque workspace buckets (`ws-1`, `ws-2`, ...).

### Run the collector + watchdog together

```bash
hurld run --rules rules.toml
```

### Run the alarm watchdog standalone

Evaluate rules once over recent samples or tail live NDJSON:

```bash
hurld watch --rules rules.toml --window-min 10
hurld watch --rules rules.toml --follow
```

Routes in `rules.toml` support `actions = ["log"]`, `"notify"` (`notify-send`), and `"exec"` (pipes `hurld-alarm/v1` JSON to `exec_command` on stdin).

### On-alarm deep probe

Capture a bounded 5-second cgroup-scoped `perf_event` CPU stack sample and symbolize top hotspots:

```bash
yeet run -T yeet/deep_probe.js -- --cgroup-path /sys/fs/cgroup/... --duration-ms 5000 --freq 499 --top 10
```

## Development

```bash
just check      # format, lint (clippy), and run Rust + JS unit tests
just check-ci   # read-only fmt/clippy + unit tests (used in CI and pre-commit)
make bpf        # compile eBPF objects on a Linux host with clang + bpftool
make check-load # verify compiled BPF passes kernel verifier via yeet
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
