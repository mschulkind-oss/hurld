# Changelog

All notable changes to `hurld` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Optional `btrfs_perf.bpf.c` collector split out of `host_perf.bpf.c` so `hurld` starts cleanly on non-btrfs filesystems (`ext4`, `xfs`, `zfs`).
- Read-only `hurld disk` subcommand reporting mountpoint headroom and top per-directory disk usage with global `(dev, ino)` deduplication, separate nested-mount attribution, and bounded scan I/O.
- Read-only `hurld paths` subcommand printing canonical data, state, log, rules, and script paths in table or JSON form.
- Exact-commit pre-tag release gate (`release-request.yml`, `release.yml`, and `tools/release-gate/release-gate.mjs`).

### Fixed

- Replaced `__builtin_memcpy` calls in `host_perf.bpf.c` with `bpf_probe_read_kernel` so `host_perf.bpf.o` passes the Linux 6.18 eBPF verifier when compiled with `clang` 21.
- Bounded `PerfAggregator` row tracking, `DeepProbeAggregator` leaf/stack maps, and user-space symbolization PID counts, and switched `Inspector.process` `debugSyms` to opt-in (`--debug-syms`) to limit long-running `yeetd` RSS growth.

## [0.1.0] - 2026-12-10

### Added

- Always-on eBPF host performance collector (`yeet` + C eBPF) covering VFS unlink, rename, create, exec, fsync, CPU churn, context switches, and D-state stalls over 50 ms.
- Single Rust `hurld` binary with `run`, `sink`, `watch`, `summary`, `doctor`, `explain`, and `docs` subcommands, rotating NDJSON logging, sustained-window alarm evaluation, and optional Stage 2 stack sampling.
- Declarative `rules.toml` defaults for disk headroom, disk growth surge, CPU churn, context-switch storms, and shadow-mode logging with documented `exec` alert routing.
