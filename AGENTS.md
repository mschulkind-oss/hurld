# hurld

Always-on eBPF host performance collector (`yeet` + C eBPF) paired with a single Rust binary (`hurld`) for rotating NDJSON logging, sustained-window alarm evaluation, and CLI summaries.

## Architecture & Layout

- `bpf/host_perf.bpf.c`, `bpf/btrfs_perf.bpf.c`, `bpf/deep_probe.bpf.c` — C eBPF programs compiled against host `/sys/kernel/btf/vmlinux` via `Makefile` (`make bpf`).
- `yeet/main.js`, `yeet/aggregator.js` — `yeetd` entrypoint and interval aggregator emitting `hurld/v1` NDJSON.
- `yeet/deep_probe.js`, `yeet/deep_probe_lib.js` — Stage 2 cgroup-scoped `perf_event` stack sampler and symbol folder emitting `hurld-deep-probe/v1`.
- `src/` — Rust crate (`hurld` binary) implementing `run`, `sink`, `watch`, `summary`, `disk`, `paths`, `doctor`, `explain`, and `docs` subcommands (`hurld-alarm/v1`).
- `tests/` — Rust integration tests (`cargo test`) and JS unit tests (`tests/*.test.js` via `node --test`).
- `hurld.service.in` — `systemd --user` unit template installed by `make install-user`.

## Commands

- `just format` / `just lint` — `cargo fmt` and `cargo clippy --all-targets -- -D warnings`.
- `just test` — run `cargo test` and `node --test tests/*.test.js`.
- `just check` / `just check-ci` — local vs. read-only quality gate.
- `just build` / `make bpf` / `make check-load` — `make bpf` and `make check-load` are **host-only** (require Linux kernel BTF, `clang`, `bpftool`, and `yeetd`); do not expect them to run inside unprivileged containers or GitHub-hosted CI.
