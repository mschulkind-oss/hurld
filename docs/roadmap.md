# `hurld` Roadmap

Living roadmap for `hurld` (eBPF host performance collector via `yeet` + Rust daemon).

## M1 — In-Process Runner & On-Alarm Deep Probe

- **Stage 2 deep-probe wiring:** Invoke `yeet/deep_probe.js` from `hurld run` / `hurld watch` when a triggered rule sets `deep_probe = true`, and attach the `hurld-deep-probe/v1` hotspot summary to `hurld-alarm/v1`.
- **End-to-end integration tests:** Add Rust integration tests for `hurld run` (with a mock collector script emitting `hurld/v1` NDJSON) and `hurld watch --follow` across log rotation.

## M2 — Goldfish CLI & Diagnostics

- **`hurld doctor` subcommand:** Verify Linux BTF (`/sys/kernel/btf/vmlinux`), `clang`, `bpftool`, `yeet` / `yeetd` availability, `rules.toml` schema/threshold validity, and state directory writability.
- **Machine-readable summary:** Add `--json` output to `hurld summary` for downstream scripts and dashboards.
- **Goldfish level-1 compliance:** Add `goldfish` CLI verification probes and ensure `--help` and error messages are self-teaching.

## M3 — Daemon Lifecycle & Operational Hardening

- **Graceful shutdown:** Handle `SIGTERM` and `SIGINT` in `hurld run`, forwarding termination to the child `yeet` process and flushing `RotatingSink` before exiting.
- **Live rules reload:** Support `SIGHUP` in `hurld run` and `hurld watch --follow` to reload `rules.toml` without dropping state.
- **Cgroup refresh backoff:** Avoid redundant `podman ps` + `/sys/fs/cgroup` walks when no new unknown `cgroup_id`s appear.
