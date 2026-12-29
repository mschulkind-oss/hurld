# Rules & Routing Guide

`hurld` ships a small, generic [rules.toml](../rules.toml) that works out of the box on any Linux host without assuming a specific container runtime, package manager, or filesystem. Start in **shadow mode** (`actions = ["log"]`), observe your host's normal baseline for a day with `hurld summary`, and only then add `"notify"` or `"exec"` paging or workload-specific rules.

## How Rules Work

Every rule in `rules.toml` evaluates one metric emitted by `yeet` over a sliding count of consecutive 10-second sampling windows (`consecutive`), with a per-`(rule_id, scope, comm)` cooldown (`cooldown_sec`, default `1800`s) to prevent alert floods:

- **`scope = "per_comm"`** — evaluates each `(cgroup, comm)` pair independently. Optionally narrow with `comms = [...]` (allowlist) and/or `exclude_comms = [...]` (denylist; exact or prefix match).
- **`scope = "comm_group"`** — aggregates the metric across all processes whose `comm` matches `comms = [...]` and does not match `exclude_comms = [...]`. By default, `scope` in emitted `hurld-alarm/v1` events is `"group"`; set `group_scope = "..."` to name the group explicitly.
- **`deep_probe = true`** — optional Stage 2 on-alarm `perf_event` stack sampling (see [README.md](../README.md#on-alarm-deep-probe)).
- **`[[routes]]`** — evaluated top-to-bottom; the **first** route whose `comm_prefixes` and/or `cgroup_prefixes` match wins. Setting `redact_cgroups = true` replaces raw cgroup names with opaque `ws-1`, `ws-2`, … buckets before logging or dispatching.

To inspect your host's baseline before tuning thresholds:

```bash
hurld summary --window-min 60 --mode host
```

---

## Why We Ship Each Default Rule

The default `rules.toml` focuses on kernel-level stalls and VFS/exec pathologies that indicate a real host slowdown or a runaway process loop on almost any Linux workstation or build server:

| Rule ID | Metric | Default Threshold | Window | Why it exists |
| --- | --- | --- | --- | --- |
| `dstate-stall-burst` | `stalls_50ms` | `5.0` | `2` | Catches repeated uninterruptible (`TASK_UNINTERRUPTIBLE`) I/O or lock waits (`>= 50 ms`). Sustained bursts point to storage saturation, stalled mounts, or kernel lock contention. |
| `dstate-long-stall` | `max_stall_ms` | `500.0` | `1` | Fires immediately (`blocker`) on a single D-state stall `>= 500 ms` — long enough to cause noticeable interactive freezes or missed heartbeats. |
| `dstate-stall-total-burst` | `stall_total_ms` | `5000.0` | `2` | Catches processes spending `>= 5 s` total per 10 s window in D-state across many smaller waits that might stay below `max_stall_ms = 500`. |
| `unlink-storm` | `unlink_per_s` | `2000.0` | `3` | Detects runaway directory-tree cleanups or broken cache-eviction loops thrashing VFS metadata. |
| `fsync-storm` | `fsync_per_s` | `100.0` | `3` | Catches unbatched `fsync()`/`fdatasync()` loops (e.g., naive SQLite/WAL writers without transaction batching) that stall disk queues for everyone else. |
| `create-storm` | `create_per_s` | `500.0` | `3` | Detects runaway temp-file or lock-file creation loops. Lower severity (`minor`) because legitimate archive extractions or `npm`/`cargo` unpacks can briefly spike. |
| `exec-polling-storm` | `exec_per_s` | `50.0` | `6` | Requires 60 seconds (`6 × 10 s`) of `>= 50 execve/s` from one `comm` so normal builds pass silently, while tight shell/watcher retry loops are caught. |
| `rename-storm` | `rename_per_s` | `15.0` | `6` | Catches stuck atomic-write/config-rewrite polling loops (`renameat2` every ~65 ms for a full minute). |
| `btrfs-wlock-storm` | `btrfs_wlock_per_s` | `10000.0` | `3` | Detects sustained `btrfs_tree_lock_nested` write-lock contention during heavy snapshot/build workloads. Stays quietly at `0` on `ext4`, `xfs`, or `zfs` hosts. |

---

## Custom Rules You Might Want to Create

Because every host runs different workloads, `rules.toml` intentionally leaves out tool- and runtime-specific rules. Add any of the patterns below to your own `rules.toml` (putting custom `[[routes]]` **above** `[[routes]] name = "default"`):

### 1. Multi-tenant build farms & containers (with cgroup redaction)

If you run parallel builds inside containers (`docker`, `podman`, `systemd-nspawn`, etc.), aggregate write-lock or unlink budgets across build tools and redact container names in alerts:

```toml
[[rules]]
id = "container-wlock-budget"
description = "Aggregate build/VCS btrfs write locks across containers"
metric = "btrfs_wlock_per_s"
scope = "comm_group"
group_scope = "containers"
comms = ["git", "go", "cargo", "rustc", "cc"]
threshold = 20000.0
consecutive = 3
severity = "major"
route_owner = "containers"

[[routes]]
name = "containers"
comm_prefixes = ["git", "go", "cargo", "rustc", "cc"]
cgroup_prefixes = ["docker-", "podman-", "libpod-"]
redact_cgroups = true
actions = ["log"]
```

### 2. Package managers & system build daemons

System daemons like `nix-daemon` or `apt`/`dnf` workers can freeze builds or hit storage locks without being visible in user shells. Give them a dedicated rule and route:

```toml
[[rules]]
id = "nix-daemon-dstate-stall"
description = "Nix daemon or worker stalled in uninterruptible D-state >= 500ms"
metric = "max_stall_ms"
scope = "comm_group"
comms = ["nix-daemon", "nix"]
threshold = 500.0
consecutive = 1
severity = "major"
route_owner = "nix"

[[routes]]
name = "nix"
comm_prefixes = ["nix-daemon", "nix"]
redact_cgroups = false
actions = ["log"]
```

### 3. Databases & write-heavy storage services

If a host runs `postgres`, `mysqld`, `etcd`, or WAL-heavy services, legitimate `fsync_per_s` may be higher than `100/s` while D-state stalls are far more critical. Raise or route around `fsync-storm` for your DB route, and attach Stage 2 deep probes to D-state stalls:

```toml
[[rules]]
id = "db-dstate-stall"
description = "Database stalled in uninterruptible D-state >= 250ms"
metric = "max_stall_ms"
scope = "comm_group"
comms = ["postgres", "mysqld", "etcd"]
threshold = 250.0
consecutive = 1
severity = "blocker"
deep_probe = true
deep_probe_duration_ms = 5000
route_owner = "databases"

[[routes]]
name = "databases"
comm_prefixes = ["postgres", "mysqld", "etcd"]
redact_cgroups = false
actions = ["log", "exec"]
exec_command = ["/usr/local/bin/page-oncall"]
```

### 4. Exempting high-latency NFS or backup writers (`exclude_comms`)

On hosts writing to spinning NAS/NFS4 mounts, legitimate synchronous writes or `unlink`s from backup or metrics services can trigger `dstate-long-stall` without indicating a local NVMe hang. Use `exclude_comms` to keep tight local-disk thresholds while exempting specific `comm` prefixes:

```toml
[[rules]]
id = "dstate-long-stall"
description = "Single uninterruptible D-state stall >= 500ms"
metric = "max_stall_ms"
scope = "per_comm"
exclude_comms = ["victoria-metric", "loki", "rsync"]
threshold = 500.0
consecutive = 1
severity = "blocker"
```

### 5. Stage 2 on-alarm deep probes (`deep_probe = true`)

Any rule can set `deep_probe = true` (and optionally `deep_probe_duration_ms`) so `hurld run` or `hurld watch --follow` captures a single bounded `perf_event` stack sample when the alarm fires. Prefer enabling `deep_probe = true` on **sustained** or **high-severity** rules (`consecutive >= 2` or `severity = "blocker"`) so single-flight sampling focuses on real incidents.

### 5. Moving from shadow mode to live paging

Once `hurld summary` and `~/.local/state/hurld/alarms.ndjson` show zero false positives over your normal workload:

1. Add `"notify"` to `actions` for desktop notifications via `notify-send`.
2. Add `"exec"` with `exec_command = ["/path/to/handler"]` to pipe each `hurld-alarm/v1` JSON line to your own webhook, pager, or agent-feedback script on `stdin`.
