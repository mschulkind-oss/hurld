# Exec Agent-Alert Routing Recipe

Forward `hurld-alarm/v1` alerts from [rules.toml](../../rules.toml) to an external agent, webhook, or ticketing bridge using `actions = ["log", "exec"]`, bounded `timeout` execution, and optional cgroup redaction.

See [docs/rules-guide.md](../rules-guide.md) for rule authoring and [docs/design.md](../design.md) for the two-tier architecture.

---

## 1. `hurld-alarm/v1` Stdin Contract

When a route includes `"exec"` in `actions` and defines `exec_command`, `hurld` spawns `exec_command[0]` with `exec_command[1..]` as arguments, writes a **single UTF-8 JSON line** (`hurld-alarm/v1`) to the child's `stdin`, closes `stdin` (EOF), and waits for the process to exit.

### Top-level fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema` | string | Always `"hurld-alarm/v1"`. |
| `ts` | string | RFC 3339 / ISO-8601 timestamp from the triggering `hurld/v1` record. |
| `rule_id` | string | Matching `[[rules]].id` from [rules.toml](../../rules.toml). |
| `description` | string | Human-readable rule description. |
| `severity` | string | Configured severity (`"minor"`, `"major"`, or `"blocker"`). |
| `metric` | string | Evaluated metric name (e.g., `"unlink_per_s"`, `"max_stall_ms"`, `"disk_free_pct"`, `"cpu_pct"`). |
| `value` | number | Observed metric value rounded to 2 decimal places. |
| `threshold` | number | Configured rule threshold. |
| `consecutive` | integer | Consecutive intervals that met the rule condition when the alarm fired. |
| `scope` | string | Target scope: container/cgroup name, `"host"`, `"group"`, custom `group_scope`, or `"ws-N"` when redacted. |
| `comm` | string | Process `comm`, `"group:<rule_id>"` for `comm_group` rules, or mountpoint path for `per_mount` rules. |
| `route` | string | Name of the matched `[[routes]]` entry (or `"default"`). |
| `actions` | array of strings | Actions configured on the matched route (e.g., `["log", "exec"]`). |
| `exec_command` | array of strings or `null` | Command argv configured on the matched route, or `null` when unset. |
| `redacted` | boolean | `true` when `redact_cgroups = true` on the matched route; otherwise `false`. |
| `details` | object | Metric breakdown object (`AlarmDetails`); optional fields are omitted when absent. |
| `deep_probe` | object (optional) | Attached `hurld-deep-probe/v1` stack report when `deep_probe = true` succeeds; omitted otherwise. |
| `deep_probe_error` | string (optional) | Reason a Stage 2 deep probe failed or was skipped; omitted otherwise. |

### `details` fields

Fields inside `details` are omitted when not applicable to the rule's scope or metric:

| Field | Type | Present when | Description |
| :--- | :--- | :--- | :--- |
| `unlink` | integer | `per_comm` / `comm_group` | Raw `unlink` syscall count in the triggering interval. |
| `rename` | integer | `per_comm` / `comm_group` | Raw `rename` syscall count in the triggering interval. |
| `exec` | integer | `per_comm` / `comm_group` | Raw `execve` count in the triggering interval. |
| `btrfs_wlock` | integer | `per_comm` / `comm_group` | Raw `btrfs_tree_lock_nested` contention count in the interval. |
| `stalls_50ms` | integer | `per_comm` / `comm_group` | Count of uninterruptible `D`-state stalls `>= 50 ms`. |
| `max_stall_ms` | integer | `per_comm` / `comm_group` | Longest `D`-state stall duration in milliseconds. |
| `workspaces` | integer | `comm_group` | Number of distinct scopes matched in the group. |
| `mount` | string | `per_mount` | Mountpoint path (e.g., `"/"`). |
| `free_pct` | number | `per_mount` | Unprivileged free headroom percentage. |
| `avail_gib` | number | `per_mount` | Unprivileged available space in GiB. |
| `total_gib` | number | `per_mount` | Total filesystem size in GiB. |
| `growth_gib_per_min` | number | `per_mount` | Sliding-window consumption rate in GiB/min. |
| `cpu_pct` | number | CPU churn rules | Irix-mode CPU percentage (`100.0` = one full core). |
| `ctx_switch` | integer | CPU churn rules | Off-CPU context switches in the triggering interval. |

### Example payload

```json
{"schema":"hurld-alarm/v1","ts":"2026-12-10T18:00:20Z","rule_id":"unlink-storm","description":"Sustained high VFS unlink rate","severity":"major","metric":"unlink_per_s","value":2500.0,"threshold":2000.0,"consecutive":3,"scope":"ws-1","comm":"rm","route":"agent-alerts","actions":["log","exec"],"exec_command":["timeout","5","/usr/local/bin/hurld-agent-bridge"],"redacted":true,"details":{"unlink":25000,"rename":0,"exec":0,"btrfs_wlock":0,"stalls_50ms":0,"max_stall_ms":0}}
```

---

## 2. Cgroup Redaction (`redact_cgroups = true`)

When forwarding alarms to a multi-tenant consumer, shared channel, or sandboxed agent, set `redact_cgroups = true` on the route:

- **Opaque workspace buckets:** Container and cgroup names (for example, `podman-...` or `cg:12345`) are replaced with sequential opaque labels (`"ws-1"`, `"ws-2"`, ...) that stay consistent for the lifetime of the `hurld` process.
- **Unredacted system scopes:** `"host"`, `"group"`, and any explicit `group_scope` configured on a `comm_group` rule are never redacted.
- **Internal dedupe stays exact:** `hurld` tracks consecutive-tick streaks and `cooldown_sec` using the unredacted `(rule_id, raw_scope, comm)` tuple, while external handlers receive only the redacted `scope` and `redacted: true`.
- **Stage 2 deep-probe scrubbing:** When a rule also sets `deep_probe = true`, `hurld` passes `--redact-cgroups` to the deep probe and scrubs `target.cgroup_path`, `target.cgroup_id`, and `cgroup_id` entries in `top_leaves` / `top_stacks` to `"[redacted]"` (preserving `"host"`, `"all-jails"`, and `"ws-*"`), setting `deep_probe.redacted = true`.

---

## 3. Route Configuration (`rules.toml`)

Add a custom `[[routes]]` block **above** `[[routes]] name = "default"` (the first matching route wins).

Wrap `exec_command` with `timeout` (for example, `timeout 5 ...`) because `hurld` waits synchronously for `exec_command` to exit before continuing its watchdog loop:

```toml
[[routes]]
name = "agent-alerts"
redact_cgroups = true
actions = ["log", "exec"]
exec_command = ["timeout", "5", "/usr/local/bin/hurld-agent-bridge"]

[[routes]]
name = "default"
redact_cgroups = false
actions = ["log"]
```

To route only specific workloads or containers, add `comm_prefixes` or `cgroup_prefixes` to the `"agent-alerts"` route above `"default"`.

---

## 4. Standalone Bridge Script

Save this script as `/usr/local/bin/hurld-agent-bridge` and mark it executable (`chmod +x /usr/local/bin/hurld-agent-bridge`). It reads one `hurld-alarm/v1` JSON line from `stdin`, ignores `minor` events cleanly (`exit 0`), builds a stable `(rule_id, scope, comm)` dedupe key, and forwards a compact JSON payload to `HURLD_WEBHOOK_URL` (or prints it to `stdout` when unset for local testing):

```python
#!/usr/bin/env python3
import json
import os
import sys
import urllib.request

ALLOWED_SEVERITIES = {"major", "blocker"}


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 0

    alarm = json.loads(raw)
    severity = alarm.get("severity", "minor")
    if severity not in ALLOWED_SEVERITIES:
        return 0

    rule_id = alarm["rule_id"]
    scope = alarm["scope"]
    comm = alarm["comm"]
    dedupe_key = f"{rule_id}:{scope}:{comm}"

    payload = {
        "dedupe_key": dedupe_key,
        "severity": severity,
        "ts": alarm.get("ts"),
        "rule_id": rule_id,
        "scope": scope,
        "comm": comm,
        "metric": alarm.get("metric"),
        "value": alarm.get("value"),
        "threshold": alarm.get("threshold"),
        "consecutive": alarm.get("consecutive"),
        "redacted": alarm.get("redacted", False),
        "description": alarm.get("description", ""),
        "details": alarm.get("details", {}),
    }

    body = json.dumps(payload).encode("utf-8")
    webhook_url = os.environ.get("HURLD_WEBHOOK_URL")
    if not webhook_url:
        sys.stdout.buffer.write(body + b"\n")
        return 0

    req = urllib.request.Request(
        webhook_url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=4) as resp:
        return 0 if 200 <= resp.status < 300 else 1


if __name__ == "__main__":
    raise SystemExit(main())
```

Replace the `urllib.request.urlopen` block with any agent CLI or ticketing command if your consumer reads from a command instead of HTTP.

---

## 5. Local Dry-Run Test

Verify your `[[routes]]` configuration and bridge script offline with `hurld watch --rules ... --input ...` against a minimal 3-line `hurld/v1` fixture — no live `yeet` daemon or host incident required.

Because `hurld watch` filters records older than `--window-min`, generate the fixture with current UTC timestamps:

```bash
WORK=$(mktemp -d)
T1=$(date -u -d "-30 seconds" +%Y-%m-%dT%H:%M:%SZ)
T2=$(date -u -d "-20 seconds" +%Y-%m-%dT%H:%M:%SZ)
T3=$(date -u -d "-10 seconds" +%Y-%m-%dT%H:%M:%SZ)

cat > "$WORK/metrics.ndjson" <<EOF
{"schema":"hurld/v1","ts":"$T1","interval_ms":10000,"hotspots":[{"cgroup_id":"101","comm":"rm","unlink":25000}]}
{"schema":"hurld/v1","ts":"$T2","interval_ms":10000,"hotspots":[{"cgroup_id":"101","comm":"rm","unlink":25000}]}
{"schema":"hurld/v1","ts":"$T3","interval_ms":10000,"hotspots":[{"cgroup_id":"101","comm":"rm","unlink":25000}]}
EOF
```

Create a self-contained test rules file pointing at your bridge script (writing `alarms.ndjson` inside `$WORK` so your live state directory stays untouched):

```bash
cat > "$WORK/rules.toml" <<EOF
[defaults]
cooldown_sec = 1800
alarms_log = "$WORK/alarms.ndjson"

[[rules]]
id = "unlink-storm"
description = "Sustained high VFS unlink rate"
metric = "unlink_per_s"
scope = "per_comm"
threshold = 2000.0
consecutive = 3
severity = "major"

[[routes]]
name = "agent-alerts"
redact_cgroups = true
actions = ["log", "exec"]
exec_command = ["timeout", "5", "/usr/local/bin/hurld-agent-bridge"]
EOF
```

Run `hurld watch`:

```bash
hurld watch --rules "$WORK/rules.toml" --input "$WORK/metrics.ndjson" --window-min 60
```

Expected behavior:

1. `hurld watch` evaluates the 3 intervals (`25000 / 10s = 2500.0 >= 2000.0`), triggers `unlink-storm` once on the 3rd interval, and writes `hurld-alarm/v1` to `$WORK/alarms.ndjson` and `stdout`.
2. `hurld-agent-bridge` receives the `hurld-alarm/v1` JSON on `stdin` with `"scope": "ws-1"` and `"redacted": true`, constructs `"dedupe_key": "unlink-storm:ws-1:rm"`, and forwards the structured payload.
3. Clean up `$WORK` when done (`rm -rf "$WORK"`).
