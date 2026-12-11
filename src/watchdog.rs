use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;

use crate::schema::{
    AlarmDetails, AlarmEvent, DefaultsConfig, DiskSample, Hotspot, PerfRecord, RouteConfig,
    RulesConfig, SCHEMA_ALARM, SCHEMA_DEEP_PROBE, SCHEMA_PERF,
};
use crate::summary::parse_iso;

const GIB: f64 = 1_073_741_824.0;
const MAX_DISK_HISTORY: usize = 60;
const MIN_GROWTH_DT_SEC: f64 = 5.0;
const MAX_DISK_GAP_SEC: f64 = 600.0;
const DEFAULT_GROWTH_WINDOW_SEC: f64 = 60.0;
const MIN_GROWTH_WINDOW_SEC: f64 = 10.0;

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

pub fn load_rules(path: &Path) -> io::Result<RulesConfig> {
    let raw = fs::read_to_string(path)?;
    let cfg: RulesConfig =
        toml::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    for rule in &cfg.rules {
        if let Some(cmp) = rule.comparator.as_deref()
            && cmp != "gte"
            && cmp != "lte"
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "rule '{}' has invalid comparator '{}'; expected 'gte' or 'lte'",
                    rule.id, cmp
                ),
            ));
        }
    }
    Ok(cfg)
}

fn effective_comparator(rule: &crate::schema::RuleConfig) -> &str {
    match rule.comparator.as_deref() {
        Some(cmp) => cmp,
        None if rule.metric == "disk_free_pct" => "lte",
        None => "gte",
    }
}

fn matches_threshold(val: f64, rule: &crate::schema::RuleConfig) -> bool {
    match effective_comparator(rule) {
        "lte" => val <= rule.threshold,
        _ => val >= rule.threshold,
    }
}

fn metric_value(row: &Hotspot, metric: &str, interval_sec: f64) -> f64 {
    match metric {
        "btrfs_wlock_per_s" => row.btrfs_wlock as f64 / interval_sec,
        "unlink_per_s" => row.unlink as f64 / interval_sec,
        "rename_per_s" => row.rename as f64 / interval_sec,
        "create_per_s" => row.create as f64 / interval_sec,
        "exec_per_s" => row.exec as f64 / interval_sec,
        "fsync_per_s" => row.fsync as f64 / interval_sec,
        "cpu_pct" => (row.cpu_us as f64 / 10_000.0) / interval_sec,
        "ctx_switch_per_s" => row.ctx_switch as f64 / interval_sec,
        "stalls_50ms" => row.stalls_50ms as f64,
        "max_stall_ms" => row.max_stall_ms as f64,
        "stall_total_ms" => row.stall_total_ms as f64,
        _ => 0.0,
    }
}

pub fn match_route(
    routes: &[RouteConfig],
    scope_label: &str,
    comm: &str,
    forced_owner: Option<&str>,
) -> RouteConfig {
    if let Some(owner) = forced_owner {
        for r in routes {
            if r.name == owner {
                return r.clone();
            }
        }
    }
    for r in routes {
        if !r.comm_prefixes.is_empty()
            && !r.comm_prefixes.iter().any(|p| comm.starts_with(p.as_str()))
        {
            continue;
        }
        if !r.cgroup_prefixes.is_empty()
            && !r
                .cgroup_prefixes
                .iter()
                .any(|p| scope_label.starts_with(p.as_str()))
        {
            continue;
        }
        return r.clone();
    }
    RouteConfig {
        name: "default".to_string(),
        comm_prefixes: Vec::new(),
        cgroup_prefixes: Vec::new(),
        redact_cgroups: false,
        actions: vec!["log".to_string()],
        exec_command: None,
    }
}

#[derive(Debug, Clone)]
pub struct TriggeredAlarm {
    pub event: AlarmEvent,
    pub deep_probe: bool,
    pub deep_probe_duration_ms: Option<u64>,
    pub target_cgroup_id: Option<String>,
}

fn is_positive_cgroup_id(id: &str) -> bool {
    !id.is_empty() && id != "0" && id.chars().all(|c| c.is_ascii_digit())
}

/// Summary of a live `WatchdogEngine::reload_config` transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadSummary {
    pub rules_loaded: usize,
    pub routes_loaded: usize,
    pub retained_streaks: usize,
    pub pruned_streaks: usize,
}

/// Stateful sustained-window alarm evaluator with cooldown deduplication.
pub struct WatchdogEngine {
    rules: Vec<crate::schema::RuleConfig>,
    routes: Vec<RouteConfig>,
    default_cooldown: f64,
    cg_map: HashMap<String, String>,
    streaks: HashMap<(String, String, String), usize>,
    last_fired: HashMap<(String, String, String), f64>,
    redacted_buckets: HashMap<String, String>,
    disk_history: HashMap<String, VecDeque<(f64, u64)>>,
}

impl WatchdogEngine {
    pub fn new(cfg: RulesConfig, cg_map: HashMap<String, String>) -> Self {
        Self {
            rules: cfg.rules,
            routes: cfg.routes,
            default_cooldown: cfg.defaults.cooldown_sec,
            cg_map,
            streaks: HashMap::new(),
            last_fired: HashMap::new(),
            redacted_buckets: HashMap::new(),
            disk_history: HashMap::new(),
        }
    }

    pub fn cg_map(&self) -> &HashMap<String, String> {
        &self.cg_map
    }

    pub fn set_cg_map(&mut self, cg_map: HashMap<String, String>) {
        self.cg_map = cg_map;
    }

    /// Atomically replace rules, routes, and default cooldown while preserving
    /// surviving rule streaks/cooldowns and all redacted workspace buckets.
    pub fn reload_config(&mut self, cfg: RulesConfig) -> ReloadSummary {
        let new_rule_ids: HashSet<String> = cfg.rules.iter().map(|r| r.id.clone()).collect();
        let before_streaks = self.streaks.len();
        self.streaks
            .retain(|(rule_id, _, _), _| new_rule_ids.contains(rule_id));
        let retained_streaks = self.streaks.len();
        let pruned_streaks = before_streaks.saturating_sub(retained_streaks);
        self.last_fired
            .retain(|(rule_id, _, _), _| new_rule_ids.contains(rule_id));
        let configured_mounts: HashSet<&str> = cfg
            .defaults
            .mountpoints
            .iter()
            .map(String::as_str)
            .collect();
        self.disk_history
            .retain(|mount, _| configured_mounts.contains(mount.as_str()));
        self.rules = cfg.rules;
        self.routes = cfg.routes;
        self.default_cooldown = cfg.defaults.cooldown_sec;
        ReloadSummary {
            rules_loaded: self.rules.len(),
            routes_loaded: self.routes.len(),
            retained_streaks,
            pruned_streaks,
        }
    }

    fn scope_label(&self, cg_id: &str) -> String {
        self.cg_map
            .get(cg_id)
            .cloned()
            .unwrap_or_else(|| format!("cg:{cg_id}"))
    }

    fn redact_scope(&mut self, raw_scope: &str, redact: bool, group_scope: Option<&str>) -> String {
        if !redact || raw_scope == "host" || raw_scope == "group" || group_scope == Some(raw_scope)
        {
            return raw_scope.to_string();
        }
        if let Some(bucket) = self.redacted_buckets.get(raw_scope) {
            return bucket.clone();
        }
        let bucket = format!("ws-{}", self.redacted_buckets.len() + 1);
        self.redacted_buckets
            .insert(raw_scope.to_string(), bucket.clone());
        bucket
    }

    fn update_disk_history(&mut self, ts_epoch: f64, disks: &[DiskSample]) {
        for sample in disks {
            let queue = self.disk_history.entry(sample.mount.clone()).or_default();
            if let Some(&(latest_ts, _)) = queue.back()
                && (ts_epoch <= latest_ts || (ts_epoch - latest_ts) > MAX_DISK_GAP_SEC)
            {
                queue.clear();
            }
            queue.push_back((ts_epoch, sample.used_bytes));
            while queue.len() > MAX_DISK_HISTORY {
                queue.pop_front();
            }
        }
    }

    fn disk_growth_gib_per_min(
        &self,
        sample: &DiskSample,
        ts_epoch: f64,
        growth_window_sec: Option<f64>,
    ) -> f64 {
        let Some(queue) = self.disk_history.get(&sample.mount) else {
            return 0.0;
        };
        let window = growth_window_sec
            .unwrap_or(DEFAULT_GROWTH_WINDOW_SEC)
            .max(MIN_GROWTH_WINDOW_SEC);
        let baseline = queue
            .iter()
            .find(|&&(t, _)| ts_epoch - t <= window)
            .or_else(|| queue.front());
        let Some(&(t0, u0)) = baseline else {
            return 0.0;
        };
        let dt_sec = ts_epoch - t0;
        if dt_sec < MIN_GROWTH_DT_SEC || sample.used_bytes <= u0 {
            return 0.0;
        }
        ((sample.used_bytes - u0) as f64 / GIB) / (dt_sec / 60.0)
    }

    pub fn process_record(&mut self, rec: &PerfRecord) -> Vec<AlarmEvent> {
        self.process_record_with_context(rec)
            .into_iter()
            .map(|t| t.event)
            .collect()
    }

    pub fn process_record_with_context(&mut self, rec: &PerfRecord) -> Vec<TriggeredAlarm> {
        if rec.schema != SCHEMA_PERF {
            return Vec::new();
        }
        let interval_sec = (rec.interval_ms as f64 / 1000.0).max(0.1);
        let ts_str = if rec.ts.is_empty() {
            Utc::now().to_rfc3339()
        } else {
            rec.ts.clone()
        };
        let ts_epoch = parse_iso(&ts_str)
            .map(|dt| dt.timestamp_millis() as f64 / 1000.0)
            .unwrap_or_else(|| Utc::now().timestamp_millis() as f64 / 1000.0);

        self.update_disk_history(ts_epoch, &rec.disks);

        let mut fired = Vec::new();
        let mut active_keys: HashSet<(String, String, String)> = HashSet::new();

        let rules = self.rules.clone();
        for rule in &rules {
            let cooldown = rule.cooldown_sec.unwrap_or(self.default_cooldown);
            let consecutive_req = rule.consecutive.max(1);

            let mut candidates: Vec<(String, String, f64, AlarmDetails, Option<String>)> =
                Vec::new();
            if rule.scope == "per_comm" {
                for h in &rec.hotspots {
                    let raw_scope = self.scope_label(&h.cgroup_id);
                    let val = metric_value(h, &rule.metric, interval_sec);
                    if matches_threshold(val, rule) {
                        let target_cg =
                            is_positive_cgroup_id(&h.cgroup_id).then(|| h.cgroup_id.clone());
                        candidates.push((
                            raw_scope,
                            h.comm.clone(),
                            val,
                            AlarmDetails {
                                unlink: Some(h.unlink),
                                rename: Some(h.rename),
                                exec: Some(h.exec),
                                btrfs_wlock: Some(h.btrfs_wlock),
                                stalls_50ms: Some(h.stalls_50ms),
                                max_stall_ms: Some(h.max_stall_ms),
                                cpu_pct: Some(
                                    ((h.cpu_us as f64 / 10_000.0 / interval_sec) * 100.0).round()
                                        / 100.0,
                                ),
                                ctx_switch: Some(h.ctx_switch),
                                workspaces: None,
                                ..Default::default()
                            },
                            target_cg,
                        ));
                    }
                }
            } else if rule.scope == "comm_group" {
                let mut agg = Hotspot::default();
                let mut matched_scopes: HashSet<String> = HashSet::new();
                let mut matched_cgroup_ids: HashSet<String> = HashSet::new();
                for h in &rec.hotspots {
                    if rule
                        .comms
                        .iter()
                        .any(|w| h.comm == *w || h.comm.starts_with(w.as_str()))
                    {
                        matched_scopes.insert(self.scope_label(&h.cgroup_id));
                        matched_cgroup_ids.insert(h.cgroup_id.clone());
                        agg.unlink += h.unlink;
                        agg.rename += h.rename;
                        agg.create += h.create;
                        agg.exec += h.exec;
                        agg.fsync += h.fsync;
                        agg.btrfs_wlock += h.btrfs_wlock;
                        agg.cpu_us += h.cpu_us;
                        agg.ctx_switch += h.ctx_switch;
                        agg.stalls_50ms += h.stalls_50ms;
                        if h.max_stall_ms > agg.max_stall_ms {
                            agg.max_stall_ms = h.max_stall_ms;
                        }
                    }
                }
                let val = metric_value(&agg, &rule.metric, interval_sec);
                if matches_threshold(val, rule) {
                    let group_scope = rule.group_scope.as_deref().unwrap_or("group");
                    let target_cg = if matched_cgroup_ids.len() == 1 {
                        matched_cgroup_ids
                            .into_iter()
                            .next()
                            .filter(|cg| is_positive_cgroup_id(cg))
                    } else {
                        None
                    };
                    candidates.push((
                        group_scope.to_string(),
                        format!("group:{}", rule.id),
                        val,
                        AlarmDetails {
                            unlink: Some(agg.unlink),
                            rename: Some(agg.rename),
                            exec: Some(agg.exec),
                            btrfs_wlock: Some(agg.btrfs_wlock),
                            stalls_50ms: Some(agg.stalls_50ms),
                            max_stall_ms: Some(agg.max_stall_ms),
                            cpu_pct: Some(
                                ((agg.cpu_us as f64 / 10_000.0 / interval_sec) * 100.0).round()
                                    / 100.0,
                            ),
                            ctx_switch: Some(agg.ctx_switch),
                            workspaces: Some(matched_scopes.len()),
                            ..Default::default()
                        },
                        target_cg,
                    ));
                }
            } else if rule.scope == "per_mount" {
                for sample in &rec.disks {
                    if !rule.mounts.is_empty() && !rule.mounts.iter().any(|m| m == &sample.mount) {
                        continue;
                    }
                    let growth =
                        self.disk_growth_gib_per_min(sample, ts_epoch, rule.growth_window_sec);
                    let val = match rule.metric.as_str() {
                        "disk_free_pct" => sample.free_pct,
                        "disk_growth_gib_per_min" => growth,
                        _ => 0.0,
                    };
                    if matches_threshold(val, rule) {
                        candidates.push((
                            "host".to_string(),
                            sample.mount.clone(),
                            val,
                            AlarmDetails {
                                mount: Some(sample.mount.clone()),
                                free_pct: Some(sample.free_pct),
                                avail_gib: Some(round2(sample.avail_bytes as f64 / GIB)),
                                total_gib: Some(round2(sample.total_bytes as f64 / GIB)),
                                growth_gib_per_min: Some(round2(growth)),
                                ..Default::default()
                            },
                            None,
                        ));
                    }
                }
            }

            for (raw_scope, comm, val, details, target_cgroup_id) in candidates {
                let key = (rule.id.clone(), raw_scope.clone(), comm.clone());
                active_keys.insert(key.clone());
                let streak = self.streaks.entry(key.clone()).or_insert(0);
                *streak += 1;
                let streak_val = *streak;
                if streak_val < consecutive_req {
                    continue;
                }
                if let Some(&last) = self.last_fired.get(&key)
                    && (ts_epoch - last) < cooldown
                {
                    continue;
                }
                self.last_fired.insert(key, ts_epoch);

                let route =
                    match_route(&self.routes, &raw_scope, &comm, rule.route_owner.as_deref());
                let explicit_group_scope = (rule.scope == "comm_group")
                    .then_some(rule.group_scope.as_deref())
                    .flatten();
                let emitted_scope =
                    self.redact_scope(&raw_scope, route.redact_cgroups, explicit_group_scope);

                fired.push(TriggeredAlarm {
                    event: AlarmEvent {
                        schema: SCHEMA_ALARM.to_string(),
                        ts: ts_str.clone(),
                        rule_id: rule.id.clone(),
                        description: rule.description.clone(),
                        severity: rule.severity.clone(),
                        metric: rule.metric.clone(),
                        value: (val * 100.0).round() / 100.0,
                        threshold: rule.threshold,
                        consecutive: streak_val,
                        scope: emitted_scope,
                        comm,
                        route: route.name,
                        actions: route.actions,
                        exec_command: route.exec_command,
                        redacted: route.redact_cgroups,
                        details,
                        deep_probe: None,
                        deep_probe_error: None,
                    },
                    deep_probe: rule.deep_probe,
                    deep_probe_duration_ms: rule.deep_probe_duration_ms,
                    target_cgroup_id,
                });
            }
        }

        self.streaks.retain(|k, _| active_keys.contains(k));
        fired
    }
}

pub fn dispatch_alarm(alarm: &AlarmEvent, alarms_log: &Path) -> Vec<String> {
    dispatch_alarm_with(alarm, alarms_log, |cmd, stdin_json| {
        let Some((prog, args)) = cmd.split_first() else {
            return;
        };
        let mut child = Command::new(prog);
        child.args(args);
        if stdin_json.is_some() {
            child.stdin(Stdio::piped());
        }
        if let Ok(mut spawned) = child.spawn() {
            if let Some(payload) = stdin_json
                && let Some(mut stdin) = spawned.stdin.take()
            {
                let _ = stdin.write_all(payload.as_bytes());
            }
            let _ = spawned.wait();
        }
    })
}

pub fn dispatch_alarm_with<F>(alarm: &AlarmEvent, alarms_log: &Path, mut runner: F) -> Vec<String>
where
    F: FnMut(&[String], Option<&str>),
{
    let mut taken = Vec::new();
    for action in &alarm.actions {
        match action.as_str() {
            "log" => {
                if let Some(parent) = alarms_log.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = fs::create_dir_all(parent);
                }
                if let Ok(mut fh) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(alarms_log)
                    && let Ok(line) = serde_json::to_string(alarm)
                {
                    let _ = writeln!(fh, "{line}");
                    taken.push("log".to_string());
                }
            }
            "notify" => {
                let title = format!("hurld [{}]: {}", alarm.severity, alarm.rule_id);
                let body = format!(
                    "{} / {}: {}={} (limit {})",
                    alarm.scope, alarm.comm, alarm.metric, alarm.value, alarm.threshold
                );
                let cmd = vec!["notify-send".to_string(), title, body];
                runner(&cmd, None);
                taken.push("notify".to_string());
            }
            "exec" => {
                if let Some(cmd) = &alarm.exec_command
                    && !cmd.is_empty()
                    && let Ok(payload) = serde_json::to_string(alarm)
                {
                    runner(cmd, Some(&payload));
                    taken.push("exec".to_string());
                }
            }
            _ => {}
        }
    }
    taken
}

fn is_allowed_redacted_cgroup(s: &str) -> bool {
    s == "host" || s == "all-jails" || s.starts_with("ws-")
}

fn scrub_cgroup_field(val: &mut serde_json::Value) {
    if !val.is_null() && val.as_str().is_none_or(|s| !is_allowed_redacted_cgroup(s)) {
        *val = serde_json::Value::String("[redacted]".to_string());
    }
}

pub fn scrub_deep_probe_redaction(report: &mut serde_json::Value) {
    let Some(obj) = report.as_object_mut() else {
        return;
    };
    obj.insert("redacted".to_string(), serde_json::Value::Bool(true));

    if let Some(target) = obj.get_mut("target").and_then(|v| v.as_object_mut()) {
        if let Some(v) = target.get_mut("cgroup_path") {
            scrub_cgroup_field(v);
        }
        if let Some(v) = target.get_mut("cgroup_id") {
            scrub_cgroup_field(v);
        }
    }

    for list_key in ["top_leaves", "top_stacks"] {
        if let Some(items) = obj.get_mut(list_key).and_then(|v| v.as_array_mut()) {
            for item in items {
                if let Some(item_obj) = item.as_object_mut()
                    && let Some(v) = item_obj.get_mut("cgroup_id")
                {
                    scrub_cgroup_field(v);
                }
            }
        }
    }
}

struct InFlightGuard(Arc<AtomicBool>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct DeepProbeRunner {
    yeet_bin: PathBuf,
    script_path: PathBuf,
    defaults: Arc<Mutex<DefaultsConfig>>,
    in_flight: Arc<AtomicBool>,
}

impl DeepProbeRunner {
    pub fn new(yeet_bin: PathBuf, script_path: PathBuf, defaults: DefaultsConfig) -> Self {
        Self {
            yeet_bin,
            script_path,
            defaults: Arc::new(Mutex::new(defaults)),
            in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_defaults(&mut self, defaults: DefaultsConfig) {
        let mut guard = self.defaults.lock().unwrap_or_else(|e| e.into_inner());
        *guard = defaults;
    }

    fn try_acquire(&self) -> Option<InFlightGuard> {
        self.in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| InFlightGuard(Arc::clone(&self.in_flight)))
    }

    pub fn run_probe(
        &self,
        duration_override: Option<u64>,
        target_cgroup_id: Option<&str>,
        redact: bool,
    ) -> Result<serde_json::Value, String> {
        let defaults = self
            .defaults
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let duration_ms = duration_override
            .unwrap_or(defaults.deep_probe_duration_ms)
            .max(100);
        let freq = defaults.deep_probe_freq.max(1);
        let top = defaults.deep_probe_top.max(1);
        let timeout_ms = defaults
            .deep_probe_timeout_ms
            .max(duration_ms.saturating_add(2000));

        let mut cmd = Command::new(&self.yeet_bin);
        cmd.args(["run", "-T"]).arg(&self.script_path).args([
            "--",
            "--duration-ms",
            &duration_ms.to_string(),
            "--freq",
            &freq.to_string(),
            "--top",
            &top.to_string(),
        ]);
        if let Some(cg_id) = target_cgroup_id {
            cmd.args(["--cgroup-id", cg_id]);
        }
        if redact {
            cmd.arg("--redact-cgroups");
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("timeout after {timeout_ms}ms"));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("wait failed: {e}"));
                }
            }
        };

        let mut stdout_buf = String::new();
        if let Some(mut out) = child.stdout.take() {
            let _ = out.read_to_string(&mut stdout_buf);
        }
        let mut stderr_buf = String::new();
        if let Some(mut err) = child.stderr.take() {
            let _ = err.read_to_string(&mut stderr_buf);
        }

        if !status.success() {
            let msg = stderr_buf.trim();
            if msg.is_empty() {
                return Err(format!("probe exited with {status}"));
            }
            return Err(format!("probe exited with {status}: {msg}"));
        }

        let trimmed = stdout_buf.trim();
        if trimmed.is_empty() {
            return Err("empty stdout from deep probe".to_string());
        }

        let mut val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON: {e}"))?;
        if val.get("schema").and_then(|s| s.as_str()) != Some(SCHEMA_DEEP_PROBE) {
            return Err("unexpected deep probe schema".to_string());
        }
        if redact {
            scrub_deep_probe_redaction(&mut val);
        }
        Ok(val)
    }
}

fn emit_alarm(
    alarm: &AlarmEvent,
    alarms_log: &Path,
    out_lock: &Arc<Mutex<()>>,
    emit_stdout: bool,
    broken_pipe: &Arc<AtomicBool>,
) {
    let _guard = out_lock.lock().unwrap_or_else(|e| e.into_inner());
    dispatch_alarm(alarm, alarms_log);
    if emit_stdout && let Ok(line) = serde_json::to_string(alarm) {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        if let Err(e) = writeln!(handle, "{line}")
            && e.kind() == io::ErrorKind::BrokenPipe
        {
            broken_pipe.store(true, Ordering::SeqCst);
        }
    }
}

pub fn dispatch_triggered_alarm(
    triggered: TriggeredAlarm,
    runner: Option<&DeepProbeRunner>,
    alarms_log: &Path,
    out_lock: &Arc<Mutex<()>>,
    emit_stdout: bool,
) -> Option<JoinHandle<()>> {
    let broken_pipe = Arc::new(AtomicBool::new(false));
    dispatch_triggered_alarm_checked(
        triggered,
        runner,
        alarms_log,
        out_lock,
        emit_stdout,
        &broken_pipe,
    )
}

pub fn dispatch_triggered_alarm_checked(
    mut triggered: TriggeredAlarm,
    runner: Option<&DeepProbeRunner>,
    alarms_log: &Path,
    out_lock: &Arc<Mutex<()>>,
    emit_stdout: bool,
    broken_pipe: &Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let Some(runner) = runner.filter(|_| triggered.deep_probe) else {
        emit_alarm(
            &triggered.event,
            alarms_log,
            out_lock,
            emit_stdout,
            broken_pipe,
        );
        return None;
    };

    let Some(guard) = runner.try_acquire() else {
        let msg = "skipped: probe already in flight";
        eprintln!("hurld: deep probe {msg}");
        triggered.event.deep_probe_error = Some(msg.to_string());
        emit_alarm(
            &triggered.event,
            alarms_log,
            out_lock,
            emit_stdout,
            broken_pipe,
        );
        return None;
    };

    let runner = runner.clone();
    let alarms_log = alarms_log.to_path_buf();
    let out_lock = Arc::clone(out_lock);
    let broken_pipe = Arc::clone(broken_pipe);
    let handle = thread::spawn(move || {
        let _guard = guard;
        match runner.run_probe(
            triggered.deep_probe_duration_ms,
            triggered.target_cgroup_id.as_deref(),
            triggered.event.redacted,
        ) {
            Ok(report) => triggered.event.deep_probe = Some(report),
            Err(err) => {
                eprintln!("hurld: deep probe failed: {err}");
                triggered.event.deep_probe_error = Some(err);
            }
        }
        emit_alarm(
            &triggered.event,
            &alarms_log,
            &out_lock,
            emit_stdout,
            &broken_pipe,
        );
    });
    Some(handle)
}
