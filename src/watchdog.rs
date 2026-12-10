use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::Utc;

use crate::schema::{
    AlarmDetails, AlarmEvent, Hotspot, PerfRecord, RouteConfig, RulesConfig, SCHEMA_ALARM,
    SCHEMA_PERF,
};
use crate::summary::parse_iso;

pub fn load_rules(path: &Path) -> io::Result<RulesConfig> {
    let raw = fs::read_to_string(path)?;
    toml::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn metric_value(row: &Hotspot, metric: &str, interval_sec: f64) -> f64 {
    match metric {
        "btrfs_wlock_per_s" => row.btrfs_wlock as f64 / interval_sec,
        "unlink_per_s" => row.unlink as f64 / interval_sec,
        "rename_per_s" => row.rename as f64 / interval_sec,
        "create_per_s" => row.create as f64 / interval_sec,
        "exec_per_s" => row.exec as f64 / interval_sec,
        "fsync_per_s" => row.fsync as f64 / interval_sec,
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

/// Stateful sustained-window alarm evaluator with cooldown deduplication.
pub struct WatchdogEngine {
    rules: Vec<crate::schema::RuleConfig>,
    routes: Vec<RouteConfig>,
    default_cooldown: f64,
    cg_map: HashMap<String, String>,
    streaks: HashMap<(String, String, String), usize>,
    last_fired: HashMap<(String, String, String), f64>,
    redacted_buckets: HashMap<String, String>,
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
        }
    }

    pub fn set_cg_map(&mut self, cg_map: HashMap<String, String>) {
        self.cg_map = cg_map;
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

    pub fn process_record(&mut self, rec: &PerfRecord) -> Vec<AlarmEvent> {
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

        let mut fired = Vec::new();
        let mut active_keys: HashSet<(String, String, String)> = HashSet::new();

        let rules = self.rules.clone();
        for rule in &rules {
            let cooldown = rule.cooldown_sec.unwrap_or(self.default_cooldown);
            let consecutive_req = rule.consecutive.max(1);

            let mut candidates: Vec<(String, String, f64, AlarmDetails)> = Vec::new();
            if rule.scope == "per_comm" {
                for h in &rec.hotspots {
                    let raw_scope = self.scope_label(&h.cgroup_id);
                    let val = metric_value(h, &rule.metric, interval_sec);
                    if val >= rule.threshold {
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
                                workspaces: None,
                            },
                        ));
                    }
                }
            } else if rule.scope == "comm_group" {
                let mut agg = Hotspot::default();
                let mut matched_scopes: HashSet<String> = HashSet::new();
                for h in &rec.hotspots {
                    if rule
                        .comms
                        .iter()
                        .any(|w| h.comm == *w || h.comm.starts_with(w.as_str()))
                    {
                        matched_scopes.insert(self.scope_label(&h.cgroup_id));
                        agg.unlink += h.unlink;
                        agg.rename += h.rename;
                        agg.create += h.create;
                        agg.exec += h.exec;
                        agg.fsync += h.fsync;
                        agg.btrfs_wlock += h.btrfs_wlock;
                        agg.stalls_50ms += h.stalls_50ms;
                        if h.max_stall_ms > agg.max_stall_ms {
                            agg.max_stall_ms = h.max_stall_ms;
                        }
                    }
                }
                let val = metric_value(&agg, &rule.metric, interval_sec);
                if val >= rule.threshold {
                    let group_scope = rule.group_scope.as_deref().unwrap_or("group");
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
                            workspaces: Some(matched_scopes.len()),
                        },
                    ));
                }
            }

            for (raw_scope, comm, val, details) in candidates {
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

                fired.push(AlarmEvent {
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
