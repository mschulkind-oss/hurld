use serde::{Deserialize, Deserializer, Serialize};

pub const SCHEMA_PERF: &str = "hurld/v1";
pub const SCHEMA_ALARM: &str = "hurld-alarm/v1";
pub const SCHEMA_DEEP_PROBE: &str = "hurld-deep-probe/v1";

fn default_interval_ms() -> u64 {
    10_000
}

fn default_comm() -> String {
    "?".to_string()
}

fn default_cgroup_id() -> String {
    "0".to_string()
}

fn deserialize_cgroup_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrInt {
        Str(String),
        U64(u64),
        I64(i64),
    }

    match Option::<StringOrInt>::deserialize(deserializer)? {
        Some(StringOrInt::Str(s)) => Ok(s),
        Some(StringOrInt::U64(n)) => Ok(n.to_string()),
        Some(StringOrInt::I64(n)) => Ok(n.to_string()),
        None => Ok(default_cgroup_id()),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct DiskSample {
    pub mount: String,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub avail_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub free_pct: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PerfRecord {
    pub schema: String,
    #[serde(default)]
    pub ts: String,
    #[serde(default = "default_interval_ms")]
    pub interval_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totals: Option<serde_json::Value>,
    #[serde(default)]
    pub hotspots: Vec<Hotspot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DiskSample>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Hotspot {
    #[serde(
        default = "default_cgroup_id",
        deserialize_with = "deserialize_cgroup_id"
    )]
    pub cgroup_id: String,
    #[serde(default = "default_comm")]
    pub comm: String,
    #[serde(default)]
    pub unlink: u64,
    #[serde(default)]
    pub rename: u64,
    #[serde(default)]
    pub create: u64,
    #[serde(default)]
    pub exec: u64,
    #[serde(default)]
    pub fsync: u64,
    #[serde(default)]
    pub btrfs_wlock: u64,
    #[serde(default)]
    pub cpu_us: u64,
    #[serde(default)]
    pub ctx_switch: u64,
    #[serde(default)]
    pub stalls_50ms: u64,
    #[serde(default)]
    pub max_stall_ms: u64,
    #[serde(default)]
    pub stall_total_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_cooldown_sec")]
    pub cooldown_sec: f64,
    #[serde(default = "default_alarms_log_str")]
    pub alarms_log: String,
    #[serde(default = "default_deep_probe_duration_ms")]
    pub deep_probe_duration_ms: u64,
    #[serde(default = "default_deep_probe_freq")]
    pub deep_probe_freq: u64,
    #[serde(default = "default_deep_probe_top")]
    pub deep_probe_top: usize,
    #[serde(default = "default_deep_probe_timeout_ms")]
    pub deep_probe_timeout_ms: u64,
    #[serde(default)]
    pub mountpoints: Vec<String>,
    #[serde(default)]
    pub watch_dirs: Vec<String>,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            cooldown_sec: default_cooldown_sec(),
            alarms_log: default_alarms_log_str(),
            deep_probe_duration_ms: default_deep_probe_duration_ms(),
            deep_probe_freq: default_deep_probe_freq(),
            deep_probe_top: default_deep_probe_top(),
            deep_probe_timeout_ms: default_deep_probe_timeout_ms(),
            mountpoints: Vec::new(),
            watch_dirs: Vec::new(),
        }
    }
}

fn default_cooldown_sec() -> f64 {
    1800.0
}

fn default_alarms_log_str() -> String {
    "~/.local/state/hurld/alarms.ndjson".to_string()
}

fn default_deep_probe_duration_ms() -> u64 {
    5000
}

fn default_deep_probe_freq() -> u64 {
    499
}

fn default_deep_probe_top() -> usize {
    10
}

fn default_deep_probe_timeout_ms() -> u64 {
    15_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub metric: String,
    #[serde(default = "default_scope_kind")]
    pub scope: String,
    #[serde(default)]
    pub group_scope: Option<String>,
    pub threshold: f64,
    #[serde(default = "default_consecutive")]
    pub consecutive: usize,
    #[serde(default = "default_severity")]
    pub severity: String,
    pub cooldown_sec: Option<f64>,
    #[serde(default)]
    pub comms: Vec<String>,
    #[serde(default)]
    pub exclude_comms: Vec<String>,
    pub route_owner: Option<String>,
    #[serde(default)]
    pub deep_probe: bool,
    #[serde(default)]
    pub deep_probe_duration_ms: Option<u64>,
    #[serde(default)]
    pub comparator: Option<String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    #[serde(default)]
    pub growth_window_sec: Option<f64>,
}

fn default_scope_kind() -> String {
    "per_comm".to_string()
}

fn default_consecutive() -> usize {
    1
}

fn default_severity() -> String {
    "minor".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: String,
    #[serde(default)]
    pub comm_prefixes: Vec<String>,
    #[serde(default)]
    pub cgroup_prefixes: Vec<String>,
    #[serde(default)]
    pub redact_cgroups: bool,
    #[serde(default = "default_actions")]
    pub actions: Vec<String>,
    pub exec_command: Option<Vec<String>>,
}

fn default_actions() -> Vec<String> {
    vec!["log".to_string()]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlarmEvent {
    pub schema: String,
    pub ts: String,
    pub rule_id: String,
    pub description: String,
    pub severity: String,
    pub metric: String,
    pub value: f64,
    pub threshold: f64,
    pub consecutive: usize,
    pub scope: String,
    pub comm: String,
    pub route: String,
    pub actions: Vec<String>,
    pub exec_command: Option<Vec<String>>,
    pub redacted: bool,
    pub details: AlarmDetails,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_probe: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_probe_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlarmDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlink: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rename: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btrfs_wlock: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stalls_50ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_stall_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctx_switch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspaces: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avail_gib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_gib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub growth_gib_per_min: Option<f64>,
}
