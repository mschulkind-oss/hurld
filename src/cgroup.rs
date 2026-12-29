use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::schema::Hotspot;

pub const DEFAULT_BASE_STEADY_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_STEADY_INTERVAL: Duration = Duration::from_secs(1800);
pub const DEFAULT_MIN_UNKNOWN_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_UNKNOWN_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_UNRESOLVED_TRACKED: usize = 1024;

/// Exponential-backoff scheduler for `build_cgroup_map()` refreshes.
#[derive(Debug, Clone)]
pub struct CgroupRefreshPolicy {
    last_refresh: Instant,
    steady_interval: Duration,
    unknown_interval: Duration,
    had_unknown_since_refresh: bool,
    unresolved_unknowns: HashSet<String>,
    unresolved_order: VecDeque<String>,
    pending_unknowns: HashSet<String>,
    base_steady_interval: Duration,
    max_steady_interval: Duration,
    min_unknown_interval: Duration,
    max_unknown_interval: Duration,
    max_unresolved_tracked: usize,
}

impl CgroupRefreshPolicy {
    pub fn new(now: Instant) -> Self {
        Self {
            last_refresh: now,
            steady_interval: DEFAULT_BASE_STEADY_INTERVAL,
            unknown_interval: DEFAULT_MIN_UNKNOWN_INTERVAL,
            had_unknown_since_refresh: false,
            unresolved_unknowns: HashSet::new(),
            unresolved_order: VecDeque::new(),
            pending_unknowns: HashSet::new(),
            base_steady_interval: DEFAULT_BASE_STEADY_INTERVAL,
            max_steady_interval: DEFAULT_MAX_STEADY_INTERVAL,
            min_unknown_interval: DEFAULT_MIN_UNKNOWN_INTERVAL,
            max_unknown_interval: DEFAULT_MAX_UNKNOWN_INTERVAL,
            max_unresolved_tracked: DEFAULT_MAX_UNRESOLVED_TRACKED,
        }
    }

    pub fn steady_interval(&self) -> Duration {
        self.steady_interval
    }

    pub fn unknown_interval(&self) -> Duration {
        self.unknown_interval
    }

    pub fn unresolved_len(&self) -> usize {
        self.unresolved_unknowns.len()
    }

    pub fn last_refresh(&self) -> Instant {
        self.last_refresh
    }

    /// Evaluate whether `build_cgroup_map()` should run before processing `hotspots`.
    pub fn should_refresh(
        &mut self,
        hotspots: &[Hotspot],
        cg_map: &HashMap<String, String>,
        now: Instant,
    ) -> bool {
        let mut any_unknown = false;
        let mut any_unseen_unknown = false;

        for hotspot in hotspots {
            let id = hotspot.cgroup_id.as_str();
            if is_trackable_unknown(id, cg_map) {
                any_unknown = true;
                if self.pending_unknowns.len() < self.max_unresolved_tracked {
                    self.pending_unknowns.insert(id.to_string());
                }
                if !self.unresolved_unknowns.contains(id) {
                    any_unseen_unknown = true;
                }
            }
        }

        if any_unseen_unknown {
            self.unknown_interval = self.min_unknown_interval;
        }

        let elapsed = now.saturating_duration_since(self.last_refresh);
        if any_unknown {
            self.had_unknown_since_refresh = true;
            elapsed >= self.unknown_interval
        } else {
            elapsed >= self.steady_interval
        }
    }

    /// Update backoff state after running `build_cgroup_map()`.
    pub fn record_refresh(
        &mut self,
        hotspots: &[Hotspot],
        new_cg_map: &HashMap<String, String>,
        now: Instant,
    ) {
        let resolved_any = self
            .unresolved_unknowns
            .iter()
            .any(|id| new_cg_map.contains_key(id))
            || self
                .pending_unknowns
                .iter()
                .any(|id| new_cg_map.contains_key(id));

        if resolved_any {
            self.unresolved_unknowns
                .retain(|id| !new_cg_map.contains_key(id));
            self.unresolved_order
                .retain(|id| self.unresolved_unknowns.contains(id));
        }

        let mut current_unknowns = false;
        for hotspot in hotspots {
            let id = hotspot.cgroup_id.as_str();
            if is_trackable_unknown(id, new_cg_map) {
                current_unknowns = true;
                self.track_unresolved(id.to_string());
            }
        }

        if resolved_any {
            self.steady_interval = self.base_steady_interval;
            self.unknown_interval = self.min_unknown_interval;
        } else if current_unknowns {
            self.unknown_interval =
                (self.unknown_interval.saturating_mul(2)).min(self.max_unknown_interval);
        } else {
            if !self.had_unknown_since_refresh {
                self.steady_interval =
                    (self.steady_interval.saturating_mul(2)).min(self.max_steady_interval);
            }
            self.unresolved_unknowns.clear();
            self.unresolved_order.clear();
        }

        self.pending_unknowns.clear();
        self.had_unknown_since_refresh = false;
        self.last_refresh = now;
    }

    fn track_unresolved(&mut self, id: String) {
        if self.unresolved_unknowns.contains(&id) {
            return;
        }
        if self.unresolved_unknowns.len() >= self.max_unresolved_tracked {
            while let Some(oldest) = self.unresolved_order.pop_front() {
                if self.unresolved_unknowns.remove(&oldest) {
                    break;
                }
            }
        }
        self.unresolved_unknowns.insert(id.clone());
        self.unresolved_order.push_back(id);
    }
}

fn is_trackable_unknown(cgroup_id: &str, cg_map: &HashMap<String, String>) -> bool {
    !cgroup_id.is_empty() && cgroup_id != "0" && !cg_map.contains_key(cgroup_id)
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(path)
}

pub fn default_metrics_log() -> PathBuf {
    home_dir().join(".local/state/hurld/metrics.ndjson")
}

pub fn default_alarms_log() -> PathBuf {
    home_dir().join(".local/state/hurld/alarms.ndjson")
}

pub fn default_rules_path() -> PathBuf {
    let installed = home_dir().join(".local/share/hurld/rules.toml");
    if installed.exists() {
        return installed;
    }
    PathBuf::from("rules.toml")
}

pub fn default_yeet_script() -> PathBuf {
    let installed = home_dir().join(".local/share/hurld/yeet/main.js");
    if installed.exists() {
        return installed;
    }
    PathBuf::from("yeet/main.js")
}

pub fn default_deep_probe_script() -> PathBuf {
    let installed = home_dir().join(".local/share/hurld/yeet/deep_probe.js");
    if installed.exists() {
        return installed;
    }
    PathBuf::from("yeet/deep_probe.js")
}

/// Map cgroup v2 inode ID (string) -> readable container name or "host".
pub fn build_cgroup_map() -> HashMap<String, String> {
    let mut cid_to_name: Vec<(String, String)> = Vec::new();
    if let Ok(mut child) = Command::new("podman")
        .args(["ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        if status.is_some_and(|s| s.success())
            && let Some(mut stdout_pipe) = child.stdout.take()
        {
            use std::io::Read;
            let mut raw = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut raw);
            let stdout = String::from_utf8_lossy(&raw);
            for line in stdout.lines() {
                let mut parts = line.split_whitespace();
                if let (Some(cid), Some(name)) = (parts.next(), parts.next()) {
                    cid_to_name.push((cid.to_string(), name.to_string()));
                }
            }
        }
    }

    let mut cg_map = HashMap::new();
    let root = Path::new("/sys/fs/cgroup");
    if !root.exists() {
        return cg_map;
    }

    walk_cgroup_dir(root, &cid_to_name, &mut cg_map);
    cg_map
}

fn walk_cgroup_dir(
    dir: &Path,
    cid_to_name: &[(String, String)],
    cg_map: &mut HashMap<String, String>,
) {
    let Ok(meta) = fs::metadata(dir) else {
        return;
    };
    let ino = meta.ino().to_string();
    let dir_str = dir.to_string_lossy();
    let mut label = "host".to_string();
    for (cid, name) in cid_to_name {
        let short: String = cid.chars().take(12).collect();
        if dir_str.contains(cid.as_str()) || dir_str.contains(&short) {
            label = name.clone();
            break;
        }
    }
    cg_map.insert(ino, label);

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Ok(ft) = entry.file_type()
            && ft.is_dir()
        {
            walk_cgroup_dir(&entry.path(), cid_to_name, cg_map);
        }
    }
}
