use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    if let Ok(out) = Command::new("podman")
        .args(["ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"])
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(cid), Some(name)) = (parts.next(), parts.next()) {
                cid_to_name.push((cid.to_string(), name.to_string()));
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
        let short = &cid[..cid.len().min(12)];
        if dir_str.contains(cid.as_str()) || dir_str.contains(short) {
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
