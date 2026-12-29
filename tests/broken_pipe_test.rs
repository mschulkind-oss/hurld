use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use tempfile::TempDir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

fn write_test_rules(dir: &Path) -> PathBuf {
    let rules_path = dir.join("rules.toml");
    let alarms_path = dir.join("alarms.ndjson");
    let content = format!(
        r#"[defaults]
cooldown_sec = 0.0
alarms_log = "{}"

[[rules]]
id = "wlock-storm"
description = "Write lock storm"
metric = "btrfs_wlock_per_s"
scope = "per_comm"
threshold = 1.0
consecutive = 1
severity = "major"

[[routes]]
name = "default"
actions = ["log"]
"#,
        alarms_path.display()
    );
    fs::write(&rules_path, content).unwrap();
    rules_path
}

fn sample_metric_line(ts: &str) -> String {
    format!(
        "{{\"schema\":\"hurld/v1\",\"ts\":\"{ts}\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":50000}}]}}"
    )
}

fn assert_clean_broken_pipe(mut child: Child) {
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit status 0, got {:?}; stderr: {stderr}",
        output.status
    );
    assert!(
        !stderr.contains("panicked"),
        "unexpected panic in stderr: {stderr}"
    );
    assert!(
        !stderr.contains("Broken pipe"),
        "unexpected Broken pipe error in stderr: {stderr}"
    );
}

#[test]
fn summary_exits_cleanly_on_broken_pipe() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let ts = Utc::now().to_rfc3339();
    fs::write(&metrics_path, format!("{}\n", sample_metric_line(&ts))).unwrap();

    let child = Command::new(hurld_bin())
        .args(["summary", "--input"])
        .arg(&metrics_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    assert_clean_broken_pipe(child);
}

#[test]
fn watch_oneshot_exits_cleanly_on_broken_pipe() {
    let td = TempDir::new().unwrap();
    let rules_path = write_test_rules(td.path());
    let metrics_path = td.path().join("metrics.ndjson");
    let ts = Utc::now().to_rfc3339();
    // Emit well over 64 KiB of alarms so stdout pipe fills and exercises real EPIPE handling.
    let mut lines = String::new();
    for _ in 0..400 {
        lines.push_str(&sample_metric_line(&ts));
        lines.push('\n');
    }
    fs::write(&metrics_path, lines).unwrap();

    let mut child = Command::new(hurld_bin())
        .args(["watch", "--input"])
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .args(["--window-min", "10"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    let n = reader.read_line(&mut first).unwrap();
    assert!(
        n > 0,
        "expected at least one alarm line before closing pipe"
    );
    drop(reader);

    assert_clean_broken_pipe(child);
}

#[test]
fn watch_follow_exits_cleanly_on_broken_pipe() {
    let td = TempDir::new().unwrap();
    let rules_path = write_test_rules(td.path());
    let metrics_path = td.path().join("metrics.ndjson");
    fs::write(&metrics_path, "").unwrap();

    let mut child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::clone(&stop);
    let writer_path = metrics_path.clone();
    let writer = thread::spawn(move || {
        while !stop_writer.load(Ordering::Relaxed) {
            let ts = Utc::now().to_rfc3339();
            if let Ok(mut fh) = OpenOptions::new().append(true).open(&writer_path) {
                let _ = writeln!(fh, "{}", sample_metric_line(&ts));
            }
            thread::sleep(Duration::from_millis(50));
        }
    });

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    let n = reader.read_line(&mut first).unwrap();
    assert!(n > 0, "expected first alarm line before closing pipe");
    drop(reader);

    assert_clean_broken_pipe(child);
    stop.store(true, Ordering::Relaxed);
    let _ = writer.join();
}

#[test]
fn run_exits_cleanly_on_broken_pipe() {
    let td = TempDir::new().unwrap();
    let rules_path = write_test_rules(td.path());
    let metrics_path = td.path().join("metrics.ndjson");
    let script_path = td.path().join("dummy.js");
    fs::write(&script_path, "// dummy\n").unwrap();

    let ts = Utc::now().to_rfc3339();
    let line = sample_metric_line(&ts);
    let mock_yeet = td.path().join("mock_yeet.sh");
    let script =
        format!("#!/bin/sh\nwhile true; do\n  printf '%s\\n' '{line}'\n  sleep 0.02\ndone\n");
    fs::write(&mock_yeet, script).unwrap();
    let mut perms = fs::metadata(&mock_yeet).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_yeet, perms).unwrap();

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .arg("--script")
        .arg(&script_path)
        .arg("--output")
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    let n = reader.read_line(&mut first).unwrap();
    assert!(n > 0, "expected first alarm line before closing pipe");
    drop(reader);

    assert_clean_broken_pipe(child);
}
