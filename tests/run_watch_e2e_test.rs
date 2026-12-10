use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::Value;
use tempfile::TempDir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

fn metric_line(ts: &str, cgroup_id: &str, comm: &str) -> String {
    format!(
        "{{\"schema\":\"hurld/v1\",\"ts\":\"{ts}\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"{cgroup_id}\",\"comm\":\"{comm}\",\"btrfs_wlock\":50000}}]}}"
    )
}

fn write_rules(
    dir: &Path,
    consecutive: usize,
    deep_probe: bool,
    redact_cgroups: bool,
) -> (PathBuf, PathBuf) {
    let rules_path = dir.join("rules.toml");
    let alarms_path = dir.join("alarms.ndjson");
    let content = format!(
        r#"[defaults]
cooldown_sec = 1800.0
alarms_log = "{alarms}"
deep_probe_duration_ms = 100
deep_probe_timeout_ms = 5000

[[rules]]
id = "wlock-storm"
description = "Write lock storm"
metric = "btrfs_wlock_per_s"
scope = "per_comm"
threshold = 1.0
consecutive = {consecutive}
severity = "major"
deep_probe = {deep_probe}

[[routes]]
name = "default"
redact_cgroups = {redact_cgroups}
actions = ["log"]
"#,
        alarms = alarms_path.display(),
    );
    fs::write(&rules_path, content).unwrap();
    (rules_path, alarms_path)
}

struct MockPaths {
    yeet_bin: PathBuf,
    collector_script: PathBuf,
    deep_probe_script: PathBuf,
    probe_args_file: PathBuf,
}

fn setup_mock_yeet(
    dir: &Path,
    collector_lines: &[String],
    probe_exit_code: i32,
    probe_cgroup_id: &str,
    probe_cgroup_path: &str,
) -> MockPaths {
    let yeet_bin = dir.join("mock-yeet");
    let collector_script = dir.join("collector.js");
    let deep_probe_script = dir.join("deep_probe.js");
    let probe_args_file = dir.join("probe_args.txt");
    let collector_payload_file = dir.join("collector_payload.ndjson");

    fs::write(&collector_script, "// mock collector\n").unwrap();
    fs::write(&deep_probe_script, "// mock deep probe\n").unwrap();
    fs::write(
        &collector_payload_file,
        format!("{}\n", collector_lines.join("\n")),
    )
    .unwrap();

    let probe_json = format!(
        "{{\"schema\":\"hurld-deep-probe/v1\",\"ts\":\"2026-12-10T00:00:00Z\",\"duration_ms\":100,\"freq\":499,\"target\":{{\"cgroup_id\":\"{probe_cgroup_id}\",\"cgroup_path\":\"{probe_cgroup_path}\"}},\"redacted\":false,\"top_leaves\":[{{\"func\":\"btrfs_commit_transaction\",\"samples\":42,\"pct\":84.0,\"cgroup_id\":\"{probe_cgroup_id}\"}}],\"top_stacks\":[{{\"stack\":[\"btrfs_commit_transaction\",\"vfs_fsync\"],\"samples\":42,\"pct\":84.0,\"cgroup_id\":\"{probe_cgroup_id}\"}}]}}"
    );

    let script = format!(
        r#"#!/bin/sh
set -eu
script_path="${{3:-}}"
if [ "$script_path" = "{dp_script}" ]; then
    printf '%s\n' "$*" > "{args_file}"
    if [ "{exit_code}" -ne 0 ]; then
        echo "mock probe boom" >&2
        exit "{exit_code}"
    fi
    printf '%s\n' '{probe_json}'
    exit 0
fi
cat "{payload_file}"
"#,
        dp_script = deep_probe_script.display(),
        args_file = probe_args_file.display(),
        exit_code = probe_exit_code,
        probe_json = probe_json,
        payload_file = collector_payload_file.display(),
    );
    write_executable(&yeet_bin, &script);

    MockPaths {
        yeet_bin,
        collector_script,
        deep_probe_script,
        probe_args_file,
    }
}

fn parse_alarm_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| line.trim_start().starts_with('{'))
        .map(|line| serde_json::from_str::<Value>(line).expect("valid alarm JSON line"))
        .collect()
}

fn wait_until_process_opens(pid: u32, target: &Path, timeout: Duration) {
    let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&fd_dir) {
            for entry in entries.flatten() {
                if let Ok(link) = fs::read_link(entry.path())
                    && link == target
                {
                    return;
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(200));
}

fn read_first_alarm_with_timeout(child: &mut Child, timeout: Duration) -> Value {
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line.trim_start().starts_with('{') {
                        let _ = tx.send(line);
                        break;
                    }
                }
            }
        }
    });

    match rx.recv_timeout(timeout) {
        Ok(line) => serde_json::from_str::<Value>(&line).expect("valid alarm JSON on stdout"),
        Err(e) => {
            use std::io::Read;
            let _ = child.kill();
            let _ = child.wait();
            let mut stderr_buf = String::new();
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut stderr_buf);
            }
            panic!("timed out waiting for hurld-alarm/v1 on stdout: {e}; stderr: {stderr_buf}");
        }
    }
}

#[test]
fn hurld_run_rotates_and_attaches_deep_probe() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");
    let (rules_path, alarms_path) = write_rules(td.path(), 2, true, false);

    let ts = Utc::now().to_rfc3339();
    let lines = vec![
        metric_line(&ts, "4242", "worker"),
        metric_line(&ts, "4242", "worker"),
        metric_line(&ts, "4242", "worker"),
    ];
    let mocks = setup_mock_yeet(td.path(), &lines, 0, "4242", "/user.slice/worker.service");

    let output = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mocks.yeet_bin)
        .arg("--script")
        .arg(&mocks.collector_script)
        .arg("--output")
        .arg(&metrics_path)
        .args(["--max-bytes", "220"])
        .arg("--rules")
        .arg(&rules_path)
        .arg("--deep-probe-script")
        .arg(&mocks.deep_probe_script)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "hurld run failed: {:?}; stderr: {stderr}",
        output.status
    );
    assert!(metrics_path.exists(), "metrics.ndjson should exist");
    assert!(
        backup_path.exists(),
        "metrics.ndjson.1 should exist after rotation"
    );

    let probe_args = fs::read_to_string(&mocks.probe_args_file).unwrap();
    assert!(
        probe_args.contains("--cgroup-id 4242"),
        "expected --cgroup-id 4242 in probe args, got: {probe_args}"
    );

    let stdout_alarms = parse_alarm_lines(&String::from_utf8_lossy(&output.stdout));
    let log_alarms = parse_alarm_lines(&fs::read_to_string(&alarms_path).unwrap());
    assert_eq!(stdout_alarms.len(), 1);
    assert_eq!(log_alarms.len(), 1);

    for alarm in [&stdout_alarms[0], &log_alarms[0]] {
        assert_eq!(alarm["schema"], "hurld-alarm/v1");
        assert_eq!(alarm["deep_probe"]["schema"], "hurld-deep-probe/v1");
        assert_eq!(
            alarm["deep_probe"]["top_leaves"][0]["func"],
            "btrfs_commit_transaction"
        );
    }
}

#[test]
fn hurld_run_redacts_deep_probe() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let (rules_path, alarms_path) = write_rules(td.path(), 1, true, true);

    let ts = Utc::now().to_rfc3339();
    let lines = vec![metric_line(&ts, "9999", "worker")];
    let mocks = setup_mock_yeet(
        td.path(),
        &lines,
        0,
        "9999",
        "/kubepods/secret-container-xyz",
    );

    let output = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mocks.yeet_bin)
        .arg("--script")
        .arg(&mocks.collector_script)
        .arg("--output")
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--deep-probe-script")
        .arg(&mocks.deep_probe_script)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "hurld run failed: {:?}; stderr: {stderr}",
        output.status
    );

    let probe_args = fs::read_to_string(&mocks.probe_args_file).unwrap();
    assert!(
        probe_args.contains("--redact-cgroups"),
        "expected --redact-cgroups in probe args, got: {probe_args}"
    );

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let log_str = fs::read_to_string(&alarms_path).unwrap();
    for text in [stdout_str.as_ref(), log_str.as_str()] {
        assert!(
            !text.contains("secret-container-xyz"),
            "raw container name leaked in alarm output: {text}"
        );
        assert!(
            !text.contains("/kubepods/"),
            "raw cgroup path leaked in alarm output: {text}"
        );
        assert!(
            !text.contains("9999"),
            "raw cgroup_id leaked in alarm output: {text}"
        );
    }

    let stdout_alarms = parse_alarm_lines(&stdout_str);
    assert_eq!(stdout_alarms.len(), 1);
    assert_eq!(stdout_alarms[0]["redacted"], true);
    assert_eq!(stdout_alarms[0]["deep_probe"]["redacted"], true);
    assert_eq!(
        stdout_alarms[0]["deep_probe"]["target"]["cgroup_path"],
        "[redacted]"
    );
}

#[test]
fn hurld_run_dispatches_alarm_on_probe_failure() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let (rules_path, alarms_path) = write_rules(td.path(), 1, true, false);

    let ts = Utc::now().to_rfc3339();
    let lines = vec![metric_line(&ts, "4242", "worker")];
    let mocks = setup_mock_yeet(td.path(), &lines, 1, "4242", "/user.slice/worker");

    let output = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mocks.yeet_bin)
        .arg("--script")
        .arg(&mocks.collector_script)
        .arg("--output")
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--deep-probe-script")
        .arg(&mocks.deep_probe_script)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "hurld run should still succeed when deep probe fails: {:?}; stderr: {stderr}",
        output.status
    );

    let stdout_alarms = parse_alarm_lines(&String::from_utf8_lossy(&output.stdout));
    let log_alarms = parse_alarm_lines(&fs::read_to_string(&alarms_path).unwrap());
    assert_eq!(stdout_alarms.len(), 1);
    assert_eq!(log_alarms.len(), 1);

    for alarm in [&stdout_alarms[0], &log_alarms[0]] {
        assert_eq!(alarm["schema"], "hurld-alarm/v1");
        assert!(alarm.get("deep_probe").is_none());
        let err = alarm["deep_probe_error"]
            .as_str()
            .expect("deep_probe_error should be populated");
        assert!(
            err.contains("mock probe boom"),
            "unexpected deep_probe_error: {err}"
        );
    }
}

#[test]
fn hurld_watch_follow_across_rotation_attaches_deep_probe() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");
    let (rules_path, alarms_path) = write_rules(td.path(), 2, true, false);
    fs::write(&metrics_path, "").unwrap();

    let mocks = setup_mock_yeet(td.path(), &[], 0, "4242", "/user.slice/worker.service");

    let mut child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--yeet-bin")
        .arg(&mocks.yeet_bin)
        .arg("--deep-probe-script")
        .arg(&mocks.deep_probe_script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until LogTailer::open() has opened the initial inode.
    wait_until_process_opens(child.id(), &metrics_path, Duration::from_secs(5));

    let ts1 = Utc::now().to_rfc3339();
    {
        let mut fh = OpenOptions::new().append(true).open(&metrics_path).unwrap();
        writeln!(fh, "{}", metric_line(&ts1, "4242", "worker")).unwrap();
    }

    // Allow watch --follow to consume the pre-rotation record before rotating.
    thread::sleep(Duration::from_millis(700));

    fs::rename(&metrics_path, &backup_path).unwrap();
    let ts2 = Utc::now().to_rfc3339();
    fs::write(
        &metrics_path,
        format!("{}\n", metric_line(&ts2, "4242", "worker")),
    )
    .unwrap();

    let stdout_alarm = read_first_alarm_with_timeout(&mut child, Duration::from_secs(10));

    // Wait briefly for alarms.ndjson flush if needed, then terminate cleanly.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !alarms_path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }

    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(stdout_alarm["schema"], "hurld-alarm/v1");
    assert_eq!(stdout_alarm["consecutive"], 2);
    assert_eq!(stdout_alarm["deep_probe"]["schema"], "hurld-deep-probe/v1");
    assert_eq!(
        stdout_alarm["deep_probe"]["top_leaves"][0]["func"],
        "btrfs_commit_transaction"
    );

    let log_alarms = parse_alarm_lines(&fs::read_to_string(&alarms_path).unwrap());
    assert_eq!(log_alarms.len(), 1);
    assert_eq!(log_alarms[0]["deep_probe"]["schema"], "hurld-deep-probe/v1");
}

#[test]
fn hurld_watch_oneshot_never_invokes_deep_probe() {
    let td = TempDir::new().unwrap();
    let metrics_path = td.path().join("metrics.ndjson");
    let (rules_path, alarms_path) = write_rules(td.path(), 1, true, false);

    let ts = Utc::now().to_rfc3339();
    fs::write(
        &metrics_path,
        format!("{}\n", metric_line(&ts, "4242", "worker")),
    )
    .unwrap();

    let mocks = setup_mock_yeet(td.path(), &[], 0, "4242", "/user.slice/worker.service");

    let output = Command::new(hurld_bin())
        .args(["watch", "--input"])
        .arg(&metrics_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--yeet-bin")
        .arg(&mocks.yeet_bin)
        .arg("--deep-probe-script")
        .arg(&mocks.deep_probe_script)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "hurld watch failed: {:?}; stderr: {stderr}",
        output.status
    );
    assert!(
        !mocks.probe_args_file.exists(),
        "one-shot hurld watch must never invoke deep probe"
    );

    let stdout_alarms = parse_alarm_lines(&String::from_utf8_lossy(&output.stdout));
    let log_alarms = parse_alarm_lines(&fs::read_to_string(&alarms_path).unwrap());
    assert_eq!(stdout_alarms.len(), 1);
    assert_eq!(log_alarms.len(), 1);
    assert!(stdout_alarms[0].get("deep_probe").is_none());
    assert!(stdout_alarms[0].get("deep_probe_error").is_none());
}
