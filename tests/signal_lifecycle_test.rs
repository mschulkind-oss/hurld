use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

fn write_rules(dir: &Path) -> PathBuf {
    let rules_path = dir.join("rules.toml");
    let alarms_path = dir.join("alarms.ndjson");
    fs::write(
        &rules_path,
        format!(
            "[defaults]\ncooldown_sec = 0.0\nalarms_log = \"{}\"\n\n[[rules]]\nid = \"wlock\"\nmetric = \"btrfs_wlock_per_s\"\nscope = \"per_comm\"\nthreshold = 1.0\nconsecutive = 3\nseverity = \"major\"\n\n[[routes]]\nname = \"default\"\nactions = [\"log\"]\n",
            alarms_path.display()
        ),
    )
    .unwrap();
    rules_path
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&p, perms).unwrap();
    p
}

fn send_signal(pid: u32, sig: &str) {
    let st = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(st.success(), "kill {sig} {pid} failed");
}

fn pid_alive(pid: i32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists()
            && fs::read_to_string(path)
                .map(|s| !s.is_empty())
                .unwrap_or(false)
        {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {}", path.display());
}

fn wait_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("child did not exit within {:?}", timeout);
}

#[test]
fn sigterm_reaps_child_process_group_and_flushes_sink() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let grandchild_pid_file = td.path().join("grandchild.pid");
    let mock_yeet = write_exec_script(
        td.path(),
        "mock-yeet.sh",
        &format!(
            "sleep 60 &\necho $! > \"{}\"\nprintf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[]}}\\n'\nwait",
            grandchild_pid_file.display()
        ),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_file(&grandchild_pid_file, Duration::from_secs(5));
    wait_for_file(&metrics, Duration::from_secs(5));
    let gpid: i32 = fs::read_to_string(&grandchild_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(4));
    assert_eq!(st.code(), Some(0));
    thread::sleep(Duration::from_millis(100));
    assert!(!pid_alive(gpid), "grandchild {gpid} should be reaped");
    assert!(fs::read_to_string(&metrics).unwrap().contains("hurld/v1"));
}

#[test]
fn sigkill_escalates_when_child_ignores_sigterm() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let ready = td.path().join("ready");
    let mock_yeet = write_exec_script(
        td.path(),
        "stubborn-yeet.sh",
        &format!(
            "trap '' TERM\nprintf 'ready\\n' > \"{}\"\nwhile true; do sleep 1; done",
            ready.display()
        ),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_file(&ready, Duration::from_secs(5));
    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(8));
    assert_eq!(st.code(), Some(0));
}

#[test]
fn second_sigterm_escalates_to_sigkill_immediately() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let ready = td.path().join("ready");
    let mock_yeet = write_exec_script(
        td.path(),
        "stubborn-yeet.sh",
        &format!(
            "trap '' TERM\nprintf 'ready\\n' > \"{}\"\nwhile true; do sleep 1; done",
            ready.display()
        ),
    );

    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    wait_for_file(&ready, Duration::from_secs(5));
    send_signal(child.id(), "-TERM");
    thread::sleep(Duration::from_millis(100));
    send_signal(child.id(), "-TERM");
    let st = wait_exit(&mut child, Duration::from_secs(2));
    assert_eq!(st.code(), Some(0));
}

#[test]
fn unexpected_yeet_exit_flushes_and_returns_one() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let metrics = td.path().join("metrics.ndjson");
    let mock_yeet = write_exec_script(
        td.path(),
        "crash-yeet.sh",
        "printf '{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[]}\\n'\nexit 7",
    );

    let out = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(fs::read_to_string(&metrics).unwrap().contains("hurld/v1"));
}

#[test]
fn watch_follow_exits_cleanly_on_sigterm_while_waiting_and_tailing() {
    let td = TempDir::new().unwrap();
    let rules = write_rules(td.path());
    let missing_metrics = td.path().join("missing.ndjson");

    let mut waiting_child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&missing_metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    send_signal(waiting_child.id(), "-TERM");
    assert_eq!(
        wait_exit(&mut waiting_child, Duration::from_secs(2)).code(),
        Some(0)
    );

    let metrics = td.path().join("metrics.ndjson");
    fs::write(&metrics, "").unwrap();
    let mut tailing_child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    send_signal(tailing_child.id(), "-INT");
    assert_eq!(
        wait_exit(&mut tailing_child, Duration::from_secs(2)).code(),
        Some(0)
    );
}
