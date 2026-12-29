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

fn wait_for_sigterm_handler(pid: u32, timeout: Duration) {
    let status_path = format!("/proc/{pid}/status");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(status) = fs::read_to_string(&status_path)
            && let Some(line) = status.lines().find(|l| l.starts_with("SigCgt:"))
            && let Some(hex) = line.split_whitespace().nth(1)
            && let Ok(mask) = u64::from_str_radix(hex, 16)
            && (mask & (1 << 14)) != 0
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for pid {pid} to install SIGTERM handler");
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
    wait_for_sigterm_handler(waiting_child.id(), Duration::from_secs(2));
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
    wait_for_sigterm_handler(tailing_child.id(), Duration::from_secs(2));
    send_signal(tailing_child.id(), "-INT");
    assert_eq!(
        wait_exit(&mut tailing_child, Duration::from_secs(2)).code(),
        Some(0)
    );
}

fn wait_for_lines(path: &Path, count: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(path)
            && content.lines().count() >= count
        {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {count} lines in {}", path.display());
}

fn wait_for_file_contains(path: &Path, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(path)
            && let Some(idx) = content.find(needle)
            && content[idx + needle.len()..].contains('\n')
        {
            return content;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let actual = fs::read_to_string(path).unwrap_or_default();
    panic!(
        "timed out waiting for {:?} in {}; got:\n{}",
        needle,
        path.display(),
        actual
    );
}

fn write_rules_to(rules_path: &Path, alarms_path: &Path, threshold: f64) {
    fs::write(
        rules_path,
        format!(
            "[defaults]\ncooldown_sec = 0.0\nalarms_log = \"{}\"\n\n[[rules]]\nid = \"wlock\"\nmetric = \"btrfs_wlock_per_s\"\nscope = \"per_comm\"\nthreshold = {threshold}\nconsecutive = 3\nseverity = \"major\"\n\n[[routes]]\nname = \"default\"\nactions = [\"log\"]\n",
            alarms_path.display()
        ),
    )
    .unwrap();
}

#[test]
fn sighup_reloads_valid_rules_and_preserves_streak() {
    let td = TempDir::new().unwrap();
    let rules = td.path().join("rules.toml");
    let alarms_a = td.path().join("alarms_a.ndjson");
    let alarms_b = td.path().join("alarms_b.ndjson");
    write_rules_to(&rules, &alarms_a, 1.0);

    let metrics = td.path().join("metrics.ndjson");
    let proceed_flag = td.path().join("proceed.flag");
    let stderr_path = td.path().join("hurld.stderr");

    let mock_yeet = write_exec_script(
        td.path(),
        "mock-yeet-hup.sh",
        &format!(
            "printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:10Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             while [ ! -f \"{}\" ]; do sleep 0.02; done\n\
             printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:20Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             sleep 60",
            proceed_flag.display()
        ),
    );

    let stderr_file = fs::File::create(&stderr_path).unwrap();
    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap();

    wait_for_lines(&metrics, 2, Duration::from_secs(3));

    write_rules_to(&rules, &alarms_b, 5000.0);
    send_signal(child.id(), "-HUP");
    let stderr = wait_for_file_contains(
        &stderr_path,
        "hurld: reloaded rules from",
        Duration::from_secs(2),
    );
    assert!(
        stderr.contains("retained_streaks=1"),
        "expected retained_streaks=1 in stderr: {stderr}"
    );

    fs::write(&proceed_flag, "go").unwrap();
    wait_for_file(&alarms_b, Duration::from_secs(2));
    assert!(!alarms_a.exists());

    send_signal(child.id(), "-TERM");
    assert_eq!(
        wait_exit(&mut child, Duration::from_secs(3)).code(),
        Some(0)
    );
}

#[test]
fn sighup_invalid_toml_keeps_previous_rules() {
    let td = TempDir::new().unwrap();
    let rules = td.path().join("rules.toml");
    let alarms_a = td.path().join("alarms_a.ndjson");
    write_rules_to(&rules, &alarms_a, 1.0);

    let metrics = td.path().join("metrics.ndjson");
    let proceed_flag = td.path().join("proceed.flag");
    let stderr_path = td.path().join("hurld.stderr");

    let mock_yeet = write_exec_script(
        td.path(),
        "mock-yeet-hup-invalid.sh",
        &format!(
            "printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:10Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             while [ ! -f \"{}\" ]; do sleep 0.02; done\n\
             printf '{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:20Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}\\n'\n\
             sleep 60",
            proceed_flag.display()
        ),
    );

    let stderr_file = fs::File::create(&stderr_path).unwrap();
    let mut child = Command::new(hurld_bin())
        .args(["run", "--yeet-bin"])
        .arg(&mock_yeet)
        .args(["--output"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap();

    wait_for_lines(&metrics, 2, Duration::from_secs(3));

    fs::write(&rules, "this is not valid toml [[[").unwrap();
    send_signal(child.id(), "-HUP");
    let stderr = wait_for_file_contains(
        &stderr_path,
        "keeping previous rules",
        Duration::from_secs(2),
    );
    assert!(
        stderr.contains("hurld: SIGHUP reload failed for"),
        "expected SIGHUP reload failed prefix in stderr: {stderr}"
    );

    fs::write(&proceed_flag, "go").unwrap();
    wait_for_file(&alarms_a, Duration::from_secs(2));

    send_signal(child.id(), "-TERM");
    assert_eq!(
        wait_exit(&mut child, Duration::from_secs(3)).code(),
        Some(0)
    );
}

#[test]
fn sighup_reloads_watch_follow_and_updates_alarms_log() {
    use std::io::Write;

    let td = TempDir::new().unwrap();
    let rules = td.path().join("rules.toml");
    let alarms_a = td.path().join("alarms_a.ndjson");
    let alarms_b = td.path().join("alarms_b.ndjson");
    fs::write(
        &rules,
        format!(
            "[defaults]\ncooldown_sec = 0.0\nalarms_log = \"{}\"\n\n[[rules]]\nid = \"warmup\"\nmetric = \"max_stall_ms\"\nscope = \"per_comm\"\nthreshold = 1.0\nconsecutive = 1\nseverity = \"minor\"\n\n[[rules]]\nid = \"wlock\"\nmetric = \"btrfs_wlock_per_s\"\nscope = \"per_comm\"\nthreshold = 1.0\nconsecutive = 3\nseverity = \"major\"\n\n[[routes]]\nname = \"default\"\nactions = [\"log\"]\n",
            alarms_a.display()
        ),
    )
    .unwrap();

    let metrics = td.path().join("metrics.ndjson");
    fs::write(&metrics, "").unwrap();
    let stderr_path = td.path().join("watch.stderr");
    let stderr_file = fs::File::create(&stderr_path).unwrap();

    let mut child = Command::new(hurld_bin())
        .args(["watch", "--follow", "--input"])
        .arg(&metrics)
        .args(["--rules"])
        .arg(&rules)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if fs::read_to_string(&alarms_a)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            break;
        }
        let mut f = fs::OpenOptions::new().append(true).open(&metrics).unwrap();
        writeln!(
            f,
            "{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T03:59:50Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"warmup\",\"max_stall_ms\":100}}]}}"
        )
        .unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    wait_for_lines(&alarms_a, 1, Duration::from_secs(2));
    let baseline_alarms = fs::read_to_string(&alarms_a).unwrap().lines().count();

    {
        let mut f = fs::OpenOptions::new().append(true).open(&metrics).unwrap();
        writeln!(
            f,
            "{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}"
        )
        .unwrap();
        writeln!(
            f,
            "{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:10Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000,\"max_stall_ms\":100}}]}}"
        )
        .unwrap();
    }
    wait_for_lines(&alarms_a, baseline_alarms + 1, Duration::from_secs(2));

    write_rules_to(&rules, &alarms_b, 5000.0);
    send_signal(child.id(), "-HUP");
    wait_for_file_contains(
        &stderr_path,
        "hurld: reloaded rules from",
        Duration::from_secs(2),
    );

    {
        let mut f = fs::OpenOptions::new().append(true).open(&metrics).unwrap();
        writeln!(
            f,
            "{{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:20Z\",\"interval_ms\":10000,\"hotspots\":[{{\"cgroup_id\":\"111\",\"comm\":\"worker\",\"btrfs_wlock\":200000}}]}}"
        )
        .unwrap();
    }
    wait_for_file(&alarms_b, Duration::from_secs(2));

    send_signal(child.id(), "-TERM");
    assert_eq!(
        wait_exit(&mut child, Duration::from_secs(2)).code(),
        Some(0)
    );
}
