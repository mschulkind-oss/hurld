use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use chrono::Utc;
use tempfile::tempdir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

#[test]
fn help_and_schema_are_self_teaching_and_clean() {
    let help = Command::new(hurld_bin())
        .arg("--help")
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld --help");
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("Examples:"));
    assert!(stdout.contains("hurld docs"));
    assert!(!stdout.contains("__schema"));
    assert!(!stdout.contains("\x1b["));

    let examples_section = stdout.split("Examples:").nth(1).unwrap_or("");
    let example_cmds = examples_section
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| line.trim_start().starts_with("hurld "))
        .count();
    assert!(
        example_cmds >= 3,
        "expected at least 3 runnable examples, got {example_cmds}"
    );

    let schema = Command::new(hurld_bin())
        .arg("__schema")
        .output()
        .expect("run hurld __schema");
    assert!(schema.status.success());
    let v: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
    assert_eq!(v["schemaVersion"], 1);
    assert_eq!(v["name"], "hurld");
    assert!(v["version"].as_str().is_some_and(|s| !s.is_empty()));
    let cmds = v["commands"].as_array().expect("commands array");
    assert!(!cmds.is_empty());
    assert!(
        !cmds.iter().any(|c| c["name"].as_str() == Some("__schema")),
        "__schema must not advertise itself in commands"
    );
}

#[test]
fn docs_index_reference_json_and_conflicts() {
    let index = Command::new(hurld_bin())
        .arg("docs")
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld docs");
    assert!(index.status.success());
    let idx_out = String::from_utf8(index.stdout).unwrap();
    for group in ["Operate:", "Inspect:", "Learn more:"] {
        assert!(idx_out.contains(group), "missing group {group}");
    }
    for cmd in ["run", "watch", "sink", "summary", "docs"] {
        assert!(idx_out.contains(cmd), "missing command {cmd}");
    }
    assert!(!idx_out.contains("__schema"));
    assert!(!idx_out.contains("\x1b["));

    let reference = Command::new(hurld_bin())
        .args(["docs", "--reference"])
        .output()
        .expect("run hurld docs --reference");
    assert!(reference.status.success());
    let ref_out = String::from_utf8(reference.stdout).unwrap();
    assert!(ref_out.contains("--window-min"));
    assert!(ref_out.contains("default:"));
    assert!(ref_out.contains("Examples:"));

    for args in [&["docs", "--output", "json"][..], &["docs", "--json"][..]] {
        let json_out = Command::new(hurld_bin())
            .args(args)
            .output()
            .expect("run hurld docs json");
        assert!(json_out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
        assert_eq!(v["name"], "hurld");
        assert!(v["commands"].as_array().is_some_and(|a| a.len() >= 5));
    }

    for conflict_args in [
        &["docs", "--reference", "--json"][..],
        &["docs", "--reference", "--output", "json"][..],
    ] {
        let out = Command::new(hurld_bin())
            .args(conflict_args)
            .output()
            .expect("run conflicting docs args");
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn discovery_commands_write_zero_files_under_readonly_home() {
    let dir = tempdir().unwrap();
    let ro_home = dir.path().join("ro-home");
    let ro_cache = dir.path().join("ro-cache");
    fs::create_dir_all(&ro_home).unwrap();
    fs::create_dir_all(&ro_cache).unwrap();
    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o555)).unwrap();

    for args in [
        &["--help"][..],
        &["docs"][..],
        &["docs", "--reference"][..],
        &["docs", "--output", "json"][..],
        &["__schema"][..],
    ] {
        let out = Command::new(hurld_bin())
            .args(args)
            .env("HOME", &ro_home)
            .env("XDG_CACHE_HOME", &ro_cache)
            .output()
            .expect("run discovery command under 0555 HOME");
        assert!(out.status.success(), "failed for {args:?}");
    }

    assert_eq!(fs::read_dir(&ro_home).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&ro_cache).unwrap().count(), 0);

    // Restore permissions so tempdir cleanup succeeds cleanly.
    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn summary_json_populated_redacted_empty_and_invalid_window() {
    let dir = tempdir().unwrap();
    let metrics_path = dir.path().join("metrics.ndjson");
    let now_ts = Utc::now().to_rfc3339();
    let sample = serde_json::json!({
        "schema": "hurld/v1",
        "ts": now_ts,
        "interval_ms": 10000,
        "hotspots": [
            {
                "cgroup_id": "111",
                "comm": "git",
                "unlink": 100,
                "rename": 10,
                "exec": 5,
                "btrfs_wlock": 200,
                "stalls_50ms": 1,
                "max_stall_ms": 80
            },
            {
                "cgroup_id": "111",
                "comm": "secret-app",
                "unlink": 50
            }
        ]
    });
    fs::write(&metrics_path, format!("{sample}\n")).unwrap();

    let host_out = Command::new(hurld_bin())
        .args([
            "summary",
            "--input",
            metrics_path.to_str().unwrap(),
            "--window-min",
            "60",
            "--json",
        ])
        .output()
        .expect("run hurld summary --json");
    assert!(host_out.status.success());
    let host_json: serde_json::Value = serde_json::from_slice(&host_out.stdout).unwrap();
    assert_eq!(host_json["schema"], "hurld-summary/v1");
    assert_eq!(host_json["mode"], "host");
    assert_eq!(host_json["samples"], 1);
    assert_eq!(host_json["rows"].as_array().unwrap().len(), 2);

    let redacted_out = Command::new(hurld_bin())
        .args([
            "summary",
            "--input",
            metrics_path.to_str().unwrap(),
            "--window-min",
            "60",
            "--mode",
            "redacted-tillr",
            "--output",
            "json",
        ])
        .output()
        .expect("run hurld summary --mode redacted-tillr --output json");
    assert!(redacted_out.status.success());
    let redacted_json: serde_json::Value = serde_json::from_slice(&redacted_out.stdout).unwrap();
    assert_eq!(redacted_json["schema"], "hurld-summary/v1");
    assert_eq!(redacted_json["mode"], "redacted-tillr");
    let rows = redacted_json["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["comm"], "git");

    let missing_path = dir.path().join("missing.ndjson");
    let empty_out = Command::new(hurld_bin())
        .args([
            "summary",
            "--input",
            missing_path.to_str().unwrap(),
            "--window-min",
            "5",
            "--json",
        ])
        .output()
        .expect("run hurld summary --json on empty window");
    assert!(empty_out.status.success());
    let empty_json: serde_json::Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_json["schema"], "hurld-summary/v1");
    assert_eq!(empty_json["samples"], 0);
    assert_eq!(empty_json["rows"].as_array().unwrap().len(), 0);

    for bad_window in ["0", "-5"] {
        let bad = Command::new(hurld_bin())
            .args(["summary", "--window-min", bad_window])
            .output()
            .expect("run hurld summary with invalid window");
        assert_eq!(bad.status.code(), Some(2));
    }
}
