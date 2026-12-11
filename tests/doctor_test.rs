use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use hurld::doctor::{
    CheckStatus, DOCTOR_SCHEMA, DoctorCheck, DoctorOptions, DoctorProbeEnv, evaluate_doctor,
    run_doctor_with_env,
};
use tempfile::tempdir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

#[test]
fn doctor_json_and_output_json_emit_valid_schema_without_ansi() {
    let dir = tempdir().unwrap();
    let rules_path = dir.path().join("rules.toml");
    fs::write(&rules_path, "[defaults]\n").unwrap();
    let state_dir = dir.path().join("state");

    for args in [
        &[
            "doctor",
            "--json",
            "--rules",
            rules_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ][..],
        &[
            "doctor",
            "--output",
            "json",
            "--rules",
            rules_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ][..],
    ] {
        let out = Command::new(hurld_bin())
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .expect("run hurld doctor json");

        let code = out.status.code().expect("exit code");
        assert!(code == 0 || code == 4, "unexpected exit code {code}");

        let stdout = String::from_utf8(out.stdout).expect("valid utf8 stdout");
        assert!(
            !stdout.contains("\x1b["),
            "unexpected ANSI escape in stdout"
        );
        assert_eq!(stdout.lines().count(), 1, "expected single-line JSON");

        let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid JSON");
        assert_eq!(v["schema"], DOCTOR_SCHEMA);
        assert!(v["ok"].is_boolean());
        assert!(v["required_failed"].is_u64());
        assert!(v["optional_warned"].is_u64());
        assert_eq!(v["exit_code"].as_u64().unwrap(), code as u64);

        let checks = v["checks"].as_array().expect("checks array");
        let by_id: HashMap<&str, &serde_json::Value> = checks
            .iter()
            .map(|c| (c["id"].as_str().unwrap(), c))
            .collect();

        for req_id in ["btf", "yeet", "rules", "state_dir"] {
            let c = by_id
                .get(req_id)
                .unwrap_or_else(|| panic!("missing {req_id}"));
            assert_eq!(c["required"], true, "{req_id} must be required");
        }
        for opt_id in ["yeetd", "clang", "bpftool"] {
            let c = by_id
                .get(opt_id)
                .unwrap_or_else(|| panic!("missing {opt_id}"));
            assert_eq!(c["required"], false, "{opt_id} must be optional");
        }
        assert_eq!(by_id["rules"]["status"], "ok");
        assert_eq!(by_id["state_dir"]["status"], "ok");
    }

    // Zero side effects: state_dir was never created.
    assert!(!state_dir.exists());
}

#[test]
fn doctor_invalid_rules_toml_fails_with_exit_4() {
    let dir = tempdir().unwrap();
    let bad_rules = dir.path().join("bad-rules.toml");
    fs::write(&bad_rules, "not valid = [ toml").unwrap();
    let state_dir = dir.path().join("state");

    let out = Command::new(hurld_bin())
        .args([
            "doctor",
            "--json",
            "--rules",
            bad_rules.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run hurld doctor with invalid rules");

    assert_eq!(out.status.code(), Some(4));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["exit_code"], 4);
    assert!(v["required_failed"].as_u64().unwrap() >= 1);

    let rules_check = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "rules")
        .unwrap();
    assert_eq!(rules_check["status"], "fail");
    assert_eq!(rules_check["required"], true);
    assert!(rules_check["fix"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn doctor_writes_zero_files_under_readonly_home_and_checks_state_dir_ancestor() {
    let dir = tempdir().unwrap();
    let ro_home = dir.path().join("ro-home");
    let ro_cache = dir.path().join("ro-cache");
    let work_cwd = dir.path().join("cwd");
    fs::create_dir_all(&ro_home).unwrap();
    fs::create_dir_all(&ro_cache).unwrap();
    fs::create_dir_all(&work_cwd).unwrap();
    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o555)).unwrap();

    // Default state_dir resolves under ro_home/.local/state/hurld -> fails without writing.
    let out = Command::new(hurld_bin())
        .args(["doctor", "--json"])
        .current_dir(&work_cwd)
        .env("HOME", &ro_home)
        .env("XDG_CACHE_HOME", &ro_cache)
        .env("XDG_STATE_HOME", &ro_cache)
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld doctor under 0555 HOME");

    assert_eq!(out.status.code(), Some(4));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let state_check = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "state_dir")
        .unwrap();
    assert_eq!(state_check["status"], "fail");

    // Table mode under 0555 HOME also writes nothing and emits no ANSI.
    let table_out = Command::new(hurld_bin())
        .arg("doctor")
        .current_dir(&work_cwd)
        .env("HOME", &ro_home)
        .env("XDG_CACHE_HOME", &ro_cache)
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld doctor table under 0555 HOME");
    assert_eq!(table_out.status.code(), Some(4));
    let table_str = String::from_utf8(table_out.stdout).unwrap();
    assert!(!table_str.contains("\x1b["));
    assert!(table_str.contains("Summary:"));

    assert_eq!(fs::read_dir(&ro_home).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&ro_cache).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&work_cwd).unwrap().count(), 0);

    // Restore permissions for tempdir cleanup.
    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn doctor_unit_matrix_healthy_optional_warn_and_required_fail() {
    let dir = tempdir().unwrap();
    let btf = dir.path().join("vmlinux");
    fs::write(&btf, b"btf").unwrap();

    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    for tool in ["yeet", "yeetd", "clang", "bpftool"] {
        let p = bin_dir.join(tool);
        fs::write(&p, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let rules = dir.path().join("rules.toml");
    fs::write(&rules, "[defaults]\n").unwrap();
    let state_dir = dir.path().join("state/hurld");

    let env = DoctorProbeEnv {
        btf_path: btf.clone(),
        path_dirs: vec![bin_dir.clone()],
        yeetd_sockets: vec![],
    };
    let opts = DoctorOptions {
        rules: Some(rules.clone()),
        yeet_bin: PathBuf::from("yeet"),
        state_dir: Some(state_dir.clone()),
    };

    // 1. Healthy: all 7 checks OK -> exit 0.
    let healthy = run_doctor_with_env(&opts, &env, None);
    assert!(healthy.ok);
    assert_eq!(healthy.exit_code, 0);
    assert_eq!(healthy.required_failed, 0);
    assert_eq!(healthy.optional_warned, 0);
    assert!(!state_dir.exists());

    // 2. Optional-warn only: remove optional tools -> exit 0, optional_warned == 3.
    for tool in ["yeetd", "clang", "bpftool"] {
        fs::remove_file(bin_dir.join(tool)).unwrap();
    }
    let opt_warn = run_doctor_with_env(&opts, &env, None);
    assert!(opt_warn.ok);
    assert_eq!(opt_warn.exit_code, 0);
    assert_eq!(opt_warn.required_failed, 0);
    assert_eq!(opt_warn.optional_warned, 3);

    // 3. Required-fail: missing BTF -> exit 4, required_failed == 1.
    fs::remove_file(&btf).unwrap();
    let req_fail = run_doctor_with_env(&opts, &env, None);
    assert!(!req_fail.ok);
    assert_eq!(req_fail.exit_code, 4);
    assert_eq!(req_fail.required_failed, 1);

    // Direct evaluate_doctor normalization check.
    let normalized = evaluate_doctor(vec![DoctorCheck {
        id: "btf".into(),
        required: true,
        status: CheckStatus::Warn,
        detail: "missing".into(),
        fix: Some("fix".into()),
    }]);
    assert_eq!(normalized.checks[0].status, CheckStatus::Fail);
    assert_eq!(normalized.exit_code, 4);
}
