use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use tempfile::tempdir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

fn assert_strict_decision_envelope(v: &serde_json::Value) {
    let obj = v.as_object().expect("DecisionEnvelope must be JSON object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "schema_version",
        "decision",
        "layer",
        "why",
        "actor",
        "agent_next",
        "human_next",
        "standing",
        "side_effects",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected, "DecisionEnvelope keys must match strictly");
    assert_eq!(v["schema_version"], 1);
    assert!(v["why"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(v["agent_next"].is_array());
    assert!(v["human_next"].is_array());
    assert!(v["standing"].is_string());
    assert!(v["side_effects"].is_string());
}

#[test]
fn explain_local_subcommands_allow_with_strict_envelope_and_no_side_effects() {
    let dir = tempdir().unwrap();
    let ro_home = dir.path().join("ro-home");
    let ro_cache = dir.path().join("ro-cache");
    fs::create_dir_all(&ro_home).unwrap();
    fs::create_dir_all(&ro_cache).unwrap();
    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o555)).unwrap();

    for sub in ["summary", "docs", "doctor", "explain", "sink"] {
        let out = Command::new(hurld_bin())
            .args(["explain", "--json", "--", sub])
            .env("HOME", &ro_home)
            .env("XDG_CACHE_HOME", &ro_cache)
            .env("NO_COLOR", "1")
            .output()
            .expect("run hurld explain");
        assert_eq!(out.status.code(), Some(0), "expected exit 0 for {sub}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains("\x1b["), "unexpected ANSI in {sub}");
        assert_eq!(stdout.lines().count(), 1, "expected single-line JSON");
        let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_strict_decision_envelope(&v);
        assert_eq!(v["decision"], "allow");
        assert_eq!(v["layer"], "precondition");
        assert_eq!(v["actor"], "agent");
        assert_eq!(v["standing"], "active");
        assert_eq!(v["side_effects"], "none");
    }

    assert_eq!(fs::read_dir(&ro_home).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&ro_cache).unwrap().count(), 0);

    fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn explain_watch_checks_rules_without_executing() {
    let dir = tempdir().unwrap();
    let rules = dir.path().join("rules.toml");
    fs::write(&rules, "[defaults]\n").unwrap();

    let ok = Command::new(hurld_bin())
        .args([
            "explain",
            "--json",
            "--",
            "watch",
            "--rules",
            rules.to_str().unwrap(),
        ])
        .output()
        .expect("run hurld explain watch valid");
    assert_eq!(ok.status.code(), Some(0));
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_strict_decision_envelope(&ok_json);
    assert_eq!(ok_json["decision"], "allow");
    assert_eq!(ok_json["layer"], "precondition");
    assert_eq!(ok_json["actor"], "agent");

    let missing = Command::new(hurld_bin())
        .args([
            "explain",
            "--json",
            "--",
            "watch",
            "--rules",
            "/nonexistent/hurld-rules.toml",
        ])
        .output()
        .expect("run hurld explain watch missing rules");
    assert_eq!(missing.status.code(), Some(4));
    let missing_json: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_strict_decision_envelope(&missing_json);
    assert_eq!(missing_json["decision"], "blocked");
    assert_eq!(missing_json["layer"], "precondition");
    assert_eq!(missing_json["actor"], "agent");
    assert_eq!(missing_json["standing"], "missing");
    assert_eq!(
        missing_json["agent_next"],
        serde_json::json!(["hurld doctor --json"])
    );
}

#[test]
fn explain_run_and_unknown_subcommand_emit_strict_envelopes() {
    let run_out = Command::new(hurld_bin())
        .args([
            "explain",
            "--json",
            "--",
            "run",
            "--rules",
            "/nonexistent/hurld-rules.toml",
        ])
        .output()
        .expect("run hurld explain run");
    assert_eq!(run_out.status.code(), Some(4));
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_strict_decision_envelope(&run_json);
    assert_eq!(run_json["decision"], "blocked");
    assert_eq!(run_json["layer"], "precondition");

    let unknown = Command::new(hurld_bin())
        .args(["explain", "--json", "--", "not-a-command"])
        .output()
        .expect("run hurld explain unknown");
    assert_eq!(unknown.status.code(), Some(4));
    let unknown_json: serde_json::Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_strict_decision_envelope(&unknown_json);
    assert_eq!(unknown_json["decision"], "blocked");
    assert_eq!(unknown_json["actor"], "agent");
    assert_eq!(
        unknown_json["agent_next"],
        serde_json::json!(["hurld docs --output json"])
    );
}

#[test]
fn explain_human_mode_prints_decision_and_next_steps() {
    let out = Command::new(hurld_bin())
        .args(["explain", "--", "summary"])
        .env("NO_COLOR", "1")
        .output()
        .expect("run hurld explain human");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("\x1b["));
    assert!(stdout.contains("Decision: allow (precondition)"));
    assert!(stdout.contains("hurld summary"));
}

#[test]
fn goldfish_manifest_has_expected_discovery_and_probes() {
    let raw = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/goldfish.json"))
        .expect("read goldfish.json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid goldfish.json");
    assert_eq!(v["discovery_args"], serde_json::json!(["__schema"]));
    let probes = v["probes"].as_array().expect("probes array");
    assert!(
        probes
            .iter()
            .any(|p| p["name"] == "explain-summary-allow" && p["expect_decision"] == "allow")
    );
    assert!(probes.iter().any(|p| {
        p["name"] == "explain-watch-missing-rules"
            && p["expect_decision"] == "blocked"
            && p["allow_non_zero_exit"] == true
    }));
}
