use std::collections::HashMap;
use std::fs;
use std::path::Path;

use tempfile::TempDir;

use hurld::schema::{
    AlarmDetails, AlarmEvent, DefaultsConfig, DiskSample, Hotspot, PerfRecord, RouteConfig,
    RuleConfig, RulesConfig, SCHEMA_ALARM, SCHEMA_PERF,
};
use hurld::watchdog::{
    DeepProbeRunner, TriggeredAlarm, WatchdogEngine, dispatch_alarm_with, dispatch_triggered_alarm,
    load_rules, scrub_deep_probe_redaction,
};

fn make_record(ts: &str, hotspots: Vec<Hotspot>) -> PerfRecord {
    PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: ts.to_string(),
        interval_ms: 10_000,
        totals: None,
        hotspots,
        disks: Vec::new(),
    }
}

fn make_disk_record(ts: &str, disks: Vec<DiskSample>) -> PerfRecord {
    PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: ts.to_string(),
        interval_ms: 10_000,
        totals: None,
        hotspots: Vec::new(),
        disks,
    }
}

fn make_disk_sample(mount: &str, total_gib: f64, used_gib: f64) -> DiskSample {
    const GIB: f64 = 1_073_741_824.0;
    let total_bytes = (total_gib * GIB).round() as u64;
    let used_bytes = (used_gib * GIB).round() as u64;
    let avail_bytes = total_bytes.saturating_sub(used_bytes);
    let free_pct = if total_bytes == 0 {
        0.0
    } else {
        ((avail_bytes as f64 / total_bytes as f64) * 10_000.0).round() / 100.0
    };
    DiskSample {
        mount: mount.to_string(),
        total_bytes,
        avail_bytes,
        used_bytes,
        free_pct,
    }
}

fn test_cfg() -> RulesConfig {
    RulesConfig {
        defaults: DefaultsConfig {
            cooldown_sec: 600.0,
            alarms_log: String::new(),
            ..Default::default()
        },
        rules: vec![
            RuleConfig {
                id: "wlock-storm".to_string(),
                description: "Write lock storm".to_string(),
                metric: "btrfs_wlock_per_s".to_string(),
                scope: "per_comm".to_string(),
                group_scope: None,
                threshold: 10_000.0,
                consecutive: 2,
                severity: "major".to_string(),
                cooldown_sec: None,
                comms: Vec::new(),
                exclude_comms: Vec::new(),
                route_owner: None,
                deep_probe: false,
                deep_probe_duration_ms: None,
                comparator: None,
                mounts: Vec::new(),
                growth_window_sec: None,
            },
            RuleConfig {
                id: "container-budget".to_string(),
                description: "Aggregate container budget".to_string(),
                metric: "btrfs_wlock_per_s".to_string(),
                scope: "comm_group".to_string(),
                group_scope: None,
                threshold: 15_000.0,
                consecutive: 2,
                severity: "major".to_string(),
                cooldown_sec: None,
                comms: vec!["git".to_string(), "worker".to_string()],
                exclude_comms: Vec::new(),
                route_owner: Some("containers".to_string()),
                deep_probe: false,
                deep_probe_duration_ms: None,
                comparator: None,
                mounts: Vec::new(),
                growth_window_sec: None,
            },
        ],
        routes: vec![
            RouteConfig {
                name: "containers".to_string(),
                comm_prefixes: vec!["worker".to_string(), "git".to_string()],
                cgroup_prefixes: vec!["container-".to_string()],
                redact_cgroups: true,
                actions: vec!["log".to_string(), "exec".to_string()],
                exec_command: Some(vec!["/usr/local/bin/handle-alarm".to_string()]),
            },
            RouteConfig {
                name: "default".to_string(),
                comm_prefixes: Vec::new(),
                cgroup_prefixes: Vec::new(),
                redact_cgroups: false,
                actions: vec!["log".to_string()],
                exec_command: None,
            },
        ],
    }
}

#[test]
fn sustained_window_cooldown_and_redaction() {
    let cg = HashMap::from([("111".to_string(), "container-project-private".to_string())]);
    let mut eng = WatchdogEngine::new(test_cfg(), cg);
    let hot = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "worker".to_string(),
        btrfs_wlock: 200_000,
        ..Default::default()
    }];

    // 1st sample: below consecutive=2 -> no alarm
    assert!(
        eng.process_record(&make_record("2026-12-10T04:00:00Z", hot.clone()))
            .is_empty()
    );

    // 2nd consecutive sample -> fires both per_comm and comm_group, redacted to ws-1
    let alarms = eng.process_record(&make_record("2026-12-10T04:00:10Z", hot.clone()));
    assert_eq!(alarms.len(), 2);
    let by_id: HashMap<&str, &AlarmEvent> =
        alarms.iter().map(|a| (a.rule_id.as_str(), a)).collect();

    assert_eq!(by_id["wlock-storm"].scope, "ws-1");
    assert!(by_id["wlock-storm"].redacted);
    assert!(
        !serde_json::to_string(&alarms)
            .unwrap()
            .contains("project-private")
    );
    assert_eq!(by_id["container-budget"].scope, "group");

    // 3rd sample within 600s cooldown -> suppressed
    assert!(
        eng.process_record(&make_record("2026-12-10T04:00:20Z", hot.clone()))
            .is_empty()
    );

    // Sample after cooldown expires -> fires again
    let again = eng.process_record(&make_record("2026-12-10T04:15:00Z", hot));
    assert_eq!(again.len(), 2);
}

#[test]
fn dispatch_log_and_exec() {
    let mut calls: Vec<(Vec<String>, Option<String>)> = Vec::new();
    let alarm = AlarmEvent {
        schema: SCHEMA_ALARM.to_string(),
        ts: "2026-12-10T04:00:10Z".to_string(),
        rule_id: "wlock-storm".to_string(),
        description: String::new(),
        severity: "major".to_string(),
        metric: "btrfs_wlock_per_s".to_string(),
        value: 20_000.0,
        threshold: 10_000.0,
        consecutive: 2,
        scope: "ws-1".to_string(),
        comm: "worker".to_string(),
        route: "containers".to_string(),
        actions: vec!["log".to_string(), "exec".to_string()],
        exec_command: Some(vec!["/usr/local/bin/handle-alarm".to_string()]),
        redacted: true,
        details: AlarmDetails {
            btrfs_wlock: Some(200_000),
            ..Default::default()
        },
        deep_probe: None,
        deep_probe_error: None,
    };

    let td = TempDir::new().unwrap();
    let log_path = td.path().join("alarms.ndjson");
    let taken = dispatch_alarm_with(&alarm, &log_path, |cmd, payload| {
        calls.push((cmd.to_vec(), payload.map(str::to_string)));
    });

    assert_eq!(taken, vec!["log", "exec"]);
    let written: AlarmEvent =
        serde_json::from_str(fs::read_to_string(&log_path).unwrap().trim()).unwrap();
    assert_eq!(written.scope, "ws-1");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, vec!["/usr/local/bin/handle-alarm"]);
    let payload: AlarmEvent = serde_json::from_str(calls[0].1.as_deref().unwrap()).unwrap();
    assert_eq!(payload.rule_id, "wlock-storm");
}

#[test]
fn shipped_rules_toml_is_generic_and_routes_to_default() {
    let raw = fs::read_to_string(Path::new("rules.toml")).expect("rules.toml should be readable");
    assert!(
        !raw.contains("yolo-") && !raw.contains("nix-daemon"),
        "shipped rules.toml should remain generic"
    );

    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "999".to_string(),
        comm: "worker".to_string(),
        max_stall_ms: 600,
        ..Default::default()
    }];
    let alarms = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot));
    let stall_alarm = alarms
        .iter()
        .find(|a| a.rule_id == "dstate-long-stall")
        .expect("dstate-long-stall should fire");
    assert_eq!(stall_alarm.route, "default");
    assert_eq!(stall_alarm.severity, "blocker");
    assert!(!stall_alarm.redacted);
}

#[test]
fn custom_comm_group_rule_routes_to_named_owner() {
    let toml_cfg = r#"
[[rules]]
id = "daemon-dstate-stall"
description = "Daemon stalled in uninterruptible D-state >= 500ms"
metric = "max_stall_ms"
scope = "comm_group"
comms = ["build-daemon", "worker"]
threshold = 500.0
consecutive = 1
severity = "major"
route_owner = "daemons"

[[routes]]
name = "daemons"
comm_prefixes = ["build-daemon", "worker"]
redact_cgroups = false
actions = ["log"]
"#;
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(&cfg_path, toml_cfg).unwrap();
    let cfg = load_rules(&cfg_path).expect("custom rules.toml should load");
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "999".to_string(),
        comm: "build-daemon.work".to_string(),
        max_stall_ms: 600,
        ..Default::default()
    }];
    let alarms = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot));
    let daemon_alarm = alarms
        .iter()
        .find(|a| a.rule_id == "daemon-dstate-stall")
        .expect("daemon-dstate-stall should fire");
    assert_eq!(daemon_alarm.route, "daemons");
    assert_eq!(daemon_alarm.severity, "major");
    assert!(!daemon_alarm.redacted);
}

#[test]
fn comm_group_scope_default_and_custom() {
    let toml_cfg = r#"
[[rules]]
id = "default-group"
metric = "btrfs_wlock_per_s"
scope = "comm_group"
comms = ["worker"]
threshold = 100.0
consecutive = 1
route_owner = "redacted"

[[rules]]
id = "custom-group"
metric = "btrfs_wlock_per_s"
scope = "comm_group"
group_scope = "all-containers"
comms = ["worker"]
threshold = 100.0
consecutive = 1
route_owner = "redacted"

[[rules]]
id = "host-per-comm"
metric = "btrfs_wlock_per_s"
scope = "per_comm"
threshold = 100.0
consecutive = 1
route_owner = "redacted"

[[routes]]
name = "redacted"
redact_cgroups = true
actions = ["log"]
"#;
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(&cfg_path, toml_cfg).unwrap();
    let cfg = load_rules(&cfg_path).expect("rules.toml should parse");

    let cg = HashMap::from([
        ("0".to_string(), "host".to_string()),
        ("1".to_string(), "container-private".to_string()),
    ]);
    let mut eng = WatchdogEngine::new(cfg, cg);
    let hot = vec![
        Hotspot {
            cgroup_id: "0".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 2_000,
            ..Default::default()
        },
        Hotspot {
            cgroup_id: "1".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 2_000,
            ..Default::default()
        },
    ];
    let alarms = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot));
    let by_rule_and_scope: Vec<(&str, &str)> = alarms
        .iter()
        .map(|a| (a.rule_id.as_str(), a.scope.as_str()))
        .collect();

    assert!(by_rule_and_scope.contains(&("default-group", "group")));
    assert!(by_rule_and_scope.contains(&("custom-group", "all-containers")));
    assert!(by_rule_and_scope.contains(&("host-per-comm", "host")));
    assert!(by_rule_and_scope.contains(&("host-per-comm", "ws-1")));
}

#[test]
fn deep_probe_defaults_and_backwards_compat() {
    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    assert_eq!(cfg.defaults.deep_probe_duration_ms, 5000);
    assert_eq!(cfg.defaults.deep_probe_freq, 499);
    assert_eq!(cfg.defaults.deep_probe_top, 10);
    assert_eq!(cfg.defaults.deep_probe_timeout_ms, 15_000);
    assert!(cfg.rules.iter().all(|r| !r.deep_probe));

    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let alarms = eng.process_record(&make_record(
        "2026-12-10T04:00:00Z",
        vec![Hotspot {
            cgroup_id: "999".to_string(),
            comm: "worker".to_string(),
            max_stall_ms: 600,
            ..Default::default()
        }],
    ));
    let json = serde_json::to_value(&alarms[0]).unwrap();
    assert!(json.get("deep_probe").is_none());
    assert!(json.get("deep_probe_error").is_none());
}

#[test]
fn per_comm_and_comm_group_target_selection() {
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 1;
    cfg.rules[0].deep_probe = true;
    cfg.rules[1].consecutive = 1;
    cfg.rules[1].deep_probe = true;
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    // Single cgroup across comm_group -> both per_comm and comm_group target 111
    let triggered = eng.process_record_with_context(&make_record(
        "2026-12-10T04:00:00Z",
        vec![Hotspot {
            cgroup_id: "111".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        }],
    ));
    assert_eq!(triggered.len(), 2);
    assert!(
        triggered
            .iter()
            .all(|t| t.target_cgroup_id.as_deref() == Some("111"))
    );

    // Multiple cgroups in comm_group -> comm_group omits target_cgroup_id
    let triggered2 = eng.process_record_with_context(&make_record(
        "2026-12-10T04:20:00Z",
        vec![
            Hotspot {
                cgroup_id: "111".to_string(),
                comm: "worker".to_string(),
                btrfs_wlock: 100_000,
                ..Default::default()
            },
            Hotspot {
                cgroup_id: "222".to_string(),
                comm: "git".to_string(),
                btrfs_wlock: 100_000,
                ..Default::default()
            },
        ],
    ));
    let group = triggered2
        .iter()
        .find(|t| t.event.rule_id == "container-budget")
        .unwrap();
    assert_eq!(group.target_cgroup_id, None);
}

#[test]
fn redaction_scrubs_target_and_hotspots() {
    let mut report = serde_json::json!({
        "schema": "hurld-deep-probe/v1",
        "redacted": false,
        "target": { "cgroup_path": "/sys/fs/cgroup/container-secret", "cgroup_id": "12345" },
        "total_samples": 10,
        "top_leaves": [{ "symbol": "ext4_sync", "cgroup_id": "12345", "samples": 5 }],
        "top_stacks": [{ "frames": ["ext4_sync"], "cgroup_id": "ws-1", "samples": 5 }]
    });
    scrub_deep_probe_redaction(&mut report);
    assert_eq!(report["redacted"], true);
    let dumped = serde_json::to_string(&report).unwrap();
    assert!(!dumped.contains("container-secret"));
    assert!(!dumped.contains("12345"));
    assert_eq!(report["top_stacks"][0]["cgroup_id"], "ws-1");
}

#[test]
fn single_flight_and_failure_fallback_still_dispatch() {
    use std::sync::{Arc, Mutex};

    let td = TempDir::new().unwrap();
    let log_path = td.path().join("alarms.ndjson");
    let runner = DeepProbeRunner::new(
        Path::new("/nonexistent-yeet-bin").to_path_buf(),
        Path::new("yeet/deep_probe.js").to_path_buf(),
        DefaultsConfig::default(),
    );
    let out_lock = Arc::new(Mutex::new(()));
    let triggered = TriggeredAlarm {
        event: AlarmEvent {
            schema: SCHEMA_ALARM.to_string(),
            ts: "2026-12-10T04:00:00Z".to_string(),
            rule_id: "wlock-storm".to_string(),
            description: String::new(),
            severity: "major".to_string(),
            metric: "btrfs_wlock_per_s".to_string(),
            value: 20_000.0,
            threshold: 10_000.0,
            consecutive: 1,
            scope: "host".to_string(),
            comm: "worker".to_string(),
            route: "default".to_string(),
            actions: vec!["log".to_string()],
            exec_command: None,
            redacted: false,
            details: AlarmDetails::default(),
            deep_probe: None,
            deep_probe_error: None,
        },
        deep_probe: true,
        deep_probe_duration_ms: Some(200),
        target_cgroup_id: Some("111".to_string()),
    };

    let handle = dispatch_triggered_alarm(
        triggered.clone(),
        Some(&runner),
        &log_path,
        &out_lock,
        false,
    );
    if let Some(h) = handle {
        h.join().unwrap();
    }
    let line = fs::read_to_string(&log_path).unwrap();
    let saved: AlarmEvent = serde_json::from_str(line.trim()).unwrap();
    assert!(saved.deep_probe.is_none());
    assert!(saved.deep_probe_error.is_some());
}

#[test]
fn single_flight_skip_timeout_and_hotspot_attachment() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    let td = TempDir::new().unwrap();
    let script_path = td.path().join("deep_probe.js");
    fs::write(&script_path, "// mock\n").unwrap();

    // 1. Slow mock yeet to test single-flight skip and timeout fallback
    let slow_yeet = td.path().join("slow_yeet.sh");
    fs::write(&slow_yeet, "#!/bin/sh\nsleep 3\n").unwrap();
    fs::set_permissions(&slow_yeet, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = DefaultsConfig {
        deep_probe_duration_ms: 100,
        deep_probe_timeout_ms: 100, // clamped to 100 + 2000 = 2100ms
        ..Default::default()
    };

    let slow_runner = DeepProbeRunner::new(slow_yeet, script_path.clone(), cfg);
    let out_lock = Arc::new(Mutex::new(()));
    let log_path = td.path().join("alarms_slow.ndjson");

    let mk_triggered = |rule_id: &str, redacted: bool| TriggeredAlarm {
        event: AlarmEvent {
            schema: SCHEMA_ALARM.to_string(),
            ts: "2026-12-10T04:00:00Z".to_string(),
            rule_id: rule_id.to_string(),
            description: String::new(),
            severity: "major".to_string(),
            metric: "btrfs_wlock_per_s".to_string(),
            value: 20_000.0,
            threshold: 10_000.0,
            consecutive: 1,
            scope: "ws-1".to_string(),
            comm: "worker".to_string(),
            route: "containers".to_string(),
            actions: vec!["log".to_string()],
            exec_command: None,
            redacted,
            details: AlarmDetails::default(),
            deep_probe: None,
            deep_probe_error: None,
        },
        deep_probe: true,
        deep_probe_duration_ms: Some(100),
        target_cgroup_id: Some("111".to_string()),
    };

    let h1 = dispatch_triggered_alarm(
        mk_triggered("first-probe", false),
        Some(&slow_runner),
        &log_path,
        &out_lock,
        false,
    )
    .expect("first probe should spawn");

    // Second alarm while first is in flight -> skipped immediately
    let h2 = dispatch_triggered_alarm(
        mk_triggered("second-skipped", false),
        Some(&slow_runner),
        &log_path,
        &out_lock,
        false,
    );
    assert!(h2.is_none(), "second probe should be skipped");

    h1.join().unwrap();

    let lines: Vec<AlarmEvent> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let skipped = lines
        .iter()
        .find(|a| a.rule_id == "second-skipped")
        .unwrap();
    assert_eq!(
        skipped.deep_probe_error.as_deref(),
        Some("skipped: probe already in flight")
    );
    let timed_out = lines.iter().find(|a| a.rule_id == "first-probe").unwrap();
    assert!(timed_out.deep_probe.is_none());
    assert!(
        timed_out
            .deep_probe_error
            .as_deref()
            .unwrap()
            .starts_with("timeout after ")
    );

    // 2. Successful mock yeet emitting hurld-deep-probe/v1 (plus redaction check)
    let ok_yeet = td.path().join("ok_yeet.sh");
    fs::write(
        &ok_yeet,
        r#"#!/bin/sh
echo '{"schema":"hurld-deep-probe/v1","redacted":false,"target":{"cgroup_path":"/sys/fs/cgroup/secret-box","cgroup_id":"111"},"total_samples":42,"top_leaves":[{"symbol":"ext4_sync","cgroup_id":"111","samples":20}],"top_stacks":[{"frames":["ext4_sync"],"cgroup_id":"ws-1","samples":20}]}'
"#,
    )
    .unwrap();
    fs::set_permissions(&ok_yeet, fs::Permissions::from_mode(0o755)).unwrap();

    let ok_runner = DeepProbeRunner::new(ok_yeet, script_path, DefaultsConfig::default());
    let ok_log = td.path().join("alarms_ok.ndjson");
    let h3 = dispatch_triggered_alarm(
        mk_triggered("attached-probe", true),
        Some(&ok_runner),
        &ok_log,
        &out_lock,
        false,
    )
    .expect("ok probe should spawn");
    h3.join().unwrap();

    let ok_raw = fs::read_to_string(&ok_log).unwrap();
    assert!(!ok_raw.contains("secret-box"));
    assert!(!ok_raw.contains("\"111\""));
    let ok_alarm: AlarmEvent = serde_json::from_str(ok_raw.trim()).unwrap();
    assert!(ok_alarm.deep_probe_error.is_none());
    let dp = ok_alarm.deep_probe.unwrap();
    assert_eq!(dp["schema"], "hurld-deep-probe/v1");
    assert_eq!(dp["redacted"], true);
    assert_eq!(dp["total_samples"], 42);
}

#[test]
fn reload_config_preserves_streaks_cooldowns_and_redaction_and_prunes_removed() {
    let cg = HashMap::from([
        ("111".to_string(), "container-secret-a".to_string()),
        ("222".to_string(), "container-secret-b".to_string()),
    ]);
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 3; // wlock-storm (per_comm)
    let mut early = cfg.rules[0].clone();
    early.id = "wlock-early".to_string();
    early.consecutive = 1;
    cfg.rules.push(early);
    let mut eng = WatchdogEngine::new(cfg.clone(), cg);

    let hot_both = vec![
        Hotspot {
            cgroup_id: "222".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        },
        Hotspot {
            cgroup_id: "111".to_string(),
            comm: "worker".to_string(),
            btrfs_wlock: 200_000,
            ..Default::default()
        },
    ];
    // Tick 1: wlock-early fires for "222" (ws-1) and "111" (ws-2), setting last_fired + redaction
    let fired1 = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot_both));
    assert_eq!(fired1.len(), 2);
    assert_eq!(fired1[0].scope, "ws-1");
    assert_eq!(fired1[1].scope, "ws-2");

    let hot_111 = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "worker".to_string(),
        btrfs_wlock: 200_000,
        ..Default::default()
    }];
    // Tick 2: wlock-storm streak=2, container-budget fires (streak=2), wlock-early in 600s cooldown
    let fired2 = eng.process_record(&make_record("2026-12-10T04:00:10Z", hot_111.clone()));
    assert_eq!(fired2.len(), 1);
    assert_eq!(fired2[0].rule_id, "container-budget");

    // Reload: keep wlock-storm + wlock-early, remove container-budget
    let mut new_cfg = cfg.clone();
    new_cfg.rules[0].threshold = 5_000.0;
    new_cfg.rules.retain(|r| r.id != "container-budget");
    let summary = eng.reload_config(new_cfg);
    assert_eq!(summary.rules_loaded, 2);
    assert_eq!(summary.routes_loaded, 2);
    assert_eq!(summary.retained_streaks, 2);
    assert_eq!(summary.pruned_streaks, 1);

    // Tick 3: wlock-storm hits consecutive=3 and retains ws-2 redaction; wlock-early still in cooldown
    let fired3 = eng.process_record(&make_record("2026-12-10T04:00:20Z", hot_111));
    assert_eq!(fired3.len(), 1);
    assert_eq!(fired3[0].rule_id, "wlock-storm");
    assert_eq!(fired3[0].scope, "ws-2");
}

#[test]
fn reload_config_prunes_removed_and_handles_empty_rules() {
    let mut cfg = test_cfg();
    cfg.rules[0].consecutive = 3;
    let mut eng = WatchdogEngine::new(cfg.clone(), HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "worker".to_string(),
        btrfs_wlock: 200_000,
        ..Default::default()
    }];
    eng.process_record(&make_record("2026-12-10T04:00:00Z", hot.clone()));

    let mut empty_cfg = cfg;
    empty_cfg.rules.clear();
    let summary = eng.reload_config(empty_cfg);
    assert_eq!(summary.rules_loaded, 0);
    assert_eq!(summary.retained_streaks, 0);
    assert!(summary.pruned_streaks >= 1);
    assert!(
        eng.process_record(&make_record("2026-12-10T04:00:10Z", hot))
            .is_empty()
    );
}

#[test]
fn load_rules_rejects_invalid_comparator_and_accepts_valid() {
    let td = TempDir::new().unwrap();
    let bad_path = td.path().join("bad.toml");
    fs::write(
        &bad_path,
        r#"
[[rules]]
id = "bad-cmp"
metric = "disk_free_pct"
scope = "per_mount"
threshold = 10.0
comparator = "lt"
"#,
    )
    .unwrap();
    let err = load_rules(&bad_path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    let good_path = td.path().join("good.toml");
    fs::write(
        &good_path,
        r#"
[defaults]
mountpoints = ["/", "/var"]

[[rules]]
id = "free-low"
metric = "disk_free_pct"
scope = "per_mount"
threshold = 15.0
mounts = ["/"]
comparator = "lte"
growth_window_sec = 30.0
"#,
    )
    .unwrap();
    let cfg = load_rules(&good_path).unwrap();
    assert_eq!(cfg.defaults.mountpoints, vec!["/", "/var"]);
    assert_eq!(cfg.rules[0].mounts, vec!["/"]);
    assert_eq!(cfg.rules[0].comparator.as_deref(), Some("lte"));
    assert_eq!(cfg.rules[0].growth_window_sec, Some(30.0));
}

#[test]
fn disk_free_pct_uses_lte_default_never_redacts_host_and_filters_mounts() {
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(
        &cfg_path,
        r#"
[[rules]]
id = "disk-low"
metric = "disk_free_pct"
scope = "per_mount"
mounts = ["/"]
threshold = 15.0
consecutive = 2
severity = "major"

[[routes]]
name = "redacted-all"
redact_cgroups = true
actions = ["log"]
"#,
    )
    .unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    // First sample: "/" at 10% free, "/var" at 5% free (filtered out by mounts = ["/"])
    let s1 = vec![
        make_disk_sample("/", 100.0, 90.0),
        make_disk_sample("/var", 100.0, 95.0),
    ];
    assert!(
        eng.process_record(&make_disk_record("2026-12-10T04:00:00Z", s1.clone()))
            .is_empty()
    );

    // Second consecutive sample: "/" fires with scope = "host" (never redacted) and comm = "/"
    let alarms = eng.process_record(&make_disk_record("2026-12-10T04:00:10Z", s1));
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].rule_id, "disk-low");
    assert_eq!(alarms[0].scope, "host");
    assert_eq!(alarms[0].comm, "/");
    assert_eq!(alarms[0].value, 10.0);
    assert_eq!(alarms[0].details.mount.as_deref(), Some("/"));
    assert_eq!(alarms[0].details.free_pct, Some(10.0));
    assert_eq!(alarms[0].details.avail_gib, Some(10.0));
    assert_eq!(alarms[0].details.total_gib, Some(100.0));
    assert_eq!(alarms[0].details.growth_gib_per_min, Some(0.0));
}

#[test]
fn disk_growth_gib_per_min_sliding_window_and_edge_cases() {
    let td = TempDir::new().unwrap();
    // Disable cooldown so every edge case below is actually evaluated, not masked by cooldown.
    let cfg_path = td.path().join("rules.toml");
    fs::write(
        &cfg_path,
        r#"
[defaults]
cooldown_sec = 0.0

[[rules]]
id = "disk-surge"
metric = "disk_growth_gib_per_min"
scope = "per_mount"
threshold = 1.0
consecutive = 1
growth_window_sec = 5.0
severity = "major"
"#,
    )
    .unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    // Single sample (dt < 5s) -> rate is 0.0, does not fire
    assert!(
        eng.process_record(&make_disk_record(
            "2026-12-10T04:00:00Z",
            vec![make_disk_sample("/", 100.0, 20.0)],
        ))
        .is_empty()
    );

    // dt = 3s (< 5.0s) even with big jump -> rate is 0.0
    assert!(
        eng.process_record(&make_disk_record(
            "2026-12-10T04:00:03Z",
            vec![make_disk_sample("/", 100.0, 25.0)],
        ))
        .is_empty()
    );

    // dt = 10s (growth_window_sec=5.0 clamped to >= 10.0), +1.0 GiB over 10s = 6.0 GiB/min -> fires!
    // Wait: oldest entry within 10s is t=04:00:00 (20.0 GiB) or t=04:00:03 (25.0 GiB);
    // from t=04:00:00 (20.0) to t=04:00:10 (26.0) is +6.0 GiB / (10/60) = 36.0 GiB/min.
    let alarms = eng.process_record(&make_disk_record(
        "2026-12-10T04:00:10Z",
        vec![make_disk_sample("/", 100.0, 26.0)],
    ));
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].rule_id, "disk-surge");
    assert_eq!(alarms[0].value, 36.0);
    assert_eq!(alarms[0].details.growth_gib_per_min, Some(36.0));

    // Out-of-order / duplicate timestamp resets history -> rate 0.0
    assert!(
        eng.process_record(&make_disk_record(
            "2026-12-10T04:00:10Z",
            vec![make_disk_sample("/", 100.0, 30.0)],
        ))
        .is_empty()
    );

    // Gap > 600s resets history -> rate 0.0
    assert!(
        eng.process_record(&make_disk_record(
            "2026-12-10T04:15:00Z",
            vec![make_disk_sample("/", 100.0, 50.0)],
        ))
        .is_empty()
    );

    // Shrinking disk usage clamps negative delta to 0.0
    assert!(
        eng.process_record(&make_disk_record(
            "2026-12-10T04:15:10Z",
            vec![make_disk_sample("/", 100.0, 40.0)],
        ))
        .is_empty()
    );
}

#[test]
fn disk_history_bounded_at_60_samples_and_pruned_on_reload() {
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(
        &cfg_path,
        r#"
[defaults]
mountpoints = ["/", "/var"]

[[rules]]
id = "disk-surge"
metric = "disk_growth_gib_per_min"
scope = "per_mount"
threshold = 1.0
consecutive = 1
growth_window_sec = 60.0
"#,
    )
    .unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut eng = WatchdogEngine::new(cfg.clone(), HashMap::new());

    // Push 70 samples at 10s intervals with steady 0.5 GiB per 10s (= 3.0 GiB/min)
    for i in 0..70 {
        let mins = (i * 10) / 60;
        let secs = (i * 10) % 60;
        let ts = format!("2026-12-10T04:{mins:02}:{secs:02}Z");
        let used_gib = 10.0 + (i as f64) * 0.5;
        let _ = eng.process_record(&make_disk_record(
            &ts,
            vec![
                make_disk_sample("/", 200.0, used_gib),
                make_disk_sample("/var", 200.0, 10.0),
            ],
        ));
    }

    // Reload removing "/var" from defaults.mountpoints
    assert_eq!(eng.disk_history_len("/"), 60);
    assert_eq!(eng.disk_history_len("/var"), 60);
    let mut new_cfg = cfg;
    new_cfg.defaults.mountpoints = vec!["/".to_string()];
    eng.reload_config(new_cfg);
    assert_eq!(eng.disk_history_len("/"), 60);
    assert_eq!(eng.disk_history_len("/var"), 0);

    // "/var" history was pruned, so a single sample at +10s for "/var" has dt=0 -> no alarm
    let alarms = eng.process_record(&make_disk_record(
        "2026-12-10T04:11:50Z",
        vec![make_disk_sample("/var", 200.0, 50.0)],
    ));
    assert!(alarms.is_empty());
}

#[test]
fn exclude_comms_exempts_nfs_writers_and_comm_group() {
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(
        &cfg_path,
        r#"
[defaults]
cooldown_sec = 0.0

[[rules]]
id = "dstate-long-stall"
metric = "max_stall_ms"
scope = "per_comm"
exclude_comms = ["victoria-metric", "loki", "rsync"]
threshold = 500.0
consecutive = 1
severity = "blocker"

[[rules]]
id = "group-wlock"
metric = "btrfs_wlock_per_s"
scope = "comm_group"
comms = ["git", "go"]
exclude_comms = ["go"]
threshold = 1.0
consecutive = 1
severity = "major"
"#,
    )
    .unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    let rec = hurld::schema::PerfRecord {
        schema: hurld::schema::SCHEMA_PERF.to_string(),
        ts: "2026-12-29T21:00:00Z".to_string(),
        interval_ms: 10_000,
        totals: None,
        disks: Vec::new(),
        hotspots: vec![
            hurld::schema::Hotspot {
                cgroup_id: "1".to_string(),
                comm: "victoria-metric".to_string(),
                max_stall_ms: 2100,
                ..Default::default()
            },
            hurld::schema::Hotspot {
                cgroup_id: "2".to_string(),
                comm: "rsync".to_string(),
                max_stall_ms: 900,
                ..Default::default()
            },
            hurld::schema::Hotspot {
                cgroup_id: "3".to_string(),
                comm: "postgres".to_string(),
                max_stall_ms: 750,
                ..Default::default()
            },
            hurld::schema::Hotspot {
                cgroup_id: "4".to_string(),
                comm: "go".to_string(),
                btrfs_wlock: 500,
                ..Default::default()
            },
        ],
    };

    let alarms = eng.process_record(&rec);
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].rule_id, "dstate-long-stall");
    assert_eq!(alarms[0].comm, "postgres");
}

#[test]
fn per_comm_dedups_multiple_cgroups_mapped_to_same_scope() {
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(
        &cfg_path,
        r#"
[defaults]
cooldown_sec = 0.0

[[rules]]
id = "exec-storm"
metric = "exec_per_s"
scope = "per_comm"
threshold = 10.0
consecutive = 3
severity = "major"
"#,
    )
    .unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut cg_map = HashMap::new();
    cg_map.insert("1".to_string(), "host".to_string());
    cg_map.insert("2".to_string(), "host".to_string());
    cg_map.insert("3".to_string(), "host".to_string());
    let mut eng = WatchdogEngine::new(cfg, cg_map);

    let rec = hurld::schema::PerfRecord {
        schema: hurld::schema::SCHEMA_PERF.to_string(),
        ts: "2026-12-29T21:00:00Z".to_string(),
        interval_ms: 10_000,
        totals: None,
        disks: Vec::new(),
        hotspots: vec!["1", "2", "3"]
            .into_iter()
            .map(|id| hurld::schema::Hotspot {
                cgroup_id: id.to_string(),
                comm: "sh".to_string(),
                exec: 200,
                ..Default::default()
            })
            .collect(),
    };

    // Single tick with 3 host cgroups must increment streak only once, not 3 times.
    assert!(eng.process_record(&rec).is_empty());
}

#[test]
fn shipped_rules_toml_configures_root_mountpoint_and_disk_rules() {
    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    assert_eq!(cfg.defaults.mountpoints, vec!["/"]);
    let rule_ids: Vec<&str> = cfg.rules.iter().map(|r| r.id.as_str()).collect();
    assert!(rule_ids.contains(&"disk-headroom-low"));
    assert!(rule_ids.contains(&"disk-headroom-critical"));
    assert!(rule_ids.contains(&"disk-growth-surge"));

    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let alarms = eng.process_record(&make_disk_record(
        "2026-12-10T04:00:00Z",
        vec![make_disk_sample("/", 100.0, 96.0)],
    ));
    let critical = alarms
        .iter()
        .find(|a| a.rule_id == "disk-headroom-critical")
        .expect("disk-headroom-critical should fire at 4% free");
    assert_eq!(critical.route, "default");
    assert_eq!(critical.actions, vec!["log"]);
    assert_eq!(critical.scope, "host");
    assert_eq!(critical.comm, "/");
}

#[test]
fn cpu_pct_and_ctx_switch_per_s_fire_in_per_comm_and_comm_group() {
    let toml_cfg = r#"
[[rules]]
id = "cpu-per-comm"
metric = "cpu_pct"
scope = "per_comm"
threshold = 200.0
consecutive = 1
severity = "minor"

[[rules]]
id = "cpu-group"
metric = "cpu_pct"
scope = "comm_group"
comms = ["rustc", "cc1"]
threshold = 300.0
consecutive = 1
severity = "major"

[[rules]]
id = "csw-per-comm"
metric = "ctx_switch_per_s"
scope = "per_comm"
threshold = 50000.0
consecutive = 1
severity = "major"

[[rules]]
id = "csw-group"
metric = "ctx_switch_per_s"
scope = "comm_group"
comms = ["rustc", "cc1"]
threshold = 60000.0
consecutive = 1
severity = "blocker"
"#;
    let td = TempDir::new().unwrap();
    let cfg_path = td.path().join("rules.toml");
    fs::write(&cfg_path, toml_cfg).unwrap();
    let cfg = load_rules(&cfg_path).unwrap();
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());

    // Deserializing Hotspot with omitted cpu_us/ctx_switch defaults both to 0.
    let legacy_rec: PerfRecord = serde_json::from_str(
        r#"{"schema":"hurld/v1","ts":"2026-12-10T04:00:00Z","interval_ms":10000,"hotspots":[{"cgroup_id":"111","comm":"idle"}]}"#,
    )
    .unwrap();
    assert_eq!(legacy_rec.hotspots[0].cpu_us, 0);
    assert_eq!(legacy_rec.hotspots[0].ctx_switch, 0);

    // 10s interval:
    // rustc: cpu_us = 25_000_000 -> 250.0%, ctx_switch = 550_000 -> 55_000/s
    // cc1:   cpu_us = 10_000_000 -> 100.0%, ctx_switch = 100_000 -> 10_000/s
    // group: cpu_us = 35_000_000 -> 350.0%, ctx_switch = 650_000 -> 65_000/s
    let rec = make_record(
        "2026-12-10T04:00:10Z",
        vec![
            Hotspot {
                cgroup_id: "111".to_string(),
                comm: "rustc".to_string(),
                cpu_us: 25_000_000,
                ctx_switch: 550_000,
                ..Default::default()
            },
            Hotspot {
                cgroup_id: "222".to_string(),
                comm: "cc1".to_string(),
                cpu_us: 10_000_000,
                ctx_switch: 100_000,
                ..Default::default()
            },
        ],
    );
    let alarms = eng.process_record(&rec);
    let by_id: HashMap<&str, &AlarmEvent> =
        alarms.iter().map(|a| (a.rule_id.as_str(), a)).collect();

    assert_eq!(by_id["cpu-per-comm"].comm, "rustc");
    assert_eq!(by_id["cpu-per-comm"].value, 250.0);
    assert_eq!(by_id["cpu-per-comm"].details.cpu_pct, Some(250.0));
    assert_eq!(by_id["cpu-per-comm"].details.ctx_switch, Some(550_000));

    assert_eq!(by_id["cpu-group"].value, 350.0);
    assert_eq!(by_id["cpu-group"].details.cpu_pct, Some(350.0));
    assert_eq!(by_id["cpu-group"].details.ctx_switch, Some(650_000));

    assert_eq!(by_id["csw-per-comm"].comm, "rustc");
    assert_eq!(by_id["csw-per-comm"].value, 55_000.0);

    assert_eq!(by_id["csw-group"].value, 65_000.0);
}

#[test]
fn shipped_rules_toml_fires_cpu_churn_and_ctx_switch_storm_in_shadow_mode() {
    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "111".to_string(),
        comm: "spinner".to_string(),
        cpu_us: 25_000_000,  // 250% over 10s
        ctx_switch: 600_000, // 60,000/s over 10s
        ..Default::default()
    }];

    let mut fired_rules = Vec::new();
    for i in 0..6 {
        let ts = format!("2026-12-10T04:00:{:02}Z", i * 10);
        for alarm in eng.process_record(&make_record(&ts, hot.clone())) {
            assert_eq!(alarm.actions, vec!["log".to_string()]);
            fired_rules.push((i + 1, alarm.rule_id));
        }
    }

    assert!(fired_rules.contains(&(3, "ctx-switch-storm".to_string())));
    assert!(fired_rules.contains(&(6, "cpu-churn-per-comm".to_string())));
}
