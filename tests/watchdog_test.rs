use std::collections::HashMap;
use std::fs;
use std::path::Path;

use tempfile::TempDir;

use hurld::schema::{
    AlarmDetails, AlarmEvent, DefaultsConfig, Hotspot, PerfRecord, RouteConfig, RuleConfig,
    RulesConfig, SCHEMA_ALARM, SCHEMA_PERF,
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
        hotspots,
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
                route_owner: None,
                deep_probe: false,
                deep_probe_duration_ms: None,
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
                route_owner: Some("containers".to_string()),
                deep_probe: false,
                deep_probe_duration_ms: None,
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
