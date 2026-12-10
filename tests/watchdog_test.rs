use std::collections::HashMap;
use std::fs;
use std::path::Path;

use tempfile::TempDir;

use hurld::schema::{
    AlarmDetails, AlarmEvent, DefaultsConfig, Hotspot, PerfRecord, RouteConfig, RuleConfig,
    RulesConfig, SCHEMA_ALARM, SCHEMA_PERF,
};
use hurld::watchdog::{WatchdogEngine, dispatch_alarm_with, load_rules};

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
            },
        ],
        routes: vec![
            RouteConfig {
                name: "containers".to_string(),
                comm_prefixes: vec!["worker".to_string(), "git".to_string()],
                cgroup_prefixes: vec!["yolo-".to_string()],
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
    let cg = HashMap::from([("111".to_string(), "yolo-project-private".to_string())]);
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
fn nix_daemon_dstate_stall_rule_loads_and_routes() {
    let cfg = load_rules(Path::new("rules.toml")).expect("rules.toml should load");
    let mut eng = WatchdogEngine::new(cfg, HashMap::new());
    let hot = vec![Hotspot {
        cgroup_id: "999".to_string(),
        comm: "nix-daemon.work".to_string(),
        max_stall_ms: 600,
        ..Default::default()
    }];
    let alarms = eng.process_record(&make_record("2026-12-10T04:00:00Z", hot));
    let nix_alarm = alarms
        .iter()
        .find(|a| a.rule_id == "nix-daemon-dstate-stall")
        .expect("nix-daemon-dstate-stall should fire");
    assert_eq!(nix_alarm.route, "nix");
    assert_eq!(nix_alarm.severity, "major");
    assert!(!nix_alarm.redacted);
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
group_scope = "all-jails"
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
        ("1".to_string(), "yolo-private".to_string()),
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
    assert!(by_rule_and_scope.contains(&("custom-group", "all-jails")));
    assert!(by_rule_and_scope.contains(&("host-per-comm", "host")));
    assert!(by_rule_and_scope.contains(&("host-per-comm", "ws-1")));
}
