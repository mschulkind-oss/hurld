use std::collections::HashMap;

use hurld::schema::{Hotspot, PerfRecord, SCHEMA_PERF};
use hurld::summary::{
    SCHEMA_SUMMARY, SummaryMode, build_summary_report, format_summary_table, summarize,
};

#[test]
fn redacted_tillr_strips_container_names_and_non_tillr_comms() {
    let records = vec![PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:20:00Z".to_string(),
        interval_ms: 10_000,
        totals: None,
        hotspots: vec![
            Hotspot {
                cgroup_id: "111".to_string(),
                comm: "git".to_string(),
                unlink: 10_000,
                rename: 20,
                exec: 50,
                btrfs_wlock: 8000,
                stalls_50ms: 3,
                max_stall_ms: 420,
                ..Default::default()
            },
            Hotspot {
                cgroup_id: "111".to_string(),
                comm: "secret-app".to_string(),
                unlink: 500,
                exec: 10,
                ..Default::default()
            },
        ],
        disks: Vec::new(),
    }];
    let cg_map = HashMap::from([("111".to_string(), "yolo-project-alpha-private".to_string())]);

    let out = summarize(&records, &cg_map, SummaryMode::RedactedTillr);
    assert!(!out.contains("project-alpha"));
    assert!(!out.contains("secret-app"));
    assert!(out.contains("ws-1"));
    assert!(out.contains("git"));
    assert!(out.contains("1000.0"));

    let host_out = summarize(&records, &cg_map, SummaryMode::Host);
    assert!(host_out.contains("yolo-project-alpha-private"));
    assert!(host_out.contains("secret-app"));
}

#[test]
fn build_summary_report_empty_window_produces_zero_samples_and_empty_rows() {
    let cg_map = HashMap::new();
    let report = build_summary_report(&[], &cg_map, SummaryMode::Host, 10.0);
    assert_eq!(report.schema, SCHEMA_SUMMARY);
    assert_eq!(report.mode, "host");
    assert_eq!(report.window_min, 10.0);
    assert_eq!(report.samples, 0);
    assert_eq!(report.span_sec, 0.0);
    assert!(report.rows.is_empty());
    assert_eq!(format_summary_table(&report), "No hurld records in window.");
}

#[test]
fn build_summary_report_populates_schema_and_rates() {
    let records = vec![PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:20:00Z".to_string(),
        interval_ms: 10_000,
        totals: None,
        hotspots: vec![Hotspot {
            cgroup_id: "111".to_string(),
            comm: "git".to_string(),
            unlink: 1000,
            rename: 50,
            exec: 20,
            btrfs_wlock: 400,
            stalls_50ms: 2,
            max_stall_ms: 150,
            ..Default::default()
        }],
        disks: Vec::new(),
    }];
    let cg_map = HashMap::from([("111".to_string(), "yolo-secret-ws".to_string())]);
    let report = build_summary_report(&records, &cg_map, SummaryMode::RedactedTillr, 5.0);
    assert_eq!(report.schema, SCHEMA_SUMMARY);
    assert_eq!(report.mode, "redacted-tillr");
    assert_eq!(report.samples, 1);
    assert_eq!(report.span_sec, 10.0);
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].scope, "ws-1");
    assert_eq!(report.rows[0].comm, "git");
    assert_eq!(report.rows[0].unlink_per_s, 100.0);
    assert_eq!(report.rows[0].rename_per_s, 5.0);
    assert_eq!(report.rows[0].exec_per_s, 2.0);
    assert_eq!(report.rows[0].btrfs_wlock_per_s, 40.0);
    assert_eq!(report.rows[0].stalls_50ms, 2);
    assert_eq!(report.rows[0].max_stall_ms, 150);
    assert_eq!(report.rows[0].cpu_pct, 0.0);
    assert_eq!(report.rows[0].ctx_switch_per_s, 0.0);
}

#[test]
fn summary_aggregates_sorts_and_renders_cpu_and_ctx_switch_columns() {
    let records = vec![PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:20:00Z".to_string(),
        interval_ms: 10_000,
        totals: None,
        hotspots: vec![
            Hotspot {
                cgroup_id: "111".to_string(),
                comm: "cleaner".to_string(),
                unlink: 500,
                ..Default::default()
            },
            Hotspot {
                cgroup_id: "222".to_string(),
                comm: "rustc".to_string(),
                cpu_us: 20_000_000,  // 200.0% over 10s; weight 20_000
                ctx_switch: 150_000, // 15_000.0/s over 10s; weight 15_000
                ..Default::default()
            },
        ],
        disks: vec![],
    }];
    let cg_map = HashMap::from([
        ("111".to_string(), "ws-a".to_string()),
        ("222".to_string(), "ws-b".to_string()),
    ]);
    let report = build_summary_report(&records, &cg_map, SummaryMode::Host, 5.0);
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.rows[0].comm, "rustc");
    assert_eq!(report.rows[0].cpu_pct, 200.0);
    assert_eq!(report.rows[0].ctx_switch_per_s, 15_000.0);

    let table = format_summary_table(&report);
    assert!(table.contains("CPU%"));
    assert!(table.contains("CSW/s"));
    assert!(table.contains("200.0"));
    assert!(table.contains("15000.0"));
}
