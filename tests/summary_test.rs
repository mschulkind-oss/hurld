use std::collections::HashMap;

use hurld::schema::{Hotspot, PerfRecord, SCHEMA_PERF};
use hurld::summary::{SummaryMode, summarize};

#[test]
fn redacted_tillr_strips_container_names_and_non_tillr_comms() {
    let records = vec![PerfRecord {
        schema: SCHEMA_PERF.to_string(),
        ts: "2026-12-10T04:20:00Z".to_string(),
        interval_ms: 10_000,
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
