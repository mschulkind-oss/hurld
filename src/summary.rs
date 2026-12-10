use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use chrono::{DateTime, Duration, Utc};

use crate::schema::{PerfRecord, SCHEMA_PERF};

const TILLR_COMMS: &[&str] = &[
    "git",
    "go",
    "compile",
    "link",
    "tillr",
    "tillr-drain",
    "tillr-view",
    "tillr-loop",
    "tillr-watch",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryMode {
    Host,
    RedactedTillr,
}

impl SummaryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SummaryMode::Host => "host",
            SummaryMode::RedactedTillr => "redacted-tillr",
        }
    }
}

pub fn is_tillr_comm(comm: &str) -> bool {
    TILLR_COMMS.contains(&comm) || comm.starts_with("tillr-")
}

pub fn parse_iso(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn load_records(path: &Path, window_min: f64, now: Option<DateTime<Utc>>) -> Vec<PerfRecord> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let now_dt = now.unwrap_or_else(Utc::now);
    let cutoff = now_dt - Duration::milliseconds((window_min * 60_000.0) as i64);
    let mut records = Vec::new();

    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<PerfRecord>(trimmed) else {
            continue;
        };
        if rec.schema != SCHEMA_PERF {
            continue;
        }
        let Some(ts) = parse_iso(&rec.ts) else {
            continue;
        };
        if ts >= cutoff {
            records.push(rec);
        }
    }
    records
}

#[derive(Default)]
struct AggRow {
    unlink: u64,
    rename: u64,
    exec: u64,
    btrfs_wlock: u64,
    stalls_50ms: u64,
    max_stall_ms: u64,
}

pub fn summarize(
    records: &[PerfRecord],
    cg_map: &HashMap<String, String>,
    mode: SummaryMode,
) -> String {
    if records.is_empty() {
        return "No hurld records in window.".to_string();
    }

    let total_sec_raw: f64 = records.iter().map(|r| r.interval_ms as f64).sum::<f64>() / 1000.0;
    let total_sec = if total_sec_raw <= 0.0 {
        1.0
    } else {
        total_sec_raw
    };

    let mut bucket_names: HashMap<String, String> = HashMap::new();
    let mut next_bucket: usize = 1;
    let mut agg: HashMap<(String, String), AggRow> = HashMap::new();

    for rec in records {
        for h in &rec.hotspots {
            if mode == SummaryMode::RedactedTillr && !is_tillr_comm(&h.comm) {
                continue;
            }
            let raw_label = cg_map
                .get(&h.cgroup_id)
                .cloned()
                .unwrap_or_else(|| format!("cg:{}", h.cgroup_id));
            let lbl = match mode {
                SummaryMode::Host => raw_label,
                SummaryMode::RedactedTillr => {
                    if raw_label == "host" {
                        "host".to_string()
                    } else if let Some(b) = bucket_names.get(&raw_label) {
                        b.clone()
                    } else {
                        let b = format!("ws-{next_bucket}");
                        next_bucket += 1;
                        bucket_names.insert(raw_label, b.clone());
                        b
                    }
                }
            };

            let slot = agg.entry((lbl, h.comm.clone())).or_default();
            slot.unlink += h.unlink;
            slot.rename += h.rename;
            slot.exec += h.exec;
            slot.btrfs_wlock += h.btrfs_wlock;
            slot.stalls_50ms += h.stalls_50ms;
            if h.max_stall_ms > slot.max_stall_ms {
                slot.max_stall_ms = h.max_stall_ms;
            }
        }
    }

    let mut rows: Vec<((String, String), AggRow)> = agg.into_iter().collect();
    rows.sort_by(|a, b| {
        let score = |v: &AggRow| -> u64 {
            v.stalls_50ms * 5000 + v.btrfs_wlock * 2 + v.unlink + v.rename * 5 + v.exec * 20
        };
        score(&b.1).cmp(&score(&a.1)).then_with(|| a.0.cmp(&b.0))
    });

    let mut lines = vec![
        format!(
            "hurld summary (mode={}, samples={}, span={:.0}s)",
            mode.as_str(),
            records.len(),
            total_sec
        ),
        format!(
            "{:34} {:16} {:>9} {:>7} {:>7} {:>9} {:>7} {:>7}",
            "SCOPE", "COMM", "UNLINK/s", "REN/s", "EXEC/s", "WLOCK/s", "STALLS", "MAX_MS"
        ),
    ];

    for ((lbl, comm), v) in rows.into_iter().take(25) {
        let lbl_trunc: String = lbl.chars().take(34).collect();
        let comm_trunc: String = comm.chars().take(16).collect();
        lines.push(format!(
            "{:<34} {:<16} {:>9.1} {:>7.1} {:>7.1} {:>9.1} {:>7} {:>7}",
            lbl_trunc,
            comm_trunc,
            v.unlink as f64 / total_sec,
            v.rename as f64 / total_sec,
            v.exec as f64 / total_sec,
            v.btrfs_wlock as f64 / total_sec,
            v.stalls_50ms,
            v.max_stall_ms
        ));
    }

    lines.join("\n")
}
