use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use crate::schema::{PerfRecord, SCHEMA_PERF};

pub const SCHEMA_SUMMARY: &str = "hurld-summary/v1";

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

fn read_records_from_file(path: &Path, cutoff: DateTime<Utc>, out: &mut Vec<PerfRecord>) {
    let Ok(file) = File::open(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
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
            out.push(rec);
        }
    }
}

pub fn load_records(path: &Path, window_min: f64, now: Option<DateTime<Utc>>) -> Vec<PerfRecord> {
    let now_dt = now.unwrap_or_else(Utc::now);
    let safe_min = if window_min.is_finite() && window_min >= 0.0 {
        window_min
    } else if window_min.is_sign_positive() {
        1_000_000_000.0
    } else {
        0.0
    };
    let ms = (safe_min * 60_000.0).clamp(0.0, (i64::MAX / 4) as f64) as i64;
    let cutoff = now_dt
        .checked_sub_signed(Duration::milliseconds(ms))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    let mut records = Vec::new();

    if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
        let backup = path.with_file_name(format!("{file_name}.1"));
        if backup.exists() {
            read_records_from_file(&backup, cutoff, &mut records);
        }
    }
    read_records_from_file(path, cutoff, &mut records);
    records
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SummaryRow {
    pub scope: String,
    pub comm: String,
    pub unlink_per_s: f64,
    pub rename_per_s: f64,
    pub exec_per_s: f64,
    pub btrfs_wlock_per_s: f64,
    pub stalls_50ms: u64,
    pub max_stall_ms: u64,
    pub cpu_pct: f64,
    pub ctx_switch_per_s: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SummaryReport {
    pub schema: String,
    pub mode: String,
    pub window_min: f64,
    pub samples: usize,
    pub span_sec: f64,
    pub rows: Vec<SummaryRow>,
}

#[derive(Default)]
struct AggRow {
    unlink: u64,
    rename: u64,
    exec: u64,
    btrfs_wlock: u64,
    cpu_us: u64,
    ctx_switch: u64,
    stalls_50ms: u64,
    max_stall_ms: u64,
}

pub fn build_summary_report(
    records: &[PerfRecord],
    cg_map: &HashMap<String, String>,
    mode: SummaryMode,
    window_min: f64,
) -> SummaryReport {
    if records.is_empty() {
        return SummaryReport {
            schema: SCHEMA_SUMMARY.to_string(),
            mode: mode.as_str().to_string(),
            window_min,
            samples: 0,
            span_sec: 0.0,
            rows: Vec::new(),
        };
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
            slot.unlink = slot.unlink.saturating_add(h.unlink);
            slot.rename = slot.rename.saturating_add(h.rename);
            slot.exec = slot.exec.saturating_add(h.exec);
            slot.btrfs_wlock = slot.btrfs_wlock.saturating_add(h.btrfs_wlock);
            slot.cpu_us = slot.cpu_us.saturating_add(h.cpu_us);
            slot.ctx_switch = slot.ctx_switch.saturating_add(h.ctx_switch);
            slot.stalls_50ms = slot.stalls_50ms.saturating_add(h.stalls_50ms);
            if h.max_stall_ms > slot.max_stall_ms {
                slot.max_stall_ms = h.max_stall_ms;
            }
        }
    }

    let mut raw_rows: Vec<((String, String), AggRow)> = agg.into_iter().collect();
    raw_rows.sort_by(|a, b| {
        let score = |v: &AggRow| -> u64 {
            v.stalls_50ms
                .saturating_mul(5000)
                .saturating_add(v.btrfs_wlock.saturating_mul(2))
                .saturating_add(v.unlink)
                .saturating_add(v.rename.saturating_mul(5))
                .saturating_add(v.exec.saturating_mul(20))
                .saturating_add(v.cpu_us / 1000)
                .saturating_add(v.ctx_switch / 10)
        };
        score(&b.1).cmp(&score(&a.1)).then_with(|| a.0.cmp(&b.0))
    });

    let rows = raw_rows
        .into_iter()
        .take(25)
        .map(|((scope, comm), v)| SummaryRow {
            scope,
            comm,
            unlink_per_s: v.unlink as f64 / total_sec,
            rename_per_s: v.rename as f64 / total_sec,
            exec_per_s: v.exec as f64 / total_sec,
            btrfs_wlock_per_s: v.btrfs_wlock as f64 / total_sec,
            stalls_50ms: v.stalls_50ms,
            max_stall_ms: v.max_stall_ms,
            cpu_pct: (v.cpu_us as f64 / 10_000.0) / total_sec,
            ctx_switch_per_s: v.ctx_switch as f64 / total_sec,
        })
        .collect();

    SummaryReport {
        schema: SCHEMA_SUMMARY.to_string(),
        mode: mode.as_str().to_string(),
        window_min,
        samples: records.len(),
        span_sec: total_sec,
        rows,
    }
}

pub fn format_summary_table(report: &SummaryReport) -> String {
    if report.samples == 0 {
        return "No hurld records in window.".to_string();
    }

    let mut lines = vec![
        format!(
            "hurld summary (mode={}, samples={}, span={:.0}s)",
            report.mode, report.samples, report.span_sec
        ),
        format!(
            "{:34} {:16} {:>9} {:>7} {:>7} {:>9} {:>7} {:>7} {:>7} {:>9}",
            "SCOPE",
            "COMM",
            "UNLINK/s",
            "REN/s",
            "EXEC/s",
            "WLOCK/s",
            "STALLS",
            "MAX_MS",
            "CPU%",
            "CSW/s"
        ),
    ];

    for row in &report.rows {
        let lbl_trunc: String = row.scope.chars().take(34).collect();
        let comm_trunc: String = row.comm.chars().take(16).collect();
        lines.push(format!(
            "{:<34} {:<16} {:>9.1} {:>7.1} {:>7.1} {:>9.1} {:>7} {:>7} {:>7.1} {:>9.1}",
            lbl_trunc,
            comm_trunc,
            row.unlink_per_s,
            row.rename_per_s,
            row.exec_per_s,
            row.btrfs_wlock_per_s,
            row.stalls_50ms,
            row.max_stall_ms,
            row.cpu_pct,
            row.ctx_switch_per_s
        ));
    }

    lines.join("\n")
}

pub fn summarize(
    records: &[PerfRecord],
    cg_map: &HashMap<String, String>,
    mode: SummaryMode,
) -> String {
    format_summary_table(&build_summary_report(records, cg_map, mode, 5.0))
}
