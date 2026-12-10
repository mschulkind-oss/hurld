use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

use hurld::sink::RotatingSink;
use hurld::tailer::LogTailer;

fn line(i: usize) -> String {
    format!("{{\"seq\":{i:03},\"pad\":\"abcdefghij\"}}\n")
}

#[test]
fn rotates_at_max_bytes_and_keeps_single_backup() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");

    assert_eq!(line(1).len(), 31);

    {
        let mut sink = RotatingSink::new(&log_path, 70).unwrap();
        for i in 1..=6 {
            sink.write_line(line(i).as_bytes()).unwrap();
        }
    }

    assert!(log_path.exists());
    assert!(backup_path.exists());
    assert!(!td.path().join("metrics.ndjson.2").exists());

    assert_eq!(
        fs::read_to_string(&backup_path).unwrap(),
        format!("{}{}", line(3), line(4))
    );
    assert_eq!(
        fs::read_to_string(&log_path).unwrap(),
        format!("{}{}", line(5), line(6))
    );
    assert!(fs::metadata(&log_path).unwrap().len() <= 70);
    assert!(fs::metadata(&backup_path).unwrap().len() <= 70);
}

#[test]
fn resume_on_existing_file_respects_existing_size() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");

    let first = "{\"seq\":1,\"payload\":\"1234567890\"}\n";
    let second = "{\"seq\":2,\"payload\":\"1234567890\"}\n";
    fs::write(&log_path, first).unwrap();

    {
        let mut sink = RotatingSink::new(&log_path, 50).unwrap();
        sink.write_line(second.as_bytes()).unwrap();
    }

    assert_eq!(fs::read_to_string(&backup_path).unwrap(), first);
    assert_eq!(fs::read_to_string(&log_path).unwrap(), second);
}

#[test]
fn single_oversized_line_does_not_create_empty_backup() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");

    let huge = format!("{{\"big\":\"{}\"}}\n", "x".repeat(100));
    let small = "{\"ok\":1}\n";

    let mut sink = RotatingSink::new(&log_path, 50).unwrap();
    sink.write_line(huge.as_bytes()).unwrap();
    assert!(!backup_path.exists());
    assert_eq!(fs::read_to_string(&log_path).unwrap(), huge);

    sink.write_line(small.as_bytes()).unwrap();
    assert_eq!(fs::read_to_string(&backup_path).unwrap(), huge);
    assert_eq!(fs::read_to_string(&log_path).unwrap(), small);
}

#[test]
fn invalid_max_bytes_returns_err() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    assert!(RotatingSink::new(&log_path, 0).is_err());
}

#[test]
fn cli_pipes_stdin_and_rotates() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    let backup_path = td.path().join("metrics.ndjson.1");
    let payload: String = (0..10).map(|i| format!("{{\"seq\":{i}}}\n")).collect();

    let mut child = Command::new(env!("CARGO_BIN_EXE_hurld"))
        .args([
            "sink",
            "--output",
            log_path.to_str().unwrap(),
            "--max-bytes",
            "35",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());
    assert!(log_path.exists());
    assert!(backup_path.exists());
    assert!(fs::metadata(&log_path).unwrap().len() <= 35);
    assert!(fs::metadata(&backup_path).unwrap().len() <= 35);
}

#[test]
fn tailer_reopens_after_sink_rotation_without_losing_lines() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");

    let mut sink = RotatingSink::new(&log_path, 60).unwrap();
    sink.write_line(b"{\"seq\":0}\n").unwrap();

    let mut tailer = LogTailer::new(&log_path, true);
    assert_eq!(tailer.readline().unwrap(), None);

    let expected: Vec<u64> = (1..=8).collect();
    let mut seen = Vec::new();
    for &seq in &expected {
        let rec = format!("{{\"seq\":{seq},\"pad\":\"0123456789\"}}\n");
        sink.write_line(rec.as_bytes()).unwrap();
        while let Some(line) = tailer.readline().unwrap() {
            let v: Value = serde_json::from_str(&line).unwrap();
            seen.push(v["seq"].as_u64().unwrap());
        }
    }
    assert_eq!(seen, expected);
}

#[test]
fn tailer_drains_old_inode_before_reopening_new_inode() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");

    let mut sink = RotatingSink::new(&log_path, 100).unwrap();
    sink.write_line(b"{\"seq\":0}\n").unwrap();

    let mut tailer = LogTailer::new(&log_path, true);
    assert_eq!(tailer.readline().unwrap(), None);

    sink.write_line(b"{\"seq\":1}\n").unwrap();
    let old_ino = fs::metadata(&log_path).unwrap().ino();
    sink.rotate().unwrap();
    sink.write_line(b"{\"seq\":2}\n").unwrap();
    assert_ne!(fs::metadata(&log_path).unwrap().ino(), old_ino);

    let first: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    let second: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    let third = tailer.readline().unwrap();

    assert_eq!(first["seq"].as_u64().unwrap(), 1);
    assert_eq!(second["seq"].as_u64().unwrap(), 2);
    assert_eq!(third, None);
}

#[test]
fn tailer_reopens_from_offset_zero_after_in_place_truncation() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    fs::write(&log_path, "{\"seq\":0,\"pad\":\"aaaaaaaaaaaaaaaaaaaa\"}\n").unwrap();
    let orig_ino = fs::metadata(&log_path).unwrap().ino();

    let mut tailer = LogTailer::new(&log_path, true);
    assert_eq!(tailer.readline().unwrap(), None);

    {
        let mut fh = OpenOptions::new().append(true).open(&log_path).unwrap();
        fh.write_all(b"{\"seq\":1,\"pad\":\"bbbbbbbbbbbbbbbbbbbb\"}\n")
            .unwrap();
    }
    let v1: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    assert_eq!(v1["seq"].as_u64().unwrap(), 1);
    assert_eq!(tailer.readline().unwrap(), None);

    {
        let fh = OpenOptions::new().write(true).open(&log_path).unwrap();
        fh.set_len(0).unwrap();
    }
    assert_eq!(fs::metadata(&log_path).unwrap().ino(), orig_ino);
    assert_eq!(tailer.readline().unwrap(), None);

    {
        let mut fh = OpenOptions::new().append(true).open(&log_path).unwrap();
        fh.write_all(b"{\"seq\":2}\n").unwrap();
    }
    let v2: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    assert_eq!(v2["seq"].as_u64().unwrap(), 2);

    {
        let mut fh = OpenOptions::new().append(true).open(&log_path).unwrap();
        fh.write_all(b"{\"seq\":3,\"pad\":\"cccccccccccccccccccc\"}\n")
            .unwrap();
    }
    let v3: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    assert_eq!(v3["seq"].as_u64().unwrap(), 3);
    assert_eq!(tailer.readline().unwrap(), None);

    {
        let mut fh = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&log_path)
            .unwrap();
        fh.seek(SeekFrom::Start(0)).unwrap();
        fh.write_all(b"{\"seq\":4}\n").unwrap();
        fh.set_len(10).unwrap();
    }
    assert_eq!(fs::metadata(&log_path).unwrap().ino(), orig_ino);
    let v4: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    assert_eq!(v4["seq"].as_u64().unwrap(), 4);
}

#[test]
fn tailer_handles_temporarily_missing_file() {
    let td = TempDir::new().unwrap();
    let log_path = td.path().join("metrics.ndjson");
    fs::write(&log_path, "{\"seq\":0}\n").unwrap();

    let mut tailer = LogTailer::new(&log_path, true);
    assert_eq!(tailer.readline().unwrap(), None);

    fs::remove_file(&log_path).unwrap();
    assert_eq!(tailer.readline().unwrap(), None);

    fs::write(&log_path, "{\"seq\":1}\n").unwrap();
    let v1: Value = serde_json::from_str(&tailer.readline().unwrap().unwrap()).unwrap();
    assert_eq!(v1["seq"].as_u64().unwrap(), 1);
}
