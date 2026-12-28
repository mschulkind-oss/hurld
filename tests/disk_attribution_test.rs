use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hurld::disk::{EntryMeta, SCHEMA_DISK, scan_watch_roots_with};
use tempfile::TempDir;

fn hurld_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hurld")
}

#[test]
fn disk_cli_ranks_children_caps_top_and_dedups_hardlinks() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("workspaces");
    let big = root.join("alpha-big");
    let small = root.join("beta-small");
    let third = root.join("gamma-tiny");
    fs::create_dir_all(&big).unwrap();
    fs::create_dir_all(&small).unwrap();
    fs::create_dir_all(&third).unwrap();

    let big_file = big.join("data.bin");
    fs::write(&big_file, vec![1u8; 4096]).unwrap();
    // Hardlink alias inside beta-small should be counted only once globally.
    fs::hard_link(&big_file, small.join("alias.bin")).unwrap();
    fs::write(small.join("own.bin"), vec![2u8; 1024]).unwrap();
    fs::write(third.join("t.bin"), vec![3u8; 128]).unwrap();

    let out = Command::new(hurld_bin())
        .args([
            "disk",
            "--root",
            root.to_str().unwrap(),
            "--top",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], SCHEMA_DISK);
    assert_eq!(v["truncated"], false);

    let r = &v["roots"][0];
    let children = r["children"].as_array().unwrap();
    assert_eq!(children.len(), 2);
    // Total across all three children is 4096 + 1024 + 128 = 5248 (hardlink not double-counted).
    assert_eq!(r["total_bytes"].as_u64().unwrap(), 5248);
    assert!(r["skipped_aliases"].as_u64().unwrap() >= 1);
    assert_eq!(children[0]["name"], "alpha-big");
    assert_eq!(children[0]["bytes"], 4096);
    assert_eq!(children[1]["name"], "beta-small");
    assert_eq!(children[1]["bytes"], 1024);

    // Table output also succeeds cleanly.
    let tbl = Command::new(hurld_bin())
        .args(["disk", "--root", root.to_str().unwrap(), "--top", "2"])
        .output()
        .unwrap();
    assert!(tbl.status.success());
    let text = String::from_utf8_lossy(&tbl.stdout);
    assert!(text.contains("hurld disk report"));
    assert!(text.contains("alpha-big"));
}

#[test]
fn disk_cli_truncates_when_max_entries_reached() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("ws");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("b")).unwrap();
    for i in 0..5 {
        fs::write(root.join("a").join(format!("f{i}")), vec![0u8; 64]).unwrap();
        fs::write(root.join("b").join(format!("g{i}")), vec![0u8; 64]).unwrap();
    }

    let out = Command::new(hurld_bin())
        .args([
            "disk",
            "--root",
            root.to_str().unwrap(),
            "--max-entries",
            "3",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["truncated"], true);
    assert_eq!(v["entries_scanned"], 3);
    assert_eq!(v["max_entries"], 3);
}

#[test]
fn nested_mount_device_is_attributed_separately() {
    let root = PathBuf::from("/root");
    let proj = root.join("proj");
    let src_file = proj.join("main.rs");
    let yolo = proj.join(".yolo");
    let yolo_cache = yolo.join("cache.bin");

    let mut metas = HashMap::new();
    metas.insert(
        root.clone(),
        EntryMeta {
            dev: 1,
            ino: 1,
            len: 0,
            is_dir: true,
            is_file: false,
        },
    );
    metas.insert(
        proj.clone(),
        EntryMeta {
            dev: 1,
            ino: 2,
            len: 0,
            is_dir: true,
            is_file: false,
        },
    );
    metas.insert(
        src_file.clone(),
        EntryMeta {
            dev: 1,
            ino: 3,
            len: 500,
            is_dir: false,
            is_file: true,
        },
    );
    // Separate device (st_dev=2) mounted at /root/proj/.yolo
    metas.insert(
        yolo.clone(),
        EntryMeta {
            dev: 2,
            ino: 10,
            len: 0,
            is_dir: true,
            is_file: false,
        },
    );
    metas.insert(
        yolo_cache.clone(),
        EntryMeta {
            dev: 2,
            ino: 11,
            len: 9000,
            is_dir: false,
            is_file: true,
        },
    );

    let mut dirs = HashMap::new();
    dirs.insert(root.clone(), vec![proj.clone()]);
    dirs.insert(proj.clone(), vec![src_file.clone(), yolo.clone()]);
    dirs.insert(yolo.clone(), vec![yolo_cache.clone()]);

    let res = scan_watch_roots_with(
        std::slice::from_ref(&root),
        10,
        100,
        10,
        |p: &Path| {
            metas
                .get(p)
                .copied()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        },
        |p: &Path| {
            dirs.get(p)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        },
    );

    assert!(!res.truncated);
    let r = &res.roots[0];
    assert_eq!(r.children.len(), 1);
    assert_eq!(r.children[0].name, "proj");
    assert_eq!(r.children[0].bytes, 500);
    assert_eq!(r.nested_mounts.len(), 1);
    assert_eq!(r.nested_mounts[0].path, "/root/proj/.yolo");
    assert_eq!(r.nested_mounts[0].parent_child, "proj");
    assert_eq!(r.nested_mounts[0].dev, 2);
    assert_eq!(r.nested_mounts[0].bytes, 9000);
}

#[test]
fn paths_json_works_under_readonly_home() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("ro-home");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o555)).unwrap();

    for args in [&["paths", "--json"][..], &["paths", "--output", "json"][..]] {
        let out = Command::new(hurld_bin())
            .args(args)
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_DATA_HOME", home.join("data"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["schema"], "hurld-paths/v1");
        assert!(
            v["metrics_log"]
                .as_str()
                .unwrap()
                .contains("metrics.ndjson")
        );
        assert!(v["alarms_log"].as_str().unwrap().contains("alarms.ndjson"));
        assert!(v["rules_path"].as_str().unwrap().contains("rules.toml"));
    }

    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn disk_and_paths_exit_cleanly_on_broken_pipe() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("empty");
    fs::create_dir_all(&root).unwrap();

    for cmd_args in [
        vec!["paths", "--json"],
        vec!["disk", "--root", root.to_str().unwrap(), "--json"],
    ] {
        let mut child = Command::new(hurld_bin())
            .args(&cmd_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Immediately drop stdout to trigger BrokenPipe.
        drop(child.stdout.take());
        let status = child.wait().unwrap();
        assert!(status.success(), "args={cmd_args:?} status={status}");
    }
}
