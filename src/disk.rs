use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::schema::DiskSample;

pub const SCHEMA_DISK: &str = "hurld-disk/v1";
pub const DEFAULT_DISK_TOP: usize = 20;
pub const DEFAULT_DISK_MAX_ENTRIES: u64 = 200_000;
pub const DEFAULT_DISK_MAX_DEPTH: usize = 64;
const GIB: f64 = 1_073_741_824.0;

pub const ERROR_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Raw filesystem block statistics returned by `statvfs(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatvfsData {
    pub f_frsize: u64,
    pub f_bsize: u64,
    pub f_blocks: u64,
    pub f_bavail: u64,
}

/// Query `libc::statvfs` for a mountpoint path.
#[cfg(unix)]
pub fn statvfs_path(path: &str) -> io::Result<StatvfsData> {
    let c_path = CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mountpoint contains NUL byte"))?;
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(StatvfsData {
        f_frsize: buf.f_frsize as u64,
        f_bsize: buf.f_bsize as u64,
        f_blocks: buf.f_blocks as u64,
        f_bavail: buf.f_bavail as u64,
    })
}

#[cfg(not(unix))]
pub fn statvfs_path(_path: &str) -> io::Result<StatvfsData> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "statvfs is only supported on Unix platforms",
    ))
}

/// Compute a `DiskSample` from `statvfs(2)` statistics using unprivileged `f_bavail` headroom.
pub fn disk_sample_from_statvfs(mount: &str, data: StatvfsData) -> DiskSample {
    let block_size = if data.f_frsize > 0 {
        data.f_frsize
    } else {
        data.f_bsize
    };
    let total_bytes = data.f_blocks.saturating_mul(block_size);
    let avail_bytes = data.f_bavail.saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(avail_bytes);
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

/// Stateful mountpoint sampler with per-mount rate-limited error logging.
#[derive(Debug)]
pub struct DiskSampler {
    last_error_log: HashMap<String, Instant>,
    error_interval: Duration,
}

impl Default for DiskSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskSampler {
    pub fn new() -> Self {
        Self::with_error_interval(ERROR_LOG_INTERVAL)
    }

    pub fn with_error_interval(error_interval: Duration) -> Self {
        Self {
            last_error_log: HashMap::new(),
            error_interval,
        }
    }

    /// Sample unique configured mountpoints via `libc::statvfs`.
    /// Returns immediately with zero syscalls when `mountpoints` is empty.
    pub fn sample_mountpoints(&mut self, mountpoints: &[String]) -> Vec<DiskSample> {
        if mountpoints.is_empty() {
            return Vec::new();
        }
        self.sample_mountpoints_with(mountpoints, Instant::now(), statvfs_path, |mount, err| {
            eprintln!("hurld: statvfs failed for {mount}: {err}");
        })
    }

    /// Sample unique configured mountpoints with an injectable `statvfs` closure and error logger.
    pub fn sample_mountpoints_with<F, E>(
        &mut self,
        mountpoints: &[String],
        now: Instant,
        mut stat_fn: F,
        mut err_log: E,
    ) -> Vec<DiskSample>
    where
        F: FnMut(&str) -> io::Result<StatvfsData>,
        E: FnMut(&str, &io::Error),
    {
        if mountpoints.is_empty() {
            return Vec::new();
        }

        let mut seen: HashSet<&str> = HashSet::new();
        let mut samples = Vec::new();

        for mount in mountpoints {
            if !seen.insert(mount.as_str()) {
                continue;
            }
            match stat_fn(mount) {
                Ok(data) => {
                    samples.push(disk_sample_from_statvfs(mount, data));
                }
                Err(err) => {
                    let should_log = self.last_error_log.get(mount.as_str()).is_none_or(|prev| {
                        now.saturating_duration_since(*prev) >= self.error_interval
                    });
                    if should_log {
                        self.last_error_log.insert(mount.clone(), now);
                        err_log(mount, &err);
                    }
                }
            }
        }

        samples
    }
}

/// Disk attribution report emitted by `hurld disk`.
#[derive(Debug, Clone, Serialize)]
pub struct DiskReport {
    pub schema: String,
    pub ts: String,
    pub mounts: Vec<DiskSample>,
    pub roots: Vec<RootDiskUsage>,
    pub entries_scanned: u64,
    pub max_entries: u64,
    pub truncated: bool,
}

/// Aggregated disk usage for a configured `watch_dirs` root.
#[derive(Debug, Clone, Serialize)]
pub struct RootDiskUsage {
    pub root: String,
    pub dev: u64,
    pub total_bytes: u64,
    pub children: Vec<DirUsage>,
    pub nested_mounts: Vec<NestedMountUsage>,
    pub skipped_aliases: u64,
    pub errors: u64,
}

/// Size attribution for an immediate child entry under a `watch_dirs` root.
#[derive(Debug, Clone, Serialize)]
pub struct DirUsage {
    pub path: String,
    pub name: String,
    pub dev: u64,
    pub bytes: u64,
    pub gib: f64,
    pub files: u64,
}

/// Size attribution for a nested mountpoint (different `st_dev`) encountered while scanning a root.
#[derive(Debug, Clone, Serialize)]
pub struct NestedMountUsage {
    pub path: String,
    pub parent_child: String,
    pub dev: u64,
    pub bytes: u64,
    pub gib: f64,
    pub files: u64,
}

/// Filesystem metadata snapshot used by the injectable disk attribution walker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryMeta {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub is_dir: bool,
    pub is_file: bool,
}

/// Result of scanning a list of `watch_dirs` roots.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub roots: Vec<RootDiskUsage>,
    pub entries_scanned: u64,
    pub truncated: bool,
}

fn bytes_to_gib(bytes: u64) -> f64 {
    ((bytes as f64 / GIB) * 1000.0).round() / 1000.0
}

fn real_root_meta(path: &Path) -> io::Result<EntryMeta> {
    let m = fs::metadata(path)?;
    let ft = m.file_type();
    Ok(EntryMeta {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
        is_dir: ft.is_dir(),
        is_file: ft.is_file(),
    })
}

fn real_meta(path: &Path) -> io::Result<EntryMeta> {
    let m = fs::symlink_metadata(path)?;
    let ft = m.file_type();
    Ok(EntryMeta {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
        is_dir: ft.is_dir(),
        is_file: ft.is_file(),
    })
}

fn real_read_dir(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(path)? {
        out.push(entry?.path());
    }
    out.sort();
    Ok(out)
}

/// Scan immediate children of each `watch_dirs` root with global `(dev, ino)` deduplication,
/// separate attribution for nested mount devices, and strict `max_entries` / `max_depth` bounds.
pub fn scan_watch_roots(
    roots: &[PathBuf],
    top: usize,
    max_entries: u64,
    max_depth: usize,
) -> ScanResult {
    scan_watch_roots_with_root_meta(
        roots,
        top,
        max_entries,
        max_depth,
        real_root_meta,
        real_meta,
        real_read_dir,
    )
}

/// Injectable variant of [`scan_watch_roots`] for deterministic unit testing.
pub fn scan_watch_roots_with<M, R>(
    roots: &[PathBuf],
    top: usize,
    max_entries: u64,
    max_depth: usize,
    mut meta_fn: M,
    read_dir_fn: R,
) -> ScanResult
where
    M: FnMut(&Path) -> io::Result<EntryMeta>,
    R: FnMut(&Path) -> io::Result<Vec<PathBuf>>,
{
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    let mut entries_scanned: u64 = 0;
    let mut truncated = false;
    let mut root_usages = Vec::new();
    let mut read_dir_fn = read_dir_fn;

    for root in roots {
        if entries_scanned >= max_entries {
            truncated = true;
            break;
        }
        let root_meta = match meta_fn(root) {
            Ok(m) => m,
            Err(_) => {
                root_usages.push(RootDiskUsage {
                    root: root.display().to_string(),
                    dev: 0,
                    total_bytes: 0,
                    children: Vec::new(),
                    nested_mounts: Vec::new(),
                    skipped_aliases: 0,
                    errors: 1,
                });
                continue;
            }
        };
        scan_single_root(
            root,
            root_meta,
            top,
            max_entries,
            max_depth,
            &mut visited,
            &mut entries_scanned,
            &mut truncated,
            &mut root_usages,
            &mut meta_fn,
            &mut read_dir_fn,
        );
    }

    ScanResult {
        roots: root_usages,
        entries_scanned,
        truncated,
    }
}

fn scan_watch_roots_with_root_meta<RM, M, R>(
    roots: &[PathBuf],
    top: usize,
    max_entries: u64,
    max_depth: usize,
    mut root_meta_fn: RM,
    mut meta_fn: M,
    mut read_dir_fn: R,
) -> ScanResult
where
    RM: FnMut(&Path) -> io::Result<EntryMeta>,
    M: FnMut(&Path) -> io::Result<EntryMeta>,
    R: FnMut(&Path) -> io::Result<Vec<PathBuf>>,
{
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    let mut entries_scanned: u64 = 0;
    let mut truncated = false;
    let mut root_usages = Vec::new();

    for root in roots {
        if entries_scanned >= max_entries {
            truncated = true;
            break;
        }
        let root_meta = match root_meta_fn(root) {
            Ok(m) => m,
            Err(_) => {
                root_usages.push(RootDiskUsage {
                    root: root.display().to_string(),
                    dev: 0,
                    total_bytes: 0,
                    children: Vec::new(),
                    nested_mounts: Vec::new(),
                    skipped_aliases: 0,
                    errors: 1,
                });
                continue;
            }
        };
        scan_single_root(
            root,
            root_meta,
            top,
            max_entries,
            max_depth,
            &mut visited,
            &mut entries_scanned,
            &mut truncated,
            &mut root_usages,
            &mut meta_fn,
            &mut read_dir_fn,
        );
    }

    ScanResult {
        roots: root_usages,
        entries_scanned,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_single_root<M, R>(
    root: &Path,
    root_meta: EntryMeta,
    top: usize,
    max_entries: u64,
    max_depth: usize,
    visited: &mut HashSet<(u64, u64)>,
    entries_scanned: &mut u64,
    truncated: &mut bool,
    root_usages: &mut Vec<RootDiskUsage>,
    meta_fn: &mut M,
    read_dir_fn: &mut R,
) where
    M: FnMut(&Path) -> io::Result<EntryMeta>,
    R: FnMut(&Path) -> io::Result<Vec<PathBuf>>,
{
    visited.insert((root_meta.dev, root_meta.ino));

    let mut root_usage = RootDiskUsage {
        root: root.display().to_string(),
        dev: root_meta.dev,
        total_bytes: 0,
        children: Vec::new(),
        nested_mounts: Vec::new(),
        skipped_aliases: 0,
        errors: 0,
    };

    let children_paths = match read_dir_fn(root) {
        Ok(list) => list,
        Err(_) => {
            root_usage.errors += 1;
            root_usages.push(root_usage);
            return;
        }
    };

    for child_path in children_paths {
        if *entries_scanned >= max_entries {
            *truncated = true;
            break;
        }
        let child_meta = match meta_fn(&child_path) {
            Ok(m) => m,
            Err(_) => {
                root_usage.errors += 1;
                continue;
            }
        };
        *entries_scanned += 1;

        let name = child_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| child_path.display().to_string());

        if !visited.insert((child_meta.dev, child_meta.ino)) {
            root_usage.skipped_aliases += 1;
            continue;
        }

        let mut child_bytes = 0u64;
        let mut child_files = 0u64;
        let mut nested_map: HashMap<PathBuf, NestedMountUsage> = HashMap::new();

        if child_meta.is_file {
            if child_meta.dev != root_meta.dev {
                root_usage.nested_mounts.push(NestedMountUsage {
                    path: child_path.display().to_string(),
                    parent_child: name.clone(),
                    dev: child_meta.dev,
                    bytes: child_meta.len,
                    gib: bytes_to_gib(child_meta.len),
                    files: 1,
                });
            } else {
                child_bytes = child_bytes.saturating_add(child_meta.len);
                child_files += 1;
            }
        } else if child_meta.is_dir {
            if max_depth == 0 {
                *truncated = true;
            } else if child_meta.dev != root_meta.dev {
                let mut n_bytes = 0u64;
                let mut n_files = 0u64;
                walk_dir_bucket(
                    &child_path,
                    child_meta.dev,
                    &name,
                    1,
                    max_depth,
                    max_entries,
                    entries_scanned,
                    truncated,
                    visited,
                    &mut root_usage.skipped_aliases,
                    &mut root_usage.errors,
                    &mut n_bytes,
                    &mut n_files,
                    &mut nested_map,
                    meta_fn,
                    read_dir_fn,
                );
                root_usage.nested_mounts.push(NestedMountUsage {
                    path: child_path.display().to_string(),
                    parent_child: name.clone(),
                    dev: child_meta.dev,
                    bytes: n_bytes,
                    gib: bytes_to_gib(n_bytes),
                    files: n_files,
                });
            } else {
                walk_dir_bucket(
                    &child_path,
                    child_meta.dev,
                    &name,
                    1,
                    max_depth,
                    max_entries,
                    entries_scanned,
                    truncated,
                    visited,
                    &mut root_usage.skipped_aliases,
                    &mut root_usage.errors,
                    &mut child_bytes,
                    &mut child_files,
                    &mut nested_map,
                    meta_fn,
                    read_dir_fn,
                );
            }
        }

        for (_, nm) in nested_map {
            root_usage.nested_mounts.push(nm);
        }

        if child_meta.dev == root_meta.dev {
            root_usage.total_bytes = root_usage.total_bytes.saturating_add(child_bytes);
            root_usage.children.push(DirUsage {
                path: child_path.display().to_string(),
                name,
                dev: child_meta.dev,
                bytes: child_bytes,
                gib: bytes_to_gib(child_bytes),
                files: child_files,
            });
        }
    }

    root_usage
        .children
        .sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    root_usage.children.truncate(top);
    root_usage
        .nested_mounts
        .sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    root_usages.push(root_usage);
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_bucket<M, R>(
    dir: &Path,
    bucket_dev: u64,
    parent_child: &str,
    depth: usize,
    max_depth: usize,
    max_entries: u64,
    entries_scanned: &mut u64,
    truncated: &mut bool,
    visited: &mut HashSet<(u64, u64)>,
    skipped_aliases: &mut u64,
    errors: &mut u64,
    bucket_bytes: &mut u64,
    bucket_files: &mut u64,
    nested_map: &mut HashMap<PathBuf, NestedMountUsage>,
    meta_fn: &mut M,
    read_dir_fn: &mut R,
) where
    M: FnMut(&Path) -> io::Result<EntryMeta>,
    R: FnMut(&Path) -> io::Result<Vec<PathBuf>>,
{
    if depth > max_depth || *entries_scanned >= max_entries {
        *truncated = true;
        return;
    }

    let entries = match read_dir_fn(dir) {
        Ok(e) => e,
        Err(_) => {
            *errors += 1;
            return;
        }
    };

    for entry_path in entries {
        if *entries_scanned >= max_entries {
            *truncated = true;
            return;
        }
        let meta = match meta_fn(&entry_path) {
            Ok(m) => m,
            Err(_) => {
                *errors += 1;
                continue;
            }
        };
        *entries_scanned += 1;

        if !visited.insert((meta.dev, meta.ino)) {
            *skipped_aliases += 1;
            continue;
        }

        if meta.dev != bucket_dev {
            let mut n_bytes = 0u64;
            let mut n_files = 0u64;
            if meta.is_file {
                n_bytes = meta.len;
                n_files = 1;
            } else if meta.is_dir {
                walk_dir_bucket(
                    &entry_path,
                    meta.dev,
                    parent_child,
                    depth + 1,
                    max_depth,
                    max_entries,
                    entries_scanned,
                    truncated,
                    visited,
                    skipped_aliases,
                    errors,
                    &mut n_bytes,
                    &mut n_files,
                    nested_map,
                    meta_fn,
                    read_dir_fn,
                );
            }
            let entry = nested_map
                .entry(entry_path.clone())
                .or_insert_with(|| NestedMountUsage {
                    path: entry_path.display().to_string(),
                    parent_child: parent_child.to_string(),
                    dev: meta.dev,
                    bytes: 0,
                    gib: 0.0,
                    files: 0,
                });
            entry.bytes = entry.bytes.saturating_add(n_bytes);
            entry.gib = bytes_to_gib(entry.bytes);
            entry.files += n_files;
            continue;
        }

        if meta.is_file {
            *bucket_bytes = bucket_bytes.saturating_add(meta.len);
            *bucket_files += 1;
        } else if meta.is_dir {
            walk_dir_bucket(
                &entry_path,
                bucket_dev,
                parent_child,
                depth + 1,
                max_depth,
                max_entries,
                entries_scanned,
                truncated,
                visited,
                skipped_aliases,
                errors,
                bucket_bytes,
                bucket_files,
                nested_map,
                meta_fn,
                read_dir_fn,
            );
        }
    }
}

/// Format a [`DiskReport`] as a concise human-readable table.
pub fn format_disk_table(report: &DiskReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "hurld disk report ({}, scanned={}/{}{})",
        report.ts,
        report.entries_scanned,
        report.max_entries,
        if report.truncated { ", truncated" } else { "" }
    ));

    if !report.mounts.is_empty() {
        lines.push("Mounts:".to_string());
        for m in &report.mounts {
            lines.push(format!(
                "  {:<24} {:>6.2}% free  {:>8.2} GiB avail / {:>8.2} GiB total",
                m.mount,
                m.free_pct,
                bytes_to_gib(m.avail_bytes),
                bytes_to_gib(m.total_bytes),
            ));
        }
    }

    for r in &report.roots {
        lines.push(format!(
            "Root: {} (dev={}, total={:.3} GiB, skipped_aliases={}, errors={})",
            r.root,
            r.dev,
            bytes_to_gib(r.total_bytes),
            r.skipped_aliases,
            r.errors
        ));
        for c in &r.children {
            lines.push(format!(
                "  {:<32} {:>9.3} GiB  {:>8} files",
                c.name, c.gib, c.files
            ));
        }
        if !r.nested_mounts.is_empty() {
            lines.push("  Nested mounts (separate st_dev):".to_string());
            for n in &r.nested_mounts {
                lines.push(format!(
                    "    {:<30} dev={}  {:>9.3} GiB  {:>8} files",
                    n.path, n.dev, n.gib, n.files
                ));
            }
        }
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_mountpoints_skips_sampling_completely() {
        let mut sampler = DiskSampler::new();
        let mut calls = 0usize;
        let out = sampler.sample_mountpoints_with(
            &[],
            Instant::now(),
            |_| {
                calls += 1;
                Ok(StatvfsData {
                    f_frsize: 4096,
                    f_bsize: 4096,
                    f_blocks: 100,
                    f_bavail: 50,
                })
            },
            |_, _| panic!("should not log"),
        );
        assert!(out.is_empty());
        assert_eq!(calls, 0);
    }

    #[test]
    fn computes_unprivileged_headroom_and_f_bsize_fallback() {
        let s = disk_sample_from_statvfs(
            "/",
            StatvfsData {
                f_frsize: 4096,
                f_bsize: 8192,
                f_blocks: 1000,
                f_bavail: 123,
            },
        );
        assert_eq!(s.mount, "/");
        assert_eq!(s.total_bytes, 4_096_000);
        assert_eq!(s.avail_bytes, 503_808);
        assert_eq!(s.used_bytes, 3_592_192);
        assert_eq!(s.free_pct, 12.3);

        let fallback = disk_sample_from_statvfs(
            "/data",
            StatvfsData {
                f_frsize: 0,
                f_bsize: 4096,
                f_blocks: 200,
                f_bavail: 50,
            },
        );
        assert_eq!(fallback.total_bytes, 819_200);
        assert_eq!(fallback.avail_bytes, 204_800);
        assert_eq!(fallback.used_bytes, 614_400);
        assert_eq!(fallback.free_pct, 25.0);

        let zero_blocks = disk_sample_from_statvfs(
            "/proc",
            StatvfsData {
                f_frsize: 4096,
                f_bsize: 4096,
                f_blocks: 0,
                f_bavail: 0,
            },
        );
        assert_eq!(zero_blocks.total_bytes, 0);
        assert_eq!(zero_blocks.avail_bytes, 0);
        assert_eq!(zero_blocks.used_bytes, 0);
        assert_eq!(zero_blocks.free_pct, 0.0);
    }

    #[test]
    fn deduplicates_mountpoints_preserving_order() {
        let mut sampler = DiskSampler::new();
        let mounts = vec![
            "/".to_string(),
            "/var".to_string(),
            "/".to_string(),
            "/home".to_string(),
            "/var".to_string(),
        ];
        let mut sampled_paths = Vec::new();
        let out = sampler.sample_mountpoints_with(
            &mounts,
            Instant::now(),
            |m| {
                sampled_paths.push(m.to_string());
                Ok(StatvfsData {
                    f_frsize: 4096,
                    f_bsize: 4096,
                    f_blocks: 100,
                    f_bavail: 50,
                })
            },
            |_, _| panic!("unexpected error"),
        );
        assert_eq!(sampled_paths, vec!["/", "/var", "/home"]);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].mount, "/");
        assert_eq!(out[1].mount, "/var");
        assert_eq!(out[2].mount, "/home");
    }

    #[test]
    fn rate_limits_statvfs_errors_and_continues_other_mounts() {
        let mut sampler = DiskSampler::new();
        let mounts = vec!["/missing".to_string(), "/".to_string()];
        let t0 = Instant::now();
        let mut logged = Vec::new();

        let out1 = sampler.sample_mountpoints_with(
            &mounts,
            t0,
            |m| {
                if m == "/missing" {
                    Err(io::Error::from_raw_os_error(libc::ENOENT))
                } else {
                    Ok(StatvfsData {
                        f_frsize: 4096,
                        f_bsize: 4096,
                        f_blocks: 100,
                        f_bavail: 80,
                    })
                }
            },
            |m, _| logged.push(m.to_string()),
        );
        assert_eq!(out1.len(), 1);
        assert_eq!(out1[0].mount, "/");
        assert_eq!(logged, vec!["/missing"]);

        // Within 60s: error is suppressed, "/" still sampled
        let out2 = sampler.sample_mountpoints_with(
            &mounts,
            t0 + Duration::from_secs(30),
            |m| {
                if m == "/missing" {
                    Err(io::Error::from_raw_os_error(libc::ENOENT))
                } else {
                    Ok(StatvfsData {
                        f_frsize: 4096,
                        f_bsize: 4096,
                        f_blocks: 100,
                        f_bavail: 80,
                    })
                }
            },
            |m, _| logged.push(m.to_string()),
        );
        assert_eq!(out2.len(), 1);
        assert_eq!(logged.len(), 1);

        // At >= 60s: logs again
        let out3 = sampler.sample_mountpoints_with(
            &mounts,
            t0 + Duration::from_secs(60),
            |m| {
                if m == "/missing" {
                    Err(io::Error::from_raw_os_error(libc::ENOENT))
                } else {
                    Ok(StatvfsData {
                        f_frsize: 4096,
                        f_bsize: 4096,
                        f_blocks: 100,
                        f_bavail: 80,
                    })
                }
            },
            |m, _| logged.push(m.to_string()),
        );
        assert_eq!(out3.len(), 1);
        assert_eq!(logged, vec!["/missing", "/missing"]);
    }
}
