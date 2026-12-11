use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::time::{Duration, Instant};

use crate::schema::DiskSample;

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
