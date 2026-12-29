use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::cgroup::{default_metrics_log, default_rules_path, expand_tilde};
use crate::watchdog::load_rules;

pub const DOCTOR_SCHEMA: &str = "hurld-doctor/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    fn label(self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub required: bool,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl DoctorCheck {
    pub fn ok(id: impl Into<String>, required: bool, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            required,
            status: CheckStatus::Ok,
            detail: detail.into(),
            fix: None,
        }
    }

    pub fn problem(
        id: impl Into<String>,
        required: bool,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            required,
            status: if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub schema: &'static str,
    pub ok: bool,
    pub required_failed: usize,
    pub optional_warned: usize,
    pub exit_code: u8,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub rules: Option<PathBuf>,
    pub yeet_bin: PathBuf,
    pub state_dir: Option<PathBuf>,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            rules: None,
            yeet_bin: PathBuf::from("yeet"),
            state_dir: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DoctorProbeEnv {
    pub btf_path: PathBuf,
    pub path_dirs: Vec<PathBuf>,
    pub yeetd_sockets: Vec<PathBuf>,
}

impl DoctorProbeEnv {
    pub fn from_system() -> Self {
        let path_dirs = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        Self {
            btf_path: PathBuf::from("/sys/kernel/btf/vmlinux"),
            path_dirs,
            yeetd_sockets: vec![
                PathBuf::from("/run/yeetd.sock"),
                PathBuf::from("/var/run/yeetd.sock"),
            ],
        }
    }
}

/// Evaluate raw doctor checks into a summary report with exit code `0` or `4`.
pub fn evaluate_doctor(mut checks: Vec<DoctorCheck>) -> DoctorReport {
    let mut required_failed = 0usize;
    let mut optional_warned = 0usize;

    for check in &mut checks {
        if check.status != CheckStatus::Ok {
            if check.required {
                check.status = CheckStatus::Fail;
                required_failed += 1;
            } else {
                check.status = CheckStatus::Warn;
                optional_warned += 1;
            }
        }
    }

    let ok = required_failed == 0;
    let exit_code = if ok { 0 } else { 4 };

    DoctorReport {
        schema: DOCTOR_SCHEMA,
        ok,
        required_failed,
        optional_warned,
        exit_code,
        checks,
    }
}

/// Verify read-only write+execute access on an existing directory using `access(2)`
/// without creating files or directories.
#[cfg(unix)]
pub fn is_writable_path(path: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;

    // SAFETY: `c_path` is a valid NUL-terminated string; `access(2)` performs
    // a read-only permission check with zero filesystem side effects.
    let rc = unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // When running as root (uid 0 with CAP_DAC_OVERRIDE), `access(2)` may
    // succeed on 0555 directories. Treat modes with no write bits as read-only
    // so `doctor` and unprivileged daemon behavior agree.
    let meta = fs::metadata(path)?;
    if meta.permissions().mode() & 0o222 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory has no write permission bits",
        ));
    }

    Ok(())
}

#[cfg(not(unix))]
pub fn is_writable_path(path: &Path) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.permissions().readonly() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory is read-only",
        ));
    }
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is a valid NUL-terminated string; `access(X_OK)` checks
        // execute permission for the current real UID/GID without side effects.
        unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn has_path_separator(path: &Path) -> bool {
    path.components().count() > 1 || path.is_absolute()
}

fn find_in_path_dirs(name: &OsStr, path_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in path_dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn expand_if_tilde(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && (s == "~" || s.starts_with("~/"))
    {
        return expand_tilde(s);
    }
    path
}

pub fn check_btf(btf_path: &Path) -> DoctorCheck {
    match File::open(btf_path) {
        Ok(_) => DoctorCheck::ok("btf", true, format!("{} readable", btf_path.display())),
        Err(e) => DoctorCheck::problem(
            "btf",
            true,
            format!("cannot open {}: {e}", btf_path.display()),
            "Kernel BTF unavailable (e.g., container or kernel built without CONFIG_DEBUG_INFO_BTF); run on a BTF-enabled Linux host.",
        ),
    }
}

pub fn check_yeet(
    yeet_bin: &Path,
    path_dirs: &[PathBuf],
    fallback_bin: Option<&Path>,
) -> DoctorCheck {
    let expanded = expand_if_tilde(yeet_bin.to_path_buf());
    if has_path_separator(&expanded) {
        if is_executable_file(&expanded) {
            return DoctorCheck::ok("yeet", true, format!("{} executable", expanded.display()));
        }
        return DoctorCheck::problem(
            "yeet",
            true,
            format!("{} is not an executable file", expanded.display()),
            "Install yeet or pass --yeet-bin <PATH>.",
        );
    }

    if let Some(found) = find_in_path_dirs(expanded.as_os_str(), path_dirs) {
        return DoctorCheck::ok("yeet", true, format!("{} executable", found.display()));
    }

    if expanded == Path::new("yeet")
        && let Some(fb) = fallback_bin
        && is_executable_file(fb)
    {
        return DoctorCheck::ok("yeet", true, format!("{} executable", fb.display()));
    }

    DoctorCheck::problem(
        "yeet",
        true,
        format!("{} not found on PATH or /usr/bin/yeet", expanded.display()),
        "Install yeet or pass --yeet-bin <PATH>.",
    )
}

fn check_yeetd(path_dirs: &[PathBuf], sockets: &[PathBuf]) -> DoctorCheck {
    if let Some(found) = find_in_path_dirs(OsStr::new("yeetd"), path_dirs) {
        return DoctorCheck::ok("yeetd", false, format!("{} executable", found.display()));
    }
    for sock in sockets {
        if let Ok(meta) = fs::metadata(sock) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if meta.file_type().is_socket() {
                    return DoctorCheck::ok(
                        "yeetd",
                        false,
                        format!("socket {} present", sock.display()),
                    );
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                return DoctorCheck::ok(
                    "yeetd",
                    false,
                    format!("socket {} present", sock.display()),
                );
            }
        }
    }
    DoctorCheck::problem(
        "yeetd",
        false,
        "yeetd not found on PATH and no yeetd socket present",
        "Start yeetd.service on the host before running hurld run.",
    )
}

pub fn check_rules(rules: Option<&Path>) -> DoctorCheck {
    let rules_path = rules
        .map(|p| expand_if_tilde(p.to_path_buf()))
        .unwrap_or_else(default_rules_path);
    match load_rules(&rules_path) {
        Ok(cfg) => DoctorCheck::ok(
            "rules",
            true,
            format!("{} ({} rule(s))", rules_path.display(), cfg.rules.len()),
        ),
        Err(e) => DoctorCheck::problem(
            "rules",
            true,
            format!("{}: {e}", rules_path.display()),
            "Fix TOML syntax or create/pass a valid --rules <PATH>.",
        ),
    }
}

fn check_state_dir(state_dir: Option<&Path>) -> DoctorCheck {
    let target = state_dir
        .map(|p| expand_if_tilde(p.to_path_buf()))
        .unwrap_or_else(|| {
            default_metrics_log()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });

    if let Ok(meta) = fs::metadata(&target) {
        if !meta.is_dir() {
            return DoctorCheck::problem(
                "state_dir",
                true,
                format!("{} exists but is not a directory", target.display()),
                "Grant write permission to the state directory or pass --state-dir <PATH> under a writable directory.",
            );
        }
        return match is_writable_path(&target) {
            Ok(()) => DoctorCheck::ok("state_dir", true, format!("{} writable", target.display())),
            Err(e) => DoctorCheck::problem(
                "state_dir",
                true,
                format!("{} not writable: {e}", target.display()),
                "Grant write permission to the state directory or pass --state-dir <PATH> under a writable directory.",
            ),
        };
    }

    // Detect dangling symlinks explicitly instead of walking up to a writable ancestor.
    if let Ok(sym_meta) = fs::symlink_metadata(&target)
        && sym_meta.file_type().is_symlink()
    {
        return DoctorCheck::problem(
            "state_dir",
            true,
            format!("{} is a dangling symlink", target.display()),
            "Fix or remove the dangling symlink, or pass --state-dir <PATH> under a writable directory.",
        );
    }

    // Target does not exist yet: walk up to nearest existing ancestor without creating anything.
    for raw_ancestor in target.ancestors().skip(1) {
        let ancestor = if raw_ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_ancestor
        };
        if let Ok(meta) = fs::metadata(ancestor) {
            if !meta.is_dir() {
                return DoctorCheck::problem(
                    "state_dir",
                    true,
                    format!(
                        "nearest existing ancestor {} is not a directory",
                        ancestor.display()
                    ),
                    "Grant write permission to the state directory or pass --state-dir <PATH> under a writable directory.",
                );
            }
            return match is_writable_path(ancestor) {
                Ok(()) => DoctorCheck::ok(
                    "state_dir",
                    true,
                    format!(
                        "{} does not exist yet; ancestor {} writable",
                        target.display(),
                        ancestor.display()
                    ),
                ),
                Err(e) => DoctorCheck::problem(
                    "state_dir",
                    true,
                    format!(
                        "{} does not exist and ancestor {} is not writable: {e}",
                        target.display(),
                        ancestor.display()
                    ),
                    "Grant write permission to the state directory or pass --state-dir <PATH> under a writable directory.",
                ),
            };
        }
    }

    DoctorCheck::problem(
        "state_dir",
        true,
        format!("no existing ancestor found for {}", target.display()),
        "Grant write permission to the state directory or pass --state-dir <PATH> under a writable directory.",
    )
}

fn check_optional_tool(id: &str, bin_name: &str, path_dirs: &[PathBuf], fix: &str) -> DoctorCheck {
    if let Some(found) = find_in_path_dirs(OsStr::new(bin_name), path_dirs) {
        DoctorCheck::ok(id, false, format!("{} executable", found.display()))
    } else {
        DoctorCheck::problem(id, false, format!("{bin_name} not found on PATH"), fix)
    }
}

pub fn run_doctor(opts: &DoctorOptions) -> DoctorReport {
    let env = DoctorProbeEnv::from_system();
    run_doctor_with_env(opts, &env, Some(Path::new("/usr/bin/yeet")))
}

pub fn run_doctor_with_env(
    opts: &DoctorOptions,
    env: &DoctorProbeEnv,
    yeet_fallback: Option<&Path>,
) -> DoctorReport {
    let checks = vec![
        check_btf(&env.btf_path),
        check_yeet(&opts.yeet_bin, &env.path_dirs, yeet_fallback),
        check_yeetd(&env.path_dirs, &env.yeetd_sockets),
        check_rules(opts.rules.as_deref()),
        check_state_dir(opts.state_dir.as_deref()),
        check_optional_tool(
            "clang",
            "clang",
            &env.path_dirs,
            "Required only for building eBPF objects (make bpf); not needed if prebuilt .bpf.o files are installed.",
        ),
        check_optional_tool(
            "bpftool",
            "bpftool",
            &env.path_dirs,
            "Required only for generating bpf/vmlinux.h (make bpf); not needed if prebuilt .bpf.o files are installed.",
        ),
    ];
    evaluate_doctor(checks)
}

pub fn format_doctor_table(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    for check in &report.checks {
        let req = if check.required {
            "required"
        } else {
            "optional"
        };
        lines.push(format!(
            "{:<5} {:<10} [{}] {}",
            check.status.label(),
            check.id,
            req,
            check.detail
        ));
        if let Some(fix) = &check.fix {
            lines.push(format!("                 fix: {fix}"));
        }
    }
    let total_required = report.checks.iter().filter(|c| c.required).count();
    let passed_required = total_required.saturating_sub(report.required_failed);
    lines.push(format!(
        "Summary: {passed_required}/{total_required} required passed, {} failed, {} optional warned (exit {})",
        report.required_failed, report.optional_warned, report.exit_code
    ));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn evaluate_doctor_computes_ok_warn_and_fail_counts() {
        let healthy = evaluate_doctor(vec![
            DoctorCheck::ok("btf", true, "ok"),
            DoctorCheck::ok("yeet", true, "ok"),
        ]);
        assert!(healthy.ok);
        assert_eq!(healthy.required_failed, 0);
        assert_eq!(healthy.optional_warned, 0);
        assert_eq!(healthy.exit_code, 0);
        assert_eq!(healthy.schema, DOCTOR_SCHEMA);

        let warn_only = evaluate_doctor(vec![
            DoctorCheck::ok("btf", true, "ok"),
            DoctorCheck::problem("clang", false, "missing", "install clang"),
        ]);
        assert!(warn_only.ok);
        assert_eq!(warn_only.required_failed, 0);
        assert_eq!(warn_only.optional_warned, 1);
        assert_eq!(warn_only.exit_code, 0);

        let req_fail = evaluate_doctor(vec![
            DoctorCheck::problem("btf", true, "missing", "need btf"),
            DoctorCheck::problem("clang", false, "missing", "install clang"),
        ]);
        assert!(!req_fail.ok);
        assert_eq!(req_fail.required_failed, 1);
        assert_eq!(req_fail.optional_warned, 1);
        assert_eq!(req_fail.exit_code, 4);
    }

    #[test]
    fn state_dir_ancestor_writability_has_zero_side_effects() {
        let dir = tempdir().unwrap();

        // Non-existent nested child under writable dir passes without creating anything.
        let nested = dir.path().join("does/not/exist/yet");
        let ok_check = check_state_dir(Some(&nested));
        assert_eq!(ok_check.status, CheckStatus::Ok, "{ok_check:?}");
        assert!(!dir.path().join("does").exists());

        // Non-existent child under 0555 read-only parent fails without creating anything.
        let ro_parent = dir.path().join("ro-parent");
        fs::create_dir_all(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_child = ro_parent.join("sub/hurld");
        let fail_check = check_state_dir(Some(&ro_child));
        assert_eq!(fail_check.status, CheckStatus::Fail, "{fail_check:?}");
        assert!(!ro_parent.join("sub").exists());

        // Restore permissions for cleanup.
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn run_doctor_with_env_covers_healthy_and_optional_warn() {
        let dir = tempdir().unwrap();
        let btf = dir.path().join("vmlinux");
        fs::write(&btf, b"btf").unwrap();

        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let yeet = bin_dir.join("yeet");
        fs::write(&yeet, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&yeet, fs::Permissions::from_mode(0o755)).unwrap();

        let rules = dir.path().join("rules.toml");
        fs::write(&rules, "[defaults]\n").unwrap();

        let state_dir = dir.path().join("state");

        let env = DoctorProbeEnv {
            btf_path: btf,
            path_dirs: vec![bin_dir],
            yeetd_sockets: vec![dir.path().join("no-yeetd.sock")],
        };
        let opts = DoctorOptions {
            rules: Some(rules),
            yeet_bin: PathBuf::from("yeet"),
            state_dir: Some(state_dir.clone()),
        };

        let report = run_doctor_with_env(&opts, &env, None);
        assert!(report.ok);
        assert_eq!(report.exit_code, 0);
        assert_eq!(report.required_failed, 0);
        assert_eq!(report.optional_warned, 3); // yeetd, clang, bpftool
        assert!(!state_dir.exists());
    }
}
