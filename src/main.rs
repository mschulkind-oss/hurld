use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use clap::{ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use hurld::cgroup::{
    CgroupRefreshPolicy, build_cgroup_map, default_alarms_log, default_deep_probe_script,
    default_metrics_log, default_rules_path, default_yeet_script, expand_tilde,
};
use hurld::cli_docs::{build_docs_json, build_schema_v1, format_docs_index, format_docs_reference};
use hurld::disk::{
    DEFAULT_DISK_MAX_DEPTH, DEFAULT_DISK_MAX_ENTRIES, DEFAULT_DISK_TOP, DiskReport, DiskSampler,
    SCHEMA_DISK, format_disk_table, scan_watch_roots,
};
use hurld::doctor::{DoctorOptions, format_doctor_table, run_doctor};
use hurld::explain::{evaluate_explain, format_explain_human};
use hurld::schema::{DiskSample, Hotspot, PerfRecord, SCHEMA_PERF};
use hurld::signal::{
    DEFAULT_SHUTDOWN_GRACE_MS, SignalEvent, SignalPipe, poll_fds, send_pgid_signal, set_nonblocking,
};
use hurld::sink::{DEFAULT_MAX_BYTES, RotatingSink};
use hurld::summary::{SummaryMode, build_summary_report, format_summary_table, load_records};
use hurld::tailer::LogTailer;
use hurld::watchdog::{
    DeepProbeRunner, WatchdogEngine, dispatch_alarm, dispatch_triggered_alarm_checked, load_rules,
};

const ROOT_AFTER_HELP: &str = "\
Examples:
  hurld doctor
  hurld run --rules rules.toml
  hurld summary --window-min 10 --json
  hurld watch --rules rules.toml --window-min 10

More:
  hurld docs                Task-grouped command index
  hurld docs --output json  Machine-readable command and flag index";

#[derive(Parser)]
#[command(
    name = "hurld",
    version,
    about = "Always-on eBPF host performance telemetry and sustained-window alarm watchdog",
    after_help = ROOT_AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Spawn yeet collector, write rotating NDJSON log, and evaluate watchdog rules in-process
    Run {
        #[arg(long, default_value = "yeet")]
        yeet_bin: PathBuf,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long, default_value_t = 10_000)]
        interval_ms: u64,
        #[arg(long, default_value_t = 25)]
        top: usize,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        deep_probe_script: Option<PathBuf>,
    },
    /// Evaluate sustained-window alarm rules over metrics.ndjson
    Watch {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        follow: bool,
        #[arg(long, default_value_t = 10.0)]
        window_min: f64,
        #[arg(long, default_value = "yeet")]
        yeet_bin: PathBuf,
        #[arg(long)]
        deep_probe_script: Option<PathBuf>,
    },
    /// Summarize recent hurld telemetry
    Summary {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value_t = 5.0)]
        window_min: f64,
        #[arg(long, value_enum, default_value_t = CliSummaryMode::Host)]
        mode: CliSummaryMode,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Report mountpoint headroom and top per-directory disk usage (read-only)
    Disk {
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        #[arg(long = "mounts")]
        mounts: Vec<String>,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_DISK_TOP)]
        top: usize,
        #[arg(long, default_value_t = DEFAULT_DISK_MAX_ENTRIES)]
        max_entries: u64,
        #[arg(long, default_value_t = DEFAULT_DISK_MAX_DEPTH)]
        max_depth: usize,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Print canonical hurld data, state, log, and asset paths (read-only)
    Paths {
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Check host prerequisites and configuration without side effects
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long, default_value = "yeet")]
        yeet_bin: PathBuf,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Explain whether a command's preconditions are satisfied without executing it
    Explain {
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Size-bounded rotating NDJSON log sink reading from stdin
    Sink {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Browse task-grouped command docs or generate a flag reference
    Docs {
        #[arg(long, conflicts_with_all = ["json", "output"])]
        reference: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum)]
        output: Option<OutputFormat>,
    },
    /// Emit Goldfish CLI Schema v1 JSON
    #[command(name = "__schema", hide = true)]
    Schema,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSummaryMode {
    Host,
    RedactedTillr,
}

impl From<CliSummaryMode> for SummaryMode {
    fn from(m: CliSummaryMode) -> Self {
        match m {
            CliSummaryMode::Host => SummaryMode::Host,
            CliSummaryMode::RedactedTillr => SummaryMode::RedactedTillr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdoutWrite {
    Ok,
    BrokenPipe,
}

fn write_line_to<W: Write>(writer: &mut W, line: &str) -> io::Result<StdoutWrite> {
    match writeln!(writer, "{line}") {
        Ok(()) => Ok(StdoutWrite::Ok),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(StdoutWrite::BrokenPipe),
        Err(e) => Err(e),
    }
}

fn write_stdout_line(line: &str) -> Result<StdoutWrite, String> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    write_line_to(&mut handle, line).map_err(|e| format!("stdout write error: {e}"))
}

fn cli_color_choice() -> ColorChoice {
    let no_color = env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    if no_color || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        ColorChoice::Never
    } else {
        ColorChoice::Auto
    }
}

type CmdResult = Result<(), (u8, String)>;

fn cmd_sink(output: Option<PathBuf>, max_bytes: u64) -> CmdResult {
    if max_bytes == 0 {
        return Err((2, "--max-bytes must be positive".to_string()));
    }
    let path = output.unwrap_or_else(default_metrics_log);
    let mut sink =
        RotatingSink::new(path, max_bytes).map_err(|e| (1, format!("failed to open sink: {e}")))?;
    let stdin = io::stdin();
    sink.copy_stream(stdin.lock())
        .map_err(|e| (1, format!("sink copy error: {e}")))?;
    Ok(())
}

fn cmd_summary(
    input: Option<PathBuf>,
    window_min: f64,
    mode: SummaryMode,
    as_json: bool,
) -> CmdResult {
    if !window_min.is_finite() || window_min <= 0.0 {
        return Err((
            2,
            "--window-min must be a positive finite number".to_string(),
        ));
    }
    let path = input.unwrap_or_else(default_metrics_log);
    let cg_map = build_cgroup_map();
    let records = load_records(&path, window_min, None);
    let report = build_summary_report(&records, &cg_map, mode, window_min);
    let out = if as_json {
        serde_json::to_string(&report)
            .map_err(|e| (1, format!("failed to serialize summary: {e}")))?
    } else {
        format_summary_table(&report)
    };
    write_stdout_line(&out).map_err(|e| (1, e))?;
    Ok(())
}

#[derive(serde::Serialize)]
struct PathsReport {
    schema: &'static str,
    data_dir: String,
    state_dir: String,
    metrics_log: String,
    alarms_log: String,
    rules_path: String,
    yeet_script: String,
    deep_probe_script: String,
}

fn cmd_paths(rules: Option<PathBuf>, as_json: bool) -> CmdResult {
    let metrics_log = default_metrics_log();
    let alarms_log = default_alarms_log();
    let state_dir = metrics_log
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.local/state/hurld"));
    let rules_path = rules.unwrap_or_else(default_rules_path);
    let data_dir = rules_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| expand_tilde("~/.local/share/hurld"));
    let report = PathsReport {
        schema: "hurld-paths/v1",
        data_dir: data_dir.display().to_string(),
        state_dir: state_dir.display().to_string(),
        metrics_log: metrics_log.display().to_string(),
        alarms_log: alarms_log.display().to_string(),
        rules_path: rules_path.display().to_string(),
        yeet_script: default_yeet_script().display().to_string(),
        deep_probe_script: default_deep_probe_script().display().to_string(),
    };
    let out = if as_json {
        serde_json::to_string(&report)
            .map_err(|e| (1, format!("failed to serialize paths: {e}")))?
    } else {
        format!(
            "data_dir:          {}\nstate_dir:         {}\nmetrics_log:       {}\nalarms_log:        {}\nrules_path:        {}\nyeet_script:       {}\ndeep_probe_script: {}",
            report.data_dir,
            report.state_dir,
            report.metrics_log,
            report.alarms_log,
            report.rules_path,
            report.yeet_script,
            report.deep_probe_script
        )
    };
    write_stdout_line(&out).map_err(|e| (1, e))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_disk(
    mut roots: Vec<PathBuf>,
    mut mounts: Vec<String>,
    rules: Option<PathBuf>,
    top: usize,
    max_entries: u64,
    max_depth: usize,
    as_json: bool,
) -> CmdResult {
    if roots.is_empty() || mounts.is_empty() {
        let rules_path = rules.unwrap_or_else(default_rules_path);
        if let Ok(cfg) = load_rules(&rules_path) {
            if roots.is_empty() {
                roots = cfg
                    .defaults
                    .watch_dirs
                    .iter()
                    .map(|p| expand_tilde(p))
                    .collect();
            }
            if mounts.is_empty() {
                mounts = cfg.defaults.mountpoints;
            }
        }
    }
    let mut sampler = DiskSampler::new();
    let mount_samples = sampler.sample_mountpoints(&mounts);
    let scan = scan_watch_roots(&roots, top, max_entries, max_depth);
    let report = DiskReport {
        schema: SCHEMA_DISK.to_string(),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        mounts: mount_samples,
        roots: scan.roots,
        entries_scanned: scan.entries_scanned,
        max_entries,
        truncated: scan.truncated,
    };
    let out = if as_json {
        serde_json::to_string(&report)
            .map_err(|e| (1, format!("failed to serialize disk report: {e}")))?
    } else {
        format_disk_table(&report)
    };
    write_stdout_line(&out).map_err(|e| (1, e))?;
    Ok(())
}

fn cmd_docs(reference: bool, as_json: bool) -> CmdResult {
    let cmd = Cli::command();
    let out = if reference {
        format_docs_reference(&cmd)
    } else if as_json {
        let docs = build_docs_json(&cmd);
        serde_json::to_string(&docs).map_err(|e| (1, format!("failed to serialize docs: {e}")))?
    } else {
        format_docs_index(&cmd)
    };
    write_stdout_line(&out).map_err(|e| (1, e))?;
    Ok(())
}

fn cmd_schema() -> CmdResult {
    let cmd = Cli::command();
    let schema = build_schema_v1(&cmd);
    let out = serde_json::to_string(&schema)
        .map_err(|e| (1, format!("failed to serialize schema: {e}")))?;
    write_stdout_line(&out).map_err(|e| (1, e))?;
    Ok(())
}

fn cmd_doctor(
    as_json: bool,
    rules: Option<PathBuf>,
    yeet_bin: PathBuf,
    state_dir: Option<PathBuf>,
) -> Result<ExitCode, (u8, String)> {
    let report = run_doctor(&DoctorOptions {
        rules,
        yeet_bin,
        state_dir,
    });
    let out = if as_json {
        serde_json::to_string(&report)
            .map_err(|e| (1, format!("failed to serialize doctor report: {e}")))?
    } else {
        format_doctor_table(&report)
    };
    if write_stdout_line(&out).map_err(|e| (1, e))? == StdoutWrite::BrokenPipe {
        return Ok(ExitCode::SUCCESS);
    }
    Ok(ExitCode::from(report.exit_code))
}

fn cmd_explain(as_json: bool, command: Vec<String>) -> Result<ExitCode, (u8, String)> {
    let envelope = if command.len() == 1 && command[0] == "explain" {
        evaluate_explain(&command)
    } else {
        let argv = std::iter::once("hurld".to_string()).chain(command.iter().cloned());
        match Cli::command().try_get_matches_from(argv) {
            Ok(_) => evaluate_explain(&command),
            Err(e) => {
                let msg = e
                    .to_string()
                    .lines()
                    .next()
                    .unwrap_or("invalid command syntax")
                    .trim_start_matches("error: ")
                    .to_string();
                hurld::explain::DecisionEnvelope::blocked_agent(
                    msg,
                    vec!["hurld docs --output json".to_string()],
                )
            }
        }
    };
    let out = if as_json {
        serde_json::to_string(&envelope)
            .map_err(|e| (1, format!("failed to serialize decision envelope: {e}")))?
    } else {
        format_explain_human(&envelope)
    };
    if write_stdout_line(&out).map_err(|e| (1, e))? == StdoutWrite::BrokenPipe {
        return Ok(ExitCode::SUCCESS);
    }
    Ok(ExitCode::from(envelope.exit_code()))
}

fn resolve_alarms_log(cfg: &hurld::schema::RulesConfig) -> PathBuf {
    if cfg.defaults.alarms_log.is_empty() {
        default_alarms_log()
    } else {
        expand_tilde(&cfg.defaults.alarms_log)
    }
}

fn reload_rules_from_path(
    rules_path: &Path,
    engine: &mut WatchdogEngine,
    runner: &mut DeepProbeRunner,
    alarms_log: &mut PathBuf,
    mountpoints: Option<&mut Vec<String>>,
) {
    match load_rules(rules_path) {
        Ok(cfg) => {
            let next_alarms_log = resolve_alarms_log(&cfg);
            let next_defaults = cfg.defaults.clone();
            let summary = engine.reload_config(cfg);
            if let Some(mp) = mountpoints {
                *mp = next_defaults.mountpoints.clone();
            }
            runner.set_defaults(next_defaults);
            *alarms_log = next_alarms_log;
            eprintln!(
                "hurld: reloaded rules from {} (rules={}, routes={}, retained_streaks={})",
                rules_path.display(),
                summary.rules_loaded,
                summary.routes_loaded,
                summary.retained_streaks
            );
        }
        Err(e) => {
            eprintln!(
                "hurld: SIGHUP reload failed for {}: {e}; keeping previous rules",
                rules_path.display()
            );
        }
    }
}

fn poll_watch_signals(sig_pipe: &SignalPipe) -> (Option<&'static str>, bool) {
    let mut hup = false;
    for ev in sig_pipe.drain_events() {
        match ev {
            SignalEvent::Term => return (Some("SIGTERM"), false),
            SignalEvent::Int => return (Some("SIGINT"), false),
            SignalEvent::Hup => hup = true,
        }
    }
    (None, hup)
}

fn cmd_watch(
    input: Option<PathBuf>,
    rules: Option<PathBuf>,
    follow: bool,
    window_min: f64,
    yeet_bin: PathBuf,
    deep_probe_script: Option<PathBuf>,
) -> Result<(), String> {
    let input_path = input.unwrap_or_else(default_metrics_log);
    let rules_path = rules.unwrap_or_else(default_rules_path);
    let cfg = load_rules(&rules_path)
        .map_err(|e| format!("failed to load rules from {}: {e}", rules_path.display()))?;
    let mut alarms_log = resolve_alarms_log(&cfg);
    let sig_pipe = if follow {
        Some(SignalPipe::new().map_err(|e| format!("failed to install signal handler: {e}"))?)
    } else {
        None
    };

    let dp_script = deep_probe_script.unwrap_or_else(default_deep_probe_script);
    let mut runner = DeepProbeRunner::new(yeet_bin, dp_script, cfg.defaults.clone());
    let mut engine = WatchdogEngine::new(cfg, build_cgroup_map());

    if !follow {
        let records = load_records(&input_path, window_min, None);
        let mut total_fired = 0usize;
        for rec in &records {
            for alarm in engine.process_record(rec) {
                dispatch_alarm(&alarm, &alarms_log);
                if let Ok(line) = serde_json::to_string(&alarm)
                    && write_stdout_line(&line)? == StdoutWrite::BrokenPipe
                {
                    return Ok(());
                }
                total_fired += 1;
            }
        }
        eprintln!("# evaluated={} fired={total_fired}", records.len());
        return Ok(());
    }

    let sig_pipe = sig_pipe.expect("signal pipe initialized for follow mode");

    while !input_path.exists() {
        let (sig, hup) = poll_watch_signals(&sig_pipe);
        if let Some(sig_name) = sig {
            eprintln!("hurld: received {sig_name}, stopping watch");
            return Ok(());
        }
        if hup {
            reload_rules_from_path(&rules_path, &mut engine, &mut runner, &mut alarms_log, None);
        }
        let _ = poll_fds(&[sig_pipe.read_fd()], 1_000).map_err(|e| format!("poll error: {e}"))?;
    }

    let out_lock = Arc::new(Mutex::new(()));
    let broken_pipe = Arc::new(AtomicBool::new(false));
    let mut active_probe: Option<JoinHandle<()>> = None;
    let mut tailer = LogTailer::new(&input_path, true);
    let mut cg_policy = CgroupRefreshPolicy::new(Instant::now());
    loop {
        let (sig, hup) = poll_watch_signals(&sig_pipe);
        if let Some(sig_name) = sig {
            eprintln!("hurld: received {sig_name}, stopping watch");
            if let Some(h) = active_probe.take() {
                let _ = h.join();
            }
            return Ok(());
        }
        if hup {
            reload_rules_from_path(&rules_path, &mut engine, &mut runner, &mut alarms_log, None);
        }
        if broken_pipe.load(Ordering::SeqCst) {
            return Ok(());
        }
        match tailer.readline() {
            Ok(Some(line)) => {
                let trimmed = line.trim();
                if !trimmed.starts_with('{') {
                    continue;
                }
                let Ok(rec) = serde_json::from_str::<PerfRecord>(trimmed) else {
                    continue;
                };
                maybe_refresh_cgroups(&mut cg_policy, &mut engine, &rec.hotspots, Instant::now());
                for triggered in engine.process_record_with_context(&rec) {
                    if active_probe.as_ref().is_some_and(|h| h.is_finished())
                        && let Some(h) = active_probe.take()
                    {
                        let _ = h.join();
                    }
                    if let Some(h) = dispatch_triggered_alarm_checked(
                        triggered,
                        Some(&runner),
                        &alarms_log,
                        &out_lock,
                        true,
                        &broken_pipe,
                    ) {
                        active_probe = Some(h);
                    }
                    if broken_pipe.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                }
            }
            Ok(None) => {
                let _ =
                    poll_fds(&[sig_pipe.read_fd()], 500).map_err(|e| format!("poll error: {e}"))?;
                let (sig, hup) = poll_watch_signals(&sig_pipe);
                if let Some(sig_name) = sig {
                    eprintln!("hurld: received {sig_name}, stopping watch");
                    if let Some(h) = active_probe.take() {
                        let _ = h.join();
                    }
                    return Ok(());
                }
                if hup {
                    reload_rules_from_path(
                        &rules_path,
                        &mut engine,
                        &mut runner,
                        &mut alarms_log,
                        None,
                    );
                }
                maybe_refresh_cgroups(&mut cg_policy, &mut engine, &[], Instant::now());
            }
            Err(e) => return Err(format!("tail error: {e}")),
        }
    }
}

fn maybe_refresh_cgroups(
    policy: &mut CgroupRefreshPolicy,
    engine: &mut WatchdogEngine,
    hotspots: &[Hotspot],
    now: Instant,
) {
    if policy.should_refresh(hotspots, engine.cg_map(), now) {
        let new_map = build_cgroup_map();
        policy.record_refresh(hotspots, &new_map, now);
        engine.set_cg_map(new_map);
    }
}

#[allow(clippy::too_many_arguments)]
fn process_yeet_line(
    line: &[u8],
    sink: &mut RotatingSink,
    engine: &mut WatchdogEngine,
    runner: &DeepProbeRunner,
    alarms_log: &Path,
    out_lock: &Arc<Mutex<()>>,
    broken_pipe: &Arc<AtomicBool>,
    active_probe: &mut Option<JoinHandle<()>>,
    cg_policy: &mut CgroupRefreshPolicy,
    mountpoints: &[String],
    disk_sampler: &mut DiskSampler,
) -> Result<(), String> {
    process_yeet_line_with(
        line,
        sink,
        engine,
        runner,
        alarms_log,
        out_lock,
        broken_pipe,
        active_probe,
        cg_policy,
        mountpoints,
        |mp| disk_sampler.sample_mountpoints(mp),
    )
}

#[allow(clippy::too_many_arguments)]
fn process_yeet_line_with<F>(
    line: &[u8],
    sink: &mut RotatingSink,
    engine: &mut WatchdogEngine,
    runner: &DeepProbeRunner,
    alarms_log: &Path,
    out_lock: &Arc<Mutex<()>>,
    broken_pipe: &Arc<AtomicBool>,
    active_probe: &mut Option<JoinHandle<()>>,
    cg_policy: &mut CgroupRefreshPolicy,
    mountpoints: &[String],
    mut sample_disks: F,
) -> Result<(), String>
where
    F: FnMut(&[String]) -> Vec<DiskSample>,
{
    let parsed = std::str::from_utf8(line)
        .ok()
        .map(str::trim)
        .filter(|trimmed| trimmed.starts_with('{'))
        .and_then(|trimmed| serde_json::from_str::<PerfRecord>(trimmed).ok());

    let Some(mut rec) = parsed else {
        sink.write_line(line)
            .map_err(|e| format!("sink write error: {e}"))?;
        return Ok(());
    };

    maybe_refresh_cgroups(cg_policy, engine, &rec.hotspots, Instant::now());

    if rec.schema == SCHEMA_PERF && !mountpoints.is_empty() {
        rec.disks = sample_disks(mountpoints);
        let mut encoded = serde_json::to_vec(&rec)
            .map_err(|e| format!("failed to serialize perf record: {e}"))?;
        encoded.push(b'\n');
        sink.write_line(&encoded)
            .map_err(|e| format!("sink write error: {e}"))?;
    } else {
        sink.write_line(line)
            .map_err(|e| format!("sink write error: {e}"))?;
    }

    for triggered in engine.process_record_with_context(&rec) {
        if active_probe.as_ref().is_some_and(|h| h.is_finished())
            && let Some(h) = active_probe.take()
        {
            let _ = h.join();
        }
        if let Some(h) = dispatch_triggered_alarm_checked(
            triggered,
            Some(runner),
            alarms_log,
            out_lock,
            true,
            broken_pipe,
        ) {
            *active_probe = Some(h);
        }
        if broken_pipe.load(Ordering::SeqCst) {
            return Ok(());
        }
    }
    Ok(())
}

fn reap_child_with_grace(
    child: &mut Child,
    child_pgid: i32,
    shutdown_deadline: Option<Instant>,
    escalated_sigkill: &mut bool,
) {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if !*escalated_sigkill && shutdown_deadline.is_some_and(|d| Instant::now() >= d) {
                    eprintln!(
                        "hurld: shutdown grace period ({DEFAULT_SHUTDOWN_GRACE_MS}ms) expired; sending SIGKILL to process group {child_pgid}"
                    );
                    send_pgid_signal(child_pgid, libc::SIGKILL);
                    *escalated_sigkill = true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.wait();
                return;
            }
        }
    }
}

struct ChildGroupGuard {
    child: std::process::Child,
    pgid: i32,
    reaped: bool,
}

impl ChildGroupGuard {
    fn new(child: std::process::Child) -> Self {
        let pgid = child.id() as i32;
        Self {
            child,
            pgid,
            reaped: false,
        }
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    fn reap_with_grace(&mut self, deadline: Option<Instant>, escalated_sigkill: &mut bool) {
        reap_child_with_grace(&mut self.child, self.pgid, deadline, escalated_sigkill);
        self.reaped = true;
    }

    fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(status)
    }
}

impl Drop for ChildGroupGuard {
    fn drop(&mut self) {
        if !self.reaped {
            send_pgid_signal(self.pgid, libc::SIGTERM);
            let mut escalated = false;
            reap_child_with_grace(
                &mut self.child,
                self.pgid,
                Some(Instant::now() + Duration::from_millis(250)),
                &mut escalated,
            );
            self.reaped = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    yeet_bin: PathBuf,
    script: Option<PathBuf>,
    interval_ms: u64,
    top: usize,
    output: Option<PathBuf>,
    max_bytes: u64,
    rules: Option<PathBuf>,
    deep_probe_script: Option<PathBuf>,
) -> Result<(), String> {
    if max_bytes == 0 {
        return Err("--max-bytes must be positive".to_string());
    }
    let script_path = script.unwrap_or_else(default_yeet_script);
    let dp_script = deep_probe_script.unwrap_or_else(default_deep_probe_script);
    let output_path = output.unwrap_or_else(default_metrics_log);
    let rules_path = rules.unwrap_or_else(default_rules_path);

    let cfg = load_rules(&rules_path)
        .map_err(|e| format!("failed to load rules from {}: {e}", rules_path.display()))?;
    let mut alarms_log = resolve_alarms_log(&cfg);
    let mut mountpoints = cfg.defaults.mountpoints.clone();
    let mut disk_sampler = DiskSampler::new();
    let sig_pipe =
        SignalPipe::new().map_err(|e| format!("failed to install signal handler: {e}"))?;
    let mut runner = DeepProbeRunner::new(yeet_bin.clone(), dp_script, cfg.defaults.clone());
    let mut engine = WatchdogEngine::new(cfg, build_cgroup_map());
    let mut sink = RotatingSink::new(&output_path, max_bytes)
        .map_err(|e| format!("failed to open sink {}: {e}", output_path.display()))?;

    let child = Command::new(&yeet_bin)
        .args(["run", "-T"])
        .arg(&script_path)
        .args([
            "--interval-ms",
            &interval_ms.to_string(),
            "--top",
            &top.to_string(),
        ])
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", yeet_bin.display()))?;
    let mut child = ChildGroupGuard::new(child);
    let child_pgid = child.pgid;

    let mut stdout = child
        .take_stdout()
        .ok_or_else(|| "failed to capture yeet stdout".to_string())?;
    let stdout_fd = stdout.as_raw_fd();
    set_nonblocking(stdout_fd)
        .map_err(|e| format!("failed to set yeet stdout non-blocking: {e}"))?;

    let mut line_buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut cg_policy = CgroupRefreshPolicy::new(Instant::now());
    let out_lock = Arc::new(Mutex::new(()));
    let broken_pipe = Arc::new(AtomicBool::new(false));
    let mut active_probe: Option<JoinHandle<()>> = None;

    let mut shutdown_requested = false;
    let mut shutdown_deadline: Option<Instant> = None;
    let mut escalated_sigkill = false;
    let mut eof_reached = false;

    while !eof_reached {
        if broken_pipe.load(Ordering::SeqCst) {
            send_pgid_signal(child_pgid, libc::SIGTERM);
            child.reap_with_grace(
                Some(Instant::now() + Duration::from_millis(DEFAULT_SHUTDOWN_GRACE_MS)),
                &mut escalated_sigkill,
            );
            if let Err(e) = sink.flush() {
                eprintln!("hurld: sink flush error: {e}");
            }
            if let Some(h) = active_probe.take() {
                let _ = h.join();
            }
            return Ok(());
        }

        let timeout_ms = match shutdown_deadline {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    if !escalated_sigkill {
                        eprintln!(
                            "hurld: shutdown grace period ({DEFAULT_SHUTDOWN_GRACE_MS}ms) expired; sending SIGKILL to process group {child_pgid}"
                        );
                        send_pgid_signal(child_pgid, libc::SIGKILL);
                        escalated_sigkill = true;
                    }
                    50
                } else {
                    let rem = deadline.duration_since(now).as_millis();
                    rem.clamp(1, i32::MAX as u128) as i32
                }
            }
            None => -1,
        };

        let ready = poll_fds(&[stdout_fd, sig_pipe.read_fd()], timeout_ms)
            .map_err(|e| format!("poll error: {e}"))?;

        let mut hup_requested = false;
        for ev in sig_pipe.drain_events() {
            match ev {
                SignalEvent::Term | SignalEvent::Int => {
                    let sig_name = if ev == SignalEvent::Term {
                        "SIGTERM"
                    } else {
                        "SIGINT"
                    };
                    if !shutdown_requested {
                        shutdown_requested = true;
                        eprintln!(
                            "hurld: received {sig_name}, shutting down child process group {child_pgid}"
                        );
                        send_pgid_signal(child_pgid, libc::SIGTERM);
                        shutdown_deadline =
                            Some(Instant::now() + Duration::from_millis(DEFAULT_SHUTDOWN_GRACE_MS));
                    } else if !escalated_sigkill {
                        eprintln!(
                            "hurld: received second shutdown signal ({sig_name}); sending SIGKILL to process group {child_pgid}"
                        );
                        send_pgid_signal(child_pgid, libc::SIGKILL);
                        escalated_sigkill = true;
                    }
                }
                SignalEvent::Hup => {
                    hup_requested = true;
                }
            }
        }
        if hup_requested && !shutdown_requested {
            reload_rules_from_path(
                &rules_path,
                &mut engine,
                &mut runner,
                &mut alarms_log,
                Some(&mut mountpoints),
            );
        }

        if !escalated_sigkill && shutdown_deadline.is_some_and(|d| Instant::now() >= d) {
            eprintln!(
                "hurld: shutdown grace period ({DEFAULT_SHUTDOWN_GRACE_MS}ms) expired; sending SIGKILL to process group {child_pgid}"
            );
            send_pgid_signal(child_pgid, libc::SIGKILL);
            escalated_sigkill = true;
        }

        if ready[0] {
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        eof_reached = true;
                        break;
                    }
                    Ok(n) => {
                        line_buf.extend_from_slice(&chunk[..n]);
                        while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = line_buf.drain(..=pos).collect();
                            process_yeet_line(
                                &line,
                                &mut sink,
                                &mut engine,
                                &runner,
                                &alarms_log,
                                &out_lock,
                                &broken_pipe,
                                &mut active_probe,
                                &mut cg_policy,
                                &mountpoints,
                                &mut disk_sampler,
                            )?;
                            if broken_pipe.load(Ordering::SeqCst) {
                                break;
                            }
                        }
                        if broken_pipe.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("read error from yeet: {e}")),
                }
            }
        }
    }

    if !line_buf.is_empty() {
        if !line_buf.ends_with(b"\n") {
            line_buf.push(b'\n');
        }
        process_yeet_line(
            &line_buf,
            &mut sink,
            &mut engine,
            &runner,
            &alarms_log,
            &out_lock,
            &broken_pipe,
            &mut active_probe,
            &mut cg_policy,
            &mountpoints,
            &mut disk_sampler,
        )?;
    }

    if let Err(e) = sink.flush() {
        eprintln!("hurld: sink flush error: {e}");
    }
    if let Some(h) = active_probe.take() {
        let _ = h.join();
    }

    if shutdown_requested {
        child.reap_with_grace(shutdown_deadline, &mut escalated_sigkill);
        return Ok(());
    }

    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for yeet: {e}"))?;
    if !status.success() {
        return Err(format!("yeet exited with status {status}"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let matches = Cli::command().color(cli_color_choice()).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let res: CmdResult = match cli.command {
        Commands::Run {
            yeet_bin,
            script,
            interval_ms,
            top,
            output,
            max_bytes,
            rules,
            deep_probe_script,
        } => {
            if max_bytes == 0 {
                Err((2, "--max-bytes must be positive".to_string()))
            } else {
                cmd_run(
                    yeet_bin,
                    script,
                    interval_ms,
                    top,
                    output,
                    max_bytes,
                    rules,
                    deep_probe_script,
                )
                .map_err(|e| (1, e))
            }
        }
        Commands::Sink { output, max_bytes } => cmd_sink(output, max_bytes),
        Commands::Watch {
            input,
            rules,
            follow,
            window_min,
            yeet_bin,
            deep_probe_script,
        } => cmd_watch(
            input,
            rules,
            follow,
            window_min,
            yeet_bin,
            deep_probe_script,
        )
        .map_err(|e| (1, e)),
        Commands::Summary {
            input,
            window_min,
            mode,
            json,
            output,
        } => cmd_summary(
            input,
            window_min,
            mode.into(),
            json || output == OutputFormat::Json,
        ),
        Commands::Disk {
            roots,
            mounts,
            rules,
            top,
            max_entries,
            max_depth,
            json,
            output,
        } => cmd_disk(
            roots,
            mounts,
            rules,
            top,
            max_entries,
            max_depth,
            json || output == OutputFormat::Json,
        ),
        Commands::Paths {
            rules,
            json,
            output,
        } => cmd_paths(rules, json || output == OutputFormat::Json),
        Commands::Doctor {
            json,
            output,
            rules,
            yeet_bin,
            state_dir,
        } => {
            return match cmd_doctor(
                json || output == OutputFormat::Json,
                rules,
                yeet_bin,
                state_dir,
            ) {
                Ok(code) => code,
                Err((code, msg)) => {
                    eprintln!("hurld: {msg}");
                    ExitCode::from(code)
                }
            };
        }
        Commands::Explain {
            json,
            output,
            command,
        } => {
            return match cmd_explain(json || output == OutputFormat::Json, command) {
                Ok(code) => code,
                Err((code, msg)) => {
                    eprintln!("hurld: {msg}");
                    ExitCode::from(code)
                }
            };
        }
        Commands::Docs {
            reference,
            json,
            output,
        } => cmd_docs(reference, json || output == Some(OutputFormat::Json)),
        Commands::Schema => cmd_schema(),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("hurld: {msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write error"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_line_to_handles_ok_broken_pipe_and_other_errors() {
        let mut buf = Vec::new();
        assert_eq!(write_line_to(&mut buf, "hello").unwrap(), StdoutWrite::Ok);
        assert_eq!(buf, b"hello\n");

        let mut broken = FailingWriter(io::ErrorKind::BrokenPipe);
        assert_eq!(
            write_line_to(&mut broken, "hello").unwrap(),
            StdoutWrite::BrokenPipe
        );

        let mut denied = FailingWriter(io::ErrorKind::PermissionDenied);
        let err = write_line_to(&mut denied, "hello").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn process_yeet_line_attaches_disks_before_sink_and_watch_replays_identically() {
        use hurld::schema::RulesConfig;
        use tempfile::TempDir;

        let td = TempDir::new().unwrap();
        let metrics_path = td.path().join("metrics.ndjson");
        let alarms_run_path = td.path().join("alarms_run.ndjson");
        let rules_path = td.path().join("rules.toml");
        std::fs::write(
            &rules_path,
            r#"
[defaults]
mountpoints = ["/"]
alarms_log = ""

[[rules]]
id = "disk-critical"
metric = "disk_free_pct"
scope = "per_mount"
threshold = 10.0
consecutive = 1
severity = "blocker"
"#,
        )
        .unwrap();

        let cfg: RulesConfig = load_rules(&rules_path).unwrap();
        let mountpoints = cfg.defaults.mountpoints.clone();
        let runner = DeepProbeRunner::new(
            PathBuf::from("yeet"),
            PathBuf::from("deep_probe.js"),
            cfg.defaults.clone(),
        );
        let mut engine = WatchdogEngine::new(cfg, std::collections::HashMap::new());
        let mut sink = RotatingSink::new(&metrics_path, 1024 * 1024).unwrap();
        let out_lock = Arc::new(Mutex::new(()));
        let broken_pipe = Arc::new(AtomicBool::new(false));
        let mut active_probe = None;
        let mut cg_policy = CgroupRefreshPolicy::new(Instant::now());

        let raw_line = b"{\"schema\":\"hurld/v1\",\"ts\":\"2026-12-10T04:00:00Z\",\"interval_ms\":10000,\"hotspots\":[]}\n";

        // 1) Empty mountpoints -> zero sampler calls and no "disks" field written
        let mut sampler_calls = 0usize;
        process_yeet_line_with(
            raw_line,
            &mut sink,
            &mut engine,
            &runner,
            &alarms_run_path,
            &out_lock,
            &broken_pipe,
            &mut active_probe,
            &mut cg_policy,
            &[],
            |_| {
                sampler_calls += 1;
                Vec::new()
            },
        )
        .unwrap();
        assert_eq!(sampler_calls, 0);

        // 2) Non-empty mountpoints -> attaches disks before sink write and evaluates alarm
        process_yeet_line_with(
            raw_line,
            &mut sink,
            &mut engine,
            &runner,
            &alarms_run_path,
            &out_lock,
            &broken_pipe,
            &mut active_probe,
            &mut cg_policy,
            &mountpoints,
            |mp| {
                assert_eq!(mp, &["/"]);
                vec![DiskSample {
                    mount: "/".to_string(),
                    total_bytes: 1000,
                    avail_bytes: 50,
                    used_bytes: 950,
                    free_pct: 5.0,
                }]
            },
        )
        .unwrap();
        sink.flush().unwrap();

        let metrics_raw = std::fs::read_to_string(&metrics_path).unwrap();
        let lines: Vec<&str> = metrics_raw.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(!lines[0].contains("\"disks\""));
        assert!(lines[1].contains("\"disks\""));

        let run_alarms_raw = std::fs::read_to_string(&alarms_run_path).unwrap();
        let run_alarm: hurld::schema::AlarmEvent =
            serde_json::from_str(run_alarms_raw.trim()).unwrap();
        assert_eq!(run_alarm.rule_id, "disk-critical");
        assert_eq!(run_alarm.scope, "host");
        assert_eq!(run_alarm.comm, "/");

        // 3) Offline watch replay from metrics.ndjson reproduces the exact same alarm
        let watch_cfg = load_rules(&rules_path).unwrap();
        let mut watch_engine = WatchdogEngine::new(watch_cfg, std::collections::HashMap::new());
        let watch_now = hurld::summary::parse_iso("2026-12-10T04:01:00Z");
        let records = load_records(&metrics_path, 10.0, watch_now);
        let mut replayed = Vec::new();
        for rec in &records {
            replayed.extend(watch_engine.process_record(rec));
        }
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].rule_id, run_alarm.rule_id);
        assert_eq!(replayed[0].value, run_alarm.value);
        assert_eq!(replayed[0].scope, run_alarm.scope);
        assert_eq!(replayed[0].comm, run_alarm.comm);
    }
}
