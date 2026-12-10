use std::env;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::{ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use hurld::cgroup::{
    build_cgroup_map, default_alarms_log, default_deep_probe_script, default_metrics_log,
    default_rules_path, default_yeet_script, expand_tilde,
};
use hurld::cli_docs::{build_docs_json, build_schema_v1, format_docs_index, format_docs_reference};
use hurld::schema::PerfRecord;
use hurld::sink::{DEFAULT_MAX_BYTES, RotatingSink};
use hurld::summary::{SummaryMode, build_summary_report, format_summary_table, load_records};
use hurld::tailer::LogTailer;
use hurld::watchdog::{
    DeepProbeRunner, WatchdogEngine, dispatch_alarm, dispatch_triggered_alarm_checked, load_rules,
};

const ROOT_AFTER_HELP: &str = "\
Examples:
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
    let alarms_log = if cfg.defaults.alarms_log.is_empty() {
        default_alarms_log()
    } else {
        expand_tilde(&cfg.defaults.alarms_log)
    };
    let dp_script = deep_probe_script.unwrap_or_else(default_deep_probe_script);
    let runner = DeepProbeRunner::new(yeet_bin, dp_script, cfg.defaults.clone());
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

    while !input_path.exists() {
        thread::sleep(Duration::from_secs(1));
    }

    let out_lock = Arc::new(Mutex::new(()));
    let broken_pipe = Arc::new(AtomicBool::new(false));
    let mut active_probe: Option<JoinHandle<()>> = None;
    let mut tailer = LogTailer::new(&input_path, true);
    let mut last_cg_refresh = Instant::now();
    loop {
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
                thread::sleep(Duration::from_millis(500));
                if last_cg_refresh.elapsed() > Duration::from_secs(60) {
                    engine.set_cg_map(build_cgroup_map());
                    last_cg_refresh = Instant::now();
                }
            }
            Err(e) => return Err(format!("tail error: {e}")),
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
    let alarms_log = if cfg.defaults.alarms_log.is_empty() {
        default_alarms_log()
    } else {
        expand_tilde(&cfg.defaults.alarms_log)
    };
    let runner = DeepProbeRunner::new(yeet_bin.clone(), dp_script, cfg.defaults.clone());
    let mut engine = WatchdogEngine::new(cfg, build_cgroup_map());
    let mut sink = RotatingSink::new(&output_path, max_bytes)
        .map_err(|e| format!("failed to open sink {}: {e}", output_path.display()))?;

    let mut child = Command::new(&yeet_bin)
        .args(["run", "-T"])
        .arg(&script_path)
        .args([
            "--interval-ms",
            &interval_ms.to_string(),
            "--top",
            &top.to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", yeet_bin.display()))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture yeet stdout".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    let mut last_cg_refresh = Instant::now();
    let out_lock = Arc::new(Mutex::new(()));
    let broken_pipe = Arc::new(AtomicBool::new(false));
    let mut active_probe: Option<JoinHandle<()>> = None;

    loop {
        if broken_pipe.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(());
        }
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read error from yeet: {e}"))?;
        if n == 0 {
            break;
        }
        sink.write_line(&buf)
            .map_err(|e| format!("sink write error: {e}"))?;

        if last_cg_refresh.elapsed() > Duration::from_secs(60) {
            engine.set_cg_map(build_cgroup_map());
            last_cg_refresh = Instant::now();
        }

        if let Ok(text) = std::str::from_utf8(&buf) {
            let trimmed = text.trim();
            if trimmed.starts_with('{')
                && let Ok(rec) = serde_json::from_str::<PerfRecord>(trimmed)
            {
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
                        let _ = child.kill();
                        let _ = child.wait();
                        return Ok(());
                    }
                }
            }
        }
    }

    if let Some(h) = active_probe.take() {
        let _ = h.join();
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
}
