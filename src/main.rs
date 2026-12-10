use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};

use hurld::cgroup::{
    build_cgroup_map, default_alarms_log, default_metrics_log, default_rules_path,
    default_yeet_script, expand_tilde,
};
use hurld::schema::PerfRecord;
use hurld::sink::{DEFAULT_MAX_BYTES, RotatingSink};
use hurld::summary::{SummaryMode, load_records, summarize};
use hurld::tailer::LogTailer;
use hurld::watchdog::{WatchdogEngine, dispatch_alarm, load_rules};

#[derive(Parser)]
#[command(
    name = "hurld",
    version,
    about = "Always-on eBPF host performance telemetry and sustained-window alarm watchdog"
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
    },
    /// Size-bounded rotating NDJSON log sink reading from stdin
    Sink {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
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
    },
    /// Summarize recent hurld telemetry
    Summary {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value_t = 5.0)]
        window_min: f64,
        #[arg(long, value_enum, default_value_t = CliSummaryMode::Host)]
        mode: CliSummaryMode,
    },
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

fn cmd_sink(output: Option<PathBuf>, max_bytes: u64) -> Result<(), String> {
    if max_bytes == 0 {
        return Err("--max-bytes must be positive".to_string());
    }
    let path = output.unwrap_or_else(default_metrics_log);
    let mut sink =
        RotatingSink::new(path, max_bytes).map_err(|e| format!("failed to open sink: {e}"))?;
    let stdin = io::stdin();
    sink.copy_stream(stdin.lock())
        .map_err(|e| format!("sink copy error: {e}"))?;
    Ok(())
}

fn cmd_summary(input: Option<PathBuf>, window_min: f64, mode: SummaryMode) -> Result<(), String> {
    let path = input.unwrap_or_else(default_metrics_log);
    let cg_map = build_cgroup_map();
    let records = load_records(&path, window_min, None);
    println!("{}", summarize(&records, &cg_map, mode));
    Ok(())
}

fn cmd_watch(
    input: Option<PathBuf>,
    rules: Option<PathBuf>,
    follow: bool,
    window_min: f64,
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
    let mut engine = WatchdogEngine::new(cfg, build_cgroup_map());

    if !follow {
        let records = load_records(&input_path, window_min, None);
        let mut total_fired = 0usize;
        for rec in &records {
            for alarm in engine.process_record(rec) {
                dispatch_alarm(&alarm, &alarms_log);
                if let Ok(line) = serde_json::to_string(&alarm) {
                    println!("{line}");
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

    let mut tailer = LogTailer::new(&input_path, true);
    let mut last_cg_refresh = Instant::now();
    loop {
        match tailer.readline() {
            Ok(Some(line)) => {
                let trimmed = line.trim();
                if !trimmed.starts_with('{') {
                    continue;
                }
                let Ok(rec) = serde_json::from_str::<PerfRecord>(trimmed) else {
                    continue;
                };
                for alarm in engine.process_record(&rec) {
                    dispatch_alarm(&alarm, &alarms_log);
                    if let Ok(out) = serde_json::to_string(&alarm) {
                        println!("{out}");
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
) -> Result<(), String> {
    if max_bytes == 0 {
        return Err("--max-bytes must be positive".to_string());
    }
    let script_path = script.unwrap_or_else(default_yeet_script);
    let output_path = output.unwrap_or_else(default_metrics_log);
    let rules_path = rules.unwrap_or_else(default_rules_path);

    let cfg = load_rules(&rules_path)
        .map_err(|e| format!("failed to load rules from {}: {e}", rules_path.display()))?;
    let alarms_log = if cfg.defaults.alarms_log.is_empty() {
        default_alarms_log()
    } else {
        expand_tilde(&cfg.defaults.alarms_log)
    };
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

    loop {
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
                for alarm in engine.process_record(&rec) {
                    dispatch_alarm(&alarm, &alarms_log);
                    if let Ok(out) = serde_json::to_string(&alarm) {
                        println!("{out}");
                    }
                }
            }
        }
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
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Run {
            yeet_bin,
            script,
            interval_ms,
            top,
            output,
            max_bytes,
            rules,
        } => cmd_run(yeet_bin, script, interval_ms, top, output, max_bytes, rules),
        Commands::Sink { output, max_bytes } => cmd_sink(output, max_bytes),
        Commands::Watch {
            input,
            rules,
            follow,
            window_min,
        } => cmd_watch(input, rules, follow, window_min),
        Commands::Summary {
            input,
            window_min,
            mode,
        } => cmd_summary(input, window_min, mode.into()),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("hurld: {msg}");
            ExitCode::FAILURE
        }
    }
}
