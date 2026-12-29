use clap::Command;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct FlagDoc {
    pub name: String,
    pub long: Option<String>,
    pub short: Option<String>,
    pub takes_value: bool,
    pub value_name: Option<String>,
    pub default: Option<String>,
    pub possible_values: Vec<String>,
    #[serde(skip_serializing)]
    pub help: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaCommandDoc {
    pub name: String,
    pub group: String,
    pub about: String,
    pub usage: String,
    pub flags: Vec<FlagDoc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CliSchemaV1 {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub name: String,
    pub version: String,
    pub about: String,
    pub commands: Vec<SchemaCommandDoc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocsCommandEntry {
    pub name: String,
    pub group: String,
    pub short: String,
    pub usage: String,
    pub examples: Vec<String>,
    pub flags: Vec<FlagDoc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CliDocsJson {
    pub name: String,
    pub version: String,
    pub about: String,
    pub commands: Vec<DocsCommandEntry>,
}

fn command_meta(name: &str) -> (&'static str, &'static [&'static str]) {
    match name {
        "run" => (
            "Operate",
            &[
                "hurld run --rules rules.toml",
                "hurld run --rules rules.toml --interval-ms 5000 --top 15",
            ],
        ),
        "watch" => (
            "Operate",
            &[
                "hurld watch --rules rules.toml --window-min 10",
                "hurld watch --rules rules.toml --follow",
            ],
        ),
        "sink" => (
            "Operate",
            &["yeet run -T yeet/main.js | hurld sink --max-bytes 104857600"],
        ),
        "summary" => (
            "Inspect",
            &[
                "hurld summary --window-min 10 --mode host",
                "hurld summary --window-min 10 --mode redacted-tillr --json",
            ],
        ),
        "disk" => (
            "Inspect",
            &[
                "hurld disk --root /home/user/code --top 10",
                "hurld disk --rules rules.toml --json",
            ],
        ),
        "paths" => ("Inspect", &["hurld paths", "hurld paths --json"]),
        "doctor" => (
            "Inspect",
            &[
                "hurld doctor",
                "hurld doctor --json",
                "hurld doctor --rules rules.toml --state-dir ~/.local/state/hurld",
            ],
        ),
        "explain" => (
            "Inspect",
            &[
                "hurld explain --json -- summary",
                "hurld explain --json -- watch --rules rules.toml",
                "hurld explain -- run --rules rules.toml",
            ],
        ),
        "docs" => (
            "Learn more",
            &[
                "hurld docs",
                "hurld docs --reference",
                "hurld docs --output json",
            ],
        ),
        _ => ("Other", &[]),
    }
}

fn collect_flags(sub: &Command) -> Vec<FlagDoc> {
    sub.get_arguments()
        .filter(|arg| {
            !arg.is_positional()
                && !arg.is_hide_set()
                && arg.get_id().as_str() != "help"
                && arg.get_id().as_str() != "version"
        })
        .map(|arg| {
            let takes_value = arg.get_action().takes_values();
            let value_name = if takes_value {
                arg.get_value_names()
                    .and_then(|names| names.first())
                    .map(|s| s.as_str().to_string())
                    .or_else(|| Some(arg.get_id().as_str().to_uppercase()))
            } else {
                None
            };
            let default = arg
                .get_default_values()
                .first()
                .map(|s| s.to_string_lossy().into_owned());
            let possible_values = if takes_value {
                arg.get_possible_values()
                    .iter()
                    .filter(|pv| !pv.is_hide_set())
                    .map(|pv| pv.get_name().to_string())
                    .collect()
            } else {
                Vec::new()
            };
            FlagDoc {
                name: arg.get_id().as_str().to_string(),
                long: arg.get_long().map(|s| format!("--{s}")),
                short: arg.get_short().map(|c| format!("-{c}")),
                takes_value,
                value_name,
                default,
                possible_values,
                help: arg.get_help().map(|h| h.to_string()).unwrap_or_default(),
            }
        })
        .collect()
}

fn command_usage(root_name: &str, sub: &Command) -> String {
    let bin = format!("{root_name} {}", sub.get_name());
    let rendered = sub.clone().bin_name(bin).render_usage().to_string();
    rendered
        .strip_prefix("Usage: ")
        .unwrap_or(&rendered)
        .trim()
        .to_string()
}

fn collect_entries(root: &Command) -> Vec<DocsCommandEntry> {
    let root_name = root.get_name();
    root.get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| {
            let name = sub.get_name().to_string();
            let (group, examples) = command_meta(&name);
            let short = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
            DocsCommandEntry {
                name,
                group: group.to_string(),
                short,
                usage: command_usage(root_name, sub),
                examples: examples.iter().map(|s| (*s).to_string()).collect(),
                flags: collect_flags(sub),
            }
        })
        .collect()
}

pub fn build_schema_v1(root: &Command) -> CliSchemaV1 {
    let commands = collect_entries(root)
        .into_iter()
        .map(|entry| SchemaCommandDoc {
            name: entry.name,
            group: entry.group,
            about: entry.short,
            usage: entry.usage,
            flags: entry.flags,
        })
        .collect();
    CliSchemaV1 {
        schema_version: 1,
        name: root.get_name().to_string(),
        version: root.get_version().unwrap_or("0.0.0").to_string(),
        about: root.get_about().map(|a| a.to_string()).unwrap_or_default(),
        commands,
    }
}

pub fn build_docs_json(root: &Command) -> CliDocsJson {
    CliDocsJson {
        name: root.get_name().to_string(),
        version: root.get_version().unwrap_or("0.0.0").to_string(),
        about: root.get_about().map(|a| a.to_string()).unwrap_or_default(),
        commands: collect_entries(root),
    }
}

pub fn format_docs_index(root: &Command) -> String {
    let entries = collect_entries(root);
    let mut out = String::new();
    let about = root.get_about().map(|a| a.to_string()).unwrap_or_default();
    out.push_str(&format!("{} — {about}\n", root.get_name()));

    for group in ["Operate", "Inspect", "Learn more", "Other"] {
        let group_entries: Vec<&DocsCommandEntry> =
            entries.iter().filter(|e| e.group == group).collect();
        if group_entries.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{group}:\n"));
        for entry in group_entries {
            out.push_str(&format!("  {:<10} {}\n", entry.name, entry.short));
            out.push_str(&format!("             Usage: {}\n", entry.usage));
        }
    }

    out.push_str("\nMore:\n");
    out.push_str("  hurld docs --reference      Full flag, default, and example reference\n");
    out.push_str("  hurld docs --output json    Machine-readable command and flag index");
    out
}

pub fn format_docs_reference(root: &Command) -> String {
    let entries = collect_entries(root);
    let root_name = root.get_name();
    let version = root.get_version().unwrap_or("0.0.0");
    let mut out = format!("# {root_name} {version} Reference\n");

    for entry in entries {
        out.push_str(&format!(
            "\n## {root_name} {} ({})\n",
            entry.name, entry.group
        ));
        if !entry.short.is_empty() {
            out.push_str(&format!("{}\n", entry.short));
        }
        out.push_str(&format!("Usage: {}\n", entry.usage));

        out.push_str("Flags:\n");
        if entry.flags.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for flag in &entry.flags {
                let mut spec = match (&flag.short, &flag.long) {
                    (Some(s), Some(l)) => format!("{s}, {l}"),
                    (None, Some(l)) => l.clone(),
                    (Some(s), None) => s.clone(),
                    (None, None) => flag.name.clone(),
                };
                if let Some(vn) = &flag.value_name {
                    spec.push_str(&format!(" <{vn}>"));
                }
                let mut meta = Vec::new();
                if let Some(def) = &flag.default {
                    meta.push(format!("default: {def}"));
                }
                if !flag.possible_values.is_empty() {
                    meta.push(format!("values: {}", flag.possible_values.join("|")));
                }
                let meta_str = if meta.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", meta.join("; "))
                };
                if flag.help.is_empty() {
                    out.push_str(&format!("  {spec}{meta_str}\n"));
                } else {
                    out.push_str(&format!("  {spec}{meta_str} — {}\n", flag.help));
                }
            }
        }

        if !entry.examples.is_empty() {
            out.push_str("Examples:\n");
            for ex in &entry.examples {
                out.push_str(&format!("  {ex}\n"));
            }
        }
    }

    out.trim_end().to_string()
}
