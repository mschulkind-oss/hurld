use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::doctor::{CheckStatus, DoctorProbeEnv, check_btf, check_rules, check_yeet};

pub const DECISION_ENVELOPE_SCHEMA_VERSION: u32 = 1;

/// Strict Goldfish Level 3 `DecisionEnvelope` emitted by `hurld explain --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionEnvelope {
    pub schema_version: u32,
    pub decision: String,
    pub layer: String,
    pub why: String,
    pub actor: String,
    pub agent_next: Vec<String>,
    pub human_next: Vec<String>,
    pub standing: String,
    pub side_effects: String,
}

impl DecisionEnvelope {
    pub fn allow(why: impl Into<String>, next_cmd: impl Into<String>) -> Self {
        Self {
            schema_version: DECISION_ENVELOPE_SCHEMA_VERSION,
            decision: "allow".to_string(),
            layer: "precondition".to_string(),
            why: why.into(),
            actor: "agent".to_string(),
            agent_next: vec![next_cmd.into()],
            human_next: Vec::new(),
            standing: "active".to_string(),
            side_effects: "none".to_string(),
        }
    }

    pub fn blocked_agent(why: impl Into<String>, agent_next: Vec<String>) -> Self {
        Self {
            schema_version: DECISION_ENVELOPE_SCHEMA_VERSION,
            decision: "blocked".to_string(),
            layer: "precondition".to_string(),
            why: why.into(),
            actor: "agent".to_string(),
            agent_next,
            human_next: Vec::new(),
            standing: "missing".to_string(),
            side_effects: "none".to_string(),
        }
    }

    pub fn blocked_human(
        why: impl Into<String>,
        human_next: Vec<String>,
        agent_next: Vec<String>,
    ) -> Self {
        Self {
            schema_version: DECISION_ENVELOPE_SCHEMA_VERSION,
            decision: "blocked".to_string(),
            layer: "precondition".to_string(),
            why: why.into(),
            actor: "human".to_string(),
            agent_next,
            human_next,
            standing: "missing".to_string(),
            side_effects: "none".to_string(),
        }
    }

    /// Exit code corresponding to this decision (`0` on `allow`, `4` on `blocked`).
    pub fn exit_code(&self) -> u8 {
        if self.decision == "allow" { 0 } else { 4 }
    }
}

fn quote_shell_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`' | ';'))
    {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    } else {
        arg.to_string()
    }
}

fn format_next_cmd(command: &[String]) -> String {
    let quoted: Vec<String> = command.iter().map(|a| quote_shell_arg(a)).collect();
    format!("hurld {}", quoted.join(" "))
}

fn parse_flag_value(args: &[String], flag: &str) -> Result<Option<PathBuf>, String> {
    let prefix = format!("{flag}=");
    let mut iter = args.iter();
    let mut found: Option<PathBuf> = None;
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == flag {
            if found.is_some() {
                return Err(format!("duplicate flag {flag}"));
            }
            let val = iter
                .next()
                .ok_or_else(|| format!("missing value for {flag}"))?;
            if val.starts_with('-') {
                return Err(format!("missing value for {flag} (got flag '{val}')"));
            }
            found = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix(&prefix) {
            if found.is_some() {
                return Err(format!("duplicate flag {flag}"));
            }
            if val.is_empty() {
                return Err(format!("empty value for {flag}"));
            }
            found = Some(PathBuf::from(val));
        }
    }
    Ok(found)
}

/// Evaluate preconditions for `<command...>` using the system environment without
/// executing the command or writing any files.
pub fn evaluate_explain(command: &[String]) -> DecisionEnvelope {
    let env = DoctorProbeEnv::from_system();
    evaluate_explain_with_env(command, &env, Some(Path::new("/usr/bin/yeet")))
}

/// Evaluate preconditions for `<command...>` against an explicit probe environment.
pub fn evaluate_explain_with_env(
    command: &[String],
    env: &DoctorProbeEnv,
    yeet_fallback: Option<&Path>,
) -> DecisionEnvelope {
    let Some(subcmd) = command.first().map(String::as_str) else {
        return DecisionEnvelope::blocked_agent(
            "no subcommand provided",
            vec!["hurld docs --output json".to_string()],
        );
    };
    let rest = &command[1..];

    match subcmd {
        "summary" | "disk" | "paths" | "docs" | "doctor" | "explain" | "sink" | "__schema" => {
            DecisionEnvelope::allow(
                format!("subcommand '{subcmd}' has no external host prerequisites"),
                format_next_cmd(command),
            )
        }
        "watch" => {
            let rules_arg = match parse_flag_value(rest, "--rules") {
                Ok(v) => v,
                Err(e) => {
                    return DecisionEnvelope::blocked_agent(
                        e,
                        vec!["hurld doctor --json".to_string()],
                    );
                }
            };
            let rules_check = check_rules(rules_arg.as_deref());
            if rules_check.status == CheckStatus::Ok {
                DecisionEnvelope::allow(
                    format!("watch preconditions satisfied ({})", rules_check.detail),
                    format_next_cmd(command),
                )
            } else {
                DecisionEnvelope::blocked_agent(
                    rules_check.detail,
                    vec!["hurld doctor --json".to_string()],
                )
            }
        }
        "run" => {
            let rules_arg = match parse_flag_value(rest, "--rules") {
                Ok(v) => v,
                Err(e) => {
                    return DecisionEnvelope::blocked_agent(
                        e,
                        vec!["hurld doctor --json".to_string()],
                    );
                }
            };
            let yeet_arg = match parse_flag_value(rest, "--yeet-bin") {
                Ok(v) => v.unwrap_or_else(|| PathBuf::from("yeet")),
                Err(e) => {
                    return DecisionEnvelope::blocked_agent(
                        e,
                        vec!["hurld doctor --json".to_string()],
                    );
                }
            };

            let btf_check = check_btf(&env.btf_path);
            let yeet_check = check_yeet(&yeet_arg, &env.path_dirs, yeet_fallback);
            let rules_check = check_rules(rules_arg.as_deref());

            let mut human_reasons = Vec::new();
            let mut human_next = Vec::new();
            if btf_check.status != CheckStatus::Ok {
                human_reasons.push(btf_check.detail);
                if let Some(fix) = btf_check.fix {
                    human_next.push(fix);
                }
            }
            if yeet_check.status != CheckStatus::Ok {
                human_reasons.push(yeet_check.detail);
                if let Some(fix) = yeet_check.fix {
                    human_next.push(fix);
                }
            }

            if !human_reasons.is_empty() {
                let mut agent_next = Vec::new();
                if rules_check.status != CheckStatus::Ok {
                    human_reasons.push(rules_check.detail);
                    agent_next.push("hurld doctor --json".to_string());
                }
                return DecisionEnvelope::blocked_human(
                    human_reasons.join("; "),
                    human_next,
                    agent_next,
                );
            }

            if rules_check.status != CheckStatus::Ok {
                return DecisionEnvelope::blocked_agent(
                    rules_check.detail,
                    vec!["hurld doctor --json".to_string()],
                );
            }

            DecisionEnvelope::allow(
                "all run preconditions satisfied (btf, yeet, rules)",
                format_next_cmd(command),
            )
        }
        other => DecisionEnvelope::blocked_agent(
            format!("unknown subcommand '{other}'"),
            vec!["hurld docs --output json".to_string()],
        ),
    }
}

pub fn format_explain_human(env: &DecisionEnvelope) -> String {
    let mut lines = vec![
        format!("Decision: {} ({})", env.decision, env.layer),
        format!("Actor:    {}", env.actor),
        format!("Standing: {}", env.standing),
        format!("Why:      {}", env.why),
    ];
    if !env.agent_next.is_empty() {
        lines.push(format!("Agent next: {}", env.agent_next.join(" | ")));
    }
    if !env.human_next.is_empty() {
        lines.push(format!("Human next: {}", env.human_next.join(" | ")));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn make_env(dir: &Path, with_btf: bool, with_yeet: bool) -> DoctorProbeEnv {
        let btf_path = dir.join("vmlinux");
        if with_btf {
            fs::write(&btf_path, b"btf").unwrap();
        }
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        if with_yeet {
            let yeet = bin_dir.join("yeet");
            fs::write(&yeet, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&yeet, fs::Permissions::from_mode(0o755)).unwrap();
        }
        DoctorProbeEnv {
            btf_path,
            path_dirs: vec![bin_dir],
            yeetd_sockets: Vec::new(),
        }
    }

    #[test]
    fn local_subcommands_are_always_allowed() {
        let dir = tempdir().unwrap();
        let env = make_env(dir.path(), false, false);
        for sub in ["summary", "docs", "doctor", "explain", "sink"] {
            let cmd = vec![sub.to_string()];
            let res = evaluate_explain_with_env(&cmd, &env, None);
            assert_eq!(res.decision, "allow", "{sub}");
            assert_eq!(res.layer, "precondition");
            assert_eq!(res.actor, "agent");
            assert_eq!(res.standing, "active");
            assert_eq!(res.side_effects, "none");
            assert_eq!(res.exit_code(), 0);
            assert_eq!(res.agent_next, vec![format!("hurld {sub}")]);
            assert!(res.human_next.is_empty());
        }
    }

    #[test]
    fn watch_evaluates_rules_validity() {
        let dir = tempdir().unwrap();
        let env = make_env(dir.path(), false, false);
        let rules = dir.path().join("rules.toml");
        fs::write(&rules, "[defaults]\n").unwrap();

        let ok = evaluate_explain_with_env(
            &[
                "watch".to_string(),
                "--rules".to_string(),
                rules.to_str().unwrap().to_string(),
            ],
            &env,
            None,
        );
        assert_eq!(ok.decision, "allow");
        assert_eq!(ok.exit_code(), 0);

        let missing = evaluate_explain_with_env(
            &[
                "watch".to_string(),
                "--rules".to_string(),
                "/nonexistent/hurld-rules.toml".to_string(),
            ],
            &env,
            None,
        );
        assert_eq!(missing.decision, "blocked");
        assert_eq!(missing.actor, "agent");
        assert_eq!(missing.standing, "missing");
        assert_eq!(missing.agent_next, vec!["hurld doctor --json"]);
        assert_eq!(missing.exit_code(), 4);
    }

    #[test]
    fn run_distinguishes_host_and_rules_blockers() {
        let dir = tempdir().unwrap();
        let rules = dir.path().join("rules.toml");
        fs::write(&rules, "[defaults]\n").unwrap();
        let rules_str = rules.to_str().unwrap().to_string();

        // Missing BTF/yeet -> blocked with actor=human
        let no_host = make_env(dir.path(), false, false);
        let blocked_host = evaluate_explain_with_env(
            &["run".to_string(), "--rules".to_string(), rules_str.clone()],
            &no_host,
            None,
        );
        assert_eq!(blocked_host.decision, "blocked");
        assert_eq!(blocked_host.actor, "human");
        assert!(!blocked_host.human_next.is_empty());
        assert_eq!(blocked_host.exit_code(), 4);

        // Host OK, missing rules -> blocked with actor=agent
        let ok_host = make_env(dir.path(), true, true);
        let blocked_rules = evaluate_explain_with_env(
            &[
                "run".to_string(),
                "--rules".to_string(),
                "/nonexistent/hurld-rules.toml".to_string(),
            ],
            &ok_host,
            None,
        );
        assert_eq!(blocked_rules.decision, "blocked");
        assert_eq!(blocked_rules.actor, "agent");
        assert_eq!(blocked_rules.agent_next, vec!["hurld doctor --json"]);
        assert_eq!(blocked_rules.exit_code(), 4);

        // All OK -> allow
        let allowed = evaluate_explain_with_env(
            &["run".to_string(), "--rules".to_string(), rules_str],
            &ok_host,
            None,
        );
        assert_eq!(allowed.decision, "allow");
        assert_eq!(allowed.exit_code(), 0);
    }

    #[test]
    fn unknown_subcommand_is_blocked_with_docs_next() {
        let dir = tempdir().unwrap();
        let env = make_env(dir.path(), false, false);
        let res = evaluate_explain_with_env(&["bogus".to_string()], &env, None);
        assert_eq!(res.decision, "blocked");
        assert_eq!(res.actor, "agent");
        assert_eq!(res.agent_next, vec!["hurld docs --output json"]);
        assert_eq!(res.exit_code(), 4);
    }
}
