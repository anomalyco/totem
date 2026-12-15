//! `wrath logs`: inspect, export, clear or toggle the hub's strictly local error logs.
//!
//! Nothing here uploads or sends logs anywhere. All data stays on the hub or in the local
//! file the user explicitly names with `--export`.

use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, TimeDelta, Utc};
use clap::{Args, Subcommand};
use serde_json::json;
use wrath_client::{ErrorLogEntry, ErrorLogsResponse};

use crate::everyday::{json_out, print, Hub};
use crate::format::{sanitize_terminal, write_json};
use crate::problem::Problem;

/// Arguments for `wrath logs`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct LogsArgs {
    #[command(subcommand)]
    pub command: Option<LogsCommand>,

    #[command(flatten)]
    pub errors: ErrorLogsArgs,
}

/// Subcommands of `wrath logs`.
#[derive(Debug, Subcommand)]
pub enum LogsCommand {
    /// Show, export, clear or toggle the hub's local error logs
    Errors(ErrorLogsArgs),
}

/// Options for `wrath logs` and `wrath logs errors`.
#[derive(Debug, Args, Default, Clone)]
pub struct ErrorLogsArgs {
    /// Show at most this many recent entries (up to 500)
    #[arg(
        long,
        value_name = "N",
        conflicts_with_all = ["clear", "enable", "disable"]
    )]
    pub tail: Option<usize>,

    /// Only entries at this exact level
    #[arg(long, ignore_case = true, value_parser = ["trace", "debug", "info", "warn", "error"],
        conflicts_with_all = ["clear", "enable", "disable"])]
    pub level: Option<String>,

    /// Search targets, messages and fields, ignoring case
    #[arg(long, value_name = "TEXT", conflicts_with_all = ["clear", "enable", "disable"])]
    pub grep: Option<String>,

    /// Only entries since a duration ago (30m, 2h, 1d) or an RFC 3339 timestamp
    #[arg(long, value_name = "DURATION|RFC3339", value_parser = parse_since,
        conflicts_with_all = ["clear", "enable", "disable"])]
    pub since: Option<DateTime<Utc>>,

    /// Write a redacted plain-text log export to this local file
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["clear", "enable", "disable"]
    )]
    pub export: Option<PathBuf>,

    /// Remove all saved local error log files from the hub
    #[arg(
        long,
        conflicts_with_all = ["tail", "export", "enable", "disable"]
    )]
    pub clear: bool,

    /// Turn local error logging on
    #[arg(
        long,
        conflicts_with_all = ["tail", "export", "clear", "disable"]
    )]
    pub enable: bool,

    /// Turn local error logging off
    #[arg(
        long,
        conflicts_with_all = ["tail", "export", "clear", "enable"]
    )]
    pub disable: bool,
}

fn parse_since(raw: &str) -> Result<DateTime<Utc>, &'static str> {
    if let Ok(at) = DateTime::parse_from_rfc3339(raw) {
        return Ok(at.to_utc());
    }
    let duration = if let Some(days) = raw.strip_suffix('d') {
        days.parse().ok().and_then(TimeDelta::try_days)
    } else {
        crate::home::control::parse_duration(raw)
            .and_then(|s| std::time::Duration::try_from_secs_f64(s).ok())
            .and_then(|d| TimeDelta::from_std(d).ok())
    };
    duration
        .filter(|d| *d > TimeDelta::zero())
        .and_then(|d| Utc::now().checked_sub_signed(d))
        .ok_or("Use a duration like 30m, 2h or 1d, or an RFC 3339 timestamp.")
}

fn filter_entries(entries: &mut Vec<ErrorLogEntry>, opts: &ErrorLogsArgs) {
    let query = opts.grep.as_ref().map(|s| s.to_lowercase());
    entries.retain(|entry| {
        opts.level
            .as_ref()
            .is_none_or(|level| level.eq_ignore_ascii_case(&entry.level))
            && opts.since.is_none_or(|since| {
                DateTime::parse_from_rfc3339(&entry.timestamp).is_ok_and(|at| at >= since)
            })
            && query.as_ref().is_none_or(|needle| {
                entry.target.to_lowercase().contains(needle)
                    || entry.message.to_lowercase().contains(needle)
                    || entry
                        .fields
                        .iter()
                        .any(|(k, v)| format!("{k}={v}").to_lowercase().contains(needle))
            })
    });
}

type Done = Result<(), Problem>;

fn io_out(err: std::io::Error) -> Problem {
    Problem::failed("output_failed", format!("Couldn't write the output: {err}."))
}

/// Runs `wrath logs` or `wrath logs errors`.
pub async fn run<W: Write>(hub: &Hub, args: &LogsArgs, out: &mut W) -> Done {
    let opts = match &args.command {
        Some(LogsCommand::Errors(opts)) => opts,
        None => &args.errors,
    };

    if opts.enable {
        return set_enabled(hub, true, out).await;
    }
    if opts.disable {
        return set_enabled(hub, false, out).await;
    }
    if opts.clear {
        return clear_logs(hub, out).await;
    }
    let mut resp = hub
        .client
        .error_logs(opts.tail)
        .await
        .map_err(|e| hub.problem(&e))?;
    if opts.level.is_some() || opts.grep.is_some() || opts.since.is_some() {
        filter_entries(&mut resp.entries, opts);
        // The hub's text also contains the unfiltered entries, including in JSON.
        resp.text = wrath_daemon::error_log::format_export_text(
            &resp,
            opts.tail.unwrap_or(wrath_daemon::error_log::DEFAULT_READ_LIMIT),
        );
    }
    if let Some(dest) = opts.export.as_deref() {
        return export_logs(hub, &resp, dest, out);
    }
    if hub.json {
        return write_json(out, &resp).map_err(io_out);
    }
    print(out, &format_human_logs(&resp))
}

async fn set_enabled<W: Write>(hub: &Hub, enabled: bool, out: &mut W) -> Done {
    let resp = hub
        .client
        .set_error_logs_enabled(enabled)
        .await
        .map_err(|e| hub.problem(&e))?;
    if hub.json {
        return write_json(out, &resp).map_err(io_out);
    }
    if resp.enabled {
        print(
            out,
            "Local error logging is enabled. Logs stay on this hub and are never sent anywhere automatically.\n",
        )
    } else {
        print(
            out,
            "Local error logging is disabled. Existing log files stay on disk until you clear them.\n",
        )
    }
}

async fn clear_logs<W: Write>(hub: &Hub, out: &mut W) -> Done {
    let resp = hub.client.clear_error_logs().await.map_err(|e| hub.problem(&e))?;
    if hub.json {
        return write_json(out, &resp).map_err(io_out);
    }
    print(out, "Local error logs cleared.\n")
}

fn export_logs<W: Write>(hub: &Hub, resp: &ErrorLogsResponse, dest: &Path, out: &mut W) -> Done {
    let bytes = resp.text.len() as u64;
    crate::write_export_atomic(dest, resp.text.as_bytes(), true).map_err(|err| {
        Problem::failed(
            "export_failed",
            format!("Couldn't save the export to {}: {err}.", dest.display()),
        )
    })?;

    if hub.json {
        return json_out(
            out,
            &json!({
                "exported": true,
                "path": dest.display().to_string(),
                "enabled": resp.enabled,
                "bytes": bytes,
                "entries": resp.entries.len(),
                "total_entries": resp.total_entries,
            }),
        );
    }

    let count = resp.entries.len();
    let noun = if count == 1 { "entry" } else { "entries" };
    let size = format_bytes(bytes);
    print(
        out,
        &format!(
            "Wrote {count} local error log {noun} ({size}) to {}.\nLogs are redacted and stay local; nothing is sent automatically.\n",
            sanitize_terminal(&dest.display().to_string()),
        ),
    )
}

/// Formats `ErrorLogsResponse` as plain English with ANSI/control sanitization.
pub fn format_human_logs(resp: &ErrorLogsResponse) -> String {
    let mut out = String::new();
    let state = if resp.enabled {
        "enabled (saved locally only, never sent automatically)"
    } else {
        "disabled"
    };
    out.push_str(&format!("Local error logs  {state}\n"));
    out.push_str(&format!("File              {}\n", sanitize_terminal(&resp.path)));
    out.push_str(&format!("Size              {}\n", format_bytes(resp.bytes)));
    if resp.total_entries == 0 {
        out.push_str("Entries           0\n\nNo errors or warnings recorded.\n");
        return out;
    }

    if resp.entries.len() < resp.total_entries {
        out.push_str(&format!(
            "Entries           {} total (showing {})\n\n",
            resp.total_entries,
            resp.entries.len()
        ));
    } else {
        out.push_str(&format!("Entries           {}\n\n", resp.total_entries));
    }

    if resp.entries.is_empty() {
        out.push_str("No matching entries.\n");
    }
    for entry in &resp.entries {
        out.push_str(&format_entry(entry));
        out.push('\n');
    }
    out
}

fn format_entry(entry: &ErrorLogEntry) -> String {
    let mut line = format!(
        "{} {} {}: {}",
        sanitize_terminal(&entry.timestamp),
        sanitize_terminal(&entry.level),
        sanitize_terminal(&entry.target),
        sanitize_terminal(&entry.message),
    );
    for (key, value) in &entry.fields {
        line.push(' ');
        line.push_str(&sanitize_terminal(key));
        line.push('=');
        line.push_str(&sanitize_terminal(value));
    }
    line
}

/// Formats a byte count into a short human-readable string.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[tokio::test]
    async fn filters_apply_to_display_json_and_export_without_leaking_the_original_text() {
        use crate::cli::Cli;
        use axum::{routing::get, Json, Router};
        use clap::Parser;

        let entry = |minute, level, target, message, fields| {
            json!({
                "timestamp":format!("2026-12-11T10:{minute}:00Z"), "level":level,
                "target":target, "message":message, "fields":fields,
            })
        };
        let response = json!({
            "enabled":true, "path":"errors.jsonl", "bytes":500, "total_entries":6,
            "entries":[
                entry(10,"WARN","bridge","too early",json!({})),
                entry(11,"ERROR","bridge","wrong level",json!({})),
                entry(12,"WARN","other","unrelated",json!({})),
                entry(13,"WARN","Bridge","timeout",json!({})),
                entry(14,"WARN","other","bridge lost",json!({})),
                entry(15,"WARN","other","failed",json!({"source":"BRIDGE"})),
            ],
            "text":"unfiltered export",
        });
        let app = Router::new().route("/v1/admin/error-logs", get(move || async move { Json(response) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("filtered.txt");
        for extra in [vec![], vec!["--json"], vec!["--export", dest.to_str().unwrap()]] {
            let args = [
                "wrath",
                "--url",
                &url,
                "--token",
                "fixture",
                "logs",
                "--level",
                "warn",
                "--grep",
                "bRiDgE",
                "--since",
                "2026-12-11T11:13:00+01:00",
            ];
            let cli = Cli::try_parse_from(args.into_iter().chain(extra.iter().copied())).unwrap();
            let mut out = Vec::new();
            crate::run(cli, &mut &[][..], &mut out, &mut Vec::new())
                .await
                .unwrap();
            let text = if extra.contains(&"--export") {
                std::fs::read_to_string(&dest).unwrap()
            } else {
                String::from_utf8(out).unwrap()
            };
            for found in ["timeout", "bridge lost", "BRIDGE"] {
                assert!(text.contains(found), "{text}");
            }
            for absent in ["unfiltered export", "too early", "wrong level", "unrelated"] {
                assert!(!text.contains(absent), "{text}");
            }
        }
    }

    #[test]
    fn logs_accept_relative_windows_and_reject_invalid_or_destructive_combinations() {
        use crate::cli::Cli;
        use clap::Parser;

        for (window, seconds) in [("30m", 1800), ("2h", 7200), ("1d", 86400)] {
            let before = Utc::now();
            let cli = Cli::try_parse_from(["wrath", "logs", "errors", "--since", window]).unwrap();
            let crate::cli::Command::Logs(LogsArgs {
                command: Some(LogsCommand::Errors(opts)),
                ..
            }) = cli.command
            else {
                panic!("expected log filters");
            };
            let reference = opts.since.unwrap() + TimeDelta::seconds(seconds);
            assert!((before..=Utc::now()).contains(&reference));
        }
        for window in ["yesterday", "9999999999999999999999d", "0h"] {
            assert!(Cli::try_parse_from(["wrath", "logs", "--since", window]).is_err());
        }
        assert!(Cli::try_parse_from(["wrath", "logs", "--grep", "bridge", "--clear"]).is_err());
    }

    #[test]
    fn format_bytes_renders_b_kib_and_mib() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
    }

    #[test]
    fn format_human_logs_sanitizes_and_avoids_banned_punctuation() {
        let mut fields = BTreeMap::new();
        fields.insert("token".to_owned(), "[redacted]".to_owned());
        let resp = ErrorLogsResponse {
            enabled: true,
            path: "/var/lib/wrath/logs/errors.jsonl".to_owned(),
            bytes: 128,
            total_entries: 1,
            entries: vec![ErrorLogEntry {
                timestamp: "2026-12-11T10:00:00.000Z".to_owned(),
                level: "ERROR".to_owned(),
                target: "wrath_daemon".to_owned(),
                message: "\x1b[31mbridge failed\x1b[0m".to_owned(),
                fields,
            }],
            text: String::new(),
        };
        let rendered = format_human_logs(&resp);
        assert!(rendered.contains("enabled"));
        assert!(rendered.contains("bridge failed"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{2014}'));
        assert!(!rendered.contains('\u{00B7}'));
    }
}
