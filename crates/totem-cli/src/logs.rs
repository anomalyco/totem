//! `totem logs`: inspect, export, clear or toggle the hub's strictly local error logs.
//!
//! Nothing here uploads or sends logs anywhere. All data stays on the hub or in the local
//! file the user explicitly names with `--export`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;
use totem_client::{ErrorLogEntry, ErrorLogsResponse};
use uuid::Uuid;

use crate::everyday::{json_out, print, Hub};
use crate::format::{sanitize_terminal, write_json};
use crate::problem::Problem;

/// Arguments for `totem logs`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct LogsArgs {
    #[command(subcommand)]
    pub command: Option<LogsCommand>,

    #[command(flatten)]
    pub errors: ErrorLogsArgs,
}

/// Subcommands of `totem logs`.
#[derive(Debug, Subcommand)]
pub enum LogsCommand {
    /// Show, export, clear or toggle the hub's local error logs
    Errors(ErrorLogsArgs),
}

/// Options for `totem logs` and `totem logs errors`.
#[derive(Debug, Args, Default, Clone)]
pub struct ErrorLogsArgs {
    /// Show at most this many recent entries (up to 500)
    #[arg(
        long,
        value_name = "N",
        conflicts_with_all = ["clear", "enable", "disable"]
    )]
    pub tail: Option<usize>,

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

type Done = Result<(), Problem>;

fn io_out(err: std::io::Error) -> Problem {
    Problem::failed("output_failed", format!("Couldn't write the output: {err}."))
}

/// Runs `totem logs` or `totem logs errors`.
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
    if let Some(dest) = opts.export.as_deref() {
        return export_logs(hub, opts.tail, dest, out).await;
    }
    show_logs(hub, opts.tail, out).await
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
    let resp = hub
        .client
        .clear_error_logs()
        .await
        .map_err(|e| hub.problem(&e))?;
    if hub.json {
        return write_json(out, &resp).map_err(io_out);
    }
    print(out, "Local error logs cleared.\n")
}

async fn export_logs<W: Write>(
    hub: &Hub,
    tail: Option<usize>,
    dest: &Path,
    out: &mut W,
) -> Done {
    let resp = hub
        .client
        .error_logs(tail)
        .await
        .map_err(|e| hub.problem(&e))?;

    write_export_atomic(dest, resp.text.as_bytes())?;

    if hub.json {
        return json_out(
            out,
            &json!({
                "exported": true,
                "path": dest.display().to_string(),
                "enabled": resp.enabled,
                "bytes": resp.bytes,
                "entries": resp.entries.len(),
                "total_entries": resp.total_entries,
            }),
        );
    }

    let count = resp.entries.len();
    let noun = if count == 1 { "entry" } else { "entries" };
    let size = format_bytes(resp.bytes);
    print(
        out,
        &format!(
            "Wrote {count} local error log {noun} ({size}) to {}.\nLogs are redacted and stay local; nothing is sent automatically.\n",
            sanitize_terminal(&dest.display().to_string()),
        ),
    )
}

async fn show_logs<W: Write>(hub: &Hub, tail: Option<usize>, out: &mut W) -> Done {
    let resp = hub
        .client
        .error_logs(tail)
        .await
        .map_err(|e| hub.problem(&e))?;

    if hub.json {
        return write_json(out, &resp).map_err(io_out);
    }

    let text = format_human_logs(&resp);
    print(out, &text)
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
            "Entries           {} total (showing last {})\n\n",
            resp.total_entries,
            resp.entries.len()
        ));
    } else {
        out.push_str(&format!("Entries           {}\n\n", resp.total_entries));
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

/// Writes `content` to `dest` atomically via a private temporary file in the same directory.
fn write_export_atomic(dest: &Path, content: &[u8]) -> Done {
    if dest.is_dir() {
        return Err(Problem::failed(
            "export_failed",
            format!(
                "Cannot write the export to {}: that path is a folder. Choose a file path instead.",
                dest.display()
            ),
        ));
    }

    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        return Err(Problem::failed(
            "export_failed",
            format!(
                "Cannot write the export to {}: folder {} does not exist.",
                dest.display(),
                parent.display()
            ),
        ));
    }

    let tmp_name = format!(".totem-error-logs-export-{}.tmp", Uuid::now_v7());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|err| {
        Problem::failed(
            "export_failed",
            format!("Couldn't create temporary export file {}: {err}.", tmp_path.display()),
        )
    })?;

    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Problem::failed(
            "export_failed",
            format!("Couldn't write the export to {}: {err}.", dest.display()),
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Problem::failed(
            "export_failed",
            format!("Couldn't save the export to {}: {err}.", dest.display()),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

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
            path: "/var/lib/totem/logs/errors.jsonl".to_owned(),
            bytes: 128,
            total_entries: 1,
            entries: vec![ErrorLogEntry {
                timestamp: "2026-12-11T10:00:00.000Z".to_owned(),
                level: "ERROR".to_owned(),
                target: "totem_daemon".to_owned(),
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