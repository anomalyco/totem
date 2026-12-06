//! Plain text for people: aligned tables and the home's words for states and times.
//!
//! Pure: callers pass `now` where time matters.

use totem_protocol::{IntegrationState, IntegrationStatus, PendingApproval};

use crate::format::sanitize_terminal;

/// Renders an aligned table: a header row, then one row per item, columns two spaces apart.
/// No borders, no colour. Cells are sanitised for the terminal.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| sanitize_terminal(cell)).collect())
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(i) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let line = |cells: Vec<&str>| -> String {
        let last = cells.len().saturating_sub(1);
        let mut out = String::new();
        for (i, cell) in cells.into_iter().enumerate() {
            out.push_str(cell);
            if i < last {
                let pad = widths[i].saturating_sub(cell.chars().count()) + 2;
                out.extend(std::iter::repeat_n(' ', pad));
            }
        }
        out.trim_end().to_owned()
    };
    let mut out = line(headers.to_vec());
    out.push('\n');
    for row in &rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
        out.push('\n');
    }
    out
}

/// Two-column "label  value" lines, labels aligned.
pub fn pairs(items: &[(&str, String)]) -> String {
    let width = items.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
    let mut out = String::new();
    for (key, value) in items {
        let pad = width - key.chars().count() + 2;
        out.push_str(key);
        out.extend(std::iter::repeat_n(' ', pad));
        out.push_str(&sanitize_terminal(value));
        out.push('\n');
    }
    out
}

/// An integration's state in words.
pub fn integration_state(state: IntegrationState) -> &'static str {
    match state {
        IntegrationState::Starting => "Starting",
        IntegrationState::Running => "Running",
        IntegrationState::Failed => "Not working",
        IntegrationState::Retrying => "Retrying",
        IntegrationState::Stopped => "Stopped",
        IntegrationState::Unknown => "No data",
    }
}

/// `in 30s`, `in 4 min`, `in 2 h`; `now` for anything already due.
pub fn time_until(now_ms: i64, at_ms: i64) -> String {
    let secs = (at_ms - now_ms) / 1000;
    if secs <= 0 {
        "now".to_owned()
    } else if secs < 90 {
        format!("in {secs}s")
    } else if secs < 90 * 60 {
        format!("in {} min", (secs + 30) / 60)
    } else {
        format!("in {} h", (secs + 1800) / 3600)
    }
}

/// What is wrong with an integration and when it is tried again, in one line.
pub fn integration_detail(status: &IntegrationStatus, now_ms: i64) -> String {
    let message = status
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| m.trim_end_matches('.').to_owned());
    let retry = status
        .retry_at_ms
        .filter(|_| matches!(status.state, IntegrationState::Failed | IntegrationState::Retrying))
        .map(|at| format!("trying again {}", time_until(now_ms, at)));
    match (message, retry) {
        (Some(m), Some(r)) => format!("{m} ({r})"),
        (Some(m), None) => m,
        (None, Some(r)) => capitalize(&r),
        (None, None) => String::new(),
    }
}

/// Whether an integration needs the person's attention.
pub fn is_problem(status: &IntegrationStatus) -> bool {
    matches!(status.state, IntegrationState::Failed | IntegrationState::Retrying)
}

/// What `totem status` says about integrations to a token that may not see them.
pub const INTEGRATIONS_HIDDEN: &str = "Not shown to this access token";

/// `6 integrations, 1 needs attention`: one that is retrying on its own is not "not working".
pub fn integration_counts(running: usize, failed: usize, total: usize) -> String {
    let noun = if total == 1 { "integration" } else { "integrations" };
    match (total, failed) {
        (0, _) => "None set up yet".to_owned(),
        (_, 0) if running == total => format!("{total} {noun}, all running"),
        (_, 0) => format!("{total} {noun}, {running} running"),
        (_, 1) => format!("{total} {noun}, 1 needs attention"),
        _ => format!("{total} {noun}, {failed} need attention"),
    }
}

/// The short id shown for an approval: its first 8 characters.
pub fn short_id(approval: &PendingApproval) -> String {
    short_approval_id(&approval.id)
}

/// The short form of an approval id people type: its last 8 characters. An approval id starts
/// with the time it was made, so two made in the same minute share their first characters;
/// the end is random.
pub fn short_approval_id(id: &uuid::Uuid) -> String {
    let full = id.to_string();
    full[full.len().saturating_sub(8)..].to_owned()
}

/// What an approval would do, in words: its change when the hub knows it, else its action.
pub fn approval_change(approval: &PendingApproval) -> String {
    approval
        .change
        .clone()
        .unwrap_or_else(|| approval.action.clone())
}

pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `1 device`, `3 devices`.
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: IntegrationState, message: Option<&str>, retry: Option<i64>) -> IntegrationStatus {
        IntegrationStatus {
            id: "hue".into(),
            name: "Philips Hue".into(),
            state,
            message: message.map(str::to_owned),
            since_ms: 0,
            retry_at_ms: retry,
        }
    }

    #[test]
    fn tables_align_without_decoration() {
        let text = table(
            &["Room", "Device", "State"],
            &[
                vec!["Living Room".into(), "Ceiling Lamp".into(), "On, 80%".into()],
                vec!["Kitchen".into(), "Leak Sensor".into(), "Clear".into()],
            ],
        );
        assert_eq!(
            text,
            "Room         Device        State\n\
             Living Room  Ceiling Lamp  On, 80%\n\
             Kitchen      Leak Sensor   Clear\n"
        );
        assert_eq!(pairs(&[("Hub", "Totem".into()), ("Version", "0.1.0".into())]), "Hub      Totem\nVersion  0.1.0\n");
    }

    #[test]
    fn cells_cannot_smuggle_terminal_escapes() {
        let text = table(&["Device"], &[vec!["\x1b[31mRed\x1b[0m".into()]]);
        assert_eq!(text, "Device\nRed\n");
    }

    #[test]
    fn integration_words() {
        let now = 1_000_000;
        let failed = status(IntegrationState::Retrying, Some("Could not reach the bridge."), Some(now + 30_000));
        assert_eq!(integration_detail(&failed, now), "Could not reach the bridge (trying again in 30s)");
        assert!(is_problem(&failed));
        assert_eq!(integration_detail(&status(IntegrationState::Running, None, None), now), "");
        assert_eq!(integration_state(IntegrationState::Failed), "Not working");
        assert_eq!(integration_counts(6, 0, 6), "6 integrations, all running");
        assert_eq!(integration_counts(5, 1, 6), "6 integrations, 1 needs attention");
        assert_eq!(integration_counts(4, 2, 6), "6 integrations, 2 need attention");
        assert_eq!(integration_counts(0, 0, 0), "None set up yet");
        assert_eq!(INTEGRATIONS_HIDDEN, "Not shown to this access token");
        assert_eq!(time_until(now, now + 4 * 60_000), "in 4 min");
        assert_eq!(time_until(now, now - 1), "now");
    }
}
