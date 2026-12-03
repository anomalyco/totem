//! Log output: `HH:MM:SS LEVEL message` for people, JSON lines on request.
//!
//! The human format has no ANSI colour unless stderr is a terminal, so the system journal
//! never stores escape codes, and drops a line identical to one already written in the
//! last minute, so a device that keeps failing cannot flood the log.

use std::collections::HashMap;
use std::fmt;
use std::io::IsTerminal as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::EnvFilter;

use crate::config::LogFormat;

/// A repeated identical line is written at most once per this window.
pub const REPEAT_WINDOW: Duration = Duration::from_secs(60);

/// Most distinct lines remembered for repeat suppression.
const REPEAT_MEMORY: usize = 512;

/// Remembers when each distinct line was last written.
#[derive(Debug, Default)]
pub struct RepeatFilter {
    seen: HashMap<String, Instant>,
}

impl RepeatFilter {
    /// Returns `true` when `line` should be written at `now`.
    pub fn admit(&mut self, line: &str, now: Instant) -> bool {
        if let Some(last) = self.seen.get(line) {
            if now.saturating_duration_since(*last) < REPEAT_WINDOW {
                return false;
            }
        }
        if self.seen.len() >= REPEAT_MEMORY {
            self.seen
                .retain(|_, last| now.saturating_duration_since(*last) < REPEAT_WINDOW);
            if self.seen.len() >= REPEAT_MEMORY {
                self.seen.clear();
            }
        }
        self.seen.insert(line.to_string(), now);
        true
    }
}

/// `HH:MM:SS LEVEL message key=value` formatter with repeat suppression.
pub struct HumanFormat {
    ansi: bool,
    repeats: Mutex<RepeatFilter>,
}

impl HumanFormat {
    /// Builds the formatter; `ansi` adds colour to the level.
    pub fn new(ansi: bool) -> Self {
        Self {
            ansi,
            repeats: Mutex::new(RepeatFilter::default()),
        }
    }
}

fn level_label(level: Level, ansi: bool) -> String {
    let (text, colour) = match level {
        Level::ERROR => ("ERROR", "31"),
        Level::WARN => ("WARN ", "33"),
        Level::INFO => ("INFO ", "32"),
        Level::DEBUG => ("DEBUG", "34"),
        Level::TRACE => ("TRACE", "35"),
    };
    if ansi {
        format!("\u{1b}[{colour}m{text}\u{1b}[0m")
    } else {
        text.to_string()
    }
}

impl<S, N> FormatEvent<S, N> for HumanFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut body = String::new();
        ctx.format_fields(Writer::new(&mut body), event)?;
        let level = *event.metadata().level();
        let key = format!("{level} {body}");
        let admitted = match self.repeats.lock() {
            Ok(mut repeats) => repeats.admit(&key, Instant::now()),
            Err(_) => true,
        };
        if !admitted {
            return Ok(());
        }
        let clock = chrono::Local::now().format("%H:%M:%S");
        writeln!(writer, "{clock} {} {body}", level_label(level, self.ansi))
    }
}

/// Installs the global log subscriber.
///
/// `RUST_LOG` overrides `level` for troubleshooting. An invalid level falls back to
/// `info` with a warning instead of failing silently.
pub fn init(level: &str, format: LogFormat) {
    let (filter, bad_level) = match EnvFilter::try_from_default_env() {
        Ok(filter) => (filter, false),
        Err(_) => match EnvFilter::try_new(level) {
            Ok(filter) => (filter, false),
            Err(_) => (EnvFilter::new("info"), true),
        },
    };
    let installed = match format {
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init()
            .is_ok(),
        LogFormat::Human => {
            let ansi = std::io::stderr().is_terminal();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .with_ansi(ansi)
                .event_format(HumanFormat::new(ansi))
                .try_init()
                .is_ok()
        }
    };
    if installed && bad_level {
        tracing::warn!("log_level \"{level}\" is not valid; using \"info\"");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_lines_are_written_once_a_minute() {
        let mut filter = RepeatFilter::default();
        let start = Instant::now();
        assert!(filter.admit("WARN mqtt: connection refused", start));
        assert!(!filter.admit("WARN mqtt: connection refused", start + Duration::from_secs(1)));
        assert!(!filter.admit("WARN mqtt: connection refused", start + Duration::from_secs(59)));
        assert!(filter.admit("WARN hue: timed out", start + Duration::from_secs(2)));
        assert!(filter.admit("WARN mqtt: connection refused", start + Duration::from_secs(61)));
    }

    #[test]
    fn repeat_memory_stays_bounded() {
        let mut filter = RepeatFilter::default();
        let now = Instant::now();
        for index in 0..(REPEAT_MEMORY * 3) {
            assert!(filter.admit(&format!("line {index}"), now));
        }
        assert!(filter.seen.len() <= REPEAT_MEMORY);
    }

    #[test]
    fn levels_have_no_escape_codes_without_a_terminal() {
        assert_eq!(level_label(Level::WARN, false), "WARN ");
        assert!(!level_label(Level::ERROR, false).contains('\u{1b}'));
        assert!(level_label(Level::ERROR, true).contains('\u{1b}'));
    }
}
