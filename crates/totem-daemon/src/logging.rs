//! Log output: `HH:MM:SS LEVEL message` for people (debug lines add their details as
//! `key=value`), JSON lines with every detail on request.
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

/// `HH:MM:SS LEVEL message` formatter with repeat suppression; debug lines keep `key=value`.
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
        let level = *event.metadata().level();
        // A line people read is its sentence; the details beside it (attempts, raw errors,
        // codes) are kept for debugging and for the JSON log.
        let mut body = String::new();
        if level <= Level::INFO {
            let mut sentence = Sentence::default();
            event.record(&mut sentence);
            body = sentence.0;
        }
        if body.is_empty() {
            ctx.format_fields(Writer::new(&mut body), event)?;
        }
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

/// The sentence of an event: its `message`, the last one when a field shares the name.
#[derive(Default)]
struct Sentence(String);

impl tracing::field::Visit for Sentence {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_owned();
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

/// Installs the global log subscriber.
///
/// `RUST_LOG` overrides `level` for troubleshooting. An invalid level falls back to
/// `info` with a warning instead of failing silently.
pub fn init(level: &str, format: LogFormat) {
    init_with_error_log(level, format, None);
}

/// Installs the global log subscriber, optionally attaching a local-only
/// [`crate::error_log::LocalErrorLogStore`] layer alongside the stderr formatter.
///
/// `RUST_LOG` overrides `level` for stderr output. When `error_log` is supplied,
/// redacted `WARN` and `ERROR` events are also recorded locally under
/// `<data_dir>/logs/errors.jsonl` whenever collection is enabled.
pub fn init_with_error_log(
    level: &str,
    format: LogFormat,
    error_log: Option<std::sync::Arc<crate::error_log::LocalErrorLogStore>>,
) {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::Layer as _;

    let (filter, bad_level) = match EnvFilter::try_from_default_env() {
        Ok(filter) => (filter, false),
        Err(_) => match EnvFilter::try_new(level) {
            Ok(filter) => (filter, false),
            Err(_) => (EnvFilter::new("info"), true),
        },
    };
    let error_layer = error_log.map(|store| store.tracing_layer());
    let installed = match format {
        LogFormat::Json => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::io::stderr)
                .with_filter(filter);
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(error_layer)
                .try_init()
                .is_ok()
        }
        LogFormat::Human => {
            let ansi = std::io::stderr().is_terminal();
            let fmt_layer = tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(ansi)
                .event_format(HumanFormat::new(ansi))
                .with_filter(filter);
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(error_layer)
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

    /// What the human format writes for the events `emit` sends, with `level` as the filter.
    fn written(level: &str, emit: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().map_or(Ok(bytes.len()), |mut kept| {
                    kept.extend_from_slice(bytes);
                    Ok(bytes.len())
                })
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(level))
            .with_writer(move || writer.clone())
            .event_format(HumanFormat::new(false))
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = buffer.0.lock().map(|kept| kept.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn a_line_people_read_is_its_sentence_without_the_details_kept_for_debugging() {
        let line = written("info", || {
            tracing::warn!(attempt = 1, error = "websocket transport error: IO error", "Home Assistant did not answer");
        });
        assert!(line.ends_with("WARN  Home Assistant did not answer\n"), "{line:?}");
        assert!(!line.contains("attempt=") && !line.contains("error="), "{line:?}");
        // Debugging keeps every detail.
        let line = written("debug", || {
            tracing::debug!(attempt = 1, error = "connect timed out", "a reconnect failed");
        });
        assert!(line.contains("a reconnect failed") && line.contains("attempt=1"), "{line:?}");
    }

    #[test]
    fn levels_have_no_escape_codes_without_a_terminal() {
        assert_eq!(level_label(Level::WARN, false), "WARN ");
        assert!(!level_label(Level::ERROR, false).contains('\u{1b}'));
        assert!(level_label(Level::ERROR, true).contains('\u{1b}'));
    }

    #[test]
    fn human_format_composes_cleanly_with_local_error_log_layer() {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::Layer as _;

        let scratch = std::env::temp_dir().join(format!(
            "totem-logging-compose-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&scratch).expect("scratch dir");
        let store = std::sync::Arc::new(crate::error_log::LocalErrorLogStore::new(
            &scratch,
            true,
            65_536,
        ));

        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().map_or(Ok(bytes.len()), |mut kept| {
                    kept.extend_from_slice(bytes);
                    Ok(bytes.len())
                })
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(move || writer.clone())
            .event_format(HumanFormat::new(false))
            .with_filter(EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer)
            .with(store.tracing_layer());

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("hub ready");
            tracing::error!(password = "hunter2", "bridge unreachable");
        });

        let stderr_text = String::from_utf8_lossy(
            &buffer.0.lock().map(|kept| kept.clone()).unwrap_or_default(),
        )
        .into_owned();
        assert!(stderr_text.contains("INFO  hub ready"), "{stderr_text:?}");
        assert!(stderr_text.contains("ERROR bridge unreachable"), "{stderr_text:?}");

        let snapshot = store.read_recent(10).expect("read");
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].message, "bridge unreachable");
        assert_eq!(
            snapshot.entries[0].fields.get("password").map(String::as_str),
            Some("[redacted]")
        );

        let _ = std::fs::remove_dir_all(&scratch);
    }
}
