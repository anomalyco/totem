//! Clean-room incremental Server-Sent Events (SSE) parser for `totem-server`'s
//! `/v1/events` stream.
//!
//! The parser buffers **raw bytes** before splitting on `\n` so multi-byte UTF-8
//! sequences split across transport chunks decode without corruption. Every line, every
//! `event:` value and every cumulative frame payload is capped, and a corrupted frame is
//! discarded **atomically**: an oversized line, an invalid-UTF-8 line, or an oversized
//! `event:` value drops the remainder of that frame until its terminating blank line, so
//! no tail of a corrupted frame is ever re-parsed as a fresh SSE message.

use totem_protocol::{EventFrame, StreamControl};

/// Maximum permitted byte length of a single SSE line (1 MiB).
pub const DEFAULT_MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
/// Maximum permitted cumulative byte length of a single SSE frame's data payload (4 MiB).
pub const DEFAULT_MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum permitted byte length of an `event:` field value (256 bytes).
///
/// Event type names are short protocol identifiers (`control`, `totem`, …); capping them
/// independently of the frame budget stops a stream from pinning megabytes in
/// `event_type` while still sending well-formed, tiny `data:` lines.
pub const MAX_SSE_EVENT_TYPE_BYTES: usize = 256;

/// Alias for [`DEFAULT_MAX_SSE_LINE_BYTES`] (1 MiB).
pub const MAX_SSE_LINE_BYTES: usize = DEFAULT_MAX_SSE_LINE_BYTES;
/// Alias for [`DEFAULT_MAX_SSE_FRAME_BYTES`] (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = DEFAULT_MAX_SSE_FRAME_BYTES;

/// Buffers larger than this release their allocation once a frame ends (64 KiB).
///
/// Normal frames are tiny, so retaining a multi-megabyte buffer for the whole lifetime of
/// a stream would needlessly pin memory that an earlier hostile frame grew.
const MAX_RETAINED_BUFFER_BYTES: usize = 64 * 1024;

/// A decoded SSE message emitted by `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseMessage {
    /// A lifecycle control frame (`event: control`).
    Control(StreamControl),
    /// A delivered Totem event frame (`event: totem`).
    Event(Box<EventFrame>),
}

/// Incremental byte-buffered SSE parser handling arbitrary chunk boundaries safely.
///
/// ```text
/// event: control
/// data: {"type":"connected","principal":"/agents/x","grant_epoch":1}
///
/// event: totem
/// data: {"id":"...","event":{...}}
///
/// ```
#[derive(Debug)]
pub struct SseParser {
    max_line_bytes: usize,
    max_frame_bytes: usize,
    /// Raw (not yet newline-terminated) bytes of the current line.
    line_buf: Vec<u8>,
    event_type: Option<String>,
    /// Accumulated `data:` payload of the current frame (`\n`-joined, without a trailing
    /// separator). A single `String` replaces a `Vec<String>` so thousands of empty
    /// `data:` lines cost one byte each instead of a 24-byte-per-element vector entry.
    data_buf: String,
    /// Whether any `data:` field has been seen in the current frame (so `data_buf` may be
    /// legitimately empty for a `data:` line with an empty value).
    has_data: bool,
    /// Cumulative bytes accounted against `max_frame_bytes`.
    frame_bytes: usize,
    /// Set when the current line exceeded `max_line_bytes`; every subsequent byte is
    /// discarded until the terminating `\n` arrives so the remainder of the oversized
    /// line can never be misparsed as a new SSE line.
    discarding_oversized_line: bool,
    /// Set when the current frame is corrupted (oversized line, invalid UTF-8, oversized
    /// `event:` value, or frame over budget); the rest of that frame is dropped until its
    /// terminating blank line so one abusive frame yields exactly one error.
    discarding_frame: bool,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates an incremental SSE parser with the default line and frame caps.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_SSE_LINE_BYTES, DEFAULT_MAX_SSE_FRAME_BYTES)
    }

    /// Creates an incremental SSE parser with explicit line and frame caps.
    pub fn with_limits(max_line_bytes: usize, max_frame_bytes: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(1),
            max_frame_bytes: max_frame_bytes.max(1),
            line_buf: Vec::new(),
            event_type: None,
            data_buf: String::new(),
            has_data: false,
            frame_bytes: 0,
            discarding_oversized_line: false,
            discarding_frame: false,
        }
    }

    /// Configured maximum byte length of a single SSE line.
    pub fn max_line_bytes(&self) -> usize {
        self.max_line_bytes
    }

    /// Configured maximum cumulative byte length of a single frame's `data` payload.
    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Feeds a chunk of raw bytes and returns all completed SSE messages (or parse/limit errors).
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Result<SseMessage, String>> {
        let mut messages = Vec::new();
        let mut cursor = 0usize;

        while cursor < chunk.len() {
            if self.discarding_oversized_line {
                match chunk[cursor..].iter().position(|&b| b == b'\n') {
                    Some(offset) => {
                        // The terminating newline is consumed; the rest of the chunk is
                        // parsed normally as fresh lines.
                        self.discarding_oversized_line = false;
                        cursor += offset + 1;
                    }
                    None => {
                        // Still inside the oversized line: drop everything.
                        return messages;
                    }
                }
                continue;
            }

            match chunk[cursor..].iter().position(|&b| b == b'\n') {
                Some(offset) => {
                    let segment = &chunk[cursor..cursor + offset];
                    cursor += offset + 1;

                    if self.line_buf.len().saturating_add(segment.len()) > self.max_line_bytes {
                        // The newline is already consumed, so the whole line is discarded.
                        self.fail_oversized_line(&mut messages);
                        continue;
                    }

                    self.line_buf.extend_from_slice(segment);
                    if self.line_buf.last() == Some(&b'\r') {
                        self.line_buf.pop();
                    }
                    let raw_line = std::mem::take(&mut self.line_buf);
                    if let Some(msg) = self.process_raw_line(&raw_line) {
                        messages.push(msg);
                    }
                }
                None => {
                    let segment = &chunk[cursor..];
                    if self.line_buf.len().saturating_add(segment.len()) > self.max_line_bytes {
                        self.fail_oversized_line(&mut messages);
                        self.discarding_oversized_line = true;
                    } else {
                        self.line_buf.extend_from_slice(segment);
                    }
                    return messages;
                }
            }
        }

        messages
    }

    /// Flushes any trailing buffered line/frame when the stream reaches EOF.
    ///
    /// A stream that ends in the middle of a corrupted frame yields **nothing**: the
    /// corruption was already reported (or the frame was already abandoned), and the
    /// trailing bytes must never be parsed as if the frame had been terminated cleanly.
    pub fn finish(&mut self) -> Vec<Result<SseMessage, String>> {
        if self.discarding_oversized_line || self.discarding_frame {
            self.discarding_oversized_line = false;
            self.discarding_frame = false;
            self.line_buf.clear();
            self.shrink_line_buf();
            self.reset_frame();
            return Vec::new();
        }

        let mut messages = Vec::new();

        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let raw_line = std::mem::take(&mut self.line_buf);
            if let Some(msg) = self.process_raw_line(&raw_line) {
                messages.push(msg);
            }
        }

        if self.discarding_frame {
            // The trailing line corrupted the frame (oversized `event:` value, …).
            self.discarding_frame = false;
            self.reset_frame();
            return messages;
        }

        if let Some(msg) = self.dispatch_frame() {
            messages.push(msg);
        }
        messages
    }

    fn fail_oversized_line(&mut self, messages: &mut Vec<Result<SseMessage, String>>) {
        // A frame that is already being discarded reports the corruption once only.
        let already_discarding = self.discarding_frame;
        self.line_buf.clear();
        self.shrink_line_buf();
        self.reset_frame();
        // Whatever frame this line belonged to is no longer trustworthy: discard every
        // remaining line of it until the terminating blank line.
        self.discarding_frame = true;
        if !already_discarding {
            messages.push(Err(format!(
                "SSE line exceeded maximum size of {} bytes",
                self.max_line_bytes
            )));
        }
    }

    fn shrink_line_buf(&mut self) {
        if self.line_buf.capacity() > MAX_RETAINED_BUFFER_BYTES {
            self.line_buf = Vec::new();
        }
    }

    fn reset_frame(&mut self) {
        self.event_type = None;
        self.has_data = false;
        self.frame_bytes = 0;
        if self.data_buf.capacity() > MAX_RETAINED_BUFFER_BYTES {
            self.data_buf = String::new();
        } else {
            self.data_buf.clear();
        }
    }

    fn process_raw_line(&mut self, raw_line: &[u8]) -> Option<Result<SseMessage, String>> {
        let line = match std::str::from_utf8(raw_line) {
            Ok(s) => s,
            Err(err) => {
                self.reset_frame();
                // An undecodable line corrupts the whole frame: drop its remaining lines
                // rather than letting a later `data:` line resurrect a partial frame.
                self.discarding_frame = true;
                return Some(Err(format!("invalid UTF-8 in SSE line: {err}")));
            }
        };
        self.process_line(line)
    }

    fn process_line(&mut self, line: &str) -> Option<Result<SseMessage, String>> {
        if line.is_empty() {
            if self.discarding_frame {
                self.discarding_frame = false;
                self.reset_frame();
                return None;
            }
            return self.dispatch_frame();
        }
        // The rest of a corrupted frame is dropped until its blank line.
        if self.discarding_frame {
            return None;
        }
        // SSE comments (e.g. `: keep-alive` heartbeats) are ignored entirely.
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "event" => {
                if raw_value.len() > MAX_SSE_EVENT_TYPE_BYTES {
                    self.reset_frame();
                    self.discarding_frame = true;
                    return Some(Err(format!(
                        "SSE event type exceeded maximum size of {MAX_SSE_EVENT_TYPE_BYTES} bytes"
                    )));
                }
                self.event_type = Some(raw_value.to_string());
            }
            "data" => {
                let next_bytes = self.frame_bytes.saturating_add(raw_value.len() + 1);
                if next_bytes > self.max_frame_bytes {
                    self.reset_frame();
                    self.discarding_frame = true;
                    return Some(Err(format!(
                        "SSE frame exceeded maximum size of {} bytes",
                        self.max_frame_bytes
                    )));
                }
                self.frame_bytes = next_bytes;
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(raw_value);
                self.has_data = true;
            }
            // `id` and `retry` are accepted but not used by the Totem protocol.
            _ => {}
        }
        None
    }

    fn dispatch_frame(&mut self) -> Option<Result<SseMessage, String>> {
        let event_type = self.event_type.take();
        self.frame_bytes = 0;
        self.discarding_frame = false;

        if !self.has_data {
            return None;
        }
        self.has_data = false;
        // Moving the payload out releases the allocation, so a frame that grew a large
        // buffer never pins it for the lifetime of the stream.
        let data = std::mem::take(&mut self.data_buf);

        match event_type.as_deref() {
            Some("control") => Some(
                serde_json::from_str::<StreamControl>(&data)
                    .map(SseMessage::Control)
                    .map_err(|e| format!("failed to parse StreamControl frame: {e}")),
            ),
            Some("totem") => Some(
                serde_json::from_str::<EventFrame>(&data)
                    .map(|f| SseMessage::Event(Box::new(f)))
                    .map_err(|e| format!("failed to parse EventFrame: {e}")),
            ),
            _ => {
                if let Ok(frame) = serde_json::from_str::<EventFrame>(&data) {
                    Some(Ok(SseMessage::Event(Box::new(frame))))
                } else if let Ok(ctrl) = serde_json::from_str::<StreamControl>(&data) {
                    Some(Ok(SseMessage::Control(ctrl)))
                } else {
                    // Never echo the payload: it is attacker-controlled and would reach
                    // CLI stderr and MCP tool results verbatim.
                    Some(Err(format!(
                        "unrecognized SSE frame payload ({} bytes)",
                        data.len()
                    )))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_protocol::{GrantEpoch, PrincipalId};

    fn revoked(reason: &str) -> StreamControl {
        StreamControl::Revoked {
            reason: reason.to_string(),
        }
    }

    fn control_payload(ctrl: &StreamControl) -> String {
        serde_json::to_string(ctrl).unwrap()
    }

    #[test]
    fn parses_split_multibyte_utf8_across_chunks() {
        let ctrl = revoked("revoked — 権限変更 €🔥");
        let payload = control_payload(&ctrl);
        let full = format!(": keep-alive\n\nevent: control\ndata: {payload}\n\n");
        let raw = full.as_bytes();

        // Split directly inside the 4-byte UTF-8 encoding of the fire emoji.
        let emoji_start = full.find('🔥').unwrap();
        let split_at = emoji_start + 2;

        let mut parser = SseParser::new();
        let mut out = parser.push_bytes(&raw[..split_at]);
        out.extend(parser.push_bytes(&raw[split_at..]));
        out.extend(parser.finish());

        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(ctrl));
    }

    #[test]
    fn parses_connected_control_frame_with_crlf() {
        let ctrl = StreamControl::Connected {
            principal: PrincipalId::new("/principals/tester").unwrap(),
            grant_epoch: GrantEpoch(3),
        };
        let payload = control_payload(&ctrl);
        let full = format!(": keep-alive\r\nevent: control\r\ndata: {payload}\r\n\r\n");

        let mut parser = SseParser::new();
        let out = parser.push_bytes(full.as_bytes());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(ctrl));
    }

    #[test]
    fn ignores_keepalive_comments_and_blank_lines() {
        let mut parser = SseParser::new();
        let out = parser.push_bytes(b": ping\n\n: ping\n\n\n");
        assert!(out.is_empty());
        assert!(parser.finish().is_empty());
    }

    #[test]
    fn parses_multiline_data_payload() {
        let mut parser = SseParser::new();
        let out = parser.push_bytes(
            b"event: control\ndata: {\"type\":\"revoked\",\ndata: \"reason\":\"gone\"}\n\n",
        );
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].as_ref().unwrap(),
            &SseMessage::Control(revoked("gone"))
        );
    }

    #[test]
    fn rejects_invalid_utf8_line() {
        let mut parser = SseParser::new();
        let mut chunk = b"event: control\ndata: ".to_vec();
        chunk.extend_from_slice(&[0xFF, 0xFE]);
        chunk.push(b'\n');
        chunk.push(b'\n');
        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 1);
        let err = out[0].as_ref().unwrap_err();
        assert!(err.contains("invalid UTF-8"), "unexpected error: {err}");
    }

    #[test]
    fn invalid_utf8_line_discards_rest_of_frame() {
        let mut parser = SseParser::with_limits(4096, 4096);

        let mut chunk = b"event: control\n".to_vec();
        chunk.extend_from_slice(&[0xFF, 0xFE]);
        chunk.push(b'\n');
        // Same frame: must be dropped even though it would parse on its own.
        chunk.extend_from_slice(b"data: {\"type\":\"revoked\",\"reason\":\"sneaky\"}\n");
        chunk.push(b'\n');
        chunk.extend_from_slice(
            b"event: control\ndata: {\"type\":\"revoked\",\"reason\":\"real\"}\n\n",
        );

        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 2, "expected one error then one frame: {out:?}");
        assert!(out[0].as_ref().unwrap_err().contains("invalid UTF-8"));
        assert_eq!(
            out[1].as_ref().unwrap(),
            &SseMessage::Control(revoked("real"))
        );
    }

    #[test]
    fn rejects_oversized_line_in_single_chunk_and_resyncs() {
        let mut parser = SseParser::with_limits(64, 4096);
        let mut chunk = vec![b'a'; 80];
        // The blank line terminates the corrupted frame.
        chunk.extend_from_slice(b"\n\n");
        chunk.extend_from_slice(
            b"event: control\ndata: {\"type\":\"revoked\",\"reason\":\"ok\"}\n\n",
        );

        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 2, "expected one error then one frame: {out:?}");
        assert!(out[0].is_err());
        assert_eq!(
            out[1].as_ref().unwrap(),
            &SseMessage::Control(revoked("ok"))
        );
    }

    #[test]
    fn oversized_line_discards_the_whole_frame() {
        let mut parser = SseParser::with_limits(64, 4096);
        let mut chunk = vec![b'a'; 80];
        chunk.push(b'\n');
        // No blank line: this frame still belongs to the corrupted frame.
        chunk.extend_from_slice(
            b"event: control\ndata: {\"type\":\"revoked\",\"reason\":\"sneaky\"}\n",
        );

        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 1, "corrupted frame must be dropped: {out:?}");
        assert!(out[0].is_err());
    }

    #[test]
    fn oversized_multi_chunk_line_discards_remainder_and_resyncs() {
        let mut parser = SseParser::with_limits(64, 4096);

        // First chunk: no newline yet, 80 bytes of an oversized line.
        let out = parser.push_bytes(&[b'x'; 80]);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());

        // Second chunk: the rest of the oversized line (which contains bytes that would
        // otherwise look like valid SSE fields) plus its terminator, the blank line that
        // ends the corrupted frame, then a valid frame.
        let mut chunk = b"data: {\"type\":\"revoked\",\"reason\":\"sneaky\"}".to_vec();
        chunk.push(b'\n');
        chunk.push(b'\n');
        chunk.extend_from_slice(
            b"event: control\ndata: {\"type\":\"revoked\",\"reason\":\"real\"}\n\n",
        );

        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 1, "only the valid frame must survive: {out:?}");
        assert_eq!(
            out[0].as_ref().unwrap(),
            &SseMessage::Control(revoked("real"))
        );
    }

    #[test]
    fn oversized_line_is_reported_exactly_once() {
        let mut parser = SseParser::with_limits(64, 4096);

        let out = parser.push_bytes(&[b'z'; 80]);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());

        let out = parser.push_bytes(&[b'z'; 80]);
        assert!(out.is_empty(), "no duplicate error: {out:?}");

        // Newline ends the oversized line; the extra blank line ends the corrupted frame.
        let out = parser
            .push_bytes(b"\n\nevent: control\ndata: {\"type\":\"revoked\",\"reason\":\"r\"}\n\n");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(revoked("r")));
    }

    #[test]
    fn repeated_oversized_lines_in_one_frame_report_once() {
        let mut parser = SseParser::with_limits(64, 4096);
        let mut chunk = vec![b'a'; 80];
        chunk.push(b'\n');
        chunk.extend_from_slice(&[b'b'; 80]);
        chunk.push(b'\n');

        let out = parser.push_bytes(&chunk);
        assert_eq!(out.len(), 1, "one error per corrupted frame: {out:?}");
        assert!(out[0].is_err());
    }

    #[test]
    fn rejects_oversized_multiline_data_frame() {
        let mut parser = SseParser::with_limits(1024, 64);
        let mut chunk = String::from("event: control\n");
        for _ in 0..8 {
            chunk.push_str("data: 0123456789\n");
        }
        chunk.push('\n');

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        let err = out[0].as_ref().unwrap_err();
        assert!(
            err.contains("frame exceeded maximum size"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_oversized_event_type_above_256_bytes() {
        let mut parser = SseParser::with_limits(4096, 4096);
        let oversized = "a".repeat(MAX_SSE_EVENT_TYPE_BYTES + 1);
        let chunk = format!(
            "event: {oversized}\ndata: {{\"type\":\"revoked\",\"reason\":\"sneaky\"}}\n\n\
             event: control\ndata: {{\"type\":\"revoked\",\"reason\":\"ok\"}}\n\n"
        );

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 2, "expected one error then one frame: {out:?}");
        let err = out[0].as_ref().unwrap_err();
        assert!(
            err.contains(&format!(
                "event type exceeded maximum size of {MAX_SSE_EVENT_TYPE_BYTES} bytes"
            )),
            "unexpected error: {err}"
        );
        assert_eq!(
            out[1].as_ref().unwrap(),
            &SseMessage::Control(revoked("ok"))
        );
    }

    #[test]
    fn accepts_event_type_at_the_256_byte_cap() {
        let mut parser = SseParser::with_limits(4096, 4096);
        let at_cap = "e".repeat(MAX_SSE_EVENT_TYPE_BYTES);
        let chunk = format!("event: {at_cap}\ndata: {{\"type\":\"revoked\",\"reason\":\"r\"}}\n\n");

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        // Unknown event type, but the payload is still recognized structurally.
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(revoked("r")));
    }

    #[test]
    fn eof_discards_oversized_frame() {
        let mut parser = SseParser::with_limits(4096, 32);
        let chunk = "event: control\ndata: 0123456789\ndata: 0123456789\ndata: 0123456789\n";

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());
        assert!(
            parser.finish().is_empty(),
            "a corrupted frame must not be flushed at EOF"
        );
    }

    #[test]
    fn eof_discards_oversized_event_type_frame() {
        let mut parser = SseParser::with_limits(4096, 4096);
        let oversized = "t".repeat(MAX_SSE_EVENT_TYPE_BYTES + 1);
        let chunk =
            format!("event: {oversized}\ndata: {{\"type\":\"revoked\",\"reason\":\"eof\"}}\n");

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());
        assert!(parser.finish().is_empty());
    }

    #[test]
    fn eof_discards_truncated_oversized_line() {
        let mut parser = SseParser::with_limits(32, 4096);
        let out = parser.push_bytes(b"data: 0123456789012345678901234567890123456789");
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());
        assert!(parser.finish().is_empty());
    }

    #[test]
    fn empty_data_lines_are_bounded() {
        let mut parser = SseParser::with_limits(4096, 1024);
        let mut chunk = String::from("event: control\n");
        for _ in 0..10_000 {
            chunk.push_str("data:\n");
        }

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        assert!(
            out[0]
                .as_ref()
                .unwrap_err()
                .contains("frame exceeded maximum size"),
            "unexpected error: {:?}",
            out[0]
        );
        // One byte per empty `data:` line, never a 24-byte `Vec<String>` entry each.
        assert!(
            parser.data_buf.len() <= parser.max_frame_bytes(),
            "data buffer grew to {} bytes",
            parser.data_buf.len()
        );
    }

    #[test]
    fn releases_large_frame_buffer_after_dispatch() {
        let mut parser = SseParser::with_limits(2 * 1024 * 1024, 1024 * 1024);
        let payload = serde_json::to_string(&revoked(&"x".repeat(100 * 1024))).unwrap();
        let chunk = format!("event: control\ndata: {payload}\n\n");

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        assert!(out[0].is_ok());
        assert!(
            parser.data_buf.capacity() <= MAX_RETAINED_BUFFER_BYTES,
            "retained {} bytes after dispatch",
            parser.data_buf.capacity()
        );
    }

    #[test]
    fn unrecognized_frame_error_does_not_echo_payload() {
        let mut parser = SseParser::new();
        let secret = "SUPER_SECRET_PAYLOAD_MARKER";
        let chunk = format!("data: {secret}\n\n");

        let out = parser.push_bytes(chunk.as_bytes());
        assert_eq!(out.len(), 1);
        let err = out[0].as_ref().unwrap_err();
        assert!(
            err.contains("unrecognized SSE frame payload"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains(secret),
            "raw payload echoed back to the caller: {err}"
        );
        assert!(
            err.contains(&format!("({} bytes)", secret.len())),
            "byte count missing: {err}"
        );
    }

    #[test]
    fn flushes_trailing_frame_without_blank_line_at_eof() {
        let mut parser = SseParser::new();
        let out =
            parser.push_bytes(b"event: control\ndata: {\"type\":\"revoked\",\"reason\":\"eof\"}\n");
        assert!(out.is_empty());
        let out = parser.finish();
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].as_ref().unwrap(),
            &SseMessage::Control(revoked("eof"))
        );
    }
}
