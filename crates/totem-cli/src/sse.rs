//! Clean-room Server-Sent Events (SSE) parser for `totem-server`'s `/v1/events` stream.
//!
//! Buffers raw bytes before splitting on `\n` so multi-byte UTF-8 sequences split across
//! transport chunks decode without corruption, and enforces strict line and frame caps.

use totem_protocol::{EventFrame, StreamControl};

/// Maximum permitted byte length of a single SSE line (1 MiB).
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
/// Maximum permitted cumulative byte length of a single SSE frame's data payload (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// A decoded SSE message emitted by `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseMessage {
    /// A lifecycle control frame (`event: control`).
    Control(StreamControl),
    /// A delivered Totem event frame (`event: totem`).
    Event(Box<EventFrame>),
}

/// Incremental byte-buffered SSE parser handling arbitrary chunk boundaries safely.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    frame_bytes: usize,
}

impl SseParser {
    /// Creates an empty incremental SSE parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a chunk of raw bytes and returns all completed SSE messages (or parse/limit errors).
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Result<SseMessage, String>> {
        let mut messages = Vec::new();
        let mut remaining = chunk;

        while !remaining.is_empty() {
            if let Some(nl_pos) = remaining.iter().position(|&b| b == b'\n') {
                let segment = &remaining[..nl_pos];
                remaining = &remaining[nl_pos + 1..];

                if self.buffer.len().saturating_add(segment.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    messages.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    continue;
                }

                self.buffer.extend_from_slice(segment);
                if self.buffer.last() == Some(&b'\r') {
                    self.buffer.pop();
                }
                let raw_line = std::mem::take(&mut self.buffer);
                if let Some(msg) = self.process_raw_line(&raw_line) {
                    messages.push(msg);
                }
            } else {
                if self.buffer.len().saturating_add(remaining.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    messages.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    break;
                }
                self.buffer.extend_from_slice(remaining);
                break;
            }
        }

        messages
    }

    /// Flushes any trailing buffered frame when the stream reaches EOF.
    pub fn finish(&mut self) -> Vec<Result<SseMessage, String>> {
        let mut messages = Vec::new();
        if !self.buffer.is_empty() {
            if self.buffer.last() == Some(&b'\r') {
                self.buffer.pop();
            }
            let raw_line = std::mem::take(&mut self.buffer);
            if let Some(msg) = self.process_raw_line(&raw_line) {
                messages.push(msg);
            }
        }
        if let Some(msg) = self.dispatch_frame() {
            messages.push(msg);
        }
        messages
    }

    fn reset_frame(&mut self) {
        self.event_type = None;
        self.data_lines.clear();
        self.frame_bytes = 0;
    }

    fn process_raw_line(&mut self, raw_line: &[u8]) -> Option<Result<SseMessage, String>> {
        let line = match std::str::from_utf8(raw_line) {
            Ok(s) => s,
            Err(err) => {
                self.reset_frame();
                return Some(Err(format!("invalid UTF-8 in SSE line: {err}")));
            }
        };
        self.process_line(line)
    }

    fn process_line(&mut self, line: &str) -> Option<Result<SseMessage, String>> {
        if line.is_empty() {
            return self.dispatch_frame();
        }
        // SSE comments (e.g. keep-alive heartbeats starting with ':') are ignored.
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "event" => self.event_type = Some(raw_value.to_string()),
            "data" => {
                let next_bytes = self.frame_bytes.saturating_add(raw_value.len() + 1);
                if next_bytes > MAX_SSE_FRAME_BYTES {
                    self.reset_frame();
                    return Some(Err(format!(
                        "SSE frame exceeded maximum size of {MAX_SSE_FRAME_BYTES} bytes"
                    )));
                }
                self.frame_bytes = next_bytes;
                self.data_lines.push(raw_value.to_string());
            }
            "id" | "retry" => {}
            _ => {}
        }
        None
    }

    fn dispatch_frame(&mut self) -> Option<Result<SseMessage, String>> {
        let event_type = self.event_type.take();
        self.frame_bytes = 0;
        if self.data_lines.is_empty() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();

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
                    Some(Err(format!("unrecognized SSE frame payload: {data}")))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_protocol::{GrantEpoch, PrincipalId};

    #[test]
    fn parses_split_multibyte_utf8_chunks_and_ignores_keepalive_comments() {
        let ctrl = StreamControl::Revoked {
            reason: "revoked — 権限変更 €🔥".to_string(),
        };
        let payload = serde_json::to_string(&ctrl).unwrap();
        let full = format!(": keep-alive\n\nevent: control\ndata: {payload}\n\n");
        let raw = full.as_bytes();

        // Split directly inside a 4-byte UTF-8 sequence (the fire emoji).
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
    fn parses_connected_control_frame() {
        let ctrl = StreamControl::Connected {
            principal: PrincipalId::new("/principals/tester").unwrap(),
            grant_epoch: GrantEpoch(3),
        };
        let payload = serde_json::to_string(&ctrl).unwrap();
        let full = format!("event: control\ndata: {payload}\n\n");

        let mut parser = SseParser::new();
        let out = parser.push_bytes(full.as_bytes());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref().unwrap(), &SseMessage::Control(ctrl));
    }

    #[test]
    fn rejects_oversized_sse_line() {
        let mut parser = SseParser::new();
        let oversized = vec![b'a'; MAX_SSE_LINE_BYTES + 16];
        let out = parser.push_bytes(&oversized);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_err());
    }
}
