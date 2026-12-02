//! Clean-room incremental byte-buffered Server-Sent Events (SSE) parser for `/v1/events`.
//!
//! Shared between native and `wasm32` transports. Buffers raw bytes until `\n` so
//! multi-byte UTF-8 sequences split across transport chunks decode cleanly.

use crate::protocol::{EventFrame, StreamControl};

/// Maximum permitted byte length of one SSE line (1 MiB).
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
/// Maximum permitted cumulative byte length of one SSE frame payload (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Decoded SSE message emitted by `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseMessage {
    Control(StreamControl),
    Event(Box<EventFrame>),
}

/// Incremental byte-buffered SSE parser safe across arbitrary chunk boundaries.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    frame_bytes: usize,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<Result<SseMessage, String>> {
        let mut out = Vec::new();
        let mut remaining = chunk;

        while !remaining.is_empty() {
            if let Some(nl) = remaining.iter().position(|&b| b == b'\n') {
                let seg = &remaining[..nl];
                remaining = &remaining[nl + 1..];

                if self.buffer.len().saturating_add(seg.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    out.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    continue;
                }

                self.buffer.extend_from_slice(seg);
                if self.buffer.last() == Some(&b'\r') {
                    self.buffer.pop();
                }
                let raw = std::mem::take(&mut self.buffer);
                if let Some(msg) = self.process_raw_line(&raw) {
                    out.push(msg);
                }
            } else {
                if self.buffer.len().saturating_add(remaining.len()) > MAX_SSE_LINE_BYTES {
                    self.buffer.clear();
                    self.reset_frame();
                    out.push(Err(format!(
                        "SSE line exceeded maximum size of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                    break;
                }
                self.buffer.extend_from_slice(remaining);
                break;
            }
        }

        out
    }

    pub fn finish(&mut self) -> Vec<Result<SseMessage, String>> {
        let mut out = Vec::new();
        if !self.buffer.is_empty() {
            if self.buffer.last() == Some(&b'\r') {
                self.buffer.pop();
            }
            let raw = std::mem::take(&mut self.buffer);
            if let Some(msg) = self.process_raw_line(&raw) {
                out.push(msg);
            }
        }
        if let Some(msg) = self.dispatch_frame() {
            out.push(msg);
        }
        out
    }

    fn reset_frame(&mut self) {
        self.event_type = None;
        self.data_lines.clear();
        self.frame_bytes = 0;
    }

    fn process_raw_line(&mut self, raw: &[u8]) -> Option<Result<SseMessage, String>> {
        let line = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(err) => {
                self.reset_frame();
                return Some(Err(format!("invalid UTF-8 in SSE line: {err}")));
            }
        };
        if line.is_empty() {
            return self.dispatch_frame();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(value.to_owned()),
            "data" => {
                let next = self.frame_bytes.saturating_add(value.len() + 1);
                if next > MAX_SSE_FRAME_BYTES {
                    self.reset_frame();
                    return Some(Err(format!(
                        "SSE frame exceeded maximum size of {MAX_SSE_FRAME_BYTES} bytes"
                    )));
                }
                self.frame_bytes = next;
                self.data_lines.push(value.to_owned());
            }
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
                    .map_err(|e| format!("StreamControl decode error: {e}")),
            ),
            Some("totem") | None => Some(
                serde_json::from_str::<EventFrame>(&data)
                    .map(|f| SseMessage::Event(Box::new(f)))
                    .map_err(|e| format!("EventFrame decode error: {e}")),
            ),
            Some(other) => {
                let name: String = other.chars().take(32).collect();
                Some(Err(format!("unsupported SSE event type: {name}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_utf8_chunks_and_skips_keepalive() {
        let ctrl = StreamControl::Connected {
            principal: "/principals/root".to_owned(),
            grant_epoch: 2,
        };
        let body = serde_json::to_string(&ctrl).expect("serialize");
        let wire = format!(": heartbeat\n\nevent: control\ndata: {body}\n\n");
        let bytes = wire.as_bytes();
        let mut parser = SseParser::new();
        let mut msgs = parser.push_bytes(&bytes[..24]);
        msgs.extend(parser.push_bytes(&bytes[24..]));
        msgs.extend(parser.finish());
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].as_ref().expect("ok"), &SseMessage::Control(ctrl));
    }

    #[test]
    fn rejects_unknown_event_types_without_echoing_payload() {
        let wire = "event: custom\ndata: {\"secret\":\"sensitive\"}\n\n";
        let mut parser = SseParser::new();
        let msgs = parser.push_bytes(wire.as_bytes());
        assert_eq!(msgs.len(), 1);
        let err = msgs[0].as_ref().expect_err("should reject unknown event");
        assert!(err.contains("unsupported SSE event type"));
        assert!(!err.contains("sensitive"));
    }

    #[test]
    fn rejects_oversized_line() {
        let mut parser = SseParser::new();
        let huge = vec![b'x'; MAX_SSE_LINE_BYTES + 16];
        let msgs = parser.push_bytes(&huge);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].is_err());
    }
}
