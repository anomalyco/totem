//! Pure Cloud Pub/Sub pull-response codec.
//!
//! A pull answer is a JSON envelope whose `receivedMessages[].message.data` is base64 text. This
//! module decodes that envelope and the base64 payload, and nothing else: it neither builds a URL
//! nor decides what an SDM event means. Both are the caller's job.
//!
//! The decoder is written here rather than pulled from a crate so the pure core keeps a small,
//! auditable dependency surface. It is strict by design: standard alphabet only, padded input,
//! no whitespace, and a hard cap on both the encoded and decoded size.
//!
//! # Acknowledging is the caller's decision
//!
//! [`parse_pull_response`] returns each message's `ackId` so the reducer can acknowledge every
//! message it received, including one whose payload it could not parse. A poison message that is
//! never acknowledged is redelivered forever, so "received" — not "understood" — is the right
//! acknowledgement boundary.

use std::fmt;

use serde_json::Value;

use crate::sdm::valid_timestamp;

/// Largest pull response body accepted, in bytes.
pub const MAX_PULL_BODY_BYTES: usize = 1024 * 1024;

/// Largest decoded message payload accepted, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// Largest number of messages read from one pull answer.
pub const MAX_PULL_MESSAGES: usize = 100;

/// Longest `ackId` accepted, in bytes.
pub const MAX_ACK_ID_LEN: usize = 512;

/// Everything that can go wrong decoding a pull answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubSubError {
    /// The response exceeded [`MAX_PULL_BODY_BYTES`].
    BodyTooLarge,
    /// The response was not valid JSON.
    MalformedJson,
    /// `receivedMessages` had the wrong JSON shape.
    MalformedField(&'static str),
    /// The base64 payload was malformed or over the decoded size cap.
    InvalidBase64,
    /// A message carried more than [`MAX_PULL_MESSAGES`] entries in one answer.
    TooManyMessages,
}

impl fmt::Display for PubSubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge => write!(f, "Pub/Sub pull response exceeds the size cap"),
            Self::MalformedJson => write!(f, "Pub/Sub pull response is not valid JSON"),
            Self::MalformedField(name) => {
                write!(f, "Pub/Sub pull field {name} has the wrong shape")
            }
            Self::InvalidBase64 => write!(f, "Pub/Sub message data is not valid base64"),
            Self::TooManyMessages => write!(f, "Pub/Sub pull returned too many messages"),
        }
    }
}

impl std::error::Error for PubSubError {}

/// One message from a pull answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullMessage {
    /// Opaque acknowledgement id, when the cloud supplied a safe one.
    pub ack_id: Option<String>,
    /// Decoded message payload.
    pub data: Vec<u8>,
    /// Publish time, when it is RFC 3339-shaped.
    pub publish_time: Option<String>,
}

/// A decoded pull answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PullBatch {
    /// Messages, in the order the cloud returned them.
    pub messages: Vec<PullMessage>,
}

/// Parses a `POST /v1/{subscription}:pull` answer.
///
/// A missing `receivedMessages` member is an empty batch: Google omits it when there is nothing
/// to deliver.
///
/// # Errors
///
/// [`PubSubError::BodyTooLarge`], [`PubSubError::MalformedJson`],
/// [`PubSubError::MalformedField`] and [`PubSubError::TooManyMessages`].
pub fn parse_pull_response(body: &[u8]) -> Result<PullBatch, PubSubError> {
    if body.len() > MAX_PULL_BODY_BYTES {
        return Err(PubSubError::BodyTooLarge);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| PubSubError::MalformedJson)?;
    let Some(received) = value.get("receivedMessages") else {
        return Ok(PullBatch::default());
    };
    let received = received
        .as_array()
        .ok_or(PubSubError::MalformedField("receivedMessages"))?;
    if received.len() > MAX_PULL_MESSAGES {
        return Err(PubSubError::TooManyMessages);
    }

    let mut messages = Vec::with_capacity(received.len());
    for entry in received {
        // The acknowledgement id is read first and kept even when the payload is unusable: a
        // poison message that is never acknowledged is redelivered forever and blocks the
        // subscription behind it. "Received" is the acknowledgement boundary, not "understood".
        let ack_id = entry
            .get("ackId")
            .and_then(Value::as_str)
            .filter(|id| valid_ack_id(id))
            .map(str::to_string);
        let message = entry.get("message");
        let data = message
            .and_then(|message| message.get("data"))
            .and_then(Value::as_str)
            .and_then(|encoded| decode_base64(encoded, MAX_MESSAGE_BYTES).ok())
            .unwrap_or_default();
        let publish_time = message
            .and_then(|message| message.get("publishTime"))
            .and_then(Value::as_str)
            .and_then(valid_timestamp);
        messages.push(PullMessage {
            ack_id,
            data,
            publish_time,
        });
    }
    Ok(PullBatch { messages })
}

/// Returns `true` for an opaque acknowledgement id safe to send back in a JSON body.
///
/// The id is echoed into `:acknowledge`, not into a path or a header, so the check is about
/// bounded size and printable ASCII rather than path safety. Control bytes and over-long ids are
/// refused, and an id that is refused is simply not acknowledged.
#[must_use]
pub fn valid_ack_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ACK_ID_LEN
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

/// Decodes strict standard base64 with `=` padding.
///
/// # Errors
///
/// [`PubSubError::InvalidBase64`] for any character outside the standard alphabet, missing
/// padding, an impossible length, or a decoded payload above `max_bytes`.
pub fn decode_base64(encoded: &str, max_bytes: usize) -> Result<Vec<u8>, PubSubError> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(PubSubError::InvalidBase64);
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return Err(PubSubError::InvalidBase64);
    }
    let decoded_len = bytes.len() / 4 * 3 - padding;
    if decoded_len > max_bytes {
        return Err(PubSubError::InvalidBase64);
    }

    let mut out = Vec::with_capacity(decoded_len);
    let chunks = bytes.len() / 4;
    for chunk in 0..chunks {
        let block = &bytes[chunk * 4..chunk * 4 + 4];
        let last = chunk + 1 == chunks;
        let mut values = [0u8; 4];
        for (index, byte) in block.iter().enumerate() {
            values[index] = if *byte == b'=' {
                if !last || index < 4 - padding {
                    return Err(PubSubError::InvalidBase64);
                }
                0
            } else {
                base64_value(*byte).ok_or(PubSubError::InvalidBase64)?
            };
        }
        let triple = ((values[0] as u32) << 18)
            | ((values[1] as u32) << 12)
            | ((values[2] as u32) << 6)
            | (values[3] as u32);
        let take = if last { 3 - padding } else { 3 };
        let bytes_out = [(triple >> 16) as u8, (triple >> 8) as u8, triple as u8];
        out.extend_from_slice(&bytes_out[..take]);
    }
    Ok(out)
}

/// Encodes bytes as standard padded base64.
///
/// Kept alongside the decoder so tests and simulated Pub/Sub publishers can round-trip without a
/// second implementation.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_padding_length() {
        for input in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            br#"{"a":1}"#,
        ] {
            let encoded = encode_base64(input);
            assert_eq!(
                decode_base64(&encoded, MAX_MESSAGE_BYTES).expect("valid base64"),
                input,
                "round trip for {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn base64_rejects_whitespace_url_safety_and_bad_padding() {
        assert!(decode_base64("Zm9v\n", 16).is_err());
        assert!(decode_base64("Zm9v-", 16).is_err());
        assert!(decode_base64("Zm9v=", 16).is_err());
        assert!(decode_base64("Zg=", 16).is_err());
        assert!(decode_base64("Zg===", 16).is_err());
        assert!(decode_base64("Z===", 16).is_err());
    }

    #[test]
    fn base64_honours_the_decoded_size_cap() {
        let encoded = encode_base64(&[0u8; 32]);
        assert!(decode_base64(&encoded, 16).is_err());
    }

    #[test]
    fn parses_an_empty_pull_answer() {
        assert_eq!(
            parse_pull_response(b"{}").expect("empty"),
            PullBatch::default()
        );
        assert_eq!(
            parse_pull_response(br#"{"receivedMessages":[]}"#).expect("empty"),
            PullBatch::default()
        );
    }

    #[test]
    fn parses_a_message_and_keeps_its_ack_id() {
        let data = br#"{"resourceUpdate":{"name":"enterprises/p/devices/d"}}"#;
        let body = serde_json::json!({
            "receivedMessages": [{
                "ackId": "ack-1",
                "message": {
                    "data": encode_base64(data),
                    "messageId": "1",
                    "publishTime": "2026-01-02T03:04:05Z"
                }
            }]
        })
        .to_string();
        let batch = parse_pull_response(body.as_bytes()).expect("valid pull");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].ack_id.as_deref(), Some("ack-1"));
        assert_eq!(batch.messages[0].data, data);
        assert_eq!(
            batch.messages[0].publish_time.as_deref(),
            Some("2026-01-02T03:04:05Z")
        );
    }

    #[test]
    fn a_hostile_ack_id_is_dropped_but_the_message_is_kept() {
        let body = serde_json::json!({
            "receivedMessages": [{
                "ackId": "bad\"id",
                "message": {"data": encode_base64(b"{}")}
            }]
        })
        .to_string();
        let batch = parse_pull_response(body.as_bytes()).expect("valid pull");
        assert_eq!(batch.messages[0].ack_id, None);
    }

    #[test]
    fn malformed_bodies_fail_closed() {
        assert!(parse_pull_response(b"not json").is_err());
        assert!(parse_pull_response(br#"{"receivedMessages":{}}"#).is_err());
    }

    #[test]
    fn a_poison_message_is_acknowledged_even_when_its_payload_is_unusable() {
        let body = br#"{"receivedMessages":[
            {"ackId":"ack-1","message":{"data":"not base64!"}},
            {"ackId":"ack-2"},
            {"ackId":"ack-3","message":{"data":""}}
        ]}"#;
        let batch = parse_pull_response(body).expect("the envelope is valid");
        assert_eq!(batch.messages.len(), 3);
        assert_eq!(batch.messages[0].ack_id.as_deref(), Some("ack-1"));
        assert!(batch.messages[0].data.is_empty());
        assert_eq!(batch.messages[1].ack_id.as_deref(), Some("ack-2"));
        assert_eq!(batch.messages[2].ack_id.as_deref(), Some("ack-3"));
    }
}
