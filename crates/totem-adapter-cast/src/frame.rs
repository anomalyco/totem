//! The Cast wire envelope: one `CastMessage` and the 4-byte big-endian frame around it.
//!
//! A Cast receiver speaks a stream of length-prefixed protobuf messages on a single TLS
//! connection. Every frame is a big-endian `u32` byte count followed by that many bytes of a
//! `CastMessage`, whose fields this module encodes and decodes directly from the public wire
//! format (<https://protobuf.dev/programming-guides/encoding/>):
//!
//! | Field | Number | Type |
//! | --- | --- | --- |
//! | `protocol_version` | 1 | varint enum, always `0` |
//! | `source_id` | 2 | string |
//! | `destination_id` | 3 | string |
//! | `namespace` | 4 | string |
//! | `payload_type` | 5 | varint enum (`0` string, `1` binary) |
//! | `payload_utf8` | 6 | string |
//! | `payload_binary` | 7 | bytes |
//!
//! The field numbering is the one the public Cast protocol description gives and the one a
//! receiver accepts on the wire; no generated code and no third-party implementation is used
//! here, only the encoding rules above.
//!
//! # The split
//!
//! [`encode_framed`] and [`decode_message`] are total functions from values to bytes and back.
//! [`split_frame`] is the piece a stream needs: handed whatever bytes have arrived so far, it
//! either reports "not yet", returns one complete frame body with the number of bytes it
//! consumed, or refuses a frame that claims to be larger than the cap. The shell owns the
//! socket; this module owns every decision about what a byte means.
//!
//! # Bounds
//!
//! Every string is bounded and refused when it carries a control character, and every payload
//! is bounded, so a hostile or confused peer cannot make this adapter allocate without limit or
//! smuggle a newline into an identifier.
//!
//! # Example
//!
//! ```
//! use totem_adapter_cast::frame::{self, CastMessage};
//! use totem_adapter_cast::namespace;
//!
//! let message = CastMessage::json(
//!     namespace::DEFAULT_SENDER_ID,
//!     namespace::DEFAULT_RECEIVER_ID,
//!     namespace::HEARTBEAT_NAMESPACE,
//!     &namespace::ping_payload(),
//! )?;
//!
//! let framed = frame::encode_framed(&message)?;
//! let (body, consumed) = frame::split_frame(&framed, frame::MAX_FRAME_BYTES)?
//!     .expect("one whole frame");
//! assert_eq!(consumed, framed.len());
//! assert_eq!(frame::decode_message(&body)?, message);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use serde_json::Value;
use totem_adapter_sdk::pure::AlgebraError;

use super::pb::{self, WireValue};

/// Bytes of the big-endian length prefix in front of every frame.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// The only protocol version a Cast receiver accepts.
pub const CAST_PROTOCOL_VERSION: u32 = 0;

/// Field number of `protocol_version`.
pub const FIELD_PROTOCOL_VERSION: u32 = 1;
/// Field number of `source_id`.
pub const FIELD_SOURCE_ID: u32 = 2;
/// Field number of `destination_id`.
pub const FIELD_DESTINATION_ID: u32 = 3;
/// Field number of `namespace`.
pub const FIELD_NAMESPACE: u32 = 4;
/// Field number of `payload_type`.
pub const FIELD_PAYLOAD_TYPE: u32 = 5;
/// Field number of `payload_utf8`.
pub const FIELD_PAYLOAD_UTF8: u32 = 6;
/// Field number of `payload_binary`.
pub const FIELD_PAYLOAD_BINARY: u32 = 7;

/// Wire value of a UTF-8 payload.
pub const PAYLOAD_TYPE_STRING: u64 = 0;
/// Wire value of a binary payload.
pub const PAYLOAD_TYPE_BINARY: u64 = 1;

/// Longest source or destination identifier accepted, in bytes.
pub const MAX_ID_BYTES: usize = 128;

/// Longest namespace accepted, in bytes.
pub const MAX_NAMESPACE_BYTES: usize = 128;

/// Longest payload accepted, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 128 * 1024;

/// Longest frame this adapter will buffer or emit, in bytes.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Which of the two payload fields a message carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayloadType {
    /// The payload is UTF-8 JSON in `payload_utf8`.
    #[default]
    String,
    /// The payload is opaque bytes in `payload_binary`.
    Binary,
}

impl PayloadType {
    /// The wire value of this payload type.
    #[must_use]
    pub const fn wire(self) -> u64 {
        match self {
            Self::String => PAYLOAD_TYPE_STRING,
            Self::Binary => PAYLOAD_TYPE_BINARY,
        }
    }

    /// The payload type a wire value names, when it names one.
    #[must_use]
    pub const fn from_wire(raw: u64) -> Option<Self> {
        match raw {
            PAYLOAD_TYPE_STRING => Some(Self::String),
            PAYLOAD_TYPE_BINARY => Some(Self::Binary),
            _ => None,
        }
    }
}

/// One Cast wire message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CastMessage {
    /// Always [`CAST_PROTOCOL_VERSION`].
    pub protocol_version: u32,
    /// Who is speaking: a sender id, a receiver id or a session transport id.
    pub source_id: String,
    /// Who is being spoken to.
    pub destination_id: String,
    /// The namespace the payload belongs to.
    pub namespace: String,
    /// Which payload field carries the payload.
    pub payload_type: PayloadType,
    /// The UTF-8 payload, when `payload_type` is [`PayloadType::String`].
    pub payload_utf8: Option<String>,
    /// The binary payload, when `payload_type` is [`PayloadType::Binary`].
    pub payload_binary: Option<Vec<u8>>,
}

impl CastMessage {
    /// Builds a UTF-8 JSON message.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] when the payload cannot be serialized or is over
    /// [`MAX_PAYLOAD_BYTES`], and [`AlgebraError::UnsupportedCommand`] when an identifier or the
    /// namespace is unsafe.
    pub fn json(
        source_id: impl Into<String>,
        destination_id: impl Into<String>,
        namespace: impl Into<String>,
        payload: &Value,
    ) -> Result<Self, AlgebraError> {
        let text = serde_json::to_string(payload).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        let message = Self {
            protocol_version: CAST_PROTOCOL_VERSION,
            source_id: source_id.into(),
            destination_id: destination_id.into(),
            namespace: namespace.into(),
            payload_type: PayloadType::String,
            payload_utf8: Some(text),
            payload_binary: None,
        };
        validate_message(&message)?;
        Ok(message)
    }

    /// Builds a binary message.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when an identifier or the namespace is unsafe, and
    /// [`AlgebraError::Encode`] when the payload is over [`MAX_PAYLOAD_BYTES`].
    pub fn binary(
        source_id: impl Into<String>,
        destination_id: impl Into<String>,
        namespace: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, AlgebraError> {
        let message = Self {
            protocol_version: CAST_PROTOCOL_VERSION,
            source_id: source_id.into(),
            destination_id: destination_id.into(),
            namespace: namespace.into(),
            payload_type: PayloadType::Binary,
            payload_utf8: None,
            payload_binary: Some(payload),
        };
        validate_message(&message)?;
        Ok(message)
    }

    /// The UTF-8 payload, when this message carries one.
    #[must_use]
    pub fn payload_text(&self) -> Option<&str> {
        self.payload_utf8.as_deref()
    }

    /// Whether this message belongs to `namespace`.
    #[must_use]
    pub fn is_namespace(&self, namespace: &str) -> bool {
        self.namespace == namespace
    }
}

/// Checks every bound and every shape rule a message must satisfy.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an empty or unsafe identifier or namespace, and
/// [`AlgebraError::Encode`] for a payload that is missing, oversized or does not match the
/// declared payload type.
pub fn validate_message(message: &CastMessage) -> Result<(), AlgebraError> {
    if message.protocol_version != CAST_PROTOCOL_VERSION {
        return Err(unsupported(
            "cast protocol version is not the one this adapter speaks",
        ));
    }
    validate_id(&message.source_id, "source id")?;
    validate_id(&message.destination_id, "destination id")?;
    validate_namespace(&message.namespace)?;

    match message.payload_type {
        PayloadType::String => {
            let text = message
                .payload_utf8
                .as_deref()
                .ok_or_else(|| encode("a string payload message carries no payload_utf8"))?;
            if text.len() > MAX_PAYLOAD_BYTES {
                return Err(encode("cast payload is over the size cap"));
            }
            if message.payload_binary.is_some() {
                return Err(encode(
                    "a string payload message also carries payload_binary",
                ));
            }
        }
        PayloadType::Binary => {
            let bytes = message
                .payload_binary
                .as_deref()
                .ok_or_else(|| encode("a binary payload message carries no payload_binary"))?;
            if bytes.len() > MAX_PAYLOAD_BYTES {
                return Err(encode("cast payload is over the size cap"));
            }
            if message.payload_utf8.is_some() {
                return Err(encode("a binary payload message also carries payload_utf8"));
            }
        }
    }
    Ok(())
}

/// Encodes one message as protobuf bytes, without the length prefix.
///
/// # Errors
///
/// Whatever [`validate_message`] reports.
pub fn encode_message(message: &CastMessage) -> Result<Vec<u8>, AlgebraError> {
    validate_message(message)?;

    let mut out: Vec<u8> = Vec::with_capacity(64);
    pb::push_varint_field(
        &mut out,
        FIELD_PROTOCOL_VERSION,
        u64::from(message.protocol_version),
    )?;
    pb::push_string_field(&mut out, FIELD_SOURCE_ID, &message.source_id)?;
    pb::push_string_field(&mut out, FIELD_DESTINATION_ID, &message.destination_id)?;
    pb::push_string_field(&mut out, FIELD_NAMESPACE, &message.namespace)?;
    pb::push_varint_field(&mut out, FIELD_PAYLOAD_TYPE, message.payload_type.wire())?;
    match message.payload_type {
        PayloadType::String => {
            let text = message.payload_utf8.as_deref().unwrap_or_default();
            pb::push_string_field(&mut out, FIELD_PAYLOAD_UTF8, text)?;
        }
        PayloadType::Binary => {
            let bytes = message.payload_binary.as_deref().unwrap_or_default();
            pb::push_bytes_field(&mut out, FIELD_PAYLOAD_BINARY, bytes)?;
        }
    }
    Ok(out)
}

/// Encodes one message with its 4-byte big-endian length prefix, ready to write.
///
/// # Errors
///
/// Whatever [`encode_message`] reports, plus [`AlgebraError::Encode`] when the encoded body is
/// over [`MAX_FRAME_BYTES`].
pub fn encode_framed(message: &CastMessage) -> Result<Vec<u8>, AlgebraError> {
    let body = encode_message(message)?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(encode("encoded cast frame is over the size cap"));
    }
    let len = u32::try_from(body.len()).map_err(|_| encode("encoded cast frame is too long"))?;
    let mut out = Vec::with_capacity(LENGTH_PREFIX_BYTES + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Splits one frame off the front of `buffer`.
///
/// `Ok(None)` means "not enough bytes yet" and asks the caller to read more; the buffer is never
/// modified. A length prefix of zero, or one above `max_frame_bytes`, is a protocol violation
/// rather than a short read, so the caller can drop the connection instead of buffering forever.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for a zero or oversized length prefix.
pub fn split_frame(
    buffer: &[u8],
    max_frame_bytes: usize,
) -> Result<Option<(Vec<u8>, usize)>, AlgebraError> {
    if buffer.len() < LENGTH_PREFIX_BYTES {
        return Ok(None);
    }
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    prefix.copy_from_slice(&buffer[..LENGTH_PREFIX_BYTES]);
    let len = u32::from_be_bytes(prefix) as usize;

    if len == 0 {
        return Err(decode("cast frame length prefix is zero"));
    }
    if len > max_frame_bytes {
        return Err(decode("cast frame length prefix is over the size cap"));
    }
    let end = LENGTH_PREFIX_BYTES + len;
    if buffer.len() < end {
        return Ok(None);
    }
    Ok(Some((buffer[LENGTH_PREFIX_BYTES..end].to_vec(), end)))
}

/// Decodes one message body.
///
/// Unknown fields are skipped, as the wire format requires; a repeated field keeps its last
/// value. A message that names no source, destination or namespace, or whose payload does not
/// match its declared payload type, is refused rather than half-read.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for malformed protobuf, an unknown payload type, a non-UTF-8 string
/// or a payload that contradicts the declared type.
pub fn decode_message(bytes: &[u8]) -> Result<CastMessage, AlgebraError> {
    if bytes.is_empty() {
        return Err(decode("cast message body is empty"));
    }

    let mut protocol_version: Option<u32> = None;
    let mut source_id: Option<String> = None;
    let mut destination_id: Option<String> = None;
    let mut namespace: Option<String> = None;
    let mut payload_type: Option<PayloadType> = None;
    let mut payload_utf8: Option<String> = None;
    let mut payload_binary: Option<Vec<u8>> = None;

    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let (field, value, next) = pb::read_field(bytes, cursor)?;
        cursor = next;

        match (field, value) {
            (FIELD_PROTOCOL_VERSION, WireValue::Varint(raw)) => {
                protocol_version = Some(
                    u32::try_from(raw)
                        .map_err(|_| decode("cast protocol version is out of range"))?,
                );
            }
            (FIELD_SOURCE_ID, WireValue::Bytes(raw)) => {
                source_id = Some(read_string(raw, "source id")?);
            }
            (FIELD_DESTINATION_ID, WireValue::Bytes(raw)) => {
                destination_id = Some(read_string(raw, "destination id")?);
            }
            (FIELD_NAMESPACE, WireValue::Bytes(raw)) => {
                namespace = Some(read_string(raw, "namespace")?);
            }
            (FIELD_PAYLOAD_TYPE, WireValue::Varint(raw)) => {
                payload_type =
                    Some(PayloadType::from_wire(raw).ok_or_else(|| {
                        decode("cast payload type is not one this adapter knows")
                    })?);
            }
            (FIELD_PAYLOAD_UTF8, WireValue::Bytes(raw)) => {
                payload_utf8 = Some(read_string(raw, "payload")?);
            }
            (FIELD_PAYLOAD_BINARY, WireValue::Bytes(raw)) => {
                payload_binary = Some(raw.to_vec());
            }
            // A field this adapter does not read, or one whose wire type contradicts the
            // schema, is skipped rather than trusted.
            _ => {}
        }
    }

    let message = CastMessage {
        protocol_version: protocol_version.unwrap_or(CAST_PROTOCOL_VERSION),
        source_id: source_id.ok_or_else(|| decode("cast message names no source id"))?,
        destination_id: destination_id
            .ok_or_else(|| decode("cast message names no destination id"))?,
        namespace: namespace.ok_or_else(|| decode("cast message names no namespace"))?,
        payload_type: payload_type.unwrap_or_default(),
        payload_utf8,
        payload_binary,
    };

    if message.payload_type == PayloadType::String && message.payload_utf8.is_none() {
        if message.payload_binary.is_some() {
            return Err(decode(
                "cast message declares a string payload but carries binary bytes",
            ));
        }
        return Err(decode(
            "cast message declares a string payload but carries none",
        ));
    }
    if message.payload_type == PayloadType::Binary && message.payload_binary.is_none() {
        return Err(decode(
            "cast message declares a binary payload but carries none",
        ));
    }
    if message.payload_utf8.is_some() && message.payload_binary.is_some() {
        return Err(decode("cast message carries both payload fields"));
    }
    validate_message(&message).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    Ok(message)
}

/// Decodes one complete frame, prefix included.
///
/// # Errors
///
/// As for [`split_frame`] and [`decode_message`].
pub fn decode_framed(bytes: &[u8]) -> Result<CastMessage, AlgebraError> {
    let (body, _consumed) = split_frame(bytes, MAX_FRAME_BYTES)?
        .ok_or_else(|| decode("cast frame is shorter than its own length prefix"))?;
    decode_message(&body)
}

/// Validates one source, destination or transport identifier.
fn validate_id(raw: &str, what: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() {
        return Err(unsupported(format!("cast {what} must not be empty")));
    }
    if raw.len() > MAX_ID_BYTES {
        return Err(unsupported(format!("cast {what} is over the length cap")));
    }
    if raw.chars().any(char::is_control) {
        return Err(unsupported(format!(
            "cast {what} must not contain control characters"
        )));
    }
    Ok(())
}

/// Validates one namespace.
fn validate_namespace(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() {
        return Err(unsupported("cast namespace must not be empty"));
    }
    if raw.len() > MAX_NAMESPACE_BYTES {
        return Err(unsupported("cast namespace is over the length cap"));
    }
    if raw.chars().any(char::is_control) {
        return Err(unsupported(
            "cast namespace must not contain control characters",
        ));
    }
    Ok(())
}

/// Reads one bounded UTF-8 string field.
fn read_string(raw: &[u8], what: &str) -> Result<String, AlgebraError> {
    if raw.len() > MAX_PAYLOAD_BYTES {
        return Err(decode(format!("cast {what} is over the size cap")));
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| decode(format!("cast {what} is not UTF-8")))
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

fn encode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Encode {
        message: message.into(),
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::namespace;

    fn message() -> CastMessage {
        CastMessage::json(
            namespace::DEFAULT_SENDER_ID,
            namespace::DEFAULT_RECEIVER_ID,
            namespace::RECEIVER_NAMESPACE,
            &namespace::get_status_payload(1),
        )
        .expect("message builds")
    }

    #[test]
    fn a_message_round_trips_through_its_framed_bytes() {
        let original = message();
        let framed = encode_framed(&original).expect("encodes");
        assert_eq!(
            u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize,
            framed.len() - LENGTH_PREFIX_BYTES
        );
        assert_eq!(decode_framed(&framed).expect("decodes"), original);
    }

    #[test]
    fn a_binary_message_round_trips_too() {
        let original = CastMessage::binary(
            "sender-0",
            "receiver-0",
            "urn:x-cast:custom",
            vec![0x00, 0x01, 0xff],
        )
        .expect("binary message builds");
        let framed = encode_framed(&original).expect("encodes");
        let decoded = decode_framed(&framed).expect("decodes");
        assert_eq!(decoded, original);
        assert_eq!(
            decoded.payload_binary.as_deref(),
            Some(&[0x00, 0x01, 0xff][..])
        );
        assert_eq!(decoded.payload_text(), None);
    }

    #[test]
    fn splitting_reports_short_reads_without_touching_the_buffer() {
        let framed = encode_framed(&message()).expect("encodes");
        for prefix in 0..framed.len() {
            assert_eq!(
                split_frame(&framed[..prefix], MAX_FRAME_BYTES).expect("no error"),
                None,
                "{prefix} bytes is not a whole frame"
            );
        }
        let (body, consumed) = split_frame(&framed, MAX_FRAME_BYTES)
            .expect("no error")
            .expect("one frame");
        assert_eq!(consumed, framed.len());
        assert_eq!(body.len(), framed.len() - LENGTH_PREFIX_BYTES);
    }

    #[test]
    fn two_frames_in_one_buffer_split_one_at_a_time() {
        let first = encode_framed(&message()).expect("first");
        let second = encode_framed(&message()).expect("second");
        let mut buffer = first.clone();
        buffer.extend_from_slice(&second);

        let (body, consumed) = split_frame(&buffer, MAX_FRAME_BYTES)
            .expect("no error")
            .expect("first frame");
        assert_eq!(consumed, first.len());
        assert_eq!(decode_message(&body).expect("decodes"), message());

        let (body, consumed) = split_frame(&buffer[consumed..], MAX_FRAME_BYTES)
            .expect("no error")
            .expect("second frame");
        assert_eq!(consumed, second.len());
        assert_eq!(decode_message(&body).expect("decodes"), message());
    }

    #[test]
    fn an_absurd_length_prefix_is_a_protocol_violation_not_a_short_read() {
        assert!(split_frame(&[0, 0, 0, 0], MAX_FRAME_BYTES).is_err());
        assert!(split_frame(&[0xff, 0xff, 0xff, 0xff], MAX_FRAME_BYTES).is_err());
        assert!(split_frame(&[0, 0, 0, 5], 4).is_err());
        assert_eq!(split_frame(&[0, 0, 0, 5, 1, 2], 8).expect("no error"), None);
    }

    #[test]
    fn unknown_fields_are_skipped_and_repeats_keep_the_last_value() {
        let mut body = encode_message(&message()).expect("encodes");
        // An unknown varint field and an unknown length-delimited field.
        pb::push_varint_field(&mut body, 99, 7).expect("unknown varint");
        pb::push_string_field(&mut body, 100, "ignored").expect("unknown string");
        // A repeated namespace: the last one wins.
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::MEDIA_NAMESPACE)
            .expect("repeat");

        let decoded = decode_message(&body).expect("decodes");
        assert_eq!(decoded.namespace, namespace::MEDIA_NAMESPACE);
        assert_eq!(decoded.source_id, namespace::DEFAULT_SENDER_ID);
    }

    #[test]
    fn a_message_missing_its_identifiers_is_refused() {
        let mut body = Vec::new();
        pb::push_varint_field(&mut body, FIELD_PROTOCOL_VERSION, 0).expect("version");
        pb::push_string_field(&mut body, FIELD_SOURCE_ID, "sender-0").expect("source");
        assert!(
            decode_message(&body).is_err(),
            "no destination or namespace"
        );

        let mut body = Vec::new();
        pb::push_string_field(&mut body, FIELD_SOURCE_ID, "sender-0").expect("source");
        pb::push_string_field(&mut body, FIELD_DESTINATION_ID, "receiver-0").expect("destination");
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::HEARTBEAT_NAMESPACE)
            .expect("namespace");
        assert!(decode_message(&body).is_err(), "no payload at all");
    }

    #[test]
    fn a_payload_that_contradicts_its_declared_type_is_refused() {
        let mut body = Vec::new();
        pb::push_string_field(&mut body, FIELD_SOURCE_ID, "sender-0").expect("source");
        pb::push_string_field(&mut body, FIELD_DESTINATION_ID, "receiver-0").expect("destination");
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::HEARTBEAT_NAMESPACE)
            .expect("namespace");
        pb::push_varint_field(&mut body, FIELD_PAYLOAD_TYPE, PAYLOAD_TYPE_STRING)
            .expect("payload type");
        pb::push_bytes_field(&mut body, FIELD_PAYLOAD_BINARY, b"{}").expect("binary payload");
        assert!(decode_message(&body).is_err());

        let mut body = Vec::new();
        pb::push_string_field(&mut body, FIELD_SOURCE_ID, "sender-0").expect("source");
        pb::push_string_field(&mut body, FIELD_DESTINATION_ID, "receiver-0").expect("destination");
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::HEARTBEAT_NAMESPACE)
            .expect("namespace");
        pb::push_varint_field(&mut body, FIELD_PAYLOAD_TYPE, 7).expect("payload type");
        assert!(decode_message(&body).is_err(), "an unknown payload type");
    }

    #[test]
    fn non_utf8_and_oversized_strings_are_refused() {
        let mut body = Vec::new();
        pb::push_bytes_field(&mut body, FIELD_SOURCE_ID, &[0xff, 0xfe]).expect("source");
        pb::push_string_field(&mut body, FIELD_DESTINATION_ID, "receiver-0").expect("destination");
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::HEARTBEAT_NAMESPACE)
            .expect("namespace");
        pb::push_string_field(&mut body, FIELD_PAYLOAD_UTF8, "{}").expect("payload");
        assert!(decode_message(&body).is_err());

        let huge = "a".repeat(MAX_PAYLOAD_BYTES + 1);
        let oversized = CastMessage {
            source_id: "sender-0".to_owned(),
            destination_id: "receiver-0".to_owned(),
            namespace: namespace::HEARTBEAT_NAMESPACE.to_owned(),
            payload_utf8: Some(huge),
            ..CastMessage::default()
        };
        assert!(validate_message(&oversized).is_err());
        assert!(encode_message(&oversized).is_err());
    }

    #[test]
    fn identifiers_and_namespaces_are_bounded_and_printable() {
        for bad in ["", "a\nb", "a\u{0}b"] {
            assert!(
                CastMessage::json(
                    bad,
                    "receiver-0",
                    namespace::HEARTBEAT_NAMESPACE,
                    &Value::Null
                )
                .is_err(),
                "{bad:?} must be refused as a source id"
            );
            assert!(
                CastMessage::json("sender-0", "receiver-0", bad, &Value::Null).is_err(),
                "{bad:?} must be refused as a namespace"
            );
        }
        let long_id = "a".repeat(MAX_ID_BYTES + 1);
        assert!(CastMessage::json(
            long_id,
            "receiver-0",
            namespace::HEARTBEAT_NAMESPACE,
            &Value::Null
        )
        .is_err());
        let long_ns = "a".repeat(MAX_NAMESPACE_BYTES + 1);
        assert!(CastMessage::json("sender-0", "receiver-0", long_ns, &Value::Null).is_err());
    }

    #[test]
    fn a_protocol_version_other_than_zero_is_refused() {
        let mut body = Vec::new();
        pb::push_varint_field(&mut body, FIELD_PROTOCOL_VERSION, 1).expect("version");
        pb::push_string_field(&mut body, FIELD_SOURCE_ID, "sender-0").expect("source");
        pb::push_string_field(&mut body, FIELD_DESTINATION_ID, "receiver-0").expect("destination");
        pb::push_string_field(&mut body, FIELD_NAMESPACE, namespace::HEARTBEAT_NAMESPACE)
            .expect("namespace");
        pb::push_string_field(&mut body, FIELD_PAYLOAD_UTF8, "{}").expect("payload");
        assert!(decode_message(&body).is_err());
    }

    #[test]
    fn an_empty_body_and_garbage_are_refused() {
        assert!(decode_message(&[]).is_err());
        assert!(decode_message(&[0xff, 0xff, 0xff]).is_err());
        assert!(decode_framed(&[0, 0, 0, 2, 0xff]).is_err());
        assert!(decode_framed(&[0, 0, 0, 1]).is_err(), "prefix only");
    }

    #[test]
    fn payload_types_map_both_ways() {
        assert_eq!(PayloadType::String.wire(), PAYLOAD_TYPE_STRING);
        assert_eq!(PayloadType::Binary.wire(), PAYLOAD_TYPE_BINARY);
        assert_eq!(
            PayloadType::from_wire(PAYLOAD_TYPE_STRING),
            Some(PayloadType::String)
        );
        assert_eq!(
            PayloadType::from_wire(PAYLOAD_TYPE_BINARY),
            Some(PayloadType::Binary)
        );
        assert_eq!(PayloadType::from_wire(2), None);
        assert_eq!(PayloadType::default(), PayloadType::String);
    }

    #[test]
    fn encoding_and_decoding_are_deterministic() {
        let original = message();
        assert_eq!(
            encode_framed(&original).expect("encodes"),
            encode_framed(&original).expect("encodes")
        );
        let framed = encode_framed(&original).expect("encodes");
        assert_eq!(
            decode_framed(&framed).expect("decodes"),
            decode_framed(&framed).expect("decodes")
        );
    }
}
