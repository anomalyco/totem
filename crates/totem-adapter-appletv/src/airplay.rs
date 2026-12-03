//! The pure AirPlay HTTP command and reply codec.
//!
//! An Apple TV answers AirPlay requests on a local HTTP port: `GET /info` describes the device,
//! and `POST /play`, `/scrub`, `/rate` and `/stop` drive playback. This module builds those
//! requests as values and reads the replies, so a shell only has to perform what
//! [`AirPlayRequest`] describes.
//!
//! # What is read
//!
//! [`parse_info`] reads a `bplist00` dictionary and keeps the fields this adapter uses:
//! `deviceID`, `model`, `name`, `features`, `statusFlags`, `volume` and `sourceVersion`. Every
//! other key is ignored, and every text field is sanitized and bounded, because a device — or
//! anything else answering on that port — writes them.
//!
//! [`parse_scrub_response`] accepts both shapes a device may answer `/scrub` with: a property-list
//! dictionary, or the plain `key: value` lines older AirPlay speakers use.
//!
//! # Bounds
//!
//! A session identifier is a short opaque token this adapter never invents on its own — the host
//! supplies it — and it is validated before it can reach a header. A position must be finite and
//! inside `0.0..=[MAX_POSITION_SECONDS]`, a rate inside `0.0..=[MAX_RATE]`, and a reply body over
//! [`MAX_INFO_BYTES`] is refused before it is parsed.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::airplay::{parse_info, AirPlayRequest};
//! use totem_adapter_appletv::bplist::{self, Value};
//!
//! let request = AirPlayRequest::rate("session-1", 1.0)?;
//! assert_eq!(request.target, "/rate?value=1");
//!
//! let body = bplist::encode(&Value::dict([
//!     ("deviceID", Value::string("AABBCCDDEEFF")),
//!     ("model", Value::string("AppleTV6,2")),
//!     ("volume", Value::Real(0.5)),
//! ]))?;
//! let info = parse_info(&body)?;
//! assert_eq!(info.device_id.as_deref(), Some("AABBCCDDEEFF"));
//! assert_eq!(info.volume, Some(0.5));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::bplist::{self, BplistError, Value};
use crate::endpoint;
use totem_adapter_media::schema::{sanitize_text, MAX_TEXT_CHARS};

/// Path of the device-description request.
pub const INFO_PATH: &str = "/info";
/// Path of the play request.
pub const PLAY_PATH: &str = "/play";
/// Path of the scrub (seek) request.
pub const SCRUB_PATH: &str = "/scrub";
/// Path of the rate (play/pause) request.
pub const RATE_PATH: &str = "/rate";
/// Path of the stop request.
pub const STOP_PATH: &str = "/stop";
/// Header carrying the session identifier.
pub const SESSION_HEADER: &str = "X-Apple-Session-ID";
/// Content type of a property-list body.
pub const BINARY_PLIST_CONTENT_TYPE: &str = "application/x-apple-binary-plist";
/// Content type of the parameter body a play request carries.
pub const PARAMETERS_CONTENT_TYPE: &str = "text/parameters";
/// User agent this adapter identifies itself with.
pub const USER_AGENT: &str = "Totem-AirPlay/1.0";
/// Longest reply body parsed, in bytes.
pub const MAX_INFO_BYTES: usize = 256 * 1024;
/// Longest session identifier accepted, in characters.
pub const MAX_SESSION_CHARS: usize = 64;
/// Largest position accepted, in seconds.
pub const MAX_POSITION_SECONDS: f64 = 86_400.0 * 365.0;
/// Largest playback rate accepted.
pub const MAX_RATE: f64 = 2.0;

/// Key of the device identifier in an `/info` reply.
pub const INFO_KEY_DEVICE_ID: &str = "deviceID";
/// Key of the model in an `/info` reply.
pub const INFO_KEY_MODEL: &str = "model";
/// Key of the name in an `/info` reply.
pub const INFO_KEY_NAME: &str = "name";
/// Key of the feature bitmap in an `/info` reply.
pub const INFO_KEY_FEATURES: &str = "features";
/// Key of the status flags in an `/info` reply.
pub const INFO_KEY_STATUS_FLAGS: &str = "statusFlags";
/// Key of the volume in an `/info` reply.
pub const INFO_KEY_VOLUME: &str = "volume";
/// Key of the source version in an `/info` reply.
pub const INFO_KEY_SOURCE_VERSION: &str = "sourceVersion";

/// The HTTP method of one AirPlay request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AirPlayMethod {
    /// A read.
    Get,
    /// A write.
    Post,
}

impl AirPlayMethod {
    /// The method word on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// One AirPlay request, described as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirPlayRequest {
    /// The method to use.
    pub method: AirPlayMethod,
    /// The request target: a path, with a query string when the command needs one.
    pub target: String,
    /// The headers to send, in order.
    pub headers: Vec<(String, String)>,
    /// The body to send; empty when the request has none.
    pub body: Vec<u8>,
}

impl AirPlayRequest {
    /// Builds a request with the session and user-agent headers every command carries.
    fn base(method: AirPlayMethod, target: String, session: &str) -> Result<Self, AirPlayError> {
        validate_session(session)?;
        Ok(Self {
            method,
            target,
            headers: vec![
                (SESSION_HEADER.to_owned(), session.to_owned()),
                ("User-Agent".to_owned(), USER_AGENT.to_owned()),
            ],
            body: Vec::new(),
        })
    }

    /// `GET /info`: what the device says about itself.
    ///
    /// # Errors
    ///
    /// [`AirPlayError::BadSession`] for a session identifier that is not a short opaque token.
    pub fn info(session: &str) -> Result<Self, AirPlayError> {
        Self::base(AirPlayMethod::Get, INFO_PATH.to_owned(), session)
    }

    /// `POST /play`: start playing one local URI at one position.
    ///
    /// # Errors
    ///
    /// [`AirPlayError::BadUri`] when the content location is not an absolute `http`/`https` URI
    /// naming a local host, [`AirPlayError::BadPosition`] for a position outside
    /// `0.0..=[MAX_POSITION_SECONDS]`, and [`AirPlayError::BadSession`].
    pub fn play(
        session: &str,
        content_location: &str,
        start_position: f64,
    ) -> Result<Self, AirPlayError> {
        endpoint::validate_http_uri(content_location).map_err(|_| AirPlayError::BadUri)?;
        let position = checked_position(start_position)?;

        let mut request = Self::base(AirPlayMethod::Post, PLAY_PATH.to_owned(), session)?;
        request.headers.push((
            "Content-Type".to_owned(),
            PARAMETERS_CONTENT_TYPE.to_owned(),
        ));
        request.body =
            format!("Content-Location: {content_location}\nStart-Position: {position}\n")
                .into_bytes();
        Ok(request)
    }

    /// `POST /scrub?position=…`: seek to one position.
    ///
    /// # Errors
    ///
    /// [`AirPlayError::BadPosition`] and [`AirPlayError::BadSession`].
    pub fn scrub(session: &str, position: f64) -> Result<Self, AirPlayError> {
        let position = checked_position(position)?;
        Self::base(
            AirPlayMethod::Post,
            format!("{SCRUB_PATH}?position={position}"),
            session,
        )
    }

    /// `POST /rate?value=…`: `1.0` plays, `0.0` pauses.
    ///
    /// # Errors
    ///
    /// [`AirPlayError::BadRate`] for a rate outside `0.0..=[MAX_RATE]` or not finite, and
    /// [`AirPlayError::BadSession`].
    pub fn rate(session: &str, rate: f64) -> Result<Self, AirPlayError> {
        if !rate.is_finite() || !(0.0..=MAX_RATE).contains(&rate) {
            return Err(AirPlayError::BadRate);
        }
        Self::base(
            AirPlayMethod::Post,
            format!("{RATE_PATH}?value={rate}"),
            session,
        )
    }

    /// `POST /stop`: stop playback.
    ///
    /// # Errors
    ///
    /// [`AirPlayError::BadSession`].
    pub fn stop(session: &str) -> Result<Self, AirPlayError> {
        Self::base(AirPlayMethod::Post, STOP_PATH.to_owned(), session)
    }
}

/// The fields of an `/info` reply this adapter keeps.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AirPlayInfo {
    /// Device identifier, sanitized and bounded.
    pub device_id: Option<String>,
    /// Model, sanitized and bounded.
    pub model: Option<String>,
    /// Name, sanitized and bounded.
    pub name: Option<String>,
    /// Feature bitmap, when the device reports one as an integer.
    pub features: Option<i64>,
    /// Status flags, when the device reports them as an integer.
    pub status_flags: Option<i64>,
    /// Volume, when the device reports one.
    pub volume: Option<f64>,
    /// Source version, sanitized and bounded.
    pub source_version: Option<String>,
}

/// Where playback is, as answered by `/scrub`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScrubPosition {
    /// Current position, in seconds.
    pub position: f64,
    /// Total duration, in seconds, when the device reports one.
    pub duration: Option<f64>,
}

/// Everything that can go wrong building an AirPlay request or reading a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AirPlayError {
    /// A reply body is not a readable property list.
    Bplist(BplistError),
    /// A reply body is a property list but not a dictionary.
    NotADictionary,
    /// A reply body is larger than [`MAX_INFO_BYTES`].
    BodyTooLarge {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// The device answered with a status outside `2xx`.
    Status {
        /// The status the device answered with.
        status: u16,
    },
    /// The session identifier is not a short opaque token.
    BadSession,
    /// The position is not finite or is outside the accepted range.
    BadPosition,
    /// The rate is not finite or is outside the accepted range.
    BadRate,
    /// The content location is not a local `http`/`https` URI.
    BadUri,
    /// A reply carried a value of the wrong shape.
    BadValue(&'static str),
    /// A reply was text this adapter could not read.
    BadText,
}

impl std::fmt::Display for AirPlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bplist(err) => write!(f, "airplay reply: {err}"),
            Self::NotADictionary => f.write_str("airplay reply is not a dictionary"),
            Self::BodyTooLarge { limit } => {
                write!(f, "airplay reply is larger than {limit} bytes")
            }
            Self::Status { status } => write!(f, "airplay device answered HTTP {status}"),
            Self::BadSession => f.write_str("airplay session id must be a short opaque token"),
            Self::BadPosition => f.write_str("airplay position is out of range"),
            Self::BadRate => f.write_str("airplay rate is out of range"),
            Self::BadUri => f.write_str("airplay content location must be a local http uri"),
            Self::BadValue(name) => write!(f, "airplay reply field '{name}' is unusable"),
            Self::BadText => f.write_str("airplay reply text is unreadable"),
        }
    }
}

impl From<BplistError> for AirPlayError {
    fn from(err: BplistError) -> Self {
        Self::Bplist(err)
    }
}

/// Checks a session identifier: a short token of ASCII alphanumerics and dashes.
fn validate_session(session: &str) -> Result<(), AirPlayError> {
    if session.is_empty() || session.chars().count() > MAX_SESSION_CHARS {
        return Err(AirPlayError::BadSession);
    }
    if !session
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(AirPlayError::BadSession);
    }
    Ok(())
}

/// Checks a position, returning it unchanged.
fn checked_position(position: f64) -> Result<f64, AirPlayError> {
    if !position.is_finite() || !(0.0..=MAX_POSITION_SECONDS).contains(&position) {
        return Err(AirPlayError::BadPosition);
    }
    Ok(position)
}

/// Reads one optional text field, sanitized and bounded.
fn text_field(document: &Value, key: &str) -> Option<String> {
    document
        .get(key)
        .and_then(Value::text)
        .and_then(|text| sanitize_text(Some(text.as_str())))
        .filter(|clean| clean.chars().count() <= MAX_TEXT_CHARS)
}

/// Reads one optional integer field.
fn integer_field(document: &Value, key: &str) -> Option<i64> {
    document.get(key).and_then(Value::as_i64)
}

/// Parses an `/info` reply body.
///
/// # Errors
///
/// [`AirPlayError::BodyTooLarge`] for an oversized body, [`AirPlayError::Bplist`] for a body that
/// is not a property list, [`AirPlayError::NotADictionary`] for a property list that is not a
/// dictionary, and [`AirPlayError::BadValue`] for a volume that is not a finite number.
pub fn parse_info(body: &[u8]) -> Result<AirPlayInfo, AirPlayError> {
    if body.len() > MAX_INFO_BYTES {
        return Err(AirPlayError::BodyTooLarge {
            limit: MAX_INFO_BYTES,
        });
    }
    let document = bplist::decode(body)?;
    if document.as_dict().is_none() {
        return Err(AirPlayError::NotADictionary);
    }

    let volume = match document.get(INFO_KEY_VOLUME) {
        None => None,
        Some(value) => Some(
            value
                .as_f64()
                .filter(|number| number.is_finite())
                .ok_or(AirPlayError::BadValue(INFO_KEY_VOLUME))?,
        ),
    };

    Ok(AirPlayInfo {
        device_id: text_field(&document, INFO_KEY_DEVICE_ID),
        model: text_field(&document, INFO_KEY_MODEL),
        name: text_field(&document, INFO_KEY_NAME),
        features: integer_field(&document, INFO_KEY_FEATURES),
        status_flags: integer_field(&document, INFO_KEY_STATUS_FLAGS),
        volume,
        source_version: text_field(&document, INFO_KEY_SOURCE_VERSION),
    })
}

/// Parses a `/scrub` reply body, in either the property-list or the `key: value` form.
///
/// # Errors
///
/// [`AirPlayError::BodyTooLarge`], [`AirPlayError::Bplist`], [`AirPlayError::NotADictionary`],
/// [`AirPlayError::BadValue`] for a number that is not finite or is negative, and
/// [`AirPlayError::BadText`] when a text reply names no position.
pub fn parse_scrub_response(body: &[u8]) -> Result<ScrubPosition, AirPlayError> {
    if body.len() > MAX_INFO_BYTES {
        return Err(AirPlayError::BodyTooLarge {
            limit: MAX_INFO_BYTES,
        });
    }

    if body.starts_with(bplist::BPLIST_MAGIC) {
        let document = bplist::decode(body)?;
        if document.as_dict().is_none() {
            return Err(AirPlayError::NotADictionary);
        }
        let position =
            number_field(&document, "position")?.ok_or(AirPlayError::BadValue("position"))?;
        let duration = number_field(&document, "duration")?;
        return Ok(ScrubPosition { position, duration });
    }

    let text = std::str::from_utf8(body).map_err(|_| AirPlayError::BadText)?;
    let mut position = None;
    let mut duration = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let parsed = value
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite() && *number >= 0.0);
        match (key.trim(), parsed) {
            ("position", Some(number)) => position = Some(number),
            ("duration", Some(number)) => duration = Some(number),
            _ => {}
        }
    }

    Ok(ScrubPosition {
        position: position.ok_or(AirPlayError::BadText)?,
        duration,
    })
}

/// Reads one optional non-negative, finite number out of a property-list dictionary.
fn number_field(document: &Value, key: &'static str) -> Result<Option<f64>, AirPlayError> {
    match document.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|number| number.is_finite() && *number >= 0.0)
            .map(Some)
            .ok_or(AirPlayError::BadValue(key)),
    }
}

/// Checks the status a device answered with.
///
/// # Errors
///
/// [`AirPlayError::Status`] for anything outside `200..=299`.
pub fn parse_status(status: u16) -> Result<(), AirPlayError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(AirPlayError::Status { status })
    }
}

impl std::error::Error for AirPlayError {}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: &str = "session-1";

    #[test]
    fn info_is_a_plain_get() {
        let request = AirPlayRequest::info(SESSION).expect("request");
        assert_eq!(request.method, AirPlayMethod::Get);
        assert_eq!(request.target, "/info");
        assert!(request.body.is_empty());
        assert_eq!(
            request.headers,
            vec![
                (SESSION_HEADER.to_owned(), SESSION.to_owned()),
                ("User-Agent".to_owned(), USER_AGENT.to_owned()),
            ]
        );
        assert_eq!(AirPlayMethod::Get.as_str(), "GET");
        assert_eq!(AirPlayMethod::Post.as_str(), "POST");
    }

    #[test]
    fn rate_and_scrub_carry_their_parameter_in_the_query() {
        assert_eq!(
            AirPlayRequest::rate(SESSION, 1.0).expect("rate").target,
            "/rate?value=1"
        );
        assert_eq!(
            AirPlayRequest::rate(SESSION, 0.0).expect("rate").target,
            "/rate?value=0"
        );
        assert_eq!(
            AirPlayRequest::scrub(SESSION, 12.5).expect("scrub").target,
            "/scrub?position=12.5"
        );
        assert_eq!(AirPlayRequest::stop(SESSION).expect("stop").target, "/stop");
    }

    #[test]
    fn play_carries_a_parameter_body() {
        let request =
            AirPlayRequest::play(SESSION, "http://192.168.1.20/audio.flac", 0.0).expect("play");
        assert_eq!(request.method, AirPlayMethod::Post);
        assert_eq!(request.target, "/play");
        assert!(request
            .headers
            .iter()
            .any(|(name, value)| name == "Content-Type" && value == PARAMETERS_CONTENT_TYPE));
        assert_eq!(
            String::from_utf8(request.body.clone()).expect("utf-8"),
            "Content-Location: http://192.168.1.20/audio.flac\nStart-Position: 0\n"
        );
    }

    #[test]
    fn sessions_positions_rates_and_uris_are_validated() {
        for bad in ["", "a b", "a/b", &"a".repeat(MAX_SESSION_CHARS + 1)] {
            assert_eq!(
                AirPlayRequest::info(bad),
                Err(AirPlayError::BadSession),
                "{bad:?}"
            );
        }
        for bad in [-1.0, f64::NAN, f64::INFINITY, MAX_POSITION_SECONDS + 1.0] {
            assert_eq!(
                AirPlayRequest::scrub(SESSION, bad),
                Err(AirPlayError::BadPosition),
                "{bad}"
            );
            assert_eq!(
                AirPlayRequest::play(SESSION, "http://192.168.1.20/a", bad),
                Err(AirPlayError::BadPosition),
                "{bad}"
            );
        }
        for bad in [-0.5, 2.5, f64::NAN, f64::INFINITY] {
            assert_eq!(
                AirPlayRequest::rate(SESSION, bad),
                Err(AirPlayError::BadRate),
                "{bad}"
            );
        }
        for bad in [
            "ftp://192.168.1.20/a",
            "http://8.8.8.8/a",
            "http://169.254.169.254/a",
            "http://user:pw@192.168.1.20/a",
            "",
        ] {
            assert_eq!(
                AirPlayRequest::play(SESSION, bad, 0.0),
                Err(AirPlayError::BadUri),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn an_info_reply_is_read_field_by_field() {
        let body = bplist::encode(&Value::dict([
            (INFO_KEY_DEVICE_ID, Value::string("AABBCCDDEEFF")),
            (INFO_KEY_MODEL, Value::string("AppleTV6,2")),
            (INFO_KEY_NAME, Value::string("Living Room")),
            (INFO_KEY_FEATURES, Value::Integer(0x38F)),
            (INFO_KEY_STATUS_FLAGS, Value::Integer(0x204)),
            (INFO_KEY_VOLUME, Value::Real(0.5)),
            (INFO_KEY_SOURCE_VERSION, Value::string("377.40.00")),
            ("unknownKey", Value::string("ignored")),
        ]))
        .expect("body encodes");

        let info = parse_info(&body).expect("info parses");
        assert_eq!(info.device_id.as_deref(), Some("AABBCCDDEEFF"));
        assert_eq!(info.model.as_deref(), Some("AppleTV6,2"));
        assert_eq!(info.name.as_deref(), Some("Living Room"));
        assert_eq!(info.features, Some(0x38F));
        assert_eq!(info.status_flags, Some(0x204));
        assert_eq!(info.volume, Some(0.5));
        assert_eq!(info.source_version.as_deref(), Some("377.40.00"));
    }

    #[test]
    fn an_empty_info_reply_reads_as_an_empty_description() {
        let body = bplist::encode(&Value::Dict(Default::default())).expect("body encodes");
        assert_eq!(
            parse_info(&body).expect("info parses"),
            AirPlayInfo::default()
        );
    }

    #[test]
    fn info_text_is_sanitized_and_bounded() {
        let body = bplist::encode(&Value::dict([
            (INFO_KEY_NAME, Value::string("Living\u{0} Room\u{202E}")),
            (
                INFO_KEY_MODEL,
                Value::string("m".repeat(MAX_TEXT_CHARS * 3)),
            ),
        ]))
        .expect("body encodes");

        let info = parse_info(&body).expect("info parses");
        assert_eq!(info.name.as_deref(), Some("Living Room"));
        assert_eq!(
            info.model.as_deref().map(|text| text.chars().count()),
            Some(MAX_TEXT_CHARS)
        );
    }

    #[test]
    fn a_device_identifier_may_arrive_as_data() {
        let body = bplist::encode(&Value::dict([(
            INFO_KEY_DEVICE_ID,
            Value::Data(b"AABBCCDDEEFF".to_vec()),
        )]))
        .expect("body encodes");
        let info = parse_info(&body).expect("info parses");
        assert_eq!(info.device_id.as_deref(), Some("AABBCCDDEEFF"));
    }

    #[test]
    fn a_malformed_info_reply_is_refused() {
        assert!(matches!(
            parse_info(b"not a property list"),
            Err(AirPlayError::Bplist(_))
        ));
        let array = bplist::encode(&Value::array([Value::Integer(1)])).expect("encodes");
        assert_eq!(parse_info(&array), Err(AirPlayError::NotADictionary));

        let bad_volume = bplist::encode(&Value::dict([(INFO_KEY_VOLUME, Value::string("loud"))]))
            .expect("encodes");
        assert_eq!(
            parse_info(&bad_volume),
            Err(AirPlayError::BadValue(INFO_KEY_VOLUME))
        );

        assert_eq!(
            parse_info(&vec![0u8; MAX_INFO_BYTES + 1]),
            Err(AirPlayError::BodyTooLarge {
                limit: MAX_INFO_BYTES
            })
        );
    }

    #[test]
    fn a_scrub_reply_is_read_from_both_shapes() {
        let plist = bplist::encode(&Value::dict([
            ("position", Value::Real(12.5)),
            ("duration", Value::Real(201.0)),
        ]))
        .expect("encodes");
        assert_eq!(
            parse_scrub_response(&plist).expect("plist reply"),
            ScrubPosition {
                position: 12.5,
                duration: Some(201.0)
            }
        );

        assert_eq!(
            parse_scrub_response(b"duration: 201.000000\nposition: 12.500000\n")
                .expect("text reply"),
            ScrubPosition {
                position: 12.5,
                duration: Some(201.0)
            }
        );

        assert_eq!(
            parse_scrub_response(b"position: 3").expect("text reply without duration"),
            ScrubPosition {
                position: 3.0,
                duration: None
            }
        );
    }

    #[test]
    fn a_malformed_scrub_reply_is_refused() {
        assert_eq!(
            parse_scrub_response(b"duration: 10\n"),
            Err(AirPlayError::BadText),
            "a reply with no position is refused"
        );
        assert_eq!(
            parse_scrub_response(b"position: soon\n"),
            Err(AirPlayError::BadText)
        );
        assert!(matches!(
            parse_scrub_response(b"\xff\xfe"),
            Err(AirPlayError::BadText)
        ));

        let no_position =
            bplist::encode(&Value::dict([("duration", Value::Real(1.0))])).expect("encodes");
        assert_eq!(
            parse_scrub_response(&no_position),
            Err(AirPlayError::BadValue("position"))
        );

        let negative =
            bplist::encode(&Value::dict([("position", Value::Real(-1.0))])).expect("encodes");
        assert_eq!(
            parse_scrub_response(&negative),
            Err(AirPlayError::BadValue("position"))
        );

        let array = bplist::encode(&Value::array([Value::Integer(1)])).expect("encodes");
        assert_eq!(
            parse_scrub_response(&array),
            Err(AirPlayError::NotADictionary)
        );
    }

    #[test]
    fn statuses_outside_2xx_are_refused() {
        assert!(parse_status(200).is_ok());
        assert!(parse_status(204).is_ok());
        assert_eq!(parse_status(403), Err(AirPlayError::Status { status: 403 }));
        assert_eq!(parse_status(500), Err(AirPlayError::Status { status: 500 }));
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            AirPlayError::Bplist(BplistError::BadMagic),
            AirPlayError::NotADictionary,
            AirPlayError::BodyTooLarge { limit: 1 },
            AirPlayError::Status { status: 500 },
            AirPlayError::BadSession,
            AirPlayError::BadPosition,
            AirPlayError::BadRate,
            AirPlayError::BadUri,
            AirPlayError::BadValue("position"),
            AirPlayError::BadText,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
