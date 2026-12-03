//! Pure Sony Bravia codec: the local JSON-RPC calls, their replies and the PSK header.
//!
//! A Sony Bravia television exposes a small JSON-RPC surface over plain HTTP on port 80. Each
//! service lives at its own path — `/sony/system` for power, `/sony/audio` for volume and mute,
//! `/sony/avContent` for inputs — and every call is one `POST` whose body names a `method`, a
//! `params` array, a numeric `id` and a protocol `version`. A reply is either
//! `{"id":…,"result":[…]}` or `{"id":…,"error":[code,"message"]}`.
//!
//! Authentication is a pre-shared key sent in the [`PSK_HEADER`] header. The key is a persistent
//! credential the viewer typed into the television, so it belongs in the vault: this module only
//! knows the header's *name*, and the shell adds the value.
//!
//! # Content URIs
//!
//! Inputs are addressed by a `extInput:` URI, which is a category (`extInput:hdmi`) in a list
//! request and a specific port (`extInput:hdmi?port=1`) in a play request. [`validate_content_uri`]
//! accepts only that scheme with a bounded, printable alphabet, so a request can never point the
//! television at an arbitrary URI.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::bravia;
//!
//! let call = bravia::set_power_status(1, false);
//! assert_eq!(call.path, bravia::SYSTEM_PATH);
//! assert!(call.body()?.contains("setPowerStatus"));
//!
//! let reply = bravia::parse_response(r#"{"id":1,"result":[{"status":"active"}]}"#)?;
//! match reply {
//!     bravia::BraviaResponse::Result { result, .. } => {
//!         assert_eq!(bravia::power_on(&result), Some(true));
//!     }
//!     other => panic!("unexpected reply: {other:?}"),
//! }
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use serde_json::{json, Value};
use totem_adapter_sdk::pure::AlgebraError;

/// Path of the system service: power state and system information.
pub const SYSTEM_PATH: &str = "/sony/system";
/// Path of the audio service: volume and mute.
pub const AUDIO_PATH: &str = "/sony/audio";
/// Path of the AV content service: inputs and what is playing.
pub const AV_CONTENT_PATH: &str = "/sony/avContent";

/// Header a pre-shared key travels in.
pub const PSK_HEADER: &str = "X-Auth-PSK";

/// Protocol version every call declares.
pub const JSON_RPC_VERSION: &str = "1.0";

/// Scheme every input URI this adapter will address uses.
pub const EXT_INPUT_SCHEME: &str = "extInput:";

/// Category URI that lists the television's HDMI inputs.
pub const EXT_INPUT_HDMI: &str = "extInput:hdmi";

/// Largest reply accepted, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Longest content URI accepted, in bytes.
pub const MAX_CONTENT_URI_BYTES: usize = 128;

/// Longest pre-shared key accepted, in bytes.
pub const MAX_PSK_BYTES: usize = 128;

/// Most inputs one list request asks for.
pub const MAX_CONTENT_COUNT: u32 = 50;

/// Every method this adapter is willing to call.
///
/// A call builder refuses anything else, so a request can never reach a method this adapter does
/// not understand.
pub const KNOWN_METHODS: &[&str] = &[
    "getPowerStatus",
    "setPowerStatus",
    "getSystemInformation",
    "getVolumeInformation",
    "setAudioVolume",
    "setAudioMute",
    "getContentCount",
    "getContentList",
    "setPlayContent",
];

/// One JSON-RPC call, as a value the shell performs.
#[derive(Debug, Clone, PartialEq)]
pub struct BraviaCall {
    /// Which service path to `POST` to.
    pub path: &'static str,
    /// The numeric correlation id.
    pub id: u64,
    /// The method name.
    pub method: &'static str,
    /// The `params` array.
    pub params: Value,
}

impl BraviaCall {
    /// The request body.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] when the body cannot be serialized.
    pub fn body(&self) -> Result<String, AlgebraError> {
        serde_json::to_string(&json!({
            "method": self.method,
            "params": self.params,
            "id": self.id,
            "version": JSON_RPC_VERSION,
        }))
        .map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })
    }

    /// The headers every call carries, without the credential.
    ///
    /// The shell adds [`PSK_HEADER`] with the value the vault held; no pure value ever carries the
    /// key itself.
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        vec![("Content-Type".to_owned(), "application/json".to_owned())]
    }
}

/// The audio state one `getVolumeInformation` reply describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BraviaVolume {
    /// The reported level, in the television's own units.
    pub volume: u8,
    /// The highest level the television accepts.
    pub max: u8,
    /// The lowest level the television accepts.
    pub min: u8,
    /// Whether output is muted, when the reply said so.
    pub muted: Option<bool>,
}

impl BraviaVolume {
    /// The level as a percentage of the television's own range, `0..=100`.
    #[must_use]
    pub fn percent(&self) -> u8 {
        let span = i32::from(self.max) - i32::from(self.min);
        if span <= 0 {
            return self.volume.min(100);
        }
        let offset = i32::from(self.volume) - i32::from(self.min);
        let percent = (offset * 200 + span) / (2 * span);
        u8::try_from(percent.clamp(0, 100)).unwrap_or(100)
    }
}

/// One input the television reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BraviaInput {
    /// The content URI, safe to hand back to [`set_play_content`].
    pub uri: String,
    /// The title the television shows for it.
    pub title: String,
}

/// What `getSystemInformation` reports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BraviaSystem {
    /// The name the household gave the television.
    pub name: Option<String>,
    /// The model the television reports.
    pub model: Option<String>,
}

/// One reply the television sent.
#[derive(Debug, Clone, PartialEq)]
pub enum BraviaResponse {
    /// The call succeeded.
    Result {
        /// The correlation id, when the reply carried one.
        id: Option<u64>,
        /// The `result` value.
        result: Value,
    },
    /// The television refused the call.
    Error {
        /// The correlation id, when the reply carried one.
        id: Option<u64>,
        /// The television's numeric error code.
        code: i64,
        /// The television's own message, bounded and stripped of control characters.
        message: String,
    },
}

/// Builds `getPowerStatus`.
#[must_use]
pub fn get_power_status(id: u64) -> BraviaCall {
    call(SYSTEM_PATH, id, "getPowerStatus", json!([]))
}

/// Builds `setPowerStatus`.
#[must_use]
pub fn set_power_status(id: u64, on: bool) -> BraviaCall {
    call(SYSTEM_PATH, id, "setPowerStatus", json!(["active", on]))
}

/// Builds `getSystemInformation`.
#[must_use]
pub fn get_system_information(id: u64) -> BraviaCall {
    call(SYSTEM_PATH, id, "getSystemInformation", json!([]))
}

/// Builds `getVolumeInformation`.
#[must_use]
pub fn get_volume_information(id: u64) -> BraviaCall {
    call(AUDIO_PATH, id, "getVolumeInformation", json!([]))
}

/// Builds `setAudioVolume` for a percentage of the television's own range.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a percentage above 100.
pub fn set_audio_volume(id: u64, percent: u8) -> Result<BraviaCall, AlgebraError> {
    if percent > 100 {
        return Err(unsupported("volume percentage must be at most 100"));
    }
    Ok(call(
        AUDIO_PATH,
        id,
        "setAudioVolume",
        json!([{ "volume": percent, "ui": "on" }]),
    ))
}

/// Builds `setAudioMute`.
#[must_use]
pub fn set_audio_mute(id: u64, muted: bool) -> BraviaCall {
    call(AUDIO_PATH, id, "setAudioMute", json!([muted]))
}

/// Builds `getContentCount` for one category.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the category URI is refused.
pub fn get_content_count(id: u64, category: &str) -> Result<BraviaCall, AlgebraError> {
    validate_content_uri(category)?;
    Ok(call(
        AV_CONTENT_PATH,
        id,
        "getContentCount",
        json!([{ "uri": category }]),
    ))
}

/// Builds `getContentList` for one category.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the category URI is refused.
pub fn get_content_list(id: u64, category: &str) -> Result<BraviaCall, AlgebraError> {
    validate_content_uri(category)?;
    Ok(call(
        AV_CONTENT_PATH,
        id,
        "getContentList",
        json!([{ "uri": category, "stIdx": 0, "cnt": MAX_CONTENT_COUNT }]),
    ))
}

/// Builds `setPlayContent` for one input.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the content URI is refused.
pub fn set_play_content(id: u64, uri: &str) -> Result<BraviaCall, AlgebraError> {
    validate_content_uri(uri)?;
    Ok(call(
        AV_CONTENT_PATH,
        id,
        "setPlayContent",
        json!([{ "uri": uri }]),
    ))
}

/// Parses one reply.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the reply is over [`MAX_RESPONSE_BYTES`], is not a JSON object,
/// or carries neither a `result` nor an `error`.
pub fn parse_response(text: &str) -> Result<BraviaResponse, AlgebraError> {
    if text.len() > MAX_RESPONSE_BYTES {
        return Err(decode("reply is over the length cap"));
    }
    let value: Value = serde_json::from_str(text).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| decode("reply is not a json object"))?;
    let id = object.get("id").and_then(Value::as_u64);

    if let Some(error) = object.get("error") {
        let (code, message) = match error {
            Value::Array(items) => (
                items.first().and_then(Value::as_i64).unwrap_or(-1),
                items
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
            Value::Object(fields) => (
                fields.get("code").and_then(Value::as_i64).unwrap_or(-1),
                fields
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
            Value::String(message) => (-1, message.clone()),
            _ => (-1, String::new()),
        };
        return Ok(BraviaResponse::Error {
            id,
            code,
            message: clean_text(&message),
        });
    }

    let result = object
        .get("result")
        .cloned()
        .ok_or_else(|| decode("reply carries neither a result nor an error"))?;
    Ok(BraviaResponse::Result { id, result })
}

/// Reads whether the television is on out of a `getPowerStatus` result.
///
/// `None` means the reply did not name a state this adapter recognises, so the power state is
/// left unknown rather than guessed at.
#[must_use]
pub fn power_on(result: &Value) -> Option<bool> {
    let entry = first_entry(result)?;
    let status = entry.get("status").and_then(Value::as_str)?;
    match status.trim().to_ascii_lowercase().as_str() {
        "active" | "on" => Some(true),
        "standby" | "off" => Some(false),
        _ => None,
    }
}

/// Reads the audio state out of a `getVolumeInformation` result.
///
/// Only the `speaker` target is read; a reply that lists no speaker yields `None`.
#[must_use]
pub fn volume_information(result: &Value) -> Option<BraviaVolume> {
    let entries = result.as_array()?;
    let entry = entries
        .iter()
        .find(|entry| entry.get("target").and_then(Value::as_str) == Some("speaker"))
        .or_else(|| entries.first())?;
    let volume = clamp_u8(entry.get("volume").and_then(Value::as_i64)?);
    Some(BraviaVolume {
        volume,
        max: entry
            .get("maxVolume")
            .and_then(Value::as_i64)
            .map(clamp_u8)
            .unwrap_or(100),
        min: entry
            .get("minVolume")
            .and_then(Value::as_i64)
            .map(clamp_u8)
            .unwrap_or(0),
        muted: entry.get("muted").and_then(Value::as_bool),
    })
}

/// Reads the input list out of a `getContentList` result.
///
/// An entry without a usable `extInput:` URI is dropped, and every title is bounded and stripped
/// of control characters.
#[must_use]
pub fn content_list(result: &Value) -> Vec<BraviaInput> {
    result
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    let uri = entry.get("uri").and_then(Value::as_str)?;
                    if validate_content_uri(uri).is_err() {
                        return None;
                    }
                    Some(BraviaInput {
                        uri: uri.to_owned(),
                        title: clean_text(entry.get("title").and_then(Value::as_str).unwrap_or("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Reads `getSystemInformation`.
#[must_use]
pub fn system_information(result: &Value) -> BraviaSystem {
    let entry = first_entry(result);
    BraviaSystem {
        name: entry
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(clean_text)
            .filter(|text| !text.is_empty()),
        model: entry
            .and_then(|entry| entry.get("model"))
            .and_then(Value::as_str)
            .map(clean_text)
            .filter(|text| !text.is_empty()),
    }
}

/// Validates a content URI.
///
/// Only [`EXT_INPUT_SCHEME`] URIs with a bounded, printable alphabet are accepted, so a request
/// can never point the television at an arbitrary URI.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for any other scheme, an empty or over-long URI, or a
/// byte outside ASCII alphanumerics, `:`, `_`, `-`, `.`, `?` and `=`.
pub fn validate_content_uri(uri: &str) -> Result<(), AlgebraError> {
    if uri.is_empty() || uri.len() > MAX_CONTENT_URI_BYTES {
        return Err(unsupported("content uri is empty or over the length cap"));
    }
    let Some(rest) = uri.strip_prefix(EXT_INPUT_SCHEME) else {
        return Err(unsupported(
            "content uri must use the extInput: scheme this adapter speaks",
        ));
    };
    if rest.is_empty() {
        return Err(unsupported(
            "content uri must name something after its scheme",
        ));
    }
    if !uri.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.' | b'?' | b'=')
    }) {
        return Err(unsupported(
            "content uri may only contain ASCII alphanumerics, ':', '_', '-', '.', '?' and '='",
        ));
    }
    Ok(())
}

/// Validates a pre-shared key before it is written into a header.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the key is empty, over [`MAX_PSK_BYTES`], or carries
/// whitespace, a control character, a quote or a backslash — none of which can appear in an HTTP
/// header value.
pub fn validate_psk(psk: &str) -> Result<(), AlgebraError> {
    if psk.is_empty() || psk.len() > MAX_PSK_BYTES {
        return Err(unsupported(
            "pre-shared key is empty or over the length cap",
        ));
    }
    if psk
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '"' | '\\'))
    {
        return Err(unsupported(
            "pre-shared key must not contain whitespace, control characters, quotes or backslashes",
        ));
    }
    Ok(())
}

/// Validates a method name against the allowlist.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for any method this adapter does not call.
pub fn validate_method(method: &str) -> Result<(), AlgebraError> {
    if KNOWN_METHODS.contains(&method) {
        return Ok(());
    }
    Err(unsupported(
        "method is not one of the sony endpoints this adapter calls",
    ))
}

fn call(path: &'static str, id: u64, method: &'static str, params: Value) -> BraviaCall {
    BraviaCall {
        path,
        id,
        method,
        params,
    }
}

/// The first element of a result array, or the result itself when it is an object.
fn first_entry(result: &Value) -> Option<&Value> {
    match result {
        Value::Array(items) => items.first(),
        Value::Object(_) => Some(result),
        _ => None,
    }
}

fn clamp_u8(raw: i64) -> u8 {
    u8::try_from(raw.clamp(0, 255)).unwrap_or(255)
}

fn clean_text(raw: &str) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            continue;
        }
        if kept == 256 {
            break;
        }
        out.push(ch);
        kept += 1;
    }
    out.trim().to_owned()
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_body_names_its_method_params_id_and_version() {
        let call = get_power_status(7);
        let body: Value = serde_json::from_str(&call.body().expect("body")).expect("json");
        assert_eq!(body["method"], "getPowerStatus");
        assert_eq!(body["params"], json!([]));
        assert_eq!(body["id"], 7);
        assert_eq!(body["version"], JSON_RPC_VERSION);
        assert_eq!(call.path, SYSTEM_PATH);
        assert_eq!(
            call.headers(),
            vec![("Content-Type".to_owned(), "application/json".to_owned())]
        );
        assert!(!call.headers().iter().any(|(name, _)| name == PSK_HEADER));
    }

    #[test]
    fn every_builder_targets_the_documented_service_path() {
        assert_eq!(set_power_status(1, true).path, SYSTEM_PATH);
        assert_eq!(set_power_status(1, true).params, json!(["active", true]));
        assert_eq!(set_power_status(1, false).params, json!(["active", false]));
        assert_eq!(get_system_information(1).path, SYSTEM_PATH);
        assert_eq!(get_volume_information(1).path, AUDIO_PATH);
        assert_eq!(set_audio_mute(1, true).path, AUDIO_PATH);
        assert_eq!(set_audio_mute(1, true).params, json!([true]));
        assert_eq!(
            get_content_count(1, EXT_INPUT_HDMI).expect("call").path,
            AV_CONTENT_PATH
        );
        assert!(get_content_count(1, "app:x").is_err());
        assert_eq!(
            get_content_list(1, EXT_INPUT_HDMI).expect("call").path,
            AV_CONTENT_PATH
        );
        assert_eq!(
            set_play_content(1, "extInput:hdmi?port=1")
                .expect("call")
                .path,
            AV_CONTENT_PATH
        );
        for call in [
            get_power_status(1),
            set_power_status(1, true),
            get_system_information(1),
            get_volume_information(1),
            set_audio_mute(1, false),
            get_content_count(1, EXT_INPUT_HDMI).expect("call"),
            get_content_list(1, EXT_INPUT_HDMI).expect("call"),
            set_play_content(1, EXT_INPUT_HDMI).expect("call"),
            set_audio_volume(1, 10).expect("call"),
        ] {
            assert!(validate_method(call.method).is_ok(), "{}", call.method);
        }
    }

    #[test]
    fn volume_calls_are_bounded() {
        let call = set_audio_volume(1, 42).expect("call");
        assert_eq!(call.params, json!([{ "volume": 42, "ui": "on" }]));
        assert!(set_audio_volume(1, 101).is_err());
    }

    #[test]
    fn content_uris_must_use_the_ext_input_scheme() {
        let long = format!("extInput:{}", "a".repeat(MAX_CONTENT_URI_BYTES));
        for good in [
            "extInput:hdmi",
            "extInput:hdmi?port=1",
            "extInput:av?port=2",
            "extInput:scart",
        ] {
            assert!(validate_content_uri(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "extInput:",
            "hdmi",
            "app:netflix",
            "http://example.com",
            "extInput:hdmi 1",
            "extInput:hdmi\n",
            "extInput:../etc",
            long.as_str(),
        ] {
            assert!(validate_content_uri(bad).is_err(), "{bad:?}");
        }
        assert!(get_content_list(1, "app:x").is_err());
        assert!(set_play_content(1, "app:x").is_err());
    }

    #[test]
    fn replies_parse_into_results_and_errors() {
        assert_eq!(
            parse_response(r#"{"id":1,"result":[{"status":"active"}]}"#).expect("parses"),
            BraviaResponse::Result {
                id: Some(1),
                result: json!([{ "status": "active" }]),
            }
        );
        match parse_response(r#"{"id":2,"error":[3,"Illegal Argument"]}"#).expect("parses") {
            BraviaResponse::Error { id, code, message } => {
                assert_eq!(id, Some(2));
                assert_eq!(code, 3);
                assert_eq!(message, "Illegal Argument");
            }
            other => panic!("expected an error reply, got {other:?}"),
        }
        match parse_response(r#"{"error":{"code":7,"message":"Forbidden"}}"#).expect("parses") {
            BraviaResponse::Error { code, message, .. } => {
                assert_eq!(code, 7);
                assert_eq!(message, "Forbidden");
            }
            other => panic!("expected an error reply, got {other:?}"),
        }
    }

    #[test]
    fn a_reply_that_is_neither_a_result_nor_an_error_is_refused() {
        for raw in ["", "not json", "[]", "{}", r#"{"id":1}"#] {
            assert!(parse_response(raw).is_err(), "{raw:?} must be refused");
        }
        let huge = format!(
            r#"{{"id":1,"result":["{}"]}}"#,
            "a".repeat(MAX_RESPONSE_BYTES)
        );
        assert!(
            parse_response(&huge).is_err(),
            "an over-long reply is refused"
        );
    }

    #[test]
    fn a_hostile_error_message_is_bounded_and_stripped() {
        let raw = format!(
            r#"{{"id":1,"error":[3,"{}"]}}"#,
            "x\\u0000\\u202e".repeat(300)
        );
        match parse_response(&raw).expect("parses") {
            BraviaResponse::Error { message, .. } => {
                assert!(message.chars().count() <= 256);
                assert!(!message.contains('\u{0}'));
                assert!(!message.contains('\u{202E}'));
            }
            other => panic!("expected an error reply, got {other:?}"),
        }
    }

    #[test]
    fn power_state_is_read_only_when_the_reply_names_a_known_state() {
        assert_eq!(power_on(&json!([{ "status": "active" }])), Some(true));
        assert_eq!(power_on(&json!([{ "status": "ACTIVE" }])), Some(true));
        assert_eq!(power_on(&json!([{ "status": "standby" }])), Some(false));
        assert_eq!(power_on(&json!({ "status": "off" })), Some(false));
        assert_eq!(power_on(&json!([{ "status": "unknown" }])), None);
        assert_eq!(power_on(&json!([])), None);
        assert_eq!(power_on(&Value::Null), None);
    }

    #[test]
    fn volume_information_reads_the_speaker_target() {
        let volume = volume_information(&json!([
            { "target": "headphone", "volume": 5, "maxVolume": 100, "minVolume": 0 },
            { "target": "speaker", "volume": 30, "maxVolume": 60, "minVolume": 0, "muted": false }
        ]))
        .expect("a volume");
        assert_eq!(volume.volume, 30);
        assert_eq!(volume.max, 60);
        assert_eq!(volume.muted, Some(false));
        assert_eq!(volume.percent(), 50);

        let flat = volume_information(&json!([{ "volume": 25 }])).expect("a volume");
        assert_eq!(flat.percent(), 25);
        assert_eq!(flat.muted, None);

        assert_eq!(volume_information(&json!([])), None);
        assert_eq!(volume_information(&Value::Null), None);
        assert_eq!(
            volume_information(&json!([{ "target": "speaker", "volume": -4 }]))
                .expect("clamped")
                .volume,
            0
        );
    }

    #[test]
    fn the_input_list_drops_entries_whose_uri_is_not_safe() {
        let inputs = content_list(&json!([
            { "uri": "extInput:hdmi?port=1", "title": "HDMI 1" },
            { "uri": "app:netflix", "title": "Netflix" },
            { "uri": "extInput:hdmi?port=2", "title": "HDMI\u{0} 2" },
            { "title": "No uri" }
        ]));
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0].uri, "extInput:hdmi?port=1");
        assert_eq!(inputs[0].title, "HDMI 1");
        assert_eq!(inputs[1].title, "HDMI 2");
        assert!(content_list(&Value::Null).is_empty());
    }

    #[test]
    fn system_information_is_read_when_it_is_present() {
        let system = system_information(&json!([{ "name": "Living Room", "model": "XBR-1" }]));
        assert_eq!(system.name.as_deref(), Some("Living Room"));
        assert_eq!(system.model.as_deref(), Some("XBR-1"));

        let empty = system_information(&json!([]));
        assert_eq!(empty, BraviaSystem::default());
        let blank = system_information(&json!([{ "name": "   " }]));
        assert_eq!(blank.name, None);
    }

    #[test]
    fn a_pre_shared_key_is_validated_before_it_reaches_a_header() {
        assert!(validate_psk("1234").is_ok());
        assert!(validate_psk("").is_err());
        assert!(validate_psk("a b").is_err());
        assert!(validate_psk("a\nb").is_err());
        assert!(validate_psk("a\"b").is_err());
        assert!(validate_psk("a\\b").is_err());
        assert!(validate_psk(&"a".repeat(MAX_PSK_BYTES + 1)).is_err());
    }

    #[test]
    fn only_known_methods_are_allowed() {
        assert!(validate_method("getPowerStatus").is_ok());
        assert!(validate_method("setPlayContent").is_ok());
        assert!(validate_method("deleteEverything").is_err());
        assert!(validate_method("factoryReset").is_err());
        assert!(validate_method("").is_err());
    }
}
