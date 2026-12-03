//! Pure Roku External Control Protocol codec: the request paths and the XML replies.
//!
//! A Roku device — a streaming stick, a television, a sound bar — serves the External Control
//! Protocol over plain HTTP on port 8060. There is no handshake, no pairing and no credential:
//! every request is a `GET` that returns XML or a `POST` that returns an empty body.
//!
//! | Request | Answer |
//! | --- | --- |
//! | `GET /query/device-info` | one flat `<device-info>` document |
//! | `GET /query/apps` | an `<apps>` list of `<app id="…">Name</app>` |
//! | `GET /query/active-app` | one `<active-app>` document, or a screensaver |
//! | `GET /query/media-player` | one `<player state="…">` document |
//! | `POST /keypress/{key}` | empty |
//! | `POST /keydown/{key}`, `POST /keyup/{key}` | empty |
//! | `POST /launch/{app_id}` | empty |
//!
//! A key is a fixed word from [`RokuKey`], and an application id is one safe path segment, so a
//! request can never build a path this adapter did not intend.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::roku::{self, RokuKey};
//!
//! assert_eq!(roku::keypress(RokuKey::Home).path, "/keypress/Home");
//! assert_eq!(roku::launch("12", Some("a b")).expect("call").path, "/launch/12?contentID=a%20b");
//!
//! let apps = roku::parse_apps(br#"<apps><app id="12" type="appl">Example</app></apps>"#)?;
//! assert_eq!(apps[0].id, "12");
//! assert_eq!(apps[0].name, "Example");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

use super::endpoint;
use super::xml;

/// Path that reports the device's own description.
pub const DEVICE_INFO_PATH: &str = "/query/device-info";
/// Path that lists the installed applications.
pub const APPS_PATH: &str = "/query/apps";
/// Path that names the application in the foreground.
pub const ACTIVE_APP_PATH: &str = "/query/active-app";
/// Path that reports the media transport state.
pub const MEDIA_PLAYER_PATH: &str = "/query/media-player";

/// Largest reply accepted, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Longest application id accepted, in bytes.
pub const MAX_APP_ID_BYTES: usize = 32;

/// Longest content id accepted, in bytes.
pub const MAX_CONTENT_ID_BYTES: usize = 256;

/// The HTTP method one ECP request uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RokuMethod {
    /// A query that returns XML.
    Get,
    /// An action that returns an empty body.
    Post,
}

/// One ECP request, as a value the shell performs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RokuCall {
    /// The method.
    pub method: RokuMethod,
    /// The path, already including any query string.
    pub path: String,
}

/// One key a Roku remote can send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RokuKey {
    /// Show the home screen.
    Home,
    /// Move the focus up.
    Up,
    /// Move the focus down.
    Down,
    /// Move the focus left.
    Left,
    /// Move the focus right.
    Right,
    /// Activate the focused item.
    Select,
    /// Go back one level.
    Back,
    /// Resume playback.
    Play,
    /// Hold playback.
    Pause,
    /// Rewind.
    Rewind,
    /// Fast-forward.
    FastForward,
    /// Jump back a few seconds.
    InstantReplay,
    /// Raise the volume one step.
    VolumeUp,
    /// Lower the volume one step.
    VolumeDown,
    /// Toggle mute.
    VolumeMute,
    /// Toggle power.
    Power,
    /// Power off.
    PowerOff,
    /// Show programme information.
    Info,
    /// Next channel.
    ChannelUp,
    /// Previous channel.
    ChannelDown,
    /// Open the options menu.
    Options,
}

impl RokuKey {
    /// The word the protocol uses for this key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Left => "Left",
            Self::Right => "Right",
            Self::Select => "Select",
            Self::Back => "Back",
            Self::Play => "Play",
            Self::Pause => "Pause",
            Self::Rewind => "Rewind",
            Self::FastForward => "FastForward",
            Self::InstantReplay => "InstantReplay",
            Self::VolumeUp => "VolumeUp",
            Self::VolumeDown => "VolumeDown",
            Self::VolumeMute => "VolumeMute",
            Self::Power => "Power",
            Self::PowerOff => "PowerOff",
            Self::Info => "Info",
            Self::ChannelUp => "ChannelUp",
            Self::ChannelDown => "ChannelDown",
            Self::Options => "Options",
        }
    }

    /// Every key this adapter can send, in a stable order.
    #[must_use]
    pub fn all() -> &'static [RokuKey] {
        &[
            Self::Home,
            Self::Up,
            Self::Down,
            Self::Left,
            Self::Right,
            Self::Select,
            Self::Back,
            Self::Play,
            Self::Pause,
            Self::Rewind,
            Self::FastForward,
            Self::InstantReplay,
            Self::VolumeUp,
            Self::VolumeDown,
            Self::VolumeMute,
            Self::Power,
            Self::PowerOff,
            Self::Info,
            Self::ChannelUp,
            Self::ChannelDown,
            Self::Options,
        ]
    }

    /// Maps a caller's word onto a key, ignoring case and surrounding whitespace.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        if word.is_empty() || word.len() > 32 {
            return None;
        }
        let lower = word.trim().to_ascii_lowercase();
        Self::all()
            .iter()
            .copied()
            .find(|key| key.as_str().to_ascii_lowercase() == lower)
    }
}

/// Whether the device reports itself as powered on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RokuPowerMode {
    /// The device reports `PowerOn`.
    On,
    /// The device reports `PowerOff`.
    Off,
    /// The device reported something this adapter does not recognise.
    #[default]
    Unknown,
}

/// What `GET /query/device-info` reports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RokuDeviceInfo {
    /// The reported power mode.
    pub power_mode: RokuPowerMode,
    /// The name the household gave the device.
    pub friendly_name: Option<String>,
    /// The model name the device reports.
    pub model_name: Option<String>,
    /// Whether the device reports itself as a television rather than a player.
    pub is_tv: bool,
}

/// One application the device reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RokuApp {
    /// The application id, safe to hand back to [`launch`].
    pub id: String,
    /// The name the device shows for it.
    pub name: String,
    /// The application type the device reports (`appl`, `tv`, …).
    pub kind: String,
    /// The version the device reports, when it named one.
    pub version: Option<String>,
}

/// The transport state `GET /query/media-player` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RokuPlayerState {
    /// Media is advancing.
    Play,
    /// Media is held at a position.
    Pause,
    /// Media is buffering.
    Buffer,
    /// Nothing is playing.
    Close,
    /// The device reported an error.
    Error,
    /// The device reported a state this adapter does not recognise.
    #[default]
    Unknown,
}

/// What `GET /query/media-player` reports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RokuMediaPlayer {
    /// The transport state.
    pub state: RokuPlayerState,
    /// The reported position, verbatim and bounded.
    pub position: Option<String>,
    /// The reported duration, verbatim and bounded.
    pub duration: Option<String>,
}

/// `GET /query/device-info`.
#[must_use]
pub fn device_info() -> RokuCall {
    RokuCall {
        method: RokuMethod::Get,
        path: DEVICE_INFO_PATH.to_owned(),
    }
}

/// `GET /query/apps`.
#[must_use]
pub fn apps() -> RokuCall {
    RokuCall {
        method: RokuMethod::Get,
        path: APPS_PATH.to_owned(),
    }
}

/// `GET /query/active-app`.
#[must_use]
pub fn active_app() -> RokuCall {
    RokuCall {
        method: RokuMethod::Get,
        path: ACTIVE_APP_PATH.to_owned(),
    }
}

/// `GET /query/media-player`.
#[must_use]
pub fn media_player() -> RokuCall {
    RokuCall {
        method: RokuMethod::Get,
        path: MEDIA_PLAYER_PATH.to_owned(),
    }
}

/// `POST /keypress/{key}`: press and release in one request.
#[must_use]
pub fn keypress(key: RokuKey) -> RokuCall {
    RokuCall {
        method: RokuMethod::Post,
        path: format!("/keypress/{}", key.as_str()),
    }
}

/// `POST /keydown/{key}`: the press half of a held key.
#[must_use]
pub fn key_down(key: RokuKey) -> RokuCall {
    RokuCall {
        method: RokuMethod::Post,
        path: format!("/keydown/{}", key.as_str()),
    }
}

/// `POST /keyup/{key}`: the release half of a held key.
#[must_use]
pub fn key_up(key: RokuKey) -> RokuCall {
    RokuCall {
        method: RokuMethod::Post,
        path: format!("/keyup/{}", key.as_str()),
    }
}

/// `POST /keypress/{key}` repeated `times` times.
///
/// A Roku device has no absolute volume, so a relative change is a bounded run of key presses.
/// The count is capped so one request cannot queue an unbounded burst.
#[must_use]
pub fn repeated_keypress(key: RokuKey, times: u8) -> Vec<RokuCall> {
    let times = times.min(MAX_KEY_REPEATS);
    (0..times).map(|_| keypress(key)).collect()
}

/// Most key presses one request may queue.
pub const MAX_KEY_REPEATS: u8 = 20;

/// `POST /launch/{app_id}`, optionally naming the content to open inside it.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the application id or content id is refused.
pub fn launch(app_id: &str, content_id: Option<&str>) -> Result<RokuCall, AlgebraError> {
    validate_app_id(app_id)?;
    let mut path = format!("/launch/{app_id}");
    if let Some(content_id) = content_id {
        validate_content_id(content_id)?;
        path.push('?');
        path.push_str(&endpoint::query_pair("contentID", content_id));
    }
    endpoint::validate_path(path.split('?').next().unwrap_or("/"))?;
    Ok(RokuCall {
        method: RokuMethod::Post,
        path,
    })
}

/// Parses a `GET /query/device-info` reply.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is over [`MAX_RESPONSE_BYTES`] or is not a
/// `<device-info>` document.
pub fn parse_device_info(bytes: &[u8]) -> Result<RokuDeviceInfo, AlgebraError> {
    let document = parse_document(bytes, "device-info")?;
    let power_mode = match document.child_text("power-mode") {
        Some("PowerOn") => RokuPowerMode::On,
        Some("PowerOff") => RokuPowerMode::Off,
        _ => RokuPowerMode::Unknown,
    };
    Ok(RokuDeviceInfo {
        power_mode,
        friendly_name: clean_optional(document.child_text("friendly-name")),
        model_name: clean_optional(document.child_text("model-name")),
        is_tv: document.child_text("is-tv") == Some("true"),
    })
}

/// Parses a `GET /query/apps` reply.
///
/// An entry without a safe id is dropped rather than guessed at.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is over [`MAX_RESPONSE_BYTES`] or is not an
/// `<apps>` document.
pub fn parse_apps(bytes: &[u8]) -> Result<Vec<RokuApp>, AlgebraError> {
    let document = parse_document(bytes, "apps")?;
    Ok(document
        .children_named("app")
        .into_iter()
        .filter_map(app_from_element)
        .collect())
}

/// Parses a `GET /query/active-app` reply.
///
/// A screensaver, or a document with no application element, yields `None`: nothing is in the
/// foreground that a flow could name.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is over [`MAX_RESPONSE_BYTES`] or is not an
/// `<active-app>` document.
pub fn parse_active_app(bytes: &[u8]) -> Result<Option<RokuApp>, AlgebraError> {
    let document = parse_document(bytes, "active-app")?;
    Ok(document.child("app").and_then(app_from_element))
}

/// Parses a `GET /query/media-player` reply.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document is over [`MAX_RESPONSE_BYTES`] or is not a
/// `<player>` document.
pub fn parse_media_player(bytes: &[u8]) -> Result<RokuMediaPlayer, AlgebraError> {
    let document = parse_document(bytes, "player")?;
    let state = match document.attribute("state") {
        Some("play") => RokuPlayerState::Play,
        Some("pause") => RokuPlayerState::Pause,
        Some("buffer") => RokuPlayerState::Buffer,
        Some("close") => RokuPlayerState::Close,
        Some("error") => RokuPlayerState::Error,
        _ => RokuPlayerState::Unknown,
    };
    Ok(RokuMediaPlayer {
        state,
        position: clean_optional(document.attribute("position")),
        duration: clean_optional(document.attribute("duration")),
    })
}

/// Validates an application id.
///
/// An application id becomes one URL path segment, so it must be one safe segment: ASCII
/// alphanumerics plus `.`, `_` and `-`, never `.` or `..`, and at most [`MAX_APP_ID_BYTES`]
/// bytes.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for any other shape.
pub fn validate_app_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() || id.len() > MAX_APP_ID_BYTES {
        return Err(unsupported(
            "application id is empty or over the length cap",
        ));
    }
    if id == "." || id == ".." {
        return Err(unsupported(
            "application id must not be a traversal segment",
        ));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(unsupported(
            "application id may only contain ASCII alphanumerics, '.', '_' and '-'",
        ));
    }
    Ok(())
}

/// Validates a content id.
///
/// A content id is percent-encoded into a query string, so it may carry any printable character,
/// but it is still bounded and free of control characters.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the id is empty, over [`MAX_CONTENT_ID_BYTES`] or
/// carries a control character.
pub fn validate_content_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() || id.len() > MAX_CONTENT_ID_BYTES {
        return Err(unsupported("content id is empty or over the length cap"));
    }
    if id.chars().any(char::is_control) {
        return Err(unsupported(
            "content id must not contain control characters",
        ));
    }
    Ok(())
}

fn parse_document(bytes: &[u8], expected_root: &str) -> Result<xml::Element, AlgebraError> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(AlgebraError::Decode {
            message: "reply is over the length cap".to_owned(),
        });
    }
    let document = xml::parse(bytes)?;
    if document.local_name() != expected_root {
        return Err(AlgebraError::Decode {
            message: format!("reply is not a <{expected_root}> document"),
        });
    }
    Ok(document)
}

fn app_from_element(element: &xml::Element) -> Option<RokuApp> {
    let id = element.attribute("id")?;
    if validate_app_id(id).is_err() {
        return None;
    }
    Some(RokuApp {
        id: id.to_owned(),
        name: clean_text(element.trimmed_text()),
        kind: clean_text(element.attribute("type").unwrap_or_default()),
        version: clean_optional(element.attribute("version")),
    })
}

fn clean_optional(raw: Option<&str>) -> Option<String> {
    let clean = clean_text(raw?);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_paths_are_the_documented_ones() {
        assert_eq!(device_info().path, "/query/device-info");
        assert_eq!(device_info().method, RokuMethod::Get);
        assert_eq!(apps().path, "/query/apps");
        assert_eq!(active_app().path, "/query/active-app");
        assert_eq!(media_player().path, "/query/media-player");
    }

    #[test]
    fn key_requests_use_the_documented_paths_and_methods() {
        assert_eq!(keypress(RokuKey::Home).path, "/keypress/Home");
        assert_eq!(keypress(RokuKey::Home).method, RokuMethod::Post);
        assert_eq!(key_down(RokuKey::Up).path, "/keydown/Up");
        assert_eq!(key_up(RokuKey::Up).path, "/keyup/Up");
        assert_eq!(keypress(RokuKey::VolumeMute).path, "/keypress/VolumeMute");
        assert_eq!(keypress(RokuKey::PowerOff).path, "/keypress/PowerOff");
    }

    #[test]
    fn every_key_word_round_trips_and_ignores_case() {
        for key in RokuKey::all() {
            assert_eq!(
                RokuKey::from_word(key.as_str()),
                Some(*key),
                "{}",
                key.as_str()
            );
            assert_eq!(
                RokuKey::from_word(&key.as_str().to_ascii_lowercase()),
                Some(*key),
                "{}",
                key.as_str()
            );
            assert_eq!(
                RokuKey::from_word(&format!(" {} ", key.as_str())),
                Some(*key)
            );
        }
        let long = "x".repeat(33);
        for word in ["", "   ", "Explode", "home2", long.as_str()] {
            assert_eq!(RokuKey::from_word(word), None, "{word:?}");
        }
    }

    #[test]
    fn launch_paths_carry_a_validated_app_and_content_id() {
        assert_eq!(launch("12", None).expect("call").path, "/launch/12");
        assert_eq!(
            launch("13535", Some("a b&c")).expect("call").path,
            "/launch/13535?contentID=a%20b%26c"
        );
        assert_eq!(
            launch("12", Some("a b")).expect("call").method,
            RokuMethod::Post
        );

        let long = "a".repeat(MAX_APP_ID_BYTES + 1);
        for bad in ["", ".", "..", "../etc", "a/b", "a b", "a\nb", long.as_str()] {
            assert!(launch(bad, None).is_err(), "{bad:?} must be refused");
        }
        assert!(launch("12", Some("")).is_err());
        assert!(launch("12", Some("a\nb")).is_err());
        let long_content = "a".repeat(MAX_CONTENT_ID_BYTES + 1);
        assert!(launch("12", Some(long_content.as_str())).is_err());
    }

    #[test]
    fn repeated_key_presses_are_capped() {
        assert_eq!(repeated_keypress(RokuKey::VolumeUp, 3).len(), 3);
        assert_eq!(
            repeated_keypress(RokuKey::VolumeUp, 255).len(),
            usize::from(MAX_KEY_REPEATS)
        );
        assert!(repeated_keypress(RokuKey::VolumeUp, 0).is_empty());
    }

    #[test]
    fn device_info_reads_power_mode_and_names() {
        let info = parse_device_info(
            br#"<device-info>
                 <friendly-name>Living Room</friendly-name>
                 <model-name>Example 4K</model-name>
                 <is-tv>true</is-tv>
                 <power-mode>PowerOn</power-mode>
               </device-info>"#,
        )
        .expect("parses");
        assert_eq!(info.power_mode, RokuPowerMode::On);
        assert_eq!(info.friendly_name.as_deref(), Some("Living Room"));
        assert_eq!(info.model_name.as_deref(), Some("Example 4K"));
        assert!(info.is_tv);

        let off = parse_device_info(
            br#"<device-info><power-mode>PowerOff</power-mode><is-tv>false</is-tv></device-info>"#,
        )
        .expect("parses");
        assert_eq!(off.power_mode, RokuPowerMode::Off);
        assert!(!off.is_tv);
        assert_eq!(off.friendly_name, None);

        let unknown =
            parse_device_info(br#"<device-info><power-mode>DisplayOff</power-mode></device-info>"#)
                .expect("parses");
        assert_eq!(unknown.power_mode, RokuPowerMode::Unknown);
        assert_eq!(RokuPowerMode::default(), RokuPowerMode::Unknown);
    }

    #[test]
    fn the_application_list_drops_entries_whose_id_is_not_safe() {
        let apps = parse_apps(
            br#"<apps>
                 <app id="12" type="appl" version="4.1">Example</app>
                 <app id="../etc" type="appl">Bad</app>
                 <app type="appl">No id</app>
                 <app id="13535" type="tv">Other</app>
               </apps>"#,
        )
        .expect("parses");
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].id, "12");
        assert_eq!(apps[0].name, "Example");
        assert_eq!(apps[0].kind, "appl");
        assert_eq!(apps[0].version.as_deref(), Some("4.1"));
        assert_eq!(apps[1].id, "13535");
        assert_eq!(apps[1].kind, "tv");
        assert_eq!(apps[1].version, None);
    }

    #[test]
    fn the_active_application_is_none_for_a_screensaver() {
        assert_eq!(
            parse_active_app(br#"<active-app><app id="12" type="appl">Example</app></active-app>"#)
                .expect("parses")
                .map(|app| app.id),
            Some("12".to_owned())
        );
        assert_eq!(
            parse_active_app(br#"<active-app><screensaver id="55"/></active-app>"#)
                .expect("parses"),
            None
        );
        assert_eq!(parse_active_app(b"<active-app/>").expect("parses"), None);
    }

    #[test]
    fn the_media_player_state_is_read_from_the_state_attribute() {
        let playing =
            parse_media_player(br#"<player state="play" position="1000" duration="60000"/>"#)
                .expect("parses");
        assert_eq!(playing.state, RokuPlayerState::Play);
        assert_eq!(playing.position.as_deref(), Some("1000"));
        assert_eq!(playing.duration.as_deref(), Some("60000"));

        assert_eq!(
            parse_media_player(br#"<player state="pause"/>"#)
                .expect("parses")
                .state,
            RokuPlayerState::Pause
        );
        assert_eq!(
            parse_media_player(br#"<player state="close"/>"#)
                .expect("parses")
                .state,
            RokuPlayerState::Close
        );
        let unknown = parse_media_player(b"<player/>").expect("parses");
        assert_eq!(unknown.state, RokuPlayerState::Unknown);
        assert_eq!(unknown.position, None);
    }

    #[test]
    fn a_reply_that_is_not_the_expected_document_is_refused() {
        assert!(parse_device_info(b"<apps/>").is_err());
        assert!(parse_apps(b"<device-info/>").is_err());
        assert!(parse_active_app(b"<apps/>").is_err());
        assert!(parse_media_player(b"<active-app/>").is_err());
        assert!(parse_device_info(b"not xml").is_err());
        let huge = vec![b' '; MAX_RESPONSE_BYTES + 1];
        assert!(parse_apps(&huge).is_err());
    }

    #[test]
    fn vendor_text_is_bounded_and_stripped() {
        // A character reference to a control character is dropped by the reader, so the name a
        // payload carries can never hold one.
        let apps = parse_apps(br#"<apps><app id="12" type="appl">Ex&#9;ample</app></apps>"#)
            .expect("parses");
        assert_eq!(apps[0].name, "Example");

        let long = "x".repeat(1000);
        let document = format!(r#"<apps><app id="12" type="appl">{long}</app></apps>"#);
        let parsed = parse_apps(document.as_bytes()).expect("parses");
        assert_eq!(parsed[0].name.chars().count(), 256);

        let bidi = parse_apps(br#"<apps><app id="12" type="appl">Ex&#x202e;ample</app></apps>"#)
            .expect("parses");
        assert_eq!(bidi[0].name, "Example", "a bidi override is stripped");
    }
}
