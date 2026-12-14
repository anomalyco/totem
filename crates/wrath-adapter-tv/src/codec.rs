//! The pure heart of the television adapter: keys, state, reduction and command planning.
//!
//! Everything in this module is a function from values to values. It holds no credential, opens no
//! socket, reads no clock, spawns nothing and takes no lock, so a recorded reply from any of the
//! four dialects replays to exactly the same deltas as a live one.
//!
//! # Three shapes of work
//!
//! - **Reduction.** [`TvCodec`] is a [`PureReducer`]: [`TvUpdate`] in, next [`TvCodecState`] plus
//!   [`ThingDelta`]s out. A poll reply, a WebSocket push and a command acknowledgement are all
//!   updates, so push and pull are indistinguishable downstream.
//! - **Planning.** [`plan_media_command`] and [`plan_tv_request`] turn a request into the ordered
//!   [`TvCall`]s that perform it. They never perform anything.
//! - **Reading.** [`updates_from_webos_response`], [`updates_from_bravia_result`] and the
//!   `updates_from_roku_*` functions turn protocol values into updates, so the shell never decides
//!   what a reply *means*.
//!
//! # Keys and identifiers
//!
//! A television identifier is one safe path segment; anything else never becomes a thing key, a
//! URL component or a command target. Televisions live at `tvs/<id>` and this adapter's own
//! status at `status`.
//!
//! A device input has both a *native* id — the string the dialect uses, `HDMI_1` or
//! `extInput:hdmi?port=1` — and a stable numeric [`TvSource::identifier`], because
//! `tv@1` and the HomeKit `Input Source` service both address an input by number. The number is
//! [`identifier_for`], a pure hash of the native id, so it is the same on every host and in every
//! replay.
//!
//! # What is honestly unknown
//!
//! The four dialects disagree about what a television will tell you. A Samsung Tizen remote
//! channel is write-only, so a Tizen television is *configured* rather than *observed*: its thing
//! publishes what the household named it and nothing else. A Roku device reports no volume at all,
//! so a Roku `media_player@1` fact carries no `volume`. The pure core never invents a field a
//! dialect did not report — see [`TvDialect::reports_power`] and its siblings.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_tv::codec::{self, TvCodec, TvCodecState, TvUpdate};
//! use wrath_adapter_tv::dialect::TvDialect;
//! use wrath_adapter_sdk::pure::PureReducer;
//!
//! let codec = TvCodec::new();
//! let mut state = TvCodecState::default();
//!
//! for update in [
//!     TvUpdate::Configured {
//!         id: "living-room".to_owned(),
//!         dialect: TvDialect::Roku,
//!         name: Some("Living Room".to_owned()),
//!         mac: None,
//!         secure: false,
//!     },
//!     TvUpdate::Power { id: "living-room".to_owned(), on: true },
//!     TvUpdate::Transport { id: "living-room".to_owned(), state: codec::playback_from_roku(
//!         wrath_adapter_tv::roku::RokuPlayerState::Play,
//!     )},
//! ] {
//!     let (next, _deltas) = codec.step(&state, update);
//!     state = next;
//! }
//!
//! let payload = codec::player_payload(&state.tvs["living-room"]);
//! assert_eq!(payload["state"], "playing");
//! assert!(payload.get("volume").is_none(), "a Roku device reports no volume");
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_media::schema::{sanitize_text, MediaCommand, MediaPlayerState, PlaybackState};
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};

use super::bravia::{self, BraviaInput};
use super::dialect::TvDialect;
use super::roku::{self, RokuApp, RokuDeviceInfo, RokuMediaPlayer, RokuPlayerState};
use super::schema::{MEDIA_PLAYER_SCHEMA_TAG, STATUS_SCHEMA_TAG, TV_SCHEMA_TAG};
use super::tizen::{self, TizenKey};
use super::vidaa;
use super::webos::{self, WebosInput};
use super::wol::MacAddress;

/// Key prefix every television thing lives under.
pub const TV_KEY_PREFIX: &str = "tvs";
/// Key of this adapter's own status thing.
pub const STATUS_KEY: &str = "status";

/// Longest television identifier accepted, in bytes.
pub const MAX_TV_ID_BYTES: usize = 64;
/// Most televisions this adapter will ever track.
pub const MAX_TVS: usize = 32;
/// Most inputs one television may report.
pub const MAX_SOURCES: usize = 64;
/// Most applications one television may report.
pub const MAX_APPS: usize = 128;
/// Most volume steps one request may take, in either direction.
pub const MAX_VOLUME_STEPS: i32 = 20;
/// Loudest volume a television accepts, as a percentage.
pub const MAX_VOLUME_PERCENT: u8 = 100;

/// The [`InputSourceType`](super::schema) words the HomeKit Bridge projects, in HAP order.
///
/// The order is the order of the `Input Source Type` characteristic's enumerated values, so a
/// Wrath consumer and a HomeKit controller read the same list.
pub const INPUT_SOURCE_TYPE_WORDS: &[&str] = &[
    "other",
    "home_screen",
    "tuner",
    "hdmi",
    "composite_video",
    "s_video",
    "component_video",
    "dvi",
    "airplay",
    "usb",
    "application",
];

/// The `Input Device Type` words the HomeKit Bridge projects.
pub const INPUT_DEVICE_TYPE_WORDS: &[&str] = &[
    "other",
    "tv",
    "recording",
    "tuner",
    "playback",
    "audio_system",
    "none",
];

/// What kind of signal one input carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum InputSourceType {
    /// Nothing this adapter could name.
    #[default]
    Other,
    /// The device's own home screen.
    HomeScreen,
    /// A broadcast tuner.
    Tuner,
    /// HDMI.
    Hdmi,
    /// Composite video, including SCART and AV.
    CompositeVideo,
    /// S-Video.
    SVideo,
    /// Component video.
    ComponentVideo,
    /// DVI.
    Dvi,
    /// AirPlay.
    Airplay,
    /// USB.
    Usb,
    /// An application rather than a physical input.
    Application,
}

impl InputSourceType {
    /// The word `tv@1` and the HomeKit Bridge use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::HomeScreen => "home_screen",
            Self::Tuner => "tuner",
            Self::Hdmi => "hdmi",
            Self::CompositeVideo => "composite_video",
            Self::SVideo => "s_video",
            Self::ComponentVideo => "component_video",
            Self::Dvi => "dvi",
            Self::Airplay => "airplay",
            Self::Usb => "usb",
            Self::Application => "application",
        }
    }

    /// Every word this vocabulary uses, in the order the Bridge projects them.
    #[must_use]
    pub const fn all_words() -> &'static [&'static str] {
        INPUT_SOURCE_TYPE_WORDS
    }

    /// Maps a dialect's own spelling onto this vocabulary.
    ///
    /// The word is split on every non-alphanumeric byte and matched token by token, so `HDMI_1`,
    /// `extInput:hdmi?port=2` and `hdmi` all mean HDMI while a name that merely *contains* `av`
    /// does not become composite video. The match is on a bounded, lower-cased copy, so a hostile
    /// id cannot make this function allocate without limit.
    #[must_use]
    pub fn from_word(word: &str) -> Self {
        if word.is_empty() || word.len() > 64 {
            return Self::Other;
        }
        let lower = word.trim().to_ascii_lowercase();
        let tokens: Vec<&str> = lower
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .filter(|token| !token.is_empty())
            .collect();
        let has = |needle: &str| tokens.contains(&needle);

        if has("hdmi") {
            return Self::Hdmi;
        }
        if has("component") {
            return Self::ComponentVideo;
        }
        if has("composite") || has("scart") || has("av") {
            return Self::CompositeVideo;
        }
        if has("svideo") || (has("s") && has("video")) {
            return Self::SVideo;
        }
        if has("dvi") {
            return Self::Dvi;
        }
        if has("usb") {
            return Self::Usb;
        }
        if has("airplay") {
            return Self::Airplay;
        }
        if has("tuner") || has("tv") || has("livetv") || has("antenna") {
            return Self::Tuner;
        }
        if has("home") || has("homescreen") || has("launcher") {
            return Self::HomeScreen;
        }
        if has("app") || has("application") || has("appl") {
            return Self::Application;
        }
        Self::Other
    }
}

/// What kind of device one input comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum InputDeviceType {
    /// Nothing this adapter could name.
    #[default]
    Other,
    /// A television.
    Tv,
    /// A recorder.
    Recording,
    /// A tuner.
    Tuner,
    /// A playback device.
    Playback,
    /// An audio system.
    AudioSystem,
    /// No device.
    None,
}

impl InputDeviceType {
    /// The word `tv@1` and the HomeKit Bridge use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::Tv => "tv",
            Self::Recording => "recording",
            Self::Tuner => "tuner",
            Self::Playback => "playback",
            Self::AudioSystem => "audio_system",
            Self::None => "none",
        }
    }

    /// Maps a dialect's own spelling onto this vocabulary.
    #[must_use]
    pub fn from_word(word: &str) -> Self {
        if word.is_empty() || word.len() > 32 {
            return Self::Other;
        }
        match word.trim().to_ascii_lowercase().as_str() {
            "tv" | "television" => Self::Tv,
            "recording" | "recorder" | "dvr" => Self::Recording,
            "tuner" => Self::Tuner,
            "playback" | "player" | "appl" | "app" => Self::Playback,
            "audio_system" | "audio" | "soundbar" => Self::AudioSystem,
            "none" => Self::None,
            _ => Self::Other,
        }
    }
}

/// One input or application a television offers.
///
/// `native_id` is the string the dialect uses; `identifier` is the stable number `tv@1` and the
/// HomeKit `Input Source` service address an input by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvSource {
    /// The stable numeric identifier, from [`identifier_for`].
    pub identifier: u32,
    /// The id the dialect itself uses.
    pub native_id: String,
    /// The name the household sees, bounded and stripped of control characters.
    pub name: String,
    /// What kind of signal this input carries.
    pub source_type: InputSourceType,
    /// What kind of device it comes from.
    pub device_type: InputDeviceType,
    /// Whether the television considers the input usable.
    pub configured: bool,
}

/// One application a television offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvApp {
    /// The id the dialect uses to launch it.
    pub id: String,
    /// The name the household sees.
    pub name: String,
}

/// One remote key, in the numbering the HomeKit `Remote Key` characteristic uses.
///
/// The Bridge writes a number in `0..=16`; the values are the ones HAP defines for the
/// `Television` service. A number outside that range is refused rather than mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteKey {
    /// Rewind.
    Rewind,
    /// Fast-forward.
    FastForward,
    /// Next track.
    NextTrack,
    /// Previous track.
    PreviousTrack,
    /// Arrow up.
    ArrowUp,
    /// Arrow down.
    ArrowDown,
    /// Arrow left.
    ArrowLeft,
    /// Arrow right.
    ArrowRight,
    /// Select.
    Select,
    /// Back.
    Back,
    /// Exit.
    Exit,
    /// Play or pause.
    PlayPause,
    /// Information.
    Information,
    /// Home.
    Home,
    /// Menu.
    Menu,
    /// Volume up.
    VolumeUp,
    /// Volume down.
    VolumeDown,
}

impl RemoteKey {
    /// Every key, in HomeKit order.
    #[must_use]
    pub const fn all() -> &'static [RemoteKey] {
        &[
            Self::Rewind,
            Self::FastForward,
            Self::NextTrack,
            Self::PreviousTrack,
            Self::ArrowUp,
            Self::ArrowDown,
            Self::ArrowLeft,
            Self::ArrowRight,
            Self::Select,
            Self::Back,
            Self::Exit,
            Self::PlayPause,
            Self::Information,
            Self::Home,
            Self::Menu,
            Self::VolumeUp,
            Self::VolumeDown,
        ]
    }

    /// The HomeKit number for this key.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Rewind => 0,
            Self::FastForward => 1,
            Self::NextTrack => 2,
            Self::PreviousTrack => 3,
            Self::ArrowUp => 4,
            Self::ArrowDown => 5,
            Self::ArrowLeft => 6,
            Self::ArrowRight => 7,
            Self::Select => 8,
            Self::Back => 9,
            Self::Exit => 10,
            Self::PlayPause => 11,
            Self::Information => 12,
            Self::Home => 13,
            Self::Menu => 14,
            Self::VolumeUp => 15,
            Self::VolumeDown => 16,
        }
    }

    /// The word a flow would write instead of the number.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rewind => "rewind",
            Self::FastForward => "fast_forward",
            Self::NextTrack => "next_track",
            Self::PreviousTrack => "previous_track",
            Self::ArrowUp => "arrow_up",
            Self::ArrowDown => "arrow_down",
            Self::ArrowLeft => "arrow_left",
            Self::ArrowRight => "arrow_right",
            Self::Select => "select",
            Self::Back => "back",
            Self::Exit => "exit",
            Self::PlayPause => "play_pause",
            Self::Information => "information",
            Self::Home => "home",
            Self::Menu => "menu",
            Self::VolumeUp => "volume_up",
            Self::VolumeDown => "volume_down",
        }
    }

    /// Maps a HomeKit number onto a key.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::all().iter().copied().find(|key| key.code() == code)
    }

    /// Maps a word onto a key, ignoring case and surrounding whitespace.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        if word.is_empty() || word.len() > 32 {
            return None;
        }
        let lower = word.trim().to_ascii_lowercase();
        Self::all()
            .iter()
            .copied()
            .find(|key| key.as_str() == lower)
    }
}

/// A `remote_key` value as it arrives on the wire: a HomeKit number or a word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RemoteKeyValue {
    /// The HomeKit `Remote Key` number.
    Code(u8),
    /// A key word.
    Word(String),
}

impl RemoteKeyValue {
    /// The key this value names.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the number is outside `0..=16` or the word names
    /// no key.
    pub fn key(&self) -> Result<RemoteKey, AlgebraError> {
        match self {
            Self::Code(code) => RemoteKey::from_code(*code).ok_or_else(|| {
                unsupported("remote key must be a HomeKit Remote Key value between 0 and 16")
            }),
            Self::Word(word) => RemoteKey::from_word(word)
                .ok_or_else(|| unsupported("remote key word does not name a remote key")),
        }
    }
}

/// The `tv.request@1` wire shape.
///
/// Every field is optional because a request names exactly one intent; [`TvRequest::validated`]
/// refuses a payload that names none or more than one.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TvRequest {
    /// An explicit verb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// HomeKit `Active`: `true` powers on, `false` powers off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Alias of `active`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// HomeKit `Active Identifier`: the input to select.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_identifier: Option<u32>,
    /// HomeKit `Brightness` on a `Television`, read here as the output volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
    /// HomeKit `Remote Key`, as a number or a word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_key: Option<RemoteKeyValue>,
    /// An input name, native id or numeric identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    /// An application id or name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// An on-screen message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// How many volume steps to take; negative lowers the volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<i32>,
    /// The four-digit code a television shows while pairing; only `pair` accepts this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl TvRequest {
    /// The names of the fields this payload carries, in a stable order.
    fn present_fields(&self) -> Vec<&'static str> {
        let mut present: Vec<&'static str> = Vec::new();
        if self.active.is_some() {
            present.push("active");
        }
        if self.on.is_some() {
            present.push("on");
        }
        if self.active_identifier.is_some() {
            present.push("active_identifier");
        }
        if self.level.is_some() {
            present.push("level");
        }
        if self.remote_key.is_some() {
            present.push("remote_key");
        }
        if self.input.is_some() {
            present.push("input");
        }
        if self.app.is_some() {
            present.push("app");
        }
        if self.message.is_some() {
            present.push("message");
        }
        if self.steps.is_some() {
            present.push("steps");
        }
        if self.code.is_some() {
            present.push("code");
        }
        present
    }
}

/// One validated intent: the single thing a request asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum TvIntent {
    /// Power the television on or off.
    Power {
        /// Whether the television should be on.
        on: bool,
    },
    /// Switch to an input.
    SelectInput {
        /// The input's name, native id or numeric identifier.
        input: String,
    },
    /// Launch an application.
    LaunchApp {
        /// The application's id or name.
        app: String,
    },
    /// Press one remote key.
    RemoteKey {
        /// Which key.
        key: RemoteKey,
    },
    /// Take a number of relative volume steps.
    VolumeStep {
        /// How many steps; negative lowers the volume.
        steps: i32,
    },
    /// Set an absolute volume.
    SetVolume {
        /// The requested level, `0.0..=1.0`.
        fraction: f64,
    },
    /// Mute or unmute.
    Mute {
        /// Whether output should be muted.
        muted: bool,
    },
    /// Show an on-screen message.
    Toast {
        /// The message, already bounded and printable.
        message: String,
    },
    /// Pair with a television that shows a code: ask for the code, or answer it.
    Pair {
        /// The four digits on the screen; `None` asks the television to show them.
        code: Option<String>,
    },
}

impl TvRequest {
    /// Reduces the wire shape to the one intent it names.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the payload names no intent, names more than one,
    /// names an action this adapter does not speak, omits the parameter its action needs, or
    /// carries a parameter outside its documented range.
    pub fn validated(&self) -> Result<TvIntent, AlgebraError> {
        let present = self.present_fields();

        if let Some(action) = self.action.as_deref() {
            if action.len() > 32 {
                return Err(unsupported(
                    "tv action word is longer than any known action",
                ));
            }
            // An explicit action may carry only the parameter it documents. A payload that mixes an
            // action with a field the action does not take is ambiguous, and an ambiguous request
            // must never actuate a television.
            let allowed: &[&str] = match action {
                "power_on" | "power_off" | "mute" | "unmute" => &[],
                "select_input" => &["input"],
                "launch_app" => &["app"],
                "remote_key" => &["remote_key"],
                "volume_step" => &["steps"],
                "set_volume" => &["level"],
                "toast" => &["message"],
                "pair" => &["code"],
                _ => return Err(unsupported("unknown tv action")),
            };
            if let Some(extra) = present.iter().find(|name| !allowed.contains(name)) {
                return Err(unsupported(format!(
                    "tv action '{action}' does not accept a {extra} parameter"
                )));
            }
            return match action {
                "power_on" => Ok(TvIntent::Power { on: true }),
                "power_off" => Ok(TvIntent::Power { on: false }),
                "mute" => Ok(TvIntent::Mute { muted: true }),
                "unmute" => Ok(TvIntent::Mute { muted: false }),
                "select_input" => Ok(TvIntent::SelectInput {
                    input: required_text(self.input.as_deref(), "select_input", "input")?,
                }),
                "launch_app" => Ok(TvIntent::LaunchApp {
                    app: required_text(self.app.as_deref(), "launch_app", "app")?,
                }),
                "remote_key" => Ok(TvIntent::RemoteKey {
                    key: self
                        .remote_key
                        .as_ref()
                        .ok_or_else(|| unsupported("action 'remote_key' requires a remote_key"))?
                        .key()?,
                }),
                "volume_step" => Ok(TvIntent::VolumeStep {
                    steps: self
                        .steps
                        .ok_or_else(|| unsupported("action 'volume_step' requires steps"))?,
                }),
                "set_volume" => Ok(TvIntent::SetVolume {
                    fraction: self
                        .level
                        .ok_or_else(|| unsupported("action 'set_volume' requires a level"))?,
                }),
                "pair" => {
                    let code = self.code.as_deref().map(str::trim);
                    if code.is_some_and(|code| {
                        code.len() != 4 || !code.bytes().all(|byte| byte.is_ascii_digit())
                    }) {
                        return Err(unsupported(
                            "action 'pair' takes the four digits shown on the television as its code",
                        ));
                    }
                    Ok(TvIntent::Pair {
                        code: code.map(str::to_owned),
                    })
                }
                _ => Ok(TvIntent::Toast {
                    message: required_text(self.message.as_deref(), "toast", "message")?,
                }),
            };
        }
        if self.code.is_some() {
            return Err(unsupported("a code is only accepted by the pair action"));
        }

        let mut intents: Vec<TvIntent> = Vec::new();
        if let Some(on) = self.active.or(self.on) {
            intents.push(TvIntent::Power { on });
        }
        if let Some(identifier) = self.active_identifier {
            intents.push(TvIntent::SelectInput {
                input: identifier.to_string(),
            });
        }
        if let Some(level) = self.level {
            intents.push(TvIntent::SetVolume { fraction: level });
        }
        if let Some(key) = self.remote_key.as_ref() {
            intents.push(TvIntent::RemoteKey { key: key.key()? });
        }
        if let Some(input) = self.input.as_deref() {
            intents.push(TvIntent::SelectInput {
                input: required_text(Some(input), "select_input", "input")?,
            });
        }
        if let Some(app) = self.app.as_deref() {
            intents.push(TvIntent::LaunchApp {
                app: required_text(Some(app), "launch_app", "app")?,
            });
        }
        if let Some(message) = self.message.as_deref() {
            intents.push(TvIntent::Toast {
                message: required_text(Some(message), "toast", "message")?,
            });
        }
        if let Some(steps) = self.steps {
            intents.push(TvIntent::VolumeStep { steps });
        }

        match intents.len() {
            0 => Err(unsupported("a tv request must name exactly one intent")),
            1 => Ok(intents.remove(0)),
            _ => Err(unsupported("a tv request must name exactly one intent")),
        }
    }
}

/// The HTTP method one planned call uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireMethod {
    /// A query.
    Get,
    /// An action.
    Post,
}

/// One planned call, as a value the shell performs.
///
/// A [`TvCall::WebSocket`] carries the channel path and a query *without* any pairing token, and
/// a [`TvCall::Http`] carries its headers *without* the Sony pre-shared key: the shell adds both
/// from the vault, so no pure value and no bus fact can ever carry credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TvCall {
    /// One HTTP request against a validated local host.
    Http {
        /// The method.
        method: WireMethod,
        /// The path, including any query string.
        path: String,
        /// The request body, when there is one.
        body: Option<String>,
        /// Headers, never including a credential.
        headers: Vec<(String, String)>,
        /// An opaque label the shell hands back with the reply.
        ///
        /// It names *what was asked* — a Bravia method, a Roku query path, a `ssap://` URI — so the
        /// shell can route the reply to the pure reader that knows what it means, without the shell
        /// itself knowing.
        label: String,
    },
    /// One frame on the dialect's WebSocket channel.
    WebSocket {
        /// The channel path.
        path: String,
        /// The query string, without a pairing token.
        query: String,
        /// The frame to send.
        frame: String,
        /// Whether the shell should wait for a reply correlated with this frame.
        expect_reply: bool,
        /// An opaque label the shell hands back with the reply, as for [`TvCall::Http`].
        label: String,
    },
    /// One publish on a Vidaa television's MQTT broker.
    Mqtt {
        /// The topic.
        topic: String,
        /// The payload, exactly as published.
        payload: String,
    },
    /// One Wake-on-LAN magic packet.
    WakeOnLan {
        /// The target hardware address.
        mac: MacAddress,
    },
}

/// What one television's pure state holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvState {
    /// Which protocol family this television speaks.
    pub dialect: TvDialect,
    /// Whether the WebSocket channel is TLS-protected.
    pub secure: bool,
    /// The name the household gave the television.
    pub name: Option<String>,
    /// The hardware address a magic packet is sent to, when one is configured.
    pub mac: Option<MacAddress>,
    /// Whether the television is on, when the dialect reported it.
    pub power: Option<bool>,
    /// The volume as a percentage, when the dialect reported it.
    pub volume: Option<u8>,
    /// Whether output is muted, when the dialect reported it.
    pub muted: Option<bool>,
    /// The normalized transport state.
    pub transport: PlaybackState,
    /// The application in the foreground, when the dialect reported one.
    pub app: Option<String>,
    /// The applications the television offers.
    pub apps: Vec<TvApp>,
    /// The inputs the television offers.
    pub sources: Vec<TvSource>,
    /// The active input's numeric identifier, when it is known.
    pub active_source: Option<u32>,
    /// Whether the dialect has answered at least one query.
    pub observed: bool,
    /// Whether the pairing handshake has completed.
    pub paired: bool,
    /// The stable MQTT client identifier a Vidaa television's topics use.
    pub client_id: Option<String>,
}

impl TvState {
    /// A television that speaks `dialect` and has told us nothing yet.
    #[must_use]
    pub fn new(dialect: TvDialect) -> Self {
        Self {
            dialect,
            secure: false,
            name: None,
            mac: None,
            power: None,
            volume: None,
            muted: None,
            transport: PlaybackState::Idle,
            app: None,
            apps: Vec::new(),
            sources: Vec::new(),
            active_source: None,
            observed: false,
            paired: false,
            client_id: None,
        }
    }

    /// The active input, when it is known and still offered.
    #[must_use]
    pub fn active(&self) -> Option<&TvSource> {
        let identifier = self.active_source?;
        self.sources
            .iter()
            .find(|source| source.identifier == identifier)
    }

    /// The volume as the normalized `0.0..=1.0` fraction, when one was reported.
    #[must_use]
    pub fn volume_fraction(&self) -> Option<f64> {
        self.volume.map(|percent| f64::from(percent) / 100.0)
    }
}

/// Everything the reducer remembers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TvCodecState {
    /// Televisions by identifier.
    pub tvs: BTreeMap<String, TvState>,
    /// The last payload published per `key#schema`, so an unchanged state publishes nothing.
    pub emitted: BTreeMap<String, Value>,
    /// Magic packets sent since the adapter began.
    pub wake_packets_sent: u64,
    /// Poll failures since the last success.
    pub consecutive_failures: u64,
    /// Whether the most recent poll succeeded, when one has happened.
    pub last_poll_ok: Option<bool>,
    /// How many updates have been folded in.
    pub steps: u64,
}

/// One thing that happened, as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TvUpdate {
    /// A television was configured. This is the update that creates its state.
    Configured {
        /// Television identifier.
        id: String,
        /// Which protocol family it speaks.
        dialect: TvDialect,
        /// The name the household gave it.
        name: Option<String>,
        /// The hardware address a magic packet is sent to.
        mac: Option<MacAddress>,
        /// Whether the WebSocket channel is TLS-protected.
        secure: bool,
    },
    /// The television reported its power state.
    Power {
        /// Television identifier.
        id: String,
        /// Whether it is on.
        on: bool,
    },
    /// The television reported its volume.
    Volume {
        /// Television identifier.
        id: String,
        /// The volume as a percentage.
        percent: u8,
    },
    /// The television reported its mute state.
    Mute {
        /// Television identifier.
        id: String,
        /// Whether output is muted.
        muted: bool,
    },
    /// The television reported a media transport state.
    Transport {
        /// Television identifier.
        id: String,
        /// The normalized state.
        state: PlaybackState,
    },
    /// The television reported the application in the foreground.
    App {
        /// Television identifier.
        id: String,
        /// The application name, or `None` when nothing is in the foreground.
        app: Option<String>,
    },
    /// The television reported the applications it offers.
    Apps {
        /// Television identifier.
        id: String,
        /// The applications.
        apps: Vec<TvApp>,
    },
    /// The television reported its name.
    Name {
        /// Television identifier.
        id: String,
        /// The name.
        name: String,
    },
    /// The television reported the inputs it offers.
    Sources {
        /// Television identifier.
        id: String,
        /// The inputs.
        sources: Vec<TvSource>,
    },
    /// The active input changed.
    ActiveSource {
        /// Television identifier.
        id: String,
        /// The active input's numeric identifier, or `None` when nothing is selected.
        identifier: Option<u32>,
    },
    /// The pairing handshake completed, or stopped being valid.
    Paired {
        /// Television identifier.
        id: String,
        /// Whether the television is paired.
        paired: bool,
    },
    /// A magic packet was sent to this television.
    WakeSent {
        /// Television identifier.
        id: String,
    },
    /// A poll round succeeded.
    PollSucceeded,
    /// A poll round failed.
    PollFailed {
        /// The television that failed, when the failure was specific.
        id: Option<String>,
    },
}

/// The pure reducer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TvCodec;

impl TvCodec {
    /// Creates the codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl PureReducer for TvCodec {
    type State = TvCodecState;
    type Input = TvUpdate;
    type Output = ThingDelta;

    fn step(&self, state: &TvCodecState, update: TvUpdate) -> (TvCodecState, Vec<ThingDelta>) {
        let mut next = state.clone();
        next.steps = next.steps.saturating_add(1);

        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut status_changed = false;

        match update {
            TvUpdate::Configured {
                id,
                dialect,
                name,
                mac,
                secure,
            } => {
                if let Some(entry) = ensure_tv(&mut next, &id, dialect) {
                    entry.secure = secure;
                    entry.mac = mac;
                    entry.client_id = (dialect == TvDialect::Vidaa)
                        .then(|| vidaa::client_id(&id));
                    if let Some(name) = name {
                        entry.name = sanitize_text(Some(name.as_str()));
                    }
                }
                touched.insert(id);
            }
            TvUpdate::Power { id, on } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.power = Some(on);
                    entry.observed = true;
                    entry.transport = if on {
                        PlaybackState::Idle
                    } else {
                        PlaybackState::Off
                    };
                }
                touched.insert(id);
            }
            TvUpdate::Volume { id, percent } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.volume = Some(percent.min(MAX_VOLUME_PERCENT));
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::Mute { id, muted } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.muted = Some(muted);
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::Transport {
                id,
                state: playback,
            } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.transport = playback;
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::App { id, app } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.app = sanitize_text(app.as_deref());
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::Apps { id, apps } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.apps = apps.into_iter().take(MAX_APPS).collect();
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::Name { id, name } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.name = sanitize_text(Some(name.as_str()));
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::Sources { id, sources } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.sources = sources.into_iter().take(MAX_SOURCES).collect();
                    entry.observed = true;
                }
                touched.insert(id);
            }
            TvUpdate::ActiveSource { id, identifier } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.active_source = identifier;
                }
                touched.insert(id);
            }
            TvUpdate::Paired { id, paired } => {
                if let Some(entry) = ensure_known(&mut next, &id) {
                    entry.paired = paired;
                }
                touched.insert(id);
                status_changed = true;
            }
            TvUpdate::WakeSent { id } => {
                next.wake_packets_sent = next.wake_packets_sent.saturating_add(1);
                touched.insert(id);
                status_changed = true;
            }
            TvUpdate::PollSucceeded => {
                next.consecutive_failures = 0;
                next.last_poll_ok = Some(true);
                status_changed = true;
            }
            TvUpdate::PollFailed { id } => {
                next.consecutive_failures = next.consecutive_failures.saturating_add(1);
                next.last_poll_ok = Some(false);
                status_changed = true;
                if let Some(id) = id {
                    touched.insert(id);
                }
            }
        }

        let mut deltas: Vec<ThingDelta> = Vec::new();
        let mut published = false;
        for id in &touched {
            let Ok(key) = tv_key(id) else {
                continue;
            };
            let Some(entry) = next.tvs.get(id) else {
                continue;
            };
            // Both payloads are computed before the state is borrowed mutably again.
            let player = player_payload(entry);
            let television = tv_payload(entry);
            published = true;
            push_upsert(
                &mut next,
                &mut deltas,
                key.clone(),
                MEDIA_PLAYER_SCHEMA_TAG,
                player,
            );
            push_upsert(&mut next, &mut deltas, key, TV_SCHEMA_TAG, television);
        }

        // The adapter's own status is published on every poll outcome and on every change to a
        // counter it carries, so a spent budget or a failing endpoint is a fact rather than silence.
        // An update naming a television this adapter does not own publishes nothing at all: an
        // identifier that is not one safe segment must never move a counter.
        if status_changed || published {
            let status = status_payload(&next);
            push_upsert(
                &mut next,
                &mut deltas,
                status_key(),
                STATUS_SCHEMA_TAG,
                status,
            );
        }

        (next, deltas)
    }
}

/// Validates a television identifier: one safe path segment.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is empty, over [`MAX_TV_ID_BYTES`], or carries
/// a byte outside ASCII alphanumerics, `_`, `-` and `.`.
pub fn validate_tv_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_key(id, "television id must not be empty"));
    }
    if id.len() > MAX_TV_ID_BYTES {
        return Err(invalid_key(id, "television id is over the length cap"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(invalid_key(
            id,
            "television id may only contain ASCII alphanumerics, '_', '-' and '.'",
        ));
    }
    Ok(())
}

/// The thing key of one television.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is not one safe segment.
pub fn tv_key(id: &str) -> Result<ThingKey, AlgebraError> {
    validate_tv_id(id)?;
    ThingKey::new(format!("{TV_KEY_PREFIX}/{id}"))
}

/// The television identifier a key names, when it names one.
#[must_use]
pub fn tv_id_of(key: &ThingKey) -> Option<&str> {
    let segments = key.segments();
    match segments.as_slice() {
        [prefix, id] if *prefix == TV_KEY_PREFIX => Some(id),
        _ => None,
    }
}

/// Every television identifier in the state, in key order.
#[must_use]
pub fn tv_ids(state: &TvCodecState) -> Vec<String> {
    state.tvs.keys().cloned().collect()
}

/// The thing key of this adapter's own status thing.
#[must_use]
pub fn status_key() -> ThingKey {
    ThingKey::new(STATUS_KEY).expect("static status key is valid")
}

/// A stable numeric identifier for one input's native id.
///
/// It is an FNV-1a hash, so it is the same on every host, in every process and in every replay —
/// which is what makes `tv@1`'s `active_identifier` meaningful to a HomeKit controller. It is
/// **not** collision-free; a television that offers two inputs whose native ids hash to the same
/// number is a television whose list this adapter cannot address, and the reducer keeps the first.
#[must_use]
pub fn identifier_for(native_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in native_id.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Maps a Roku transport state onto the normalized vocabulary.
#[must_use]
pub fn playback_from_roku(state: RokuPlayerState) -> PlaybackState {
    match state {
        RokuPlayerState::Play | RokuPlayerState::Buffer => PlaybackState::Playing,
        RokuPlayerState::Pause => PlaybackState::Paused,
        RokuPlayerState::Close | RokuPlayerState::Unknown => PlaybackState::Idle,
        RokuPlayerState::Error => PlaybackState::Idle,
    }
}

/// Converts a normalized volume fraction into a percentage.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the fraction is not a finite number inside
/// `0.0..=1.0`. It is rejected rather than clamped: an ambiguous request must never actuate a
/// television at a level nobody asked for.
pub fn fraction_to_percent(fraction: f64) -> Result<u8, AlgebraError> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return Err(unsupported(
            "volume must be a finite number within 0.0..=1.0",
        ));
    }
    Ok((fraction * 100.0).round().clamp(0.0, 100.0) as u8)
}

/// Converts a volume percentage into the normalized `0.0..=1.0` fraction.
#[must_use]
pub fn percent_to_fraction(percent: u8) -> f64 {
    f64::from(percent.min(MAX_VOLUME_PERCENT)) / 100.0
}

/// The `media_player@1` payload of one television.
///
/// It is built from [`MediaPlayerState`], so it can never violate the shared descriptor: a field
/// the dialect did not report is `None` and is omitted rather than invented.
#[must_use]
pub fn player_payload(tv: &TvState) -> Value {
    let source = tv.active().map(|source| source.name.clone());
    MediaPlayerState {
        state: tv.transport,
        volume: tv.volume_fraction(),
        muted: tv.muted.unwrap_or(false),
        title: None,
        artist: None,
        app: tv.app.clone(),
        source,
    }
    .normalized()
    .to_value()
    .unwrap_or_else(|_| json!({ "state": tv.transport.as_str(), "muted": false }))
}

/// The `tv@1` payload of one television.
///
/// The flat `identifier`, `input_name`, `input_source_type`, `input_device_type` and
/// `is_configured` fields describe the *active* input, which is what the HomeKit Bridge reads to
/// build one `Input Source` (`D9`) service. The `inputs` array carries the whole list for a flow
/// or a UI. Nothing here is required by the descriptor, so a field the dialect did not report is
/// simply absent.
#[must_use]
pub fn tv_payload(tv: &TvState) -> Value {
    let mut payload = json!({
        "dialect": tv.dialect.as_str(),
        "observed": tv.observed,
        "paired": tv.paired,
        "wake_capable": tv.mac.is_some(),
        "inputs": tv
            .sources
            .iter()
            .map(source_payload)
            .collect::<Vec<Value>>(),
    });
    if let Some(on) = tv.power {
        payload["on"] = json!(on);
    }
    if let Some(identifier) = tv.active_source {
        payload["active_identifier"] = json!(identifier);
    }
    if let Some(name) = tv.name.as_deref() {
        payload["configured_name"] = json!(name);
    }
    if let Some(volume) = tv.volume_fraction() {
        payload["level"] = json!(volume);
    }
    if let Some(active) = tv.active() {
        payload["identifier"] = json!(active.identifier);
        payload["input_name"] = json!(active.name);
        payload["input_source_type"] = json!(active.source_type.as_str());
        payload["input_device_type"] = json!(active.device_type.as_str());
        payload["is_configured"] = json!(active.configured);
    }
    payload
}

/// One entry of the `inputs` array.
#[must_use]
pub fn source_payload(source: &TvSource) -> Value {
    json!({
        "identifier": source.identifier,
        "input_id": source.native_id,
        "input_name": source.name,
        "input_source_type": source.source_type.as_str(),
        "input_device_type": source.device_type.as_str(),
        "is_configured": source.configured,
    })
}

/// The `tv.status@1` payload: counts and booleans the codec computed for itself.
#[must_use]
pub fn status_payload(state: &TvCodecState) -> Value {
    json!({
        "tvs": state.tvs.len(),
        "observed_tvs": state.tvs.values().filter(|tv| tv.observed).count(),
        "paired_tvs": state.tvs.values().filter(|tv| tv.paired).count(),
        "inputs_known": state.tvs.values().map(|tv| tv.sources.len()).sum::<usize>(),
        "wake_packets_sent": state.wake_packets_sent,
        "consecutive_failures": state.consecutive_failures,
        "last_poll_ok": state.last_poll_ok,
        "degraded": state.consecutive_failures > 0,
    })
}

/// The schemas one television thing advertises, in a stable order.
#[must_use]
pub fn tv_schemas() -> Vec<SchemaTag> {
    vec![tag(MEDIA_PLAYER_SCHEMA_TAG), tag(TV_SCHEMA_TAG)]
}

/// The queries that snapshot what one television is doing.
///
/// A dialect that reports nothing — a Samsung Tizen remote channel is write-only — plans no
/// queries at all, which is how the shell knows not to poll it.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when a query this dialect needs cannot be expressed,
/// which cannot happen for the constant inputs used here; the fallible signature exists so no
/// production path in this crate can panic.
pub fn snapshot_calls(dialect: TvDialect, id: &str) -> Result<Vec<TvCall>, AlgebraError> {
    Ok(match dialect {
        TvDialect::Webos => vec![
            ws_call(webos::URI_VOLUME, webos::get_volume_frame("1")?, true),
            ws_call(
                webos::URI_FOREGROUND_APP,
                webos::request_frame("2", webos::URI_FOREGROUND_APP, None)?,
                true,
            ),
            ws_call(
                webos::URI_INPUT_LIST,
                webos::request_frame("3", webos::URI_INPUT_LIST, None)?,
                true,
            ),
            ws_call(
                webos::URI_GET_APPS,
                webos::request_frame("4", webos::URI_GET_APPS, None)?,
                true,
            ),
        ],
        // The remote channel is write-only, so the device description is the one thing a Tizen
        // television answers: it says the television is there, and on newer models whether it
        // is on.
        TvDialect::Tizen => vec![TvCall::Http {
            method: WireMethod::Get,
            path: tizen::DEVICE_INFO_PATH.to_owned(),
            body: None,
            headers: Vec::new(),
            label: tizen::DEVICE_INFO_PATH.to_owned(),
        }],
        TvDialect::Bravia => vec![
            http_call(bravia::get_power_status(1)),
            http_call(bravia::get_volume_information(2)),
            http_call(bravia::get_content_list(3, bravia::EXT_INPUT_HDMI)?),
            http_call(bravia::get_system_information(4)),
        ],
        TvDialect::Roku => vec![
            roku_call(roku::device_info()),
            roku_call(roku::active_app()),
            roku_call(roku::apps()),
            roku_call(roku::media_player()),
        ],
        // A Vidaa television is pushed to as soon as the session exists; these four publishes
        // are the questions its broker answers on the feedback topics.
        TvDialect::Vidaa => vidaa::snapshot_publishes(&vidaa::client_id(id))
            .into_iter()
            .map(vidaa_call)
            .collect(),
    })
}

/// Turns one webOS reply into the updates it means.
///
/// `uri` is the URI the reply answers. An unrecognised URI yields nothing rather than an error: a
/// subscription this adapter did not ask for is not a reason to drop the rest of a poll.
#[must_use]
pub fn updates_from_webos_response(id: &str, uri: &str, payload: &Value) -> Vec<TvUpdate> {
    let mut updates = Vec::new();
    match uri {
        webos::URI_VOLUME => {
            if let Some(volume) = webos::volume_from_payload(payload) {
                updates.push(TvUpdate::Volume {
                    id: id.to_owned(),
                    percent: volume.level,
                });
            }
            if let Some(muted) = webos::muted_from_payload(payload) {
                updates.push(TvUpdate::Mute {
                    id: id.to_owned(),
                    muted,
                });
            }
        }
        webos::URI_FOREGROUND_APP => {
            let app = webos::foreground_app_from_payload(payload);
            updates.push(TvUpdate::App {
                id: id.to_owned(),
                app: app.map(|app| {
                    if app.title.is_empty() {
                        app.id
                    } else {
                        app.title
                    }
                }),
            });
        }
        webos::URI_GET_APPS => {
            updates.push(TvUpdate::Apps {
                id: id.to_owned(),
                apps: webos::apps_from_payload(payload)
                    .into_iter()
                    .map(|app| TvApp {
                        id: app.id,
                        name: app.title,
                    })
                    .collect(),
            });
        }
        webos::URI_INPUT_LIST => {
            updates.push(TvUpdate::Sources {
                id: id.to_owned(),
                sources: webos::inputs_from_payload(payload)
                    .into_iter()
                    .map(source_from_webos)
                    .collect(),
            });
        }
        _ => {}
    }
    updates
}

/// Turns one Bravia result into the updates it means.
#[must_use]
pub fn updates_from_bravia_result(id: &str, method: &str, result: &Value) -> Vec<TvUpdate> {
    let mut updates = Vec::new();
    match method {
        "getPowerStatus" => {
            if let Some(on) = bravia::power_on(result) {
                updates.push(TvUpdate::Power {
                    id: id.to_owned(),
                    on,
                });
            }
        }
        "getVolumeInformation" => {
            if let Some(volume) = bravia::volume_information(result) {
                updates.push(TvUpdate::Volume {
                    id: id.to_owned(),
                    percent: volume.percent(),
                });
                if let Some(muted) = volume.muted {
                    updates.push(TvUpdate::Mute {
                        id: id.to_owned(),
                        muted,
                    });
                }
            }
        }
        "getContentList" => {
            updates.push(TvUpdate::Sources {
                id: id.to_owned(),
                sources: bravia::content_list(result)
                    .into_iter()
                    .map(source_from_bravia)
                    .collect(),
            });
        }
        "getSystemInformation" => {
            let system = bravia::system_information(result);
            if let Some(name) = system.name {
                updates.push(TvUpdate::Name {
                    id: id.to_owned(),
                    name,
                });
            }
        }
        _ => {}
    }
    updates
}

/// Turns one Roku device-info reply into the updates it means.
#[must_use]
pub fn updates_from_roku_device_info(id: &str, info: &RokuDeviceInfo) -> Vec<TvUpdate> {
    let mut updates = Vec::new();
    match info.power_mode {
        super::roku::RokuPowerMode::On => updates.push(TvUpdate::Power {
            id: id.to_owned(),
            on: true,
        }),
        super::roku::RokuPowerMode::Off => updates.push(TvUpdate::Power {
            id: id.to_owned(),
            on: false,
        }),
        super::roku::RokuPowerMode::Unknown => {}
    }
    if let Some(name) = info.friendly_name.as_deref() {
        updates.push(TvUpdate::Name {
            id: id.to_owned(),
            name: name.to_owned(),
        });
    }
    updates
}

/// Turns one Roku application list into the updates it means.
///
/// A Roku device's applications are also its inputs, so the list populates both.
#[must_use]
pub fn updates_from_roku_apps(id: &str, apps: &[RokuApp]) -> Vec<TvUpdate> {
    vec![
        TvUpdate::Apps {
            id: id.to_owned(),
            apps: apps
                .iter()
                .map(|app| TvApp {
                    id: app.id.clone(),
                    name: app.name.clone(),
                })
                .collect(),
        },
        TvUpdate::Sources {
            id: id.to_owned(),
            sources: apps.iter().map(source_from_roku).collect(),
        },
    ]
}

/// Turns one Roku active-application reply into the updates it means.
#[must_use]
pub fn updates_from_roku_active_app(id: &str, app: Option<&RokuApp>) -> Vec<TvUpdate> {
    match app {
        Some(app) => vec![
            TvUpdate::App {
                id: id.to_owned(),
                app: Some(if app.name.is_empty() {
                    app.id.clone()
                } else {
                    app.name.clone()
                }),
            },
            TvUpdate::ActiveSource {
                id: id.to_owned(),
                identifier: Some(identifier_for(&app.id)),
            },
        ],
        None => vec![
            TvUpdate::App {
                id: id.to_owned(),
                app: None,
            },
            TvUpdate::ActiveSource {
                id: id.to_owned(),
                identifier: None,
            },
        ],
    }
}

/// Turns one Vidaa feedback document into the updates it means.
///
/// A topic this adapter does not read yields nothing rather than an error: a television
/// publishes its own housekeeping on the same roots.
#[must_use]
pub fn updates_from_vidaa_message(id: &str, topic: &str, payload: &[u8]) -> Vec<TvUpdate> {
    match vidaa::message_kind(topic) {
        vidaa::MessageKind::State => {
            let Some(state) = vidaa::parse_state(payload) else {
                return Vec::new();
            };
            let mut updates = Vec::new();
            if let Some(on) = vidaa::power_from_state(&state) {
                updates.push(TvUpdate::Power {
                    id: id.to_owned(),
                    on,
                });
            }
            if let Some(source) = state.source_id.as_deref() {
                updates.push(TvUpdate::ActiveSource {
                    id: id.to_owned(),
                    identifier: Some(identifier_for(source)),
                });
            }
            updates
        }
        vidaa::MessageKind::Volume => {
            let Some(volume) = vidaa::parse_volume(payload) else {
                return Vec::new();
            };
            let mut updates = Vec::new();
            if let Some(percent) = volume.level {
                updates.push(TvUpdate::Volume {
                    id: id.to_owned(),
                    percent,
                });
            }
            if let Some(muted) = volume.muted {
                updates.push(TvUpdate::Mute {
                    id: id.to_owned(),
                    muted,
                });
            }
            updates
        }
        vidaa::MessageKind::SourceList => {
            let sources = vidaa::parse_sources(payload);
            if sources.is_empty() {
                Vec::new()
            } else {
                vec![TvUpdate::Sources {
                    id: id.to_owned(),
                    sources: sources.iter().map(source_from_vidaa).collect(),
                }]
            }
        }
        vidaa::MessageKind::AppList => {
            let apps: Vec<TvApp> = vidaa::parse_apps(payload)
                .into_iter()
                .map(|app| TvApp {
                    id: app.id,
                    name: app.name,
                })
                .collect();
            if apps.is_empty() {
                Vec::new()
            } else {
                vec![TvUpdate::Apps {
                    id: id.to_owned(),
                    apps,
                }]
            }
        }
        vidaa::MessageKind::AuthCode => match vidaa::parse_auth_code(payload) {
            Some(vidaa::AuthResult::Accepted) => vec![TvUpdate::Paired {
                id: id.to_owned(),
                paired: true,
            }],
            _ => Vec::new(),
        },
        vidaa::MessageKind::AppConnect => match vidaa::parse_app_connect(payload) {
            Some(true) => vec![TvUpdate::Paired {
                id: id.to_owned(),
                paired: true,
            }],
            _ => Vec::new(),
        },
        // Some firmware answers an accepted code with the tokens alone.
        vidaa::MessageKind::Tokens => match vidaa::parse_tokens(payload) {
            Some(_) => vec![TvUpdate::Paired {
                id: id.to_owned(),
                paired: true,
            }],
            None => Vec::new(),
        },
        vidaa::MessageKind::Authentication
        | vidaa::MessageKind::Busy
        | vidaa::MessageKind::AuthClosed
        | vidaa::MessageKind::Other => Vec::new(),
    }
}

/// Turns one Vidaa source entry into a [`TvSource`].
#[must_use]
pub fn source_from_vidaa(source: &vidaa::Source) -> TvSource {
    let name = source
        .display_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&source.name);
    TvSource {
        identifier: identifier_for(&source.id),
        source_type: InputSourceType::from_word(&source.name),
        device_type: InputDeviceType::Tv,
        configured: true,
        native_id: source.id.clone(),
        name: sanitize_text(Some(name)).unwrap_or_default(),
    }
}

/// Turns one Roku media-player reply into the updates it means.
#[must_use]
pub fn updates_from_roku_media_player(id: &str, player: &RokuMediaPlayer) -> Vec<TvUpdate> {
    vec![TvUpdate::Transport {
        id: id.to_owned(),
        state: playback_from_roku(player.state),
    }]
}

/// Turns one webOS external input into a [`TvSource`].
#[must_use]
pub fn source_from_webos(input: WebosInput) -> TvSource {
    let name = if input.label.is_empty() {
        input.id.clone()
    } else {
        input.label
    };
    TvSource {
        identifier: identifier_for(&input.id),
        source_type: InputSourceType::from_word(&input.id),
        device_type: InputDeviceType::Tv,
        configured: input.available || input.connected,
        native_id: input.id,
        name: sanitize_text(Some(name.as_str())).unwrap_or_default(),
    }
}

/// Turns one Bravia content entry into a [`TvSource`].
#[must_use]
pub fn source_from_bravia(input: BraviaInput) -> TvSource {
    let name = if input.title.is_empty() {
        input.uri.clone()
    } else {
        input.title
    };
    TvSource {
        identifier: identifier_for(&input.uri),
        source_type: InputSourceType::from_word(&input.uri),
        device_type: InputDeviceType::Tv,
        configured: true,
        native_id: input.uri,
        name: sanitize_text(Some(name.as_str())).unwrap_or_default(),
    }
}

/// Turns one Roku application into a [`TvSource`].
#[must_use]
pub fn source_from_roku(app: &RokuApp) -> TvSource {
    let name = if app.name.is_empty() {
        app.id.clone()
    } else {
        app.name.clone()
    };
    TvSource {
        identifier: identifier_for(&app.id),
        source_type: InputSourceType::Application,
        device_type: InputDeviceType::Playback,
        configured: true,
        native_id: app.id.clone(),
        name: sanitize_text(Some(name.as_str())).unwrap_or_default(),
    }
}

/// Plans the calls that perform a `media_player@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a television this adapter knows, and
/// [`AlgebraError::UnsupportedCommand`] for anything the television's dialect cannot express.
pub fn plan_media_command(
    state: &TvCodecState,
    key: &ThingKey,
    command: &MediaCommand,
) -> Result<Vec<TvCall>, AlgebraError> {
    let tv = known_tv(state, key)?;
    let command = command.normalized()?;

    Ok(match command {
        MediaCommand::Play => transport_calls(tv, TransportVerb::Play)?,
        MediaCommand::Pause => transport_calls(tv, TransportVerb::Pause)?,
        MediaCommand::Stop => transport_calls(tv, TransportVerb::Stop)?,
        MediaCommand::Next | MediaCommand::Previous => {
            return Err(unsupported(
                "no television dialect this adapter speaks has a next or previous transport verb",
            ))
        }
        MediaCommand::SetVolume { volume } => {
            plan_intent(tv, TvIntent::SetVolume { fraction: volume })?
        }
        MediaCommand::Mute => plan_intent(tv, TvIntent::Mute { muted: true })?,
        MediaCommand::Unmute => plan_intent(tv, TvIntent::Mute { muted: false })?,
        MediaCommand::SelectSource { source } => plan_intent(
            tv,
            TvIntent::SelectInput {
                input: source.clone(),
            },
        )?,
    })
}

/// Plans the calls that perform a `tv.request@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a television this adapter knows, and
/// [`AlgebraError::UnsupportedCommand`] for a payload [`TvRequest::validated`] refuses or an
/// intent the television's dialect cannot express.
pub fn plan_tv_request(
    state: &TvCodecState,
    key: &ThingKey,
    request: &TvRequest,
) -> Result<Vec<TvCall>, AlgebraError> {
    let tv = known_tv(state, key)?;
    let intent = request.validated()?;
    plan_intent(tv, intent)
}

/// Plans the calls that perform one validated intent.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the television's dialect cannot express the intent,
/// or when the intent names an input or application the television never reported.
pub fn plan_intent(tv: &TvState, intent: TvIntent) -> Result<Vec<TvCall>, AlgebraError> {
    match intent {
        TvIntent::Power { on } => plan_power(tv, on),
        TvIntent::SelectInput { input } => plan_select_input(tv, &input),
        TvIntent::LaunchApp { app } => plan_launch_app(tv, &app),
        TvIntent::RemoteKey { key } => plan_remote_key(tv, key),
        TvIntent::VolumeStep { steps } => plan_volume_step(tv, steps),
        TvIntent::SetVolume { fraction } => plan_set_volume(tv, fraction),
        TvIntent::Mute { muted } => plan_mute(tv, muted),
        TvIntent::Toast { message } => plan_toast(tv, &message),
        TvIntent::Pair { code } => plan_pair(tv, code.as_deref()),
    }
}

/// The optimistic update a plan implies, so the thing reflects what was asked for before the next
/// poll confirms it.
///
/// A television that reports its own active input is confirmed by the next poll; a dialect that
/// does not — webOS and Bravia have no "which input is selected" query in the surface this adapter
/// speaks — would otherwise never show the switch. The update is therefore an *acknowledgement of
/// the request*, not a claim about the television's state, and it is documented as such.
#[must_use]
pub fn optimistic_updates(id: &str, tv: &TvState, intent: &TvIntent) -> Vec<TvUpdate> {
    match intent {
        TvIntent::Power { on } => vec![TvUpdate::Power {
            id: id.to_owned(),
            on: *on,
        }],
        TvIntent::SelectInput { input } => match resolve_source(tv, input) {
            Ok(source) => vec![TvUpdate::ActiveSource {
                id: id.to_owned(),
                identifier: Some(source.identifier),
            }],
            Err(_) => Vec::new(),
        },
        TvIntent::LaunchApp { app } => match resolve_app(tv, app) {
            Ok(resolved) => vec![TvUpdate::App {
                id: id.to_owned(),
                app: Some(resolved.name),
            }],
            Err(_) => Vec::new(),
        },
        TvIntent::Mute { muted } => vec![TvUpdate::Mute {
            id: id.to_owned(),
            muted: *muted,
        }],
        TvIntent::SetVolume { fraction } => match fraction_to_percent(*fraction) {
            Ok(percent) => vec![TvUpdate::Volume {
                id: id.to_owned(),
                percent,
            }],
            Err(_) => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Which transport verb a `media_player@1` command asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportVerb {
    Play,
    Pause,
    Stop,
}

fn transport_calls(tv: &TvState, verb: TransportVerb) -> Result<Vec<TvCall>, AlgebraError> {
    Ok(match (tv.dialect, verb) {
        (TvDialect::Webos, TransportVerb::Play) => vec![ws_call(
            webos::URI_MEDIA_PLAY,
            webos::request_frame("1", webos::URI_MEDIA_PLAY, None)?,
            true,
        )],
        (TvDialect::Webos, TransportVerb::Pause) => vec![ws_call(
            webos::URI_MEDIA_PAUSE,
            webos::request_frame("1", webos::URI_MEDIA_PAUSE, None)?,
            true,
        )],
        (TvDialect::Webos, TransportVerb::Stop) => vec![ws_call(
            webos::URI_MEDIA_STOP,
            webos::request_frame("1", webos::URI_MEDIA_STOP, None)?,
            true,
        )],
        (TvDialect::Tizen, TransportVerb::Play) => {
            vec![tizen_call(tizen::key_frame(TizenKey::Play))]
        }
        (TvDialect::Tizen, TransportVerb::Pause) => {
            vec![tizen_call(tizen::key_frame(TizenKey::Pause))]
        }
        (TvDialect::Tizen, TransportVerb::Stop) => {
            vec![tizen_call(tizen::key_frame(TizenKey::Stop))]
        }
        (TvDialect::Roku, TransportVerb::Play) => {
            vec![roku_call(roku::keypress(roku::RokuKey::Play))]
        }
        (TvDialect::Roku, TransportVerb::Pause) => {
            vec![roku_call(roku::keypress(roku::RokuKey::Pause))]
        }
        (TvDialect::Vidaa, TransportVerb::Play) => {
            vec![vidaa_call(vidaa::key_publish(
                vidaa_client(tv)?,
                "KEY_PLAY",
            ))]
        }
        (TvDialect::Vidaa, TransportVerb::Pause) => {
            vec![vidaa_call(vidaa::key_publish(
                vidaa_client(tv)?,
                "KEY_PAUSE",
            ))]
        }
        (TvDialect::Vidaa, TransportVerb::Stop) => {
            vec![vidaa_call(vidaa::key_publish(
                vidaa_client(tv)?,
                "KEY_STOP",
            ))]
        }
        (dialect, _) => {
            return Err(unsupported(format!(
                "the {dialect} dialect this adapter speaks has no such transport verb"
            )))
        }
    })
}

fn plan_power(tv: &TvState, on: bool) -> Result<Vec<TvCall>, AlgebraError> {
    let mut calls: Vec<TvCall> = Vec::new();
    if on {
        // Waking a television is a link-layer action; a protocol that cannot power on over its own
        // channel needs the hardware address, and this adapter refuses rather than sending a
        // toggle key whose effect depends on a state it cannot read.
        if let Some(mac) = tv.mac {
            calls.push(TvCall::WakeOnLan { mac });
        }
        match tv.dialect {
            TvDialect::Webos | TvDialect::Roku => {
                if calls.is_empty() {
                    return Err(unsupported(
                        "this dialect cannot power a television on over its own channel; configure a MAC address so a magic packet can be sent",
                    ));
                }
            }
            TvDialect::Tizen => {
                if calls.is_empty() {
                    calls.push(tizen_call(tizen::key_frame(TizenKey::PowerOn)));
                }
            }
            TvDialect::Bravia => {
                calls.push(http_call(bravia::set_power_status(1, true)));
            }
            TvDialect::Vidaa => {
                if calls.is_empty() {
                    return Err(unsupported(
                        "a vidaa television in standby answers nothing on its broker; configure a MAC address so a magic packet can be sent",
                    ));
                }
            }
        }
        return Ok(calls);
    }

    Ok(match tv.dialect {
        TvDialect::Webos => vec![ws_call(
            webos::URI_TURN_OFF,
            webos::turn_off_frame("1")?,
            true,
        )],
        TvDialect::Tizen => vec![tizen_call(tizen::key_frame(TizenKey::PowerOff))],
        TvDialect::Bravia => vec![http_call(bravia::set_power_status(1, false))],
        TvDialect::Roku => vec![roku_call(roku::keypress(roku::RokuKey::PowerOff))],
        // KEY_POWER toggles, so it is only safe when the last state said the television is on.
        TvDialect::Vidaa => {
            if tv.power != Some(true) {
                return Err(unsupported(
                    "a vidaa television only reports standby or a running screen; powering off is refused until a state reports it is on",
                ));
            }
            vec![vidaa_call(vidaa::key_publish(
                vidaa_client(tv)?,
                "KEY_POWER",
            ))]
        }
    })
}

fn plan_select_input(tv: &TvState, input: &str) -> Result<Vec<TvCall>, AlgebraError> {
    let source = resolve_source(tv, input)?;
    Ok(match tv.dialect {
        TvDialect::Webos => vec![ws_call(
            webos::URI_SWITCH_INPUT,
            webos::switch_input_frame("1", &source.native_id)?,
            true,
        )],
        TvDialect::Bravia => vec![http_call(bravia::set_play_content(1, &source.native_id)?)],
        // A Roku device's "inputs" are its applications, so selecting one launches it.
        TvDialect::Roku => vec![roku_call(roku::launch(&source.native_id, None)?)],
        TvDialect::Tizen => {
            return Err(unsupported(
                "the tizen remote channel has no input-selection command; use a remote key instead",
            ))
        }
        TvDialect::Vidaa => vec![vidaa_call(vidaa::source_publish(
            vidaa_client(tv)?,
            &source.native_id,
        ))],
    })
}

fn plan_launch_app(tv: &TvState, app: &str) -> Result<Vec<TvCall>, AlgebraError> {
    let resolved = resolve_app(tv, app)?;
    Ok(match tv.dialect {
        TvDialect::Webos => vec![ws_call(webos::URI_LAUNCH, webos::launch_frame("1", &resolved.id)?, true)],
        TvDialect::Roku => vec![roku_call(roku::launch(&resolved.id, None)?)],
        TvDialect::Bravia => {
            return Err(unsupported(
                "the bravia json-rpc surface this adapter speaks cannot launch an application; select an input instead",
            ))
        }
        TvDialect::Tizen => {
            return Err(unsupported(
                "the tizen remote channel cannot launch an application; use a remote key instead",
            ))
        }
        TvDialect::Vidaa => vec![vidaa_call(vidaa::launch_app_publish(
            vidaa_client(tv)?,
            &resolved.name,
            &resolved.id,
        ))],
    })
}

fn plan_remote_key(tv: &TvState, key: RemoteKey) -> Result<Vec<TvCall>, AlgebraError> {
    Ok(match tv.dialect {
        TvDialect::Tizen => {
            let tizen_key = tizen_key_for(key)
                .ok_or_else(|| unsupported("this remote key has no samsung tizen equivalent"))?;
            vec![tizen_call(tizen::key_frame(tizen_key))]
        }
        TvDialect::Roku => {
            let roku_key = roku_key_for(key)
                .ok_or_else(|| unsupported("this remote key has no roku equivalent"))?;
            vec![roku_call(roku::keypress(roku_key))]
        }
        TvDialect::Webos => {
            return Err(unsupported(
                "the webos ssap surface this adapter speaks has no remote-key command",
            ))
        }
        TvDialect::Bravia => {
            return Err(unsupported(
                "the bravia json-rpc surface this adapter speaks has no remote-key command",
            ))
        }
        TvDialect::Vidaa => {
            let key = vidaa_key_for(key)
                .ok_or_else(|| unsupported("this remote key has no vidaa equivalent"))?;
            vec![vidaa_call(vidaa::key_publish(vidaa_client(tv)?, key))]
        }
    })
}

fn plan_volume_step(tv: &TvState, steps: i32) -> Result<Vec<TvCall>, AlgebraError> {
    if steps == 0 {
        return Err(unsupported(
            "a volume step request must ask for at least one step",
        ));
    }
    let magnitude = steps.unsigned_abs().min(MAX_VOLUME_STEPS as u32);
    let magnitude = u8::try_from(magnitude).unwrap_or(u8::MAX);
    let up = steps > 0;

    Ok(match tv.dialect {
        TvDialect::Tizen => {
            let key = if up {
                TizenKey::VolumeUp
            } else {
                TizenKey::VolumeDown
            };
            tizen::repeated_key_frames(key, magnitude)
                .into_iter()
                .map(tizen_call)
                .collect()
        }
        TvDialect::Roku => {
            let key = if up {
                roku::RokuKey::VolumeUp
            } else {
                roku::RokuKey::VolumeDown
            };
            roku::repeated_keypress(key, magnitude)
                .into_iter()
                .map(roku_call)
                .collect()
        }
        TvDialect::Vidaa => {
            let client = vidaa_client(tv)?;
            let key = if up { "KEY_VOLUMEUP" } else { "KEY_VOLUMEDOWN" };
            (0..magnitude)
                .map(|_| vidaa_call(vidaa::key_publish(client, key)))
                .collect()
        }
        TvDialect::Webos | TvDialect::Bravia => {
            return Err(unsupported(
                "this dialect sets an absolute volume; use set_volume or level instead of steps",
            ))
        }
    })
}

fn plan_set_volume(tv: &TvState, fraction: f64) -> Result<Vec<TvCall>, AlgebraError> {
    let percent = fraction_to_percent(fraction)?;
    Ok(match tv.dialect {
        TvDialect::Webos => vec![ws_call(
            webos::URI_VOLUME,
            webos::set_volume_frame("1", percent)?,
            true,
        )],
        TvDialect::Bravia => vec![http_call(bravia::set_audio_volume(1, percent)?)],
        TvDialect::Vidaa => vec![vidaa_call(vidaa::volume_publish(
            vidaa_client(tv)?,
            percent,
        ))],
        TvDialect::Tizen | TvDialect::Roku => {
            return Err(unsupported(
                "this dialect has no absolute volume; use volume_step instead",
            ))
        }
    })
}

fn plan_mute(tv: &TvState, muted: bool) -> Result<Vec<TvCall>, AlgebraError> {
    Ok(match tv.dialect {
        TvDialect::Webos => vec![ws_call(
            webos::URI_VOLUME,
            webos::set_mute_frame("1", muted)?,
            true,
        )],
        TvDialect::Bravia => vec![http_call(bravia::set_audio_mute(1, muted))],
        // Both key protocols only toggle, so unmuting cannot be expressed: a toggle sent while the
        // television is already unmuted would mute it. Refusing is the honest answer.
        TvDialect::Tizen if muted => vec![tizen_call(tizen::key_frame(TizenKey::Mute))],
        TvDialect::Roku if muted => vec![roku_call(roku::keypress(roku::RokuKey::VolumeMute))],
        TvDialect::Tizen | TvDialect::Roku => {
            return Err(unsupported(
                "this dialect can only toggle mute, so unmuting cannot be expressed",
            ))
        }
        // Vidaa only sends a mute toggle, so the last reported state decides whether the key
        // would reach the state the caller asked for.
        TvDialect::Vidaa => {
            if tv.muted == Some(!muted) {
                vec![vidaa_call(vidaa::key_publish(
                    vidaa_client(tv)?,
                    "KEY_MUTE",
                ))]
            } else {
                return Err(unsupported(
                    "a vidaa television reports its mute state only through its media renderer; a toggle is refused until that state is known to be the opposite",
                ));
            }
        }
    })
}

fn plan_toast(tv: &TvState, message: &str) -> Result<Vec<TvCall>, AlgebraError> {
    match tv.dialect {
        TvDialect::Webos => Ok(vec![ws_call(
            webos::URI_TOAST,
            webos::toast_frame("1", message)?,
            true,
        )]),
        other => Err(unsupported(format!(
            "the {other} dialect this adapter speaks cannot show an on-screen message"
        ))),
    }
}

/// Resolves a caller's input word against the inputs the television reported.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the word names no input this television offers.
pub fn resolve_source(tv: &TvState, input: &str) -> Result<TvSource, AlgebraError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(unsupported("an input name must not be empty"));
    }
    if tv.sources.is_empty() {
        return Err(unsupported(
            "this television has reported no inputs yet, so an input cannot be resolved",
        ));
    }
    if let Some(source) = tv
        .sources
        .iter()
        .find(|source| source.native_id.eq_ignore_ascii_case(trimmed))
    {
        return Ok(source.clone());
    }
    if let Some(source) = tv
        .sources
        .iter()
        .find(|source| source.name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(source.clone());
    }
    if let Ok(identifier) = trimmed.parse::<u32>() {
        if let Some(source) = tv
            .sources
            .iter()
            .find(|source| source.identifier == identifier)
        {
            return Ok(source.clone());
        }
    }
    Err(unsupported(
        "no input this television reported has that name or id",
    ))
}

/// Resolves a caller's application word against the applications the television reported.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the word names no application this television offers.
pub fn resolve_app(tv: &TvState, app: &str) -> Result<TvApp, AlgebraError> {
    let trimmed = app.trim();
    if trimmed.is_empty() {
        return Err(unsupported("an application name must not be empty"));
    }
    if tv.apps.is_empty() {
        return Err(unsupported(
            "this television has reported no applications yet, so an application cannot be resolved",
        ));
    }
    if let Some(found) = tv
        .apps
        .iter()
        .find(|candidate| candidate.id.eq_ignore_ascii_case(trimmed))
    {
        return Ok(found.clone());
    }
    if let Some(found) = tv
        .apps
        .iter()
        .find(|candidate| candidate.name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(found.clone());
    }
    Err(unsupported(
        "no application this television reported has that name or id",
    ))
}

/// Maps a HomeKit remote key onto a Samsung Tizen key.
#[must_use]
pub fn tizen_key_for(key: RemoteKey) -> Option<TizenKey> {
    Some(match key {
        RemoteKey::Rewind => TizenKey::Rewind,
        RemoteKey::FastForward => TizenKey::FastForward,
        RemoteKey::ArrowUp => TizenKey::Up,
        RemoteKey::ArrowDown => TizenKey::Down,
        RemoteKey::ArrowLeft => TizenKey::Left,
        RemoteKey::ArrowRight => TizenKey::Right,
        RemoteKey::Select => TizenKey::Enter,
        RemoteKey::Back => TizenKey::Return,
        RemoteKey::Exit => TizenKey::Exit,
        RemoteKey::PlayPause => TizenKey::PlayPause,
        RemoteKey::Information => TizenKey::Info,
        RemoteKey::Home => TizenKey::Home,
        RemoteKey::Menu => TizenKey::Menu,
        RemoteKey::VolumeUp => TizenKey::VolumeUp,
        RemoteKey::VolumeDown => TizenKey::VolumeDown,
        // A television has no "next track" key; the transport verbs are `media_player@1`'s.
        RemoteKey::NextTrack | RemoteKey::PreviousTrack => return None,
    })
}

/// Maps a HomeKit remote key onto a Roku key.
#[must_use]
pub fn roku_key_for(key: RemoteKey) -> Option<roku::RokuKey> {
    Some(match key {
        RemoteKey::Rewind => roku::RokuKey::Rewind,
        RemoteKey::FastForward => roku::RokuKey::FastForward,
        RemoteKey::ArrowUp => roku::RokuKey::Up,
        RemoteKey::ArrowDown => roku::RokuKey::Down,
        RemoteKey::ArrowLeft => roku::RokuKey::Left,
        RemoteKey::ArrowRight => roku::RokuKey::Right,
        RemoteKey::Select => roku::RokuKey::Select,
        RemoteKey::Back => roku::RokuKey::Back,
        RemoteKey::PlayPause => roku::RokuKey::Play,
        RemoteKey::Information => roku::RokuKey::Info,
        RemoteKey::Home => roku::RokuKey::Home,
        RemoteKey::Menu => roku::RokuKey::Options,
        RemoteKey::VolumeUp => roku::RokuKey::VolumeUp,
        RemoteKey::VolumeDown => roku::RokuKey::VolumeDown,
        // Roku's remote has no exit key and no track keys.
        RemoteKey::Exit | RemoteKey::NextTrack | RemoteKey::PreviousTrack => return None,
    })
}

fn known_tv<'a>(state: &'a TvCodecState, key: &ThingKey) -> Result<&'a TvState, AlgebraError> {
    let id = tv_id_of(key).ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    state
        .tvs
        .get(id)
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })
}

fn ensure_tv<'a>(
    state: &'a mut TvCodecState,
    id: &str,
    dialect: TvDialect,
) -> Option<&'a mut TvState> {
    if validate_tv_id(id).is_err() {
        return None;
    }
    if !state.tvs.contains_key(id) && state.tvs.len() >= MAX_TVS {
        return None;
    }
    Some(
        state
            .tvs
            .entry(id.to_owned())
            .or_insert_with(|| TvState::new(dialect)),
    )
}

fn ensure_known<'a>(state: &'a mut TvCodecState, id: &str) -> Option<&'a mut TvState> {
    if validate_tv_id(id).is_err() {
        return None;
    }
    state.tvs.get_mut(id)
}

fn push_upsert(
    state: &mut TvCodecState,
    deltas: &mut Vec<ThingDelta>,
    key: ThingKey,
    schema: &'static str,
    payload: Value,
) {
    let cache_key = format!("{}#{schema}", key.as_str());
    if state.emitted.get(&cache_key) == Some(&payload) {
        return;
    }
    state.emitted.insert(cache_key, payload.clone());
    deltas.push(ThingDelta::Upsert {
        key,
        schemas: vec![tag(schema)],
        state: payload,
    });
}

fn ws_call(uri: &str, frame: String, expect_reply: bool) -> TvCall {
    TvCall::WebSocket {
        path: webos::SSAP_PATH.to_owned(),
        query: String::new(),
        frame,
        expect_reply,
        label: uri.to_owned(),
    }
}

fn tizen_call(frame: String) -> TvCall {
    TvCall::WebSocket {
        path: tizen::REMOTE_CONTROL_PATH.to_owned(),
        query: tizen::connect_query(tizen::DEFAULT_REMOTE_NAME, None),
        frame,
        expect_reply: false,
        label: String::new(),
    }
}

fn http_call(call: bravia::BraviaCall) -> TvCall {
    TvCall::Http {
        method: WireMethod::Post,
        path: call.path.to_owned(),
        body: call.body().ok(),
        headers: call.headers(),
        label: call.method.to_owned(),
    }
}

/// Plans one step of pairing with a television that shows a code.
///
/// Without a code the television is asked to show one; with a code the code is answered. Every
/// other dialect pairs on its own screen the first time it is reached, so a code means nothing
/// to it.
fn plan_pair(tv: &TvState, code: Option<&str>) -> Result<Vec<TvCall>, AlgebraError> {
    if tv.dialect != TvDialect::Vidaa {
        return Err(unsupported(
            "only a vidaa television pairs with a code; this one asks on its own screen",
        ));
    }
    let client = vidaa_client(tv)?;
    Ok(vec![vidaa_call(match code {
        None => vidaa::app_connect_publish(client),
        Some(code) => vidaa::auth_code_publish(client, code)
            .map_err(|err| unsupported(err.to_string()))?,
    })])
}

fn vidaa_client(tv: &TvState) -> Result<&str, AlgebraError> {
    tv.client_id.as_deref().ok_or_else(|| {
        unsupported("this television has no vidaa client id; add it as a vidaa television")
    })
}

/// Maps a HomeKit remote key onto a Vidaa key name.
#[must_use]
pub fn vidaa_key_for(key: RemoteKey) -> Option<&'static str> {
    Some(match key {
        RemoteKey::Rewind => "KEY_BACKS",
        RemoteKey::FastForward => "KEY_FORWARDS",
        RemoteKey::NextTrack => "KEY_NEXT",
        RemoteKey::PreviousTrack => "KEY_PREVIOUS",
        RemoteKey::ArrowUp => "KEY_UP",
        RemoteKey::ArrowDown => "KEY_DOWN",
        RemoteKey::ArrowLeft => "KEY_LEFT",
        RemoteKey::ArrowRight => "KEY_RIGHT",
        RemoteKey::Select => "KEY_OK",
        RemoteKey::Back => "KEY_RETURNS",
        RemoteKey::Exit => "KEY_EXIT",
        RemoteKey::PlayPause => "KEY_PLAY",
        RemoteKey::Information => "KEY_INFO",
        RemoteKey::Home => "KEY_HOME",
        RemoteKey::Menu => "KEY_MENU",
        RemoteKey::VolumeUp => "KEY_VOLUMEUP",
        RemoteKey::VolumeDown => "KEY_VOLUMEDOWN",
    })
}

fn vidaa_call(publish: vidaa::Publish) -> TvCall {
    TvCall::Mqtt {
        topic: publish.topic,
        payload: publish.payload,
    }
}

fn roku_call(call: roku::RokuCall) -> TvCall {
    TvCall::Http {
        method: match call.method {
            roku::RokuMethod::Get => WireMethod::Get,
            roku::RokuMethod::Post => WireMethod::Post,
        },
        path: call.path.clone(),
        body: None,
        headers: Vec::new(),
        label: call.path,
    }
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("static schema tag is valid")
}

fn required_text(
    value: Option<&str>,
    action: &str,
    parameter: &str,
) -> Result<String, AlgebraError> {
    let raw = value.ok_or_else(|| {
        unsupported(format!(
            "action '{action}' requires a {parameter} parameter"
        ))
    })?;
    let clean = sanitize_text(Some(raw)).ok_or_else(|| {
        unsupported(format!(
            "the {parameter} parameter must contain at least one printable character"
        ))
    })?;
    Ok(clean)
}

fn invalid_key(raw: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: raw.to_owned(),
        reason: reason.to_owned(),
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

    fn configured(id: &str, dialect: TvDialect, mac: Option<&str>) -> TvUpdate {
        TvUpdate::Configured {
            id: id.to_owned(),
            dialect,
            name: Some("Living Room".to_owned()),
            mac: mac.map(|raw| crate::wol::parse_mac(raw).expect("mac")),
            secure: false,
        }
    }

    fn state_with(id: &str, dialect: TvDialect, mac: Option<&str>) -> TvCodecState {
        let codec = TvCodec::new();
        let (state, _) = codec.step(&TvCodecState::default(), configured(id, dialect, mac));
        state
    }

    fn tv_of<'a>(state: &'a TvCodecState, id: &str) -> &'a TvState {
        state.tvs.get(id).expect("television")
    }

    #[test]
    fn identifiers_are_one_safe_segment_and_keys_are_built_from_them() {
        assert!(validate_tv_id("living-room").is_ok());
        assert!(validate_tv_id("tv_1.local").is_ok());
        for bad in ["", "../etc", "a/b", "a b", "a\nb"] {
            assert!(validate_tv_id(bad).is_err(), "{bad:?}");
        }
        let long = "a".repeat(MAX_TV_ID_BYTES + 1);
        assert!(validate_tv_id(&long).is_err());

        let key = tv_key("living-room").expect("key");
        assert_eq!(key.as_str(), "tvs/living-room");
        assert_eq!(tv_id_of(&key), Some("living-room"));
        assert_eq!(tv_id_of(&status_key()), None);
        assert_eq!(status_key().as_str(), "status");
    }

    #[test]
    fn an_input_identifier_is_stable_and_never_zero() {
        let first = identifier_for("HDMI_1");
        assert_eq!(first, identifier_for("HDMI_1"));
        assert_ne!(first, identifier_for("HDMI_2"));
        assert_ne!(identifier_for(""), 0);
        for word in ["", "a", "HDMI_1", "extInput:hdmi?port=1", "12"] {
            assert_ne!(identifier_for(word), 0, "{word}");
        }
    }

    #[test]
    fn input_source_types_map_the_dialects_own_spellings() {
        for (word, expected) in [
            ("HDMI_1", InputSourceType::Hdmi),
            ("hdmi", InputSourceType::Hdmi),
            ("extInput:hdmi?port=2", InputSourceType::Hdmi),
            ("extInput:component", InputSourceType::ComponentVideo),
            ("AV_1", InputSourceType::CompositeVideo),
            ("SCART", InputSourceType::CompositeVideo),
            ("s-video", InputSourceType::SVideo),
            ("dvi", InputSourceType::Dvi),
            ("usb", InputSourceType::Usb),
            ("airplay", InputSourceType::Airplay),
            ("livetv", InputSourceType::Tuner),
            ("launcher", InputSourceType::HomeScreen),
            ("appl", InputSourceType::Application),
            ("mystery", InputSourceType::Other),
            ("", InputSourceType::Other),
        ] {
            assert_eq!(InputSourceType::from_word(word), expected, "{word}");
        }
        assert_eq!(InputSourceType::default(), InputSourceType::Other);
        assert_eq!(InputSourceType::Hdmi.as_str(), "hdmi");
        assert_eq!(INPUT_SOURCE_TYPE_WORDS.len(), 11);
        for word in INPUT_SOURCE_TYPE_WORDS {
            assert!(
                InputSourceType::all_words().contains(word),
                "{word} must be one of the projected words"
            );
        }
    }

    #[test]
    fn input_device_types_map_the_dialects_own_spellings() {
        for (word, expected) in [
            ("tv", InputDeviceType::Tv),
            ("dvr", InputDeviceType::Recording),
            ("tuner", InputDeviceType::Tuner),
            ("appl", InputDeviceType::Playback),
            ("soundbar", InputDeviceType::AudioSystem),
            ("none", InputDeviceType::None),
            ("mystery", InputDeviceType::Other),
        ] {
            assert_eq!(InputDeviceType::from_word(word), expected, "{word}");
        }
        assert_eq!(INPUT_DEVICE_TYPE_WORDS.len(), 7);
    }

    #[test]
    fn every_homekit_remote_key_round_trips_through_its_number_and_word() {
        assert_eq!(RemoteKey::all().len(), 17);
        for key in RemoteKey::all() {
            assert_eq!(RemoteKey::from_code(key.code()), Some(*key));
            assert_eq!(RemoteKey::from_word(key.as_str()), Some(*key));
            assert!(key.code() <= 16);
        }
        assert_eq!(RemoteKey::Rewind.code(), 0);
        assert_eq!(RemoteKey::VolumeDown.code(), 16);
        assert_eq!(RemoteKey::from_code(17), None);
        assert_eq!(RemoteKey::from_word("nope"), None);
    }

    #[test]
    fn a_request_must_name_exactly_one_intent() {
        assert_eq!(
            TvRequest {
                action: Some("power_on".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::Power { on: true }
        );
        assert_eq!(
            TvRequest {
                active: Some(false),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::Power { on: false }
        );
        assert_eq!(
            TvRequest {
                on: Some(true),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::Power { on: true }
        );
        assert_eq!(
            TvRequest {
                remote_key: Some(RemoteKeyValue::Code(13)),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::RemoteKey {
                key: RemoteKey::Home
            }
        );
        assert_eq!(
            TvRequest {
                remote_key: Some(RemoteKeyValue::Word("volume_up".to_owned())),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::RemoteKey {
                key: RemoteKey::VolumeUp
            }
        );
        assert_eq!(
            TvRequest {
                level: Some(0.5),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::SetVolume { fraction: 0.5 }
        );
        assert_eq!(
            TvRequest {
                steps: Some(-3),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::VolumeStep { steps: -3 }
        );
        assert_eq!(
            TvRequest {
                active_identifier: Some(7),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::SelectInput {
                input: "7".to_owned()
            }
        );
    }

    #[test]
    fn an_ambiguous_empty_or_hostile_request_is_refused() {
        assert!(TvRequest::default().validated().is_err(), "no intent");
        assert!(
            TvRequest {
                active: Some(true),
                level: Some(0.5),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "two intents"
        );
        assert!(
            TvRequest {
                action: Some("power_on".to_owned()),
                active: Some(true),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "an action excludes every field it does not document"
        );
        assert!(
            TvRequest {
                action: Some("launch_app".to_owned()),
                input: Some("HDMI 1".to_owned()),
                app: Some("netflix".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "an action excludes every field it does not document"
        );
        // An action may carry exactly the parameter it documents.
        assert_eq!(
            TvRequest {
                action: Some("launch_app".to_owned()),
                app: Some("netflix".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::LaunchApp {
                app: "netflix".to_owned()
            }
        );
        assert_eq!(
            TvRequest {
                action: Some("set_volume".to_owned()),
                level: Some(0.25),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::SetVolume { fraction: 0.25 }
        );
        assert_eq!(
            TvRequest {
                action: Some("toast".to_owned()),
                message: Some("Dinner is ready".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .expect("intent"),
            TvIntent::Toast {
                message: "Dinner is ready".to_owned()
            }
        );
        assert!(TvRequest {
            action: Some("explode".to_owned()),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        assert!(
            TvRequest {
                action: Some("select_input".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "select_input needs an input"
        );
        assert!(TvRequest {
            action: Some("launch_app".to_owned()),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        assert!(TvRequest {
            action: Some("toast".to_owned()),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        assert!(TvRequest {
            action: Some("volume_step".to_owned()),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        assert!(TvRequest {
            action: Some("set_volume".to_owned()),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        assert!(
            TvRequest {
                remote_key: Some(RemoteKeyValue::Code(99)),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "a remote key above 16 is refused"
        );
        assert!(
            TvRequest {
                input: Some("   ".to_owned()),
                ..TvRequest::default()
            }
            .validated()
            .is_err(),
            "an unprintable parameter is refused"
        );
        assert!(TvRequest {
            action: Some("x".repeat(33)),
            ..TvRequest::default()
        }
        .validated()
        .is_err());
        // An unknown field never reaches a validator: deserialization refuses it.
        assert!(serde_json::from_str::<TvRequest>(r#"{"bogus":1}"#).is_err());
        assert!(serde_json::from_str::<TvRequest>(r#"{"active":true}"#).is_ok());
    }

    #[test]
    fn a_configured_television_publishes_both_schemas_and_a_status() {
        let codec = TvCodec::new();
        let (state, deltas) = codec.step(
            &TvCodecState::default(),
            configured("living-room", TvDialect::Roku, None),
        );
        assert_eq!(state.tvs.len(), 1);
        assert_eq!(deltas.len(), 3, "player, tv and status: {deltas:?}");

        let keys: Vec<&str> = deltas.iter().map(|delta| delta.key().as_str()).collect();
        assert_eq!(keys, vec!["tvs/living-room", "tvs/living-room", "status"]);

        let player = player_payload(tv_of(&state, "living-room"));
        assert_eq!(player["state"], "idle");
        assert_eq!(player["muted"], false);
        assert!(player.get("volume").is_none());

        let tv = tv_payload(tv_of(&state, "living-room"));
        assert_eq!(tv["dialect"], "roku");
        assert_eq!(tv["configured_name"], "Living Room");
        assert_eq!(tv["observed"], false);
        assert_eq!(tv["paired"], false);
        assert_eq!(tv["wake_capable"], false);
        assert_eq!(tv["inputs"], json!([]));
        assert!(tv.get("on").is_none(), "power was never reported");
    }

    #[test]
    fn an_unchanged_state_publishes_nothing() {
        let codec = TvCodec::new();
        let (first, _) = codec.step(
            &TvCodecState::default(),
            configured("living-room", TvDialect::Roku, None),
        );
        let (second, deltas) = codec.step(&first, TvUpdate::PollSucceeded);
        assert!(
            deltas.iter().all(|delta| delta.key().as_str() == "status"),
            "only the status may change: {deltas:?}"
        );
        let (third, deltas) = codec.step(&second, TvUpdate::PollSucceeded);
        assert!(deltas.is_empty(), "{deltas:?}");
        assert_eq!(
            third.tvs, second.tvs,
            "an unchanged poll changes no television"
        );
        assert_eq!(third.emitted, second.emitted, "and publishes nothing new");
    }

    #[test]
    fn a_reported_power_state_drives_the_transport_state() {
        let codec = TvCodec::new();
        let (state, _) = codec.step(
            &TvCodecState::default(),
            configured("living-room", TvDialect::Bravia, None),
        );
        let (state, _) = codec.step(
            &state,
            TvUpdate::Power {
                id: "living-room".to_owned(),
                on: true,
            },
        );
        assert_eq!(tv_of(&state, "living-room").transport, PlaybackState::Idle);
        let (state, _) = codec.step(
            &state,
            TvUpdate::Power {
                id: "living-room".to_owned(),
                on: false,
            },
        );
        assert_eq!(tv_of(&state, "living-room").transport, PlaybackState::Off);
        assert_eq!(player_payload(tv_of(&state, "living-room"))["state"], "off");
    }

    #[test]
    fn an_identifier_that_is_not_one_safe_segment_never_creates_a_thing() {
        let codec = TvCodec::new();
        let (state, deltas) = codec.step(
            &TvCodecState::default(),
            TvUpdate::Power {
                id: "../etc".to_owned(),
                on: true,
            },
        );
        assert!(state.tvs.is_empty());
        assert!(deltas.is_empty());

        let (state, deltas) = codec.step(
            &TvCodecState::default(),
            TvUpdate::Volume {
                id: "never-configured".to_owned(),
                percent: 10,
            },
        );
        assert!(state.tvs.is_empty());
        assert!(deltas.is_empty());
    }

    #[test]
    fn the_lifetime_budget_stops_new_televisions() {
        let codec = TvCodec::new();
        let mut state = TvCodecState::default();
        for index in 0..MAX_TVS {
            let (next, _) = codec.step(
                &state,
                configured(&format!("tv-{index}"), TvDialect::Roku, None),
            );
            state = next;
        }
        assert_eq!(state.tvs.len(), MAX_TVS);
        let (state, deltas) = codec.step(&state, configured("one-too-many", TvDialect::Roku, None));
        assert_eq!(state.tvs.len(), MAX_TVS);
        assert!(deltas.is_empty());
    }

    #[test]
    fn every_dialect_plans_the_snapshot_it_can_answer() {
        assert_eq!(snapshot_calls(TvDialect::Tizen, "tv").expect("plan").len(), 1);
        for call in snapshot_calls(TvDialect::Tizen, "tv").expect("plan") {
            assert!(matches!(call, TvCall::Http { .. }), "{call:?}");
        }
        assert_eq!(snapshot_calls(TvDialect::Webos, "tv").expect("plan").len(), 4);
        assert_eq!(snapshot_calls(TvDialect::Bravia, "tv").expect("plan").len(), 4);
        assert_eq!(snapshot_calls(TvDialect::Roku, "tv").expect("plan").len(), 4);
        for call in snapshot_calls(TvDialect::Roku, "tv").expect("plan") {
            assert!(matches!(call, TvCall::Http { .. }), "{call:?}");
        }
        for call in snapshot_calls(TvDialect::Webos, "tv").expect("plan") {
            assert!(matches!(call, TvCall::WebSocket { .. }), "{call:?}");
        }
    }

    #[test]
    fn webos_replies_become_the_updates_they_mean() {
        let volume = updates_from_webos_response(
            "tv",
            webos::URI_VOLUME,
            &json!({ "volume": 20, "muted": true, "maxVolume": 100 }),
        );
        assert_eq!(
            volume,
            vec![
                TvUpdate::Volume {
                    id: "tv".to_owned(),
                    percent: 20
                },
                TvUpdate::Mute {
                    id: "tv".to_owned(),
                    muted: true
                },
            ]
        );

        let app = updates_from_webos_response(
            "tv",
            webos::URI_FOREGROUND_APP,
            &json!({ "appId": "netflix", "appName": "Netflix" }),
        );
        assert_eq!(
            app,
            vec![TvUpdate::App {
                id: "tv".to_owned(),
                app: Some("Netflix".to_owned())
            }]
        );

        let apps = updates_from_webos_response(
            "tv",
            webos::URI_GET_APPS,
            &json!({ "apps": [{ "id": "netflix", "title": "Netflix" }] }),
        );
        assert_eq!(
            apps,
            vec![TvUpdate::Apps {
                id: "tv".to_owned(),
                apps: vec![TvApp {
                    id: "netflix".to_owned(),
                    name: "Netflix".to_owned()
                }]
            }]
        );

        let inputs = updates_from_webos_response(
            "tv",
            webos::URI_INPUT_LIST,
            &json!({ "devices": [{ "id": "HDMI_1", "label": "HDMI 1", "connected": true }] }),
        );
        match &inputs[0] {
            TvUpdate::Sources { sources, .. } => {
                assert_eq!(sources.len(), 1);
                assert_eq!(sources[0].native_id, "HDMI_1");
                assert_eq!(sources[0].source_type, InputSourceType::Hdmi);
                assert!(sources[0].configured);
            }
            other => panic!("expected sources, got {other:?}"),
        }

        assert!(updates_from_webos_response("tv", "ssap://nope", &Value::Null).is_empty());
    }

    #[test]
    fn bravia_results_become_the_updates_they_mean() {
        let power =
            updates_from_bravia_result("tv", "getPowerStatus", &json!([{ "status": "active" }]));
        assert_eq!(
            power,
            vec![TvUpdate::Power {
                id: "tv".to_owned(),
                on: true
            }]
        );
        assert!(updates_from_bravia_result("tv", "getPowerStatus", &json!([])).is_empty());

        let volume = updates_from_bravia_result(
            "tv",
            "getVolumeInformation",
            &json!([{ "target": "speaker", "volume": 30, "maxVolume": 60, "muted": false }]),
        );
        assert_eq!(
            volume,
            vec![
                TvUpdate::Volume {
                    id: "tv".to_owned(),
                    percent: 50
                },
                TvUpdate::Mute {
                    id: "tv".to_owned(),
                    muted: false
                },
            ]
        );

        let sources = updates_from_bravia_result(
            "tv",
            "getContentList",
            &json!([{ "uri": "extInput:hdmi?port=1", "title": "HDMI 1" }]),
        );
        match &sources[0] {
            TvUpdate::Sources { sources, .. } => {
                assert_eq!(sources[0].native_id, "extInput:hdmi?port=1");
                assert_eq!(sources[0].source_type, InputSourceType::Hdmi);
            }
            other => panic!("expected sources, got {other:?}"),
        }

        let name = updates_from_bravia_result(
            "tv",
            "getSystemInformation",
            &json!([{ "name": "Living Room" }]),
        );
        assert_eq!(
            name,
            vec![TvUpdate::Name {
                id: "tv".to_owned(),
                name: "Living Room".to_owned()
            }]
        );
        assert!(updates_from_bravia_result("tv", "nope", &Value::Null).is_empty());
    }

    #[test]
    fn roku_replies_become_the_updates_they_mean() {
        let info = RokuDeviceInfo {
            power_mode: crate::roku::RokuPowerMode::On,
            friendly_name: Some("Living Room".to_owned()),
            model_name: None,
            is_tv: true,
        };
        assert_eq!(
            updates_from_roku_device_info("tv", &info),
            vec![
                TvUpdate::Power {
                    id: "tv".to_owned(),
                    on: true
                },
                TvUpdate::Name {
                    id: "tv".to_owned(),
                    name: "Living Room".to_owned()
                },
            ]
        );

        let apps = vec![RokuApp {
            id: "12".to_owned(),
            name: "Example".to_owned(),
            kind: "appl".to_owned(),
            version: None,
        }];
        let updates = updates_from_roku_apps("tv", &apps);
        assert_eq!(updates.len(), 2, "apps and sources");
        match &updates[1] {
            TvUpdate::Sources { sources, .. } => {
                assert_eq!(sources[0].source_type, InputSourceType::Application);
                assert_eq!(sources[0].device_type, InputDeviceType::Playback);
            }
            other => panic!("expected sources, got {other:?}"),
        }

        let active = updates_from_roku_active_app("tv", Some(&apps[0]));
        assert_eq!(
            active,
            vec![
                TvUpdate::App {
                    id: "tv".to_owned(),
                    app: Some("Example".to_owned())
                },
                TvUpdate::ActiveSource {
                    id: "tv".to_owned(),
                    identifier: Some(identifier_for("12"))
                },
            ]
        );
        let none = updates_from_roku_active_app("tv", None);
        assert_eq!(
            none,
            vec![
                TvUpdate::App {
                    id: "tv".to_owned(),
                    app: None
                },
                TvUpdate::ActiveSource {
                    id: "tv".to_owned(),
                    identifier: None
                },
            ]
        );

        let player = RokuMediaPlayer {
            state: RokuPlayerState::Play,
            position: None,
            duration: None,
        };
        assert_eq!(
            updates_from_roku_media_player("tv", &player),
            vec![TvUpdate::Transport {
                id: "tv".to_owned(),
                state: PlaybackState::Playing
            }]
        );
    }

    #[test]
    fn a_roku_transport_state_maps_onto_the_normalized_vocabulary() {
        assert_eq!(
            playback_from_roku(RokuPlayerState::Play),
            PlaybackState::Playing
        );
        assert_eq!(
            playback_from_roku(RokuPlayerState::Buffer),
            PlaybackState::Playing
        );
        assert_eq!(
            playback_from_roku(RokuPlayerState::Pause),
            PlaybackState::Paused
        );
        assert_eq!(
            playback_from_roku(RokuPlayerState::Close),
            PlaybackState::Idle
        );
        assert_eq!(
            playback_from_roku(RokuPlayerState::Error),
            PlaybackState::Idle
        );
        assert_eq!(
            playback_from_roku(RokuPlayerState::Unknown),
            PlaybackState::Idle
        );
    }

    #[test]
    fn volume_conversions_reject_ambiguity_rather_than_clamping() {
        assert_eq!(fraction_to_percent(0.0).expect("percent"), 0);
        assert_eq!(fraction_to_percent(0.5).expect("percent"), 50);
        assert_eq!(fraction_to_percent(1.0).expect("percent"), 100);
        for bad in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            assert!(fraction_to_percent(bad).is_err(), "{bad}");
        }
        assert_eq!(percent_to_fraction(50), 0.5);
        assert_eq!(percent_to_fraction(200), 1.0);
    }

    #[test]
    fn power_on_needs_a_hardware_address_where_the_protocol_cannot_do_it() {
        let no_mac = state_with("tv", TvDialect::Webos, None);
        let key = tv_key("tv").expect("key");
        assert!(plan_media_command(&no_mac, &key, &MediaCommand::Play).is_ok());
        assert!(
            plan_tv_request(
                &no_mac,
                &key,
                &TvRequest {
                    action: Some("power_on".to_owned()),
                    ..TvRequest::default()
                }
            )
            .is_err(),
            "webos cannot power on over ssap"
        );

        let with_mac = state_with("tv", TvDialect::Webos, Some("a4:cf:12:34:56:78"));
        let calls = plan_tv_request(
            &with_mac,
            &key,
            &TvRequest {
                action: Some("power_on".to_owned()),
                ..TvRequest::default()
            },
        )
        .expect("plan");
        assert_eq!(calls.len(), 1);
        assert!(matches!(calls[0], TvCall::WakeOnLan { .. }));
    }

    #[test]
    fn power_off_uses_each_dialects_own_command() {
        let request = TvRequest {
            action: Some("power_off".to_owned()),
            ..TvRequest::default()
        };
        let key = tv_key("tv").expect("key");

        for (dialect, expected) in [
            (TvDialect::Webos, "ssap://system/turnOff"),
            (TvDialect::Tizen, "KEY_POWEROFF"),
            (TvDialect::Bravia, "setPowerStatus"),
            (TvDialect::Roku, "/keypress/PowerOff"),
        ] {
            let state = state_with("tv", dialect, None);
            let calls = plan_tv_request(&state, &key, &request).expect("plan");
            assert_eq!(calls.len(), 1, "{dialect}");
            let rendered = format!("{calls:?}");
            assert!(rendered.contains(expected), "{dialect}: {rendered}");
        }
    }

    #[test]
    fn tizen_power_on_without_a_hardware_address_sends_the_power_on_key() {
        let state = state_with("tv", TvDialect::Tizen, None);
        let key = tv_key("tv").expect("key");
        let calls = plan_tv_request(
            &state,
            &key,
            &TvRequest {
                action: Some("power_on".to_owned()),
                ..TvRequest::default()
            },
        )
        .expect("plan");
        assert_eq!(calls.len(), 1);
        match &calls[0] {
            TvCall::WebSocket {
                path,
                query,
                frame,
                expect_reply,
                ..
            } => {
                assert_eq!(path, tizen::REMOTE_CONTROL_PATH);
                assert!(query.starts_with("name="));
                assert!(!query.contains("token"), "the shell adds the token");
                assert!(frame.contains("KEY_POWERON"));
                assert!(!expect_reply);
            }
            other => panic!("expected a websocket call, got {other:?}"),
        }
    }

    #[test]
    fn bravia_power_on_wakes_and_then_sets_the_power_state() {
        let state = state_with("tv", TvDialect::Bravia, Some("a4:cf:12:34:56:78"));
        let key = tv_key("tv").expect("key");
        let calls = plan_tv_request(
            &state,
            &key,
            &TvRequest {
                action: Some("power_on".to_owned()),
                ..TvRequest::default()
            },
        )
        .expect("plan");
        assert_eq!(calls.len(), 2);
        assert!(matches!(calls[0], TvCall::WakeOnLan { .. }));
        match &calls[1] {
            TvCall::Http {
                method,
                path,
                body,
                headers,
                ..
            } => {
                assert_eq!(*method, WireMethod::Post);
                assert_eq!(path, bravia::SYSTEM_PATH);
                assert!(body
                    .as_deref()
                    .is_some_and(|body| body.contains("setPowerStatus")));
                assert!(!headers.iter().any(|(name, _)| name == bravia::PSK_HEADER));
            }
            other => panic!("expected an http call, got {other:?}"),
        }
    }

    #[test]
    fn volume_is_absolute_where_the_protocol_allows_it_and_relative_where_it_does_not() {
        let key = tv_key("tv").expect("key");
        let set = TvRequest {
            level: Some(0.25),
            ..TvRequest::default()
        };
        let step = TvRequest {
            steps: Some(3),
            ..TvRequest::default()
        };

        for dialect in [TvDialect::Webos, TvDialect::Bravia] {
            let state = state_with("tv", dialect, None);
            assert_eq!(plan_tv_request(&state, &key, &set).expect("plan").len(), 1);
            assert!(plan_tv_request(&state, &key, &step).is_err(), "{dialect}");
        }
        for dialect in [TvDialect::Tizen, TvDialect::Roku] {
            let state = state_with("tv", dialect, None);
            assert!(plan_tv_request(&state, &key, &set).is_err(), "{dialect}");
            let calls = plan_tv_request(&state, &key, &step).expect("plan");
            assert_eq!(calls.len(), 3, "{dialect}");
        }

        let down = TvRequest {
            steps: Some(-2),
            ..TvRequest::default()
        };
        let state = state_with("tv", TvDialect::Roku, None);
        let calls = plan_tv_request(&state, &key, &down).expect("plan");
        assert_eq!(calls.len(), 2);
        assert!(format!("{calls:?}").contains("VolumeDown"));

        let capped = TvRequest {
            steps: Some(1000),
            ..TvRequest::default()
        };
        assert_eq!(
            plan_tv_request(&state, &key, &capped).expect("plan").len(),
            MAX_VOLUME_STEPS as usize
        );
        let zero = TvRequest {
            steps: Some(0),
            ..TvRequest::default()
        };
        assert!(plan_tv_request(&state, &key, &zero).is_err());
    }

    #[test]
    fn mute_can_be_expressed_but_unmute_cannot_where_the_protocol_only_toggles() {
        let key = tv_key("tv").expect("key");
        let mute = TvRequest {
            action: Some("mute".to_owned()),
            ..TvRequest::default()
        };
        let unmute = TvRequest {
            action: Some("unmute".to_owned()),
            ..TvRequest::default()
        };

        for dialect in [TvDialect::Webos, TvDialect::Bravia] {
            let state = state_with("tv", dialect, None);
            assert!(plan_tv_request(&state, &key, &mute).is_ok(), "{dialect}");
            assert!(plan_tv_request(&state, &key, &unmute).is_ok(), "{dialect}");
        }
        for dialect in [TvDialect::Tizen, TvDialect::Roku] {
            let state = state_with("tv", dialect, None);
            assert!(plan_tv_request(&state, &key, &mute).is_ok(), "{dialect}");
            assert!(
                plan_tv_request(&state, &key, &unmute).is_err(),
                "{dialect} can only toggle"
            );
        }
    }

    #[test]
    fn remote_keys_map_onto_the_two_key_protocols_and_nowhere_else() {
        let key = tv_key("tv").expect("key");
        let request = TvRequest {
            remote_key: Some(RemoteKeyValue::Code(13)),
            ..TvRequest::default()
        };
        for dialect in [TvDialect::Tizen, TvDialect::Roku] {
            let state = state_with("tv", dialect, None);
            let calls = plan_tv_request(&state, &key, &request).expect("plan");
            assert_eq!(calls.len(), 1, "{dialect}");
        }
        for dialect in [TvDialect::Webos, TvDialect::Bravia] {
            let state = state_with("tv", dialect, None);
            assert!(
                plan_tv_request(&state, &key, &request).is_err(),
                "{dialect}"
            );
        }

        // The two keys no television remote has are refused on both key protocols.
        let next = TvRequest {
            remote_key: Some(RemoteKeyValue::Code(2)),
            ..TvRequest::default()
        };
        for dialect in [TvDialect::Tizen, TvDialect::Roku] {
            let state = state_with("tv", dialect, None);
            assert!(plan_tv_request(&state, &key, &next).is_err(), "{dialect}");
        }

        assert_eq!(tizen_key_for(RemoteKey::Home), Some(TizenKey::Home));
        assert_eq!(roku_key_for(RemoteKey::Menu), Some(roku::RokuKey::Options));
        assert_eq!(tizen_key_for(RemoteKey::NextTrack), None);
        assert_eq!(roku_key_for(RemoteKey::Exit), None);
    }

    #[test]
    fn inputs_and_applications_resolve_by_native_id_name_or_number() {
        let codec = TvCodec::new();
        let mut state = state_with("tv", TvDialect::Webos, None);
        let (next, _) = codec.step(
            &state,
            TvUpdate::Sources {
                id: "tv".to_owned(),
                sources: vec![TvSource {
                    identifier: identifier_for("HDMI_1"),
                    native_id: "HDMI_1".to_owned(),
                    name: "HDMI 1".to_owned(),
                    source_type: InputSourceType::Hdmi,
                    device_type: InputDeviceType::Tv,
                    configured: true,
                }],
            },
        );
        state = next;
        let (state, _) = codec.step(
            &state,
            TvUpdate::Apps {
                id: "tv".to_owned(),
                apps: vec![TvApp {
                    id: "netflix".to_owned(),
                    name: "Netflix".to_owned(),
                }],
            },
        );

        let tv = tv_of(&state, "tv");
        assert_eq!(
            resolve_source(tv, "HDMI_1").expect("native").native_id,
            "HDMI_1"
        );
        assert_eq!(
            resolve_source(tv, "hdmi 1").expect("name").native_id,
            "HDMI_1"
        );
        assert_eq!(
            resolve_source(tv, &identifier_for("HDMI_1").to_string())
                .expect("number")
                .native_id,
            "HDMI_1"
        );
        assert!(resolve_source(tv, "SCART").is_err());
        assert!(resolve_source(tv, "   ").is_err());

        assert_eq!(resolve_app(tv, "netflix").expect("id").id, "netflix");
        assert_eq!(resolve_app(tv, "NETFLIX").expect("name").id, "netflix");
        assert!(resolve_app(tv, "youtube").is_err());

        let empty = TvState::new(TvDialect::Webos);
        assert!(resolve_source(&empty, "HDMI_1").is_err());
        assert!(resolve_app(&empty, "netflix").is_err());
    }

    #[test]
    fn selecting_an_input_uses_each_dialects_own_command() {
        let codec = TvCodec::new();
        let key = tv_key("tv").expect("key");
        let request = TvRequest {
            input: Some("HDMI 1".to_owned()),
            ..TvRequest::default()
        };

        for (dialect, native, expected) in [
            (TvDialect::Webos, "HDMI_1", "switchInput"),
            (TvDialect::Bravia, "extInput:hdmi?port=1", "setPlayContent"),
            (TvDialect::Roku, "12", "/launch/12"),
        ] {
            let mut state = state_with("tv", dialect, None);
            let (next, _) = codec.step(
                &state,
                TvUpdate::Sources {
                    id: "tv".to_owned(),
                    sources: vec![TvSource {
                        identifier: identifier_for(native),
                        native_id: native.to_owned(),
                        name: "HDMI 1".to_owned(),
                        source_type: InputSourceType::Hdmi,
                        device_type: InputDeviceType::Tv,
                        configured: true,
                    }],
                },
            );
            state = next;
            let calls = plan_tv_request(&state, &key, &request).expect("plan");
            assert_eq!(calls.len(), 1, "{dialect}");
            assert!(format!("{calls:?}").contains(expected), "{dialect}");
        }

        let state = state_with("tv", TvDialect::Tizen, None);
        assert!(plan_tv_request(&state, &key, &request).is_err());
    }

    #[test]
    fn launching_an_application_is_expressible_only_where_the_protocol_allows_it() {
        let codec = TvCodec::new();
        let key = tv_key("tv").expect("key");
        let request = TvRequest {
            app: Some("Netflix".to_owned()),
            ..TvRequest::default()
        };

        for (dialect, native, expected) in [
            (TvDialect::Webos, "netflix", "system.launcher/launch"),
            (TvDialect::Roku, "12", "/launch/12"),
        ] {
            let state = state_with("tv", dialect, None);
            let (state, _) = codec.step(
                &state,
                TvUpdate::Apps {
                    id: "tv".to_owned(),
                    apps: vec![TvApp {
                        id: native.to_owned(),
                        name: "Netflix".to_owned(),
                    }],
                },
            );
            let calls = plan_tv_request(&state, &key, &request).expect("plan");
            assert!(format!("{calls:?}").contains(expected), "{dialect}");
        }

        for dialect in [TvDialect::Bravia, TvDialect::Tizen] {
            let state = state_with("tv", dialect, None);
            let (state, _) = codec.step(
                &state,
                TvUpdate::Apps {
                    id: "tv".to_owned(),
                    apps: vec![TvApp {
                        id: "netflix".to_owned(),
                        name: "Netflix".to_owned(),
                    }],
                },
            );
            assert!(
                plan_tv_request(&state, &key, &request).is_err(),
                "{dialect}"
            );
        }
    }

    #[test]
    fn a_toast_is_a_webos_only_verb() {
        let key = tv_key("tv").expect("key");
        let request = TvRequest {
            message: Some("Dinner is ready".to_owned()),
            ..TvRequest::default()
        };
        let state = state_with("tv", TvDialect::Webos, None);
        let calls = plan_tv_request(&state, &key, &request).expect("plan");
        assert!(format!("{calls:?}").contains("createToast"));

        for dialect in [TvDialect::Tizen, TvDialect::Bravia, TvDialect::Roku] {
            let state = state_with("tv", dialect, None);
            assert!(
                plan_tv_request(&state, &key, &request).is_err(),
                "{dialect}"
            );
        }
    }

    #[test]
    fn media_transport_verbs_are_expressible_only_where_the_protocol_has_them() {
        let key = tv_key("tv").expect("key");
        for dialect in [TvDialect::Webos, TvDialect::Tizen] {
            let state = state_with("tv", dialect, None);
            for command in [MediaCommand::Play, MediaCommand::Pause, MediaCommand::Stop] {
                assert!(
                    plan_media_command(&state, &key, &command).is_ok(),
                    "{dialect} {command:?}"
                );
            }
        }
        // A Roku remote has no stop key, so the dialect this adapter speaks cannot express one.
        let state = state_with("tv", TvDialect::Roku, None);
        assert!(plan_media_command(&state, &key, &MediaCommand::Play).is_ok());
        assert!(plan_media_command(&state, &key, &MediaCommand::Pause).is_ok());
        assert!(plan_media_command(&state, &key, &MediaCommand::Stop).is_err());

        let state = state_with("tv", TvDialect::Bravia, None);
        assert!(plan_media_command(&state, &key, &MediaCommand::Play).is_err());
        assert!(plan_media_command(&state, &key, &MediaCommand::Stop).is_err());

        for dialect in TvDialect::all() {
            let state = state_with("tv", *dialect, None);
            assert!(plan_media_command(&state, &key, &MediaCommand::Next).is_err());
            assert!(plan_media_command(&state, &key, &MediaCommand::Previous).is_err());
        }
    }

    #[test]
    fn a_media_command_for_an_unknown_thing_is_refused() {
        let state = state_with("tv", TvDialect::Roku, None);
        let elsewhere = ThingKey::new("lights/one").expect("key");
        assert!(matches!(
            plan_media_command(&state, &elsewhere, &MediaCommand::Play),
            Err(AlgebraError::UnknownThing { .. })
        ));
        let unknown = tv_key("nope").expect("key");
        assert!(matches!(
            plan_media_command(&state, &unknown, &MediaCommand::Play),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn an_optimistic_update_never_claims_what_the_dialect_did_not_report() {
        let state = state_with("tv", TvDialect::Roku, None);
        let tv = tv_of(&state, "tv");
        assert_eq!(
            optimistic_updates("tv", tv, &TvIntent::Power { on: true }),
            vec![TvUpdate::Power {
                id: "tv".to_owned(),
                on: true
            }]
        );
        assert!(
            optimistic_updates(
                "tv",
                tv,
                &TvIntent::SelectInput {
                    input: "HDMI 1".to_owned()
                }
            )
            .is_empty(),
            "an input this television never reported is not acknowledged"
        );
        assert!(
            optimistic_updates(
                "tv",
                tv,
                &TvIntent::RemoteKey {
                    key: RemoteKey::Home
                }
            )
            .is_empty(),
            "a key press changes no state this adapter can name"
        );
        assert_eq!(
            optimistic_updates("tv", tv, &TvIntent::SetVolume { fraction: 0.5 }),
            vec![TvUpdate::Volume {
                id: "tv".to_owned(),
                percent: 50
            }]
        );
        assert!(optimistic_updates("tv", tv, &TvIntent::SetVolume { fraction: 2.0 }).is_empty());
    }

    #[test]
    fn the_status_payload_is_counts_and_booleans_only() {
        let codec = TvCodec::new();
        let mut state = TvCodecState::default();
        for update in [
            configured("a", TvDialect::Roku, Some("a4:cf:12:34:56:78")),
            configured("b", TvDialect::Tizen, None),
            TvUpdate::Paired {
                id: "a".to_owned(),
                paired: true,
            },
            TvUpdate::WakeSent { id: "a".to_owned() },
            TvUpdate::PollFailed {
                id: Some("b".to_owned()),
            },
        ] {
            let (next, _) = codec.step(&state, update);
            state = next;
        }

        let payload = status_payload(&state);
        assert_eq!(payload["tvs"], 2);
        assert_eq!(payload["paired_tvs"], 1);
        assert_eq!(payload["wake_packets_sent"], 1);
        assert_eq!(payload["consecutive_failures"], 1);
        assert_eq!(payload["last_poll_ok"], false);
        assert_eq!(payload["degraded"], true);
        for (field, value) in payload.as_object().expect("an object") {
            assert!(
                value.is_number() || value.is_boolean() || value.is_null(),
                "{field} must be a count or a flag: {value}"
            );
        }

        let (state, _) = codec.step(&state, TvUpdate::PollSucceeded);
        let payload = status_payload(&state);
        assert_eq!(payload["consecutive_failures"], 0);
        assert_eq!(payload["degraded"], false);
        assert_eq!(payload["last_poll_ok"], true);
    }

    #[test]
    fn the_reducer_is_a_function_replaying_to_the_same_result() {
        let codec = TvCodec::new();
        let updates = vec![
            configured("tv", TvDialect::Roku, None),
            TvUpdate::Power {
                id: "tv".to_owned(),
                on: true,
            },
            TvUpdate::Volume {
                id: "tv".to_owned(),
                percent: 10,
            },
            TvUpdate::PollSucceeded,
        ];

        let run = |seed: &TvCodecState| {
            let mut state = seed.clone();
            let mut all = Vec::new();
            for update in updates.clone() {
                let (next, deltas) = codec.step(&state, update);
                state = next;
                all.extend(deltas);
            }
            (state, all)
        };

        let first = run(&TvCodecState::default());
        let second = run(&TvCodecState::default());
        assert_eq!(first, second, "the same inputs replay to the same outputs");
        // The seed is untouched: `step` takes it by reference.
        assert_eq!(TvCodecState::default().tvs.len(), 0);
    }

    #[test]
    fn the_tv_schemas_are_the_two_a_television_advertises() {
        let schemas = tv_schemas();
        assert_eq!(schemas.len(), 2);
        assert_eq!(schemas[0].as_str(), MEDIA_PLAYER_SCHEMA_TAG);
        assert_eq!(schemas[1].as_str(), TV_SCHEMA_TAG);
        assert_eq!(crate::schema::TV_REQUEST_SCHEMA_TAG, "tv.request@1");
    }
}
