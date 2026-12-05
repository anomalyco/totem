//! The pure `media_player@1` vocabulary: schema, normalized state and commands.
//!
//! Everything in this module is a function from values to values. No clock, no socket, no
//! filesystem, no lock: a normalized [`MediaPlayerState`] is produced from whatever shape a
//! vendor reports, and a [`MediaCommand`] is validated before it can become an actuator
//! request.
//!
//! # One schema, two shapes
//!
//! `media_player@1` is both the schema of the facts this adapter emits and the schema of the
//! control requests it accepts, exactly the way `cover@1` carries a position and an `action`
//! in one versioned name. [`media_player_json_schema`] therefore documents both shapes as a
//! `oneOf`: a state object and a command object. A schema that described only the state would
//! make every valid command violate the adapter's own declaration.
//!
//! # The adapter's own status
//!
//! `media_player@1` describes *players*. It says nothing about the adapter itself, so a source
//! that exhausts the adapter's lifetime player budget, or a transport that keeps failing, was
//! invisible on the bus. [`media_status_json_schema`] and [`MediaStatusState`] are the second
//! schema this module owns, `media.status@1`: **the adapter's own view of its transport, not a
//! player**. It carries no vendor text at all — only counts and booleans the codec computed
//! itself — and it is what makes the budget and the transport health observable (if a
//! feature does something, it emits an event saying so).
//!
//! # Untrusted text is data
//!
//! A title, an artist, an app name or a source name arrives from a player, a cloud endpoint
//! or a bridge. It is copied verbatim into the payload, but only after
//! [`sanitize_text`] has stripped control and bidirectional-override characters and capped the
//! length. Nothing a player reports is ever interpreted as an instruction by this crate.
//!
//! # Numbers
//!
//! Volume is normalized to `0.0..=1.0`. A non-finite number is dropped rather than
//! propagated, because JSON cannot express `NaN` and a `NaN` in a payload would poison every
//! consumer downstream. Out-of-range *commands* are rejected instead of clamped, so an
//! ambiguous request never actuates a speaker at a level nobody asked for.
//!
//! The schema this module describes is the normalized one Totem flows see; vendor dialects
//! live in [`super::codec`].

use serde::{Deserialize, Serialize};

use totem_adapter_sdk::pure::AlgebraError;

/// Canonical schema tag every player thing advertises and every command uses.
pub const MEDIA_PLAYER_SCHEMA_TAG: &str = "media_player@1";

/// Canonical schema tag of the adapter's own status thing.
///
/// This is deliberately a *different* schema from [`MEDIA_PLAYER_SCHEMA_TAG`]: a player thing
/// describes one player, while `media.status@1` describes this adapter's view of its own
/// transport and of the budget it spends mounting players.
pub const MEDIA_STATUS_SCHEMA_TAG: &str = "media.status@1";

/// Maximum length, in characters, of any free-text field copied from a player.
///
/// The cap is in characters rather than bytes so a multi-byte title is never cut in the
/// middle of a code point.
pub const MAX_TEXT_CHARS: usize = 256;

/// Maximum length, in bytes, of a vendor playback-state word that is compared.
///
/// No vendor uses a state word anywhere near this long, so a longer string is answered
/// without being lowercased or copied at all.
pub const MAX_VENDOR_WORD_CHARS: usize = 32;

/// Maximum length, in bytes, of a `media_player@1` action word that is compared.
///
/// Every action word is far shorter, so a longer string is rejected without being echoed into
/// an error message.
const MAX_ACTION_WORD_CHARS: usize = 32;

/// Returns the JSON Schema describing a `media_player@1` payload.
///
/// One versioned schema carries both shapes this adapter speaks, the way `cover@1` carries a
/// position and an `action`: the **state** facts this adapter emits and the **command**
/// requests it accepts. Both are documented as a `oneOf`, so a valid command no longer
/// violates the adapter's own declared schema.
///
/// The registered definition is the shared one in
/// `totem_adapter_sdk::schemas::media_player_schema`, which every media adapter (and HomeKit
/// televisions) registers; this pure copy describes the same document, and a host test keeps
/// the two equal.
///
/// The state branch requires `state` (this adapter always sends `muted` too; a television
/// that cannot say whether it is muted leaves it out), allows no other property, and bounds
/// `volume` to `0.0..=1.0` and every text field to [`MAX_TEXT_CHARS`]. The command branch
/// requires `action`, enumerates every accepted action word, and names only the two
/// parameters any action takes — `volume` for `set_volume` and `source` for `select_source`.
/// A parameter an action does not accept is rejected by
/// [`MediaCommand`]'s deserializer, not merely undocumented here.
///
/// The schema is a plain [`serde_json::Value`] so this module stays pure: the
/// [`Schema`](totem_adapter_sdk::totem_core::Schema) descriptor that wraps it (with its
/// `retained` flag and `SafetyClass`) is built by the host module.
#[must_use]
pub fn media_player_json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "title": MEDIA_PLAYER_SCHEMA_TAG,
        "description": "Normalized media player state facts and control requests",
        "oneOf": [
            {
                "title": "state",
                "description": "A media_player@1 fact: the normalized state of one player",
                "type": "object",
                "required": ["state"],
                "additionalProperties": false,
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["playing", "paused", "idle", "off"]
                    },
                    "volume": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "muted": { "type": "boolean" },
                    "title": { "type": "string", "maxLength": MAX_TEXT_CHARS },
                    "artist": { "type": "string", "maxLength": MAX_TEXT_CHARS },
                    "app": { "type": "string", "maxLength": MAX_TEXT_CHARS },
                    "source": { "type": "string", "maxLength": MAX_TEXT_CHARS }
                }
            },
            {
                "title": "command",
                "description": "A media_player@1 request: one action for one player",
                "type": "object",
                "required": ["action"],
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "play",
                            "pause",
                            "stop",
                            "next",
                            "previous",
                            "set_volume",
                            "mute",
                            "unmute",
                            "select_source"
                        ]
                    },
                    "volume": {
                        "description": "Only set_volume accepts this parameter",
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0
                    },
                    "source": {
                        "description": "Only select_source accepts this parameter",
                        "type": "string",
                        "maxLength": MAX_TEXT_CHARS
                    }
                }
            }
        ]
    })
}

/// Returns the JSON Schema describing a `media.status@1` payload.
///
/// This schema describes **the adapter's own view of its transport, not a player**. Nothing in
/// it is vendor text: every field is a count or a boolean the codec computed for itself, so a
/// hostile player cannot write into it.
///
/// Every property is required and no other property is allowed, so a consumer can rely on the
/// whole picture being present:
///
/// - `snapshot_players`, `published_players` and `skipped_players` describe the frame this
///   status was folded from — how many players the transport reported, how many became
///   `media_player@1` facts, and how many ids were refused (unsafe, duplicate, past the
///   per-snapshot cap or past the lifetime budget);
/// - `lifetime_players` and `lifetime_budget` expose how much of the lifetime budget is spent,
///   and `budget_exhausted` says whether it is spent entirely — the signal that turns "new
///   players are being dropped" from silence into a fact;
/// - `consecutive_failures`, `last_snapshot_ok` and `degraded` expose the transport health the
///   host observed, so a failing endpoint is visible on the bus instead of looking like a
///   quiet one.
///
/// As with [`media_player_json_schema`], the schema is a plain [`serde_json::Value`] so this
/// module stays pure; the bus-facing flags live in the host module.
#[must_use]
pub fn media_status_json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "title": MEDIA_STATUS_SCHEMA_TAG,
        "description": "The media adapter's own view of its transport and player budget; not a player",
        "required": [
            "snapshot_players",
            "published_players",
            "skipped_players",
            "lifetime_players",
            "lifetime_budget",
            "budget_exhausted",
            "consecutive_failures",
            "last_snapshot_ok",
            "degraded"
        ],
        "additionalProperties": false,
        "properties": {
            "snapshot_players": {
                "description": "Players the transport reported in this frame; zero for a health-only frame",
                "type": "integer",
                "minimum": 0
            },
            "published_players": {
                "description": "Players this frame published as media_player@1 facts",
                "type": "integer",
                "minimum": 0
            },
            "skipped_players": {
                "description": "Ids this frame refused: not one safe segment, duplicate, past a cap or past the lifetime budget",
                "type": "integer",
                "minimum": 0
            },
            "lifetime_players": {
                "description": "Distinct player ids this run has ever mounted",
                "type": "integer",
                "minimum": 0
            },
            "lifetime_budget": {
                "description": "Most distinct player ids this run will ever mount",
                "type": "integer",
                "minimum": 1
            },
            "budget_exhausted": {
                "description": "True once the lifetime budget is fully spent, so no new id can ever be mounted",
                "type": "boolean"
            },
            "consecutive_failures": {
                "description": "Snapshot attempts that failed in a row since the last success",
                "type": "integer",
                "minimum": 0
            },
            "last_snapshot_ok": {
                "description": "Whether the most recent snapshot attempt succeeded",
                "type": "boolean"
            },
            "degraded": {
                "description": "True while the transport is failing or has failed since the last success",
                "type": "boolean"
            }
        }
    })
}

/// One `media.status@1` payload: this adapter's view of its own transport.
///
/// It is a value like [`MediaPlayerState`]: built by the pure codec from a frame plus the
/// state it already keeps, and serialized by [`MediaStatusState::to_value`]. It never carries
/// a title, an artist or any other string a player could write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaStatusState {
    /// Players the transport reported in this frame.
    ///
    /// Zero for a health-only frame: no snapshot was obtained, so nothing was reported.
    pub snapshot_players: usize,
    /// Players this frame published as `media_player@1` facts.
    pub published_players: usize,
    /// Ids this frame refused — not one safe segment, duplicate, past the per-snapshot cap, or
    /// past the lifetime budget.
    pub skipped_players: usize,
    /// Distinct player ids this run has ever mounted.
    pub lifetime_players: usize,
    /// Most distinct player ids this run will ever mount.
    pub lifetime_budget: usize,
    /// Whether the lifetime budget is fully spent, so no unseen id can ever be mounted.
    pub budget_exhausted: bool,
    /// Snapshot attempts that failed in a row since the last success.
    pub consecutive_failures: usize,
    /// Whether the most recent snapshot attempt succeeded.
    pub last_snapshot_ok: bool,
    /// Whether the transport is currently failing.
    pub degraded: bool,
}

impl MediaStatusState {
    /// Serializes the payload as the JSON value a `media.status@1` fact carries.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] if the value cannot be represented as JSON. Every field is a
    /// count or a boolean, so it always can; the error path exists so no serialization failure
    /// can panic.
    pub fn to_value(&self) -> Result<serde_json::Value, AlgebraError> {
        serde_json::to_value(self).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })
    }
}

/// Normalized playback state of a player.
///
/// The four words are the whole vocabulary: a player that reports something else is
/// reported as [`PlaybackState::Idle`] rather than being guessed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlaybackState {
    /// Media is advancing.
    Playing,
    /// Media is held at a position.
    Paused,
    /// The player is reachable but not playing anything.
    #[default]
    Idle,
    /// The player is powered down or asleep.
    Off,
}

impl PlaybackState {
    /// Returns the wire word for this state, as used in `media_player@1` payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Playing => "playing",
            Self::Paused => "paused",
            Self::Idle => "idle",
            Self::Off => "off",
        }
    }

    /// Maps a vendor state word onto the normalized vocabulary.
    ///
    /// Matching is case-insensitive and ignores surrounding whitespace. Words that are not
    /// recognised — including `idle`, `standby` and `unknown` — become
    /// [`PlaybackState::Idle`], so an unknown player state is visible as "not playing"
    /// instead of being invented.
    ///
    /// Every recognised word is at most [`MAX_VENDOR_WORD_CHARS`] bytes, so a longer string
    /// is answered without being copied or lowercased at all.
    #[must_use]
    pub fn from_vendor_word(word: &str) -> Self {
        let trimmed = word.trim();
        if trimmed.len() > MAX_VENDOR_WORD_CHARS {
            return Self::Idle;
        }
        let lower = trimmed.to_ascii_lowercase();

        match lower.as_str() {
            "playing" | "play" | "on" | "buffering" | "loading" | "transitioning" => Self::Playing,
            "paused" | "pause" | "stopped" | "stop" => Self::Paused,
            "off" | "powered_off" | "powered off" | "sleep" | "sleeping" => Self::Off,
            _ => Self::Idle,
        }
    }
}

/// One normalized `media_player@1` payload.
///
/// Fields the player did not report are `None` and are omitted from the wire form, so a fact
/// never claims to know a volume it was not told.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaPlayerState {
    /// Normalized playback state.
    #[serde(default)]
    pub state: PlaybackState,
    /// Normalized volume in `0.0..=1.0`, when the player reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<f64>,
    /// Whether output is muted.
    #[serde(default)]
    pub muted: bool,
    /// Title of what is playing, verbatim from the player.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Artist of what is playing, verbatim from the player.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    /// Application or service producing the media.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Selected input or source (`hdmi-1`, `line-in`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl MediaPlayerState {
    /// Returns a copy with every field inside the schema's bounds.
    ///
    /// Volume is clamped into `0.0..=1.0` (and dropped when it is not finite) and every text
    /// field is passed through [`sanitize_text`]. Applying this twice changes nothing, so it
    /// is safe to call on an already normalized value.
    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            state: self.state,
            volume: normalize_volume(self.volume),
            muted: self.muted,
            title: sanitize_text(self.title.as_deref()),
            artist: sanitize_text(self.artist.as_deref()),
            app: sanitize_text(self.app.as_deref()),
            source: sanitize_text(self.source.as_deref()),
        }
    }

    /// Serializes the payload as the JSON value a `media_player@1` fact carries.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] if the value cannot be represented as JSON. A normalized
    /// payload always can; the error path exists so no serialization failure can panic.
    pub fn to_value(&self) -> Result<serde_json::Value, AlgebraError> {
        serde_json::to_value(self).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })
    }
}

/// A command a flow may ask a player to perform.
///
/// The wire form is internally tagged by `action`, so a request reads
/// `{"action":"set_volume","volume":0.5}`, and serialization always produces exactly that
/// shape.
///
/// # Why deserialization is hand-written
///
/// `#[serde(deny_unknown_fields)]` on an internally tagged enum is silently ignored for the
/// unit variants, so `{"action":"play","volume":0.9,"source":"x","bogus":1}` used to
/// deserialize into [`MediaCommand::Play`] and execute. Deserialization therefore goes through
/// a private wire struct (`MediaCommandWire`), a plain struct where `deny_unknown_fields` does
/// apply, and the per-action parameter check lives in its `TryFrom`.
///
/// Two different rejections follow from that, and both are refusals before anything is
/// performed:
///
/// - an unknown field, an unknown action, a missing required parameter or a parameter the
///   action does not accept fails *deserialization*. The underlying value is an
///   [`AlgebraError::UnsupportedCommand`]; the SDK interpreter reports a failed command
///   deserialization as `invalid_command`, and no frame is ever produced;
/// - a volume outside `0.0..=1.0` (or not finite) and an empty, oversized or unprintable
///   source name still deserialize and are rejected by [`MediaCommand::normalized`], which the
///   interpreter reports as `unsupported_command`.
///
/// Volume is rejected rather than clamped: an ambiguous request must never actuate a player at
/// a level nobody asked for.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MediaCommand {
    /// Start or resume playback.
    Play,
    /// Hold playback at the current position.
    Pause,
    /// Stop playback and return to idle.
    Stop,
    /// Skip to the next item.
    Next,
    /// Skip to the previous item.
    Previous,
    /// Set the output volume, normalized to `0.0..=1.0`.
    SetVolume {
        /// Requested volume.
        volume: f64,
    },
    /// Mute the output.
    Mute,
    /// Unmute the output.
    Unmute,
    /// Select an input or source by name.
    SelectSource {
        /// Requested source name.
        source: String,
    },
}

/// The wire form of a [`MediaCommand`]: `action` plus the two parameters any action may carry.
///
/// This is a plain struct on purpose. `deny_unknown_fields` is honoured here, so a payload
/// naming anything the schema does not document — `{"action":"play","bogus":1}` — is rejected
/// before a [`MediaCommand`] value exists. The parameters are typed as `Option<Option<T>>` so
/// "absent" stays distinguishable from "present and null": without that,
/// `{"action":"play","volume":null}` would read as a parameter-free command.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediaCommandWire {
    /// The action word, for example `play` or `set_volume`.
    action: String,
    /// The requested volume, when the payload names one.
    #[serde(default, deserialize_with = "present_parameter")]
    volume: Option<Option<f64>>,
    /// The requested source name, when the payload names one.
    #[serde(default, deserialize_with = "present_parameter")]
    source: Option<Option<String>>,
}

/// Reads an optional wire parameter as "absent" / "present and null" / "present and typed".
///
/// A bare `Option<T>` cannot express the middle case, because serde reads an explicit `null`
/// as `None`.
fn present_parameter<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl TryFrom<MediaCommandWire> for MediaCommand {
    type Error = AlgebraError;

    fn try_from(wire: MediaCommandWire) -> Result<Self, AlgebraError> {
        let MediaCommandWire {
            action,
            volume,
            source,
        } = wire;

        // A hostile action word is rejected without being echoed into an error message.
        if action.len() > MAX_ACTION_WORD_CHARS {
            return Err(unsupported(
                "media action word is longer than any known action",
            ));
        }

        let parameterless = match action.as_str() {
            "play" => Some(Self::Play),
            "pause" => Some(Self::Pause),
            "stop" => Some(Self::Stop),
            "next" => Some(Self::Next),
            "previous" => Some(Self::Previous),
            "mute" => Some(Self::Mute),
            "unmute" => Some(Self::Unmute),
            _ => None,
        };
        if let Some(command) = parameterless {
            if volume.is_some() || source.is_some() {
                return Err(unsupported(format!(
                    "media action '{action}' takes no parameters"
                )));
            }
            return Ok(command);
        }

        match action.as_str() {
            "set_volume" => {
                if source.is_some() {
                    return Err(unsupported(
                        "media action 'set_volume' does not accept a source parameter",
                    ));
                }
                match volume {
                    Some(Some(volume)) => Ok(Self::SetVolume { volume }),
                    Some(None) => Err(unsupported(
                        "media action 'set_volume' needs a numeric volume",
                    )),
                    None => Err(unsupported(
                        "media action 'set_volume' requires a volume parameter",
                    )),
                }
            }
            "select_source" => {
                if volume.is_some() {
                    return Err(unsupported(
                        "media action 'select_source' does not accept a volume parameter",
                    ));
                }
                match source {
                    Some(Some(source)) => Ok(Self::SelectSource { source }),
                    Some(None) => Err(unsupported(
                        "media action 'select_source' needs a source name",
                    )),
                    None => Err(unsupported(
                        "media action 'select_source' requires a source parameter",
                    )),
                }
            }
            other => Err(unsupported(format!("unknown media action '{other}'"))),
        }
    }
}

impl<'de> Deserialize<'de> for MediaCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = MediaCommandWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(serde::de::Error::custom)
    }
}

impl MediaCommand {
    /// Checks that the command can be expressed, without changing it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when a volume is not a finite number inside
    /// `0.0..=1.0`, or when a source name is empty, oversized or consists only of characters
    /// that would be stripped anyway.
    pub fn validate(&self) -> Result<(), AlgebraError> {
        self.normalized().map(|_| ())
    }

    /// Returns the command with its free text sanitized and its numbers checked.
    ///
    /// This is the form a transport should send: the volume is guaranteed finite and in
    /// range, and the source name is bounded and free of control characters.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`], as for [`MediaCommand::validate`].
    pub fn normalized(&self) -> Result<Self, AlgebraError> {
        match self {
            Self::SetVolume { volume } => {
                if !volume.is_finite() || !(0.0..=1.0).contains(volume) {
                    return Err(unsupported(format!(
                        "volume must be a finite number within 0.0..=1.0, got {volume}"
                    )));
                }
                Ok(Self::SetVolume { volume: *volume })
            }
            Self::SelectSource { source } => {
                if source.chars().count() > MAX_TEXT_CHARS {
                    return Err(unsupported(format!(
                        "source name must be at most {MAX_TEXT_CHARS} characters"
                    )));
                }
                match sanitize_text(Some(source.as_str())) {
                    Some(clean) => Ok(Self::SelectSource { source: clean }),
                    None => Err(unsupported(
                        "source name must contain at least one printable character",
                    )),
                }
            }
            other => Ok(other.clone()),
        }
    }
}

/// Clamps a reported volume into `0.0..=1.0`, dropping anything that is not finite.
///
/// `None` in, `None` out: a player that reports no volume is not guessed at.
#[must_use]
pub fn normalize_volume(raw: Option<f64>) -> Option<f64> {
    match raw {
        Some(value) if value.is_finite() => Some(value.clamp(0.0, 1.0)),
        _ => None,
    }
}

/// Normalizes a volume reported as a percentage (`0.0..=100.0`) into `0.0..=1.0`.
#[must_use]
pub fn normalize_volume_percent(raw: Option<f64>) -> Option<f64> {
    normalize_volume(raw.map(|percent| percent / 100.0))
}

/// Copies untrusted text into a bounded, printable string.
///
/// Control characters (including newline, tab and NUL) and bidirectional-override characters
/// are removed, the result is capped at [`MAX_TEXT_CHARS`] characters, and a string that is
/// empty or only whitespace afterwards becomes `None` so the field is omitted entirely.
///
/// The cap is applied while copying, so a hostile multi-megabyte title allocates a few
/// hundred bytes rather than a copy of the input.
#[must_use]
pub fn sanitize_text(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let mut out = String::new();
    let mut kept = 0usize;
    for ch in raw.chars() {
        if is_forbidden_char(ch) {
            continue;
        }
        if kept == MAX_TEXT_CHARS {
            break;
        }
        out.push(ch);
        kept += 1;
    }
    if out.trim().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Returns `true` for characters that must never survive into a payload.
///
/// This covers the C0/C1 control range plus the Unicode line/paragraph separators and the
/// bidirectional overrides, which can make a title render as something other than what it
/// contains.
#[must_use]
pub fn is_forbidden_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(raw: &str) -> Result<MediaCommand, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// The state branch of the documented `oneOf`.
    fn state_branch() -> serde_json::Value {
        media_player_json_schema()["oneOf"][0].clone()
    }

    /// The command branch of the documented `oneOf`.
    fn command_branch() -> serde_json::Value {
        media_player_json_schema()["oneOf"][1].clone()
    }

    #[test]
    fn json_schema_declares_the_normalized_payload() {
        let schema = media_player_json_schema();
        assert_eq!(schema["type"], "object");

        let state = state_branch();
        assert_eq!(state["type"], "object");
        assert_eq!(
            state["required"],
            serde_json::json!(["state"]),
            "state is always present"
        );
        assert_eq!(
            state["properties"]["state"]["enum"],
            serde_json::json!(["playing", "paused", "idle", "off"])
        );
        assert_eq!(state["properties"]["volume"]["minimum"], 0.0);
        assert_eq!(state["properties"]["volume"]["maximum"], 1.0);
        assert_eq!(
            state["properties"]["title"]["maxLength"],
            MAX_TEXT_CHARS as u64
        );
        assert_eq!(state["additionalProperties"], false);
    }

    #[test]
    fn json_schema_describes_both_the_state_and_the_command_shapes() {
        let schema = media_player_json_schema();
        let branches = schema["oneOf"]
            .as_array()
            .expect("the schema documents both shapes as a oneOf");
        assert_eq!(branches.len(), 2, "one state branch, one command branch");

        // The state facts this adapter emits.
        let state = state_branch();
        for property in [
            "state", "volume", "muted", "title", "artist", "app", "source",
        ] {
            assert!(
                state["properties"].get(property).is_some(),
                "the state branch must document {property}"
            );
        }

        // The control requests this adapter accepts.
        let command = command_branch();
        assert_eq!(command["type"], "object");
        assert_eq!(command["required"], serde_json::json!(["action"]));
        assert_eq!(command["additionalProperties"], false);
        assert_eq!(
            command["properties"]["action"]["enum"],
            serde_json::json!([
                "play",
                "pause",
                "stop",
                "next",
                "previous",
                "set_volume",
                "mute",
                "unmute",
                "select_source"
            ]),
            "every accepted action is named in the schema"
        );
        assert_eq!(command["properties"]["volume"]["minimum"], 0.0);
        assert_eq!(command["properties"]["volume"]["maximum"], 1.0);
        assert_eq!(
            command["properties"]["source"]["maxLength"],
            MAX_TEXT_CHARS as u64
        );

        // A rendered view of the whole schema mentions both shapes, so a reviewer reading the
        // descriptor alone can see that one versioned name carries facts and requests.
        let rendered = schema.to_string();
        assert!(rendered.contains("\"muted\""), "{rendered}");
        assert!(rendered.contains("\"action\""), "{rendered}");
        assert!(rendered.contains("set_volume"), "{rendered}");
    }

    #[test]
    fn the_status_schema_declares_every_field_the_codec_publishes() {
        let schema = media_status_json_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["title"], MEDIA_STATUS_SCHEMA_TAG);
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["required"],
            serde_json::json!([
                "snapshot_players",
                "published_players",
                "skipped_players",
                "lifetime_players",
                "lifetime_budget",
                "budget_exhausted",
                "consecutive_failures",
                "last_snapshot_ok",
                "degraded"
            ]),
            "every field is required, so a consumer always sees the whole picture"
        );
        for property in [
            "snapshot_players",
            "published_players",
            "skipped_players",
            "lifetime_players",
            "lifetime_budget",
            "budget_exhausted",
            "consecutive_failures",
            "last_snapshot_ok",
            "degraded",
        ] {
            assert!(
                schema["properties"].get(property).is_some(),
                "the status schema must document {property}"
            );
        }
        assert_eq!(schema["properties"]["budget_exhausted"]["type"], "boolean");
        assert_eq!(schema["properties"]["lifetime_budget"]["type"], "integer");
    }

    #[test]
    fn the_status_payload_matches_its_own_schema_and_carries_no_vendor_text() {
        let status = MediaStatusState {
            snapshot_players: 3,
            published_players: 2,
            skipped_players: 1,
            lifetime_players: 7,
            lifetime_budget: 256,
            budget_exhausted: false,
            consecutive_failures: 0,
            last_snapshot_ok: true,
            degraded: false,
        };
        let value = status.to_value().expect("serializes");
        let schema = media_status_json_schema();
        let required = schema["required"].as_array().expect("required list");
        for field in required {
            let field = field.as_str().expect("field name");
            assert!(
                value.get(field).is_some(),
                "the payload must carry {field}: {value}"
            );
        }
        for (field, _) in value.as_object().expect("an object") {
            assert!(
                schema["properties"].get(field).is_some(),
                "the payload must not name {field}, which the schema does not document"
            );
        }
        assert_eq!(value["snapshot_players"], 3);
        assert_eq!(value["skipped_players"], 1);
        assert_eq!(value["budget_exhausted"], false);

        // Nothing a player wrote can appear here: the payload is counts and booleans only.
        for field in value.as_object().expect("an object").values() {
            assert!(
                field.is_number() || field.is_boolean(),
                "a status field must be a count or a flag: {field}"
            );
        }
    }

    #[test]
    fn the_status_payload_round_trips_and_rejects_unknown_fields() {
        let status = MediaStatusState {
            snapshot_players: 1,
            published_players: 1,
            skipped_players: 0,
            lifetime_players: 1,
            lifetime_budget: 256,
            budget_exhausted: true,
            consecutive_failures: 4,
            last_snapshot_ok: false,
            degraded: true,
        };
        let value = status.to_value().expect("serializes");
        let decoded: MediaStatusState =
            serde_json::from_value(value).expect("the status payload deserializes");
        assert_eq!(decoded, status);
        assert!(
            serde_json::from_str::<MediaStatusState>(r#"{"snapshot_players":1}"#).is_err(),
            "a partial status payload must not deserialize"
        );
        assert!(
            serde_json::from_value::<MediaStatusState>(serde_json::json!({
                "snapshot_players": 1,
                "published_players": 1,
                "skipped_players": 0,
                "lifetime_players": 1,
                "lifetime_budget": 256,
                "budget_exhausted": false,
                "consecutive_failures": 0,
                "last_snapshot_ok": true,
                "degraded": false,
                "title": "vendor text"
            }))
            .is_err(),
            "an unknown field must not deserialize into a status payload"
        );
    }

    #[test]
    fn vendor_words_map_onto_the_normalized_vocabulary() {
        for word in [
            "playing",
            "PLAYING",
            " Play ",
            "play",
            "on",
            "ON",
            "buffering",
            "loading",
            "transitioning",
        ] {
            assert_eq!(
                PlaybackState::from_vendor_word(word),
                PlaybackState::Playing,
                "{word}"
            );
        }
        for word in ["paused", "PAUSE", "stopped", "stop"] {
            assert_eq!(
                PlaybackState::from_vendor_word(word),
                PlaybackState::Paused,
                "{word}"
            );
        }
        for word in [
            "off",
            "OFF",
            "powered_off",
            "powered off",
            "sleep",
            "sleeping",
        ] {
            assert_eq!(
                PlaybackState::from_vendor_word(word),
                PlaybackState::Off,
                "{word}"
            );
        }
        for word in [
            "idle",
            "standby",
            "unknown",
            "",
            "  ",
            "something-else",
            "onn",
        ] {
            assert_eq!(
                PlaybackState::from_vendor_word(word),
                PlaybackState::Idle,
                "{word}"
            );
        }
    }

    #[test]
    fn a_hostile_state_word_is_bounded_not_copied() {
        // A word padded with whitespace is still the word: trimming costs no allocation.
        let padded = format!("playing{}", " ".repeat(100_000));
        assert_eq!(
            PlaybackState::from_vendor_word(&padded),
            PlaybackState::Playing
        );
        // A string that merely starts with a known word is not that word, and is answered
        // without being lowercased or copied.
        let huge = "playing".repeat(100_000);
        assert_eq!(PlaybackState::from_vendor_word(&huge), PlaybackState::Idle);
        let huge_unknown = "x".repeat(1_000_000);
        assert_eq!(
            PlaybackState::from_vendor_word(&huge_unknown),
            PlaybackState::Idle
        );
        assert_eq!(
            PlaybackState::from_vendor_word(&"a".repeat(MAX_VENDOR_WORD_CHARS)),
            PlaybackState::Idle
        );
    }

    #[test]
    fn playback_state_round_trips_through_its_wire_words() {
        for state in [
            PlaybackState::Playing,
            PlaybackState::Paused,
            PlaybackState::Idle,
            PlaybackState::Off,
        ] {
            let encoded = serde_json::to_value(state).expect("state serializes");
            assert_eq!(encoded, serde_json::json!(state.as_str()));
            let decoded: PlaybackState =
                serde_json::from_value(encoded).expect("state deserializes");
            assert_eq!(decoded, state);
        }
        assert_eq!(PlaybackState::default(), PlaybackState::Idle);
    }

    #[test]
    fn volume_is_clamped_and_non_finite_values_are_dropped() {
        assert_eq!(normalize_volume(Some(0.5)), Some(0.5));
        assert_eq!(normalize_volume(Some(-3.0)), Some(0.0));
        assert_eq!(normalize_volume(Some(42.0)), Some(1.0));
        assert_eq!(normalize_volume(None), None);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(normalize_volume(Some(bad)), None, "{bad}");
        }
        assert_eq!(normalize_volume_percent(Some(50.0)), Some(0.5));
        assert_eq!(normalize_volume_percent(Some(500.0)), Some(1.0));
        assert_eq!(normalize_volume_percent(Some(f64::NAN)), None);
    }

    #[test]
    fn text_is_capped_and_control_characters_are_stripped() {
        assert_eq!(
            sanitize_text(Some("Track\u{0} One\n")),
            Some("Track One".to_string())
        );
        assert_eq!(sanitize_text(Some("   ")), None);
        assert_eq!(sanitize_text(Some("")), None);
        assert_eq!(sanitize_text(None), None);
        assert_eq!(
            sanitize_text(Some("a\u{202E}b")),
            Some("ab".to_string()),
            "bidi overrides are removed"
        );

        let long = "é".repeat(MAX_TEXT_CHARS * 4);
        let capped = sanitize_text(Some(&long)).expect("text survives");
        assert_eq!(capped.chars().count(), MAX_TEXT_CHARS);
        assert!(capped.chars().all(|ch| ch == 'é'));
    }

    #[test]
    fn normalized_state_sanitizes_every_field() {
        let raw = MediaPlayerState {
            state: PlaybackState::Playing,
            volume: Some(f64::INFINITY),
            muted: true,
            title: Some("Ti\u{0}tle".to_string()),
            artist: Some("\n".to_string()),
            app: None,
            source: Some("hdmi-1".to_string()),
        };
        assert_eq!(
            raw.normalized(),
            MediaPlayerState {
                state: PlaybackState::Playing,
                volume: None,
                muted: true,
                title: Some("Title".to_string()),
                artist: None,
                app: None,
                source: Some("hdmi-1".to_string()),
            }
        );
    }

    #[test]
    fn state_serializes_only_what_it_knows() {
        let minimal = MediaPlayerState::default();
        assert_eq!(
            minimal.to_value().expect("serializes"),
            serde_json::json!({ "state": "idle", "muted": false })
        );

        let full = MediaPlayerState {
            state: PlaybackState::Paused,
            volume: Some(0.25),
            muted: false,
            title: Some("Example Track".to_string()),
            artist: Some("Example Artist".to_string()),
            app: Some("example-app".to_string()),
            source: Some("line-in".to_string()),
        };
        assert_eq!(
            full.to_value().expect("serializes"),
            serde_json::json!({
                "state": "paused",
                "volume": 0.25,
                "muted": false,
                "title": "Example Track",
                "artist": "Example Artist",
                "app": "example-app",
                "source": "line-in"
            })
        );
    }

    #[test]
    fn state_rejects_unknown_fields_and_wrong_types() {
        assert!(serde_json::from_str::<MediaPlayerState>(r#"{"state":"idle","extra":1}"#).is_err());
        assert!(serde_json::from_str::<MediaPlayerState>(r#"{"state":"nope"}"#).is_err());
        assert!(serde_json::from_str::<MediaPlayerState>(r#"{"muted":"yes"}"#).is_err());
        assert!(serde_json::from_str::<MediaPlayerState>(r#"{"volume":"loud"}"#).is_err());
        // Absent optional fields are tolerated and default.
        let parsed: MediaPlayerState =
            serde_json::from_str(r#"{"state":"off"}"#).expect("partial payload parses");
        assert_eq!(parsed.state, PlaybackState::Off);
        assert!(!parsed.muted);
        assert_eq!(parsed.volume, None);
    }

    #[test]
    fn commands_deserialize_from_their_tagged_wire_form() {
        assert_eq!(
            command(r#"{"action":"play"}"#).expect("play"),
            MediaCommand::Play
        );
        assert_eq!(
            command(r#"{"action":"set_volume","volume":0.5}"#).expect("volume"),
            MediaCommand::SetVolume { volume: 0.5 }
        );
        assert_eq!(
            command(r#"{"action":"select_source","source":"hdmi-1"}"#).expect("source"),
            MediaCommand::SelectSource {
                source: "hdmi-1".to_string()
            }
        );
        for bad in [
            r#"{"action":"explode"}"#,
            r#"{"action":""}"#,
            r#"{"volume":0.5}"#,
            r#"{"action":"set_volume"}"#,
            r#"{"action":"set_volume","volume":"loud"}"#,
            r#"{"action":"select_source"}"#,
            r#"{"action":"select_source","source":7}"#,
        ] {
            assert!(command(bad).is_err(), "{bad} must not deserialize");
        }
    }

    #[test]
    fn every_action_has_a_positive_wire_case() {
        for (raw, expected) in [
            (r#"{"action":"play"}"#, MediaCommand::Play),
            (r#"{"action":"pause"}"#, MediaCommand::Pause),
            (r#"{"action":"stop"}"#, MediaCommand::Stop),
            (r#"{"action":"next"}"#, MediaCommand::Next),
            (r#"{"action":"previous"}"#, MediaCommand::Previous),
            (
                r#"{"action":"set_volume","volume":0.25}"#,
                MediaCommand::SetVolume { volume: 0.25 },
            ),
            (r#"{"action":"mute"}"#, MediaCommand::Mute),
            (r#"{"action":"unmute"}"#, MediaCommand::Unmute),
            (
                r#"{"action":"select_source","source":"hdmi-1"}"#,
                MediaCommand::SelectSource {
                    source: "hdmi-1".to_string(),
                },
            ),
        ] {
            let parsed = command(raw).unwrap_or_else(|err| panic!("{raw} must parse: {err}"));
            assert_eq!(parsed, expected, "{raw}");
            assert!(
                parsed.validate().is_ok(),
                "{raw} must survive the pure validator"
            );
        }
    }

    #[test]
    fn unknown_fields_are_rejected_before_a_command_exists() {
        // `deny_unknown_fields` does not apply to the unit variants of an internally tagged
        // enum, so this payload used to deserialize into `Play` and execute. It must not.
        for bad in [
            r#"{"action":"play","bogus":1}"#,
            r#"{"action":"play","volume":0.9,"source":"x","bogus":1}"#,
            r#"{"action":"pause","state":"playing"}"#,
            r#"{"action":"set_volume","volume":0.5,"extra":true}"#,
            r#"{"action":"select_source","source":"hdmi-1","id":7}"#,
            r#"{"action":"play","PLAY":1}"#,
        ] {
            assert!(
                command(bad).is_err(),
                "{bad} names a field the schema does not document"
            );
        }
    }

    #[test]
    fn contradictory_parameters_are_rejected_as_unsupported_commands() {
        // Each payload names a parameter its action does not accept, including the explicit
        // `null` spelling that a bare `Option` field would read as absent.
        for bad in [
            r#"{"action":"play","volume":0.9,"source":"x"}"#,
            r#"{"action":"play","volume":0.9}"#,
            r#"{"action":"play","source":"x"}"#,
            r#"{"action":"play","volume":null}"#,
            r#"{"action":"pause","source":null}"#,
            r#"{"action":"stop","volume":0.1}"#,
            r#"{"action":"next","source":"x"}"#,
            r#"{"action":"previous","volume":0.1}"#,
            r#"{"action":"mute","volume":0.1}"#,
            r#"{"action":"unmute","source":"x"}"#,
            r#"{"action":"set_volume","volume":0.5,"source":"x"}"#,
            r#"{"action":"select_source","source":"hdmi-1","volume":0.5}"#,
            r#"{"action":"set_volume","volume":null}"#,
            r#"{"action":"select_source","source":null}"#,
        ] {
            let wire: MediaCommandWire =
                serde_json::from_str(bad).unwrap_or_else(|err| panic!("{bad}: {err}"));
            assert!(
                matches!(
                    MediaCommand::try_from(wire),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "{bad} must be an UnsupportedCommand"
            );
            assert!(command(bad).is_err(), "{bad} must not deserialize");
        }
    }

    #[test]
    fn an_unknown_or_oversized_action_word_is_rejected_without_being_echoed() {
        for bad in [
            r#"{"action":"explode"}"#,
            r#"{"action":""}"#,
            r#"{"action":"PLAY"}"#,
            r#"{"action":"play "}"#,
        ] {
            assert!(command(bad).is_err(), "{bad} must not deserialize");
        }

        let huge = "x".repeat(MAX_ACTION_WORD_CHARS + 1);
        let raw = serde_json::json!({ "action": huge });
        let err = serde_json::from_value::<MediaCommand>(raw)
            .expect_err("an oversized action word must be rejected");
        assert!(
            !err.to_string().contains(&"x".repeat(8)),
            "the rejected word must not be echoed: {err}"
        );
    }

    #[test]
    fn commands_keep_their_documented_wire_form_when_serialized() {
        for (cmd, expected) in [
            (MediaCommand::Play, serde_json::json!({ "action": "play" })),
            (
                MediaCommand::Pause,
                serde_json::json!({ "action": "pause" }),
            ),
            (MediaCommand::Stop, serde_json::json!({ "action": "stop" })),
            (MediaCommand::Next, serde_json::json!({ "action": "next" })),
            (
                MediaCommand::Previous,
                serde_json::json!({ "action": "previous" }),
            ),
            (
                MediaCommand::SetVolume { volume: 0.5 },
                serde_json::json!({ "action": "set_volume", "volume": 0.5 }),
            ),
            (MediaCommand::Mute, serde_json::json!({ "action": "mute" })),
            (
                MediaCommand::Unmute,
                serde_json::json!({ "action": "unmute" }),
            ),
            (
                MediaCommand::SelectSource {
                    source: "hdmi-1".to_string(),
                },
                serde_json::json!({ "action": "select_source", "source": "hdmi-1" }),
            ),
        ] {
            assert_eq!(
                serde_json::to_value(&cmd).expect("command serializes"),
                expected,
                "{cmd:?}"
            );
        }
    }

    #[test]
    fn command_round_trips_through_json() {
        for cmd in [
            MediaCommand::Play,
            MediaCommand::Pause,
            MediaCommand::Stop,
            MediaCommand::Next,
            MediaCommand::Previous,
            MediaCommand::SetVolume { volume: 0.0 },
            MediaCommand::SetVolume { volume: 1.0 },
            MediaCommand::Mute,
            MediaCommand::Unmute,
            MediaCommand::SelectSource {
                source: "hdmi-1".to_string(),
            },
        ] {
            let encoded = serde_json::to_string(&cmd).expect("command serializes");
            let decoded: MediaCommand = serde_json::from_str(&encoded).expect("command decodes");
            assert_eq!(decoded, cmd);
        }
    }

    #[test]
    fn out_of_range_and_non_finite_volumes_still_deserialize_and_are_refused_later() {
        // A volume outside the range is a well-formed request the pure validator refuses, so
        // the bus can answer `unsupported_command` rather than `invalid_command`.
        for volume in [-0.1, 1.1, 5.0] {
            let raw = serde_json::json!({ "action": "set_volume", "volume": volume });
            let cmd = serde_json::from_value::<MediaCommand>(raw).expect("deserializes");
            assert!(
                matches!(cmd.validate(), Err(AlgebraError::UnsupportedCommand { .. })),
                "volume {volume} must be rejected before any actuator sees it"
            );
        }
        for volume in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let cmd = MediaCommand::SetVolume { volume };
            assert!(
                matches!(cmd.validate(), Err(AlgebraError::UnsupportedCommand { .. })),
                "volume {volume} must be rejected"
            );
        }
    }

    #[test]
    fn an_oversized_source_still_deserializes_and_is_refused_later() {
        let oversized = "x".repeat(MAX_TEXT_CHARS + 1);
        let raw = serde_json::json!({ "action": "select_source", "source": oversized });
        let cmd = serde_json::from_value::<MediaCommand>(raw).expect("deserializes");
        assert!(matches!(
            cmd.validate(),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn volume_commands_outside_the_range_are_unsupported() {
        for volume in [-0.1, 1.1, 5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let cmd = MediaCommand::SetVolume { volume };
            assert!(
                matches!(cmd.validate(), Err(AlgebraError::UnsupportedCommand { .. })),
                "volume {volume} must be rejected before any actuator sees it"
            );
        }
        for volume in [0.0, 0.5, 1.0] {
            assert!(MediaCommand::SetVolume { volume }.validate().is_ok());
        }
    }

    #[test]
    fn source_commands_are_bounded_and_sanitized() {
        assert!(MediaCommand::SelectSource {
            source: "hdmi-1".to_string()
        }
        .validate()
        .is_ok());

        let oversized = "x".repeat(MAX_TEXT_CHARS + 1);
        for bad in ["", "   ", "\u{0}\u{1}", oversized.as_str()] {
            let cmd = MediaCommand::SelectSource {
                source: bad.to_string(),
            };
            assert!(
                matches!(cmd.validate(), Err(AlgebraError::UnsupportedCommand { .. })),
                "source {bad:?} must be rejected"
            );
        }

        let dirty = MediaCommand::SelectSource {
            source: "hd\u{0}mi-1\n".to_string(),
        };
        assert_eq!(
            dirty.normalized().expect("sanitizes"),
            MediaCommand::SelectSource {
                source: "hdmi-1".to_string()
            }
        );
    }

    #[test]
    fn simple_commands_normalize_to_themselves() {
        for cmd in [
            MediaCommand::Play,
            MediaCommand::Pause,
            MediaCommand::Stop,
            MediaCommand::Next,
            MediaCommand::Previous,
            MediaCommand::Mute,
            MediaCommand::Unmute,
        ] {
            assert_eq!(cmd.normalized().expect("valid"), cmd);
        }
    }
}
