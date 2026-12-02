//! The pure media codec: vendor-shaped JSON in, `media_player@1` deltas out.
//!
//! ```text
//!   frame:   (State, MediaFrame)         -> (State, [ThingDelta])
//!   command: (State, ThingKey, Command)  -> MediaFrame
//! ```
//!
//! Nothing here opens a socket, reads a clock, takes a lock or holds a credential. The host
//! owns the transport ([`MediaTransport`](crate::transport::MediaTransport) behind the `host`
//! feature), the interval and the bus; this module only decides what a frame *means*.
//!
//! # Dialects
//!
//! Player families do not agree on field names. [`MediaDialect`] names the shape a transport
//! reports, and [`player_state_from_raw`] reads it. Every dialect is written out in full
//! below rather than being inferred, because an unknown field must degrade to
//! [`PlaybackState::Idle`]/`None` and never to a guess:
//!
//! | Dialect | state | volume | muted | text |
//! | --- | --- | --- | --- | --- |
//! | [`MediaDialect::Generic`] | `state` | `volume` (0..1) | `muted` | `title`, `artist`, `app`, `source` |
//! | [`MediaDialect::Tv`] | `power` | `volume` (0..100) | `mute` | `programTitle`, `app`, `inputSource` |
//! | [`MediaDialect::Speaker`] | `mode` | `level` (0..100) | `muted` | `track`, `performer`, `input` |
//! | [`MediaDialect::AppleTv`] | `playbackState` | `volume` (0..1) | `muted` | `nowPlaying.{title,artist,app}`, `source` |
//! | [`MediaDialect::Sonos`] | `transportState` | `volume` (0..100) | `mute` | `currentTrack.{title,artist,service,source}` |
//! | [`MediaDialect::Cast`] | `playerState` | `volume.level` (0..1) | `volume.muted` | `mediaMetadata.{title,artist}`, `app`, `source` |
//!
//! The field names are this crate's own normalized reading of the shapes those families are
//! known to use; they are documented here so a transport author knows exactly what is read.
//! No vendor payload is ever executed or interpolated: it is looked up by fixed key, copied
//! into a bounded string, and that is all.
//!
//! # Identifiers
//!
//! A player id becomes the single variable segment of a thing key and, in the HTTP transport,
//! of a URL path. [`validate_player_id`] is the only gate: an id that is not one safe segment
//! is skipped in a snapshot and rejected in a command, so a hostile id can neither escape the
//! adapter's owned prefix nor point a request somewhere else.
//!
//! # What is bounded, and what the SDK does not reclaim
//!
//! Two bounds apply to the players this codec will report, and it is worth being exact about
//! what each one does:
//!
//! - [`MAX_KNOWN_PLAYERS`] bounds a **single snapshot**, and therefore the number of things
//!   mounted at any one moment;
//! - [`MAX_LIFETIME_PLAYERS`] bounds the **distinct ids this codec will ever mount in one
//!   run**, and therefore the number of paths it can ever ask `totem-core` to register.
//!
//! The second bound exists because nothing downstream reclaims a path: the SDK's diff engine
//! only marks a removed thing inactive and clears its schemas, and `AdapterContext` has no
//! unmount, so every key this codec ever emits stays registered for the life of the process.
//! An id past the lifetime cap is skipped rather than mounted, which is why a source that
//! rotates ids degrades to "the first [`MAX_LIFETIME_PLAYERS`] ids win" instead of growing the
//! bus forever.
//!
//! ## What the lifetime cap does *not* survive
//!
//! The cap is enforced by the `mounted` set inside [`MediaCodecState`], and that state is
//! **process-local and reconstructible**. Three things reset it, and none of them is under this
//! crate's control:
//!
//! 1. **A failed delta batch.** The SDK's `StreamInterpreter` only adopts the state a frame
//!    produced when *every* delta in the batch applied (`if report.errors.is_empty() { state =
//!    next; }`). One rejected delta — a path another adapter already owns, a schema the host
//!    did not declare, a bus that refused an emit — therefore discards the whole record of
//!    what has been mounted, and the next snapshot starts spending the budget again. The
//!    paths already registered stay registered; only the *memory* of them is lost.
//! 2. **An adapter restart on a live bus.** The interpreter builds a fresh
//!    `A::State::default()` on every run, so a restarted adapter believes it has mounted
//!    nothing while the bus still holds every path its previous run registered.
//! 3. **A new process.** The state is a value, not a store: nothing in this crate persists it,
//!    and RULES.md rule 6 says the core stores nothing either.
//!
//! So the bound holds *within one uninterrupted interpreter run on the happy path*, while the
//! thing it protects — the number of paths registered in `totem-core` — lives for the process
//! lifetime. It is a ceiling on one run's growth, not a global invariant. Closing the gap
//! would need an SDK-side unmount: `DiffEngine::remove_key` marks a thing inactive but never
//! unregisters the path, and `AdapterContext` exposes `register_thing` with no counterpart, so
//! this crate cannot reclaim a path it no longer reports, nor learn from the bus which paths
//! its previous run already claimed.
//!
//! What this crate *can* do is make the gap visible, and that is what the `media.status@1`
//! thing is for: [`STATUS_KEY`] carries `lifetime_players`, `lifetime_budget` and
//! `budget_exhausted` on every snapshot, so a bus observer can see the budget being spent and
//! can see the moment it runs out. A restart resetting the count shows up as the count dropping
//! back to zero, which is exactly the event a reader needs in order to distrust it.

use serde::{Deserialize, Serialize};

use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, StreamAdapter, ThingDelta, ThingKey};

use super::schema::{
    normalize_volume, normalize_volume_percent, sanitize_text, MediaCommand, MediaPlayerState,
    MediaStatusState, PlaybackState, MEDIA_PLAYER_SCHEMA_TAG, MEDIA_STATUS_SCHEMA_TAG,
};

/// First segment of every key this adapter owns.
pub const PLAYER_KEY_PREFIX: &str = "players";

/// Key, relative to the adapter's owned prefix, of the adapter's own status thing.
///
/// It is a single segment and can never collide with a player key, because every player key
/// is `players/<id>`. The thing it names carries `media.status@1`, never `media_player@1`, and
/// it describes this adapter's view of its transport rather than any player.
pub const STATUS_KEY: &str = "status";

/// Maximum length, in characters, of a player id.
///
/// Ids become path segments, so the bound is deliberately small.
pub const MAX_PLAYER_ID_CHARS: usize = 64;

/// Maximum number of players tracked between frames.
///
/// A snapshot reporting more players than this is truncated in order. This is a *per-snapshot*
/// cap only: it bounds how many things are mounted at any one moment, not how many distinct
/// player ids this adapter can mount over its lifetime. See [`MAX_LIFETIME_PLAYERS`] for the
/// bound that actually stops the mounted set from growing forever.
pub const MAX_KNOWN_PLAYERS: usize = 64;

/// Maximum number of **distinct** player ids this codec will ever mount in one run.
///
/// The per-snapshot cap alone is not a bound on bus growth: the SDK's diff engine never
/// unmounts a path (`DiffEngine::remove_key` only clears the thing's schemas and marks it
/// inactive, and `AdapterContext::register_thing` has no cap and no unmount), so a peer that
/// answers every `GET /players` with a fresh set of ids would register a new permanent path on
/// every snapshot — tens of thousands a day at a 30 s period.
///
/// This cap closes that. Once this many distinct ids have been mounted, an id that has never
/// been mounted before is **skipped, not mounted**: it never becomes a thing key, so it never
/// reaches `register_thing`. An id already inside the cap keeps working, including after it
/// vanished and came back, so a source that rotates ids degrades to "the first
/// [`MAX_LIFETIME_PLAYERS`] ids win" instead of growing the bus without limit. Ids the codec
/// refused as unsafe never consume any of this budget.
///
/// The value is deliberately larger than [`MAX_KNOWN_PLAYERS`], so a legitimate source that
/// swaps players in and out (a speaker that is replaced, a room that is reassigned) still
/// works, while a hostile or broken source cannot register unbounded paths.
pub const MAX_LIFETIME_PLAYERS: usize = 256;

/// Maximum length, in bytes, of a dialect word that is compared.
///
/// Every dialect name is far shorter, so a longer string is answered without being copied.
pub const MAX_DIALECT_WORD_CHARS: usize = 16;

/// The vendor shape a transport reports for one player.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaDialect {
    /// A plain `state`/`volume` object with no vendor quirks.
    #[default]
    Generic,
    /// A television: power state, percentage volume and a named input.
    Tv,
    /// A networked speaker: mode, percentage level and a track/performer pair.
    Speaker,
    /// A set-top streamer: playback state and a nested `nowPlaying` object.
    AppleTv,
    /// A multi-room speaker: transport state, percentage volume and a nested `currentTrack`.
    Sonos,
    /// A casting receiver: player state, a nested volume object and `mediaMetadata`.
    Cast,
}

impl MediaDialect {
    /// Returns the wire word for this dialect.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Tv => "tv",
            Self::Speaker => "speaker",
            Self::AppleTv => "apple_tv",
            Self::Sonos => "sonos",
            Self::Cast => "cast",
        }
    }

    /// Maps a wire word onto a dialect, degrading to [`MediaDialect::Generic`].
    ///
    /// Matching is case-insensitive and tolerates `-` for `_`, so `apple-tv` and `AppleTv`
    /// both resolve. An unknown or absent word reads as the generic shape, which is the
    /// safest reading of a payload nobody described. A word longer than any known dialect
    /// name is answered without being copied.
    #[must_use]
    pub fn from_wire_word(word: &str) -> Self {
        let trimmed = word.trim();
        if trimmed.len() > MAX_DIALECT_WORD_CHARS {
            return Self::Generic;
        }
        let lower = trimmed.to_ascii_lowercase().replace('-', "_");

        match lower.as_str() {
            "tv" | "television" => Self::Tv,
            "speaker" => Self::Speaker,
            "apple_tv" | "appletv" => Self::AppleTv,
            "sonos" => Self::Sonos,
            "cast" => Self::Cast,
            _ => Self::Generic,
        }
    }
}

/// One player exactly as a transport reported it.
///
/// `raw` is kept whole so a recording can be replayed through the codec later; nothing in it
/// is interpreted beyond the fixed lookups [`player_state_from_raw`] performs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawPlayer {
    /// Transport-side player identifier. Validated before it becomes a key.
    pub id: String,
    /// Which vendor shape `raw` uses.
    pub dialect: MediaDialect,
    /// The vendor payload, verbatim.
    pub raw: serde_json::Value,
}

/// How the transport was doing when the host produced a frame.
///
/// It is pure data, filled in by the host module from what the host alone can observe (how
/// many snapshot attempts failed in a row, and whether the last one succeeded). The codec
/// never reads a clock and never asks a transport anything: it only copies these two numbers
/// into the `media.status@1` payload, so a recorded frame still replays to the same deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportHealth {
    /// Snapshot attempts that have failed in a row since the last success.
    pub consecutive_failures: usize,
    /// Whether the most recent snapshot attempt succeeded.
    pub last_snapshot_ok: bool,
}

impl TransportHealth {
    /// Health of a transport whose last attempt succeeded.
    #[must_use]
    pub const fn healthy() -> Self {
        Self {
            consecutive_failures: 0,
            last_snapshot_ok: true,
        }
    }

    /// Health of a transport whose last `consecutive_failures` attempts all failed.
    #[must_use]
    pub const fn failing(consecutive_failures: usize) -> Self {
        Self {
            consecutive_failures,
            last_snapshot_ok: false,
        }
    }

    /// Returns `true` while the transport is failing.
    ///
    /// A single failed attempt is already degraded: the point of the flag is that a broken
    /// endpoint must never look like a quiet one.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        !self.last_snapshot_ok || self.consecutive_failures > 0
    }
}

impl Default for TransportHealth {
    /// A transport nobody has reported a failure for is healthy.
    fn default() -> Self {
        Self::healthy()
    }
}

/// One frame crossing the transport seam.
///
/// A snapshot is input only; a control frame is output only. The codec ignores a control
/// frame it is handed as input, so a loopback transport cannot make the adapter act on its
/// own commands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MediaFrame {
    /// Everything the transport currently sees.
    Snapshot {
        /// Players in the order the transport reported them.
        players: Vec<RawPlayer>,
        /// How the transport was doing when this snapshot was taken.
        health: TransportHealth,
    },
    /// A snapshot attempt that failed, carrying nothing but the transport's health.
    ///
    /// This variant exists because a failure must reach the bus without being mistaken for
    /// player data. A failed attempt has no player list, and delivering an *empty* snapshot
    /// instead would read as "every player has gone" and remove every player thing for a
    /// one-second blip. A health frame therefore leaves the player set exactly as it was and
    /// only refreshes the adapter's own `media.status@1` thing, which is what makes a failing
    /// transport observable at all.
    Health {
        /// How the transport was doing when this attempt failed.
        health: TransportHealth,
    },
    /// One command for one player.
    Control {
        /// Player id, already validated.
        player: String,
        /// The command to perform.
        command: MediaCommand,
    },
}

/// What the codec remembers between frames: the player ids it last reported, and every id it
/// has ever mounted.
///
/// Both sets are bounded and both bounds are documented:
///
/// - `known` — the ids in the last snapshot — never exceeds [`MAX_KNOWN_PLAYERS`], which is
///   what lets a vanished player be reported as a [`ThingDelta::Remove`] without unbounded
///   memory;
/// - `mounted` — every distinct id this run has ever turned into a thing key — never exceeds
///   [`MAX_LIFETIME_PLAYERS`], which is what stops a rotating-id source from registering an
///   unbounded number of permanent paths in `totem-core` (the SDK never unmounts one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaCodecState {
    known: std::collections::BTreeSet<String>,
    mounted: std::collections::BTreeSet<String>,
}

impl MediaCodecState {
    /// Returns the player ids currently tracked, in ascending order.
    #[must_use]
    pub fn known_player_ids(&self) -> Vec<&str> {
        self.known.iter().map(String::as_str).collect()
    }

    /// Returns every player id this run has ever mounted, in ascending order.
    ///
    /// The set is bounded by [`MAX_LIFETIME_PLAYERS`]; it is the codec's own record of how much
    /// of the bus's path registry this adapter has claimed.
    #[must_use]
    pub fn lifetime_player_ids(&self) -> Vec<&str> {
        self.mounted.iter().map(String::as_str).collect()
    }

    /// Returns how many players are tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.known.len()
    }

    /// Returns `true` when no player is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

/// The pure media codec: a zero-sized value implementing [`StreamAdapter`].
///
/// It holds nothing of its own; every frame is folded into the [`MediaCodecState`] the host
/// passes in and returns by value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MediaCodec;

impl MediaCodec {
    /// Creates the codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl StreamAdapter for MediaCodec {
    type State = MediaCodecState;
    type Frame = MediaFrame;
    type Command = MediaCommand;

    fn decode_frame(
        &self,
        state: &Self::State,
        frame: Self::Frame,
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        let (players, health) = match frame {
            // A control frame arriving as input is not news: it is what this adapter itself
            // sends. Report nothing rather than acting on our own output.
            MediaFrame::Control { .. } => return Ok((state.clone(), Vec::new())),
            // A failed attempt carries no player data at all, so the player set is left
            // exactly as it was and only the adapter's own status is refreshed.
            MediaFrame::Health { health } => {
                let status = status_state(state, 0, 0, 0, health);
                return Ok((state.clone(), vec![status_delta(&status)?]));
            }
            MediaFrame::Snapshot { players, health } => (players, health),
        };

        let tag = SchemaTag::new(MEDIA_PLAYER_SCHEMA_TAG)?;
        let mut next = MediaCodecState {
            known: std::collections::BTreeSet::new(),
            // The lifetime record is carried forward: an id this run already mounted stays
            // eligible forever, and the cap is spent only by ids that actually became keys.
            mounted: state.mounted.clone(),
        };
        let mut deltas = Vec::new();
        let reported = players.len();
        let mut published = 0usize;

        for player in players {
            if next.known.len() >= MAX_KNOWN_PLAYERS {
                break;
            }
            if validate_player_id(&player.id).is_err() {
                continue;
            }
            if !next.known.insert(player.id.clone()) {
                continue;
            }
            if !next.mounted.contains(&player.id) {
                if next.mounted.len() >= MAX_LIFETIME_PLAYERS {
                    // Never mounted before and the lifetime budget is spent: skip the id
                    // rather than mounting it. It must not stay in `known` either, or it
                    // would be treated as tracked while no thing exists for it.
                    next.known.remove(&player.id);
                    continue;
                }
                next.mounted.insert(player.id.clone());
            }
            let key = player_key(&player.id)?;
            let value = player_state_from_raw(&player.dialect, &player.raw).to_value()?;
            deltas.push(ThingDelta::Upsert {
                key,
                schemas: vec![tag.clone()],
                state: value,
            });
            published += 1;
        }

        // Anything tracked before and absent now has gone away.
        for id in state.known.difference(&next.known) {
            deltas.push(ThingDelta::Remove {
                key: player_key(id)?,
            });
        }

        // One upsert per snapshot, so an unchanged status is not re-emitted by the diff engine
        // but a changed one — a new player, a spent budget, a failing transport — always is.
        let status = status_state(&next, reported, published, reported - published, health);
        deltas.push(status_delta(&status)?);

        Ok((next, deltas))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<Self::Frame, AlgebraError> {
        let id = player_id_from_key(key)?;
        if validate_player_id(id).is_err() {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }
        Ok(MediaFrame::Control {
            player: id.to_string(),
            command: cmd.normalized()?,
        })
    }
}

/// Checks that `id` is usable as the single variable segment of a player key.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the id is empty, longer than
/// [`MAX_PLAYER_ID_CHARS`], is `.` or `..`, or contains a byte outside ASCII alphanumerics,
/// `.`, `_` and `-`.
pub fn validate_player_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_id(id, "player id must not be empty"));
    }
    if id.len() > MAX_PLAYER_ID_CHARS {
        return Err(invalid_id(
            id,
            "player id must be at most 64 characters long",
        ));
    }
    if id == "." || id == ".." {
        return Err(invalid_id(id, "player id must not be '.' or '..'"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(invalid_id(
            id,
            "player id may only contain ASCII alphanumerics, '.', '_' and '-'",
        ));
    }
    Ok(())
}

/// Builds the thing key for one validated player id.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when `id` is not one safe path segment.
pub fn player_key(id: &str) -> Result<ThingKey, AlgebraError> {
    validate_player_id(id)?;
    ThingKey::new(format!("{PLAYER_KEY_PREFIX}/{id}"))
}

/// Builds the thing key of the adapter's own status thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] if [`STATUS_KEY`] ever stops being one safe path segment. It
/// is a compile-time constant, so this cannot happen today; the fallible signature exists so no
/// path in this module can panic.
pub fn status_key() -> Result<ThingKey, AlgebraError> {
    ThingKey::new(STATUS_KEY)
}

/// Folds one frame's outcome and the codec's own state into the `media.status@1` payload.
///
/// `state` supplies the lifetime record; `reported`, `published` and `skipped` describe the
/// frame. A health-only frame passes three zeroes, because no snapshot was obtained at all.
fn status_state(
    state: &MediaCodecState,
    reported: usize,
    published: usize,
    skipped: usize,
    health: TransportHealth,
) -> MediaStatusState {
    MediaStatusState {
        snapshot_players: reported,
        published_players: published,
        skipped_players: skipped,
        lifetime_players: state.mounted.len(),
        lifetime_budget: MAX_LIFETIME_PLAYERS,
        budget_exhausted: state.mounted.len() >= MAX_LIFETIME_PLAYERS,
        consecutive_failures: health.consecutive_failures,
        last_snapshot_ok: health.last_snapshot_ok,
        degraded: health.is_degraded(),
    }
}

/// Builds the status upsert.
///
/// It is an `Upsert` rather than an `Emit` on purpose: the SDK's diff engine re-emits an
/// `Emit` on every call, so a status thing built from an `Emit` would publish a fact per
/// snapshot even when nothing changed. An `Upsert` publishes exactly when the payload changed.
fn status_delta(status: &MediaStatusState) -> Result<ThingDelta, AlgebraError> {
    Ok(ThingDelta::Upsert {
        key: status_key()?,
        schemas: vec![SchemaTag::new(MEDIA_STATUS_SCHEMA_TAG)?],
        state: status.to_value()?,
    })
}

/// Reads one vendor-shaped payload into the normalized `media_player@1` state.
///
/// Every lookup is by fixed key at a fixed depth, so a hostile payload cannot make this
/// function recurse, and a field of the wrong type is read as absent rather than as an error.
#[must_use]
pub fn player_state_from_raw(dialect: &MediaDialect, raw: &serde_json::Value) -> MediaPlayerState {
    let (state_word, volume, muted, title, artist, app, source) = match dialect {
        MediaDialect::Generic => (
            word(raw, "state"),
            normalize_volume(number(raw, "volume")),
            flag(raw, "muted"),
            word(raw, "title"),
            word(raw, "artist"),
            word(raw, "app"),
            word(raw, "source"),
        ),
        MediaDialect::Tv => (
            first_word(raw, &["power", "state"]),
            normalize_volume_percent(number(raw, "volume")),
            first_flag(raw, &["mute", "muted"]),
            first_word(raw, &["programTitle", "title"]),
            None,
            word(raw, "app"),
            first_word(raw, &["inputSource", "source"]),
        ),
        MediaDialect::Speaker => (
            first_word(raw, &["mode", "state"]),
            normalize_volume_percent(number(raw, "level")),
            first_flag(raw, &["muted", "mute"]),
            first_word(raw, &["track", "title"]),
            first_word(raw, &["performer", "artist"]),
            word(raw, "app"),
            first_word(raw, &["input", "source"]),
        ),
        MediaDialect::AppleTv => {
            let now_playing = field(raw, "nowPlaying");
            (
                first_word(raw, &["playbackState", "state"]),
                normalize_volume(number(raw, "volume")),
                first_flag(raw, &["muted", "mute"]),
                nested_word(now_playing, "title").or_else(|| word(raw, "title")),
                nested_word(now_playing, "artist").or_else(|| word(raw, "artist")),
                nested_word(now_playing, "app").or_else(|| word(raw, "app")),
                word(raw, "source"),
            )
        }
        MediaDialect::Sonos => {
            let track = field(raw, "currentTrack");
            (
                first_word(raw, &["transportState", "state"]),
                normalize_volume_percent(number(raw, "volume")),
                first_flag(raw, &["mute", "muted"]),
                nested_word(track, "title").or_else(|| word(raw, "title")),
                nested_word(track, "artist").or_else(|| word(raw, "artist")),
                nested_word(track, "service").or_else(|| word(raw, "app")),
                nested_word(track, "source").or_else(|| word(raw, "source")),
            )
        }
        MediaDialect::Cast => {
            let volume_object = field(raw, "volume");
            let metadata = field(raw, "mediaMetadata");
            (
                first_word(raw, &["playerState", "state"]),
                normalize_volume(nested_number(volume_object, "level")),
                nested_flag(volume_object, "muted").or_else(|| flag(raw, "muted")),
                nested_word(metadata, "title").or_else(|| word(raw, "title")),
                nested_word(metadata, "artist").or_else(|| word(raw, "artist")),
                word(raw, "app"),
                word(raw, "source"),
            )
        }
    };

    MediaPlayerState {
        state: state_word.map_or(PlaybackState::Idle, PlaybackState::from_vendor_word),
        volume,
        muted: muted.unwrap_or(false),
        title: sanitize_text(title),
        artist: sanitize_text(artist),
        app: sanitize_text(app),
        source: sanitize_text(source),
    }
    .normalized()
}

/// Extracts the single player id segment from a key of the form `players/<id>`.
fn player_id_from_key(key: &ThingKey) -> Result<&str, AlgebraError> {
    match key.segments().as_slice() {
        ["players", id] => Ok(*id),
        _ => Err(AlgebraError::UnknownThing { key: key.clone() }),
    }
}

fn invalid_id(id: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: id.to_string(),
        reason: reason.to_string(),
    }
}

/// Looks one fixed key up in a payload, treating anything but an object as empty.
fn field<'a>(raw: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    raw.as_object().and_then(|map| map.get(key))
}

fn word<'a>(raw: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    field(raw, key).and_then(serde_json::Value::as_str)
}

fn number(raw: &serde_json::Value, key: &str) -> Option<f64> {
    field(raw, key).and_then(serde_json::Value::as_f64)
}

/// Reads a boolean, tolerating the numeric and string spellings vendors use for mute flags.
fn flag(raw: &serde_json::Value, key: &str) -> Option<bool> {
    match field(raw, key)? {
        serde_json::Value::Bool(value) => Some(*value),
        serde_json::Value::Number(value) => value.as_f64().map(|number| number != 0.0),
        serde_json::Value::String(text) => {
            if text.len() > 8 {
                return None;
            }
            match text.trim().to_ascii_lowercase().as_str() {
                "true" | "on" | "1" | "yes" => Some(true),
                "false" | "off" | "0" | "no" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

fn first_word<'a>(raw: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| word(raw, key))
}

fn first_flag(raw: &serde_json::Value, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|key| flag(raw, key))
}

fn nested_word<'a>(parent: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    word(parent?, key)
}

fn nested_number(parent: Option<&serde_json::Value>, key: &str) -> Option<f64> {
    number(parent?, key)
}

fn nested_flag(parent: Option<&serde_json::Value>, key: &str) -> Option<bool> {
    flag(parent?, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn raw_player(id: &str, dialect: MediaDialect, raw: serde_json::Value) -> RawPlayer {
        RawPlayer {
            id: id.to_string(),
            dialect,
            raw,
        }
    }

    fn snapshot(players: Vec<RawPlayer>) -> MediaFrame {
        MediaFrame::Snapshot {
            players,
            health: TransportHealth::healthy(),
        }
    }

    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, serde_json::Value)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, state, .. } => {
                    Some((key.as_str().to_string(), state.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn removals(deltas: &[ThingDelta]) -> Vec<String> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Remove { key } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect()
    }

    /// The player upserts only: the status thing is asserted separately, because it is not a
    /// player and must never be counted as one.
    fn player_upserts(deltas: &[ThingDelta]) -> Vec<(String, serde_json::Value)> {
        upserts(deltas)
            .into_iter()
            .filter(|(key, _)| key.starts_with("players/"))
            .collect()
    }

    fn player_upsert_keys(deltas: &[ThingDelta]) -> Vec<String> {
        player_upserts(deltas)
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    }

    /// Returns the single status upsert in a batch, asserting there is exactly one.
    fn status_payload(deltas: &[ThingDelta]) -> serde_json::Value {
        let statuses: Vec<&serde_json::Value> = deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert {
                    key,
                    schemas,
                    state,
                } if key.as_str() == STATUS_KEY => {
                    assert_eq!(
                        schemas,
                        &vec![SchemaTag::new(MEDIA_STATUS_SCHEMA_TAG).expect("tag")],
                        "the status thing advertises media.status@1, never media_player@1"
                    );
                    Some(state)
                }
                _ => None,
            })
            .collect();
        assert_eq!(statuses.len(), 1, "exactly one status upsert: {deltas:?}");
        statuses[0].clone()
    }

    #[test]
    fn generic_dialect_reads_the_plain_shape() {
        let state = player_state_from_raw(
            &MediaDialect::Generic,
            &serde_json::json!({
                "state": "PLAYING",
                "volume": 0.5,
                "muted": true,
                "title": "Example Track",
                "artist": "Example Artist",
                "app": "example-app",
                "source": "line-in"
            }),
        );
        assert_eq!(
            state,
            MediaPlayerState {
                state: PlaybackState::Playing,
                volume: Some(0.5),
                muted: true,
                title: Some("Example Track".to_string()),
                artist: Some("Example Artist".to_string()),
                app: Some("example-app".to_string()),
                source: Some("line-in".to_string()),
            }
        );
    }

    #[test]
    fn tv_dialect_reads_power_percentage_and_input() {
        let state = player_state_from_raw(
            &MediaDialect::Tv,
            &serde_json::json!({
                "power": "on",
                "volume": 30,
                "mute": "off",
                "programTitle": "Example Programme",
                "app": "live-tv",
                "inputSource": "hdmi-1"
            }),
        );
        assert_eq!(state.state, PlaybackState::Playing);
        assert_eq!(state.volume, Some(0.3));
        assert!(!state.muted);
        assert_eq!(state.title.as_deref(), Some("Example Programme"));
        assert_eq!(state.artist, None);
        assert_eq!(state.app.as_deref(), Some("live-tv"));
        assert_eq!(state.source.as_deref(), Some("hdmi-1"));

        let off = player_state_from_raw(
            &MediaDialect::Tv,
            &serde_json::json!({ "power": "off", "volume": 0 }),
        );
        assert_eq!(off.state, PlaybackState::Off);
        assert_eq!(off.volume, Some(0.0));
        assert!(!off.muted, "an absent mute flag is not a guess");
    }

    #[test]
    fn speaker_dialect_reads_mode_level_and_track() {
        let state = player_state_from_raw(
            &MediaDialect::Speaker,
            &serde_json::json!({
                "mode": "paused",
                "level": 75,
                "muted": 1,
                "track": "Example Track",
                "performer": "Example Artist",
                "input": "wifi"
            }),
        );
        assert_eq!(state.state, PlaybackState::Paused);
        assert_eq!(state.volume, Some(0.75));
        assert!(state.muted);
        assert_eq!(state.title.as_deref(), Some("Example Track"));
        assert_eq!(state.artist.as_deref(), Some("Example Artist"));
        assert_eq!(state.source.as_deref(), Some("wifi"));
    }

    #[test]
    fn apple_tv_dialect_reads_playback_state_and_now_playing() {
        let state = player_state_from_raw(
            &MediaDialect::AppleTv,
            &serde_json::json!({
                "playbackState": "stopped",
                "volume": 0.2,
                "muted": false,
                "nowPlaying": {
                    "title": "Example Film",
                    "artist": "Example Director",
                    "app": "example-tv-app"
                },
                "source": "app"
            }),
        );
        assert_eq!(
            state.state,
            PlaybackState::Paused,
            "stopped reads as paused"
        );
        assert_eq!(state.volume, Some(0.2));
        assert_eq!(state.title.as_deref(), Some("Example Film"));
        assert_eq!(state.artist.as_deref(), Some("Example Director"));
        assert_eq!(state.app.as_deref(), Some("example-tv-app"));
        assert_eq!(state.source.as_deref(), Some("app"));
    }

    #[test]
    fn sonos_dialect_reads_transport_state_and_current_track() {
        let state = player_state_from_raw(
            &MediaDialect::Sonos,
            &serde_json::json!({
                "transportState": "PLAYING",
                "volume": 25,
                "mute": true,
                "currentTrack": {
                    "title": "Example Track",
                    "artist": "Example Artist",
                    "service": "example-music",
                    "source": "queue"
                }
            }),
        );
        assert_eq!(state.state, PlaybackState::Playing);
        assert_eq!(state.volume, Some(0.25));
        assert!(state.muted);
        assert_eq!(state.title.as_deref(), Some("Example Track"));
        assert_eq!(state.artist.as_deref(), Some("Example Artist"));
        assert_eq!(state.app.as_deref(), Some("example-music"));
        assert_eq!(state.source.as_deref(), Some("queue"));
    }

    #[test]
    fn cast_dialect_reads_nested_volume_and_media_metadata() {
        let state = player_state_from_raw(
            &MediaDialect::Cast,
            &serde_json::json!({
                "playerState": "BUFFERING",
                "volume": { "level": 0.6, "muted": false },
                "mediaMetadata": {
                    "title": "Example Clip",
                    "artist": "Example Artist"
                },
                "app": "example-cast-app",
                "source": "cast"
            }),
        );
        assert_eq!(state.state, PlaybackState::Playing, "buffering is playing");
        assert_eq!(state.volume, Some(0.6));
        assert!(!state.muted);
        assert_eq!(state.title.as_deref(), Some("Example Clip"));
        assert_eq!(state.artist.as_deref(), Some("Example Artist"));
        assert_eq!(state.app.as_deref(), Some("example-cast-app"));
        assert_eq!(state.source.as_deref(), Some("cast"));
    }

    #[test]
    fn every_dialect_degrades_to_idle_when_fields_are_missing_or_wrong() {
        for dialect in [
            MediaDialect::Generic,
            MediaDialect::Tv,
            MediaDialect::Speaker,
            MediaDialect::AppleTv,
            MediaDialect::Sonos,
            MediaDialect::Cast,
        ] {
            for raw in [
                serde_json::json!({}),
                serde_json::json!(null),
                serde_json::json!("a string, not an object"),
                serde_json::json!([1, 2, 3]),
                serde_json::json!({ "state": 7, "volume": "loud", "muted": "maybe" }),
                serde_json::json!({ "nowPlaying": "not an object" }),
            ] {
                let state = player_state_from_raw(&dialect, &raw);
                assert_eq!(state.state, PlaybackState::Idle, "{dialect:?} {raw}");
                assert_eq!(state.volume, None, "{dialect:?} {raw}");
                assert!(!state.muted, "{dialect:?} {raw}");
                assert_eq!(state.title, None, "{dialect:?} {raw}");
                assert_eq!(state.artist, None, "{dialect:?} {raw}");
                assert_eq!(state.app, None, "{dialect:?} {raw}");
                assert_eq!(state.source, None, "{dialect:?} {raw}");
            }
        }
    }

    #[test]
    fn hostile_text_and_numbers_are_bounded() {
        let huge = "x".repeat(100_000);
        let state = player_state_from_raw(
            &MediaDialect::Generic,
            &serde_json::json!({
                "state": "playing",
                "volume": 1e308,
                "muted": true,
                "title": huge,
                "artist": "bad\u{0}artist\u{202E}",
                "app": "   ",
                "source": "line\u{0007}-in"
            }),
        );
        assert_eq!(state.state, PlaybackState::Playing);
        assert_eq!(state.volume, Some(1.0), "out-of-range volume is clamped");
        assert_eq!(
            state.title.as_deref().map(|text| text.chars().count()),
            Some(crate::schema::MAX_TEXT_CHARS)
        );
        assert_eq!(state.artist.as_deref(), Some("badartist"));
        assert_eq!(state.app, None);
        assert_eq!(state.source.as_deref(), Some("line-in"));

        // JSON cannot carry NaN or an infinity: `serde_json` turns such a number into null,
        // and a null volume is read as "not reported" rather than as zero.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let state = player_state_from_raw(
                &MediaDialect::Generic,
                &serde_json::json!({ "volume": bad }),
            );
            assert_eq!(state.volume, None, "{bad} must not reach a payload");
        }
    }

    #[test]
    fn deeply_nested_payloads_do_not_recurse_or_panic() {
        let mut nested = serde_json::json!({ "title": "deep" });
        for _ in 0..512 {
            nested = serde_json::json!({ "nowPlaying": nested });
        }
        let state = player_state_from_raw(&MediaDialect::AppleTv, &nested);
        assert_eq!(state.state, PlaybackState::Idle);
        assert_eq!(state.title, None);
    }

    #[test]
    fn player_ids_that_are_not_one_safe_segment_are_rejected() {
        for id in ["player-1", "PLAYER_1", "9", "a-b_c", "a.b", "trailing."] {
            assert!(validate_player_id(id).is_ok(), "{id} should be accepted");
        }
        let oversized = "a".repeat(MAX_PLAYER_ID_CHARS + 1);
        for id in [
            "",
            ".",
            "..",
            "../escape",
            "players/../x",
            "player/1",
            "player 1",
            "player\n1",
            "plus+",
            "caf\u{e9}",
            "player\u{0}",
            oversized.as_str(),
        ] {
            match validate_player_id(id) {
                Err(AlgebraError::InvalidKey { key, .. }) => assert_eq!(key, id),
                other => panic!("{id:?} must be rejected, got {other:?}"),
            }
        }
        assert!(validate_player_id(&"a".repeat(MAX_PLAYER_ID_CHARS)).is_ok());
    }

    #[test]
    fn snapshot_becomes_one_upsert_per_valid_player() {
        assert_eq!(
            PLAYER_KEY_PREFIX, "players",
            "the key prefix is the adapter's own vocabulary and is asserted here"
        );
        let codec = MediaCodec::new();
        let frame = snapshot(vec![
            raw_player(
                "player-1",
                MediaDialect::Generic,
                serde_json::json!({ "state": "playing", "volume": 0.5 }),
            ),
            raw_player(
                "player-2",
                MediaDialect::Sonos,
                serde_json::json!({ "transportState": "PAUSED", "volume": 10 }),
            ),
        ]);

        let (state, deltas) = codec
            .decode_frame(&MediaCodecState::default(), frame)
            .expect("snapshot decodes");
        assert_eq!(
            state.known_player_ids(),
            vec!["player-1", "player-2"],
            "both players are tracked"
        );
        assert_eq!(
            player_upserts(&deltas),
            vec![
                (
                    "players/player-1".to_string(),
                    serde_json::json!({ "state": "playing", "volume": 0.5, "muted": false })
                ),
                (
                    "players/player-2".to_string(),
                    serde_json::json!({ "state": "paused", "volume": 0.1, "muted": false })
                ),
            ]
        );
        for (player_key, _, schemas) in deltas.iter().filter_map(|delta| match delta {
            ThingDelta::Upsert { key, schemas, .. } if key.as_str() != STATUS_KEY => {
                Some((key.as_str(), (), schemas))
            }
            _ => None,
        }) {
            assert!(
                player_key.starts_with("players/"),
                "a player upsert stays under the player prefix: {player_key}"
            );
            assert_eq!(
                schemas,
                &vec![SchemaTag::new(MEDIA_PLAYER_SCHEMA_TAG).expect("tag")]
            );
        }
        assert_eq!(
            status_payload(&deltas),
            serde_json::json!({
                "snapshot_players": 2,
                "published_players": 2,
                "skipped_players": 0,
                "lifetime_players": 2,
                "lifetime_budget": MAX_LIFETIME_PLAYERS,
                "budget_exhausted": false,
                "consecutive_failures": 0,
                "last_snapshot_ok": true,
                "degraded": false
            })
        );
    }

    #[test]
    fn a_healthy_snapshot_reports_its_player_count_and_an_unspent_budget() {
        let codec = MediaCodec::new();
        let (_, deltas) = codec
            .decode_frame(
                &MediaCodecState::default(),
                snapshot(vec![
                    raw_player("player-1", MediaDialect::Generic, serde_json::json!({})),
                    raw_player("player-2", MediaDialect::Generic, serde_json::json!({})),
                    raw_player("player-3", MediaDialect::Generic, serde_json::json!({})),
                ]),
            )
            .expect("snapshot decodes");
        let status = status_payload(&deltas);
        assert_eq!(status["snapshot_players"], 3);
        assert_eq!(status["published_players"], 3);
        assert_eq!(status["skipped_players"], 0);
        assert_eq!(status["lifetime_players"], 3);
        assert_eq!(status["lifetime_budget"], MAX_LIFETIME_PLAYERS as u64);
        assert_eq!(status["budget_exhausted"], false);
        assert_eq!(status["last_snapshot_ok"], true);
        assert_eq!(status["degraded"], false);
        assert_eq!(status["consecutive_failures"], 0);
    }

    #[test]
    fn a_source_that_exhausts_the_lifetime_budget_reports_it_while_still_skipping_ids() {
        let codec = MediaCodec::new();
        let mut state = MediaCodecState::default();

        // Spend the whole budget on ids that then vanish.
        let rounds = MAX_LIFETIME_PLAYERS / MAX_KNOWN_PLAYERS;
        for round in 0..rounds {
            let players: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
                .map(|index| {
                    raw_player(
                        &format!("burn-{round}-{index}"),
                        MediaDialect::Generic,
                        serde_json::json!({ "state": "playing" }),
                    )
                })
                .collect();
            let (next, deltas) = codec
                .decode_frame(&state, snapshot(players))
                .expect("snapshot decodes");
            assert_eq!(
                status_payload(&deltas)["budget_exhausted"],
                round == rounds - 1,
                "only the round that spends the last of the budget reports it exhausted"
            );
            state = next;
        }
        assert_eq!(state.lifetime_player_ids().len(), MAX_LIFETIME_PLAYERS);

        // A snapshot of brand-new ids mounts nothing, and the status thing says why.
        let fresh: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
            .map(|index| {
                raw_player(
                    &format!("late-{index}"),
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                )
            })
            .collect();
        let (after, deltas) = codec
            .decode_frame(&state, snapshot(fresh))
            .expect("snapshot decodes");
        assert!(
            player_upserts(&deltas).is_empty(),
            "an id past the lifetime cap must never become a key: {deltas:?}"
        );
        let status = status_payload(&deltas);
        assert_eq!(
            status["budget_exhausted"], true,
            "the exhausted budget is on the bus, not silent: {status}"
        );
        assert_eq!(status["lifetime_players"], MAX_LIFETIME_PLAYERS as u64);
        assert_eq!(status["lifetime_budget"], MAX_LIFETIME_PLAYERS as u64);
        assert_eq!(status["snapshot_players"], MAX_KNOWN_PLAYERS as u64);
        assert_eq!(status["published_players"], 0);
        assert_eq!(
            status["skipped_players"], MAX_KNOWN_PLAYERS as u64,
            "every over-budget id is counted as refused"
        );
        assert_eq!(
            after.lifetime_player_ids().len(),
            MAX_LIFETIME_PLAYERS,
            "the refused ids consumed no lifetime budget"
        );
    }

    #[test]
    fn a_failed_snapshot_reports_the_failure_count_without_touching_the_player_set() {
        let codec = MediaCodec::new();
        let (state, _) = codec
            .decode_frame(
                &MediaCodecState::default(),
                snapshot(vec![raw_player(
                    "player-1",
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                )]),
            )
            .expect("first snapshot decodes");

        let (next, deltas) = codec
            .decode_frame(
                &state,
                MediaFrame::Health {
                    health: TransportHealth::failing(3),
                },
            )
            .expect("a health frame decodes");
        assert_eq!(next, state, "a failed attempt changes no player state");
        assert_eq!(
            player_upserts(&deltas),
            Vec::new(),
            "a failed attempt publishes no player fact"
        );
        assert!(
            removals(&deltas).is_empty(),
            "a failed attempt must never remove a player: {deltas:?}"
        );
        let status = status_payload(&deltas);
        assert_eq!(status["consecutive_failures"], 3);
        assert_eq!(status["last_snapshot_ok"], false);
        assert_eq!(status["degraded"], true);
        assert_eq!(
            status["snapshot_players"], 0,
            "no snapshot was obtained, so none is claimed"
        );
        assert_eq!(status["lifetime_players"], 1);

        // Recovering is visible too: the next snapshot reports health again.
        let (_, deltas) = codec
            .decode_frame(&next, snapshot(Vec::new()))
            .expect("the next snapshot decodes");
        let status = status_payload(&deltas);
        assert_eq!(status["consecutive_failures"], 0);
        assert_eq!(status["last_snapshot_ok"], true);
        assert_eq!(status["degraded"], false);
    }

    #[test]
    fn transport_health_degrades_on_a_single_failure_and_defaults_to_healthy() {
        assert_eq!(TransportHealth::default(), TransportHealth::healthy());
        assert!(!TransportHealth::healthy().is_degraded());
        assert!(TransportHealth::failing(1).is_degraded());
        assert_eq!(TransportHealth::failing(4).consecutive_failures, 4);
        assert!(!TransportHealth::failing(4).last_snapshot_ok);
    }

    #[test]
    fn hostile_ids_are_skipped_and_never_become_keys() {
        let codec = MediaCodec::new();
        let frame = snapshot(vec![
            raw_player(
                "../escape",
                MediaDialect::Generic,
                serde_json::json!({ "state": "playing" }),
            ),
            raw_player("", MediaDialect::Generic, serde_json::json!({})),
            raw_player(
                "players/nested",
                MediaDialect::Generic,
                serde_json::json!({}),
            ),
            raw_player(
                "player-ok",
                MediaDialect::Generic,
                serde_json::json!({ "state": "idle" }),
            ),
        ]);

        let (state, deltas) = codec
            .decode_frame(&MediaCodecState::default(), frame)
            .expect("snapshot decodes");
        assert_eq!(state.known_player_ids(), vec!["player-ok"]);
        assert_eq!(
            player_upsert_keys(&deltas),
            vec!["players/player-ok".to_string()]
        );
        let status = status_payload(&deltas);
        assert_eq!(status["snapshot_players"], 4);
        assert_eq!(status["published_players"], 1);
        assert_eq!(
            status["skipped_players"], 3,
            "every refused id is counted, so a hostile source is visible"
        );
        assert_eq!(
            status["lifetime_players"], 1,
            "a refused id spends no lifetime budget"
        );
    }

    #[test]
    fn decode_frame_replays_to_identical_deltas() {
        let codec = MediaCodec::new();
        let frame = snapshot(vec![
            raw_player(
                "player-1",
                MediaDialect::Cast,
                serde_json::json!({
                    "playerState": "PLAYING",
                    "volume": { "level": 0.4, "muted": true },
                    "mediaMetadata": { "title": "Example Clip" }
                }),
            ),
            raw_player(
                "player-2",
                MediaDialect::Tv,
                serde_json::json!({ "power": "off" }),
            ),
        ]);

        let (first_state, first) = codec
            .decode_frame(&MediaCodecState::default(), frame.clone())
            .expect("first decode");
        let (second_state, second) = codec
            .decode_frame(&MediaCodecState::default(), frame)
            .expect("replayed decode");
        assert_eq!(first, second, "the codec is a function: replay is exact");
        assert_eq!(first_state, second_state);
    }

    #[test]
    fn vanished_players_are_removed_and_new_ones_appear() {
        let codec = MediaCodec::new();
        let (state, _) = codec
            .decode_frame(
                &MediaCodecState::default(),
                snapshot(vec![
                    raw_player("player-1", MediaDialect::Generic, serde_json::json!({})),
                    raw_player("player-2", MediaDialect::Generic, serde_json::json!({})),
                ]),
            )
            .expect("first snapshot");

        let (next, deltas) = codec
            .decode_frame(
                &state,
                snapshot(vec![raw_player(
                    "player-2",
                    MediaDialect::Generic,
                    serde_json::json!({}),
                )]),
            )
            .expect("second snapshot");

        assert_eq!(next.known_player_ids(), vec!["player-2"]);
        assert_eq!(removals(&deltas), vec!["players/player-1".to_string()]);
        assert_eq!(
            player_upsert_keys(&deltas),
            vec!["players/player-2".to_string()],
            "an unchanged player is still reported; the host diff suppresses the duplicate"
        );
        assert_eq!(
            status_payload(&deltas)["published_players"],
            1,
            "the status thing counts the frame it was folded from"
        );
    }

    #[test]
    fn duplicate_ids_in_one_snapshot_are_reported_once() {
        let codec = MediaCodec::new();
        let (_, deltas) = codec
            .decode_frame(
                &MediaCodecState::default(),
                snapshot(vec![
                    raw_player(
                        "player-1",
                        MediaDialect::Generic,
                        serde_json::json!({ "state": "playing" }),
                    ),
                    raw_player(
                        "player-1",
                        MediaDialect::Generic,
                        serde_json::json!({ "state": "off" }),
                    ),
                ]),
            )
            .expect("snapshot decodes");
        assert_eq!(player_upserts(&deltas).len(), 1);
        assert_eq!(player_upserts(&deltas)[0].1["state"], "playing");
        assert_eq!(
            status_payload(&deltas)["skipped_players"],
            1,
            "the duplicate is counted as refused, not published twice"
        );
    }

    #[test]
    fn snapshots_are_truncated_to_the_tracked_cap() {
        let codec = MediaCodec::new();
        let players: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS * 3)
            .map(|index| {
                raw_player(
                    &format!("player-{index}"),
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "idle" }),
                )
            })
            .collect();
        let (state, deltas) = codec
            .decode_frame(&MediaCodecState::default(), snapshot(players))
            .expect("snapshot decodes");
        assert_eq!(state.len(), MAX_KNOWN_PLAYERS);
        assert_eq!(player_upserts(&deltas).len(), MAX_KNOWN_PLAYERS);
        assert_eq!(
            deltas.len(),
            MAX_KNOWN_PLAYERS + 1,
            "the batch is the truncated players plus exactly one status upsert"
        );
        let status = status_payload(&deltas);
        assert_eq!(status["snapshot_players"], (MAX_KNOWN_PLAYERS * 3) as u64);
        assert_eq!(
            status["skipped_players"],
            (MAX_KNOWN_PLAYERS * 2) as u64,
            "everything past the per-snapshot cap is counted as refused"
        );
    }

    #[test]
    fn a_rotating_id_source_never_mounts_more_than_the_lifetime_cap() {
        // A peer that answers every snapshot with a fresh set of ids: exactly the shape that
        // used to register one permanent path per snapshot, because the SDK never unmounts.
        const {
            assert!(
                MAX_LIFETIME_PLAYERS > MAX_KNOWN_PLAYERS,
                "the lifetime cap must leave room for legitimate churn"
            );
        }

        let codec = MediaCodec::new();
        let mut state = MediaCodecState::default();
        let mut ever_mounted: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut snapshots = 0usize;

        for round in 0..(MAX_LIFETIME_PLAYERS * 8 / MAX_KNOWN_PLAYERS) {
            let players: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
                .map(|index| {
                    raw_player(
                        &format!("rotating-{round}-{index}"),
                        MediaDialect::Generic,
                        serde_json::json!({ "state": "playing" }),
                    )
                })
                .collect();
            let (next, deltas) = codec
                .decode_frame(&state, snapshot(players))
                .expect("snapshot decodes");
            for delta in &deltas {
                if delta.key().as_str() != STATUS_KEY {
                    ever_mounted.insert(delta.key().as_str().to_string());
                }
            }
            assert!(
                next.len() <= MAX_KNOWN_PLAYERS,
                "the tracked set stays inside the per-snapshot cap"
            );
            assert!(
                next.lifetime_player_ids().len() <= MAX_LIFETIME_PLAYERS,
                "the lifetime record stays inside the lifetime cap"
            );
            state = next;
            snapshots += 1;
        }

        assert!(snapshots > 8, "the fixture really did rotate ids");
        assert_eq!(
            ever_mounted.len(),
            MAX_LIFETIME_PLAYERS,
            "exactly the lifetime budget of distinct keys was ever emitted"
        );
        assert_eq!(
            state.lifetime_player_ids().len(),
            MAX_LIFETIME_PLAYERS,
            "and the codec's own record agrees"
        );

        // A further snapshot of brand-new ids mounts nothing at all and removes what went away:
        // the source has degraded to "the first N ids win".
        let fresh: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
            .map(|index| {
                raw_player(
                    &format!("late-{index}"),
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                )
            })
            .collect();
        let (after, deltas) = codec
            .decode_frame(&state, snapshot(fresh))
            .expect("snapshot decodes");
        assert!(
            player_upserts(&deltas).is_empty(),
            "an id past the lifetime cap must never become a key: {deltas:?}"
        );
        assert!(after.is_empty(), "nothing is tracked that was not mounted");
        assert_eq!(
            removals(&deltas).len(),
            state.len(),
            "every previously tracked player is reported as gone"
        );
        assert_eq!(
            after.lifetime_player_ids().len(),
            MAX_LIFETIME_PLAYERS,
            "the refused ids consumed no lifetime budget"
        );
        assert_eq!(
            status_payload(&deltas)["budget_exhausted"],
            true,
            "the exhausted budget is published, not silent"
        );
    }

    #[test]
    fn ids_inside_the_lifetime_cap_keep_working_including_after_they_vanish() {
        let codec = MediaCodec::new();
        let mut state = MediaCodecState::default();

        // Mount the whole per-snapshot cap once.
        let first: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
            .map(|index| {
                raw_player(
                    &format!("player-{index}"),
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "idle" }),
                )
            })
            .collect();
        let (next, deltas) = codec
            .decode_frame(&state, snapshot(first))
            .expect("first snapshot decodes");
        assert_eq!(player_upserts(&deltas).len(), MAX_KNOWN_PLAYERS);
        state = next;

        // Spend the rest of the lifetime budget on ids that then vanish.
        for round in 0..(MAX_LIFETIME_PLAYERS / MAX_KNOWN_PLAYERS - 1) {
            let churn: Vec<RawPlayer> = (0..MAX_KNOWN_PLAYERS)
                .map(|index| {
                    raw_player(
                        &format!("churn-{round}-{index}"),
                        MediaDialect::Generic,
                        serde_json::json!({ "state": "idle" }),
                    )
                })
                .collect();
            let (next, _) = codec
                .decode_frame(&state, snapshot(churn))
                .expect("churn snapshot decodes");
            state = next;
        }
        assert_eq!(state.lifetime_player_ids().len(), MAX_LIFETIME_PLAYERS);

        // An id inside the cap is still mountable, and re-mounting it after a `Remove` works:
        // the lifetime cap counts distinct ids, not how many times one is reported.
        let returning = raw_player(
            "player-0",
            MediaDialect::Generic,
            serde_json::json!({ "state": "playing" }),
        );
        let (next, deltas) = codec
            .decode_frame(&state, snapshot(vec![returning]))
            .expect("returning snapshot decodes");
        assert_eq!(
            player_upsert_keys(&deltas),
            vec!["players/player-0".to_string()]
        );
        assert_eq!(next.known_player_ids(), vec!["player-0"]);
        assert_eq!(
            next.lifetime_player_ids().len(),
            MAX_LIFETIME_PLAYERS,
            "a returning id spends no further budget"
        );
        assert_eq!(
            removals(&deltas).len(),
            state.len(),
            "every id the last churn snapshot tracked is reported as removed"
        );
    }

    #[test]
    fn ids_that_are_not_safe_segments_never_consume_lifetime_budget() {
        let codec = MediaCodec::new();
        let mut state = MediaCodecState::default();
        for round in 0..MAX_LIFETIME_PLAYERS {
            let players = vec![
                raw_player(
                    "../escape",
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                ),
                raw_player(
                    "",
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                ),
                raw_player(
                    &format!("player-{round}"),
                    MediaDialect::Generic,
                    serde_json::json!({ "state": "playing" }),
                ),
            ];
            let (next, _) = codec
                .decode_frame(&state, snapshot(players))
                .expect("snapshot decodes");
            state = next;
        }
        assert_eq!(
            state.lifetime_player_ids().len(),
            MAX_LIFETIME_PLAYERS,
            "only ids that became keys spent budget"
        );
    }

    #[test]
    fn a_control_frame_arriving_as_input_is_ignored() {
        let codec = MediaCodec::new();
        let state = MediaCodecState::default();
        let frame = MediaFrame::Control {
            player: "player-1".to_string(),
            command: MediaCommand::Play,
        };
        let (next, deltas) = codec.decode_frame(&state, frame).expect("ignored");
        assert_eq!(next, state);
        assert!(deltas.is_empty());
    }

    #[test]
    fn encode_command_produces_a_validated_control_frame() {
        let codec = MediaCodec::new();
        let frame = codec
            .encode_command(
                &MediaCodecState::default(),
                &key("players/player-1"),
                MediaCommand::SetVolume { volume: 0.5 },
            )
            .expect("command encodes");
        assert_eq!(
            frame,
            MediaFrame::Control {
                player: "player-1".to_string(),
                command: MediaCommand::SetVolume { volume: 0.5 },
            }
        );

        let sanitized = codec
            .encode_command(
                &MediaCodecState::default(),
                &key("players/player-1"),
                MediaCommand::SelectSource {
                    source: "hd\u{0}mi-1".to_string(),
                },
            )
            .expect("command encodes");
        assert_eq!(
            sanitized,
            MediaFrame::Control {
                player: "player-1".to_string(),
                command: MediaCommand::SelectSource {
                    source: "hdmi-1".to_string()
                },
            }
        );
    }

    #[test]
    fn commands_for_keys_this_adapter_does_not_own_are_rejected() {
        let codec = MediaCodec::new();
        for raw in [
            "elsewhere/player-1",
            "players/player-1/extra",
            "players",
            "player-1",
            STATUS_KEY,
        ] {
            let foreign = key(raw);
            match codec.encode_command(&MediaCodecState::default(), &foreign, MediaCommand::Play) {
                Err(AlgebraError::UnknownThing { key: rejected }) => assert_eq!(rejected, foreign),
                other => panic!("{raw} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn invalid_commands_are_rejected_before_a_frame_exists() {
        let codec = MediaCodec::new();
        let target = key("players/player-1");
        for cmd in [
            MediaCommand::SetVolume { volume: 1.5 },
            MediaCommand::SetVolume { volume: f64::NAN },
            MediaCommand::SelectSource {
                source: String::new(),
            },
        ] {
            assert!(matches!(
                codec.encode_command(&MediaCodecState::default(), &target, cmd),
                Err(AlgebraError::UnsupportedCommand { .. })
            ));
        }
    }

    #[test]
    fn frames_round_trip_through_json() {
        for frame in [
            snapshot(vec![raw_player(
                "player-1",
                MediaDialect::Sonos,
                serde_json::json!({ "transportState": "PLAYING" }),
            )]),
            MediaFrame::Health {
                health: TransportHealth::failing(2),
            },
            MediaFrame::Control {
                player: "player-1".to_string(),
                command: MediaCommand::Pause,
            },
        ] {
            let encoded = serde_json::to_string(&frame).expect("frame serializes");
            let decoded: MediaFrame = serde_json::from_str(&encoded).expect("frame decodes");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn the_status_key_is_one_segment_that_can_never_collide_with_a_player() {
        let status = status_key().expect("the status key is valid");
        assert_eq!(status.as_str(), STATUS_KEY);
        assert_eq!(status.depth(), 1);
        assert!(
            !status
                .as_str()
                .starts_with(&format!("{PLAYER_KEY_PREFIX}/")),
            "a player id can never name the status thing"
        );
    }

    #[test]
    fn dialect_wire_words_round_trip_and_degrade() {
        for dialect in [
            MediaDialect::Generic,
            MediaDialect::Tv,
            MediaDialect::Speaker,
            MediaDialect::AppleTv,
            MediaDialect::Sonos,
            MediaDialect::Cast,
        ] {
            assert_eq!(MediaDialect::from_wire_word(dialect.as_str()), dialect);
            let encoded = serde_json::to_value(dialect).expect("dialect serializes");
            assert_eq!(encoded, serde_json::json!(dialect.as_str()));
        }
        assert_eq!(
            MediaDialect::from_wire_word("Apple-TV"),
            MediaDialect::AppleTv
        );
        assert_eq!(MediaDialect::from_wire_word(" SONOS "), MediaDialect::Sonos);
        let long_word = "x".repeat(1000);
        for unknown in ["", "  ", "something", long_word.as_str()] {
            assert_eq!(MediaDialect::from_wire_word(unknown), MediaDialect::Generic);
        }
        assert_eq!(MediaDialect::default(), MediaDialect::Generic);
    }
}
