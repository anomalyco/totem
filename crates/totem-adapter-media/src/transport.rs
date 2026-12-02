//! The pluggable transport seam behind the pure codec.
//!
//! The codec decides what a frame means; a [`MediaTransport`] decides how frames are obtained
//! and how a command reaches a player. Two implementations ship here:
//!
//! - [`MockMediaTransport`]: deterministic, in-memory, no clock, no randomness, no network.
//!   It is seeded with one player of every dialect and applies commands as a pure function of
//!   its own state, so an integration test can assert on the exact command log.
//! - [`HttpJsonMediaTransport`]: generic HTTP/JSON control performed **only** through
//!   [`totem_adapter_vault::EgressBroker`]. It never opens a socket itself, never holds a
//!   token and never sees one: the broker expands an opaque `secret://` handle into a header
//!   after checking the manifest, the destination host and the secret's own allowlist.
//!
//! # Authority
//!
//! A transport declares whether it needs a network egress capability
//! ([`MediaTransport::REQUIRES_EGRESS`]). The mock does not; the HTTP transport does, and
//! [`crate::host::build_media_http_adapter`] is the only builder that will run it, so the
//! manifest the host installs always declares the capability the broker enforces.
//!
//! # Untrusted input
//!
//! Everything a transport returns is vendor data. Ids are validated before they are used to
//! build a key or a URL path, response sizes are bounded, and no response body is ever
//! copied into an error message, so an endpoint that echoes a credential cannot push it into a
//! log line or a bus event.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use totem_adapter_sdk::pure::AlgebraError;
use totem_adapter_sdk::totem_core::AdapterManifest;
use totem_adapter_vault::{EgressBroker, EgressRequest, EgressResponse};

use crate::codec::{validate_player_id, MediaDialect, RawPlayer, MAX_KNOWN_PLAYERS};
use crate::schema::{MediaCommand, PlaybackState};

/// Default cap on a snapshot or command response body, in bytes.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Default per-request timeout handed to the egress broker.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of commands [`MockMediaTransport`] remembers.
pub const MAX_COMMAND_LOG: usize = 256;

/// Maximum number of players [`MockMediaTransport`] will hold.
pub const MAX_MOCK_PLAYERS: usize = MAX_KNOWN_PLAYERS;

/// Everything that can go wrong on the transport side of the seam.
///
/// The variants are values, not panics, and none of them carries a response body or a
/// credential: a message is safe to log and safe to turn into a bus event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaTransportError {
    /// A request was attempted before a manifest was bound.
    ///
    /// Not fatal: the host binds the manifest as soon as the interpreter exists.
    NotBound,
    /// A manifest was bound twice.
    AlreadyBound,
    /// A player id was not one safe path segment.
    InvalidPlayerId {
        /// The rejected id, exactly as supplied.
        player: String,
    },
    /// The named player is not known to the transport.
    UnknownPlayer {
        /// The id that was not found.
        player: String,
    },
    /// A command could not be expressed.
    InvalidCommand {
        /// Why, from the pure command validator.
        message: String,
    },
    /// The egress broker refused or failed the request.
    Egress {
        /// Broker message, already redacted of secret material by the broker itself.
        message: String,
    },
    /// The peer answered with a status outside `2xx`.
    UnexpectedStatus {
        /// The HTTP status that came back.
        status: u16,
    },
    /// A response body could not be parsed.
    Decode {
        /// Parser message.
        message: String,
    },
    /// A response body was larger than the configured cap.
    ResponseTooLarge {
        /// The cap that was exceeded, in bytes.
        max_bytes: usize,
    },
    /// The transport was configured with something unusable.
    ///
    /// This is the only fatal variant: nothing the adapter can do at runtime will fix it.
    Configuration {
        /// What is wrong with the configuration.
        message: String,
    },
}

impl MediaTransportError {
    /// Returns `true` when the condition can never resolve itself at runtime.
    ///
    /// Only [`MediaTransportError::Configuration`] is fatal. Everything else — an unbound
    /// manifest, a temporarily unreachable player, a single bad response — is transient, and
    /// the host keeps serving rather than tearing the adapter down.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Configuration { .. })
    }
}

impl fmt::Display for MediaTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBound => f.write_str("media transport has no bound adapter manifest yet"),
            Self::AlreadyBound => f.write_str("media transport manifest is already bound"),
            Self::InvalidPlayerId { player } => {
                write!(f, "player id {player:?} is not one safe path segment")
            }
            Self::UnknownPlayer { player } => write!(f, "unknown player {player:?}"),
            Self::InvalidCommand { message } => write!(f, "invalid media command: {message}"),
            Self::Egress { message } => write!(f, "egress broker refused the request: {message}"),
            Self::UnexpectedStatus { status } => {
                write!(f, "media endpoint returned HTTP {status}")
            }
            Self::Decode { message } => write!(f, "media response could not be parsed: {message}"),
            Self::ResponseTooLarge { max_bytes } => {
                write!(f, "media response exceeded {max_bytes} bytes")
            }
            Self::Configuration { message } => {
                write!(f, "media transport misconfigured: {message}")
            }
        }
    }
}

impl std::error::Error for MediaTransportError {}

impl From<AlgebraError> for MediaTransportError {
    fn from(err: AlgebraError) -> Self {
        Self::InvalidCommand {
            message: err.to_string(),
        }
    }
}

/// The seam between the pure codec and the outside world.
///
/// A transport reports what it sees and performs what it is asked. It never decides what a
/// state *means* — that is [`crate::codec::player_state_from_raw`] — and it never touches the
/// bus.
#[async_trait]
pub trait MediaTransport: Send + Sync + 'static {
    /// Whether running this transport requires a network egress capability.
    ///
    /// The interpreter's manifest declares `EgressRule::None` and no secret, so a transport
    /// that egresses must not be built through
    /// [`build_media_interpreter`](crate::host::build_media_interpreter): it would egress under
    /// a manifest bound separately, and nothing in the manifest the host installed would say
    /// so. Declaring it here is what lets that combination be *refused* rather than merely
    /// discouraged — see RULES.md rule 7, "no feature bypasses the grant check".
    ///
    /// It is `false` by default, which is right for a transport that performs no I/O of its
    /// own (the mock, an in-process bridge). [`HttpJsonMediaTransport`] sets it to `true`,
    /// and [`crate::host::build_media_http_adapter`] is the only builder that accepts such a
    /// transport.
    const REQUIRES_EGRESS: bool = false;

    /// Returns every player the transport currently sees.
    ///
    /// # Errors
    ///
    /// Any [`MediaTransportError`]; the host decides whether it is fatal.
    async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError>;

    /// Performs one command against one player and returns the player's new raw state.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::InvalidPlayerId`] for an id that is not one safe segment,
    /// [`MediaTransportError::UnknownPlayer`] when the player is gone, and any transport
    /// failure in between.
    async fn control(
        &self,
        player: &str,
        command: &MediaCommand,
    ) -> Result<RawPlayer, MediaTransportError>;
}

/// Lets an `Arc<T>` stand in for a transport, so a host can keep a handle on the same
/// instance it handed to the interpreter.
#[async_trait]
impl<T> MediaTransport for Arc<T>
where
    T: MediaTransport + ?Sized,
{
    const REQUIRES_EGRESS: bool = T::REQUIRES_EGRESS;

    async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
        (**self).snapshot().await
    }

    async fn control(
        &self,
        player: &str,
        command: &MediaCommand,
    ) -> Result<RawPlayer, MediaTransportError> {
        (**self).control(player, command).await
    }
}

/// One entry of a mock player's playlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockTrack {
    /// Track title.
    pub title: String,
    /// Track artist.
    pub artist: String,
}

impl MockTrack {
    /// Creates a track.
    #[must_use]
    pub fn new(title: impl Into<String>, artist: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            artist: artist.into(),
        }
    }
}

/// One player held by [`MockMediaTransport`].
///
/// The playlist and the cursor are private so the mock's own invariants (a cursor inside the
/// playlist) cannot be broken from outside; everything a test wants to assert on is public.
#[derive(Debug, Clone, PartialEq)]
pub struct MockPlayer {
    /// Player id. Must be one safe path segment.
    pub id: String,
    /// Vendor shape this player reports.
    pub dialect: MediaDialect,
    /// Normalized playback state.
    pub state: PlaybackState,
    /// Normalized volume in `0.0..=1.0`.
    pub volume: Option<f64>,
    /// Whether output is muted.
    pub muted: bool,
    /// Title currently reported.
    pub title: Option<String>,
    /// Artist currently reported.
    pub artist: Option<String>,
    /// Application currently reported.
    pub app: Option<String>,
    /// Source currently reported.
    pub source: Option<String>,
    playlist: Vec<MockTrack>,
    position: usize,
}

impl MockPlayer {
    /// Creates an idle, silent player of the given dialect.
    #[must_use]
    pub fn new(id: impl Into<String>, dialect: MediaDialect) -> Self {
        Self {
            id: id.into(),
            dialect,
            state: PlaybackState::Idle,
            volume: None,
            muted: false,
            title: None,
            artist: None,
            app: None,
            source: None,
            playlist: Vec::new(),
            position: 0,
        }
    }

    /// Sets the playlist and rewinds the cursor.
    #[must_use]
    pub fn with_playlist(mut self, tracks: Vec<MockTrack>) -> Self {
        self.playlist = tracks;
        self.position = 0;
        if let Some(track) = self.playlist.first() {
            self.title = Some(track.title.clone());
            self.artist = Some(track.artist.clone());
        }
        self
    }

    /// Sets the playback state.
    #[must_use]
    pub const fn with_state(mut self, state: PlaybackState) -> Self {
        self.state = state;
        self
    }

    /// Sets the normalized volume.
    #[must_use]
    pub const fn with_volume(mut self, volume: f64) -> Self {
        self.volume = Some(volume);
        self
    }

    /// Sets the mute flag.
    #[must_use]
    pub const fn with_muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }

    /// Sets the reported application.
    #[must_use]
    pub fn with_app(mut self, app: impl Into<String>) -> Self {
        self.app = Some(app.into());
        self
    }

    /// Sets the reported source.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Returns the playlist.
    #[must_use]
    pub fn playlist(&self) -> &[MockTrack] {
        &self.playlist
    }

    /// Returns the playlist cursor.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Returns the vendor-shaped payload this player reports.
    ///
    /// The shape matches what [`crate::codec::player_state_from_raw`] reads for this player's
    /// dialect, so a snapshot round-trips through the codec without loss of meaning.
    #[must_use]
    pub fn raw_value(&self) -> serde_json::Value {
        let word = vendor_state_word(self.dialect, self.state);
        let percent = self.volume.map(|volume| volume * 100.0);

        match self.dialect {
            MediaDialect::Generic => serde_json::json!({
                "state": word,
                "volume": self.volume,
                "muted": self.muted,
                "title": self.title,
                "artist": self.artist,
                "app": self.app,
                "source": self.source,
            }),
            MediaDialect::Tv => serde_json::json!({
                "power": word,
                "volume": percent,
                "mute": self.muted,
                "programTitle": self.title,
                "app": self.app,
                "inputSource": self.source,
            }),
            MediaDialect::Speaker => serde_json::json!({
                "mode": word,
                "level": percent,
                "muted": self.muted,
                "track": self.title,
                "performer": self.artist,
                "input": self.source,
            }),
            MediaDialect::AppleTv => serde_json::json!({
                "playbackState": word,
                "volume": self.volume,
                "muted": self.muted,
                "nowPlaying": {
                    "title": self.title,
                    "artist": self.artist,
                    "app": self.app,
                },
                "source": self.source,
            }),
            MediaDialect::Sonos => serde_json::json!({
                "transportState": word,
                "volume": percent,
                "mute": self.muted,
                "currentTrack": {
                    "title": self.title,
                    "artist": self.artist,
                    "service": self.app,
                    "source": self.source,
                },
            }),
            MediaDialect::Cast => serde_json::json!({
                "playerState": word,
                "volume": { "level": self.volume, "muted": self.muted },
                "mediaMetadata": {
                    "title": self.title,
                    "artist": self.artist,
                },
                "app": self.app,
                "source": self.source,
            }),
        }
    }

    /// Returns this player as a frame-ready [`RawPlayer`].
    #[must_use]
    pub fn to_raw_player(&self) -> RawPlayer {
        RawPlayer {
            id: self.id.clone(),
            dialect: self.dialect,
            raw: self.raw_value(),
        }
    }

    /// Applies one validated command, deterministically.
    fn apply(&mut self, command: &MediaCommand) {
        match command {
            MediaCommand::Play => self.state = PlaybackState::Playing,
            MediaCommand::Pause => self.state = PlaybackState::Paused,
            MediaCommand::Stop => self.state = PlaybackState::Idle,
            MediaCommand::Next => self.skip(true),
            MediaCommand::Previous => self.skip(false),
            MediaCommand::SetVolume { volume } => self.volume = Some(volume.clamp(0.0, 1.0)),
            MediaCommand::Mute => self.muted = true,
            MediaCommand::Unmute => self.muted = false,
            MediaCommand::SelectSource { source } => self.source = Some(source.clone()),
        }
    }

    /// Moves the playlist cursor one step, wrapping around at both ends.
    fn skip(&mut self, forward: bool) {
        let len = self.playlist.len();
        if len == 0 {
            return;
        }
        let current = self.position % len;
        self.position = if forward {
            (current + 1) % len
        } else {
            (current + len - 1) % len
        };
        if let Some(track) = self.playlist.get(self.position) {
            self.title = Some(track.title.clone());
            self.artist = Some(track.artist.clone());
        }
    }
}

/// The six players [`MockMediaTransport::seeded`] starts with, one per dialect.
fn seed_players() -> Vec<MockPlayer> {
    vec![
        MockPlayer::new("player-generic", MediaDialect::Generic)
            .with_state(PlaybackState::Playing)
            .with_volume(0.5)
            .with_app("example-app")
            .with_source("line-in")
            .with_playlist(vec![
                MockTrack::new("Example Track One", "Example Artist A"),
                MockTrack::new("Example Track Two", "Example Artist B"),
            ]),
        MockPlayer::new("player-tv", MediaDialect::Tv)
            .with_state(PlaybackState::Idle)
            .with_volume(0.25)
            .with_app("live-tv")
            .with_source("hdmi-1")
            .with_playlist(vec![MockTrack::new("Example Programme", "Example Channel")]),
        MockPlayer::new("player-speaker", MediaDialect::Speaker)
            .with_state(PlaybackState::Idle)
            .with_volume(0.75)
            .with_source("wifi")
            .with_playlist(vec![
                MockTrack::new("Example Track Three", "Example Artist C"),
                MockTrack::new("Example Track Four", "Example Artist D"),
            ]),
        MockPlayer::new("player-apple-tv", MediaDialect::AppleTv)
            .with_state(PlaybackState::Paused)
            .with_app("example-tv-app")
            .with_source("app")
            .with_playlist(vec![MockTrack::new("Example Film", "Example Director")]),
        MockPlayer::new("player-sonos", MediaDialect::Sonos)
            .with_state(PlaybackState::Playing)
            .with_volume(0.25)
            .with_app("example-music")
            .with_source("queue")
            .with_playlist(vec![
                MockTrack::new("Example Track Five", "Example Artist E"),
                MockTrack::new("Example Track Six", "Example Artist F"),
                MockTrack::new("Example Track Seven", "Example Artist G"),
            ]),
        MockPlayer::new("player-cast", MediaDialect::Cast)
            .with_state(PlaybackState::Idle)
            .with_volume(0.5)
            .with_app("example-cast-app")
            .with_source("cast")
            .with_playlist(vec![MockTrack::new("Example Clip", "Example Creator")]),
    ]
}

/// One command [`MockMediaTransport`] was asked to perform.
#[derive(Debug, Clone, PartialEq)]
pub struct MockCommandRecord {
    /// Player the command targeted.
    pub player: String,
    /// The command, after normalization.
    pub command: MediaCommand,
}

#[derive(Debug, Default)]
struct MockState {
    players: BTreeMap<String, MockPlayer>,
    commands: Vec<MockCommandRecord>,
}

/// A deterministic, in-memory [`MediaTransport`].
///
/// There is no clock, no randomness and no network: a snapshot is a pure function of the
/// mock's own state, and a command mutates that state in a documented way. That makes it
/// usable as a fixture in a replay test and as the driver behind a bus integration test.
///
/// It is `Arc`-friendly and safe under concurrent use: all state lives behind one mutex, and a
/// poisoned lock is recovered rather than propagated as a panic.
#[derive(Debug, Default)]
pub struct MockMediaTransport {
    inner: Mutex<MockState>,
}

impl MockMediaTransport {
    /// Creates an empty mock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a mock seeded with one player of every dialect.
    ///
    /// The ids are neutral placeholders: `player-generic`, `player-tv`, `player-speaker`,
    /// `player-apple-tv`, `player-sonos` and `player-cast`.
    #[must_use]
    pub fn seeded() -> Self {
        let mut players = BTreeMap::new();
        for player in seed_players() {
            // The seeded ids are literals in this crate; validating them here means a future
            // edit cannot ship a mock whose players could never become thing keys.
            if validate_player_id(&player.id).is_ok() {
                players.insert(player.id.clone(), player);
            }
        }
        Self {
            inner: Mutex::new(MockState {
                players,
                commands: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns every player, in ascending id order.
    #[must_use]
    pub fn players(&self) -> Vec<RawPlayer> {
        let guard = self.lock();
        guard
            .players
            .values()
            .map(MockPlayer::to_raw_player)
            .collect()
    }

    /// Returns one player's current state, if it exists.
    #[must_use]
    pub fn player(&self, id: &str) -> Option<MockPlayer> {
        self.lock().players.get(id).cloned()
    }

    /// Returns the ordered command log, oldest first.
    #[must_use]
    pub fn commands(&self) -> Vec<MockCommandRecord> {
        self.lock().commands.clone()
    }

    /// Clears the command log.
    pub fn clear_commands(&self) {
        self.lock().commands.clear();
    }

    /// Inserts or replaces one player.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::InvalidPlayerId`] when the id is not one safe path segment, and
    /// [`MediaTransportError::Configuration`] when the mock is already full.
    pub fn insert_player(&self, player: MockPlayer) -> Result<(), MediaTransportError> {
        validate_player_id(&player.id).map_err(|_| MediaTransportError::InvalidPlayerId {
            player: player.id.clone(),
        })?;
        let mut guard = self.lock();
        if !guard.players.contains_key(&player.id) && guard.players.len() >= MAX_MOCK_PLAYERS {
            return Err(MediaTransportError::Configuration {
                message: format!("mock holds at most {MAX_MOCK_PLAYERS} players"),
            });
        }
        guard.players.insert(player.id.clone(), player);
        Ok(())
    }

    /// Removes one player, returning `true` when it existed.
    pub fn remove_player(&self, id: &str) -> bool {
        self.lock().players.remove(id).is_some()
    }

    /// Sets one player's playback state, returning `true` when the player exists.
    pub fn set_state(&self, id: &str, state: PlaybackState) -> bool {
        match self.lock().players.get_mut(id) {
            Some(player) => {
                player.state = state;
                true
            }
            None => false,
        }
    }

    /// Sets one player's volume, returning `true` when the player exists.
    pub fn set_volume(&self, id: &str, volume: f64) -> bool {
        match self.lock().players.get_mut(id) {
            Some(player) => {
                player.volume = Some(volume.clamp(0.0, 1.0));
                true
            }
            None => false,
        }
    }

    /// Sets one player's mute flag, returning `true` when the player exists.
    pub fn set_muted(&self, id: &str, muted: bool) -> bool {
        match self.lock().players.get_mut(id) {
            Some(player) => {
                player.muted = muted;
                true
            }
            None => false,
        }
    }
}

#[async_trait]
impl MediaTransport for MockMediaTransport {
    async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
        Ok(self.players())
    }

    async fn control(
        &self,
        player: &str,
        command: &MediaCommand,
    ) -> Result<RawPlayer, MediaTransportError> {
        validate_player_id(player).map_err(|_| MediaTransportError::InvalidPlayerId {
            player: player.to_string(),
        })?;
        let command = command.normalized()?;

        let mut guard = self.lock();
        let Some(target) = guard.players.get_mut(player) else {
            return Err(MediaTransportError::UnknownPlayer {
                player: player.to_string(),
            });
        };
        target.apply(&command);
        let raw = target.to_raw_player();

        guard.commands.push(MockCommandRecord {
            player: player.to_string(),
            command,
        });
        if guard.commands.len() > MAX_COMMAND_LOG {
            let excess = guard.commands.len() - MAX_COMMAND_LOG;
            guard.commands.drain(..excess);
        }
        Ok(raw)
    }
}

/// How the HTTP transport attaches its credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpMediaAuth {
    /// `Authorization: Bearer secret://<name>`, expanded by the egress broker.
    Bearer {
        /// Opaque `secret://` handle. Never a raw token.
        secret_handle: String,
    },
    /// `<header>: <prefix>secret://<name>`, expanded by the egress broker.
    Header {
        /// Header the host owns and writes.
        header_name: String,
        /// Opaque `secret://` handle. Never a raw token.
        secret_handle: String,
        /// Optional literal prepended to the handle.
        prefix: Option<String>,
    },
}

impl HttpMediaAuth {
    /// Returns the single header this injection produces, still holding the opaque handle.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::Configuration`] when the handle is not a well-formed
    /// `secret://` reference, when the header name is not an HTTP token, or when the prefix
    /// contains a control character. A raw token pasted into a configuration fails here,
    /// before anything is mounted.
    pub fn header(&self) -> Result<(String, String), MediaTransportError> {
        let (name, value) = match self {
            Self::Bearer { secret_handle } => (
                "Authorization".to_string(),
                format!("Bearer {}", validated_handle(secret_handle)?),
            ),
            Self::Header {
                header_name,
                secret_handle,
                prefix,
            } => {
                validate_header_name(header_name)?;
                let prefix = prefix.as_deref().unwrap_or_default();
                if prefix.contains(['\r', '\n', '\u{0}']) {
                    return Err(MediaTransportError::Configuration {
                        message: "auth header prefix contains a control character".to_string(),
                    });
                }
                (
                    header_name.clone(),
                    format!("{prefix}{}", validated_handle(secret_handle)?),
                )
            }
        };
        Ok((name, value))
    }
}

/// Generic HTTP/JSON media control, performed exclusively through the egress broker.
///
/// The transport owns no socket and no credential. It describes a request; the
/// [`EgressBroker`] checks the manifest, the destination host, the DNS-pinned address and the
/// secret's own allowlist, injects the credential and returns a redacted response.
///
/// # Endpoints
///
/// - `GET <base>/players` — a snapshot, either a JSON array or `{"players": [...]}`.
/// - `POST <base>/players/<id>/command` — one command as JSON; the reply is the updated player.
///
/// Each player object carries an `id`, an optional `dialect` word (see
/// [`MediaDialect::from_wire_word`]) and the vendor fields for that dialect.
pub struct HttpJsonMediaTransport {
    base_url: String,
    broker: Arc<EgressBroker>,
    manifest: Arc<OnceLock<AdapterManifest>>,
    auth: Option<HttpMediaAuth>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for HttpJsonMediaTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpJsonMediaTransport")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth.is_some())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("bound", &self.manifest.get().is_some())
            .finish()
    }
}

impl HttpJsonMediaTransport {
    /// Creates a transport against `base_url` and a host-owned broker.
    ///
    /// The base URL must be an `http`/`https` origin with a non-empty host and an optional
    /// path prefix, and nothing else: an embedded credential, a query string, a fragment,
    /// whitespace or a control character is rejected. The rejected URL is never quoted in the
    /// error, because it may be exactly the string that holds a credential.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::Configuration`] when the base URL is not a usable `http`/`https`
    /// origin.
    pub fn new(
        base_url: impl Into<String>,
        broker: Arc<EgressBroker>,
    ) -> Result<Self, MediaTransportError> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        validate_base_url(&base_url)?;
        Ok(Self {
            base_url,
            broker,
            manifest: Arc::new(OnceLock::new()),
            auth: None,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    /// Returns the validated base URL every request is built from.
    ///
    /// Construction rejects embedded credentials, so this string never carries one and is
    /// safe to log or compare against a manifest's egress capability.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns `true` when the base URL is plaintext `http://` rather than `https://`.
    ///
    /// A host that installs a credential over a plaintext origin sends it in the clear, so
    /// [`crate::host::build_media_http_adapter`] refuses this unless the manifest it installs
    /// declares [`EgressRule::LocalOnly`].
    ///
    /// [`EgressRule::LocalOnly`]: totem_adapter_sdk::totem_core::EgressRule::LocalOnly
    #[must_use]
    pub fn is_plaintext(&self) -> bool {
        self.base_url.starts_with("http://")
    }

    /// Attaches a host-owned credential injection.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::Configuration`] when the injection is malformed.
    pub fn with_auth(mut self, auth: HttpMediaAuth) -> Result<Self, MediaTransportError> {
        auth.header()?;
        self.auth = Some(auth);
        Ok(self)
    }

    /// Sets the per-request timeout handed to the broker.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the cap on a response body, in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the shared manifest slot, so a host can bind the manifest after the
    /// interpreter has been built without holding the transport itself.
    #[must_use]
    pub fn manifest_slot(&self) -> Arc<OnceLock<AdapterManifest>> {
        Arc::clone(&self.manifest)
    }

    /// Returns the opaque `secret://` handle this transport asks the broker to expand, if it
    /// has an auth injection at all.
    ///
    /// A host uses this to declare exactly the capability the transport will use, so the
    /// manifest it installs names the handle the broker is asked for.
    #[must_use]
    pub fn secret_handle(&self) -> Option<&str> {
        match &self.auth {
            None => None,
            Some(HttpMediaAuth::Bearer { secret_handle })
            | Some(HttpMediaAuth::Header { secret_handle, .. }) => Some(secret_handle.as_str()),
        }
    }

    /// Binds the manifest the broker will check every request against.
    ///
    /// # Errors
    ///
    /// [`MediaTransportError::AlreadyBound`] when a manifest is already bound.
    pub fn bind_manifest(&self, manifest: AdapterManifest) -> Result<(), MediaTransportError> {
        self.manifest
            .set(manifest)
            .map_err(|_| MediaTransportError::AlreadyBound)
    }

    fn bound_manifest(&self) -> Result<&AdapterManifest, MediaTransportError> {
        self.manifest.get().ok_or(MediaTransportError::NotBound)
    }

    fn headers(&self, with_body: bool) -> Result<Vec<(String, String)>, MediaTransportError> {
        let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
        if with_body {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        if let Some(auth) = &self.auth {
            headers.push(auth.header()?);
        }
        Ok(headers)
    }

    fn timeout_ms(&self) -> Option<u64> {
        Some(
            u64::try_from(self.timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
        )
    }

    async fn execute(
        &self,
        manifest: &AdapterManifest,
        method: &str,
        url: String,
        body: Option<Vec<u8>>,
    ) -> Result<EgressResponse, MediaTransportError> {
        let request = EgressRequest {
            method: method.to_string(),
            url,
            headers: self.headers(body.is_some())?,
            body,
            timeout_ms: self.timeout_ms(),
        };
        let response = self
            .broker
            .execute(manifest, request)
            .await
            .map_err(|err| MediaTransportError::Egress {
                message: err.to_string(),
            })?;

        if !(200..300).contains(&response.status) {
            return Err(MediaTransportError::UnexpectedStatus {
                status: response.status,
            });
        }
        if response.body.len() > self.max_response_bytes {
            return Err(MediaTransportError::ResponseTooLarge {
                max_bytes: self.max_response_bytes,
            });
        }
        Ok(response)
    }

    fn parse_body(body: &[u8]) -> Result<serde_json::Value, MediaTransportError> {
        serde_json::from_slice(body).map_err(|err| MediaTransportError::Decode {
            message: err.to_string(),
        })
    }

    /// Turns one vendor object into a [`RawPlayer`], or `None` when it is not usable.
    fn raw_player_from(value: &serde_json::Value, fallback_id: Option<&str>) -> Option<RawPlayer> {
        let object = value.as_object()?;
        let id = object
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .or_else(|| fallback_id.map(str::to_string))?;
        let dialect = object
            .get("dialect")
            .and_then(serde_json::Value::as_str)
            .map_or(MediaDialect::Generic, MediaDialect::from_wire_word);
        Some(RawPlayer {
            id,
            dialect,
            raw: value.clone(),
        })
    }
}

#[async_trait]
impl MediaTransport for HttpJsonMediaTransport {
    /// Every request this transport makes goes through the egress broker, so running it
    /// requires an egress capability in the manifest the host installs.
    const REQUIRES_EGRESS: bool = true;

    async fn snapshot(&self) -> Result<Vec<RawPlayer>, MediaTransportError> {
        let manifest = self.bound_manifest()?;
        let url = format!("{}/players", self.base_url);
        let response = self.execute(manifest, "GET", url, None).await?;
        let value = Self::parse_body(&response.body)?;

        let items: Vec<&serde_json::Value> = match &value {
            serde_json::Value::Array(items) => items.iter().collect(),
            serde_json::Value::Object(map) => map
                .get("players")
                .and_then(serde_json::Value::as_array)
                .map(|items| items.iter().collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        };

        Ok(items
            .into_iter()
            .take(MAX_KNOWN_PLAYERS)
            .filter_map(|item| Self::raw_player_from(item, None))
            .collect())
    }

    async fn control(
        &self,
        player: &str,
        command: &MediaCommand,
    ) -> Result<RawPlayer, MediaTransportError> {
        // The id becomes a URL path segment, so it is validated before a path exists.
        validate_player_id(player).map_err(|_| MediaTransportError::InvalidPlayerId {
            player: player.to_string(),
        })?;
        let command = command.normalized()?;
        let manifest = self.bound_manifest()?;

        let body = serde_json::to_vec(&command).map_err(|err| MediaTransportError::Decode {
            message: err.to_string(),
        })?;
        let url = format!("{}/players/{player}/command", self.base_url);
        let response = self.execute(manifest, "POST", url, Some(body)).await?;
        let value = Self::parse_body(&response.body)?;

        Self::raw_player_from(&value, Some(player)).ok_or_else(|| MediaTransportError::Decode {
            message: "command response is not a player object".to_string(),
        })
    }
}

fn validated_handle(handle: &str) -> Result<&str, MediaTransportError> {
    let Some(name) = handle.strip_prefix("secret://") else {
        return Err(MediaTransportError::Configuration {
            message:
                "secret handle must be an opaque secret:// vault reference; raw tokens are forbidden"
                    .to_string(),
        });
    };
    if !totem_adapter_vault::is_valid_secret_name(name) {
        return Err(MediaTransportError::Configuration {
            message: format!("secret handle '{handle}' is not a valid vault secret name"),
        });
    }
    Ok(handle)
}

/// Checks that `base_url` is an `http`/`https` origin this transport may build requests from.
///
/// The accepted shape is `scheme://host[:port][/path-prefix]`. Everything else is refused
/// before any manifest is bound:
///
/// - a scheme other than `http`/`https`;
/// - an embedded credential (`user:pass@host`) — the broker would send it in the URL, and the
///   only credential this transport may ever use is an opaque `secret://` header;
/// - a query string or a fragment, which would silently change what `GET <base>/players` means;
/// - an empty host, a malformed port, whitespace or a control character.
///
/// No message quotes the URL: the rejected string is precisely the one that may contain a
/// credential, so echoing it would put that credential into an error and, through the
/// interpreter, into a bus event.
fn validate_base_url(base_url: &str) -> Result<(), MediaTransportError> {
    fn reject(reason: &str) -> MediaTransportError {
        MediaTransportError::Configuration {
            message: format!("base_url {reason}"),
        }
    }

    let rest = base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))
        .ok_or_else(|| reject("must begin with https:// or http://"))?;

    if rest.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(reject("must not contain whitespace or control characters"));
    }
    if rest.contains('?') {
        return Err(reject("must not carry a query string"));
    }
    if rest.contains('#') {
        return Err(reject("must not carry a fragment"));
    }

    let authority = rest.split('/').next().unwrap_or_default();
    if authority.contains('@') {
        return Err(reject(
            "must not embed credentials; name an opaque secret:// handle instead",
        ));
    }

    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let Some(end) = literal.find(']') else {
            return Err(reject("has an unterminated IPv6 host"));
        };
        let host = &literal[..end];
        let after = &literal[end + 1..];
        match after {
            "" => (host, None),
            _ => match after.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return Err(reject("has a malformed port")),
            },
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };

    let bracketed = authority.starts_with('[');
    if host.is_empty() {
        return Err(reject("must name a host"));
    }
    let host_ok = if bracketed {
        host.bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
    } else {
        host.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    };
    if !host_ok {
        return Err(reject("has a host that is not a hostname or IP literal"));
    }

    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(reject("has a port that is not a number"));
        }
        match port.parse::<u16>() {
            Ok(0) | Err(_) => return Err(reject("has a port outside 1..=65535")),
            Ok(_) => {}
        }
    }

    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), MediaTransportError> {
    if name.is_empty() {
        return Err(MediaTransportError::Configuration {
            message: "auth header name must not be empty".to_string(),
        });
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return Err(MediaTransportError::Configuration {
            message: format!("auth header name '{name}' is not a valid HTTP token"),
        });
    }
    Ok(())
}

/// Returns the vendor word a dialect uses for a normalized state.
///
/// The mapping is the inverse of [`crate::schema::PlaybackState::from_vendor_word`] for the
/// words it produces, so a mock snapshot round-trips through the codec unchanged.
#[must_use]
pub const fn vendor_state_word(dialect: MediaDialect, state: PlaybackState) -> &'static str {
    match (dialect, state) {
        (MediaDialect::Tv, PlaybackState::Playing) => "on",
        (MediaDialect::Tv, PlaybackState::Idle) => "standby",
        (_, PlaybackState::Playing) => "playing",
        (_, PlaybackState::Paused) => "paused",
        (_, PlaybackState::Idle) => "idle",
        (_, PlaybackState::Off) => "off",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::player_state_from_raw;

    fn approx(left: Option<f64>, right: f64) -> bool {
        left.is_some_and(|value| (value - right).abs() < 1e-9)
    }

    #[test]
    fn seeded_mock_reports_one_player_of_every_dialect() {
        let mock = MockMediaTransport::seeded();
        let players = mock.players();
        let ids: Vec<&str> = players.iter().map(|player| player.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "player-apple-tv",
                "player-cast",
                "player-generic",
                "player-sonos",
                "player-speaker",
                "player-tv",
            ],
            "snapshots are ordered by id so replay is exact"
        );

        for player in &players {
            assert!(
                validate_player_id(&player.id).is_ok(),
                "{} must be a valid id",
                player.id
            );
            let state = player_state_from_raw(&player.dialect, &player.raw);
            assert_eq!(
                state.state,
                mock.player(&player.id).expect("player exists").state,
                "{} round-trips its own state",
                player.id
            );
        }
    }

    #[test]
    fn seeded_players_round_trip_through_the_codec() {
        let mock = MockMediaTransport::seeded();
        for raw in mock.players() {
            let original = mock.player(&raw.id).expect("player exists");
            let state = player_state_from_raw(&raw.dialect, &raw.raw);
            assert_eq!(state.state, original.state, "{}", raw.id);
            assert_eq!(state.muted, original.muted, "{}", raw.id);
            assert_eq!(state.title, original.title, "{}", raw.id);
            if raw.dialect == MediaDialect::Tv {
                // The TV shape carries a programme title, an app and an input but no artist,
                // so a TV's second playlist field (its channel) is deliberately not reported.
                assert_eq!(state.artist, None, "{}", raw.id);
            } else {
                assert_eq!(state.artist, original.artist, "{}", raw.id);
            }
            assert_eq!(state.app, original.app, "{}", raw.id);
            assert_eq!(state.source, original.source, "{}", raw.id);
            match original.volume {
                Some(volume) => {
                    assert!(approx(state.volume, volume), "{} volume", raw.id);
                }
                None => assert_eq!(state.volume, None, "{}", raw.id),
            }
        }
    }

    #[tokio::test]
    async fn commands_are_applied_deterministically_and_logged_in_order() {
        let mock = MockMediaTransport::seeded();

        let after_pause = mock
            .control("player-sonos", &MediaCommand::Pause)
            .await
            .expect("pause applies");
        assert_eq!(
            player_state_from_raw(&after_pause.dialect, &after_pause.raw).state,
            PlaybackState::Paused
        );

        mock.control("player-sonos", &MediaCommand::Mute)
            .await
            .expect("mute applies");
        mock.control("player-sonos", &MediaCommand::SetVolume { volume: 0.5 })
            .await
            .expect("volume applies");
        mock.control(
            "player-sonos",
            &MediaCommand::SelectSource {
                source: "hd\u{0}mi-1".to_string(),
            },
        )
        .await
        .expect("source applies");
        let after_next = mock
            .control("player-sonos", &MediaCommand::Next)
            .await
            .expect("next applies");

        let player = mock.player("player-sonos").expect("player exists");
        assert_eq!(player.state, PlaybackState::Paused);
        assert!(player.muted);
        assert_eq!(player.volume, Some(0.5));
        assert_eq!(player.source.as_deref(), Some("hdmi-1"));
        assert_eq!(player.position(), 1);
        assert_eq!(player.title.as_deref(), Some("Example Track Six"));
        assert_eq!(
            player_state_from_raw(&after_next.dialect, &after_next.raw).title,
            player.title
        );

        let log = mock.commands();
        assert_eq!(log.len(), 5);
        assert_eq!(log[0].player, "player-sonos");
        assert_eq!(log[0].command, MediaCommand::Pause);
        assert_eq!(log[4].command, MediaCommand::Next);
        assert_eq!(
            log[3].command,
            MediaCommand::SelectSource {
                source: "hdmi-1".to_string()
            },
            "the logged command is the sanitized one"
        );
    }

    #[tokio::test]
    async fn playlist_navigation_wraps_in_both_directions() {
        let mock = MockMediaTransport::seeded();
        // player-sonos has three tracks and starts at the first.
        mock.control("player-sonos", &MediaCommand::Previous)
            .await
            .expect("previous applies");
        assert_eq!(
            mock.player("player-sonos").expect("player").position(),
            2,
            "previous from the first track wraps to the last"
        );
        mock.control("player-sonos", &MediaCommand::Next)
            .await
            .expect("next applies");
        assert_eq!(mock.player("player-sonos").expect("player").position(), 0);

        // A player with no playlist ignores navigation instead of failing.
        let empty = MockMediaTransport::new();
        empty
            .insert_player(MockPlayer::new("player-1", MediaDialect::Generic))
            .expect("inserts");
        empty
            .control("player-1", &MediaCommand::Next)
            .await
            .expect("next is a no-op");
        assert_eq!(empty.player("player-1").expect("player").title, None);
    }

    #[tokio::test]
    async fn every_command_variant_changes_the_mock_state() {
        let mock = MockMediaTransport::seeded();
        for (command, expected) in [
            (MediaCommand::Play, PlaybackState::Playing),
            (MediaCommand::Pause, PlaybackState::Paused),
            (MediaCommand::Stop, PlaybackState::Idle),
        ] {
            mock.control("player-tv", &command).await.expect("applies");
            assert_eq!(mock.player("player-tv").expect("player").state, expected);
        }
        mock.control("player-tv", &MediaCommand::Unmute)
            .await
            .expect("unmute applies");
        assert!(!mock.player("player-tv").expect("player").muted);
        mock.control("player-tv", &MediaCommand::Mute)
            .await
            .expect("mute applies");
        assert!(mock.player("player-tv").expect("player").muted);
    }

    #[tokio::test]
    async fn unknown_players_and_hostile_ids_are_errors_not_panics() {
        let mock = MockMediaTransport::seeded();

        for bad in ["", "..", "../escape", "player/1", "player 1"] {
            match mock.control(bad, &MediaCommand::Play).await {
                Err(MediaTransportError::InvalidPlayerId { player }) => assert_eq!(player, bad),
                other => panic!("{bad:?} must be rejected, got {other:?}"),
            }
        }
        assert!(mock.commands().is_empty(), "nothing was logged");

        match mock.control("player-missing", &MediaCommand::Play).await {
            Err(MediaTransportError::UnknownPlayer { player }) => {
                assert_eq!(player, "player-missing");
            }
            other => panic!("unknown player must be an error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn invalid_commands_never_reach_the_mock_state() {
        let mock = MockMediaTransport::seeded();
        for command in [
            MediaCommand::SetVolume { volume: 2.0 },
            MediaCommand::SetVolume { volume: f64::NAN },
            MediaCommand::SelectSource {
                source: "  ".to_string(),
            },
        ] {
            assert!(matches!(
                mock.control("player-tv", &command).await,
                Err(MediaTransportError::InvalidCommand { .. })
            ));
        }
        assert!(mock.commands().is_empty());
        assert_eq!(
            mock.player("player-tv").expect("player").volume,
            Some(0.25),
            "state is untouched"
        );
    }

    #[tokio::test]
    async fn snapshots_are_stable_and_the_command_log_is_bounded() {
        let mock = MockMediaTransport::seeded();
        assert_eq!(mock.snapshot().await.expect("snapshot"), mock.players());

        for _ in 0..(MAX_COMMAND_LOG + 10) {
            mock.control("player-tv", &MediaCommand::Pause)
                .await
                .expect("applies");
        }
        assert_eq!(mock.commands().len(), MAX_COMMAND_LOG);
    }

    #[test]
    fn test_helpers_report_whether_the_player_existed() {
        let mock = MockMediaTransport::seeded();
        assert!(mock.set_state("player-tv", PlaybackState::Playing));
        assert!(mock.set_volume("player-tv", 4.0));
        assert!(mock.set_muted("player-tv", true));
        assert!(mock.remove_player("player-tv"));
        assert!(!mock.remove_player("player-tv"));
        assert!(!mock.set_state("player-tv", PlaybackState::Off));
        assert!(!mock.set_volume("player-tv", 0.1));
        assert!(!mock.set_muted("player-tv", false));
        assert!(mock.player("player-tv").is_none());
    }

    #[test]
    fn mock_rejects_hostile_ids_and_bounds_its_player_count() {
        let mock = MockMediaTransport::new();
        assert!(matches!(
            mock.insert_player(MockPlayer::new("../escape", MediaDialect::Generic)),
            Err(MediaTransportError::InvalidPlayerId { .. })
        ));
        for index in 0..MAX_MOCK_PLAYERS {
            mock.insert_player(MockPlayer::new(
                format!("player-{index}"),
                MediaDialect::Generic,
            ))
            .expect("inserts");
        }
        assert!(matches!(
            mock.insert_player(MockPlayer::new("player-overflow", MediaDialect::Generic)),
            Err(MediaTransportError::Configuration { .. })
        ));
    }

    #[test]
    fn only_configuration_failures_are_fatal() {
        assert!(MediaTransportError::Configuration {
            message: "bad base url".to_string()
        }
        .is_fatal());
        for transient in [
            MediaTransportError::NotBound,
            MediaTransportError::AlreadyBound,
            MediaTransportError::InvalidPlayerId {
                player: "x".to_string(),
            },
            MediaTransportError::UnknownPlayer {
                player: "x".to_string(),
            },
            MediaTransportError::InvalidCommand {
                message: "x".to_string(),
            },
            MediaTransportError::Egress {
                message: "x".to_string(),
            },
            MediaTransportError::UnexpectedStatus { status: 503 },
            MediaTransportError::Decode {
                message: "x".to_string(),
            },
            MediaTransportError::ResponseTooLarge { max_bytes: 1 },
        ] {
            assert!(!transient.is_fatal(), "{transient:?}");
        }
    }

    #[test]
    fn errors_display_without_leaking_a_body() {
        let rendered = MediaTransportError::UnexpectedStatus { status: 502 }.to_string();
        assert!(rendered.contains("502"), "{rendered}");
        assert!(!rendered.contains("Bearer"), "{rendered}");
        let invalid = MediaTransportError::InvalidPlayerId {
            player: "../escape".to_string(),
        };
        assert!(invalid.to_string().contains("../escape"));
    }

    #[test]
    fn auth_injection_accepts_only_opaque_handles() {
        assert_eq!(
            HttpMediaAuth::Bearer {
                secret_handle: "secret://media_token".to_string()
            }
            .header()
            .expect("bearer header"),
            (
                "Authorization".to_string(),
                "Bearer secret://media_token".to_string()
            )
        );
        assert_eq!(
            HttpMediaAuth::Header {
                header_name: "X-Api-Key".to_string(),
                secret_handle: "secret://media_token".to_string(),
                prefix: Some("Key ".to_string()),
            }
            .header()
            .expect("header secret"),
            (
                "X-Api-Key".to_string(),
                "Key secret://media_token".to_string()
            )
        );

        for raw in ["raw-token-value", "secret://", "secret://bad name", ""] {
            assert!(
                matches!(
                    HttpMediaAuth::Bearer {
                        secret_handle: raw.to_string()
                    }
                    .header(),
                    Err(MediaTransportError::Configuration { .. })
                ),
                "{raw:?} must be rejected"
            );
        }
        for name in ["", "X Api Key", "X-Api-Key\r\n"] {
            assert!(matches!(
                HttpMediaAuth::Header {
                    header_name: name.to_string(),
                    secret_handle: "secret://media_token".to_string(),
                    prefix: None,
                }
                .header(),
                Err(MediaTransportError::Configuration { .. })
            ));
        }
        assert!(matches!(
            HttpMediaAuth::Header {
                header_name: "X-Api-Key".to_string(),
                secret_handle: "secret://media_token".to_string(),
                prefix: Some("Key\r\n".to_string()),
            }
            .header(),
            Err(MediaTransportError::Configuration { .. })
        ));
    }

    #[tokio::test]
    async fn http_transport_refuses_to_run_before_a_manifest_is_bound() {
        let broker = Arc::new(EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        let transport = HttpJsonMediaTransport::new("http://127.0.0.1:1", broker)
            .expect("base url is an http origin");

        assert_eq!(
            transport.snapshot().await,
            Err(MediaTransportError::NotBound)
        );
        assert_eq!(
            transport.control("player-1", &MediaCommand::Play).await,
            Err(MediaTransportError::NotBound)
        );
    }

    #[tokio::test]
    async fn http_transport_validates_ids_before_building_a_path() {
        let broker = Arc::new(EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        let transport = HttpJsonMediaTransport::new("http://127.0.0.1:1", broker)
            .expect("base url is an http origin");
        let oversized = "a".repeat(200);
        for bad in ["", "..", "../escape", "player/1", oversized.as_str()] {
            assert!(
                matches!(
                    transport.control(bad, &MediaCommand::Play).await,
                    Err(MediaTransportError::InvalidPlayerId { .. })
                ),
                "{bad:?} must never become a path"
            );
        }
    }

    #[test]
    fn http_transport_rejects_a_base_url_that_is_not_an_http_origin() {
        let broker = Arc::new(EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        for bad in ["", "ftp://example.com", "example.com", "secret://x"] {
            assert!(
                matches!(
                    HttpJsonMediaTransport::new(bad, Arc::clone(&broker)),
                    Err(MediaTransportError::Configuration { .. })
                ),
                "{bad:?}"
            );
        }
        let trimmed = HttpJsonMediaTransport::new("https://api.example.com/", broker)
            .expect("valid base url");
        assert_eq!(trimmed.base_url(), "https://api.example.com");
        assert!(!trimmed.is_plaintext());
    }

    #[test]
    fn base_urls_with_credentials_queries_fragments_or_no_host_are_rejected() {
        let broker = Arc::new(EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        for bad in [
            // Embedded credentials: the broker would put them in the request line.
            "https://user:placeholder@api.example.com",
            "https://user@api.example.com",
            "http://user:placeholder@127.0.0.1:8080",
            // A query or a fragment silently changes what `GET <base>/players` asks for.
            "https://api.example.com?token=1",
            "https://api.example.com/api?x=1",
            "https://api.example.com#frag",
            "https://api.example.com/api#frag",
            // No host, or a host that is not one.
            "https://",
            "http://",
            "https:///players",
            "https://:8080",
            "https://[]:8080",
            // Malformed authority.
            "https://api.example.com:",
            "https://api.example.com:port",
            "https://api.example.com:0",
            "https://api.example.com:70000",
            "https://[::1",
            "https://api example.com",
            "https://api.example.com/\n/players",
        ] {
            match HttpJsonMediaTransport::new(bad, Arc::clone(&broker)) {
                Err(MediaTransportError::Configuration { message }) => {
                    // The rejected URL must never be echoed: it may be the credential.
                    for leaked in ["user:pass", "user@", "token=1", "#frag"] {
                        assert!(
                            !message.contains(leaked),
                            "{bad:?} must not be quoted: {message}"
                        );
                    }
                }
                other => panic!("{bad:?} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_usable_base_url_is_accepted_and_reported() {
        let broker = Arc::new(EgressBroker::new(Arc::new(
            totem_adapter_vault::VaultStore::in_memory(),
        )));
        for good in [
            "https://api.example.com",
            "https://api.example.com/media",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "https://192.0.2.10:9000/api/v1",
        ] {
            let transport = HttpJsonMediaTransport::new(good, Arc::clone(&broker))
                .unwrap_or_else(|err| panic!("{good} must be accepted: {err}"));
            assert_eq!(transport.base_url(), good);
            assert_eq!(
                transport.is_plaintext(),
                good.starts_with("http://"),
                "{good}"
            );
        }
    }

    #[test]
    fn vendor_words_round_trip_through_the_normalized_vocabulary() {
        for dialect in [
            MediaDialect::Generic,
            MediaDialect::Tv,
            MediaDialect::Speaker,
            MediaDialect::AppleTv,
            MediaDialect::Sonos,
            MediaDialect::Cast,
        ] {
            for state in [
                PlaybackState::Playing,
                PlaybackState::Paused,
                PlaybackState::Idle,
                PlaybackState::Off,
            ] {
                assert_eq!(
                    PlaybackState::from_vendor_word(vendor_state_word(dialect, state)),
                    state,
                    "{dialect:?} {state:?}"
                );
            }
        }
    }
}
